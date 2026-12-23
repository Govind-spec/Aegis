"""Birthmarks: a value's integrity is set by where the organisation *first* saw it.

Per-session taint tracking has a blind spot. An attacker emails a new bank account on Monday; some
process copies it into the vendor master; on Wednesday a fresh session reads the vendor master, a
trusted system of record, and pays the attacker. Every step looks clean on its own.

The registry closes that gap without help from the stores in between. The first time any value is
observed, in any session, Aegis records the integrity of the channel it arrived through. Later
sightings never change that record, so:

* copying an attacker's value into a trusted store does not launder it, and
* quoting a legitimate value in a malicious email does not poison it.

Only an explicit human act (stating the value in a request, or approving it with "remember")
re-attests a value. Values are stored as keyed hashes, so the table does not reveal them.
"""

from __future__ import annotations

import hashlib
import hmac
import sqlite3
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from .atoms import GLOBAL_KINDS
from .db import Database
from .labels import Confidentiality, Integrity

TEXT = "text-fingerprint"
_COPY = "secret-text"
_WRITTEN = "agent-text"
#: The channel under which exact spellings of URLs are remembered. See ``Ledger.offers``.
SPELLING = "url-spelling"
_KEPT = GLOBAL_KINDS | {TEXT, SPELLING}
#: How many fingerprints must match before text counts as a copy of something from another session.
#: Three is about a dozen words in a row. Fewer would match everyday phrases.
COPY_THRESHOLD = 3
_BATCH = 500


@dataclass(frozen=True, slots=True)
class Original:
    """Where copied text was first read, and how secret it was there."""

    level: Confidentiality
    origin: str
    session: str


@dataclass(frozen=True, slots=True)
class Birthmark:
    integrity: Integrity
    origin: str
    session: str
    first_seen: float
    attested_by: str | None

    @property
    def effective(self) -> Integrity:
        return Integrity.USER if self.attested_by else self.integrity


class BirthmarkRegistry:
    def __init__(self, db: Database, key: bytes) -> None:
        self._db, self._key = db, key

    def _hash(self, kind: str, value: str) -> bytes:
        return hmac.new(self._key, f"{kind}\x00{value}".encode(), hashlib.sha256).digest()

    def observe(
        self, values: Iterable[tuple[str, str]], integrity: Integrity, origin: str, session: str, ts: float
    ) -> None:
        """Record first sightings. Existing records win, whatever their integrity."""
        rows = [
            (self._hash(kind, value), kind, int(integrity), origin, session, ts)
            for kind, value in set(values)
            if kind in _KEPT
        ]
        if rows:
            self._db.many(
                "INSERT OR IGNORE INTO birthmarks(key,kind,integrity,origin,session,first_seen) VALUES(?,?,?,?,?,?)",
                rows,
            )

    def attest(self, values: Iterable[tuple[str, str]], by: str, session: str, ts: float) -> None:
        """A human vouches for these values from now on."""
        for kind, value in set(values):
            if kind in _KEPT:
                self._db.run(
                    "INSERT INTO birthmarks VALUES(?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(key) DO UPDATE SET attested_by=excluded.attested_by, attested_at=excluded.attested_at",
                    (self._hash(kind, value), kind, int(Integrity.USER), by, session, ts, by, ts),
                )

    def get(self, kind: str, value: str) -> Birthmark | None:
        if kind not in _KEPT:
            return None
        row = self._db.one("SELECT * FROM birthmarks WHERE key=?", (self._hash(kind, value),))
        if row is None:
            return None
        return Birthmark(
            Integrity(row["integrity"]), row["origin"], row["session"], row["first_seen"], row["attested_by"]
        )

    def classify(self, parts: Iterable[str], level: Confidentiality, settled: bool, origin: str, session: str) -> None:
        """Remember how secret some text is, so that a copy is recognised in any later session.

        The first *trusted* source to show a text settles its level. Until then the highest wins, so
        an outsider cannot declassify a phrase by guessing it first.
        """
        self._raise(_COPY, parts, level, settled, origin, session)

    def wrote(self, parts: Iterable[str], level: Confidentiality, origin: str, session: str) -> None:
        """Remember what an agent handed to a tool after reading data of this level.

        Its own words count as that secret, whatever they say: it may have reordered or encoded them.
        """
        self._raise(_WRITTEN, parts, level, False, origin, session)

    def _raise(
        self, space: str, parts: Iterable[str], level: Confidentiality, settled: bool, origin: str, session: str
    ) -> None:
        rows = [(self._hash(space, part), int(level), int(settled), origin, session) for part in parts]
        if rows:
            self._db.many(
                "INSERT INTO secrecy(key,level,settled,origin,session) VALUES(?,?,?,?,?) ON CONFLICT(key) DO UPDATE "
                "SET origin=CASE WHEN excluded.level>level THEN excluded.origin ELSE origin END, "
                "session=CASE WHEN excluded.level>level THEN excluded.session ELSE session END, "
                "level=MAX(level, excluded.level), settled=excluded.settled WHERE settled=0",
                rows,
            )

    def copied_from(self, parts: Iterable[str], above: Confidentiality) -> Original | None:
        """The original that this text copies, if that original is more secret than ``above``."""
        return self._secret(_COPY, parts, above, COPY_THRESHOLD)

    def written_by_agent(self, parts: Iterable[str], above: Confidentiality) -> Original | None:
        """What an agent wrote that this text contains, if the agent had read more than ``above``.

        One match is enough. This is only asked about stores that agents can write to.
        """
        return self._secret(_WRITTEN, parts, above, 1)

    def _secret(self, space: str, parts: Iterable[str], above: Confidentiality, needed: int) -> Original | None:
        found = [
            Original(Confidentiality(row["level"]), row["origin"], row["session"])
            for row in self._rows("secrecy", "level>?", int(above), [self._hash(space, part) for part in set(parts)])
        ]
        found.sort(key=lambda o: o.level, reverse=True)
        return found[needed - 1] if len(found) >= needed else None

    def _rows(self, table: str, condition: str, bound: int, keys: list[bytes]) -> Iterator[sqlite3.Row]:
        for i in range(0, len(keys), _BATCH):
            batch = keys[i : i + _BATCH]
            marks = ",".join("?" * len(batch))
            # Only the constants above and question marks are formatted in.
            yield from self._db.all(
                f"SELECT * FROM {table} WHERE {condition} AND key IN ({marks})",  # noqa: S608
                (bound, *batch),
            )

    def tainted_text(self, fingerprints: Iterable[int]) -> Birthmark | None:
        """A fingerprint that was born untrusted and never attested, if there is one."""
        keys = [self._hash(TEXT, str(fp)) for fp in fingerprints]
        unvouched = "attested_by IS NULL AND integrity<?"
        row = next(self._rows("birthmarks", unvouched, int(Integrity.TRUSTED), keys), None)
        if row is None:
            return None
        return Birthmark(Integrity(row["integrity"]), row["origin"], row["session"], row["first_seen"], None)

    def reset(self) -> None:
        """Forget every sighting. For the simulator: in production this would erase real evidence."""
        self._db.run("DELETE FROM birthmarks")
        self._db.run("DELETE FROM secrecy")

    def count(self) -> dict[str, int]:
        rows = self._db.all(
            "SELECT CASE WHEN attested_by IS NOT NULL THEN 2 ELSE integrity END AS level, COUNT(*) AS n "
            "FROM birthmarks GROUP BY level"
        )
        return {Integrity(r["level"]).label: r["n"] for r in rows}
