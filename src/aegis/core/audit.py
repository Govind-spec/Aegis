"""Tamper-evident audit log.

Three layers, each covering what the previous one misses:

1. A hash chain. Editing, deleting or reordering an entry breaks every later link.
2. Signed Merkle checkpoints. An attacker with database access could recompute the whole chain,
   but cannot re-sign the checkpoints that commit to the old one.
3. An anchor file outside the database. Cutting off the newest entries leaves a valid shorter
   chain; the anchored checkpoint still remembers how long it was. Ship this file elsewhere.

Entries after the newest checkpoint are protected by the chain alone. ``checkpoint_every`` bounds
that window.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import canonical, merkle
from .db import Database

GENESIS = "0" * 64
_CHECKPOINT_DOMAIN = b"aegis/checkpoint/v1\n"


@dataclass(frozen=True, slots=True)
class Entry:
    seq: int
    ts: float
    kind: str
    session: str | None
    body: str  #: canonical JSON
    prev: str
    hash: str

    def computed_hash(self) -> str:
        return hashlib.sha256(
            canonical.encode(
                {
                    "seq": self.seq,
                    "ts": self.ts,
                    "kind": self.kind,
                    "session": self.session,
                    "body": self.body,
                    "prev": self.prev,
                }
            )
        ).hexdigest()

    def public(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "ts": self.ts,
            "kind": self.kind,
            "session": self.session,
            "body": json.loads(self.body),
            "prev": self.prev,
            "hash": self.hash,
        }


@dataclass(frozen=True, slots=True)
class Checkpoint:
    size: int
    ts: float
    root: str
    head: str
    signature: str

    def signed_bytes(self) -> bytes:
        return _CHECKPOINT_DOMAIN + canonical.encode(
            {"size": self.size, "ts": self.ts, "root": self.root, "head": self.head}
        )

    def public(self) -> dict[str, Any]:
        return {
            "size": self.size,
            "ts": self.ts,
            "root": self.root,
            "head": self.head,
            "signature": self.signature,
        }


@dataclass
class Report:
    entries: int
    checkpoints: int
    covered: int  #: entries under at least one valid checkpoint
    problems: list[dict[str, Any]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems

    def public(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "entries": self.entries,
            "checkpoints": self.checkpoints,
            "covered": self.covered,
            "problems": self.problems,
        }


def verify_log(entries: Sequence[Entry], checkpoints: Sequence[Checkpoint], key: Ed25519PublicKey) -> Report:
    """Check a log using only its contents and the public key. Used by the CLI, the dashboard and
    the tamper simulation alike."""
    report = Report(len(entries), len(checkpoints), 0)

    def problem(kind: str, seq: int | None, detail: str) -> None:
        report.problems.append({"kind": kind, "seq": seq, "detail": detail})

    prev = GENESIS
    for position, entry in enumerate(entries):
        if entry.seq != position:
            problem(
                "gap",
                entry.seq,
                f"expected entry {position}, found {entry.seq}: entries removed or reordered",
            )
            break
        if entry.prev != prev:
            problem("link", entry.seq, "does not link to the entry before it")
        if entry.computed_hash() != entry.hash:
            problem("content", entry.seq, "contents do not match the recorded hash")
        prev = entry.hash

    # Roots are computed from contents, so a rewritten entry cannot hide behind its stored hash.
    acc = merkle.Accumulator()
    roots = {0: acc.root().hex()}
    wanted = {c.size for c in checkpoints}
    for entry in entries:
        acc.append(merkle.leaf_hash(entry.computed_hash().encode()))
        if acc.size in wanted:
            roots[acc.size] = acc.root().hex()
    for checkpoint in sorted(checkpoints, key=lambda c: c.size):
        try:
            key.verify(bytes.fromhex(checkpoint.signature), checkpoint.signed_bytes())
        except (InvalidSignature, ValueError):
            problem("signature", checkpoint.size - 1, f"checkpoint at size {checkpoint.size} has a bad signature")
            continue
        if checkpoint.size > len(entries):
            missing = checkpoint.size - len(entries)
            problem("truncated", len(entries) - 1, f"{missing} entries are missing from the end of the log")
        elif roots[checkpoint.size] != checkpoint.root:
            problem(
                "rewritten",
                checkpoint.size - 1,
                f"history before the signed checkpoint at {checkpoint.size} was changed",
            )
        else:
            report.covered = checkpoint.size
    return report


class AuditLog:
    def __init__(
        self,
        db: Database,
        key: Ed25519PrivateKey,
        anchor: Path | None = None,
        checkpoint_every: int = 16,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._db, self._key, self._anchor = db, key, anchor
        self._every, self._clock = checkpoint_every, clock
        self._acc = merkle.Accumulator()
        self._head = GENESIS
        for entry in self.entries():
            self._acc.append(merkle.leaf_hash(entry.computed_hash().encode()))
            self._head = entry.hash
        self._signed = 0  #: log size at the last checkpoint this process signed

    @property
    def size(self) -> int:
        return self._acc.size

    def append(self, kind: str, body: dict[str, Any], session: str | None = None) -> Entry:
        """Durably record one event. Raises if it cannot, and the caller must then not proceed."""
        with self._db.transaction():
            before = (self._acc.copy(), self._head)
            self._db.on_rollback(lambda: self._restore(*before))
            draft = Entry(self._acc.size, self._clock(), kind, session, canonical.encode(body).decode(), self._head, "")
            entry = replace(draft, hash=draft.computed_hash())
            self._db.run(
                "INSERT INTO audit(seq,ts,kind,session,body,prev,hash) VALUES(?,?,?,?,?,?,?)",
                (entry.seq, entry.ts, entry.kind, entry.session, entry.body, entry.prev, entry.hash),
            )
            self._acc.append(merkle.leaf_hash(entry.hash.encode()))
            self._head = entry.hash
            if self._acc.size % self._every == 0:
                self.checkpoint()
        return entry

    def _restore(self, acc: merkle.Accumulator, head: str) -> None:
        self._acc, self._head = acc, head

    def checkpoint(self) -> Checkpoint | None:
        with self._db.transaction():
            size = self._acc.size
            # Ask our own memory, not the table: a planted row must not be able to stop the signing.
            if size == 0 or size == self._signed:
                return None
            draft = Checkpoint(size, self._clock(), self._acc.root().hex(), self._head, "")
            signed = Checkpoint(size, draft.ts, draft.root, draft.head, self._key.sign(draft.signed_bytes()).hex())
            self._db.run(
                "INSERT OR REPLACE INTO checkpoints(size,ts,root,head,signature) VALUES(?,?,?,?,?)",
                (signed.size, signed.ts, signed.root, signed.head, signed.signature),
            )
            before, self._signed = self._signed, size
            self._db.on_rollback(lambda: setattr(self, "_signed", before))
            self._db.on_commit(lambda: self._write_anchor(signed))
        return signed

    def _write_anchor(self, checkpoint: Checkpoint) -> None:
        if self._anchor:
            fd = os.open(self._anchor, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "ab") as handle:
                handle.write(canonical.encode(checkpoint.public()) + b"\n")

    def entries(self, since: int = 0, limit: int | None = None) -> list[Entry]:
        rows = self._db.all(
            "SELECT * FROM audit WHERE seq>=? ORDER BY seq LIMIT ?", (since, -1 if limit is None else limit)
        )
        return [Entry(**dict(row)) for row in rows]

    def checkpoints(self) -> list[Checkpoint]:
        """Checkpoints from the database and the anchor file. The two can only disagree if one was altered."""
        found = {Checkpoint(**dict(row)) for row in self._db.all("SELECT * FROM checkpoints ORDER BY size")}
        if self._anchor and self._anchor.exists():
            for line in self._anchor.read_text().splitlines():
                if line.strip():
                    found.add(Checkpoint(**json.loads(line)))
        return sorted(found, key=lambda c: c.size)

    def verify(self) -> Report:
        return verify_log(self.entries(), self.checkpoints(), self._key.public_key())
