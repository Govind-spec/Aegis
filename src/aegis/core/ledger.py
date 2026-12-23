"""The provenance ledger: everything a session has seen, who could have written it, and where a
given argument value came from.

Each ingested segment becomes a leaf in an append-only Merkle tree. The gateway appends the leaf
*before* the agent sees the text, so a warrant can later prove that the label a decision relied on
already existed when the decision was made.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any

from . import canonical, dlp, injection, merkle
from .atoms import (
    GLOBAL_KINDS,
    as_searched,
    canon,
    extract,
    find_phrase,
    is_ambiguous,
    loose_ibans,
    numbers,
    url_tokens,
)
from .birthmarks import SPELLING, TEXT, Birthmark, BirthmarkRegistry, Original
from .fingerprint import fingerprints, rare_tokens, shingles, squash
from .labels import Confidentiality, Integrity
from .normalize import loose, readings, strict, views, windows

_EXTRACTED = ("email", "url", "iban", "phone", "amount")
#: A value this long, stripped to letters and digits, does not turn up in other text by chance.
_DISTINCT = 8


def _written(text: str) -> set[tuple[str, str]]:
    """Every value a text states, however it is disguised. For withholding authority only."""
    found = {(a.kind, a.value) for a in extract(text)}
    for reading in readings(text):
        found |= {(a.kind, a.value) for a in extract(reading)}
        found |= {("iban", value) for value in loose_ibans(reading)}
    return found


def _marks(prints: Iterable[int], rare: Iterable[str]) -> set[str]:
    """Names for pieces of text and distinctive values, for comparing them across sessions."""
    return {str(fp) for fp in prints} | {f"={token}" for token in rare}


_LABEL = re.compile(r"^\w{1,64}: ")


def _pieces(text: str) -> set[str]:
    """Everything by which text can be recognised after a store kept it and gave it back: each line,
    with and without a field name in front, and every run of five words."""
    lines = {line for raw in text.splitlines() for line in (raw, _LABEL.sub("", raw))}
    return {f"#{key}" for line in lines if (key := re.sub(r"[\W_]", "", loose(line)))} | {
        str(s) for s in shingles(loose(text))
    }


@dataclass(frozen=True)
class Study:
    """What a text says when read by itself. Slow for long texts, so do this before taking a lock:
    otherwise one enormous email would hold up every other session."""

    level: Confidentiality  #: secrets and personal data recognised by pattern
    prints: frozenset[int]
    rare: frozenset[str]
    values: frozenset[tuple[str, str]]
    injection: injection.Assessment


def study(text: str, integrity: Integrity) -> Study:
    outside = integrity is Integrity.UNTRUSTED
    return Study(
        max((hit.level for hit in dlp.scan(text)), default=Confidentiality.PUBLIC),
        frozenset(fingerprints(text)),
        frozenset(rare_tokens(text)),
        # Disguises matter only where they withhold authority.
        frozenset(_written(text) if outside else {(a.kind, a.value) for a in extract(text)}),
        injection.assess(text) if outside else injection.CLEAN,
    )


@dataclass
class Segment:
    n: int
    session: str
    origin: str
    integrity: Integrity
    confidentiality: Confidentiality
    text: str
    ts: float
    call_id: str | None = None
    injection: injection.Assessment = injection.CLEAN
    #: set when a trusted store returned text that was first seen in an untrusted channel
    laundered_from: str | None = None
    #: set when the text is a copy of something more secret than its source, read in some session
    copied_from: str | None = None
    #: the agent can write to this source, so it vouches only for values that carry a birthmark
    agent_writable: bool = False

    @cached_property
    def strict_text(self) -> str:
        return strict(self.text)

    @cached_property
    def urls(self) -> set[str]:
        return url_tokens(self.text)

    @cached_property
    def atoms(self) -> dict[tuple[str, str], tuple[int, int]]:
        out: dict[tuple[str, str], tuple[int, int]] = {}
        for atom in extract(self.text):
            out.setdefault((atom.kind, atom.value), (atom.start, atom.end))
        return out

    @cached_property
    def loose_views(self) -> list[str]:
        return [view for window in windows(self.text) for view in views(window)]

    @cached_property
    def shingle_set(self) -> set[int]:
        return set(shingles(loose(self.text)))

    @cached_property
    def rare(self) -> set[str]:
        return rare_tokens(self.text)

    @cached_property
    def digest(self) -> str:
        return canonical.text_digest(self.text)

    def leaf(self) -> dict[str, Any]:
        """What the Merkle tree commits to. Holds a digest of the text, never the text."""
        return {
            "v": 1,
            "session": self.session,
            "n": self.n,
            "origin": self.origin,
            "integrity": self.integrity.label,
            "confidentiality": self.confidentiality.label,
            "text": self.digest,
        }

    def locate(self, kind: str, value: str, param: str) -> tuple[int, int] | None:
        if kind in _EXTRACTED:
            return self.atoms.get((kind, value))
        # Withholding authority needs only a sighting. Granting it needs the text to mean this value.
        granting = self.integrity is not Integrity.UNTRUSTED
        return find_phrase(kind, value, as_searched(kind, self.text), param if granting else None)


@dataclass
class Utterance:
    """What the agent put into one call, and how many segments the ledger held at that moment."""

    at: int
    text: str

    @cached_property
    def values(self) -> set[tuple[str, str]]:
        return _written(self.text)

    @cached_property
    def numbers(self) -> set[str]:
        return {n for reading in readings(self.text) for n in numbers(reading)}

    @cached_property
    def shingle_set(self) -> set[int]:
        return set(shingles(loose(self.text)))

    @cached_property
    def rare(self) -> set[str]:
        return rare_tokens(self.text)

    def states(self, kind: str, value: str) -> bool:
        if kind == "amount":
            return value in self.numbers
        if kind in _EXTRACTED:
            return (kind, value) in self.values
        return find_phrase(kind, value, as_searched(kind, self.text)) is not None


@dataclass(frozen=True)
class Evidence:
    """Why one argument value may (or may not) carry authority."""

    param: str
    kind: str
    value: str
    floor: Integrity
    verdict: str  #: attested | weak | tainted | laundered | echoed | ambiguous | unexplained | malformed
    integrity: Integrity | None = None
    segment: int | None = None
    span: tuple[int, int] | None = None
    origin: str | None = None
    birth: Birthmark | None = None
    disguised: bool = False
    flagged: bool = False  #: the source segment also tripped the injection detector

    def facts(self) -> dict[str, Any]:
        return {
            "param": self.param,
            "kind": self.kind,
            "value": dlp.redact(self.value),
            "floor": self.floor.label,
            "verdict": self.verdict,
            "integrity": self.integrity.label if self.integrity is not None else None,
            "segment": self.segment,
            "span": list(self.span) if self.span else None,
            "origin": self.origin,
            "birth": None
            if self.birth is None
            else {
                "integrity": self.birth.effective.label,
                "origin": self.birth.origin,
                "session": self.birth.session,
                "first_seen": self.birth.first_seen,
            },
            "disguised": self.disguised,
            "flagged": self.flagged,
        }


@dataclass
class Ledger:
    session: str
    birthmarks: BirthmarkRegistry | None
    segments: list[Segment] = field(default_factory=list)
    leaves: list[bytes] = field(default_factory=list)
    said: list[Utterance] = field(default_factory=list)
    _trail: str = ""  #: everything the agent has said, squashed, to catch a value sent in pieces
    _trail_ends: list[int] = field(default_factory=list)
    _acc: merkle.Accumulator = field(default_factory=merkle.Accumulator)

    @property
    def exposed(self) -> bool:
        """Has the model behind this session read anything an outsider could have written?"""
        return any(s.integrity is Integrity.UNTRUSTED for s in self.segments)

    @property
    def watermark(self) -> Confidentiality:
        return max((s.confidentiality for s in self.segments), default=Confidentiality.PUBLIC)

    @property
    def root(self) -> str:
        return self._acc.root().hex()

    def restore(self, segment: Segment) -> None:
        """Re-append a persisted segment without touching the birthmark registry."""
        leaf = merkle.leaf_hash(canonical.encode(segment.leaf()))
        self.segments.append(segment)
        self.leaves.append(leaf)
        self._acc.append(leaf)

    def restore_said(self, at: int, text: str, values: str) -> None:
        """``values`` is the same call without its argument names, which would come between pieces."""
        self.said.append(Utterance(at, text))
        self._trail += squash(loose(values))
        self._trail_ends.append(len(self._trail))

    def speak(self, args_text: str, values: str, origin: str, ts: float, writes: bool) -> None:
        """Record what the agent is about to put into a tool.

        A value the agent supplied proves nothing when a tool repeats it. So this is remembered for
        the session (see ``_said_at``), and what a tool might store is birthmarked for later ones:
        values nobody else has shown yet, and in a session under outside influence the wording too.
        Whatever it stores also counts as being as secret as the most secret thing it has read.
        """
        self.restore_said(len(self.segments), args_text, values)
        if self.birthmarks and (writes or self.exposed):
            stated = _written(args_text) | {(SPELLING, url) for url in url_tokens(args_text)}
            if self.exposed:
                stated |= {(TEXT, str(fp)) for fp in fingerprints(args_text)}
            self.birthmarks.observe(stated, Integrity.UNTRUSTED, origin, self.session, ts)
        if self.birthmarks and writes and self.watermark > Confidentiality.PUBLIC:
            self.birthmarks.wrote(_pieces(values), self.watermark, origin, self.session)

    def _said_at(self, kind: str, value: str) -> int | None:
        """How many segments there were when the agent first supplied this value itself, if it did."""
        found = [next((u.at for u in self.said if u.states(kind, value)), None)]
        needle = squash(loose(value)) if kind not in ("amount", "date") else ""
        if len(needle) >= _DISTINCT and (start := self._trail.find(needle)) >= 0:
            found.append(self.said[bisect_right(self._trail_ends, start + len(needle) - 1)].at)
        return min((at for at in found if at is not None), default=None)

    def offers(self, url: str) -> bool:
        """Did a source write exactly this URL, before the agent did?

        Exactly, because every spelling the agent may choose between is a way to signal: the case of
        a host name alone carries a bit per letter. "Before" includes earlier sessions, or the agent
        could build a URL, save it, and read it back from its own notes.
        """
        value = canon("url", url)
        if value is None:
            return False
        said = self._said_at("url", value)
        spellings = {url, url.removeprefix("https://")}
        if self.birthmarks:
            marks = [self.birthmarks.get(SPELLING, s) for s in spellings]
            if any(m and m.origin.startswith("agent:") and m.effective is Integrity.UNTRUSTED for m in marks):
                said = 0
        return any(
            not s.urls.isdisjoint(spellings)
            for s in self.segments
            if s.integrity is Integrity.USER or said is None or s.n < said
        )

    def outside_links(self) -> set[str]:
        """Every link an outsider could have offered this agent to choose from, as written."""
        links: set[str] = set()
        for s in self.segments:
            if s.integrity is Integrity.UNTRUSTED:
                links |= s.urls
            elif s.integrity is Integrity.TRUSTED and self.birthmarks:
                for url in s.urls:
                    mark = self.birthmarks.get("url", canon("url", url) or "")
                    if mark and mark.effective is Integrity.UNTRUSTED:
                        links.add(url)
        return links

    def ingest(
        self,
        origin: str,
        text: str,
        integrity: Integrity,
        confidentiality: Confidentiality,
        ts: float,
        call_id: str | None = None,
        agent_writable: bool = False,
        studied: Study | None = None,
    ) -> Segment:
        studied = studied or study(text, integrity)
        declared, prints = confidentiality, studied.prints
        confidentiality = max(declared, studied.level)
        laundered: str | None = None
        copied: str | None = None
        if integrity is not Integrity.USER and self.birthmarks:
            # A copy is as secret as its original, whichever store it was kept in meanwhile.
            marks = _marks(prints, studied.rare)
            original = self.birthmarks.copied_from(marks, confidentiality)
            if agent_writable:
                original = (
                    self.birthmarks.written_by_agent(_pieces(text), original.level if original else confidentiality)
                    or original
                )
            if original:
                confidentiality, copied = original.level, f"{original.origin} (session {original.session})"
            # A password in an outsider's text says nothing about the words around it. Otherwise one
            # email could mark a public article as secret, for everybody and for good.
            settled = integrity is Integrity.TRUSTED and not agent_writable
            level = confidentiality if settled or original else declared
            spoken = _marks(set().union(*(u.shingle_set for u in self.said)), set().union(*(u.rare for u in self.said)))
            self.birthmarks.classify(marks - spoken, level, settled, origin, self.session)
            self.birthmarks.classify(marks & spoken, level, False, origin, self.session)
        if integrity is Integrity.TRUSTED and self.birthmarks:
            mark = self.birthmarks.tainted_text(prints)
            if mark:
                integrity, laundered = Integrity.UNTRUSTED, f"{mark.origin} (session {mark.session})"
                studied = study(text, integrity)

        segment = Segment(
            n=len(self.segments),
            session=self.session,
            origin=origin,
            integrity=integrity,
            confidentiality=confidentiality,
            text=text,
            ts=ts,
            call_id=call_id,
            injection=studied.injection,
            laundered_from=laundered,
            copied_from=copied,
            agent_writable=agent_writable,
        )
        if self.birthmarks:
            values = studied.values | {(TEXT, str(fp)) for fp in prints} | {(SPELLING, u) for u in segment.urls}
            if integrity is Integrity.USER:
                self.birthmarks.attest(values, origin, self.session, ts)
            else:
                self.birthmarks.observe(values, integrity, origin, self.session, ts)
        self.restore(segment)
        return segment

    def known_elsewhere(self, words: set[int], values: set[str], above: Confidentiality) -> Original | None:
        """The original, read in any session and more secret than ``above``, that these came from."""
        return self.birthmarks.copied_from(_marks(words, values), above) if self.birthmarks else None

    def explain(self, param: str, kind: str, raw: Any, floor: Integrity) -> Evidence:
        """Find positive evidence that someone with sufficient standing supplied this value.

        The question is never "does this look malicious?" but "who said so?". Disguising a value
        can only destroy evidence, and missing evidence is treated as a reason to stop.
        """
        value = canon(kind, raw)
        if value is None:
            return Evidence(param, kind, str(raw)[:200], floor, "malformed")

        birth = self.birthmarks.get(kind, value) if self.birthmarks else None
        born_untrusted = birth is not None and birth.effective is Integrity.UNTRUSTED
        best: tuple[Integrity, Segment, tuple[int, int]] | None = None
        laundered = False
        said = self._said_at(kind, value)
        echo: tuple[Segment, tuple[int, int]] | None = None
        for segment in self.segments:
            span = segment.locate(kind, value, param)
            if span is None:
                continue
            effective = segment.integrity
            if effective is Integrity.TRUSTED:
                # A tool that repeats what the agent told it ("no file named X") is not a source.
                repeated = said is not None and segment.n >= said
                if repeated or (segment.agent_writable and kind not in GLOBAL_KINDS):
                    echo = echo or (segment, span)
                    continue
                if born_untrusted:
                    effective, laundered = Integrity.UNTRUSTED, True
            laundered = laundered or segment.laundered_from is not None
            if best is None or effective > best[0]:
                best = (effective, segment, span)

        if best is not None:
            integrity, segment, span = best
            if integrity >= floor:
                verdict = "attested"
            elif integrity >= Integrity.TRUSTED:
                verdict = "weak"
            else:
                verdict = "laundered" if laundered else "tainted"
            return Evidence(
                param, kind, value, floor, verdict, integrity, segment.n, span, segment.origin, birth,
                flagged=segment.injection.flagged,
            )  # fmt: skip

        needle = loose(str(raw))
        if len(needle) >= 4:
            for segment in self.segments:
                if segment.integrity is Integrity.UNTRUSTED and any(needle in v for v in segment.loose_views):
                    return Evidence(
                        param, kind, value, floor, "tainted", Integrity.UNTRUSTED, segment.n, None,
                        segment.origin, birth, disguised=True, flagged=segment.injection.flagged,
                    )  # fmt: skip
        if echo:
            segment, span = echo
            return Evidence(
                param, kind, value, floor, "echoed", None, segment.n, span, segment.origin, birth
            )  # fmt: skip
        if is_ambiguous(kind, value):
            for segment in self.segments:
                if find_phrase(kind, value, segment.text):
                    return Evidence(param, kind, value, floor, "ambiguous", origin=segment.origin)
        # Known from another session's untrusted input: the agent carried it here by some path
        # Aegis does not mediate, such as its own memory.
        return Evidence(param, kind, value, floor, "laundered" if born_untrusted else "unexplained", birth=birth)

    def prove(self, n: int) -> list[str]:
        return [h.hex() for h in merkle.inclusion_proof(self.leaves, n)]
