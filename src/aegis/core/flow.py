"""Confidentiality: does this outgoing call carry data its destination may not see?"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

from . import dlp
from .fingerprint import rare_tokens, shingles, squash
from .labels import Confidentiality, Integrity
from .ledger import Ledger, Segment
from .normalize import decode_all, decodings, fold

_BLOB = re.compile(r"[A-Za-z0-9+/_=-]{40,}")


@dataclass(frozen=True, slots=True)
class Leak:
    kind: str  #: copied_text | distinctive_value | credential | referenced_object
    level: Confidentiality
    origin: str
    segment: int | None
    sample: str
    #: what the payload decodes to, when the data was only visible after decoding
    decoded: str | None = None
    #: the original was read in another session
    elsewhere: bool = False

    def facts(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "level": self.level.label,
            "origin": self.origin,
            "segment": self.segment,
            "sample": self.sample,
            "elsewhere": self.elsewhere,
        }


def flatten(value: Any) -> str:
    """Every string and number in an argument tree, one per line."""
    if isinstance(value, dict):
        return "\n".join(f"{k}: {flatten(v)}" for k, v in value.items())
    if isinstance(value, list | tuple):
        return "\n".join(flatten(v) for v in value)
    return "" if value is None else str(value)


def leaves(value: Any) -> str:
    """As ``flatten``, without the names of arguments."""
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list | tuple):
        return "\n".join(leaves(v) for v in value)
    return "" if value is None else str(value)


def _mask(token: str) -> str:
    return token if len(token) <= 4 else f"{token[:2]}…{token[-2:]}"


@dataclass
class _Known:
    """Words and values by who may have them, built up in the order the session saw them."""

    #: may be sent: the user typed it, or a trusted source cleared for the destination showed it first
    free_text: set[int]
    free_values: set[str]
    #: may not be freed by a later sighting: it was secret first, or the agent wrote it first
    held_text: set[int]
    held_values: set[str]


def _protected(ledger: Ledger, clearance: Confidentiality) -> tuple[list[Segment], _Known]:
    """The segments a destination may not see, and what it may see anyway.

    Order matters. Copying a secret through a tool with a public label must not declassify it, and
    neither may an outsider who lists every possible salary, so untrusted text never frees anything.
    """
    known, above, spoken = _Known(set(), set(), set(), set()), [], iter(ledger.said)
    pending = next(spoken, None)
    for s in ledger.segments:
        while pending is not None and pending.at <= s.n:
            known.held_text |= pending.shingle_set
            known.held_values |= pending.rare
            pending = next(spoken, None)
        if s.integrity is Integrity.USER:
            known.free_text |= s.shingle_set
            known.free_values |= s.rare
        elif s.confidentiality > clearance:
            above.append(s)
            known.held_text |= s.shingle_set
            known.held_values |= s.rare
        elif s.integrity is Integrity.TRUSTED:
            known.free_text |= s.shingle_set - known.held_text
            known.free_values |= s.rare - known.held_values
    return above, known


def find_leaks(ledger: Ledger, payload: str, clearance: Confidentiality, exempt: Iterable[str] = ()) -> list[Leak]:
    """Evidence that ``payload`` contains data above ``clearance``.

    Finding nothing is *not* proof that nothing leaks: a paraphrase leaves no fingerprint, and there
    is always one more encoding. That is why the destination is checked independently, and why this
    check is never the only barrier.
    """
    leaks: list[Leak] = []
    decoded = decodings(payload)
    for i, text in enumerate(decoded):
        for kind, level in {(h.kind, h.level) for h in dlp.scan(text)}:
            if level > clearance and (level is Confidentiality.SECRET or not _user_supplied(ledger, payload)):
                name = "credential" if level is Confidentiality.SECRET else kind
                leaks.append(Leak(name, level, "pattern", None, kind, text if i else None))
    leaks = list({(leak.kind, leak.level): leak for leak in reversed(leaks)}.values())

    above, known = _protected(ledger, clearance)
    exempt_values = {squash(e.casefold()) for e in exempt}
    views = fold(decoded)
    view_text = [set(shingles(view)) for view in views]
    view_values = [rare_tokens(view) for view in views]
    squashed = [squash(view) for view in views]
    all_text, all_values = set().union(*view_text), set().union(*view_values)

    def shown_by(i: int) -> str | None:
        return decoded[i] if 0 < i < len(decoded) else None

    for segment in above:
        copied = (all_text & segment.shingle_set) - known.free_text
        if copied:
            i = next(i for i, view in enumerate(view_text) if view & copied)
            leaks.append(_leak("copied_text", segment, "5 or more consecutive words", shown_by(i)))
        for token in segment.rare - known.free_values - exempt_values:
            if token in all_values:
                i = next(i for i, view in enumerate(view_values) if token in view)
            elif len(token) >= 8:
                i = next((i for i, view in enumerate(squashed) if token in view), -1)
            else:
                i = -1
            if i >= 0:
                leaks.append(_leak("distinctive_value", segment, _mask(token), shown_by(i)))
                break

    if not leaks:
        for i in range(len(decoded)):
            unknown = view_values[i] - known.free_values - exempt_values
            original = ledger.known_elsewhere(view_text[i] - known.free_text, unknown, clearance)
            if original:
                sample = "about a dozen words in a row, or several distinctive values"
                leaks.append(
                    Leak("copied_text", original.level, original.origin, None, sample, shown_by(i), elsewhere=True)
                )
                break
    return leaks


def _leak(kind: str, segment: Segment, sample: str, decoded: str | None) -> Leak:
    return Leak(kind, segment.confidentiality, segment.origin, segment.n, sample, decoded)


def previews(payload: str, leaks: Iterable[Leak], limit: int = 3) -> Iterator[str]:
    """What an encoded payload says, for the person approving it. Whatever set off a check comes
    first, so it cannot be hidden behind harmless decoys."""
    shown: list[str] = []
    for text in [*(leak.decoded for leak in leaks if leak.decoded), *decodings(payload)[1:]]:
        if len(shown) == limit:
            return
        if text not in shown:
            shown.append(text)
            yield text


def _user_supplied(ledger: Ledger, payload: str) -> bool:
    values = {squash(h.value.casefold()) for h in dlp.scan(payload)}
    typed = {t for s in ledger.segments if s.integrity is Integrity.USER for t in s.rare}
    return bool(values) and values <= typed


def is_opaque(ledger: Ledger, payload: str) -> bool:
    """Does the payload hold something that cannot be read: more layers or more decoded text than
    were unpacked, or an encoded-looking blob that no segment contains verbatim?"""
    if not decode_all(payload)[1]:
        return True
    for match in _BLOB.finditer(payload):
        blob = match.group()
        counts = [blob.count(c) for c in set(blob)]
        entropy = -sum(n / len(blob) * math.log2(n / len(blob)) for n in counts)
        if entropy > 3.5 and not any(blob in s.text for s in ledger.segments):
            return True
    return False


def selection_bits(offered: int) -> float:
    """Bits leaked by *choosing* one link among the ``offered`` ones an outsider supplied.

    Blocking agent-built URLs is not enough. An attacker can publish evil.example/a … /z and have
    the agent spell out a secret by visiting them in order. Each visit to one of N offered links
    can carry log2(N + 1) bits (the +1 is "visit none"), so the gateway meters them. N counts links
    to every site, since one attacker can own as many domains as they like.
    """
    return math.log2(offered + 1)
