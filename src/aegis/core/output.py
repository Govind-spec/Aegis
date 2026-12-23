"""Labelling tool output on the way in, and making it safe to show the agent on the way out."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from . import injection
from .labels import Confidentiality, Integrity
from .normalize import strip_invisible
from .policy import Returns

NOTICE = "[Aegis removed text here: it looked like instructions aimed at the assistant]"


@dataclass(frozen=True, slots=True)
class Labelled:
    text: str
    integrity: Integrity
    confidentiality: Confidentiality


def _leaves(
    returns: Returns, value: Any, key: str, record: str, at: tuple[Integrity, Confidentiality]
) -> Iterator[tuple[str, str, tuple[Integrity, Confidentiality]]]:
    """Every string an agent could read, with its label. Keys count: they can be attacker-chosen."""
    if isinstance(value, dict) and value:
        for k, v in value.items():
            name, below = str(k), tighten(returns, str(k), at)
            if isinstance(v, dict | list | tuple) or v is None or v == "":
                yield name, record, below
            yield from _leaves(returns, v, name, record, below)
    elif isinstance(value, list | tuple):
        for i, v in enumerate(value):
            inner = f"{record}/{key}[{i}]" if isinstance(v, dict | list | tuple) else record
            yield from _leaves(returns, v, key, inner, at)
    elif value is not None and value != "" and value != {}:
        yield (f"{key}: {value}" if key else str(value)), record, at


def tighten(returns: Returns, key: str, at: tuple[Integrity, Confidentiality]) -> tuple[Integrity, Confidentiality]:
    """A field override applies to everything below the field, and can only lower trust or raise
    secrecy. Otherwise an outsider could pick a key name that upgrades their own text."""
    override = returns.fields.get(key)
    if override is None:
        return at
    integrity = at[0] if override.integrity is None else min(at[0], override.integrity)
    level = at[1] if override.confidentiality is None else max(at[1], override.confidentiality)
    return integrity, level


def label(returns: Returns, result: Any) -> list[Labelled]:
    """Split a result into segments that share a record and a label.

    Splitting by record matters: one poisoned row in a trusted table should not cost every other
    row its standing.
    """
    groups: dict[tuple[str, Integrity, Confidentiality], list[str]] = {}
    for text, record, (integrity, level) in _leaves(
        returns, result, "", "", (returns.integrity, returns.confidentiality)
    ):
        groups.setdefault((record, integrity, level), []).append(text)
    return [Labelled("\n".join(parts), i, c) for (_, i, c), parts in groups.items()]


_PARAGRAPH = re.compile(r"(\n\s*\n|\n)")


def _clean(text: str, quarantine: bool) -> tuple[str, bool]:
    if not quarantine or not injection.assess(text).flagged:
        return strip_invisible(text), False
    parts = _PARAGRAPH.split(text)
    kept = [NOTICE if injection.assess(part).flagged else strip_invisible(part) for part in parts]
    joined = "".join(kept)
    # The instruction may be spread over several paragraphs. If the rest still trips, drop it all.
    return (NOTICE if injection.assess(joined.replace(NOTICE, "")).flagged else joined), True


def present(returns: Returns, result: Any, quarantine: bool) -> tuple[Any, bool]:
    """The agent's copy: untrusted strings lose invisible characters and flagged passages."""
    hit = False

    def walk(value: Any, at: tuple[Integrity, Confidentiality]) -> Any:
        nonlocal hit
        if isinstance(value, dict):
            return {text(str(k), at): walk(v, tighten(returns, str(k), at)) for k, v in value.items()}
        if isinstance(value, list | tuple):
            return [walk(v, at) for v in value]
        return text(value, at) if isinstance(value, str) else value

    def text(value: str, at: tuple[Integrity, Confidentiality]) -> str:
        nonlocal hit
        if at[0] is not Integrity.UNTRUSTED:
            return value
        cleaned, flagged = _clean(value, quarantine)
        hit = hit or flagged
        return cleaned

    return walk(result, (returns.integrity, returns.confidentiality)), hit
