"""Content fingerprints for recognising copied text.

Text is reduced to 5-word shingles and winnowed (Schleimer et al., 2003): keep the smallest hash in
every window of 4. Any shared run of 8 or more words is guaranteed to share a fingerprint, at about
40% of the storage of keeping every shingle.
"""

from __future__ import annotations

import hashlib
import re

from . import dlp
from .normalize import loose

K, WINDOW = 5, 4
# Runs are taken whole and looked into afterwards, and repeats are possessive ("++"). Otherwise a long
# run with no match would be rescanned from every position, which is quadratic in hostile input.
_RUN = re.compile(r"[\w@.+-]+")
_DATE = re.compile(r"^(?:\d{4}-\d{2}-\d{2}|\d{1,2}[:.]\d{2}|\d{4}|\d{1,2}[/.]\d{1,2}[/.]\d{2,4})$")
_THOUSANDS = re.compile(r"(?<![\d,])\d{1,3}+(?:,\d{3})++(?![\d,]*\d)")
_TOKEN = re.compile(r"[\w@.+'/-]+")
_DIGIT = re.compile(r"\d")


def _hash(words: list[str]) -> int:
    return int.from_bytes(hashlib.blake2b(" ".join(words).encode(), digest_size=8).digest(), "big")


def shingles(folded: str) -> list[int]:
    words = [w for run in _RUN.findall(folded) if (w := run.rstrip("@.+-"))]
    if len(words) < K:
        return []
    return [_hash(words[i : i + K]) for i in range(len(words) - K + 1)]


def winnow(hashes: list[int]) -> set[int]:
    if len(hashes) <= WINDOW:
        return {min(hashes)} if hashes else set()
    return {min(hashes[i : i + WINDOW]) for i in range(len(hashes) - WINDOW + 1)}


def fingerprints(text: str) -> set[int]:
    return winnow(shingles(loose(text)))


def squash(folded: str) -> str:
    return re.sub(r"[^a-z0-9]", "", folded)


def rare_tokens(text: str) -> set[str]:
    """Distinctive values: account numbers, salaries, keys. Dates and short numbers are too common."""
    out = set()
    # Join "214,500" into one number, but keep the cells of "CFO,214500" apart.
    folded = _THOUSANDS.sub(lambda m: m.group().replace(",", ""), loose(text))
    for token in _TOKEN.findall(folded):
        if not _DIGIT.search(token):
            continue
        core = token.strip(".'/-+")
        if _DATE.match(core):
            continue
        compact = squash(core)
        if len(compact) >= 5:
            out.add(compact)
    out.update(squash(loose(hit.value)) for hit in dlp.scan(text))
    return out
