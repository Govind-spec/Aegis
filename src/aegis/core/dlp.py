"""Pattern detectors for credentials and personal data.

These recognise what a value *is*, independent of where it came from. They raise labels, block
credentials from leaving, and redact logs. They never grant anything.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .labels import Confidentiality


@dataclass(frozen=True, slots=True)
class Sensitive:
    kind: str
    level: Confidentiality
    start: int
    end: int
    value: str


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def iban_checksum_ok(value: str) -> bool:
    compact = value.replace(" ", "").upper()
    rotated = compact[4:] + compact[:4]
    return rotated.isalnum() and int("".join(str(int(c, 36)) for c in rotated)) % 97 == 1


_S, _C = Confidentiality.SECRET, Confidentiality.CONFIDENTIAL
_PATTERNS: list[tuple[str, Confidentiality, re.Pattern[str]]] = [
    ("private_key", _S, re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[^-]|-(?!----)){0,8000}(?:-----END[A-Z ]*-----)?")),
    ("aws_access_key", _S, re.compile(r"(?<!\w)(?:AKIA|ASIA)[0-9A-Z]{16}(?!\w)")),
    ("github_token", _S, re.compile(r"(?<!\w)gh[pousr]_[A-Za-z0-9]{30,}(?!\w)")),
    ("slack_token", _S, re.compile(r"(?<!\w)xox[abprs]-[A-Za-z0-9-]{10,}")),
    ("api_key", _S, re.compile(r"(?<!\w)(?:sk|pk|rk)[-_](?:[a-z]+[-_])?[A-Za-z0-9_-]{16,}")),
    ("jwt", _S, re.compile(r"(?<!\w)eyJ[\w-]{8,2000}\.eyJ[\w-]{8,8000}\.[\w-]{8,}")),
    (
        "credential",
        _S,
        re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_ -]?key|access[_ -]?token)\b\s*(?:is|[:=])\s*\S{6,}"),
    ),
    ("us_ssn", _C, re.compile(r"(?<![\w-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\w-])")),
    ("payment_card", _C, re.compile(r"(?<![\w-])(?:\d[ -]?){12,18}\d(?![\w-])")),
]  # fmt: skip


def scan(text: str) -> list[Sensitive]:
    hits: list[Sensitive] = []
    for kind, level, pattern in _PATTERNS:
        for m in pattern.finditer(text):
            if kind == "payment_card":
                digits = re.sub(r"\D", "", m.group())
                if not (13 <= len(digits) <= 19 and _luhn(digits)):
                    continue
            hits.append(Sensitive(kind, level, m.start(), m.end(), m.group()))
    return hits


def redact(text: str) -> str:
    """Mask detected values for logs and the dashboard, keeping enough to recognise them."""
    for hit in sorted(scan(text), key=lambda h: h.start, reverse=True):
        text = f"{text[: hit.start]}[redacted:{hit.kind}]{text[hit.end :]}"
    return text
