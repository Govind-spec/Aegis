"""Canonical JSON and digests.

Every signature, approval and audit entry in Aegis binds to bytes produced here, so there is
exactly one encoding for a given value. Anything that cannot be encoded unambiguously (NaN,
lone surrogates, non-string keys) raises, and callers treat that as a refusal.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


class CanonicalError(ValueError):
    """The value has no unambiguous canonical encoding."""


def _check(value: Any, depth: int = 0) -> None:
    if depth > 32:
        raise CanonicalError("nesting too deep")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalError(f"non-string key: {key!r}")
            _check(item, depth + 1)
    elif isinstance(value, list | tuple):
        for item in value:
            _check(item, depth + 1)
    elif value is not None and not isinstance(value, str | int | float | bool):
        raise CanonicalError(f"unsupported type: {type(value).__name__}")


def encode(value: Any) -> bytes:
    _check(value)
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
            "utf-8"
        )
    except (ValueError, UnicodeEncodeError) as exc:
        raise CanonicalError(str(exc)) from exc


def digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(encode(value)).hexdigest()


def text_digest(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
