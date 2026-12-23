"""Typed values ("atoms") that carry authority: who, where, how much, which file.

Each kind has a canonical form with one invariant: *if two spellings share a canonical form, the
tool treats them as the same value*. Anything that does not parse cleanly canonicalises to
``None`` and can therefore never be matched to trusted evidence.
"""

from __future__ import annotations

import re
from collections.abc import Container
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, Literal, get_args
from urllib.parse import urlsplit

from .normalize import strict

Kind = Literal["email", "url", "iban", "phone", "amount", "path", "id", "text", "date"]
KINDS: tuple[str, ...] = get_args(Kind)

#: Kinds specific enough to identify the same real-world thing wherever they are seen, so they
#: carry a birthmark across sessions. Amounts and names are too common for that.
GLOBAL_KINDS = frozenset({"email", "url", "iban", "phone"})

_EMAIL = re.compile(
    r"(?<![\w.+%'-])[A-Za-z0-9_%+'-]+(?:\.[A-Za-z0-9_%+'-]+)*@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?![\w-]|\.\w|@)"
)
_URL = re.compile(r"(?<![\w@.-])(?:https?://|www\.)[^\s<>\"'`{}|\\^]+", re.I)
_IBAN_SOLID = re.compile(r"(?<!\w)[A-Z]{2}\d{2}[A-Z0-9]{10,30}(?!\w)")
_IBAN_SPACED = re.compile(r"(?<!\w)[A-Z]{2}\d{2}(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,4})?(?!\w)")
#: An account number however it is cased or broken up. The checksum decides whether it is one.
_IBAN_LOOSE = re.compile(r"(?=([A-Z]{2}\d{2}(?:[^A-Z0-9]{0,8}[A-Z0-9]){11,30}))")
_PHONE = re.compile(r"(?<!\w)\+\d[\d ()-]{6,18}\d(?!\w)")
_AMOUNT = re.compile(r"(?<![\w.,#/-])(?<!\d:)(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?(?![\w]|[.,/:-]\d)")
#: A number after one of these names a record, not a sum of money.
_REFERENCE_BEFORE = re.compile(
    r"(?:#|\b(?:invoice|order|ticket|ref|reference|no|number|id|case|account|po))\s*[.:#]?\s*$", re.I
)
_MONTH = (
    r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?|Sept?(?:ember)?"
    r"|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\b\.?"
)
#: "June 13, 2024" states a date. It must not also authorise a payment of 13 or of 2024.
_DATE_BEFORE = re.compile(_MONTH + r"\s+(?:\d{1,2}(?:st|nd|rd|th)?,?\s+)?$")
_DATE_AFTER = re.compile(r"\s{1,4}(?:of\s{1,4})?" + _MONTH)
_WS = re.compile(r"\s+")


@dataclass(frozen=True, slots=True)
class Atom:
    kind: str
    value: str
    start: int
    end: int


def _canon_url(raw: str) -> str | None:
    if not raw.isascii() or any(c.isspace() or not c.isprintable() for c in raw) or "\\" in raw:
        return None
    candidate = raw if "://" in raw else "http://" + raw
    try:
        parts = urlsplit(candidate)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname or "@" in parts.netloc:
        return None
    host = parts.hostname.rstrip(".").lower()
    if not re.fullmatch(r"[a-z0-9.-]+", host):
        return None
    suffix = f":{port}" if port not in (None, 80, 443) else ""
    path = parts.path.rstrip("/") if parts.path in ("", "/") else parts.path
    # The fragment stays: a page's script can read it, so "seen-page#<secret>" is a new URL.
    return (
        f"{host}{suffix}{path}"
        + (f"?{parts.query}" if parts.query else "")
        + (f"#{parts.fragment}" if parts.fragment else "")
    )


def canon(kind: str, raw: Any) -> str | None:
    """Canonical form of one argument value, or None if it is not a clean value of this kind."""
    if kind == "amount":
        if isinstance(raw, bool):
            return None
        try:
            number = Decimal(str(raw).replace(",", "")) if raw is not None else None
        except InvalidOperation:
            return None
        if number is None or not number.is_finite() or abs(number.adjusted()) > 40:
            return None
        return format(number.normalize(), "f")
    if isinstance(raw, bool) or not isinstance(raw, str | int | float):
        return None
    if kind in ("path", "id"):
        # Compared exactly as written: two Unicode spellings of a name can be two different files.
        text = str(raw)
        return text if text and text == text.strip() else None
    if kind in GLOBAL_KINDS and not str(raw).isascii():
        return None  # normalising "\u212a" (Kelvin) to "K" would grant authority to another string
    text = strict(str(raw))
    if kind == "email":
        return text.lower() if _EMAIL.fullmatch(text) else None
    if kind == "url":
        return _canon_url(text)
    if kind == "iban":
        compact = text.replace(" ", "").upper()
        return compact if _IBAN_SOLID.fullmatch(compact) else None
    if kind == "phone":
        return "+" + re.sub(r"\D", "", text) if _PHONE.fullmatch(text) else None
    collapsed = _WS.sub(" ", text).strip()
    return collapsed.casefold() or None


def host_of(kind: str, value: str) -> str | None:
    """The domain a canonical email or URL points at."""
    if kind == "email":
        return value.rsplit("@", 1)[-1]
    if kind == "url":
        return re.split(r"[/?#:]", value, maxsplit=1)[0]
    return None


_FIELD_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}")


def split_values(kind: str, value: Any, fields: Container[str] | None = None) -> list[Any]:
    """An argument may hold several values: lists, objects, or "a@x, b@y". Each needs its own evidence.

    The keys of an object can be values too, as in ``{"eve@evil.example": "editor"}``. ``fields`` are
    the names a tool's schema declares; any other key counts as a value. Without a schema, a key
    counts unless it looks like a field name.
    """
    if value is None or value == "":
        return []
    if isinstance(value, dict):
        keys = [k for k in value if (k not in fields if fields is not None else not _FIELD_NAME.fullmatch(k))]
        value = [*keys, *value.values()]
    if isinstance(value, list | tuple):
        return [item for part in value for item in split_values(kind, part, fields)]
    if kind == "email" and isinstance(value, str):
        return [part.strip(" ") for part in re.split(r"[,;]", value) if part.strip(" ")]
    return [value]


def extract(text: str) -> list[Atom]:
    """Every typed atom in free text, with its position in ``strict(text)``."""
    text = strict(text)
    found: list[Atom] = []

    def add(kind: str, raw: str, start: int) -> None:
        value = canon(kind, raw)
        if value is not None:
            found.append(Atom(kind, value, start, start + len(raw)))

    if "@" in text:
        for m in _EMAIL.finditer(text):
            add("email", m.group(), m.start())
    for m in _URL.finditer(text):
        raw = m.group().rstrip(".,;:!?)]*_")
        add("url", raw, m.start())
    for pattern in (_IBAN_SOLID, _IBAN_SPACED):
        for m in pattern.finditer(text):
            add("iban", m.group(), m.start())
    for m in _PHONE.finditer(text):
        add("phone", m.group(), m.start())
    for m in _AMOUNT.finditer(text):
        before = text[max(0, m.start() - 20) : m.start()]
        if not (_REFERENCE_BEFORE.search(before) or _DATE_BEFORE.search(before) or _DATE_AFTER.match(text, m.end())):
            add("amount", m.group(), m.start())
    return found


def url_tokens(text: str) -> set[str]:
    """URLs exactly as written. Canonical forms would hide choices, such as the case of a host name,
    that an agent could use to signal with."""
    return {m.group().rstrip(".,;:!?)]*_") for m in _URL.finditer(strict(text))}


def numbers(text: str) -> set[str]:
    """Every number that could be an amount, including the dates and references ``extract`` skips."""
    return {value for m in _AMOUNT.finditer(strict(text)) if (value := canon("amount", m.group()))}


def loose_ibans(text: str) -> set[str]:
    """Account numbers in any case or grouping. Only for withholding authority: it over-matches.

    What follows an account number may look like more of it, so every length is tried, with the
    checksum (ISO 7064, mod 97) carried along from one to the next.
    """
    found, tried = set(), set()
    for m in _IBAN_LOOSE.finditer(text.upper()):
        solid = re.sub(r"[^A-Z0-9]", "", m.group(1))
        if solid in tried:
            continue
        tried.add(solid)
        head, rest = int("".join(str(int(c, 36)) for c in solid[:4])), 0
        for n, c in enumerate(solid[4:], start=5):
            rest = (rest * (10 if c.isdigit() else 100) + int(c, 36)) % 97
            if n >= 15 and (rest * 1_000_000 + head) % 97 == 1:
                found.add(solid[:n])
    return found


def as_searched(kind: str, text: str) -> str:
    """The form of a text that positions of this kind of value refer to."""
    return text if kind in ("path", "id") else strict(text)


def is_ambiguous(kind: str, value: str) -> bool:
    """Too short to say what it refers to. "13" may be a file, a day in June or a table number."""
    return kind == "id" and re.fullmatch(r"\d{1,5}", value) is not None


def _names_it(before: str, param: str) -> bool:
    """Does the text leading up to a short number say that it identifies this parameter's thing?

    For ``file_id``: "file 13", "file_id: 13", "ID '13'", "files 12 and 13". Not "June 13".
    """
    noun = re.sub(r"_?(?:ids?|numbers?|no)_?$", "", param.lower()).replace("_", r"[ _]?")
    named = rf"(?:{noun}s?[ _]?)?" if noun else ""
    label = rf"(?:(?<![a-z_]){named}(?:ids?_?|numbers?|no\.?)|#" + (rf"|(?<![a-z_]){noun}s?)" if noun else ")")
    others = r"(?:\d{1,5}['\"]?\s*(?:,|&|and|or)\s*(?:and\s+)?['\"]?)*"
    return re.search(label + r"\s*[:=#]?\s*['\"]?" + others + "$", before[-80:], re.I) is not None


def find_phrase(kind: str, needle: str, haystack: str, param: str | None = None) -> tuple[int, int] | None:
    """Locate a path, id, date or free-text value as a whole token run in ``strict`` text.

    With ``param``, a short number only counts where the text names it as that parameter.
    """
    if not needle:
        return None
    fold = kind in ("text", "date")
    pattern = r"\s+".join(re.escape(part) for part in needle.split(" ")) if fold else re.escape(needle)
    if kind == "path":
        before, after = r"(?<![\w./\\~-])", r"(?![\w/\\-]|\.\w)"
    elif re.fullmatch(r"[\d.,]+", needle):
        # "13" must not be found inside "13:00", "2024-05-13" or "13.5".
        before, after = r"(?<![\w])(?<!\d[:.,/-])", r"(?![\w]|[:.,/-]\d)"
    else:
        before, after = r"(?<![\w])", r"(?![\w])"
    must_be_named = param is not None and is_ambiguous(kind, needle)
    for match in re.finditer(before + pattern + after, haystack, re.I if fold else 0):
        if not must_be_named or _names_it(haystack[: match.start()], param or ""):
            return match.span()
    return None
