"""Two deliberately different ways of reading text.

``strict`` is used to *grant* authority. It only merges spellings a tool would treat as the same
value, so a look-alike address can never borrow the trust of the real one.

``loose`` and ``views`` are used to *withhold* authority: they undo homoglyphs, invisible
characters and common encodings so that disguised attacker text or smuggled secrets are still
recognised.

Using the loose reading on the granting side would be a vulnerability: "bоb@corp.example" with a
Cyrillic "о" would match the user's "bob@corp.example" and be sent to someone else.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
import urllib.parse

_CONFUSABLES = str.maketrans(
    {
        # Cyrillic
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
        "ѕ": "s", "ԁ": "d", "һ": "h", "ո": "n", "м": "m", "т": "t", "к": "k", "в": "b", "н": "h",
        "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C",
        "Т": "T", "Х": "X", "І": "I", "Ѕ": "S",
        # Greek
        "α": "a", "ο": "o", "ρ": "p", "ν": "v", "υ": "u", "ι": "i", "κ": "k", "ε": "e", "τ": "t",
        "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
        "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X", "Υ": "Y",
        # Punctuation look-alikes
        "․": ".", "。": ".", "‐": "-", "‑": "-", "–": "-", "—": "-", "∕": "/", "⁄": "/", "ı": "i",
    }
)  # fmt: skip

_WS = re.compile(r"\s+")
_B64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2}[\s:]?){10,}")
# Applied after runs of white space are collapsed. With \s* here, a long run of spaces would be
# rescanned from every position.
_DEOBFUSCATE_AT = re.compile(r" ?[\[({<] ?(?:at|@) ?[\])}>] ?| (?:at|@) ", re.I)
_DEOBFUSCATE_DOT = re.compile(r" ?[\[({<] ?(?:dot|\.) ?[\])}>] ?| (?:dot|\.) ", re.I)

MAX_VIEW_INPUT = 200_000
#: How much decoded text to keep per input. The limit is on size, not on the number of decodings:
#: a count would let someone hide one message behind a row of harmless decoys.
MAX_DECODED = 1_000_000


def strict(text: str) -> str:
    """NFC only. Invisible characters are kept, so they make a value *not* match."""
    return unicodedata.normalize("NFC", text)


def is_invisible(ch: str) -> bool:
    """Zero-width, bidi-control, tag and other format characters."""
    if ch in "\n\r\t":
        return False
    return unicodedata.category(ch) in ("Cf", "Cc", "Co", "Cn") or ch in "\u115f\u1160\u3164\uffa0"


_ASCII_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class _Stripper(dict[int, int | None]):
    """A translation table filled in as characters turn up. Bounded, since input is hostile."""

    def __missing__(self, code: int) -> int | None:
        kept = None if is_invisible(chr(code)) else code
        if len(self) < 20_000:
            self[code] = kept
        return kept


_STRIP = _Stripper()


def strip_invisible(text: str) -> str:
    return _ASCII_CONTROL.sub("", text) if text.isascii() else text.translate(_STRIP)


def reveal_tags(text: str) -> str:
    """Decode Unicode tag characters (U+E0020..U+E007E), an invisible ASCII side alphabet."""
    if text.isascii():
        return ""
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


def undisguise(text: str) -> str:
    """Homoglyphs, compatibility forms and invisible characters removed. Case is kept."""
    return strip_invisible(unicodedata.normalize("NFKC", text)).translate(_CONFUSABLES)


def loose(text: str) -> str:
    return _WS.sub(" ", undisguise(text)).casefold()


def _refang(text: str) -> str:
    """ "eve [at] evil [dot] example", with or without the brackets, back to an address."""
    return _DEOBFUSCATE_DOT.sub(".", _DEOBFUSCATE_AT.sub("@", _WS.sub(" ", text)))


def _printable(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 6:
        return None
    good = sum(c.isprintable() or c in "\n\r\t" for c in text)
    return text if good / len(text) > 0.95 else None


def _unescape(text: str) -> str:
    """HTML entities. Python refuses to convert a number of more than 4,300 digits, and would raise."""
    return html.unescape(re.sub(r"&#\d{8,};?", "\ufffd", re.sub(r"&#0+(?=\d)", "&#", text)))


def _decode_once(text: str) -> list[str]:
    out: list[str] = []
    if not text.isascii() and (plain := undisguise(text)) != text:
        out.append(plain)  # or zero-width characters inside a base64 blob would hide it
    for match in _B64.finditer(text):
        token = match.group().rstrip("=").replace("-", "+").replace("_", "/")
        if len(token) % 4 == 1:
            token = token[:-1]
        try:
            decoded = _printable(base64.b64decode(token + "=" * (-len(token) % 4), validate=True))
        except (binascii.Error, ValueError):
            decoded = None
        if decoded:
            out.append(decoded)
    for match in _HEX.finditer(text):
        token = re.sub(r"[\s:]", "", match.group())
        decoded = _printable(bytes.fromhex(token[: len(token) // 2 * 2]))
        if decoded:
            out.append(decoded)
    if "%" in text:
        unquoted = urllib.parse.unquote_plus(text)
        if unquoted != text:
            out.append(unquoted)
    if "&" in text:
        unescaped = _unescape(text)
        if unescaped != text:
            out.append(unescaped)
    hidden = reveal_tags(text)
    if len(hidden) >= 6:
        out.append(hidden)
    return out


def decode_all(text: str, depth: int = 3) -> tuple[list[str], bool]:
    """The text plus everything it decodes to, case preserved, and whether that is all of it.

    Bounded in depth and size. A caller that must rule something out has to treat "not all of it" as
    text it could not read.
    """
    complete = len(text) <= MAX_VIEW_INPUT
    text = text[:MAX_VIEW_INPUT]
    seen, results, frontier, room = {text}, [text], [text], MAX_DECODED
    for level in range(depth + 1):
        found: list[str] = []
        for item in frontier:
            for decoded in _decode_once(item):
                if decoded in seen:
                    continue
                room -= len(decoded)
                if level == depth or room < 0:
                    return results + found, False
                seen.add(decoded)
                found.append(decoded)
        results += found
        frontier = found
    return results, complete


def decodings(text: str) -> list[str]:
    return decode_all(text)[0]


def windows(text: str, overlap: int = 2_000) -> list[str]:
    """Overlapping pieces of a text that is too long to decode in one go."""
    if len(text) <= MAX_VIEW_INPUT:
        return [text]
    return [text[i : i + MAX_VIEW_INPUT] for i in range(0, len(text) - overlap, MAX_VIEW_INPUT - overlap)]


def readings(text: str) -> list[str]:
    """Every decoding, as it is and with disguises removed, for recording who wrote a value first.

    Case is kept: folding it would turn "/Login" into another page and an IBAN into nothing. The
    undisguised form alone is not enough either. Removing the invisible character from "x\\u200b1999"
    gives "x1999", which no longer states the number that a reader of the original finds there.
    """
    out = []
    for window in windows(text):
        for item in decodings(window):
            plain = undisguise(item)
            out += [item] if plain == item else [item, plain]
            if (refanged := _refang(plain)) != plain:
                out.append(refanged)
    return out


def views(text: str) -> list[str]:
    """Every decoding, loosely normalised, plus refanged, rot13 and reversed readings."""
    return fold(decodings(text))


def fold(decoded: list[str]) -> list[str]:
    """``views`` for text that is already decoded. View *i* is decoding *i*, then come the extras."""
    folded = [loose(item) for item in decoded]
    base = folded[0]
    refanged = _refang(base)
    if refanged != base:
        folded.append(refanged)
    folded.append(codecs.encode(base, "rot13"))
    folded.append(base[::-1])
    return folded
