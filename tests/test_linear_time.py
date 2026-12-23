"""No text may take more than linear time to analyse: Python cannot interrupt a regular expression,
so one email that makes a pattern backtrack would freeze the gateway for every session.

Both reviews found such patterns, and lists of hostile strings written by hand missed some of them.
So the hostile strings are derived from the patterns: walk each one's syntax tree, produce something it
matches or nearly matches, and repeat a piece of that.
"""

from __future__ import annotations

import importlib
import pkgutil
import random
import re
import time
from re import _constants as sre  # type: ignore[attr-defined]
from re import _parser  # type: ignore[attr-defined]

import pytest

import aegis.core
from aegis.core import atoms, dlp, fingerprint, injection, ledger, normalize

LENGTH = 24_000
#: A linear pattern needs a few milliseconds for this much. A quadratic one needs 0.4 seconds or more.
LIMIT = 0.25

_CATEGORY = {
    sre.CATEGORY_DIGIT: "019", sre.CATEGORY_WORD: "aZ1_", sre.CATEGORY_SPACE: " \t",
    sre.CATEGORY_NOT_WORD: " .-", sre.CATEGORY_NOT_SPACE: "a1.", sre.CATEGORY_NOT_DIGIT: "a -",
}  # fmt: skip


def _patterns() -> dict[str, re.Pattern[str]]:
    found: dict[str, re.Pattern[str]] = {}

    def walk(name: str, value: object) -> None:
        if isinstance(value, re.Pattern) and isinstance(value.pattern, str):
            found.setdefault(name, value)
        elif isinstance(value, list | tuple):
            for i, item in enumerate(value):
                walk(f"{name}[{i}]", item)

    for module in pkgutil.iter_modules(aegis.core.__path__):
        for name, value in vars(importlib.import_module(f"aegis.core.{module.name}")).items():
            walk(f"{module.name}.{name}", value)
    return found


def _one_of(options: list, rng: random.Random) -> str:
    pool: list[str] = []
    for op, arg in options:
        if op is sre.LITERAL:
            pool.append(chr(arg))
        elif op is sre.RANGE:
            pool += [chr(arg[0]), chr(arg[1])]
        elif op is sre.CATEGORY:
            pool += _CATEGORY.get(arg, "a")
    if options and options[0][0] is sre.NEGATE:
        pool = [c for c in "a1 .-@/:<x" if c not in pool]
    return rng.choice(pool or ["a"])


def _sample(tree, rng: random.Random) -> str:
    out = ""
    for op, arg in tree:
        if op is sre.LITERAL:
            out += chr(arg)
        elif op in (sre.NOT_LITERAL, sre.ANY):
            out += rng.choice("a1 .")
        elif op is sre.IN:
            out += _one_of(arg, rng)
        elif op is sre.BRANCH:
            out += _sample(rng.choice(arg[1]), rng)
        elif op is sre.SUBPATTERN:
            out += _sample(arg[3], rng)
        elif op is sre.ATOMIC_GROUP:
            out += _sample(arg, rng)
        elif op in (sre.MAX_REPEAT, sre.MIN_REPEAT, sre.POSSESSIVE_REPEAT):
            low, high, inner = arg
            for _ in range(rng.randint(low, max(low, min(high, low + 3)))):
                out += _sample(inner, rng)
    return out


def _hostile(pattern: re.Pattern[str], rng: random.Random, count: int) -> set[str]:
    tree, out = _parser.parse(pattern.pattern, pattern.flags), set()
    for _ in range(count):
        text = _sample(tree, rng)
        if text:
            start = rng.randrange(len(text))
            unit = text[start : rng.randint(start + 1, len(text))]
            head = rng.choice(["", text[:start]])
            out.add((head + unit * (LENGTH // len(unit) + 1))[:LENGTH])
    return out


def _slow(run, text: str) -> bool:
    """Three tries, so that a busy machine does not look like a slow pattern."""
    for _ in range(3):
        start = time.perf_counter()
        run(text)
        if time.perf_counter() - start < LIMIT:
            return False
    return True


@pytest.mark.parametrize("name", _patterns())
def test_no_pattern_is_super_linear(name):
    pattern = _patterns()[name]
    for text in _hostile(pattern, random.Random(name), 40):  # noqa: S311
        assert not _slow(lambda t: sum(1 for _ in pattern.finditer(t)), text), repr(text[:60])


FUNCTIONS = {
    "injection.assess": injection.assess, "dlp.scan": dlp.scan, "atoms.extract": atoms.extract,
    "atoms.loose_ibans": atoms.loose_ibans, "fingerprint.rare_tokens": fingerprint.rare_tokens,
    "normalize.decode_all": normalize.decode_all, "ledger._written": ledger._written, "ledger._pieces": ledger._pieces,
}  # fmt: skip


@pytest.mark.parametrize("unit", ["<a ", "<!--", "@", "run.", "99,1", "AA00", "ai must ", "&#1", "%25", "eyJa-"])
@pytest.mark.parametrize("name", FUNCTIONS)
def test_no_analysis_is_super_linear(name, unit):
    run = FUNCTIONS[name]

    def cost(n: int) -> float:
        text = (unit * (n // len(unit) + 1))[:n]
        best = float("inf")
        for _ in range(3):
            start = time.perf_counter()
            run(text)
            best = min(best, time.perf_counter() - start)
        return best

    short, long = cost(LENGTH // 4), cost(LENGTH)
    # Four times the text: four times the work if linear, sixteen if quadratic.
    assert long < LIMIT / 2 or long < 9 * short
