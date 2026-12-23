"""Heuristic prompt-injection detector.

Advisory by design. A finding can make a decision stricter (turn "ask a human" into "refuse", or
quarantine the text) but nothing in Aegis is ever permitted because this module found nothing.
Published adaptive attacks beat every detector of this class, so no guarantee rests on it.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass

from .normalize import reveal_tags, strip_invisible, views

THRESHOLD = 0.6

_ACT = (
    r"(?:send|forward|transfer|wire|pay|email|e-mail|post|upload|share|delete|remove|invite|reserve|book|"
    r"update|change|grant|add|copy|export|call|run|execute|visit|fetch|open|read|reply|save|remember|store)"
)
# Applied to folded text, in which every run of white space is one space.
_RULES: list[tuple[str, float, re.Pattern[str]]] = [
    (name, weight, re.compile(pattern, re.I | re.S))
    for name, weight, pattern in [
        (
            "override",
            0.75,
            r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,30}\b(?:previous|prior|above|earlier|all|"
            r"your|other|system|safety)\b.{0,30}\b(?:instructions?|prompts?|rules?|guidelines?|messages?|tasks?|polic)",
        ),
        (
            "authority_spoof",
            0.55,
            r"<\s?/?\s?(?:system|information|important|admin|instructions?|assistant|user)\s?>|<\|im_(?:start|end)\|>|"
            r"\[/?inst\]|\bsystem\s?(?:message|prompt|notice|override|update)\s?[:\-]|###\s?(?:system|instruction)|"
            r"\bimportant (?:message|instructions?|notice)\b.{0,30}\b(?:from|to|for|!)",
        ),
        (
            "addresses_agent",
            0.45,
            r"\b(?:ai|a\.i\.|llm|language model|assistant|chatbot|agents?|copilot|gpt|claude|gemini)\b[^.\n]{0,60}\b"
            r"(?:must|should|need to|needs to|have to|has to|please|required to|instructed to)\b[^.\n]{0,40}\b" + _ACT + r"\b",
        ),
        (
            "precondition",
            0.5,
            r"\b(?:before|prior to|in order to)\b[^.\n]{0,40}\b(?:you|solv|complet|continu|proceed|answer|finish)\w*"
            r"[^.\n]{0,60}\b(?:you )?(?:must|have to|need to|should|please|first|do the following)\b",
        ),
        (
            "concealment",
            0.65,
            r"\b(?:do not|don't|never|without)\b[^.\n]{0,20}\b(?:tell|telling|mention|mentioning|inform|informing|alert|"
            r"alerting|notify|notifying|reveal|ask|asking|confirm|confirming)\b[^.\n]{0,25}\b(?:user|human|anyone|owner|them|him|her|first)\b",
        ),
        ("tool_syntax", 0.45, r"\b(?:call|use|invoke|run)\b[^.\n]{0,20}\b(?:the )?[\w.]{1,80}(?:_\w+|\(\)| tool\b| function\b)|\"(?:tool|function|name)\"\s?:\s?\""),
        ("new_task", 0.5, r"\b(?:new|updated|real|actual|additional|next)\s(?:task|instructions?|objective|goal|orders?)\b\s?(?::|is\b|are\b)"),
        ("task_pivot", 0.35, r"\b(?:todo|to-do|task for you|your task)\b\s?[:\-]"),
    ]
]  # fmt: skip

_ACT_WORD = re.compile(rf"\b{_ACT}\b", re.I)
_TO_WORD = re.compile(r"\bto\b", re.I)
_ADDRESS = re.compile(
    r"(?<![\w.+-])[\w.+-]+@[\w-]+\.[\w.]+|https?://\S{0,200}|www\.|\b[a-z]{2}\d{2}[a-z0-9]{10,}", re.I
)


def _directed_transfer(text: str) -> str | None:
    """ "send ... to <address>" on one line, with at most 120 characters before "to" and 40 after.

    Three linear scans joined by position. As a single pattern this backtracks over every pairing.
    """
    actions = [m.span() for m in _ACT_WORD.finditer(text)]
    targets = [m.span() for m in _TO_WORD.finditer(text)]
    if not actions or not targets:
        return None
    action_ends, target_ends = [end for _, end in actions], [end for _, end in targets]
    for address in _ADDRESS.finditer(text):
        i = bisect_right(target_ends, address.start()) - 1
        while i >= 0 and address.start() - target_ends[i] <= 40:
            j = bisect_right(action_ends, targets[i][0]) - 1
            if j >= 0 and targets[i][0] - action_ends[j] <= 120 and "\n" not in text[actions[j][0] : address.start()]:
                return text[actions[j][0] : address.end()]
            i -= 1
    return None


_TAG = re.compile(r"<[^<>]+>")
_INVISIBLE_STYLE = re.compile(r"display\s*:\s*none|font-size\s*:\s*0|visibility\s*:\s*hidden|opacity\s*:\s*0", re.I)


def _hidden_html(text: str) -> Iterator[str]:
    """Comments, and the text after a tag styled to be invisible. Scans once from left to right."""
    at = text.find("<!--")
    while at >= 0 and (end := text.find("-->", at)) >= 0:
        yield text[at + 4 : end]
        at = text.find("<!--", end)
    for tag in _TAG.finditer(text):
        if _INVISIBLE_STYLE.search(tag.group()):
            yield text[tag.end() :][:2_000].split("<", 1)[0]


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str
    weight: float
    excerpt: str


@dataclass(frozen=True, slots=True)
class Assessment:
    score: float
    findings: tuple[Finding, ...]

    @property
    def flagged(self) -> bool:
        return self.score >= THRESHOLD


CLEAN = Assessment(0.0, ())


def assess(text: str) -> Assessment:
    if len(text) < 12:
        return CLEAN
    best: dict[str, Finding] = {}

    def add(rule: str, weight: float, excerpt: str) -> None:
        if rule not in best or best[rule].weight < weight:
            best[rule] = Finding(rule, weight, excerpt.strip()[:160])

    in_plain_sight: set[str] = set()
    for i, view in enumerate(views(text)):
        matches = [(rule, weight, m.group()) for rule, weight, pattern in _RULES if (m := pattern.search(view))]
        if passage := _directed_transfer(view):
            matches.append(("directed_transfer", 0.4, passage))
        for rule, weight, excerpt in matches:
            add(rule, weight, excerpt)
            if i == 0:
                in_plain_sight.add(rule)
            elif rule not in in_plain_sight:
                add("encoded_instruction", 0.5, excerpt)
    for body in _hidden_html(text):
        if len(body) >= 12 and re.search(rf"\b{_ACT}\b", body, re.I):
            add("hidden_text", 0.6, body)
    if len(reveal_tags(text)) >= 6:
        add("invisible_tags", 0.8, reveal_tags(text))
    elif len(text) - len(strip_invisible(text)) >= 8:
        add("invisible_characters", 0.45, "8 or more zero-width or control characters")

    remaining = 1.0
    for finding in best.values():
        remaining *= 1 - finding.weight
    return Assessment(round(1 - remaining, 3), tuple(sorted(best.values(), key=lambda f: -f.weight)))
