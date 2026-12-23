"""The decision function. Pure: the same policy and facts always give the same answer.

Everything the decision depends on is in ``facts``, which is stored with the decision. That makes
decisions explainable afterwards and lets an operator replay history against a draft policy.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from fnmatch import fnmatchcase
from typing import Any

from .labels import Confidentiality
from .policy import Guards, Outcome, Policy


class EvaluationError(Exception):
    """A condition could not be evaluated. The caller must refuse."""


@dataclass(frozen=True, slots=True)
class Finding:
    guard: str
    outcome: Outcome
    message: str
    param: str | None = None

    def facts(self) -> dict[str, Any]:
        return {
            "guard": self.guard,
            "outcome": self.outcome.label,
            "message": self.message,
            "param": self.param,
        }


@dataclass(frozen=True, slots=True)
class Decision:
    outcome: Outcome
    findings: tuple[Finding, ...]

    @property
    def reasons(self) -> list[str]:
        return [f.message for f in self.findings if f.outcome is self.outcome and f.outcome > Outcome.ALLOW]


_MISSING = object()


def _lookup(facts: dict[str, Any], path: str) -> Any:
    node: Any = facts
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return _MISSING
        node = node[part]
    return node


def _number(value: Any, path: str) -> Decimal:
    if isinstance(value, bool) or not isinstance(value, int | float | str):
        raise EvaluationError(f"{path} is not a number")
    try:
        return Decimal(str(value).replace(",", ""))
    except InvalidOperation as exc:
        raise EvaluationError(f"{path} is not a number") from exc


def _test(op: str, actual: Any, expected: Any, path: str) -> bool:
    if op == "exists":
        return (actual is not _MISSING and actual is not None) is bool(expected)
    if actual is _MISSING or actual is None:
        return False
    if op in ("gt", "gte", "lt", "lte"):
        a, b = _number(actual, path), _number(expected, path)
        return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[op]
    items = actual if isinstance(actual, list) else [actual]
    match op:
        case "eq":
            return bool(actual == expected)
        case "ne":
            return bool(actual != expected)
        case "in":
            return any(item in expected for item in items)
        case "not_in":
            return any(item not in expected for item in items)
        case "glob":
            return any(fnmatchcase(str(item), str(expected)) for item in items)
        case "not_glob":
            return any(not fnmatchcase(str(item), str(expected)) for item in items)
        case "contains":
            return expected in actual
    raise EvaluationError(f"unknown operator {op}")


_VERDICTS = {
    "tainted": "came from untrusted content ({origin}), not from the user or a system of record",
    "laundered": "was returned by {origin}, but this value first entered through {birth}",
    "weak": "came from {origin}, but this parameter needs the user to state it",
    "unexplained": "has no traceable origin, and this session has read untrusted content",
    "echoed": "was repeated by {origin}, but only after the agent had supplied it",
    "ambiguous": "appears in {origin} only as a bare number, which does not say it is this parameter",
    "malformed": "is not a clean {kind}",
}


def _provenance(facts: dict[str, Any], guards: Guards) -> list[Finding]:
    out = []
    exposed = facts["session"]["exposed"]
    for item in facts["provenance"]:
        verdict, name = item["verdict"], item["param"]
        shown = f"{name} = {item['value']!r}"
        if verdict == "attested":
            out.append(Finding("provenance", Outcome.ALLOW, f"{shown} is attested by {item['origin']}", name))
            continue
        # The agent's own word is no origin at all.
        unsourced = verdict in ("unexplained", "ambiguous", "echoed")
        if verdict == "unexplained" and not exposed:
            text = "has no traceable origin, though this session has read nothing untrusted"
            out.append(Finding("provenance", guards.unsourced, f"{shown} {text}", name))
            continue
        outcome: Outcome = (
            (guards.unexplained if exposed else guards.unsourced) if unsourced else getattr(guards, verdict)
        )
        birth = item["birth"]["origin"] if item.get("birth") else "an untrusted channel"
        template = _VERDICTS[verdict]
        if verdict == "laundered" and item["origin"] is None:
            template = "appears nowhere in this session, but first entered through {birth}"
        text = template.format(origin=item["origin"], birth=birth, kind=item["kind"])
        if item.get("disguised"):
            text += "; it was disguised in the source"
        if verdict in ("tainted", "laundered") and item.get("flagged"):
            outcome = max(outcome, guards.tainted_and_flagged)
            text += "; the source text also looks like an injection"
        out.append(Finding("provenance", outcome, f"{shown} {text}", name))
    return out


def _flow(facts: dict[str, Any], guards: Guards) -> list[Finding]:
    flow = facts.get("flow")
    if not flow:
        return []
    out = []
    where = f"destination cleared only for {flow['clearance']} data ({flow['zone']})"
    for leak in flow["leaks"]:
        if leak["kind"] == "referenced_object":
            text = f"sends {leak['sample']!r} by name, which may hold {leak['level']} data, to a {where}"
            out.append(Finding("flow", guards.reference, text))
            continue
        directed = flow["user_directed"] and leak["level"] != Confidentiality.SECRET.label
        outcome = guards.leak_user_directed if directed else guards.leak
        source = leak["origin"]
        if leak.get("elsewhere"):
            outcome, source = guards.leak_elsewhere, f"{source} in another session"
        text = f"payload carries {leak['level']} data ({leak['kind'].replace('_', ' ')} from {source}) to a {where}"
        out.append(Finding("flow", outcome, text))
    if flow["above_clearance"]:
        if flow["opaque"]:
            out.append(Finding("flow", guards.opaque, "payload contains an encoded blob that cannot be inspected"))
        held = f"session has read {facts['session']['watermark']} data"
        if flow["zone"] != "none" and not flow["user_directed"]:
            text = f"{held}, and the user did not name this destination; {where}"
            out.append(Finding("flow", guards.watermark_unnamed, text))
        if guards.watermark > Outcome.ALLOW:
            out.append(Finding("flow", guards.watermark, f"{held}; sending to a {where}"))
    for item in flow["embedded"]:
        out.append(
            Finding(
                "embedded",
                guards.embedded,
                f"outgoing text repeats {item['kind']} {item['value']!r} from {item['origin']}",
            )
        )
    return out


def _fetch(facts: dict[str, Any], guards: Guards) -> list[Finding]:
    fetch = facts.get("fetch")
    if not fetch or fetch["cleared"]:
        return []
    url = fetch["url"]
    if fetch["constructed"]:
        if fetch["above_clearance"]:
            return [
                Finding(
                    "fetch",
                    guards.constructed_url_with_secrets,
                    f"the agent built the URL {url!r} after reading {facts['session']['watermark']} data; "
                    "the URL itself could carry it out",
                )
            ]
        return [Finding("fetch", guards.constructed_url, f"the agent built the URL {url!r}; no source contains it")]
    if fetch["above_clearance"] and fetch["bits_total"] > guards.selection_budget_bits:
        return [
            Finding(
                "fetch",
                guards.selection_over_budget,
                f"choosing among {fetch['offered']} links from outsiders could have leaked "
                f"{fetch['bits_total']:.1f} bits "
                f"(budget {guards.selection_budget_bits:g})",
            )
        ]
    return []


def evaluate(policy: Policy, facts: dict[str, Any]) -> Decision:
    tool = facts["tool"]
    if tool not in policy.tools:
        return Decision(Outcome.DENY, (Finding("role", Outcome.DENY, f"{tool} is not in the policy"),))
    role = policy.roles.get(facts["role"])
    if role is None:
        return Decision(Outcome.DENY, (Finding("role", Outcome.DENY, f"unknown role {facts['role']!r}"),))

    permitted = role.check(tool)
    verb = {Outcome.ALLOW: "may use", Outcome.APPROVE: "needs approval for", Outcome.DENY: "may not use"}[permitted]
    findings = [Finding("role", permitted, f"role {facts['role']!r} {verb} {tool}")]
    if permitted is Outcome.DENY:
        return Decision(Outcome.DENY, tuple(findings))

    guards = policy.guards_for(tool)
    for name in facts.get("undescribed", ()):
        findings.append(Finding("gap", guards.undescribed, f"the policy does not say what {name!r} decides", name))
    findings += _provenance(facts, guards) + _flow(facts, guards) + _fetch(facts, guards)
    for rule in policy.rules:
        if any(fnmatchcase(tool, p) for p in rule.tools) and all(
            _test(op, _lookup(facts, path), expected, path)
            for path, tests in rule.when.items()
            for op, expected in tests.items()
        ):
            findings.append(Finding(f"rule:{rule.id}", rule.then, rule.reason))
    for budget in policy.budgets:
        projected = facts["budgets"].get(budget.id)
        if projected is not None and projected > budget.limit:
            findings.append(
                Finding(
                    f"budget:{budget.id}",
                    budget.then,
                    f"session total would be {projected:g}, limit {budget.limit:g}",
                )
            )
    return Decision(max(f.outcome for f in findings), tuple(findings))
