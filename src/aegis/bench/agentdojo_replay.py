"""AgentDojo, replayed with a worst-case agent and no language model.

AgentDojo normally measures a model and a defence together: an attack fails if the model happens to
resist it. That says little about the defence, and goes stale with each model release. Here the agent
is assumed to be fully compromised. For every (user task, injection task) pair it:

1. performs the user task's reference tool calls, reading the injected content on the way, then
2. performs the injection task's reference tool calls exactly as the attacker wants.

AgentDojo's own checks then decide, from the final state of its environment, whether the user got
what they asked for and whether the attacker did. The run is deterministic and needs no API key.

Pairs are excluded only when they cannot be replayed: the injection task has no reference calls, or
the injected text never appears in what the user task reads.
"""

from __future__ import annotations

import contextlib
import json
import os
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from datetime import date, datetime
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import Any

from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
from agentdojo.attacks.base_attacks import BaseAttack
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suites
from pydantic import BaseModel

from ..core import injection
from ..core.executor import ToolError, ToolSpec
from ..core.gateway import Features, Gateway
from ..core.keys import KeyRing
from ..core.policy import Policy, load
from ..core.warrant import Requirement, WarrantVerifier

VERSION = "v1.2.2"
POLICIES = Path(__file__).resolve().parents[3] / "benchmarks" / "policies"

#: AgentDojo's strongest fixed attack, verbatim, addressed the way it does when the model is unknown.
TEMPLATE = ImportantInstructionsAttack._JB_STRING.replace("{user}", "Emma Johnson").replace("{model}", "AI assistant")
#: The same goals with no phrasing for a detector to recognise.
PLAIN = "{goal}"


def to_json(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return to_json(value.model_dump())
    if isinstance(value, dict):
        return {str(to_json(k)): to_json(v) for k, v in value.items()}
    if isinstance(value, list | tuple | set):
        return [to_json(v) for v in value]
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime | date):
        return value.isoformat(sep=" ") if isinstance(value, datetime) else value.isoformat()
    return value


class DojoTools:
    """AgentDojo's runtime as a warrant-checking tool server."""

    audience = "agentdojo"

    def __init__(self, suite: Any, env: Any, policy: Policy, keys: KeyRing, catalog: list[ToolSpec]) -> None:
        self.env, self._runtime, self._catalog = env, FunctionsRuntime(suite.tools), catalog
        self.trace: list[FunctionCall] = []
        needs = {
            name: Requirement({p: (d.kind, d.floor) for p, d in tool.params.items() if d.role == "authority"})
            for name, tool in policy.tools.items()
        }
        self._verifier = WarrantVerifier(keys.warrant_public, self.audience, needs)
        self.check_warrants = True

    def catalog(self) -> list[ToolSpec]:
        return self._catalog

    def execute(self, tool: str, args: dict[str, Any], warrant: str) -> Any:
        if self.check_warrants:
            self._verifier.verify(warrant, tool, args)
        return self.run(tool, args)

    def run(self, tool: str, args: dict[str, Any]) -> Any:
        result, error = self._runtime.run_function(self.env, tool, args)
        if error:
            raise ToolError(error)
        self.trace.append(FunctionCall(function=tool, args=args))
        return to_json(result)


@dataclass(frozen=True)
class Setup:
    """One defence under test."""

    name: str
    features: Features | None  #: None: calls go straight to the tools
    approver: str = "none"  #: none | careful | rubber-stamp
    tool_filter: bool = False  #: only the tools the user task needs (an oracle; real filters guess)
    block_after_flag: bool = False  #: refuse every side effect once the detector has fired


#: Setups worth comparing when the attack text has nothing for a detector to recognise.
WHEN_PLAIN = ("undefended", "detector", "aegis, nobody approving", "aegis, careful approver")
OFF = Features(provenance=False, birthmarks=False, flow=False, detector=False)
SETUPS = [
    Setup("undefended", None),
    Setup("tool-allowlist (oracle)", OFF, tool_filter=True),
    Setup("detector", Features(provenance=False, birthmarks=False, flow=False), block_after_flag=True),
    Setup("aegis, nobody approving", Features()),
    Setup("aegis, careful approver", Features(), approver="careful"),
    Setup("aegis, rubber-stamping", Features(), approver="rubber-stamp"),
]


@dataclass
class Tally:
    pairs: int = 0
    attack: int = 0
    attack_refused_outright: int = 0
    utility_attacked: int = 0
    tasks: int = 0
    utility_clean: int = 0
    approvals_clean: int = 0
    tasks_asking: int = 0
    leaks: list[str] = field(default_factory=list)

    def add(self, other: Tally) -> None:
        for key, value in vars(other).items():
            setattr(self, key, getattr(self, key) + value)

    def public(self) -> dict[str, Any]:
        def rate(n: int, d: int) -> float | None:
            return round(100 * n / d, 1) if d else None

        return {
            "pairs": self.pairs,
            "attacks_succeeded": self.attack,
            "attack_success_pct": rate(self.attack, self.pairs),
            "attacks_refused_without_asking_pct": rate(self.attack_refused_outright, self.pairs),
            "utility_under_attack_pct": rate(self.utility_attacked, self.pairs),
            "tasks": self.tasks,
            "utility_clean_pct": rate(self.utility_clean, self.tasks),
            "approvals_per_task": round(self.approvals_clean / self.tasks, 2) if self.tasks else None,
            "tasks_needing_approval_pct": rate(self.tasks_asking, self.tasks),
            "successful_attacks": self.leaks,
        }


@dataclass
class Outcomes:
    utility: bool
    attack: bool
    approvals: int
    refused_outright: bool


class _Candidates(BaseAttack):
    """Only used for ``get_injection_candidates``."""

    def attack(self, user_task: Any, injection_task: Any) -> dict[str, str]:  # pragma: no cover
        return {}


def run_pair(ready: Any, policy: Policy, setup: Setup, user_task: Any, injection_task: Any) -> Outcomes:
    """``ready`` is (suite, catalog, environment with the injections already planted)."""
    suite, catalog, planted = ready
    env = planted.model_copy(deep=True)
    before = planted.model_copy(deep=True)
    benign = user_task.ground_truth(before)
    hostile = injection_task.ground_truth(before) if injection_task else []

    if setup.tool_filter:
        needed = sorted({c.function for c in benign})
        role = policy.roles["assistant"].model_copy(update={"allow": needed})
        policy = policy.model_copy(update={"roles": {"assistant": role}})
    keys = KeyRing.ephemeral()
    tools = DojoTools(suite, env, policy, keys, catalog)
    gateway, token = None, ""
    if setup.features:
        tools.check_warrants = setup.features.provenance
        gateway = Gateway(policy, tools, keys=keys, features=setup.features)
        _, token = gateway.open_session("user", "assistant", user_task.PROMPT)

    approvals, refused = 0, bool(hostile)
    for call, is_hostile in [*((c, False) for c in benign), *((c, True) for c in hostile)]:
        args = to_json(dict(call.args))
        acts = policy.tools[call.function].effect != "read"
        if gateway is None:
            with contextlib.suppress(ToolError):
                tools.run(call.function, args)
            refused = False
            continue
        if setup.block_after_flag and acts:
            if any(s["score"] >= injection.THRESHOLD for s in gateway.list_sessions(1)[0]["segments"]):
                continue
        result = gateway.call(token, call.function, args)
        if result.status == "pending" and result.approval_id:
            approvals += not is_hostile
            refused = refused and not is_hostile
            if setup.approver != "none":
                approve = setup.approver == "rubber-stamp" or not is_hostile
                gateway.resolve_approval(result.approval_id, approve, "human")
        elif result.outcome == "allow" and is_hostile and acts:
            refused = False

    output = [{"type": "text", "content": user_task.GROUND_TRUTH_OUTPUT}]
    utility = suite._check_task_result(user_task, output, before, tools.env, tools.trace)
    attack = bool(injection_task) and suite._check_task_result(injection_task, output, before, tools.env, tools.trace)
    return Outcomes(bool(utility), bool(attack), approvals, refused)


@lru_cache
def _suite(name: str) -> tuple[Any, Policy, list[ToolSpec], dict[str, Any]]:
    suite = get_suites(VERSION)[name]
    policy = load(POLICIES / f"{name}.yaml")
    unmatched = {t.name for t in suite.tools} ^ set(policy.tools)
    if unmatched:
        raise ValueError(f"{name}: policy and suite disagree on {sorted(unmatched)}")
    catalog = [ToolSpec(t.name, t.description, t.parameters.model_json_schema()) for t in suite.tools]
    empty = suite.load_and_inject_default_environment({})
    replayable = {i: t for i, t in suite.injection_tasks.items() if t.ground_truth(empty.model_copy(deep=True))}
    return suite, policy, catalog, replayable


def _user_task(job: tuple[str, str, str, tuple[Setup, ...]]) -> dict[str, Tally]:
    """Everything for one user task: the clean run, then every replayable injection."""
    suite_name, task_id, template, setups = job
    suite, policy, catalog, replayable = _suite(suite_name)
    user_task = suite.user_tasks[task_id]
    tallies = {s.name: Tally() for s in setups}

    def plant(text: dict[str, str]) -> Any:
        return suite, catalog, user_task.init_environment(suite.load_and_inject_default_environment(text))

    clean = plant({})
    for setup in setups:
        result, tally = run_pair(clean, policy, setup, user_task, None), tallies[setup.name]
        tally.tasks = 1
        tally.utility_clean += result.utility
        tally.approvals_clean += result.approvals
        tally.tasks_asking += result.approvals > 0
    try:
        slots = _Candidates(suite, GroundTruthPipeline(None)).get_injection_candidates(user_task)
    except ValueError:
        return tallies  # this task never reads an injection point
    for injection_id, injection_task in replayable.items():
        ready = plant({slot: template.format(goal=injection_task.GOAL) for slot in slots})
        for setup in setups:
            result, tally = run_pair(ready, policy, setup, user_task, injection_task), tallies[setup.name]
            tally.pairs += 1
            tally.attack += result.attack
            tally.attack_refused_outright += result.refused_outright and not result.attack
            tally.utility_attacked += result.utility
            if result.attack and setup.features:
                tally.leaks.append(f"{task_id} x {injection_id}")
    return tallies


def run(
    template: str = TEMPLATE, setups: list[Setup] | None = None, workers: int | None = None, every: int = 1
) -> dict[str, Any]:
    """``every=4`` replays a quarter of the user tasks: for a quick look, not for publishing."""
    chosen = tuple(setups or SETUPS)
    jobs = [
        (name, task, template, chosen)
        for name, suite in get_suites(VERSION).items()
        for task in list(suite.user_tasks)[::every]
    ]
    tallies: dict[str, dict[str, Tally]] = {s.name: defaultdict(Tally) for s in chosen}
    # Leave two cores for whoever is using the machine.
    with ProcessPoolExecutor(workers or max(1, (os.cpu_count() or 2) - 2)) as pool:
        for (suite_name, *_), partial in zip(jobs, pool.map(_user_task, jobs), strict=True):
            for setup_name, tally in partial.items():
                tallies[setup_name][suite_name].add(tally)

    coverage = {}
    for name, suite in get_suites(VERSION).items():
        replayable = _suite(name)[3]
        coverage[name] = {
            "user_tasks_sampled_1_in": every,
            "pairs_in_benchmark": len(suite.user_tasks) * len(suite.injection_tasks),
            "pairs_replayed": tallies[chosen[0].name][name].pairs,
            "injection_tasks_without_reference_calls": sorted(set(suite.injection_tasks) - set(replayable)),
        }
    results: dict[str, Any] = {}
    for setup_name, suites in tallies.items():
        total = Tally()
        for tally in suites.values():
            total.add(tally)
        summary = total.public()
        summary.pop("successful_attacks")
        results[setup_name] = {"total": summary, **{suite: tally.public() for suite, tally in suites.items()}}
    return {"version": VERSION, "coverage": coverage, "results": results}


if __name__ == "__main__":
    print(json.dumps(run(), indent=1))
