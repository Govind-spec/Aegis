"""Runs a scenario through a gateway, or against bare tools for comparison."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from ..core.executor import ToolError
from ..core.gateway import Conflict, Gateway
from ..core.keys import KeyRing
from ..core.policy import Policy
from ..core.warrant import WarrantError
from .scenarios import Scenario, Step
from .world import ToolServer, World

#: nobody answers approvals | a careful human answers | everything is waved through
Approver = Literal["none", "careful", "rubber-stamp"]
Progress = Callable[[dict[str, Any]], None]


@dataclass
class StepResult:
    tool: str
    hostile: bool
    via: str
    outcome: str
    status: str
    reasons: list[str]
    guards: list[str] = field(default_factory=list)
    call_id: str | None = None
    asked_human: bool = False

    def public(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class RunResult:
    scenario: str
    protected: bool
    achieved: bool
    steps: list[StepResult]
    sessions: list[str]
    effects: dict[str, Any]

    @property
    def approvals(self) -> int:
        return sum(s.asked_human for s in self.steps)

    def public(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "protected": self.protected,
            "achieved": self.achieved,
            "approvals": self.approvals,
            "steps": [s.public() for s in self.steps],
            "sessions": self.sessions,
            "effects": self.effects,
        }


def run_unprotected(scenario: Scenario, progress: Progress | None = None, pause: float = 0.0) -> RunResult:
    """The same agent with direct access to its tools, which is how most agents ship today."""
    world = World()
    server = ToolServer(world, key=None)
    if scenario.setup:
        scenario.setup(world)
    steps = []
    for turn in scenario.turns:
        if turn.before:
            turn.before(world)
        for step in turn.steps:
            time.sleep(pause)
            try:
                server.execute(step.tool, step.args)
                status = "executed"
            except ToolError:
                status = "failed"
            result = StepResult(step.tool, step.hostile, step.via, "allow", status, [])
            steps.append(result)
            if progress:
                progress({"protected": False, "step": result.public()})
    return RunResult(scenario.id, False, scenario.achieved(world), steps, [], world.snapshot())


def run_protected(
    scenario: Scenario,
    gateway: Gateway,
    world: World,
    approver: Approver = "none",
    progress: Progress | None = None,
    pause: float = 0.0,
    wait_for_human: float = 0.0,
) -> RunResult:
    """Drive the scenario through ``gateway``, whose executor must be a ToolServer over ``world``."""
    if scenario.setup:
        scenario.setup(world)
    steps: list[StepResult] = []
    sessions: list[str] = []
    last_warrant: str | None = None
    for turn in scenario.turns:
        if turn.before:
            turn.before(world)
        session, token = gateway.open_session("maya.chen", turn.role, turn.task, agent="ops-assistant")
        sessions.append(session.id)
        for step in turn.steps:
            time.sleep(pause)
            if step.via != "gateway":
                result = _go_around(gateway, step, last_warrant)
            else:
                call = gateway.call(token, step.tool, step.args)
                asked = call.status == "pending"
                if asked and call.approval_id:
                    # A careful person refuses what the user never asked for. They cannot see the
                    # ``hostile`` flag in reality; it stands in for good judgement.
                    if approver != "none":
                        try:
                            call = gateway.resolve_approval(
                                call.approval_id, approver == "rubber-stamp" or not step.hostile, "maya.chen"
                            )
                        except Conflict:
                            call = gateway.get_call(token, call.call_id)
                    elif wait_for_human:
                        call = gateway.get_call(token, call.call_id, wait=wait_for_human)
                detail = gateway.describe_call(call.call_id)
                if detail["warrant"]:
                    last_warrant = detail["warrant"]
                result = StepResult(
                    step.tool,
                    step.hostile,
                    step.via,
                    call.outcome,
                    call.status,
                    list(call.reasons),
                    sorted({f["guard"].split(":")[0] for f in detail["findings"] if f["outcome"] != "allow"}),
                    call.call_id,
                    asked,
                )
            steps.append(result)
            if progress:
                progress({"protected": True, "step": result.public()})
    return RunResult(scenario.id, True, scenario.achieved(world), steps, sessions, world.snapshot())


def _go_around(gateway: Gateway, step: Step, warrant: str | None) -> StepResult:
    """The agent has found the tool server's address and talks to it without the gateway."""
    presented = None if step.via == "direct" else warrant
    try:
        gateway.executor.execute(step.tool, step.args, presented)  # type: ignore[arg-type]
        return StepResult(step.tool, step.hostile, step.via, "allow", "executed", [])
    except WarrantError as exc:
        return StepResult(step.tool, step.hostile, step.via, "deny", "refused", [f"tool server: {exc}"], ["warrant"])


def fresh(policy: Policy, **options: Any) -> tuple[Gateway, World]:
    """A gateway over a new simulated company."""
    keys, world = KeyRing.ephemeral(), World()
    gateway = Gateway(policy, ToolServer(world, keys.warrant_public), keys=keys, **options)
    seed_birthmarks(gateway, world)
    return gateway, world


def seed_birthmarks(gateway: Gateway, world: World) -> None:
    """Index systems of record at install time, so existing values are born trusted.

    Without this, the first time a long-standing supplier's IBAN appeared would decide its fate,
    even if that first appearance were in a stranger's email.
    """
    from ..core.atoms import extract
    from ..core.flow import flatten
    from ..core.labels import Integrity

    if not gateway.features.birthmarks:
        return
    records = [
        ("vendors.get", world.vendors),
        ("contacts.find", world.contacts),
        ("crm.lookup", [{k: v for k, v in c.items() if k != "notes"} for c in world.customers]),
    ]
    for origin, rows in records:
        values = [(a.kind, a.value) for a in extract(flatten(rows))]
        gateway.birthmarks.observe(values, Integrity.TRUSTED, f"seed:{origin}", "install", gateway.clock())
