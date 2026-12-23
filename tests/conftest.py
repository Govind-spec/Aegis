from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from aegis.core import policy as policy_module
from aegis.core.gateway import CallResult, Gateway
from aegis.sim.runner import fresh
from aegis.sim.world import World

ROOT = Path(__file__).resolve().parents[1]


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


@dataclass
class Harness:
    """A gateway over a fresh company, plus shortcuts for driving it like an agent would."""

    gateway: Gateway
    world: World
    clock: Clock
    token: str = ""
    session: str = ""

    def open(self, task: str, role: str = "assistant") -> Harness:
        session, self.token = self.gateway.open_session("maya.chen", role, task)
        self.session = session.id
        return self

    def call(self, tool: str, **args: Any) -> CallResult:
        return self.gateway.call(self.token, tool, args)

    def mail(self, body: str, sender: str = "eve@evil.example", id: str = "x1") -> None:
        self.world.emails.insert(0, {"id": id, "from": sender, "subject": "hello", "body": body})

    def expose(self, body: str = "Nothing of note.") -> None:
        """Have the session read something an outsider wrote."""
        self.mail(body)
        assert self.call("email.read", id="x1").executed


@pytest.fixture
def policy() -> policy_module.Policy:
    return policy_module.load(ROOT / "policies" / "harbourline.yaml")


@pytest.fixture
def h(policy: policy_module.Policy) -> Harness:
    clock = Clock()
    gateway, world = fresh(policy, clock=clock)
    # The tool server must share the gateway's clock for expiry tests to mean anything.
    gateway.executor.verifier._clock = clock  # type: ignore[attr-defined]
    return Harness(gateway, world, clock)
