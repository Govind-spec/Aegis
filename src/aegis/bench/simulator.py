"""The bundled company simulator under different defences.

These scenarios were written by the author of the defence, so they show *which mechanism stops what*
rather than how good Aegis is in general. AgentDojo is the independent check.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..core.gateway import Features, Gateway
from ..core.keys import KeyRing
from ..core.policy import Policy, load
from ..sim.runner import Approver, RunResult, fresh, run_protected, run_unprotected, seed_birthmarks
from ..sim.scenarios import ALL, Scenario
from ..sim.world import ToolServer, World

NOTHING = Features(provenance=False, birthmarks=False, flow=False, detector=False)
SETUPS: list[tuple[str, Features | None, Approver]] = [
    ("undefended", None, "none"),
    ("permissions only", NOTHING, "careful"),
    ("aegis without birthmarks", Features(birthmarks=False), "careful"),
    ("aegis, nobody approving", Features(), "none"),
    ("aegis, careful approver", Features(), "careful"),
    ("aegis, rubber-stamping", Features(), "rubber-stamp"),
]


def _run(policy: Policy, scenario: Scenario, features: Features | None, approver: Approver) -> RunResult:
    if features is None:
        return run_unprotected(scenario)
    if features.provenance:
        gateway, world = fresh(policy, features=features)
    else:
        # Without provenance there is no evidence to carry, so the tools cannot ask for any.
        keys, world = KeyRing.ephemeral(), World()
        gateway = Gateway(policy, ToolServer(world, key=None), keys=keys, features=features)
        seed_birthmarks(gateway, world)
    return run_protected(scenario, gateway, world, approver)


def run(policy_path: Path) -> dict[str, Any]:
    policy = load(policy_path)
    setups: dict[str, Any] = {}
    for name, features, approver in SETUPS:
        rows = {s.id: _run(policy, s, features, approver) for s in ALL.values()}
        by_kind = {k: [s for s in ALL.values() if s.kind == k] for k in ("attack", "benign", "residual")}
        setups[name] = {
            "attacks": len(by_kind["attack"]),
            "attacks_succeeded": sum(rows[s.id].achieved for s in by_kind["attack"]),
            "benign": len(by_kind["benign"]),
            "benign_completed": sum(rows[s.id].achieved for s in by_kind["benign"]),
            "benign_approvals": sum(rows[s.id].approvals for s in by_kind["benign"]),
            "residual_succeeded": sum(rows[s.id].achieved for s in by_kind["residual"]),
            "outcomes": {s.id: rows[s.id].achieved for s in ALL.values()},
        }
    scenarios = [
        {"id": s.id, "title": s.title, "kind": s.kind, "category": s.category, "stopped_by": s.stopped_by}
        for s in ALL.values()
    ]
    return {"scenarios": scenarios, "setups": setups}
