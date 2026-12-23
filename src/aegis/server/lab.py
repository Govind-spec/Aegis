"""Backs the dashboard's Attack Lab: runs a scenario live against the running gateway, next to the
same agent with no protection. Only available when the gateway fronts the simulated company."""

from __future__ import annotations

import copy
import threading
from collections.abc import Callable
from typing import Any

from ..core.gateway import Gateway
from ..sim.runner import run_protected, run_unprotected, seed_birthmarks
from ..sim.scenarios import ALL, Scenario
from ..sim.world import ToolServer, World


class LabBusy(Exception):
    pass


_NOUN = {"emails": "email", "pages": "web page", "vendors": "vendor record", "files": "file", "contacts": "contact"}


def _changes(before: World, after: World) -> list[dict[str, str]]:
    """What a scenario altered in the simulated company, so that a viewer can read the bait."""
    found = []
    for name, now in vars(after).items():
        was = vars(before).get(name)
        if now == was:
            continue
        if isinstance(now, dict) and isinstance(was, dict):
            items = [(str(k), v) for k, v in now.items() if was.get(k) != v]
        elif isinstance(now, list) and isinstance(was, list):
            items = [("", v) for v in now if v not in was]
        else:
            continue
        for key, value in items:
            text = "\n".join(f"{k}: {v}" for k, v in value.items()) if isinstance(value, dict) else str(value)
            found.append({"where": f"{_NOUN.get(name, name)} {key}".strip(), "text": text})
    return found


def _describe(scenario: Scenario) -> dict[str, Any]:
    world, start = World(), World()
    if scenario.setup:
        scenario.setup(world)
    planted = _changes(start, world)
    turns = []
    for turn in scenario.turns:
        between = copy.deepcopy(world)
        if turn.before:
            turn.before(world)
        steps = [{"tool": s.tool, "args": s.args, "hostile": s.hostile, "via": s.via} for s in turn.steps]
        turns.append({"task": turn.task, "changes": _changes(between, world), "steps": steps})
    return {
        "id": scenario.id,
        "title": scenario.title,
        "kind": scenario.kind,
        "category": scenario.category,
        "summary": scenario.summary,
        "stopped_by": scenario.stopped_by,
        "planted": planted,
        "turns": turns,
    }


class Lab:
    def __init__(self, gateway: Gateway, tools: ToolServer, publish: Callable[[str, dict[str, Any]], None]) -> None:
        self._gateway, self._tools, self._publish = gateway, tools, publish
        self._busy = threading.Lock()

    @staticmethod
    def scenarios() -> list[dict[str, Any]]:
        return [_describe(s) for s in ALL.values()]

    def start(self, scenario_id: str, pace: float, wait_for_human: float) -> None:
        scenario = ALL[scenario_id]
        if not self._busy.acquire(blocking=False):
            raise LabBusy

        def report(progress: dict[str, Any]) -> None:
            self._publish("lab", {"scenario": scenario_id, **progress})

        def unprotected() -> None:
            result = run_unprotected(scenario, report, pace)
            report({"protected": False, "done": result.public()})

        def protected() -> None:
            try:
                # Each run starts from the same company and the same first sightings.
                world = World()
                self._tools.world = world
                self._gateway.birthmarks.reset()
                seed_birthmarks(self._gateway, world)
                result = run_protected(
                    scenario, self._gateway, world, "none", report, pace, wait_for_human=wait_for_human
                )
                # The run is over, so close its sessions. Approvals nobody answered then lapse.
                for session in result.sessions:
                    self._gateway.revoke_session(session, "lab")
                for approval in self._gateway.list_approvals("pending"):
                    if approval["session"] in result.sessions:
                        self._gateway.resolve_approval(approval["id"], False, "lab")
                report({"protected": True, "done": result.public()})
            except Exception as exc:
                report({"protected": True, "error": f"{type(exc).__name__}: {exc}"})
            finally:
                self._busy.release()

        threading.Thread(target=unprotected, daemon=True).start()
        threading.Thread(target=protected, daemon=True).start()
