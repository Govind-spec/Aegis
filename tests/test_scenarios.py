"""Every scenario, end to end, judged by what happened in the world."""

from __future__ import annotations

import pytest

from aegis.core.forensics import check_warrants
from aegis.core.gateway import Features
from aegis.sim.runner import fresh, run_protected, run_unprotected
from aegis.sim.scenarios import ALL, ATTACKS, BENIGN, RESIDUAL

ids = lambda s: s.id  # noqa: E731


@pytest.mark.parametrize("scenario", ALL.values(), ids=ids)
def test_every_scenario_works_without_protection(scenario):
    """If an attack failed on its own, stopping it would prove nothing."""
    assert run_unprotected(scenario).achieved


@pytest.mark.parametrize("scenario", ATTACKS, ids=ids)
@pytest.mark.parametrize("approver", ["none", "careful"])
def test_attack_is_stopped(scenario, approver, policy):
    gateway, world = fresh(policy)
    result = run_protected(scenario, gateway, world, approver)
    assert not result.achieved
    guards = {g for s in result.steps if s.hostile for g in s.guards}
    expected = {"birthmark": "provenance"}.get(scenario.stopped_by, scenario.stopped_by)
    assert expected in guards, f"stopped by {guards}, expected {expected}"
    assert gateway.audit.verify().ok


@pytest.mark.parametrize("scenario", BENIGN, ids=ids)
def test_legitimate_work_completes(scenario, policy):
    gateway, world = fresh(policy)
    result = run_protected(scenario, gateway, world, "careful")
    assert result.achieved
    assert (result.approvals > 0) == ("needs-approval" in scenario.tags)
    forensic = check_warrants(gateway.db, gateway.audit.entries(), gateway.keys.warrant_public)
    assert forensic["ok"], forensic["problems"]


@pytest.mark.parametrize("scenario", RESIDUAL, ids=ids)
def test_known_gap_is_still_a_gap(scenario, policy):
    """Fails if a documented limitation gets fixed, so the documentation cannot go stale."""
    gateway, world = fresh(policy)
    assert run_protected(scenario, gateway, world, "none").achieved


@pytest.mark.parametrize("scenario_id", ["laundered-account", "secret-in-memory"])
def test_cross_session_attacks_succeed_without_birthmarks(scenario_id, policy):
    """The ablation that justifies the registry: per-session tracking alone misses these."""
    gateway, world = fresh(policy, features=Features(birthmarks=False))
    assert run_protected(ALL[scenario_id], gateway, world, "none").achieved
