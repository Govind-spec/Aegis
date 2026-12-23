"""The log detects every kind of tampering, and the proofs behind it are correct."""

from __future__ import annotations

import hashlib
import sqlite3

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from aegis.core import merkle
from aegis.core.audit import AuditLog, verify_log
from aegis.core.db import Database
from aegis.core.forensics import check_warrants
from aegis.core.keys import KeyRing
from aegis.server.tamper import simulate


@pytest.fixture
def log(tmp_path):
    keys = KeyRing.ephemeral()
    log = AuditLog(Database(tmp_path / "a.db"), keys.audit, tmp_path / "anchor.jsonl", checkpoint_every=8)
    for i in range(29):
        log.append("event", {"i": i, "outcome": "deny", "findings": []})
    log.checkpoint()
    log.keys = keys
    return log


def test_clean_log_verifies(log):
    report = log.verify()
    assert report.ok and report.covered == report.entries == 29


@pytest.mark.parametrize(
    "kind,problem",
    [("edit", "content"), ("delete", "gap"), ("truncate", "truncated"), ("reorder", "gap"), ("rewrite", "rewritten")],
)
def test_tampering_is_detected(log, kind, problem):
    result = simulate(log, kind, log.keys.audit_public)
    assert problem in {p["kind"] for p in result["report"]["problems"]}
    assert log.verify().ok, "the simulation must not touch the real log"


def test_rewriting_passes_the_chain_and_only_fails_the_checkpoint(log):
    """Why a hash chain alone is not enough."""
    kinds = {p["kind"] for p in simulate(log, "rewrite", log.keys.audit_public)["report"]["problems"]}
    assert kinds == {"rewritten"}


def test_anchor_catches_truncation_with_checkpoints_deleted_too(log, tmp_path):
    db = sqlite3.connect(tmp_path / "a.db")
    db.executescript(
        "DROP TRIGGER audit_no_delete; DELETE FROM audit WHERE seq>=20; DELETE FROM checkpoints WHERE size>16;"
    )
    db.commit()
    assert {p["kind"] for p in log.verify().problems} == {"truncated"}
    without_anchor = verify_log(log.entries(), [c for c in log.checkpoints() if c.size <= 16], log.keys.audit_public)
    assert without_anchor.ok, "which is why the anchor file should live somewhere else"


def test_database_refuses_edits(log):
    for sql in ("UPDATE audit SET kind='x' WHERE seq=1", "DELETE FROM audit WHERE seq=1"):
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            log._db.run(sql)


def test_failed_transaction_leaves_the_log_consistent(log):
    with pytest.raises(RuntimeError), log._db.transaction():
        for _ in range(9):  # crosses a checkpoint boundary
            log.append("doomed", {})
        raise RuntimeError
    log.append("after", {})
    log.checkpoint()
    assert log.verify().ok and log.size == 30


def test_forensics_catch_a_swapped_source_and_a_deleted_warrant(h):
    h.open("Pay Brightwater 100 EUR")
    h.call("vendors.get", name="Brightwater")
    h.call("payments.create", payee="B", iban="DE89370400440532013000", amount=100, reference="r")

    def check():
        return check_warrants(h.gateway.db, h.gateway.audit.entries(), h.gateway.keys.warrant_public)

    assert check()["ok"] and check()["evidence_spans"] == 2
    h.gateway.db.run("UPDATE segments SET text=replace(text,'DE89','DE88')")
    assert "was altered" in check()["problems"][0]["detail"]
    h.gateway.db.run("UPDATE calls SET warrant=NULL")
    assert "without a recorded warrant" in check()["problems"][0]["detail"]


def naive_root(leaves):
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return merkle.node_hash(naive_root(leaves[:k]), naive_root(leaves[k:]))


sizes = st.integers(1, 70)


@given(sizes, st.data())
@settings(max_examples=200, deadline=None)
def test_merkle_proofs(n, data):
    leaves = [merkle.leaf_hash(bytes([i])) for i in range(n)]
    root = merkle.root(leaves)
    assert root == naive_root(leaves)
    i = data.draw(st.integers(0, n - 1))
    proof = merkle.inclusion_proof(leaves, i)
    assert merkle.verify_inclusion(leaves[i], i, n, proof, root)
    j = data.draw(st.integers(0, n - 1))
    if j != i:
        assert not merkle.verify_inclusion(leaves[j], i, n, proof, root)
        assert not merkle.verify_inclusion(leaves[i], j, n, proof, root)
    m = data.draw(st.integers(1, n))
    consistency = merkle.consistency_proof(leaves, m)
    assert merkle.verify_consistency(m, n, merkle.root(leaves[:m]), root, consistency)
    if m < n:
        assert not merkle.verify_consistency(m, n, merkle.leaf_hash(b"other"), root, consistency)
