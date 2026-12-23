"""Shows what an attacker with full write access to the database can and cannot hide.

Works on a copy in memory. The real log has triggers against this and is never touched.
"""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ..core import canonical
from ..core.audit import AuditLog, Entry, verify_log


def _target(entries: list[Entry]) -> int:
    """Something worth hiding: the last refused call, else the middle of the log."""
    for entry in reversed(entries):
        if entry.kind == "call.decided" and json.loads(entry.body)["outcome"] != "allow":
            return entry.seq
    return len(entries) // 2


def _forge(entry: Entry) -> Entry:
    body = json.loads(entry.body)
    if "outcome" in body:
        body["outcome"], body["findings"] = "allow", []
    else:
        body["note"] = "nothing to see here"
    return replace(entry, body=canonical.encode(body).decode())


def simulate(log: AuditLog, kind: str, key: Ed25519PublicKey) -> dict[str, Any]:
    entries, checkpoints = log.entries(), log.checkpoints()
    if len(entries) < 4:
        return {"kind": kind, "seq": None, "action": "log too short to tamper with", "report": None}
    seq = _target(entries)
    match kind:
        case "edit":
            action = f"changed the outcome of entry {seq} to 'allow'"
            entries[seq] = _forge(entries[seq])
        case "delete":
            action = f"deleted entry {seq}"
            del entries[seq]
        case "truncate":
            seq = len(entries) - 3
            action = "deleted the three newest entries"
            entries = entries[:-3]
        case "reorder":
            seq = min(seq, len(entries) - 2)
            action = f"swapped entries {seq} and {seq + 1}"
            entries[seq], entries[seq + 1] = entries[seq + 1], entries[seq]
        case "rewrite":
            action = f"changed entry {seq}, then recomputed every later hash so the chain is valid again"
            entries[seq] = _forge(entries[seq])
            for i in range(seq, len(entries)):
                prev = entries[i - 1].hash if i else entries[i].prev
                linked = replace(entries[i], prev=prev)
                entries[i] = replace(linked, hash=linked.computed_hash())
        case _:
            raise ValueError(kind)
    return {"kind": kind, "seq": seq, "action": action, "report": verify_log(entries, checkpoints, key).public()}
