"""What a decision costs, and how the cost grows with what the session has already read."""

from __future__ import annotations

import random
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ..core.audit import AuditLog
from ..core.db import Database
from ..core.executor import ToolSpec
from ..core.gateway import Gateway
from ..core.keys import KeyRing
from ..core.labels import Integrity
from ..core.policy import parse
from ..core.warrant import Requirement, WarrantVerifier

POLICY = """
version: 1
name: latency
roles: { agent: { allow: ["*"] } }
tools:
  read: { effect: read, params: { n: { role: selector } }, returns: { integrity: untrusted, confidentiality: internal } }
  send:
    effect: egress
    params: { to: { role: authority, kind: email }, body: { role: content } }
    sink: { params: [to] }
"""
WORDS = (
    "shipment container berth manifest tariff customs invoice vessel schedule delay crane operator "
    "warehouse pallet forklift quarter revenue forecast supplier contract renewal meeting agenda"
).split()


class NullTools:
    """Tools that cost nothing, so that what is measured is the gateway."""

    audience = "latency"

    def __init__(self, key: Ed25519PublicKey, size: int) -> None:
        needs = {"read": Requirement({}), "send": Requirement({"to": ("email", Integrity.TRUSTED)})}
        self._verifier = WarrantVerifier(key, self.audience, needs)
        self._random, self._size = random.Random(7), size

    def catalog(self) -> list[ToolSpec]:
        obj = {"type": "object"}
        return [
            ToolSpec("read", "Read a record", {**obj, "properties": {"n": {"type": "integer"}}}),
            ToolSpec(
                "send", "Send mail", {**obj, "properties": {"to": {"type": "string"}, "body": {"type": "string"}}}
            ),
        ]

    def execute(self, tool: str, args: dict[str, Any], warrant: str) -> Any:
        self._verifier.verify(warrant, tool, args)
        if tool == "send":
            return {"sent": True}
        text = " ".join(self._random.choices(WORDS, k=self._size // 8))
        return {"text": f"{text} ref{args['n']}@client{args['n']}.example"}


def sample(fn: Callable[[], Any], n: int) -> dict[str, float]:
    times = []
    for _ in range(n):
        start = time.perf_counter()
        fn()
        times.append((time.perf_counter() - start) * 1000)
    times.sort()

    def at(q: float) -> float:
        return round(times[min(len(times) - 1, int(q * len(times)))], 3)

    return {"n": n, "p50_ms": at(0.50), "p95_ms": at(0.95), "p99_ms": at(0.99)}


def run(rounds: int = 200) -> dict[str, Any]:
    out: dict[str, Any] = {
        "note": "Database on disk with synchronous=FULL. The tool itself takes no time.",
        "calls": [],
    }
    policy = parse(POLICY)
    with tempfile.TemporaryDirectory() as folder:
        for reads in (0, 10, 50, 200):
            keys = KeyRing.ephemeral()
            tools = NullTools(keys.warrant_public, 1024)
            gateway = Gateway(policy, tools, Database(Path(folder) / f"{reads}.db"), keys)
            _, token = gateway.open_session("bench", "agent", "Send the weekly update to ops@harbour.example")
            for i in range(reads):
                gateway.call(token, "read", {"n": i})
            args = {"to": "ops@harbour.example", "body": "The weekly update is attached, nothing unusual."}
            check = gateway.call(token, "send", args)
            if not check.executed:
                raise RuntimeError(f"the measured call must go through, but: {check.reasons}")
            send = sample(lambda g=gateway, t=token, a=args: g.call(t, "send", a), rounds)  # type: ignore[misc]
            counter = iter(range(10_000, 99_999))
            read = sample(lambda g=gateway, t=token, c=counter: g.call(t, "read", {"n": next(c)}), 50)  # type: ignore[misc]
            out["calls"].append({"kb_already_read": reads, "guarded_send": send, "one_kb_read": read})

        keys = KeyRing.ephemeral()
        log = AuditLog(Database(Path(folder) / "audit.db"), keys.audit)
        out["audit_append"] = sample(lambda: log.append("bench", {"k": "v"}), 500)
        out["audit_verify_500_entries"] = sample(log.verify, 5)
    return out
