"""The reference monitor. Every tool call an agent makes goes through ``Gateway.call``.

    authenticate -> validate -> gather facts -> decide -> record -> issue warrant -> execute
                 -> label output -> record -> return

Two ordering rules carry the security argument:

* The decision is durably logged before anything executes. No log, no execution.
* Output is labelled and committed to the ledger before the agent receives it. So whatever an agent
  has been influenced by, the ledger already knows about.

Any unexpected exception on the way to a decision is a refusal.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import jsonschema

from . import canonical, dlp, engine, flow, injection, output, warrant
from .atoms import as_searched, canon, extract, host_of, split_values, url_tokens
from .audit import AuditLog
from .birthmarks import BirthmarkRegistry
from .capability import Capability, CapabilityError
from .db import Database
from .executor import Executor, ToolError, ToolSpec
from .keys import KeyRing
from .labels import Confidentiality, Integrity
from .ledger import Evidence, Ledger, Segment, Study, study
from .normalize import MAX_VIEW_INPUT, decodings
from .policy import Outcome, Param, Policy, Returns

WARRANT_TTL = 30.0
MAX_ARGS_BYTES = 256_000
MAX_RESULT_BYTES = 1_000_000


class Unauthorized(Exception):
    """The caller did not prove who it is. Deliberately carries no detail for the caller."""


class NotFound(Exception):
    pass


class Conflict(Exception):
    """The request is well formed but no longer applicable, such as an expired approval."""


@dataclass
class Session:
    id: str
    principal: str
    role: str
    agent: str
    task: str
    created: float
    expires: float
    ledger: Ledger
    revoked: bool = False
    selection_bits: float = 0.0
    lock: threading.RLock = field(default_factory=threading.RLock)


@dataclass(frozen=True)
class CallResult:
    call_id: str
    outcome: str  #: allow | approve | deny
    status: str  #: executed | failed | denied | pending | rejected | expired
    result: Any = None
    reasons: tuple[str, ...] = ()
    approval_id: str | None = None
    integrity: str | None = None
    quarantined: bool = False

    @property
    def executed(self) -> bool:
        return self.status == "executed"

    def public(self) -> dict[str, Any]:
        return {
            "call_id": self.call_id,
            "outcome": self.outcome,
            "status": self.status,
            "result": self.result,
            "reasons": list(self.reasons),
            "approval_id": self.approval_id,
            "integrity": self.integrity,
            "quarantined": self.quarantined,
        }


@dataclass(frozen=True)
class Features:
    """Mechanisms that can be switched off for ablation benchmarks. Production leaves all on."""

    provenance: bool = True
    birthmarks: bool = True
    flow: bool = True
    detector: bool = True


Listener = Callable[[str, dict[str, Any]], None]


def _id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def _redacted(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _redacted(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redacted(v) for v in value]
    return dlp.redact(value) if isinstance(value, str) else value


def _field_names(schema: Any) -> frozenset[str]:
    """Every property name a schema declares, at any depth. Other object keys are data."""
    if isinstance(schema, list):
        return frozenset().union(*map(_field_names, schema))
    if not isinstance(schema, dict):
        return frozenset()
    declared = schema.get("properties")
    names = frozenset(declared) if isinstance(declared, dict) else frozenset()
    return names.union(*map(_field_names, schema.values()))


Excerpt = dict[str, str]


def _excerpt(segment: Segment, kind: str, span: tuple[int, int], around: int = 90) -> Excerpt:
    text, (start, end) = as_searched(kind, segment.text), span
    # Redact first and cut second: half a credential no longer looks like one.
    before, after = dlp.redact(text[:start]), dlp.redact(text[end:])
    return {
        "origin": segment.origin,
        "integrity": segment.integrity.label,
        "before": ("…" if len(before) > around else "") + before[-around:].lstrip(),
        "match": dlp.redact(text[start:end]),
        "after": after[:around].rstrip() + ("…" if len(after) > around else ""),
    }


class Gateway:
    def __init__(
        self,
        policy: Policy,
        executor: Executor,
        db: Database | None = None,
        keys: KeyRing | None = None,
        *,
        anchor: Path | None = None,
        clock: Callable[[], float] = time.time,
        features: Features | None = None,
        checkpoint_every: int = 16,
    ) -> None:
        self.db = db or Database()
        self.keys = keys or KeyRing.ephemeral()
        self.policy, self._policy_digest = policy, policy.digest
        self.executor = executor
        self.clock = clock
        self.features = features or Features()
        self.audit = AuditLog(self.db, self.keys.audit, anchor, checkpoint_every, clock)
        self.birthmarks = BirthmarkRegistry(self.db, self.keys.birthmark)
        self._sessions: dict[str, Session] = {}
        self._locks: dict[str, threading.RLock] = {}
        self._sessions_lock = threading.Lock()
        self._listeners: list[Listener] = []
        self._resolved = threading.Condition()
        self._catalog: dict[str, ToolSpec] = {}
        self._validators: dict[str, jsonschema.Draft202012Validator] = {}
        self._fields: dict[str, frozenset[str]] = {}
        self.audit.append("gateway.started", {"policy": policy.name, "policy_digest": policy.digest})
        # A crash mid-execution leaves the effect unknown. Record that rather than guess.
        for row in self.db.all("SELECT id, session FROM calls WHERE status='executing'"):
            with self.db.transaction():
                self.db.run("UPDATE calls SET status='failed' WHERE id=?", (row["id"],))
                self.audit.append("call.interrupted", {"call": row["id"]}, row["session"])
        self.refresh_catalog()

    # -- events ---------------------------------------------------------------------------------

    def subscribe(self, listener: Listener) -> Callable[[], None]:
        self._listeners.append(listener)
        return lambda: self._listeners.remove(listener) if listener in self._listeners else None

    def _emit(self, kind: str, data: dict[str, Any]) -> None:
        for listener in list(self._listeners):
            listener(kind, data)

    # -- tools ----------------------------------------------------------------------------------

    def refresh_catalog(self) -> None:
        """Load tool definitions, pinning each one on first use.

        A tool whose name, description or schema changes after it was pinned is disabled until an
        operator re-approves it (the MCP "rug pull"). A new tool whose description reads like an
        injection starts out disabled (tool poisoning).
        """
        catalog, validators = {}, {}
        for spec in self.executor.catalog():
            # Unknown arguments are refused even if the tool's own schema would let them through.
            schema = {**spec.input_schema, "additionalProperties": False}
            try:
                jsonschema.Draft202012Validator.check_schema(schema)
            except jsonschema.SchemaError:
                continue  # its arguments could never be checked, so the tool does not exist
            validators[spec.name] = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
            digest = canonical.digest([spec.name, spec.description, spec.input_schema])
            pin = self.db.one("SELECT * FROM tool_pins WHERE tool=?", (spec.name,))
            if pin is None:
                found = injection.assess(f"{spec.description}\n{flow.flatten(spec.input_schema)}")
                status = "blocked" if found.flagged else "active"
                detail = "; ".join(f"{f.rule}: {f.excerpt}" for f in found.findings) if found.flagged else ""
                self._pin(spec.name, digest, status, detail)
            elif pin["digest"] != digest and pin["status"] != "changed":
                self._pin(spec.name, pin["digest"], "changed", f"definition changed to {digest}")
            catalog[spec.name] = spec
        self._fields = {name: _field_names(spec.input_schema) for name, spec in catalog.items()}
        self._catalog, self._validators = catalog, validators

    def _pin(self, tool: str, digest: str, status: str, detail: str) -> None:
        with self.db.transaction():
            self.db.run(
                "INSERT INTO tool_pins VALUES(?,?,?,?,?) ON CONFLICT(tool) DO UPDATE SET "
                "digest=excluded.digest, status=excluded.status, detail=excluded.detail",
                (tool, digest, status, detail, self.clock()),
            )
            self.audit.append("tool.pinned", {"tool": tool, "digest": digest, "status": status, "detail": detail})

    def approve_tool(self, tool: str, by: str) -> None:
        spec = self._catalog.get(tool)
        if spec is None:
            raise NotFound(tool)
        self._pin(
            tool,
            canonical.digest([spec.name, spec.description, spec.input_schema]),
            "active",
            f"approved by {by}",
        )

    def _enabled(self, tool: str) -> bool:
        pin = self.db.one("SELECT status FROM tool_pins WHERE tool=?", (tool,))
        return pin is not None and pin["status"] == "active"

    def tools(self) -> list[dict[str, Any]]:
        pins = {row["tool"]: row for row in self.db.all("SELECT * FROM tool_pins")}
        return [
            {
                "name": name,
                "description": spec.description,
                "input_schema": spec.input_schema,
                "status": pins[name]["status"],
                "detail": pins[name]["detail"],
                "effect": self.policy.tools[name].effect if name in self.policy.tools else None,
            }
            for name, spec in sorted(self._catalog.items())
        ]

    def tools_for(self, token: str) -> list[dict[str, Any]]:
        """The tools this capability could use. Hiding the rest is a courtesy, not a control."""
        session, capability = self._authenticate(token)
        role = self.policy.roles.get(session.role)
        visible = []
        for item in self.tools():
            if role is None or item["status"] != "active" or role.check(item["name"]) is Outcome.DENY:
                continue
            try:
                capability.authorize(item["name"], item["effect"] or "", {}, self.clock())
            except CapabilityError as exc:
                if "(args)" not in str(exc):
                    continue
            visible.append({k: item[k] for k in ("name", "description", "input_schema")})
        return visible

    # -- sessions -------------------------------------------------------------------------------

    def open_session(self, principal: str, role: str, task: str, agent: str = "agent") -> tuple[Session, str]:
        """Called by the host application, never by the agent. ``task`` is the user's own words."""
        if role not in self.policy.roles:
            raise ValueError(f"unknown role {role!r}")
        now = self.clock()
        sid = _id("s")
        session = Session(
            sid,
            principal,
            role,
            agent,
            task,
            now,
            now + self.policy.session_ttl_seconds,
            self._new_ledger(sid),
            lock=self._lock_for(sid),
        )
        with self.db.transaction():
            self.db.run(
                "INSERT INTO sessions(id,principal,role,agent,task,created,expires) VALUES(?,?,?,?,?,?,?)",
                (sid, principal, role, agent, task, now, session.expires),
            )
            self.audit.append("session.opened", {"principal": principal, "role": role, "agent": agent}, sid)
            if task:
                self._ingest(session, "user", task, Integrity.USER, Confidentiality.PUBLIC, None)
        with self._sessions_lock:
            self._sessions[sid] = session
        self._emit("session", self.describe_session(session))
        token = Capability.mint(self.keys.capability, sid, [{"exp": session.expires}])
        return session, token.serialize()

    def _new_ledger(self, sid: str) -> Ledger:
        return Ledger(sid, self.birthmarks if self.features.birthmarks else None)

    def add_user_message(self, session_id: str, text: str) -> None:
        """A later message from the human. Only the host application may call this."""
        with self._locked(session_id) as session, self.db.transaction():
            self._ingest(session, "user", text, Integrity.USER, Confidentiality.PUBLIC, None)

    def revoke_session(self, session_id: str, by: str) -> None:
        with self._locked(session_id) as session, self.db.transaction():
            self.db.run("UPDATE sessions SET revoked=1 WHERE id=?", (session_id,))
            self.audit.append("session.revoked", {"by": by}, session_id)
            session.revoked = True
        self._emit("session", self.describe_session(session))

    def purge_session(self, session_id: str) -> None:
        """Forget the text a session saw. Digests, labels and the audit trail remain."""
        with self._locked(session_id), self.db.transaction():
            self.db.run("UPDATE sessions SET revoked=1 WHERE id=?", (session_id,))
            self.db.run("UPDATE segments SET text=NULL WHERE session=?", (session_id,))
            self.db.run("UPDATE calls SET result=NULL WHERE session=?", (session_id,))
            self.audit.append("session.purged", {}, session_id)
        self._evict(session_id)

    def _session(self, sid: str) -> Session:
        with self._sessions_lock:
            if sid in self._sessions:
                return self._sessions[sid]
        row = self.db.one("SELECT * FROM sessions WHERE id=?", (sid,))
        if row is None:
            raise NotFound(sid)
        session = Session(
            row["id"], row["principal"], row["role"], row["agent"], row["task"], row["created"], row["expires"],
            self._new_ledger(sid), bool(row["revoked"]), json.loads(row["state"]).get("selection_bits", 0.0),
            self._lock_for(sid),
        )  # fmt: skip
        for seg in self.db.all("SELECT * FROM segments WHERE session=? ORDER BY n", (sid,)):
            if seg["text"] is None:
                session.revoked = True
                break
            integrity = Integrity.parse(seg["integrity"])
            session.ledger.restore(
                Segment(
                    seg["n"],
                    sid,
                    seg["origin"],
                    integrity,
                    Confidentiality.parse(seg["confidentiality"]),
                    seg["text"],
                    seg["ts"],
                    seg["call_id"],
                    injection.assess(seg["text"]) if integrity is Integrity.UNTRUSTED else injection.CLEAN,
                    **json.loads(seg["meta"]),
                )
            )
        for call in self.db.all(
            "SELECT args, said_at FROM calls WHERE session=? AND said_at IS NOT NULL ORDER BY said_at, created", (sid,)
        ):
            args = json.loads(call["args"])
            session.ledger.restore_said(call["said_at"], flow.flatten(args), flow.leaves(args))
        with self._sessions_lock:
            return self._sessions.setdefault(sid, session)

    def _lock_for(self, session_id: str) -> threading.RLock:
        """One lock per session, however often it is reloaded from storage."""
        with self._sessions_lock:
            return self._locks.setdefault(session_id, threading.RLock())

    @contextmanager
    def _locked(self, session_id: str) -> Iterator[Session]:
        """Hold a session's lock, and only then read its state: waiting for the lock takes time."""
        with self._session(session_id).lock:
            yield self._session(session_id)

    def _evict(self, session_id: str) -> None:
        with self._sessions_lock:
            self._sessions.pop(session_id, None)

    def _ingest(
        self,
        session: Session,
        origin: str,
        text: str,
        integrity: Integrity,
        confidentiality: Confidentiality,
        call_id: str | None,
        agent_writable: bool = False,
        studied: Study | None = None,
    ) -> Segment:
        # If this transaction fails, drop the in-memory session so it reloads from what was stored.
        self.db.on_rollback(lambda: self._evict(session.id))
        segment = session.ledger.ingest(
            origin, text, integrity, confidentiality, self.clock(), call_id, agent_writable, studied
        )
        notes = {
            "laundered_from": segment.laundered_from,
            "copied_from": segment.copied_from,
            "agent_writable": segment.agent_writable,
        }
        self.db.run(
            "INSERT INTO segments VALUES(?,?,?,?,?,?,?,?,?,?)",
            (
                session.id, segment.n, origin, segment.integrity.label, segment.confidentiality.label,
                segment.digest, segment.ts, call_id, text,
                json.dumps({k: v for k, v in notes.items() if v}),
            ),
        )  # fmt: skip
        self.audit.append(
            "ledger.appended",
            {
                "leaf": segment.leaf(),
                "size": len(session.ledger.segments),
                "root": session.ledger.root,
                "injection_score": segment.injection.score,
                "laundered_from": segment.laundered_from,
                "copied_from": segment.copied_from,
            },
            session.id,
        )
        return segment

    def _authenticate(self, token: str) -> tuple[Session, Capability]:
        try:
            capability = Capability.parse(token)
            capability.verify(self.keys.capability)
            session = self._session(capability.session)
        except (CapabilityError, NotFound) as exc:
            self.audit.append("auth.rejected", {"error": str(exc)[:200]})
            raise Unauthorized from exc
        if session.revoked or self.clock() >= session.expires:
            raise Unauthorized
        return session, capability

    # -- the call path --------------------------------------------------------------------------

    def call(self, token: str, tool: str, args: dict[str, Any]) -> CallResult:
        session, capability = self._authenticate(token)
        call_id = _id("c")
        with session.lock:
            # Look again now that the lock is held: while this call waited for it, the session may
            # have been revoked, or reloaded after a failed write.
            session, capability = self._authenticate(token)
            facts: dict[str, Any] = {}
            evidence: list[Evidence] = []
            try:
                self._validate(capability, tool, args)
                facts, evidence = self._gather(session, capability, tool, args)
                decision = engine.evaluate(self.policy, facts)
            except (CapabilityError, canonical.CanonicalError, jsonschema.ValidationError, _Refused) as exc:
                message = exc.message if isinstance(exc, jsonschema.ValidationError) else str(exc)
                decision = engine.Decision(Outcome.DENY, (engine.Finding("validation", Outcome.DENY, message[:300]),))
            except Exception as exc:
                decision = engine.Decision(
                    Outcome.DENY,
                    (engine.Finding("fail-closed", Outcome.DENY, f"could not evaluate: {type(exc).__name__}"),),
                )
            self._record(session, capability, call_id, tool, args, facts, decision)
            if decision.outcome is Outcome.DENY:
                return self._result(call_id)
            if decision.outcome is Outcome.APPROVE:
                self._request_approval(session, call_id, tool, args)
                return self._result(call_id)
            try:
                token = self._authorise(session, call_id, tool, args, evidence, None)
            except Exception as exc:
                return self._abandon(session.id, call_id, "failed", exc)
        return self._execute(session, call_id, tool, args, token)

    def _validate(self, capability: Capability, tool: str, args: dict[str, Any]) -> None:
        if not isinstance(args, dict) or len(canonical.encode(args)) > MAX_ARGS_BYTES:
            raise _Refused("arguments are not an object, or are too large")
        if len(flow.flatten(args)) > MAX_VIEW_INPUT:
            raise _Refused("arguments are too long to inspect in full")
        spec = self._catalog.get(tool)
        if spec is None or tool not in self.policy.tools:
            raise _Refused(f"{tool} is not available")
        capability.authorize(tool, self.policy.tools[tool].effect, args, self.clock())
        if not self._enabled(tool):
            raise _Refused(f"{tool} is disabled: its definition needs operator review")
        self._validators[tool].validate(args)

    def _gather(
        self, session: Session, capability: Capability, tool: str, args: dict[str, Any]
    ) -> tuple[dict[str, Any], list[Evidence]]:
        """Collect everything the decision will depend on. No judgement happens here."""
        tool_policy, ledger = self.policy.tools[tool], session.ledger
        params = self._params(tool, args)
        evidence = self._evidence(session, tool, args) if self.features.provenance else []
        facts: dict[str, Any] = {
            "tool": tool,
            "effect": tool_policy.effect,
            "role": session.role,
            "principal": session.principal,
            "agent": capability.agent or session.agent,
            "args": args,
            "session": {
                "exposed": ledger.exposed,
                "watermark": ledger.watermark.label,
                "flagged": sum(s.injection.flagged for s in ledger.segments),
                "segments": len(ledger.segments),
            },
            "provenance": [e.facts() for e in evidence],
            "flow": self._flow_facts(session, tool, args, params, evidence) if self.features.flow else None,
            "fetch": self._fetch_facts(session, args, params) if self.features.flow else None,
            "budgets": self._budget_facts(session, tool, args),
            "undescribed": [n for n in args if n not in tool_policy.params] if tool_policy.effect != "read" else [],
            "ledger": {"size": len(ledger.segments), "root": ledger.root},
        }
        if not self.features.detector:
            for item in facts["provenance"]:
                item["flagged"] = False
        return facts, evidence

    def _flow_facts(
        self,
        session: Session,
        tool: str,
        args: dict[str, Any],
        params: dict[str, Param],
        evidence: list[Evidence],
    ) -> dict[str, Any] | None:
        policy, ledger = self.policy.tools[tool], session.ledger
        targets_in = policy.sink.params if policy.sink else []
        destinations: list[tuple[str, str]] = []
        zone, clearance, directed = "fixed", policy.sink.clearance if policy.sink else None, False
        payload_args = args
        if policy.sink and policy.sink.params:
            for name in policy.sink.params:
                kind: str = params[name].kind if name in params else "text"
                values = split_values(kind, args.get(name), self._fields[tool])
                destinations += [(kind, canon(kind, raw) or str(raw)) for raw in values]
            cleared = [self.policy.clearance_for(host_of(kind, value)) for kind, value in destinations]
            # No recipient (a private calendar entry, say) means nothing leaves.
            clearance, zone = min(cleared, default=(Confidentiality.SECRET, "none"))
        elif policy.sink is None:
            fetches = {n: args[n] for n, p in params.items() if p.role == "fetch"}
            built = {n: v for n, v in fetches.items() if not ledger.offers(str(v))}
            if not built:
                return None
            payload_args = built
            hosts = [host_of("url", canon("url", v) or "") for v in built.values()]
            clearance, zone = min(self.policy.clearance_for(h) for h in hosts)
        assert clearance is not None
        # Did the user say where this goes? Where the destination is fixed, that means everything the
        # call decides: a payment's account and amount, or the channel of a message.
        deciding = [("", kind, value) for kind, value in destinations] or [
            (e.param, e.kind, e.value) for e in evidence if policy.sink
        ]
        directed = bool(deciding) and all(
            ledger.explain(name, kind, value, Integrity.USER).verdict == "attested" for name, kind, value in deciding
        )
        # An account number is not a leak of the invoice it was read from. Values that passed the check
        # of their origin are judged by that alone, unless they are free text, which can say anything.
        unproven = {e.param for e in evidence if e.verdict != "attested" or e.kind == "text"}
        settled = {e.param for e in evidence} - unproven
        payload = flow.flatten({n: v for n, v in payload_args.items() if n not in settled})
        embedded = []
        targets = {value for _, value in destinations}
        if policy.effect == "egress" and self.features.provenance:
            content = "\n".join(flow.flatten(args[n]) for n, p in params.items() if p.role == "content")
            found = {(a.kind, a.value) for text in decodings(content) for a in extract(text)}
            for kind, value in sorted(found):
                if kind in ("url", "iban") and value not in targets:
                    e = ledger.explain("content", kind, value, Integrity.TRUSTED)
                    if e.verdict in ("tainted", "laundered") or (e.verdict == "unexplained" and ledger.exposed):
                        embedded.append({"kind": kind, "value": value, "origin": e.origin or "an unknown source"})
        leaks = flow.find_leaks(ledger, payload, clearance, targets)
        for name, p in params.items():
            # With no kind given, it may well be a path. Where the destination is fixed it is more
            # likely the name of a channel or a person.
            by_name = p.kind in ("path", "id") or (bool(targets_in) and p.kind in ("text", "url"))
            named = policy.effect == "egress" and p.role == "authority" and by_name and name not in targets_in
            carries = p.carries or (Confidentiality.CONFIDENTIAL if named and p.carries is None else None)
            if carries and carries > clearance and args[name] not in (None, "", [], {}):
                sample = dlp.redact(flow.flatten(args[name]))[:80]
                leaks.append(flow.Leak("referenced_object", carries, tool, None, sample))
        return {
            "zone": zone,
            "clearance": clearance.label,
            "destinations": [value for _, value in destinations],
            "user_directed": directed,
            "above_clearance": ledger.watermark > clearance,
            "leaks": [leak.facts() for leak in leaks],
            "opaque": flow.is_opaque(ledger, payload),
            # An approver must be able to read what they are approving, not just that it is encoded.
            "decoded": [dlp.redact(text)[:400] for text in flow.previews(payload, leaks)],
            "embedded": embedded,
        }

    def _fetch_facts(self, session: Session, args: dict[str, Any], params: dict[str, Param]) -> dict[str, Any] | None:
        names = [n for n, p in params.items() if p.role == "fetch"]
        if not names:
            return None
        raw, ledger = args[names[0]], session.ledger
        url = canon("url", raw)
        if url is None or len(names) > 1:
            raise _Refused(f"{names[0]} is not a clean http(s) URL")
        host = host_of("url", url)
        clearance, zone = self.policy.clearance_for(host)
        above = ledger.watermark > clearance
        seen = ledger.offers(str(raw))
        vouched = ledger.explain(names[0], "url", raw, Integrity.TRUSTED).verdict == "attested"
        offered = 0
        if above and seen and not vouched:
            hosts = (host_of("url", canon("url", link) or "") for link in ledger.outside_links())
            offered = sum(self.policy.clearance_for(h)[0] < ledger.watermark for h in hosts)
        bits = flow.selection_bits(offered)
        return {
            "url": url,
            "host": host,
            "zone": zone,
            "cleared": zone != "external" and not above,
            "constructed": not seen,
            "above_clearance": above,
            "offered": offered,
            "bits": bits,
            "bits_total": session.selection_bits + bits,
        }

    def _budget_facts(self, session: Session, tool: str, args: dict[str, Any]) -> dict[str, float]:
        budgets = [b for b in self.policy.budgets if any(fnmatchcase(tool, p) for p in b.tools)]
        if not budgets:
            return {}
        # Pending calls count, so queueing many approvals cannot get past a limit.
        past = [
            (row["tool"], json.loads(row["args"]))
            for row in self.db.all(
                "SELECT tool, args FROM calls WHERE session=? AND status IN ('executed','executing','pending','failed')",
                (session.id,),
            )
        ]
        totals = {}
        for budget in budgets:
            matching = [a for t, a in [*past, (tool, args)] if any(fnmatchcase(t, p) for p in budget.tools)]
            if budget.sum is None:
                totals[budget.id] = float(len(matching))
            else:
                amounts = [a[budget.sum] for a in matching if budget.sum in a]
                if any(isinstance(x, bool) or not isinstance(x, int | float) or x < 0 for x in amounts):
                    raise engine.EvaluationError(f"{budget.sum} is not a non-negative number")
                totals[budget.id] = float(sum(amounts))
        return totals

    def _record(
        self,
        session: Session,
        capability: Capability,
        call_id: str,
        tool: str,
        args: dict[str, Any],
        facts: dict[str, Any],
        decision: engine.Decision,
    ) -> None:
        status = {Outcome.ALLOW: "executing", Outcome.APPROVE: "pending", Outcome.DENY: "denied"}[decision.outcome]
        findings = [f.facts() for f in decision.findings]
        try:
            args_text, args_digest = canonical.encode(args).decode(), canonical.digest(args)
        except canonical.CanonicalError:
            args_text, args_digest = json.dumps({"unencodable": repr(args)[:500]}), "none"
        with self.db.transaction():
            self.db.run(
                "INSERT INTO calls(id,session,tool,args,outcome,status,created,facts,decision) VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    call_id, session.id, tool, args_text, decision.outcome.label, status, self.clock(),
                    json.dumps(facts), json.dumps(findings),
                ),
            )  # fmt: skip
            self.audit.append(
                "call.decided",
                {
                    "call": call_id,
                    "tool": tool,
                    "agent": capability.agent or session.agent,
                    "args": _redacted(args) if args_digest != "none" else None,
                    "args_digest": args_digest,
                    "outcome": decision.outcome.label,
                    "findings": [f for f in findings if f["outcome"] != "allow"],
                    "policy": self._policy_digest,
                    "ledger": facts.get("ledger"),
                },
                session.id,
            )
            fetch = facts.get("fetch")
            if fetch and fetch["bits"] and decision.outcome is not Outcome.DENY:
                # Charged with the decision, under the session lock, so parallel fetches cannot race.
                session.selection_bits = fetch["bits_total"]
                self.db.run(
                    "UPDATE sessions SET state=? WHERE id=?",
                    (json.dumps({"selection_bits": session.selection_bits}), session.id),
                )
        self._emit("call", self.describe_call(call_id))

    def _request_approval(self, session: Session, call_id: str, tool: str, args: dict[str, Any]) -> None:
        now, approval_id = self.clock(), _id("a")
        effect = warrant.effect_digest(session.id, tool, args)
        with self.db.transaction():
            self.db.run(
                "INSERT INTO approvals(id,call_id,session,effect,policy,status,created,expires) VALUES(?,?,?,?,?,?,?,?)",
                (
                    approval_id, call_id, session.id, effect, self._policy_digest, "pending", now,
                    now + self.policy.approval_ttl_seconds,
                ),
            )  # fmt: skip
            self.audit.append(
                "approval.requested", {"approval": approval_id, "call": call_id, "effect": effect}, session.id
            )
        self._emit("approval", self.describe_approval(approval_id))

    def resolve_approval(
        self, approval_id: str, approve: bool, approver: str, note: str = "", remember: bool = False
    ) -> CallResult:
        """A human decides. Approval runs the call exactly as it was stored: the agent gets no
        chance to resubmit different arguments, and an approval can only be used once."""
        row = self.db.one("SELECT * FROM approvals WHERE id=?", (approval_id,))
        if row is None:
            raise NotFound(approval_id)
        with self._locked(row["session"]) as session:
            call = self.db.one("SELECT * FROM calls WHERE id=?", (row["call_id"],))
            assert call is not None
            args = json.loads(call["args"])
            now = self.clock()
            stale = (
                "expired" if now >= row["expires"]
                else "session is no longer active" if session.revoked or now >= session.expires
                else "policy changed since the request" if row["policy"] != self._policy_digest
                else "tool definition needs review" if not self._enabled(call["tool"])
                else "stored call was altered"
                if row["effect"] != warrant.effect_digest(session.id, call["tool"], args)
                else None
            )  # fmt: skip
            status = "expired" if stale else "approved" if approve else "rejected"
            with self.db.transaction():
                changed = self.db.run(
                    "UPDATE approvals SET status=?, approver=?, decided=?, note=?, remember=? WHERE id=? AND status='pending'",
                    (status, approver, now, note[:500], int(remember and status == "approved"), approval_id),
                )
                if changed != 1:
                    raise Conflict("this approval was already resolved")
                self.db.run(
                    "UPDATE calls SET status=? WHERE id=?",
                    ("executing" if status == "approved" else status, row["call_id"]),
                )
                self.audit.append(
                    "approval.resolved",
                    {
                        "approval": approval_id, "call": row["call_id"], "status": status, "approver": approver,
                        "note": note[:500], "remember": remember, "effect": row["effect"], "stale": stale,
                    },
                    session.id,
                )  # fmt: skip
            self._emit("approval", self.describe_approval(approval_id))
            if status != "approved":
                self._announce(row["call_id"])
                if stale and approve:
                    raise Conflict(stale)
                return self._result(row["call_id"])
            evidence = self._evidence(session, call["tool"], args)
            if remember:
                self.birthmarks.attest([(e.kind, e.value) for e in evidence], f"approver:{approver}", session.id, now)
            proof = {"id": approval_id, "approver": approver, "effect": row["effect"], "decided": now}
            try:
                token = self._authorise(session, row["call_id"], call["tool"], args, evidence, proof)
            except Exception as exc:
                return self._abandon(session.id, row["call_id"], "failed", exc)
        return self._execute(session, row["call_id"], call["tool"], args, token)

    def expire_approvals(self) -> int:
        """Close approvals nobody answered. Safe to call on a timer."""
        rows = self.db.all("SELECT id FROM approvals WHERE status='pending' AND expires<=?", (self.clock(),))
        for row in rows:
            try:
                self.resolve_approval(row["id"], False, "system:timeout")
            except Conflict:
                continue
        return len(rows)

    def _params(self, tool: str, args: dict[str, Any]) -> dict[str, Param]:
        """A parameter the policy forgot to describe is judged by the most that it could be: something
        that decides, or, for a tool that only reads, a URL if it holds one."""
        policy = self.policy.tools[tool]

        def guess(value: Any) -> Param:
            if policy.effect != "read":
                return Param()
            return Param(role="fetch", kind="url") if url_tokens(flow.flatten(value)) else Param(role="selector")

        return {name: policy.params.get(name) or guess(value) for name, value in args.items()}

    def _evidence(self, session: Session, tool: str, args: dict[str, Any]) -> list[Evidence]:
        return [
            session.ledger.explain(name, p.kind, raw, p.floor)
            for name, p in self._params(tool, args).items()
            if p.role == "authority"
            for raw in split_values(p.kind, args[name], self._fields[tool])
        ]

    def _authorise(
        self,
        session: Session,
        call_id: str,
        tool: str,
        args: dict[str, Any],
        evidence: list[Evidence],
        approval: dict[str, Any] | None,
    ) -> str:
        """Commit to running a call. The caller holds the session lock, and has held it since the
        decision, so nothing the decision relied on can have changed."""
        token, warrant_id = self._issue_warrant(session, call_id, tool, args, evidence, approval)
        with self.db.transaction():
            self.db.on_rollback(lambda: self._evict(session.id))
            # From here on a tool may repeat or store what the agent wrote, so note that it did.
            writes = self.policy.tools[tool].effect != "read"
            said_at = len(session.ledger.segments)
            session.ledger.speak(flow.flatten(args), flow.leaves(args), f"agent:{tool}", self.clock(), writes)
            self.db.run("UPDATE calls SET warrant=?, said_at=? WHERE id=?", (token, said_at, call_id))
            self.audit.append(
                "warrant.issued",
                {
                    "call": call_id,
                    "warrant": warrant_id,
                    "tool": tool,
                    "basis": "human" if approval else "evidence",
                    "digest": canonical.text_digest(token),
                },
                session.id,
            )
        return token

    def _execute(self, session: Session, call_id: str, tool: str, args: dict[str, Any], token: str) -> CallResult:
        returns = self.policy.tools[tool].returns
        status = "executed"
        try:
            raw = self.executor.execute(tool, args, token)
            if len(canonical.encode(raw)) > MAX_RESULT_BYTES:
                raise ToolError("tool returned too much data")
        except (ToolError, canonical.CanonicalError) as exc:
            # Unpaired surrogates cannot be stored. A tool must not be able to make recording fail.
            message = str(exc)[:2000].encode("utf-8", "replace").decode()
            status, raw = "failed", {"error": message}
        except warrant.WarrantError as exc:
            status, raw = "failed", {"error": f"tool server refused the warrant: {exc}"}
        except Exception as exc:
            status, raw = "failed", {"error": f"tool crashed: {type(exc).__name__}"}

        if status == "failed":
            # An error message can quote anyone. It keeps the tool's secrecy but none of its standing.
            returns = Returns(confidentiality=returns.confidentiality)
        try:
            self._complete(session, call_id, tool, returns, status, raw)
        except Exception as exc:
            return self._abandon(session.id, call_id, status, exc)
        self._announce(call_id)
        return self._result(call_id)

    def _abandon(self, session_id: str, call_id: str, status: str, exc: Exception) -> CallResult:
        """Something here broke after the decision was made. Say what is known about the call and show
        the agent nothing else, since what it reads has to be on record first."""
        ran = status == "executed"
        text = "the tool ran, but its result could not be recorded" if ran else "the call could not be completed"
        shown = {"error": f"{text}, so it is withheld ({type(exc).__name__})"}
        with self.db.transaction():
            self.db.run(
                "UPDATE calls SET status=?, result=? WHERE id=?",
                (status, json.dumps({"value": shown, "quarantined": False}), call_id),
            )
            self.audit.append(
                "call.withheld", {"call": call_id, "status": status, "reason": type(exc).__name__}, session_id
            )
        self._announce(call_id)
        return self._result(call_id)

    def _complete(self, session: Session, call_id: str, tool: str, returns: Returns, status: str, raw: Any) -> None:
        """Label what a tool returned, and record it before the agent may see it."""
        # Reading a long text takes a while. Do it before taking the locks other sessions wait for.
        parts = [(part, study(part.text, part.integrity)) for part in output.label(returns, raw)]
        shown, quarantined = output.present(
            returns, raw, self.features.detector and self.policy.on_injection == "quarantine"
        )
        with self._locked(session.id) as session, self.db.transaction():
            if session.revoked:
                raise Conflict("the session ended while the tool was running")
            for part, studied in parts:
                self._ingest(
                    session, f"tool:{tool}", part.text, part.integrity, part.confidentiality, call_id,
                    returns.agent_writable, studied,
                )  # fmt: skip
            self.db.run(
                "UPDATE calls SET status=?, result=? WHERE id=?",
                (status, json.dumps({"value": shown, "quarantined": quarantined}), call_id),
            )
            self.audit.append(
                "call.completed",
                {
                    "call": call_id,
                    "status": status,
                    "result_digest": canonical.digest(raw),
                    "quarantined": quarantined,
                },
                session.id,
            )

    def _issue_warrant(
        self,
        session: Session,
        call_id: str,
        tool: str,
        args: dict[str, Any],
        evidence: list[Evidence],
        approval: dict[str, Any] | None,
    ) -> tuple[str, str]:
        now, ledger, warrant_id = self.clock(), session.ledger, _id("w")
        body = {
            "v": 1,
            "id": warrant_id,
            "aud": self.executor.audience,
            "session": session.id,
            "principal": session.principal,
            "call": call_id,
            "tool": tool,
            "args": canonical.digest(args),
            "policy": self._policy_digest,
            "exposed": ledger.exposed or any(e.verdict in ("tainted", "laundered") for e in evidence),
            "iat": now,
            "exp": now + WARRANT_TTL,
            "ledger": {"size": len(ledger.segments), "root": ledger.root},
            "evidence": [
                {
                    "param": e.param,
                    "kind": e.kind,
                    "value": e.value,
                    "leaf": ledger.segments[e.segment].leaf(),
                    "span": list(e.span) if e.span else None,
                    "birth": e.birth.effective.label if e.birth else None,
                    "proof": ledger.prove(e.segment),
                }
                for e in evidence
                if e.segment is not None and e.verdict == "attested"
            ],
            "approval": approval,
        }
        return warrant.issue(self.keys.warrant, body), warrant_id

    def _announce(self, call_id: str) -> None:
        with self._resolved:
            self._resolved.notify_all()
        self._emit("call", self.describe_call(call_id))

    def _result(self, call_id: str) -> CallResult:
        row = self.db.one("SELECT * FROM calls WHERE id=?", (call_id,))
        if row is None:
            raise NotFound(call_id)
        findings = json.loads(row["decision"])
        stored = json.loads(row["result"]) if row["result"] else {}
        approval = self.db.one("SELECT id FROM approvals WHERE call_id=?", (call_id,))
        integrity = None
        if stored:
            failed = row["status"] == "failed"
            integrity = Integrity.UNTRUSTED if failed else self.policy.tools[row["tool"]].returns.integrity
        return CallResult(
            call_id,
            row["outcome"],
            row["status"],
            stored.get("value"),
            tuple(f["message"] for f in findings if f["outcome"] != "allow"),
            approval["id"] if approval else None,
            integrity.label if integrity is not None else None,
            stored.get("quarantined", False),
        )

    def get_call(self, token: str, call_id: str, wait: float = 0.0) -> CallResult:
        """Let an agent collect the outcome of a call that was waiting for a human."""
        session, _ = self._authenticate(token)
        row = self.db.one("SELECT session FROM calls WHERE id=?", (call_id,))
        if row is None or row["session"] != session.id:
            raise NotFound(call_id)
        deadline = time.monotonic() + min(wait, 60.0)
        with self._resolved:
            while (result := self._result(call_id)).status in ("pending", "executing"):
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                self._resolved.wait(left)
        return result

    # -- policy ---------------------------------------------------------------------------------

    def set_policy(self, policy: Policy, by: str) -> None:
        """Swap policy. Approvals requested under the old policy can no longer be used."""
        self.audit.append("policy.changed", {"by": by, "from": self._policy_digest, "to": policy.digest})
        self.policy, self._policy_digest = policy, policy.digest
        self._emit("policy", {"name": policy.name, "digest": policy.digest})

    def backtest(self, draft: Policy, limit: int = 500) -> dict[str, Any]:
        """Re-decide recent calls under a draft policy, from the facts recorded at the time.

        Labels and parameter roles are baked into those facts, so this predicts changes to roles,
        guards, rules and budgets, not changes to tool labels.
        """
        changes, total = [], 0
        for row in self.db.all("SELECT * FROM calls ORDER BY created DESC LIMIT ?", (limit,)):
            facts = json.loads(row["facts"])
            if not facts:
                continue
            total += 1
            try:
                decision = engine.evaluate(draft, facts)
                after, reasons = decision.outcome.label, decision.reasons
            except engine.EvaluationError as exc:
                after, reasons = "deny", [str(exc)]
            if after != row["outcome"]:
                changes.append(
                    {
                        "call": row["id"],
                        "tool": row["tool"],
                        "before": row["outcome"],
                        "after": after,
                        "reasons": reasons,
                    }
                )
        return {"evaluated": total, "changes": changes}

    # -- views for operators ---------------------------------------------------------------------

    def describe_session(self, session: Session) -> dict[str, Any]:
        outcomes = Counter(
            row["outcome"] for row in self.db.all("SELECT outcome FROM calls WHERE session=?", (session.id,))
        )
        return {
            "id": session.id,
            "principal": session.principal,
            "role": session.role,
            "agent": session.agent,
            "task": dlp.redact(session.task),
            "created": session.created,
            "expires": session.expires,
            "revoked": session.revoked,
            "exposed": session.ledger.exposed,
            "watermark": session.ledger.watermark.label,
            "selection_bits": round(session.selection_bits, 2),
            "outcomes": dict(outcomes),
            "segments": [
                {
                    "n": s.n,
                    "origin": s.origin,
                    "integrity": s.integrity.label,
                    "confidentiality": s.confidentiality.label,
                    "score": s.injection.score,
                    "findings": [{"rule": f.rule, "excerpt": dlp.redact(f.excerpt)} for f in s.injection.findings],
                    "laundered_from": s.laundered_from,
                    "copied_from": s.copied_from,
                    "call_id": s.call_id,
                    "preview": dlp.redact(s.text)[:600],
                }
                for s in session.ledger.segments
            ],
        }

    def get_session(self, session_id: str) -> Session:
        return self._session(session_id)

    def list_sessions(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.db.all("SELECT id FROM sessions ORDER BY created DESC LIMIT ?", (limit,))
        return [self.describe_session(self._session(row["id"])) for row in rows]

    def describe_call(self, call_id: str) -> dict[str, Any]:
        row = self.db.one("SELECT * FROM calls WHERE id=?", (call_id,))
        if row is None:
            raise NotFound(call_id)
        facts = json.loads(row["facts"])
        stored = json.loads(row["result"]) if row["result"] else {}
        for item in facts.get("provenance", []):
            item["excerpt"], item["birth_excerpt"] = self._excerpts(row["session"], item)
        return {
            "id": row["id"],
            "session": row["session"],
            "tool": row["tool"],
            "args": _redacted(json.loads(row["args"])),
            "outcome": row["outcome"],
            "status": row["status"],
            "created": row["created"],
            "findings": json.loads(row["decision"]),
            "facts": {k: v for k, v in facts.items() if k != "args"},
            "result": _redacted(stored.get("value")),
            "quarantined": stored.get("quarantined", False),
            "warrant": row["warrant"],
        }

    def _excerpts(self, session: str, item: dict[str, Any]) -> tuple[Excerpt | None, Excerpt | None]:
        """The passages behind one piece of evidence, for a person to judge: where this session got
        the value, and where the organisation first met it."""
        here = first = None
        if item["span"]:
            segments = self._session(session).ledger.segments
            if item["segment"] < len(segments):  # else the text has been purged
                here = _excerpt(segments[item["segment"]], item["kind"], tuple(item["span"]))
        birth = item["birth"]
        if (
            birth
            and birth["session"] != session
            and self.db.one("SELECT 1 FROM sessions WHERE id=?", (birth["session"],))
        ):
            for segment in self._session(birth["session"]).ledger.segments:
                span = segment.locate(item["kind"], item["value"], item["param"])
                if span:
                    first = _excerpt(segment, item["kind"], span)
                    break
        return here, first

    def list_calls(self, session: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        where, params = ("WHERE session=? ", (session,)) if session else ("", ())
        rows = self.db.all(f"SELECT id FROM calls {where}ORDER BY created DESC LIMIT ?", (*params, limit))  # noqa: S608
        return [self.describe_call(row["id"]) for row in rows]

    def describe_approval(self, approval_id: str) -> dict[str, Any]:
        row = self.db.one("SELECT * FROM approvals WHERE id=?", (approval_id,))
        if row is None:
            raise NotFound(approval_id)
        return {**dict(row), "remember": bool(row["remember"]), "call": self.describe_call(row["call_id"])}

    def list_approvals(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        where, params = ("WHERE status=? ", (status,)) if status else ("", ())
        rows = self.db.all(f"SELECT id FROM approvals {where}ORDER BY created DESC LIMIT ?", (*params, limit))  # noqa: S608
        return [self.describe_approval(row["id"]) for row in rows]


class _Refused(Exception):
    """A request refused before policy evaluation. The message is safe to show the agent."""
