"""HTTP API and dashboard.

Three kinds of caller, three credentials, no overlap:

* **host**: the application that owns the user relationship. Opens sessions, relays user messages.
* **agent**: holds a session capability. Can list tools, make calls and collect their results.
* **operator**: a human. Approves, edits policy, reads the audit log.

An agent credential is useless on operator routes, which is what stops an agent approving itself.

The demo is the one exception to signing in: its company is simulated and it listens on this machine only,
so it hands its operator token to the dashboard. ``create_app`` refuses to do that without the simulator.
"""

from __future__ import annotations

import hmac
import json
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field, ValidationError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .. import __version__
from ..core import policy as policy_module
from ..core.gateway import Conflict, Gateway, NotFound, Unauthorized
from . import tamper
from .events import EventHub
from .lab import Lab, LabBusy

STATIC = Path(__file__).parent / "static"
MAX_BODY = 1_000_000

_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


class OpenSession(BaseModel):
    principal: str = Field(min_length=1, max_length=200)
    role: str
    task: str = Field(default="", max_length=20_000)
    agent: str = Field(default="agent", max_length=200)


class Message(BaseModel):
    text: str = Field(min_length=1, max_length=20_000)


class Call(BaseModel):
    tool: str = Field(max_length=200)
    args: dict[str, Any] = Field(default_factory=dict)


class Resolution(BaseModel):
    approve: bool
    note: str = Field(default="", max_length=500)
    remember: bool = False


class PolicyText(BaseModel):
    yaml: str = Field(max_length=200_000)


class LabRun(BaseModel):
    pace: float = Field(default=0.6, ge=0, le=5)
    wait_for_human: float = Field(default=60, ge=0, le=60)


class TamperRequest(BaseModel):
    kind: Literal["edit", "delete", "truncate", "reorder", "rewrite"]


def _bearer(authorization: str | None) -> str:
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(401, "missing bearer token")
    return token


def _capability(authorization: Annotated[str | None, Header()] = None) -> str:
    return _bearer(authorization)


Token = Annotated[str, Depends(_capability)]


def create_app(
    gateway: Gateway,
    *,
    lab: Callable[[EventHub], Lab] | None = None,
    operator: str = "operator",
    allowed_hosts: list[str] | None = None,
    benchmarks: Path | None = None,
    policy_text: str | None = None,
    open_access: bool = False,
) -> FastAPI:
    if open_access and lab is None:
        raise ValueError("only the simulated company may be open to anyone on this machine")
    hub = EventHub()
    laboratory = lab(hub) if lab else None

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        unsubscribe = gateway.subscribe(hub.publish)
        yield
        unsubscribe()
        gateway.audit.checkpoint()

    app = FastAPI(
        title="Aegis", version=__version__, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan
    )

    @app.middleware("http")
    async def harden(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        length = request.headers.get("content-length")
        if request.method in ("POST", "PUT", "PATCH") and (
            not length or not length.isdigit() or int(length) > MAX_BODY
        ):
            return JSONResponse({"detail": "body too large or of unknown length"}, 413)
        response = await call_next(request)
        for name, value in _HEADERS.items():
            response.headers.setdefault(name, value)
        if request.url.path.startswith("/v1"):
            response.headers["Cache-Control"] = "no-store"
        return response

    # Outermost: a DNS-rebinding page reaches 127.0.0.1 but cannot forge the Host header.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts or ["127.0.0.1", "localhost", "testserver"])

    @app.exception_handler(Unauthorized)
    async def _unauthorized(_: Request, __: Exception) -> JSONResponse:
        return JSONResponse({"detail": "unauthorized"}, 401)

    @app.exception_handler(NotFound)
    async def _not_found(_: Request, __: Exception) -> JSONResponse:
        return JSONResponse({"detail": "not found"}, 404)

    @app.exception_handler(Conflict)
    async def _conflict(_: Request, exc: Exception) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, 409)

    def require(expected: str) -> Callable[..., None]:
        def check(authorization: Annotated[str | None, Header()] = None) -> None:
            if not hmac.compare_digest(_bearer(authorization).encode(), expected.encode()):
                raise HTTPException(401, "unauthorized")

        return check

    host_only = [Depends(require(gateway.keys.host_token))]
    operator_only = [Depends(require(gateway.keys.operator_token))]

    @app.get("/healthz")
    def health() -> dict[str, Any]:
        return {"ok": True, "version": __version__}

    # Other sites cannot read the answer: no CORS header is sent, and the Host check stops DNS rebinding.
    @app.get("/v1/sign-in")
    def sign_in() -> dict[str, str | None]:
        return {"token": gateway.keys.operator_token if open_access else None}

    # -- host -----------------------------------------------------------------------------------

    @app.post("/v1/sessions", dependencies=host_only, status_code=201)
    def open_session(body: OpenSession) -> dict[str, Any]:
        try:
            session, token = gateway.open_session(body.principal, body.role, body.task, body.agent)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        return {"session": session.id, "token": token, "expires": session.expires}

    @app.post("/v1/sessions/{session_id}/messages", dependencies=host_only, status_code=204)
    def add_message(session_id: str, body: Message) -> None:
        gateway.add_user_message(session_id, body.text)

    # -- agent ----------------------------------------------------------------------------------

    @app.get("/v1/tools")
    def list_tools(token: Token) -> list[dict[str, Any]]:
        return gateway.tools_for(token)

    @app.post("/v1/calls")
    def make_call(body: Call, token: Token) -> dict[str, Any]:
        return gateway.call(token, body.tool, body.args).public()

    @app.get("/v1/calls/{call_id}")
    def get_call(call_id: str, token: Token, wait: Annotated[float, Query(ge=0, le=60)] = 0) -> dict[str, Any]:
        return gateway.get_call(token, call_id, wait).public()

    # -- operator -------------------------------------------------------------------------------

    @app.get("/v1/ops/overview", dependencies=operator_only)
    def overview() -> dict[str, Any]:
        gateway.expire_approvals()
        outcomes = {
            r["outcome"]: r["n"] for r in gateway.db.all("SELECT outcome, COUNT(*) AS n FROM calls GROUP BY outcome")
        }
        guards: dict[str, int] = {}
        for row in gateway.db.all("SELECT decision FROM calls WHERE outcome!='allow' ORDER BY created DESC LIMIT 2000"):
            for guard in {f["guard"].split(":")[0] for f in json.loads(row["decision"]) if f["outcome"] != "allow"}:
                guards[guard] = guards.get(guard, 0) + 1
        pending = gateway.db.one("SELECT COUNT(*) AS n FROM approvals WHERE status='pending'")
        return {
            "version": __version__,
            "policy": {"name": gateway.policy.name, "digest": gateway.policy.digest},
            "outcomes": outcomes,
            "guards": guards,
            "pending": pending["n"] if pending else 0,
            "birthmarks": gateway.birthmarks.count(),
            "audit": {"entries": gateway.audit.size, "checkpoints": len(gateway.audit.checkpoints())},
            "lab": laboratory is not None,
            "now": time.time(),
        }

    @app.get("/v1/ops/calls", dependencies=operator_only)
    def calls(session: str | None = None, limit: Annotated[int, Query(ge=1, le=500)] = 100) -> list[dict[str, Any]]:
        return gateway.list_calls(session, limit)

    @app.get("/v1/ops/calls/{call_id}", dependencies=operator_only)
    def call_detail(call_id: str) -> dict[str, Any]:
        return gateway.describe_call(call_id)

    @app.get("/v1/ops/sessions/{session_id}", dependencies=operator_only)
    def session_detail(session_id: str) -> dict[str, Any]:
        return gateway.describe_session(gateway.get_session(session_id))

    @app.get("/v1/ops/sessions", dependencies=operator_only)
    def sessions(limit: Annotated[int, Query(ge=1, le=200)] = 40) -> list[dict[str, Any]]:
        return gateway.list_sessions(limit)

    @app.post("/v1/ops/sessions/{session_id}/revoke", dependencies=operator_only, status_code=204)
    def revoke(session_id: str) -> None:
        gateway.revoke_session(session_id, operator)

    @app.get("/v1/ops/approvals", dependencies=operator_only)
    def approvals(status: str | None = None) -> list[dict[str, Any]]:
        gateway.expire_approvals()
        return gateway.list_approvals(status)

    @app.post("/v1/ops/approvals/{approval_id}", dependencies=operator_only)
    def resolve(approval_id: str, body: Resolution) -> dict[str, Any]:
        return gateway.resolve_approval(approval_id, body.approve, operator, body.note, body.remember).public()

    @app.get("/v1/ops/tools", dependencies=operator_only)
    def tools() -> list[dict[str, Any]]:
        policies = gateway.policy.tools
        return [
            {**t, "policy": policies[t["name"]].model_dump(mode="json") if t["name"] in policies else None}
            for t in gateway.tools()
        ]

    @app.post("/v1/ops/tools/{tool}/approve", dependencies=operator_only, status_code=204)
    def approve_tool(tool: str) -> None:
        gateway.approve_tool(tool, operator)

    def parse_policy(text: str) -> policy_module.Policy:
        try:
            return policy_module.parse(text)
        except (ValidationError, ValueError, yaml.YAMLError) as exc:
            if isinstance(exc, ValidationError):
                problems = [f"{'.'.join(map(str, e['loc'])) or 'policy'}: {e['msg']}" for e in exc.errors()]
            else:
                problems = [str(exc)]
            raise HTTPException(422, {"problems": problems}) from exc

    # Prefer the operator's own file, comments included, over a dump of the parsed policy.
    source = {"yaml": policy_text or yaml.safe_dump(gateway.policy.model_dump(mode="json"), sort_keys=False, width=110)}

    @app.get("/v1/ops/policy", dependencies=operator_only)
    def get_policy() -> dict[str, Any]:
        return {"yaml": source["yaml"], "digest": gateway.policy.digest, "name": gateway.policy.name}

    @app.put("/v1/ops/policy", dependencies=operator_only)
    def put_policy(body: PolicyText) -> dict[str, Any]:
        parsed = parse_policy(body.yaml)
        gateway.set_policy(parsed, operator)
        source["yaml"] = body.yaml
        return {"digest": parsed.digest, "name": parsed.name}

    @app.post("/v1/ops/policy/backtest", dependencies=operator_only)
    def backtest(body: PolicyText) -> dict[str, Any]:
        return gateway.backtest(parse_policy(body.yaml))

    @app.get("/v1/ops/audit", dependencies=operator_only)
    def audit(before: int | None = None, limit: Annotated[int, Query(ge=1, le=500)] = 100) -> dict[str, Any]:
        end = min(before, gateway.audit.size) if before is not None else gateway.audit.size
        start = max(0, end - limit)
        entries = gateway.audit.entries(start, end - start)
        return {
            "entries": [e.public() for e in reversed(entries)],
            "size": gateway.audit.size,
            "checkpoints": [c.public() for c in gateway.audit.checkpoints()][-50:],
        }

    @app.post("/v1/ops/audit/verify", dependencies=operator_only)
    def verify() -> dict[str, Any]:
        gateway.audit.checkpoint()
        return gateway.audit.verify().public()

    @app.post("/v1/ops/audit/tamper", dependencies=operator_only)
    def simulate_tampering(body: TamperRequest) -> dict[str, Any]:
        gateway.audit.checkpoint()
        return tamper.simulate(gateway.audit, body.kind, gateway.keys.audit_public)

    @app.get("/v1/ops/audit/keys", dependencies=operator_only)
    def keys() -> dict[str, str]:
        return {
            "audit": gateway.keys.audit_public.public_bytes_raw().hex(),
            "warrant": gateway.keys.warrant_public.public_bytes_raw().hex(),
        }

    @app.get("/v1/ops/events", dependencies=operator_only)
    async def events() -> StreamingResponse:
        return StreamingResponse(hub.stream(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"})

    @app.get("/v1/ops/benchmarks", dependencies=operator_only)
    def benchmark_results() -> dict[str, Any]:
        if not benchmarks or not benchmarks.is_dir():
            return {}
        return {p.stem: json.loads(p.read_text()) for p in sorted(benchmarks.glob("*.json"))}

    @app.get("/v1/ops/lab", dependencies=operator_only)
    def lab_scenarios() -> list[dict[str, Any]]:
        return laboratory.scenarios() if laboratory else []

    @app.post("/v1/ops/lab/{scenario_id}", dependencies=operator_only, status_code=202)
    def lab_run(scenario_id: str, body: LabRun) -> dict[str, str]:
        if laboratory is None:
            raise HTTPException(404, "the lab only runs against the simulated company")
        try:
            laboratory.start(scenario_id, body.pace, body.wait_for_human)
        except KeyError as exc:
            raise HTTPException(404, "no such scenario") from exc
        except LabBusy as exc:
            raise HTTPException(409, "a scenario is already running") from exc
        return {"status": "started"}

    # -- dashboard ------------------------------------------------------------------------------

    @app.get("/{path:path}", include_in_schema=False)
    def static(path: str) -> Response:
        if path.startswith("v1/"):
            raise HTTPException(404)
        target = (STATIC / path).resolve()
        if path and target.is_file() and target.is_relative_to(STATIC.resolve()):
            return FileResponse(target)
        index = STATIC / "index.html"
        if not index.is_file():
            return JSONResponse({"detail": "dashboard not built: run `npm run build` in dashboard/"}, 404)
        return FileResponse(index)

    return app
