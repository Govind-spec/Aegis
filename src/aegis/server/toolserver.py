"""Tools behind HTTP. The tool server and the gateway can run on different machines: the only thing
they share is the gateway's *public* key, so nothing on the tool side can mint a warrant."""

from __future__ import annotations

import time
from typing import Any, Protocol

import httpx
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from ..core.executor import ToolError, ToolSpec
from ..core.warrant import WarrantError


class ToolHost(Protocol):
    audience: str

    def catalog(self) -> list[ToolSpec]: ...

    def execute(self, tool: str, args: dict[str, Any], warrant: str | None = None) -> Any: ...


class Invocation(BaseModel):
    tool: str
    args: dict[str, Any]


def create_tool_app(host: ToolHost) -> FastAPI:
    app = FastAPI(title="Aegis-protected tool server", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/tools")
    def tools() -> dict[str, Any]:
        return {
            "audience": host.audience,
            "tools": [
                {"name": t.name, "description": t.description, "input_schema": t.input_schema} for t in host.catalog()
            ],
        }

    @app.post("/invoke")
    def invoke(body: Invocation, x_aegis_warrant: str | None = Header(default=None)) -> dict[str, Any]:
        try:
            return {"result": host.execute(body.tool, body.args, x_aegis_warrant)}
        except WarrantError as exc:
            raise HTTPException(403, {"kind": "warrant", "message": str(exc)}) from exc
        except ToolError as exc:
            raise HTTPException(422, {"kind": "tool", "message": str(exc)}) from exc

    return app


class HttpExecutor:
    """Gateway-side client for a remote tool server."""

    def __init__(self, base_url: str, client: httpx.Client | None = None, wait: float = 0.0) -> None:
        """``wait`` is for how many seconds to keep trying: the two processes are often started
        together, and either may be ready first."""
        self._http = client or httpx.Client(base_url=base_url, timeout=30.0, follow_redirects=False)
        deadline = time.monotonic() + wait
        while True:
            try:
                response = self._http.get("/tools")
                break
            except httpx.TransportError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.2)
        response.raise_for_status()
        self.audience: str = response.json()["audience"]

    def catalog(self) -> list[ToolSpec]:
        response = self._http.get("/tools")
        response.raise_for_status()
        return [ToolSpec(**item) for item in response.json()["tools"]]

    def execute(self, tool: str, args: dict[str, Any], warrant: str) -> Any:
        try:
            response = self._http.post(
                "/invoke", json={"tool": tool, "args": args}, headers={"x-aegis-warrant": warrant}
            )
        except httpx.HTTPError as exc:
            raise ToolError(f"tool server unreachable: {type(exc).__name__}") from exc
        if response.status_code == 200:
            return response.json()["result"]
        try:
            detail = response.json()["detail"]
            message = str(detail["message"])
        except (ValueError, KeyError, TypeError):
            detail, message = {}, f"HTTP {response.status_code}"
        if response.status_code == 403 and detail.get("kind") == "warrant":
            raise WarrantError(message)
        raise ToolError(message)
