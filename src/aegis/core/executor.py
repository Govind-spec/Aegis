"""The seam between the gateway and whatever actually runs tools."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any] = field(default_factory=lambda: {"type": "object"})


class ToolError(Exception):
    """The tool ran and reported a failure. The message is treated as tool output, so untrusted."""


class Executor(Protocol):
    audience: str

    def catalog(self) -> list[ToolSpec]: ...

    def execute(self, tool: str, args: dict[str, Any], warrant: str) -> Any: ...
