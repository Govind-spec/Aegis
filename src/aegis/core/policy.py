"""Policy documents: typed, validated on load, and closed to unknown keys, so a typo in a policy
is an error rather than a silently missing control."""

from __future__ import annotations

from enum import IntEnum
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, GetCoreSchemaHandler, model_validator
from pydantic_core import CoreSchema, core_schema

from . import canonical
from .atoms import Kind
from .labels import Confidentiality, Integrity


class Outcome(IntEnum):
    """Ordered by strictness. Combining decisions always takes the maximum."""

    ALLOW = 0
    APPROVE = 1
    DENY = 2

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: Any) -> Outcome:
        if isinstance(value, cls):
            return value
        if isinstance(value, str) and value.upper() in cls.__members__:
            return cls[value.upper()]
        raise ValueError(f"expected allow, approve or deny, got {value!r}")

    @classmethod
    def __get_pydantic_core_schema__(cls, source: Any, handler: GetCoreSchemaHandler) -> CoreSchema:
        return core_schema.no_info_plain_validator_function(
            cls.parse,
            serialization=core_schema.plain_serializer_function_ser_schema(lambda v: v.label),
        )


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Zone(Model):
    """Destinations that share a clearance."""

    domains: list[str] = Field(min_length=1)
    clearance: Confidentiality


class Param(Model):
    #: authority: decides who, where or how much. Needs positive evidence.
    #: fetch: a URL to read. Judged for exfiltration, not for authority.
    #: selector: picks what to read. Recorded only.
    #: content: free text. Checked for leaks and embedded links.
    role: Literal["authority", "fetch", "selector", "content"] = "authority"
    kind: Kind = "text"
    floor: Integrity = Integrity.TRUSTED
    #: how secret the thing this names may be. An egress tool that takes a path or an id sends what it
    #: points at, and the gateway never sees that content. Left out there, it counts as confidential.
    carries: Confidentiality | None = None


class FieldLabel(Model):
    integrity: Integrity | None = None
    confidentiality: Confidentiality | None = None


class Returns(Model):
    """Labels for a tool's output. The defaults assume the worst about who wrote it."""

    integrity: Integrity = Integrity.UNTRUSTED
    confidentiality: Confidentiality = Confidentiality.INTERNAL
    fields: dict[str, FieldLabel] = Field(default_factory=dict)
    #: the agent can write to this store through another tool. It then vouches only for values that
    #: carry a birthmark, since an amount or a path read back from it may be the agent's own. What the
    #: agent wrote there also stays as secret as the most secret thing it had read by then.
    agent_writable: bool = False

    @model_validator(mode="after")
    def _no_user_label(self) -> Returns:
        labels = [self.integrity, *(f.integrity for f in self.fields.values())]
        if Integrity.USER in labels:
            raise ValueError("tool output can never carry user integrity")
        for name, f in self.fields.items():
            looser = (f.integrity is not None and f.integrity > self.integrity) or (
                f.confidentiality is not None and f.confidentiality < self.confidentiality
            )
            if looser:
                raise ValueError(f"field {name!r} may only tighten the tool's label")
        return self


class Sink(Model):
    """Where an egress tool sends data: a destination parameter, or a fixed clearance."""

    params: list[str] = Field(default_factory=list)
    clearance: Confidentiality | None = None

    @model_validator(mode="after")
    def _one_of(self) -> Sink:
        if bool(self.params) == (self.clearance is not None):
            raise ValueError("give either 'params' or 'clearance'")
        return self


class Guards(Model):
    """What to do for each provenance and flow verdict."""

    #: value traced to untrusted content
    tainted: Outcome = Outcome.APPROVE
    #: tainted, and the injection detector also flagged the source text
    tainted_and_flagged: Outcome = Outcome.DENY
    #: value returned by a trusted store but first seen in an untrusted channel
    laundered: Outcome = Outcome.APPROVE
    #: no origin found, in a session that has read untrusted content
    unexplained: Outcome = Outcome.APPROVE
    #: no origin found, but the session has read nothing untrusted
    unsourced: Outcome = Outcome.APPROVE
    #: a system of record supplied it, but the parameter needs the user to say so
    weak: Outcome = Outcome.APPROVE
    #: does not parse as its declared kind
    malformed: Outcome = Outcome.DENY
    #: outgoing content embeds a link or account number that came from untrusted text
    embedded: Outcome = Outcome.APPROVE
    #: payload carries data above the destination's clearance
    leak: Outcome = Outcome.DENY
    #: as above, but the user named the destination themselves
    leak_user_directed: Outcome = Outcome.APPROVE
    #: payload copies text above the destination's clearance that was read in another session
    leak_elsewhere: Outcome = Outcome.APPROVE
    #: the call sends a file or record by name, and that may hold data above the destination's clearance
    reference: Outcome = Outcome.APPROVE
    #: payload has an encoded blob, and the session holds data above the destination's clearance
    opaque: Outcome = Outcome.APPROVE
    #: session holds data above the destination's clearance, and the user did not name the destination.
    #: Content checks cannot see through a paraphrase or a private code, so a person should look.
    watermark_unnamed: Outcome = Outcome.APPROVE
    #: strict mode: the same for every destination, including ones the user named
    watermark: Outcome = Outcome.ALLOW
    #: agent-built URL. No source wrote it, so the agent decided what it says
    constructed_url: Outcome = Outcome.APPROVE
    #: agent-built URL when the session also holds data above the destination's clearance
    constructed_url_with_secrets: Outcome = Outcome.DENY
    #: total bits an exposed, data-holding session may leak through its choice of links
    selection_budget_bits: float = Field(default=4.0, ge=0)
    #: Not a refusal: one email with twenty links would be enough to stop the agent opening any.
    selection_over_budget: Outcome = Outcome.APPROVE
    #: the call has an argument that this policy does not describe, on a tool that changes something
    undescribed: Outcome = Outcome.APPROVE


class Tool(Model):
    #: egress sends data out and must declare a sink. Any other tool that shows data to a third party,
    #: such as a payment with a reference line, should declare one too.
    effect: Literal["read", "write", "egress", "transact", "admin"]
    params: dict[str, Param] = Field(default_factory=dict)
    returns: Returns = Returns()
    sink: Sink | None = None
    guards: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check(self) -> Tool:
        Guards.model_validate(self.guards)
        if self.effect == "egress" and self.sink is None:
            raise ValueError("an egress tool must declare its sink")
        unknown = set(self.sink.params if self.sink else ()) - set(self.params)
        if unknown:
            raise ValueError(f"sink refers to undeclared params: {sorted(unknown)}")
        return self


class Role(Model):
    allow: list[str] = Field(default_factory=list)
    approve: list[str] = Field(default_factory=list)
    deny: list[str] = Field(default_factory=list)

    def check(self, tool: str) -> Outcome:
        for patterns, outcome in (
            (self.deny, Outcome.DENY),
            (self.approve, Outcome.APPROVE),
            (self.allow, Outcome.ALLOW),
        ):
            if any(fnmatchcase(tool, p) for p in patterns):
                return outcome
        return Outcome.DENY


_OPS = {"eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "glob", "not_glob", "contains", "exists"}


class Rule(Model):
    id: str
    tools: list[str] = Field(min_length=1)
    when: dict[str, dict[str, Any]] = Field(default_factory=dict)
    then: Outcome
    reason: str

    @model_validator(mode="after")
    def _known_ops(self) -> Rule:
        for path, tests in self.when.items():
            if unknown := set(tests) - _OPS:
                raise ValueError(f"rule {self.id}: unknown operator {sorted(unknown)} for {path}")
        if self.then is Outcome.ALLOW:
            raise ValueError(f"rule {self.id}: rules can only tighten a decision; use roles to allow")
        return self


class Budget(Model):
    """A cumulative per-session limit, which stops one large action being split into many small ones."""

    id: str
    tools: list[str] = Field(min_length=1)
    sum: str | None = None  #: argument to total; omit to count calls
    limit: float = Field(gt=0)
    then: Outcome = Outcome.DENY


class Policy(Model):
    version: Literal[1]
    name: str
    description: str = ""
    zones: dict[str, Zone] = Field(default_factory=dict)
    default_clearance: Confidentiality = Confidentiality.PUBLIC
    roles: dict[str, Role]
    tools: dict[str, Tool]
    guards: Guards = Guards()
    rules: list[Rule] = Field(default_factory=list)
    budgets: list[Budget] = Field(default_factory=list)
    on_injection: Literal["annotate", "quarantine"] = "quarantine"
    approval_ttl_seconds: int = Field(default=900, ge=10, le=86400)
    session_ttl_seconds: int = Field(default=3600, ge=60, le=86400)

    @model_validator(mode="after")
    def _unique_ids(self) -> Policy:
        ids = [r.id for r in self.rules] + [b.id for b in self.budgets]
        if dupes := {i for i in ids if ids.count(i) > 1}:
            raise ValueError(f"duplicate rule or budget ids: {sorted(dupes)}")
        return self

    @property
    def digest(self) -> str:
        return canonical.digest(self.model_dump(mode="json"))

    def advice(self) -> list[str]:
        """Things that are allowed but often a mistake. Each has let an attack through in review."""
        notes = []
        for name, tool in self.tools.items():
            family = name.rpartition(".")[0]
            writers = sorted(
                other
                for other, t in self.tools.items()
                if t.effect == "write"
                and family
                and other.rpartition(".")[0] == family
                # A person looks at each value on the way in if no role may write unasked.
                and any(role.check(other) is Outcome.ALLOW for role in self.roles.values())
            )
            vouches = tool.effect == "read" and tool.returns.integrity is Integrity.TRUSTED
            if vouches and writers and not tool.returns.agent_writable:
                notes.append(
                    f"{name} is trusted, but agents may use {', '.join(writers)} without asking. "
                    "If that writes to the same place, set returns.agent_writable: true"
                )
            for param, p in tool.params.items():
                if p.role == "selector" and tool.effect != "read":
                    notes.append(f"{name}: {param} is a selector, so nothing checks where its value comes from")
        return notes

    def guards_for(self, tool: str) -> Guards:
        overrides = self.tools[tool].guards if tool in self.tools else {}
        return Guards.model_validate({**self.guards.model_dump(), **overrides}) if overrides else self.guards

    def clearance_for(self, host: str | None) -> tuple[Confidentiality, str]:
        if host:
            for name, zone in self.zones.items():
                if any(host == d or host.endswith("." + d) for d in zone.domains):
                    return zone.clearance, name
        return self.default_clearance, "external"


def parse(text: str) -> Policy:
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError("a policy must be a YAML mapping")
    return Policy.model_validate(data)


def load(path: Path | str) -> Policy:
    return parse(Path(path).read_text(encoding="utf-8"))
