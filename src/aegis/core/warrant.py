"""Evidence-carrying execution warrants.

A tool never acts on the word of an agent. It acts on a warrant: a short-lived, single-use,
Ed25519-signed statement from the gateway that names the exact call and carries, for every
authority-bearing argument, the evidence for it: which ledger segment supplied the value, who could
have written that segment, and a Merkle proof that the segment's label was committed beforehand.

``WarrantVerifier`` runs inside the tool server and depends only on this file, ``canonical``,
``merkle`` and ``atoms``. It re-derives the authority values from the arguments it is about to
execute and checks each against *its own* requirements. A tool owner's integrity floor therefore
holds even if the gateway's policy is misconfigured.
"""

from __future__ import annotations

import base64
import json
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import canonical, merkle
from .atoms import GLOBAL_KINDS, canon, split_values
from .labels import Integrity

PREFIX = "aw1"
_DOMAIN = b"aegis/warrant/v1\n"
MAX_CLOCK_SKEW = 5.0


class WarrantError(Exception):
    """The tool must not execute."""


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def issue(key: Ed25519PrivateKey, body: dict[str, Any]) -> str:
    payload = canonical.encode(body)
    return f"{PREFIX}.{_b64(payload)}.{_b64(key.sign(_DOMAIN + payload))}"


def effect_digest(session: str, tool: str, args: dict[str, Any]) -> str:
    return canonical.digest({"session": session, "tool": tool, "args": args})


@dataclass(frozen=True)
class Requirement:
    """What a tool owner demands, independent of gateway policy: param -> (kind, floor)."""

    authority: dict[str, tuple[str, Integrity]] = field(default_factory=dict)
    #: accept values with no evidence when the session had read nothing untrusted
    accept_unexposed: bool = False
    #: accept values a human approved for exactly this call
    accept_human: bool = True


class WarrantVerifier:
    def __init__(
        self,
        public_key: Ed25519PublicKey,
        audience: str,
        requirements: dict[str, Requirement],
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._key, self._audience, self._requirements = public_key, audience, requirements
        self._clock = clock
        self._spent: dict[str, float] = {}
        # Spent warrants are remembered in memory only, so refuse any that a previous process might
        # already have honoured.
        self._started = clock()
        self._sweep_at = 0.0
        self._lock = threading.Lock()

    def verify(self, token: str | None, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        """Return the warrant body, or raise. A successful return spends the warrant."""
        if not token:
            raise WarrantError("no warrant presented")
        try:
            prefix, encoded, signature = token.split(".")
            payload = _unb64(encoded)
            if prefix != PREFIX:
                raise ValueError(prefix)
            self._key.verify(_unb64(signature), _DOMAIN + payload)
            body: dict[str, Any] = json.loads(payload)
        except (ValueError, InvalidSignature) as exc:
            raise WarrantError("warrant is malformed or its signature is invalid") from exc

        now = self._clock()
        if body.get("aud") != self._audience:
            raise WarrantError("warrant was issued for a different tool server")
        if not body["iat"] - MAX_CLOCK_SKEW <= now < body["exp"]:
            raise WarrantError("warrant has expired or is not yet valid")
        if body["iat"] < self._started:
            raise WarrantError("warrant was issued before this tool server started; ask again")
        if body["tool"] != tool:
            raise WarrantError(f"warrant is for {body['tool']}, not {tool}")
        if body["args"] != canonical.digest(args):
            raise WarrantError("arguments differ from the ones that were authorised")
        requirement = self._requirements.get(tool)
        if requirement is None:
            raise WarrantError(f"tool server has no requirement declared for {tool}")
        self._check_evidence(body, requirement, tool, args)

        with self._lock:
            if now >= self._sweep_at:
                self._spent = {k: exp for k, exp in self._spent.items() if exp > now}
                self._sweep_at = now + 1
            if body["id"] in self._spent:
                raise WarrantError("warrant was already used")
            self._spent[body["id"]] = body["exp"]
        return body

    def _check_evidence(self, body: dict[str, Any], requirement: Requirement, tool: str, args: dict[str, Any]) -> None:
        human = body.get("approval") or {}
        approved = (
            requirement.accept_human
            and bool(human.get("approver"))
            and human.get("effect") == effect_digest(body["session"], tool, args)
        )
        if approved:
            return
        for param, (kind, floor) in requirement.authority.items():
            for raw in split_values(kind, args.get(param)):
                value = canon(kind, raw)
                evidence = next((e for e in body["evidence"] if e["param"] == param and e["value"] == value), None)
                if value is not None and evidence and self._supports(body, evidence, kind, floor):
                    continue
                if value is not None and requirement.accept_unexposed and body.get("exposed") is False:
                    continue
                raise WarrantError(f"no sufficient evidence for {param}")

    @staticmethod
    def _supports(body: dict[str, Any], evidence: dict[str, Any], kind: str, floor: Integrity) -> bool:
        leaf = evidence["leaf"]
        integrity = Integrity.parse(leaf["integrity"])
        if kind in GLOBAL_KINDS and evidence.get("birth"):
            integrity = min(integrity, Integrity.parse(evidence["birth"])) if integrity < Integrity.USER else integrity
        return (
            leaf["session"] == body["session"]
            and integrity >= floor
            and merkle.verify_inclusion(
                merkle.leaf_hash(canonical.encode(leaf)),
                leaf["n"],
                body["ledger"]["size"],
                [bytes.fromhex(h) for h in evidence["proof"]],
                bytes.fromhex(body["ledger"]["root"]),
            )
        )
