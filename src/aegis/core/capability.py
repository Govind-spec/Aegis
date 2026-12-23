"""Session capabilities: macaroon-style bearer tokens that can only ever be narrowed.

A holder can add a caveat offline (for example before handing work to a sub-agent) but cannot
remove one, because each caveat re-keys the HMAC chain. All derived tokens share the session's
ledger, so a sub-agent inherits its parent's taint.

Construction: Birgisson et al., "Macaroons" (NDSS 2014).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any

from . import canonical

PREFIX = "aegis1"


class CapabilityError(Exception):
    """The token is invalid, expired, or does not cover the request."""


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _mac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


@dataclass(frozen=True)
class Capability:
    session: str
    caveats: tuple[dict[str, Any], ...]
    signature: bytes

    @classmethod
    def mint(cls, root_key: bytes, session: str, caveats: list[dict[str, Any]]) -> Capability:
        token = cls(session, (), _mac(root_key, b"aegis/capability/v1\n" + session.encode()))
        for caveat in caveats:
            token = token.attenuate(caveat)
        return token

    def attenuate(self, caveat: dict[str, Any]) -> Capability:
        """Return a strictly weaker token. Needs no key and no network."""
        return Capability(self.session, (*self.caveats, caveat), _mac(self.signature, canonical.encode(caveat)))

    def serialize(self) -> str:
        body = canonical.encode({"s": self.session, "c": list(self.caveats)})
        return f"{PREFIX}.{_b64(body)}.{_b64(self.signature)}"

    @classmethod
    def parse(cls, text: str) -> Capability:
        try:
            prefix, body, signature = text.split(".")
            if prefix != PREFIX or len(text) > 16_384:
                raise ValueError("bad prefix or length")
            data = json.loads(_unb64(body))
            caveats = data["c"]
            if not isinstance(data["s"], str) or not all(isinstance(c, dict) for c in caveats):
                raise ValueError("bad body")
            return cls(data["s"], tuple(caveats), _unb64(signature))
        except (ValueError, KeyError, TypeError) as exc:
            raise CapabilityError("malformed capability") from exc

    def verify(self, root_key: bytes) -> None:
        expected = Capability.mint(root_key, self.session, list(self.caveats))
        if not hmac.compare_digest(expected.signature, self.signature):
            raise CapabilityError("capability signature does not verify")

    def authorize(self, tool: str, effect: str, args: dict[str, Any], now: float) -> None:
        """Every caveat must hold. A caveat this version does not understand fails closed."""
        for caveat in self.caveats:
            for key, value in caveat.items():
                match key:
                    case "exp":
                        ok = isinstance(value, int | float) and now < value
                    case "tools":
                        ok = isinstance(value, list) and any(fnmatchcase(tool, str(p)) for p in value)
                    case "effects":
                        ok = isinstance(value, list) and effect in value
                    case "args":
                        ok = isinstance(value, dict) and all(
                            args.get(name) in allowed for name, allowed in value.items()
                        )
                    case "agent":
                        ok = True  # a label for the audit trail
                    case _:
                        raise CapabilityError(f"unknown caveat {key!r}")
                if not ok:
                    raise CapabilityError(f"capability does not cover this call ({key})")

    @property
    def agent(self) -> str | None:
        labels = [str(c["agent"]) for c in self.caveats if "agent" in c]
        return " > ".join(labels) or None
