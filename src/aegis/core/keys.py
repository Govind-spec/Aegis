"""Key material. Separate keys per purpose, so a leak of one does not forge the others."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


@dataclass(frozen=True)
class KeyRing:
    warrant: Ed25519PrivateKey  #: signs execution warrants; tools hold the public half
    audit: Ed25519PrivateKey  #: signs audit checkpoints
    capability: bytes  #: root HMAC key for session capabilities
    birthmark: bytes  #: keys the hashes in the birthmark registry
    operator_token: str  #: authenticates humans: dashboard, approvals, policy
    host_token: str  #: authenticates the host application that opens sessions

    @property
    def warrant_public(self) -> Ed25519PublicKey:
        return self.warrant.public_key()

    @property
    def audit_public(self) -> Ed25519PublicKey:
        return self.audit.public_key()

    @classmethod
    def ephemeral(cls) -> KeyRing:
        return cls(
            Ed25519PrivateKey.generate(),
            Ed25519PrivateKey.generate(),
            secrets.token_bytes(32),
            secrets.token_bytes(32),
            secrets.token_urlsafe(32),
            secrets.token_urlsafe(32),
        )

    @classmethod
    def load(cls, directory: Path) -> KeyRing:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)

        def secret(name: str) -> bytes:
            path = directory / name
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                data = bytes.fromhex(path.read_text().strip())
                if len(data) != 32:
                    raise ValueError(f"corrupt key file: {path}") from None
                return data
            data = secrets.token_bytes(32)
            with os.fdopen(fd, "w") as handle:
                handle.write(data.hex())
            return data

        return cls(
            Ed25519PrivateKey.from_private_bytes(secret("warrant.key")),
            Ed25519PrivateKey.from_private_bytes(secret("audit.key")),
            secret("capability.key"),
            secret("birthmark.key"),
            secret("operator.token").hex(),
            secret("host.token").hex(),
        )
