"""Ed25519 signing for the trace ledger.

A minimal subset of the broker's `crypto.py`, enough for the Phase-0 ledger:
generate / load / save a node key, sign and verify canonical bytes. When
`bulletproof-core` is extracted, this is replaced by the broker's full
implementation (which also handles JWKS, did:key and SPIFFE).
"""

from __future__ import annotations

from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


class SigningKey:
    """An Ed25519 keypair that signs the ledger's canonical record bytes."""

    def __init__(self, private: ed25519.Ed25519PrivateKey):
        self._private = private
        self._public = private.public_key()

    @classmethod
    def generate(cls) -> "SigningKey":
        return cls(ed25519.Ed25519PrivateKey.generate())

    @classmethod
    def load(cls, path: Path) -> "SigningKey":
        data = Path(path).read_bytes()
        private = serialization.load_pem_private_key(data, password=None)
        if not isinstance(private, ed25519.Ed25519PrivateKey):
            raise ValueError("node key is not an Ed25519 private key")
        return cls(private)

    def save(self, path: Path) -> None:
        pem = self._private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        p = Path(path)
        p.write_bytes(pem)
        p.chmod(0o600)

    def sign(self, data: bytes) -> str:
        return "ed25519:" + self._private.sign(data).hex()

    def public_hex(self) -> str:
        raw = self._public.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return raw.hex()


def verify(public_hex: str, data: bytes, signature: str) -> bool:
    """True if `signature` (``ed25519:<hex>``) over `data` matches `public_hex`."""
    if not isinstance(signature, str) or not signature.startswith("ed25519:"):
        return False
    try:
        public = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
        public.verify(bytes.fromhex(signature.split(":", 1)[1]), data)
        return True
    except Exception:
        return False
