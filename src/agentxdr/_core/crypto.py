"""Ed25519 signing for the trace ledger.

A minimal subset of the broker's `crypto.py`, enough for the Phase-0 ledger:
generate / load / save a node key, sign and verify canonical bytes. When
`bulletproof-core` is extracted, this is replaced by the broker's full
implementation (which also handles JWKS, did:key and SPIFFE).
"""

from __future__ import annotations

import os
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator, Optional

try:
    import fcntl
except ImportError:  # native Windows
    fcntl = None  # type: ignore[assignment]

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


def write_private(path: Path, data: bytes) -> None:
    """Write a key file whole, for its owner only: never there half written or open to others."""
    p = Path(path)
    fd, name = tempfile.mkstemp(dir=p.parent, prefix=f".{p.name}.")  # 0600
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, p)
    except BaseException:
        os.unlink(name)
        raise


@contextmanager
def one_at_a_time(folder: Path) -> Iterator[None]:
    """Hold a folder while looking for a key and making one: of two nodes that start on a new data
    dir at once, the second then finds the first one's. Not on native Windows, which has no flock."""
    if fcntl is None:
        yield
        return
    fd = os.open(folder, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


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

    @classmethod
    def load_or_create(cls, path: Path, signed: Callable[[], Optional[Path]] = lambda: None) -> "SigningKey":
        """``ValueError`` when it can be neither read nor made, or when it is missing and ``signed``
        names a ledger that is not empty: a new key would not be the one that signed its records."""
        try:
            with one_at_a_time(Path(path).parent):
                if Path(path).exists():
                    return cls.load(path)
                ledger = signed()  # under the lock: a node that starts beside this one makes its key first
                if ledger is None:
                    key = cls.generate()
                    key.save(path)
                    return key
        except (OSError, ValueError, TypeError) as err:  # TypeError: a key with a password
            raise ValueError(f"{path} cannot be used: {getattr(err, 'strerror', None) or 'not a node key'}") from None
        raise ValueError(f"{path} is missing, but {ledger} is not an empty ledger, and its records were signed with that "
                         f"key. No new key was made: restore {Path(path).name} from the same backup as the ledger (see "
                         f"\"A ledger without its node key\" in docs/OPERATIONS.md)")

    def save(self, path: Path) -> None:
        pem = self._private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        write_private(path, pem)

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
