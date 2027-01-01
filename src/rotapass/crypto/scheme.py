"""Common interface every verifier scheme implements.

Roles:
- Key holder (KH): an HSM, TEE or key service. Holds keys, makes tokens, verifies.
- Database server (DB): stores records and applies tokens. Untrusted.

Flow:
    x = argon2id_hash(password, salt)                   # login server, see hashing.py
    record = scheme.protect(key, uid, x)                 # KH, at registration
    ok = scheme.verify(key, uid, x, record)              # KH, at login
    # Rotation from old_key to new_key:
    hdrs = [scheme.header(r) for r in records]           # DB -> KH
    toks = scheme.tokens(old_key, new_key, hdrs)         # KH
    records = [scheme.apply(t, r) for t, r in zip(toks, records)]   # DB

A ciphertext-independent scheme returns header() == b"" and tokens() returns the
same single token for every record. A ciphertext-dependent scheme returns a short
header per record and one token per record.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

X_LEN = 32  # bytes; Argon2id output length used throughout


class RotationNotSupported(Exception):
    """Raised by schemes that cannot rotate keys without the password."""


@dataclass(frozen=True)
class SchemeInfo:
    name: str
    ciphertext_independent: bool  # one token for all records
    post_quantum: bool            # update mechanism resists known quantum attacks
    integrity: bool               # tampered records are rejected (claimed by the scheme)
    unidirectional: bool          # token cannot move records back to an older key
    notes: str = ""


@runtime_checkable
class VerifierScheme(Protocol):
    info: SchemeInfo

    def keygen(self) -> Any:
        """Return a fresh key for the next epoch (opaque to callers)."""

    def protect(self, key: Any, uid: bytes, x: bytes) -> bytes:
        """Create a stored record for user uid whose Argon2id output is x."""

    def verify(self, key: Any, uid: bytes, x: bytes, record: bytes) -> bool:
        """Return True iff record is a valid record for (uid, x) under key.

        Never raises on malformed record, uid, x or key of ordinary types
        (None, numbers, str, containers, wrong-length or tampered bytes):
        such inputs return False instead. Exotic objects (e.g. a range whose
        len() overflows) are outside this contract.
        """

    def header(self, record: bytes) -> bytes:
        """What the KH needs from a record to make its token (b"" if nothing)."""

    def tokens(self, old_key: Any, new_key: Any, headers: list[bytes]) -> list[bytes]:
        """KH side of rotation: one token per header (may all be the same object)."""

    def apply(self, token: bytes, record: bytes) -> bytes:
        """DB side of rotation: return the record re-protected under the new key."""
