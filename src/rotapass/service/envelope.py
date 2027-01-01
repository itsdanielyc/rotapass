"""The opaque per-user envelope string an application stores.

Layout of the decoded bytes (all integers big-endian)::

    format byte 0x02 || current epoch (8 B) || Argon2 m_kib (4 B) ||
    Argon2 t (2 B) || Argon2 p (1 B) || salt (16 B) || ModuleRCV record

The string form is ``"rpv2."`` + base64url without padding.  The epoch
field records which epoch the enclosed record has been brought up to, so
the service can apply the remaining public tokens keylessly; tampering
with any field makes verification fail (or the envelope unparsable).

The helpers in the second half of this module operate on public tokens
only.  They never see a secret key, so code paths built on them (the
``/v1/apply`` endpoint) cannot leak or misuse one.
"""

from __future__ import annotations

import base64
import binascii
import struct
from collections.abc import Sequence
from dataclasses import dataclass

from ..crypto.hashing import Argon2Params
from ..crypto.mrcv import ModuleRCV

__all__ = [
    "ENVELOPE_PREFIX",
    "SALT_LEN",
    "Envelope",
    "encode_envelope",
    "decode_envelope",
    "record_creation_epoch",
    "live_creation_epoch",
    "apply_tokens_to_envelope",
    "apply_tokens_to_envelopes",
]

ENVELOPE_PREFIX = "rpv2."
SALT_LEN = 16

_FORMAT = 2
_HEADER = struct.Struct(">BQIHB16s")  # 32 bytes
assert _HEADER.size == 32

# Bounds on Argon2 parameters accepted from a stored envelope.  An
# envelope is supplied by the calling application, so a crafted envelope
# must not be able to make the service allocate unbounded memory or CPU:
# parameters outside these ranges (including total work m*t, so e.g.
# 256 MiB at t=20 is refused) make the envelope unparsable.  The OWASP
# preset (19456 KiB, t=2) and RFC 9106 second recommendation
# (65536 KiB, t=3, p=4) both fit comfortably.
_MAX_M_KIB = 131_072  # 128 MiB
_MAX_T = 10
_MAX_P = 8
_MAX_WORK = 262_144  # m_kib * t
_MIN_M_KIB = 8


@dataclass(frozen=True)
class Envelope:
    epoch: int  # epoch the enclosed record has been brought up to
    params: Argon2Params
    salt: bytes
    record: bytes


def encode_envelope(epoch: int, params: Argon2Params, salt: bytes, record: bytes) -> str:
    if type(epoch) is not int or not 0 <= epoch < 1 << 64:
        raise ValueError("epoch out of range")
    if len(salt) != SALT_LEN:
        raise ValueError(f"salt must be {SALT_LEN} bytes")
    if not record:
        raise ValueError("record must be non-empty")
    header = _HEADER.pack(
        _FORMAT,
        epoch,
        params.memory_kib,
        params.time_cost,
        params.parallelism,
        bytes(salt),
    )
    raw = header + bytes(record)
    return ENVELOPE_PREFIX + base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def params_acceptable(params: Argon2Params) -> bool:
    """True if Argon2 accepts ``params`` and they are within the service's
    cost caps (Argon2 itself requires memory >= 8 KiB per lane)."""
    if not isinstance(params, Argon2Params):
        return False
    m, t, p = params.memory_kib, params.time_cost, params.parallelism
    if any(type(v) is not int for v in (m, t, p)):
        return False
    return (
        _MIN_M_KIB <= m <= _MAX_M_KIB
        and 1 <= t <= _MAX_T
        and 1 <= p <= _MAX_P
        and m >= 8 * p
        and m * t <= _MAX_WORK
    )


def decode_envelope(text: str) -> Envelope:
    """Parse an envelope string strictly; raise ValueError on any flaw."""
    if not isinstance(text, str):
        raise ValueError("envelope must be a string")
    if not text.startswith(ENVELOPE_PREFIX):
        raise ValueError("missing rpv2. prefix")
    payload = text[len(ENVELOPE_PREFIX) :]
    if not payload or "=" in payload or any(c.isspace() for c in payload):
        raise ValueError("malformed base64url payload")
    padded = payload + "=" * (-len(payload) % 4)
    try:
        raw = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid base64url payload") from exc
    # Reject non-canonical encodings (e.g. nonzero trailing bits).
    canonical = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    if canonical != payload:
        raise ValueError("non-canonical base64url payload")
    if len(raw) <= _HEADER.size:
        raise ValueError("envelope too short")
    fmt, epoch, m_kib, t, p, salt = _HEADER.unpack(raw[: _HEADER.size])
    if fmt != _FORMAT:
        raise ValueError("unsupported envelope format byte")
    params = Argon2Params(time_cost=t, memory_kib=m_kib, parallelism=p)
    if not params_acceptable(params):
        raise ValueError("Argon2 parameters out of accepted range")
    return Envelope(
        epoch=epoch,
        params=params,
        salt=bytes(salt),
        record=raw[_HEADER.size :],
    )


def record_creation_epoch(record: bytes) -> int | None:
    """Creation epoch ``c`` from a ModuleRCV record header, else None."""
    if len(record) < 9 or record[0] != 2:
        return None
    return int.from_bytes(record[1:9], "big")


def live_creation_epoch(env: Envelope, epoch: int, floor: int) -> int | None:
    """Creation epoch of ``env`` if it is live at ``epoch``, else None.

    Live means the record has a creation epoch ``c`` with ``c`` not
    after the envelope epoch, not after ``epoch``, and not below the
    retirement ``floor``, and the envelope epoch itself is not after
    ``epoch``.  (An unparsable envelope never reaches here: callers
    handle the ``decode_envelope`` failure or a missing envelope.)
    """
    creation = record_creation_epoch(env.record)
    if creation is None or env.epoch > epoch or creation > env.epoch or creation > epoch or creation < floor:
        return None
    return creation


# -- Public-token-only application (no secret key on this path) -----------


def apply_tokens_to_envelope(text: str, tokens: Sequence[bytes], target_epoch: int) -> str:
    """Bring one envelope to ``target_epoch`` using only public tokens.

    Unparsable or inconsistent entries are returned unchanged.
    """
    scheme = ModuleRCV()
    try:
        env = decode_envelope(text)
    except ValueError:
        return text
    if env.epoch >= target_epoch:
        return text
    if live_creation_epoch(env, target_epoch, 0) is None:
        return text
    record = env.record
    for epoch in range(env.epoch, target_epoch):
        if epoch >= len(tokens):
            return text
        try:
            record = scheme.apply(tokens[epoch], record)
        except Exception:
            return text
    try:
        return encode_envelope(target_epoch, env.params, env.salt, record)
    except Exception:
        return text


def apply_tokens_to_envelopes(
    records: Sequence[object], tokens: Sequence[bytes], target_epoch: int
) -> list[object]:
    """Bring every string entry to ``target_epoch``; pass others through."""
    out: list[object] = []
    for entry in records:
        if isinstance(entry, str):
            out.append(apply_tokens_to_envelope(entry, tokens, target_epoch))
        else:
            out.append(entry)
    return out
