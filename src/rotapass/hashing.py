"""Argon2id front end shared by every scheme."""

from __future__ import annotations

from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw

from .interface import X_LEN


@dataclass(frozen=True)
class Argon2Params:
    time_cost: int
    memory_kib: int
    parallelism: int


# OWASP minimum (m=19 MiB, t=2, p=1) and RFC 9106 second recommendation (64 MiB, t=3, p=4).
OWASP_MIN = Argon2Params(time_cost=2, memory_kib=19456, parallelism=1)
RFC9106_SECOND = Argon2Params(time_cost=3, memory_kib=65536, parallelism=4)
# Cheap parameters for unit tests only.
TEST_ONLY = Argon2Params(time_cost=1, memory_kib=64, parallelism=1)


def argon2id_hash(password: bytes, salt: bytes, params: Argon2Params = OWASP_MIN) -> bytes:
    if len(salt) < 16:
        raise ValueError("salt must be at least 16 bytes")
    return hash_secret_raw(
        secret=password,
        salt=salt,
        time_cost=params.time_cost,
        memory_cost=params.memory_kib,
        parallelism=params.parallelism,
        hash_len=X_LEN,
        type=Type.ID,
    )
