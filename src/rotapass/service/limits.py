"""In-memory login attempt limiting for the key holder service.

Two token buckets, all held in this process only:

- a per-user bucket spent by failed verifies (a success refills it), and
- a per-client bucket spent by every verify/register attempt that carries
  a ``client`` field.

``begin_verify`` refuses (returns a Retry-After in seconds) when the
relevant bucket is empty, without the caller running Argon2.  One
exception keeps a lockout from being cheap: when the user bucket is empty
an attempt carrying a client whose bucket is not empty is allowed through
if that (user, client) pair has had no failures since the user's last
successful login.  Failures per pair are remembered per user "generation"
and a success bumps the generation, forgetting them without a scan.

Keys are HMAC-SHA256 digests under a random per-process key, so neither
user ids nor client strings are retained.  Each table is a bounded LRU.
With several service instances behind a load balancer the effective
limit is multiplied by the number of instances.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

__all__ = ["LoginLimiter"]

_EPS = 1e-9


@dataclass
class _Bucket:
    tokens: float
    updated: float
    generation: int = 0


@dataclass
class _Pair:
    failures: int
    generation: int


def _capacity(name: str, value: int) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return value


def _seconds(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive number of seconds")
    result = float(value)
    if not math.isfinite(result) or result <= 0:
        raise ValueError(f"{name} must be a positive number of seconds")
    return result


class LoginLimiter:
    """Thread-safe token buckets for failed logins and client attempts."""

    def __init__(
        self,
        *,
        login_failures: int = 10,
        login_refill_seconds: float = 60,
        client_attempts: int = 100,
        client_refill_seconds: float = 1,
        clock: Callable[[], float] = time.monotonic,
        max_entries: int = 100_000,
    ) -> None:
        self.login_failures = _capacity("login_failures", login_failures)
        self.login_refill_seconds = _seconds("login_refill_seconds", login_refill_seconds)
        self.client_attempts = _capacity("client_attempts", client_attempts)
        self.client_refill_seconds = _seconds("client_refill_seconds", client_refill_seconds)
        if not callable(clock):
            raise ValueError("clock must be callable")
        if type(max_entries) is not int or max_entries < 1:
            raise ValueError("max_entries must be a positive integer")
        self.max_entries = max_entries
        self._clock = clock
        self._key = os.urandom(32)
        self._lock = threading.Lock()
        self._users: OrderedDict[bytes, _Bucket] = OrderedDict()
        self._clients: OrderedDict[bytes, _Bucket] = OrderedDict()
        self._pairs: OrderedDict[bytes, _Pair] = OrderedDict()

    def _digest(self, domain: bytes, *parts: bytes) -> bytes:
        message = bytearray(domain)
        for part in parts:
            message += len(part).to_bytes(8, "big")
            message += part
        return hmac.new(self._key, bytes(message), hashlib.sha256).digest()

    @staticmethod
    def _refill(bucket: _Bucket, capacity: int, period: float, now: float) -> None:
        if now > bucket.updated:
            bucket.tokens = min(float(capacity), bucket.tokens + (now - bucket.updated) / period)
            bucket.updated = now

    @staticmethod
    def _retry_after(tokens: float, period: float) -> int:
        return max(1, math.ceil((1.0 - tokens) * period - _EPS))

    def _evict(self, table: OrderedDict) -> None:
        while len(table) > self.max_entries:
            table.popitem(last=False)

    def _bucket(self, table: OrderedDict[bytes, _Bucket], key: bytes, capacity: int, now: float) -> _Bucket:
        bucket = table.get(key)
        if bucket is None:
            bucket = _Bucket(float(capacity), now)
            table[key] = bucket
            self._evict(table)
        else:
            table.move_to_end(key)
        return bucket

    def _pair_clean(self, pair_key: bytes, generation: int) -> bool:
        pair = self._pairs.get(pair_key)
        if pair is None:
            return True
        self._pairs.move_to_end(pair_key)
        return pair.generation != generation

    def begin_verify(self, user: bytes, client: bytes | None) -> int | None:
        """Gate a verify attempt before Argon2.

        Returns seconds until the next token (for ``Retry-After``) when the
        attempt must be refused, else ``None``.  An allowed attempt carrying
        a client spends one client token.
        """
        user_enabled = self.login_failures > 0
        client_enabled = client is not None and self.client_attempts > 0
        if not user_enabled and not client_enabled:
            return None
        now = float(self._clock())
        user_key = self._digest(b"user", user) if user_enabled else b""
        client_key = (
            self._digest(b"client", client) if client is not None and self.client_attempts > 0 else b""
        )
        pair_key = self._digest(b"pair", user, client) if user_enabled and client is not None else b""
        with self._lock:
            client_bucket = None
            if client_enabled:
                client_bucket = self._bucket(self._clients, client_key, self.client_attempts, now)
                self._refill(client_bucket, self.client_attempts, self.client_refill_seconds, now)
                if client_bucket.tokens < 1.0 - _EPS:
                    return self._retry_after(client_bucket.tokens, self.client_refill_seconds)
            if user_enabled:
                user_bucket = self._bucket(self._users, user_key, self.login_failures, now)
                self._refill(user_bucket, self.login_failures, self.login_refill_seconds, now)
                if user_bucket.tokens < 1.0 - _EPS:
                    clean = client is not None and self._pair_clean(pair_key, user_bucket.generation)
                    if not clean:
                        return self._retry_after(user_bucket.tokens, self.login_refill_seconds)
            if client_bucket is not None:
                client_bucket.tokens = max(0.0, client_bucket.tokens - 1.0)
            return None

    def begin_register(self, client: bytes | None) -> int | None:
        """Gate a register attempt: spend one client token if allowed."""
        if client is None or self.client_attempts == 0:
            return None
        now = float(self._clock())
        client_key = self._digest(b"client", client)
        with self._lock:
            bucket = self._bucket(self._clients, client_key, self.client_attempts, now)
            self._refill(bucket, self.client_attempts, self.client_refill_seconds, now)
            if bucket.tokens < 1.0 - _EPS:
                return self._retry_after(bucket.tokens, self.client_refill_seconds)
            bucket.tokens = max(0.0, bucket.tokens - 1.0)
            return None

    def record_failure(self, user: bytes, client: bytes | None) -> None:
        """Spend one per-user token for a failed verify; note the pair."""
        if self.login_failures == 0:
            return
        now = float(self._clock())
        user_key = self._digest(b"user", user)
        pair_key = self._digest(b"pair", user, client) if client is not None else b""
        with self._lock:
            bucket = self._bucket(self._users, user_key, self.login_failures, now)
            self._refill(bucket, self.login_failures, self.login_refill_seconds, now)
            bucket.tokens = max(0.0, bucket.tokens - 1.0)
            if pair_key:
                pair = self._pairs.get(pair_key)
                if pair is None:
                    self._pairs[pair_key] = _Pair(1, bucket.generation)
                    self._evict(self._pairs)
                else:
                    self._pairs.move_to_end(pair_key)
                    if pair.generation != bucket.generation:
                        pair.generation = bucket.generation
                        pair.failures = 1
                    else:
                        pair.failures += 1

    def record_success(self, user: bytes, client: bytes | None = None) -> None:
        """Refill the per-user bucket to full and forget pair failures."""
        if self.login_failures == 0:
            return
        now = float(self._clock())
        user_key = self._digest(b"user", user)
        pair_key = self._digest(b"pair", user, client) if client is not None else b""
        with self._lock:
            bucket = self._bucket(self._users, user_key, self.login_failures, now)
            bucket.tokens = float(self.login_failures)
            bucket.updated = now
            bucket.generation += 1
            if pair_key:
                self._pairs.pop(pair_key, None)
