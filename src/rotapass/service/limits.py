"""In-memory login attempt limiting for the key holder service.

Two token buckets, all held in this process only:

- a per-user bucket spent by failed verifies (a success refills it), and
- a per-client bucket spent by every verify/register attempt that carries
  a ``client`` field.

``begin_verify`` refuses (returns a Retry-After in seconds) when the
relevant bucket is empty, without the caller running Argon2.  Otherwise
it spends the tokens up front and returns a :class:`VerifyAttempt`
handle: recording a failure keeps the user token spent, recording a
success refills the bucket, and refunding (the caller does this when a
request ends without an answer, e.g. a 503) gives the token back.  The
reservation is what closes the concurrency window: simultaneous
attempts cannot all pass the check against the same tokens.

One exception keeps an attacker from cheaply locking a user out: when
the user bucket is empty, an attempt is allowed through (without
spending a user token) only if its (user, client) pair is *trusted* --
it has had a successful login in this process and no failure since.  A
failure from a trusted pair removes its trust until its next success.
Inventing fresh client strings therefore buys an attacker nothing.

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

__all__ = ["LoginLimiter", "VerifyAttempt"]

_EPS = 1e-9


@dataclass
class _Bucket:
    tokens: float
    updated: float


@dataclass
class _Pair:
    trusted: bool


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

    def _pair_trusted(self, pair_key: bytes) -> bool:
        pair = self._pairs.get(pair_key)
        if pair is None:
            return False
        self._pairs.move_to_end(pair_key)
        return pair.trusted

    def begin_verify(self, user: bytes, client: bytes | None) -> VerifyAttempt | int:
        """Gate a verify attempt before Argon2 and reserve its tokens.

        Returns seconds until the next token (for ``Retry-After``) when the
        attempt must be refused.  Otherwise spends one client token (if a
        client was given and that limit is on) and, unless this is a
        trusted-client bypass, one user token, and returns the handle the
        caller settles with :meth:`record_failure`, :meth:`record_success`,
        or ``attempt.refund()`` if no answer is produced.
        """
        user_enabled = self.login_failures > 0
        client_enabled = client is not None and self.client_attempts > 0
        user_key = self._digest(b"user", user) if user_enabled else b""
        pair_key = self._digest(b"pair", user, client) if user_enabled and client is not None else b""
        if not user_enabled and not client_enabled:
            return VerifyAttempt(self, b"", b"", False)
        client_key = (
            self._digest(b"client", client) if client is not None and self.client_attempts > 0 else b""
        )
        now = float(self._clock())
        with self._lock:
            client_bucket = None
            if client_enabled:
                client_bucket = self._bucket(self._clients, client_key, self.client_attempts, now)
                self._refill(client_bucket, self.client_attempts, self.client_refill_seconds, now)
                if client_bucket.tokens < 1.0 - _EPS:
                    return self._retry_after(client_bucket.tokens, self.client_refill_seconds)
            reserved = False
            user_bucket = None
            if user_enabled:
                user_bucket = self._bucket(self._users, user_key, self.login_failures, now)
                self._refill(user_bucket, self.login_failures, self.login_refill_seconds, now)
                if user_bucket.tokens >= 1.0 - _EPS:
                    reserved = True
                elif not (pair_key and self._pair_trusted(pair_key)):
                    return self._retry_after(user_bucket.tokens, self.login_refill_seconds)
            if client_bucket is not None:
                client_bucket.tokens = max(0.0, client_bucket.tokens - 1.0)
            if reserved and user_bucket is not None:
                user_bucket.tokens = max(0.0, user_bucket.tokens - 1.0)
            return VerifyAttempt(self, user_key, pair_key, reserved)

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

    def _refund(self, attempt: VerifyAttempt) -> None:
        """Give a reserved user token back (no-op once settled)."""
        now = float(self._clock()) if attempt.reserved and self.login_failures > 0 else 0.0
        with self._lock:
            if attempt._settled:
                return
            attempt._settled = True
            if not attempt.reserved or self.login_failures == 0 or not attempt.user_key:
                return
            bucket = self._bucket(self._users, attempt.user_key, self.login_failures, now)
            self._refill(bucket, self.login_failures, self.login_refill_seconds, now)
            bucket.tokens = min(float(self.login_failures), bucket.tokens + 1.0)

    def record_failure(self, attempt: VerifyAttempt) -> None:
        """Settle an attempt as failed: its reserved token stays spent and
        its (user, client) pair, if trusted, loses that trust."""
        with self._lock:
            if attempt._settled:
                return
            attempt._settled = True
            if attempt.pair_key:
                self._pairs.pop(attempt.pair_key, None)

    def record_success(self, attempt: VerifyAttempt) -> None:
        """Settle an attempt as successful: refill the user bucket to full
        and mark its (user, client) pair trusted."""
        now = float(self._clock()) if self.login_failures > 0 else 0.0
        with self._lock:
            if attempt._settled:
                return
            attempt._settled = True
            if self.login_failures == 0:
                return
            bucket = self._bucket(self._users, attempt.user_key, self.login_failures, now)
            bucket.tokens = float(self.login_failures)
            bucket.updated = now
            if attempt.pair_key:
                self._pairs[attempt.pair_key] = _Pair(True)
                self._pairs.move_to_end(attempt.pair_key)
                self._evict(self._pairs)


@dataclass
class VerifyAttempt:
    """One reserved verify attempt; settle it exactly once."""

    limiter: LoginLimiter
    user_key: bytes
    pair_key: bytes
    reserved: bool
    _settled: bool = False

    def refund(self) -> None:
        """Return the reserved token (call when no answer is produced)."""
        self.limiter._refund(self)
