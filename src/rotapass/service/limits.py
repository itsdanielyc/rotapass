"""In-memory login attempt limiting for the key holder service.

Two token buckets, all held in this process only:

- a per-user bucket spent by failed verifies (a success refills it), and
- a per-client bucket spent by every verify/register attempt that carries
  a ``client`` field.

``begin_verify`` refuses (returns a Retry-After in seconds) when the
relevant bucket is empty, without the caller running Argon2.  Otherwise
it spends the tokens up front and returns a :class:`VerifyAttempt`
handle: recording a failure keeps the tokens spent, recording a success
refills the user bucket, and refunding (the caller does this when a
request ends without an answer, e.g. a 503) gives the user *and* client
tokens back.  The reservation is what closes the concurrency window:
simultaneous attempts cannot all pass the check against the same tokens.
Each bucket also counts its still-in-flight reservations, so a success
refills the user bucket only to ``F`` minus that count: attempts already
in flight when the success lands still settle normally afterwards and
their failures still cost tokens.

One exception keeps an attacker from cheaply locking a user out: when
the user bucket is empty, an attempt is allowed through (without a
reserved user token) only if its (user, client) pair is *trusted* -- it
has had a successful login in this process and no failure since.  Using
the bypass marks the pair in-flight, so a second concurrent attempt
from the same pair cannot also bypass: success restores the trust,
failure removes it, and a refund restores it.  A bypass spends only the
pair's trust, never a user token, so between two successes an attacker
gets at most F wrong guesses plus one per trusted pair.  Inventing fresh
client strings therefore buys an attacker nothing.

Keys are HMAC-SHA256 digests under a random per-process key, so neither
user ids nor client strings are retained.  Each table is bounded.  A
bucket that is full is dropped lazily (when next touched or evicted),
not by a background sweep: entries otherwise exist only while tokens
are spent or reservations are in flight, so spraying begins that end
in a refund creates no lasting entries.  When a table is over its bound, eviction
scans the 16 oldest entries and evicts the least valuable one: for
buckets the one with the most tokens (after refill), for pairs an
untrusted one before a trusted one among the 16 oldest with nothing in
flight (oldest wins ties).  A pair with an attempt in flight is never
evicted, so the pair table exceeds its bound only by the number of
pairs in flight.  A nearly empty
victim bucket is therefore not evicted ahead of sprayed entries that
have spent only one token each.  With several service instances behind
a load balancer the effective limit is multiplied by the number of
instances.
"""

from __future__ import annotations

import hashlib
import hmac
import itertools
import math
import os
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

__all__ = ["LoginLimiter", "VerifyAttempt"]

_EPS = 1e-9
_EVICT_SCAN = 16


@dataclass
class _Bucket:
    tokens: float
    updated: float
    inflight: int = 0


@dataclass
class _Pair:
    trusted: bool
    inflight: int = 0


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

    @staticmethod
    def _is_full(bucket: _Bucket, capacity: int) -> bool:
        # A full bucket with reservations still in flight must keep its
        # entry: the in-flight count is part of its state (a success
        # refills to capacity minus that count).
        return bucket.inflight == 0 and bucket.tokens >= float(capacity) - _EPS

    def _existing_bucket(
        self,
        table: OrderedDict[bytes, _Bucket],
        key: bytes,
        capacity: int,
        period: float,
        now: float,
    ) -> _Bucket | None:
        """Refilled bucket for ``key``, or ``None`` when absent/full."""
        bucket = table.get(key)
        if bucket is None:
            return None
        self._refill(bucket, capacity, period, now)
        if self._is_full(bucket, capacity):
            del table[key]
            return None
        table.move_to_end(key)
        return bucket

    def _store_bucket(
        self,
        table: OrderedDict[bytes, _Bucket],
        key: bytes,
        bucket: _Bucket,
        capacity: int,
        period: float,
        now: float,
    ) -> None:
        if self._is_full(bucket, capacity):
            table.pop(key, None)
            return
        table[key] = bucket
        table.move_to_end(key)
        self._evict_buckets(table, capacity, period, now)

    def _user_bucket(self, key: bytes, now: float) -> _Bucket | None:
        return self._existing_bucket(self._users, key, self.login_failures, self.login_refill_seconds, now)

    def _client_bucket(self, key: bytes, now: float) -> _Bucket | None:
        return self._existing_bucket(
            self._clients, key, self.client_attempts, self.client_refill_seconds, now
        )

    def _put_user_bucket(self, key: bytes, bucket: _Bucket, now: float) -> None:
        self._store_bucket(self._users, key, bucket, self.login_failures, self.login_refill_seconds, now)

    def _put_client_bucket(self, key: bytes, bucket: _Bucket, now: float) -> None:
        self._store_bucket(self._clients, key, bucket, self.client_attempts, self.client_refill_seconds, now)

    def _evict_buckets(
        self,
        table: OrderedDict[bytes, _Bucket],
        capacity: int,
        period: float,
        now: float,
    ) -> None:
        # Among the 16 oldest entries, evict the one with the most tokens
        # (after refill): it has spent the least, so forgetting it costs
        # the fewest guesses.  Ties go to the oldest such entry.
        while len(table) > self.max_entries:
            victim_key: bytes | None = None
            victim_tokens = 0.0
            for key, bucket in itertools.islice(table.items(), _EVICT_SCAN):
                self._refill(bucket, capacity, period, now)
                if victim_key is None or bucket.tokens > victim_tokens:
                    victim_key = key
                    victim_tokens = bucket.tokens
            assert victim_key is not None
            del table[victim_key]

    def _existing_pair(self, pair_key: bytes) -> _Pair | None:
        pair = self._pairs.get(pair_key)
        if pair is not None:
            self._pairs.move_to_end(pair_key)
        return pair

    def _store_pair(self, pair_key: bytes, pair: _Pair) -> None:
        if not pair.trusted and pair.inflight == 0:
            # No trust and nothing in flight: an absent entry says the same.
            self._pairs.pop(pair_key, None)
            return
        self._pairs[pair_key] = pair
        self._pairs.move_to_end(pair_key)
        self._evict_pairs()

    def _evict_pairs(self) -> None:
        # Evict the least valuable pair with nothing in flight among the
        # 16 oldest such pairs: untrusted before trusted, ties to the
        # oldest.  A pair with an attempt in flight is never evicted (its
        # slot must stay visible so the bypass stays single-flight); the
        # scan skips over those, so it costs at most 16 plus the number of
        # pairs in flight, and the table exceeds its bound only when every
        # entry is in flight, i.e. by at most the number of pairs in flight.
        while len(self._pairs) > self.max_entries:
            victim_key: bytes | None = None
            victim_trusted = True
            seen = 0
            for key, pair in self._pairs.items():
                if pair.inflight > 0:
                    continue
                if victim_key is None or (victim_trusted and not pair.trusted):
                    victim_key = key
                    victim_trusted = pair.trusted
                seen += 1
                if seen >= _EVICT_SCAN or not victim_trusted:
                    break
            if victim_key is None:
                return
            del self._pairs[victim_key]

    def begin_verify(self, user: bytes, client: bytes | None) -> VerifyAttempt | int:
        """Gate a verify attempt before Argon2 and reserve its tokens.

        Returns seconds until the next token (for ``Retry-After``) when the
        attempt must be refused.  Otherwise spends one client token (if a
        client was given and that limit is on) and, unless this is a
        trusted-client bypass, one user token, and returns the handle the
        caller settles with :meth:`record_failure`, :meth:`record_success`,
        or ``attempt.refund()`` if no answer is produced.  A bypass marks
        its pair in-flight, so no other attempt can bypass on that pair
        until this one settles.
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
                client_bucket = self._client_bucket(client_key, now)
                available = float(self.client_attempts) if client_bucket is None else client_bucket.tokens
                if available < 1.0 - _EPS:
                    return self._retry_after(available, self.client_refill_seconds)
            reserved = False
            bypass = False
            user_bucket = None
            pair = None
            if user_enabled:
                user_bucket = self._user_bucket(user_key, now)
                available = float(self.login_failures) if user_bucket is None else user_bucket.tokens
                if pair_key:
                    pair = self._existing_pair(pair_key)
                if available >= 1.0 - _EPS:
                    reserved = True
                elif pair is not None and pair.trusted and pair.inflight == 0:
                    bypass = True
                else:
                    return self._retry_after(available, self.login_refill_seconds)
            if client_enabled:
                if client_bucket is None:
                    client_bucket = _Bucket(float(self.client_attempts), now)
                client_bucket.tokens = max(0.0, client_bucket.tokens - 1.0)
                client_bucket.inflight += 1
                self._put_client_bucket(client_key, client_bucket, now)
            if reserved:
                if user_bucket is None:
                    user_bucket = _Bucket(float(self.login_failures), now)
                user_bucket.tokens = max(0.0, user_bucket.tokens - 1.0)
                user_bucket.inflight += 1
                self._put_user_bucket(user_key, user_bucket, now)
            # A bypass spends no user token: it spends the pair's trust
            # (single-flight below, removed on failure), so each trusted
            # pair is worth at most one wrong guess while the bucket is
            # empty, and it never interacts with refills.
            if pair is not None:
                pair.inflight += 1
                self._pairs.move_to_end(pair_key)
            return VerifyAttempt(self, user_key, pair_key, reserved, client_key, bypass, pair)

    def begin_register(self, client: bytes | None) -> int | None:
        """Gate a register attempt: spend one client token if allowed."""
        if client is None or self.client_attempts == 0:
            return None
        now = float(self._clock())
        client_key = self._digest(b"client", client)
        with self._lock:
            bucket = self._client_bucket(client_key, now)
            available = float(self.client_attempts) if bucket is None else bucket.tokens
            if available < 1.0 - _EPS:
                return self._retry_after(available, self.client_refill_seconds)
            if bucket is None:
                bucket = _Bucket(float(self.client_attempts), now)
            bucket.tokens = max(0.0, bucket.tokens - 1.0)
            self._put_client_bucket(client_key, bucket, now)
            return None

    def refund_register_attempt(self, client: bytes | None) -> None:
        """Return a register's client token (no answer was produced)."""
        if client is None or self.client_attempts == 0:
            return
        now = float(self._clock())
        client_key = self._digest(b"client", client)
        with self._lock:
            bucket = self._client_bucket(client_key, now)
            if bucket is None:
                return  # absent means full already
            bucket.tokens = min(float(self.client_attempts), bucket.tokens + 1.0)
            self._put_client_bucket(client_key, bucket, now)

    def _settle_user_bucket(self, attempt: VerifyAttempt, *, success: bool, refund: bool, now: float) -> None:
        """Apply a settlement to the user bucket.  Caller holds the lock."""
        if not attempt.user_key or self.login_failures == 0:
            return
        bucket = self._user_bucket(attempt.user_key, now)
        if bucket is None:
            bucket = _Bucket(float(self.login_failures), now)
        if attempt.reserved:
            bucket.inflight = max(0, bucket.inflight - 1)
        if success:
            # Refill to full minus the reserved attempts still in flight:
            # those settle normally afterwards and are not forgiven.  More
            # than F can be in flight when attempts span refill periods, so
            # clamp at zero.
            bucket.tokens = float(max(0, self.login_failures - bucket.inflight))
            bucket.updated = now
        elif refund and attempt.reserved:
            bucket.tokens = min(float(self.login_failures), bucket.tokens + 1.0)
        # A failure keeps its token spent (deducted at begin).
        self._put_user_bucket(attempt.user_key, bucket, now)

    def _settle_client_bucket(self, attempt: VerifyAttempt, *, refund: bool, now: float) -> None:
        """Apply a settlement to the client bucket.  Caller holds the lock."""
        if not attempt.client_key or self.client_attempts == 0:
            return
        bucket = self._client_bucket(attempt.client_key, now)
        if bucket is None:
            bucket = _Bucket(float(self.client_attempts), now)
        bucket.inflight = max(0, bucket.inflight - 1)
        if refund:
            bucket.tokens = min(float(self.client_attempts), bucket.tokens + 1.0)
        self._put_client_bucket(attempt.client_key, bucket, now)

    def _settle_pair(self, attempt: VerifyAttempt, *, success: bool, failure: bool, refund: bool) -> None:
        """Apply a settlement to the (user, client) pair.  Caller holds the lock."""
        if not attempt.pair_key:
            return
        pair = self._pairs.get(attempt.pair_key)
        counted = pair is not None and pair is attempt.pair_ref
        if failure:
            if pair is None:
                return
            if counted:
                pair.inflight = max(0, pair.inflight - 1)
            pair.trusted = False
            self._store_pair(attempt.pair_key, pair)
        elif success:
            if pair is None:
                pair = _Pair(True)
            else:
                if counted:
                    pair.inflight = max(0, pair.inflight - 1)
                pair.trusted = True
            self._store_pair(attempt.pair_key, pair)
        elif refund:
            if pair is None:
                # A bypass pair evicted mid-flight: the refund restores it.
                if attempt.bypass:
                    self._store_pair(attempt.pair_key, _Pair(True))
                return
            if counted:
                pair.inflight = max(0, pair.inflight - 1)
            # Trust is unchanged: refunding a bypass makes the pair usable
            # again (inflight back to zero), it does not re-trust a pair
            # that a concurrent failure made untrusted.
            self._pairs.move_to_end(attempt.pair_key)
            self._store_pair(attempt.pair_key, pair)

    def _refund(self, attempt: VerifyAttempt) -> None:
        """Give the reserved user and client tokens back (no-op once settled)."""
        now = float(self._clock()) if (attempt.user_key or attempt.client_key) else 0.0
        with self._lock:
            if attempt._settled:
                return
            attempt._settled = True
            self._settle_user_bucket(attempt, success=False, refund=True, now=now)
            self._settle_client_bucket(attempt, refund=True, now=now)
            self._settle_pair(attempt, success=False, failure=False, refund=True)

    def record_failure(self, attempt: VerifyAttempt) -> None:
        """Settle an attempt as failed: its reserved tokens stay spent and
        its (user, client) pair, if trusted, loses that trust."""
        now = float(self._clock()) if (attempt.user_key or attempt.client_key) else 0.0
        with self._lock:
            if attempt._settled:
                return
            attempt._settled = True
            self._settle_user_bucket(attempt, success=False, refund=False, now=now)
            self._settle_client_bucket(attempt, refund=False, now=now)
            self._settle_pair(attempt, success=False, failure=True, refund=False)

    def record_success(self, attempt: VerifyAttempt) -> None:
        """Settle an attempt as successful: refill the user bucket to full
        (minus reservations still in flight) and mark its (user, client)
        pair trusted."""
        now = float(self._clock()) if (attempt.user_key or attempt.client_key) else 0.0
        with self._lock:
            if attempt._settled:
                return
            attempt._settled = True
            self._settle_user_bucket(attempt, success=True, refund=False, now=now)
            self._settle_client_bucket(attempt, refund=False, now=now)
            self._settle_pair(attempt, success=True, failure=False, refund=False)


@dataclass
class VerifyAttempt:
    """One reserved verify attempt; settle it exactly once."""

    limiter: LoginLimiter
    user_key: bytes
    pair_key: bytes
    reserved: bool
    client_key: bytes = b""
    bypass: bool = False
    # The pair entry this attempt counted itself in (None if the pair had
    # no entry at begin).  Settlement decrements only that same object, so
    # an attempt begun before the pair existed, or whose pair was evicted
    # and recreated, cannot free another attempt's single-flight slot.
    pair_ref: _Pair | None = None
    _settled: bool = False

    def refund(self) -> None:
        """Return the reserved tokens (call when no answer is produced)."""
        self.limiter._refund(self)
