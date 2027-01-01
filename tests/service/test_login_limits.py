"""Tests for built-in login/attempt limiting (service/limits.py)."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from starlette.testclient import TestClient

from rotapass.crypto.hashing import TEST_ONLY
from rotapass.service import app as app_module
from rotapass.service.app import create_app
from rotapass.service.cli import main as cli_main
from rotapass.service.keystore import Keystore, generate_master_key

from ..conftest import (
    ADMIN_TOKEN,
    API_HEADERS,
    API_TOKEN,
    make_service,
    register,
    rotate,
)

_MISSING = object()
_LIMIT_ENV = (
    "ROTAPASS_LOGIN_FAILURES",
    "ROTAPASS_LOGIN_REFILL_SECONDS",
    "ROTAPASS_CLIENT_ATTEMPTS",
    "ROTAPASS_CLIENT_REFILL_SECONDS",
)


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _limited(tmp_path, clock, **kw):
    return make_service(tmp_path, clock=clock, **kw)


def _reg(client, user="alice", password="correct horse battery staple", client_id=_MISSING):
    body = {"user": user, "password": password}
    if client_id is not _MISSING:
        body["client"] = client_id
    return client.post("/v1/register", json=body, headers=API_HEADERS)


def _ver(client, user, password, record, client_id=_MISSING):
    body = {"user": user, "password": password, "record": record}
    if client_id is not _MISSING:
        body["client"] = client_id
    return client.post("/v1/verify", json=body, headers=API_HEADERS)


def _count_argon(monkeypatch):
    real = app_module.argon2id_hash
    calls = []

    def counting(password, salt, params=TEST_ONLY):
        calls.append((salt, params))
        return real(password, salt, params)

    monkeypatch.setattr(app_module, "argon2id_hash", counting)
    return calls


def _fail(limiter, user, client=None):
    res = limiter.begin_verify(user, client)
    assert not isinstance(res, int)
    limiter.record_failure(res)
    return res


def test_ten_failures_then_429_no_argon_and_retry_after(tmp_path, monkeypatch):
    clock = FakeClock()
    svc = _limited(tmp_path, clock)  # defaults: 10 failures, refill 60 s
    record = register(svc.client)
    calls = _count_argon(monkeypatch)
    for _ in range(10):
        r = _ver(svc.client, "alice", "wrong", record)
        assert r.status_code == 200 and r.json() == {"ok": False}
    assert len(calls) == 10

    r = _ver(svc.client, "alice", "wrong", record)
    assert r.status_code == 429
    assert r.json() == {"error": "too many attempts"}
    assert r.headers["Retry-After"] == "60"
    assert len(calls) == 10  # no Argon2 run for the refused attempt

    clock.advance(59.2)
    r = _ver(svc.client, "alice", "wrong", record)
    assert r.status_code == 429 and r.headers["Retry-After"] == "1"
    assert len(calls) == 10

    clock.advance(0.8)  # exactly one refill period since the bucket emptied
    r = _ver(svc.client, "alice", "wrong", record)
    assert r.status_code == 200 and r.json() == {"ok": False}
    assert len(calls) == 11
    r = _ver(svc.client, "alice", "wrong", record)
    assert r.status_code == 429 and r.headers["Retry-After"] == "60"
    assert len(calls) == 11


def test_refill_after_r_allows_one_more_attempt(tmp_path):
    clock = FakeClock()
    svc = _limited(tmp_path, clock, login_failures=2, login_refill_seconds=30)
    record = register(svc.client)
    for _ in range(2):
        assert _ver(svc.client, "alice", "wrong", record).json() == {"ok": False}
    r = _ver(svc.client, "alice", "wrong", record)
    assert r.status_code == 429 and r.headers["Retry-After"] == "30"

    clock.advance(29)
    r = _ver(svc.client, "alice", "wrong", record)
    assert r.status_code == 429 and r.headers["Retry-After"] == "1"

    clock.advance(1)
    assert _ver(svc.client, "alice", "wrong", record).json() == {"ok": False}
    r = _ver(svc.client, "alice", "wrong", record)
    assert r.status_code == 429 and r.headers["Retry-After"] == "30"


def test_success_resets_user_bucket(tmp_path):
    clock = FakeClock()
    svc = _limited(tmp_path, clock, login_failures=3, login_refill_seconds=60)
    record = register(svc.client)
    assert _ver(svc.client, "alice", "wrong", record).json() == {"ok": False}
    assert _ver(svc.client, "alice", "wrong", record).json() == {"ok": False}
    r = _ver(svc.client, "alice", "correct horse battery staple", record)
    assert r.json() == {"ok": True}
    for _ in range(3):
        assert _ver(svc.client, "alice", "wrong", record).json() == {"ok": False}
    assert _ver(svc.client, "alice", "wrong", record).status_code == 429


def test_unknown_user_record_null_counts_as_failure(tmp_path, monkeypatch):
    clock = FakeClock()
    svc = _limited(tmp_path, clock, login_failures=2, login_refill_seconds=60)
    calls = _count_argon(monkeypatch)
    for _ in range(2):
        r = _ver(svc.client, "ghost", "whatever", None)
        assert r.status_code == 200 and r.json() == {"ok": False}
    assert len(calls) == 2
    r = _ver(svc.client, "ghost", "whatever", None)
    assert r.status_code == 429 and r.headers["Retry-After"] == "60"
    assert len(calls) == 2


def test_brand_new_client_cannot_bypass_empty_user_bucket(tmp_path, monkeypatch):
    clock = FakeClock()
    svc = _limited(tmp_path, clock, login_failures=2, login_refill_seconds=60)
    record = register(svc.client)
    calls = _count_argon(monkeypatch)
    good = "correct horse battery staple"

    # An attacker exhausts alice's bucket; inventing a fresh client
    # string does not buy them another guess, even with the right password.
    for _ in range(2):
        assert _ver(svc.client, "alice", "wrong", record, "attacker").json() == {"ok": False}
    r = _ver(svc.client, "alice", good, record, "brand-new-client")
    assert r.status_code == 429 and r.headers["Retry-After"] == "60"
    assert len(calls) == 2  # refused before Argon2
    r = _ver(svc.client, "alice", good, record, "attacker")
    assert r.status_code == 429 and len(calls) == 2
    r = _ver(svc.client, "alice", good, record)
    assert r.status_code == 429 and len(calls) == 2


def test_trusted_client_can_login_when_user_bucket_empty(tmp_path, monkeypatch):
    clock = FakeClock()
    svc = _limited(tmp_path, clock, login_failures=2, login_refill_seconds=60)
    record = register(svc.client)
    calls = _count_argon(monkeypatch)
    good = "correct horse battery staple"

    # A successful login makes (alice, "mine") a trusted pair.
    assert _ver(svc.client, "alice", good, record, "mine").json() == {"ok": True}
    # An attacker then exhausts the bucket.
    for _ in range(2):
        assert _ver(svc.client, "alice", "wrong", record, "attacker").json() == {"ok": False}
    # A client that has never succeeded is refused...
    r = _ver(svc.client, "alice", good, record, "brand-new-client")
    assert r.status_code == 429 and len(calls) == 3
    # ...but the trusted client still gets in, and its success refills.
    r = _ver(svc.client, "alice", good, record, "mine")
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert len(calls) == 4
    for _ in range(2):
        assert _ver(svc.client, "alice", "wrong", record, "attacker").json() == {"ok": False}
    assert _ver(svc.client, "alice", good, record).status_code == 429


def test_trusted_client_loses_trust_after_a_failure(tmp_path):
    clock = FakeClock()
    svc = _limited(tmp_path, clock, login_failures=2, login_refill_seconds=60)
    record = register(svc.client)
    good = "correct horse battery staple"

    assert _ver(svc.client, "alice", good, record, "mine").json() == {"ok": True}
    for _ in range(2):
        assert _ver(svc.client, "alice", "wrong", record, "attacker").json() == {"ok": False}
    # The trusted client's bypass attempt runs, fails, and spends its trust.
    assert _ver(svc.client, "alice", "wrong", record, "mine").json() == {"ok": False}
    assert _ver(svc.client, "alice", good, record, "mine").status_code == 429
    # Trust is not restored by somebody else's success after a refill:
    # only a success from the trusted pair itself re-earns it.
    clock.advance(120)
    assert _ver(svc.client, "alice", good, record, "someone-else").json() == {"ok": True}
    for _ in range(2):
        assert _ver(svc.client, "alice", "wrong", record, "attacker").json() == {"ok": False}
    assert _ver(svc.client, "alice", good, record, "mine").status_code == 429


def test_per_client_limit_counts_verify_attempts(tmp_path, monkeypatch):
    clock = FakeClock()
    svc = _limited(
        tmp_path,
        clock,
        login_failures=0,  # isolate the client limit
        client_attempts=2,
        client_refill_seconds=10,
    )
    record = register(svc.client)
    calls = _count_argon(monkeypatch)
    good = "correct horse battery staple"
    # Successful logins count as attempts too.
    for _ in range(2):
        assert _ver(svc.client, "alice", good, record, "shared").json() == {"ok": True}
    assert len(calls) == 2
    r = _ver(svc.client, "alice", good, record, "shared")
    assert r.status_code == 429
    assert r.json() == {"error": "too many attempts"}
    assert r.headers["Retry-After"] == "10"
    assert len(calls) == 2  # refused before Argon2

    clock.advance(10)
    assert _ver(svc.client, "alice", good, record, "shared").json() == {"ok": True}
    assert _ver(svc.client, "alice", good, record, "shared").status_code == 429
    # A different client has its own bucket.
    assert _ver(svc.client, "alice", good, record, "other").json() == {"ok": True}


def test_per_client_limit_counts_register_attempts(tmp_path, monkeypatch):
    clock = FakeClock()
    svc = _limited(
        tmp_path,
        clock,
        login_failures=0,
        client_attempts=2,
        client_refill_seconds=10,
    )
    calls = _count_argon(monkeypatch)
    assert _reg(svc.client, "bob", "pw-bob", "shared").status_code == 200
    assert _reg(svc.client, "carol", "pw-carol", "shared").status_code == 200
    r = _reg(svc.client, "dave", "pw-dave", "shared")
    assert r.status_code == 429 and r.headers["Retry-After"] == "10"
    assert len(calls) == 2

    clock.advance(10)
    assert _reg(svc.client, "dave", "pw-dave", "shared").status_code == 200
    assert _reg(svc.client, "erin", "pw-erin", "elsewhere").status_code == 200


@pytest.mark.parametrize(
    "bad",
    [123, True, "", "x" * 65, "é" * 32 + "x", ["x"], {"x": 1}, None],
)
def test_client_field_validation(svc, bad):
    r = svc.client.post(
        "/v1/verify",
        json={"user": "alice", "password": "pw", "record": None, "client": bad},
        headers=API_HEADERS,
    )
    assert r.status_code == 400
    r = svc.client.post(
        "/v1/register",
        json={"user": "bob", "password": "pw", "client": bad},
        headers=API_HEADERS,
    )
    assert r.status_code == 400


def test_client_field_boundary_lengths_ok(tmp_path):
    svc = make_service(tmp_path, clock=FakeClock())
    ascii64 = "x" * 64
    utf8_64 = "é" * 32  # 64 UTF-8 bytes
    assert _reg(svc.client, "bob", "pw-bob", ascii64).status_code == 200
    assert _reg(svc.client, "carol", "pw-carol", utf8_64).status_code == 200
    r = _ver(svc.client, "bob", "wrong", None, utf8_64)
    assert r.status_code == 200 and r.json() == {"ok": False}
    # Absent client is fine too.
    assert _ver(svc.client, "bob", "wrong", None).status_code == 200


def test_limits_disabled_with_zero(tmp_path):
    clock = FakeClock()
    svc = _limited(
        tmp_path,
        clock,
        login_failures=0,
        client_attempts=0,
        login_refill_seconds=60,
        client_refill_seconds=1,
    )
    record = register(svc.client)
    # Frozen clock: nothing refills, so any enabled cap of 10/100 would bite.
    for _ in range(105):
        r = _ver(svc.client, "alice", "wrong", None, "shared")
        assert r.status_code == 200 and r.json() == {"ok": False}
    r = _ver(svc.client, "alice", "correct horse battery staple", record, "shared")
    assert r.json() == {"ok": True}


def test_lru_eviction_forgets_oldest_user_bucket(tmp_path):
    clock = FakeClock()
    svc = _limited(
        tmp_path,
        clock,
        login_failures=1,
        login_refill_seconds=60,
        client_attempts=0,
        limiter_max_entries=3,
    )
    for user in ("alice", "bob", "carol"):
        assert _ver(svc.client, user, "wrong", None).json() == {"ok": False}
    assert _ver(svc.client, "bob", "wrong", None).status_code == 429
    # dave's failure evicts alice's (oldest untouched) bucket, so alice
    # starts full again.
    assert _ver(svc.client, "dave", "wrong", None).json() == {"ok": False}
    assert _ver(svc.client, "alice", "wrong", None).json() == {"ok": False}
    assert _ver(svc.client, "alice", "wrong", None).status_code == 429


def test_limiter_tables_are_bounded_and_keyed_by_hmac():
    from rotapass.service.limits import LoginLimiter

    clock = FakeClock()
    limiter = LoginLimiter(
        login_failures=1,
        login_refill_seconds=60,
        client_attempts=2,
        client_refill_seconds=10,
        clock=clock,
        max_entries=3,
    )
    for i in range(10):
        res = limiter.begin_verify(f"user{i}".encode(), f"client{i}".encode())
        assert not isinstance(res, int)
        limiter.record_success(res)  # trusted pair entry
        assert limiter.begin_register(f"client{i}".encode()) is None
    # A success refills the user bucket to full, and a full bucket has no
    # entry at all (entries exist only while tokens are spent).
    assert len(limiter._users) == 0
    assert len(limiter._clients) == 3
    assert len(limiter._pairs) == 3
    # Raw identifiers are never kept as keys; keys are HMAC-SHA256 digests.
    for table in (limiter._users, limiter._clients, limiter._pairs):
        for key in table:
            assert len(key) == 32
            assert key not in (b"user0", b"client0")

    other = LoginLimiter(
        login_failures=1,
        login_refill_seconds=60,
        client_attempts=2,
        client_refill_seconds=10,
        clock=clock,
        max_entries=3,
    )
    _fail(limiter, b"alice")
    _fail(other, b"alice")
    assert list(limiter._users) != list(other._users)  # per-process random key


def test_limiter_reservation_caps_concurrent_attempts():
    from rotapass.service.limits import LoginLimiter

    clock = FakeClock()
    limiter = LoginLimiter(
        login_failures=10,
        login_refill_seconds=60,
        client_attempts=0,
        client_refill_seconds=1,
        clock=clock,
    )

    def attempt(_):
        res = limiter.begin_verify(b"alice", None)
        if isinstance(res, int):
            return res
        limiter.record_failure(res)
        return None

    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(attempt, range(20)))
    # Tokens are spent up front, so exactly 10 attempts get through.
    assert results.count(None) == 10
    assert [r for r in results if r is not None] == [60] * 10
    (bucket,) = limiter._users.values()
    assert bucket.tokens == 0
    assert limiter.begin_verify(b"alice", None) == 60


def test_limiter_refund_returns_reserved_token():
    from rotapass.service.limits import LoginLimiter

    limiter = LoginLimiter(
        login_failures=1,
        login_refill_seconds=60,
        client_attempts=0,
        client_refill_seconds=1,
        clock=FakeClock(),
    )
    first = limiter.begin_verify(b"alice", None)
    assert not isinstance(first, int)
    first.refund()
    first.refund()  # exactly-once: a second refund must not mint a token
    second = limiter.begin_verify(b"alice", None)
    assert not isinstance(second, int)
    limiter.record_failure(second)
    second.refund()  # no-op after the failure settled the attempt
    assert limiter.begin_verify(b"alice", None) == 60


def _begin(limiter, user, client=None):
    res = limiter.begin_verify(user, client)
    assert not isinstance(res, int)
    return res


def test_trusted_bypass_is_single_flight_when_all_begun_first():
    from rotapass.service.limits import LoginLimiter

    limiter = LoginLimiter(
        login_failures=2,
        login_refill_seconds=60,
        client_attempts=0,
        client_refill_seconds=1,
        clock=FakeClock(),
    )
    limiter.record_success(_begin(limiter, b"alice", b"mine"))  # trusted pair
    for _ in range(2):
        _fail(limiter, b"alice", b"attacker")  # empty the user bucket
    # Hold every attempt open before settling any: only one bypass may pass.
    results = [limiter.begin_verify(b"alice", b"mine") for _ in range(30)]
    passed = [r for r in results if not isinstance(r, int)]
    denied = [r for r in results if isinstance(r, int)]
    assert len(passed) == 1
    assert denied == [60] * 29
    limiter.record_failure(passed[0])  # the bypass failure spends the trust
    assert limiter.begin_verify(b"alice", b"mine") == 60


def test_reservation_all_begun_before_any_settled_caps_at_f():
    from rotapass.service.limits import LoginLimiter

    limiter = LoginLimiter(
        login_failures=10,
        login_refill_seconds=60,
        client_attempts=0,
        client_refill_seconds=1,
        clock=FakeClock(),
    )
    # Begin all attempts before settling any: spending must already have
    # happened at begin, so at most F can pass.
    results = [limiter.begin_verify(b"alice", None) for _ in range(20)]
    passed = [r for r in results if not isinstance(r, int)]
    denied = [r for r in results if isinstance(r, int)]
    assert len(passed) == 10
    assert denied == [60] * 10
    for attempt in passed:
        limiter.record_failure(attempt)
    assert limiter.begin_verify(b"alice", None) == 60


def test_spraying_invented_users_does_not_reset_spent_victim_bucket():
    from rotapass.service.limits import LoginLimiter

    limiter = LoginLimiter(
        login_failures=10,
        login_refill_seconds=60,
        client_attempts=0,
        client_refill_seconds=1,
        clock=FakeClock(),
        max_entries=5,
    )
    for _ in range(10):
        _fail(limiter, b"victim")
    assert limiter.begin_verify(b"victim", None) == 60
    # Spray far more than max_entries invented users, each failing once.
    # Each sprayed entry has spent only one token, so eviction must take
    # sprayed entries before the victim's empty bucket.
    for i in range(25):
        _fail(limiter, f"invented{i}".encode())
    assert len(limiter._users) <= 5
    assert limiter.begin_verify(b"victim", None) == 60


def test_refund_spraying_creates_no_user_entries():
    from rotapass.service.limits import LoginLimiter

    limiter = LoginLimiter(
        login_failures=10,
        login_refill_seconds=60,
        client_attempts=0,
        client_refill_seconds=1,
        clock=FakeClock(),
        max_entries=5,
    )
    for _ in range(10):
        _fail(limiter, b"victim")
    # 503-style spraying: begin then refund, for many invented users.
    for i in range(25):
        _begin(limiter, f"invented{i}".encode()).refund()
    # Refunded-back-to-full buckets keep no entry: only the victim remains.
    assert len(limiter._users) == 1
    assert limiter.begin_verify(b"victim", None) == 60


def test_success_with_attempts_in_flight_does_not_forgive_them():
    from rotapass.service.limits import LoginLimiter

    limiter = LoginLimiter(
        login_failures=3,
        login_refill_seconds=60,
        client_attempts=0,
        client_refill_seconds=1,
        clock=FakeClock(),
    )
    first, second, third = (_begin(limiter, b"alice") for _ in range(3))
    limiter.record_success(first)
    limiter.record_failure(second)
    limiter.record_failure(third)
    # The success refilled to F minus the two still in flight, and those
    # two failures settled normally afterwards: exactly one more failure
    # fits the budget, no more.
    extra = _begin(limiter, b"alice")
    limiter.record_failure(extra)
    assert limiter.begin_verify(b"alice", None) == 60


def test_client_token_refunded_when_attempt_refunded():
    from rotapass.service.limits import LoginLimiter

    limiter = LoginLimiter(
        login_failures=0,
        login_refill_seconds=60,
        client_attempts=1,
        client_refill_seconds=10,
        clock=FakeClock(),
    )
    first = _begin(limiter, b"alice", b"shared")
    first.refund()
    first.refund()  # exactly once: must not mint a second client token
    second = _begin(limiter, b"alice", b"shared")
    limiter.record_failure(second)
    assert limiter.begin_verify(b"alice", b"shared") == 10


def test_503_refunds_client_token(tmp_path, monkeypatch):
    clock = FakeClock()
    svc = _limited(
        tmp_path,
        clock,
        login_failures=10,
        login_refill_seconds=60,
        client_attempts=1,
        client_refill_seconds=60,
        max_concurrent_argon=1,
    )
    record = register(svc.client)
    entered = threading.Event()
    release = threading.Event()
    real = app_module.argon2id_hash

    def slow(password, salt, params=TEST_ONLY):
        entered.set()
        release.wait(timeout=10)
        return real(password, salt, params)

    monkeypatch.setattr(app_module, "argon2id_hash", slow)
    results = {}

    def blocker():
        results["blocker"] = _reg(svc.client, "bob", "pw-bob")

    bt = threading.Thread(target=blocker)
    bt.start()
    try:
        assert entered.wait(timeout=10)
        r = _ver(svc.client, "alice", "wrong", record, "shared")
        assert r.status_code == 503 and r.headers["Retry-After"] == "1"
    finally:
        release.set()
        bt.join(timeout=10)
    assert not bt.is_alive()
    assert results["blocker"].status_code == 200
    # The 503 refunded the sole client token: one answered attempt fits...
    r = _ver(svc.client, "alice", "wrong", record, "shared")
    assert r.status_code == 200 and r.json() == {"ok": False}
    # ...and that answered attempt spends it again.
    assert _ver(svc.client, "alice", "wrong", record, "shared").status_code == 429


def test_refresh_path_success_resets_bucket_and_trusts_pair(tmp_path):
    clock = FakeClock()
    svc = _limited(tmp_path, clock, login_failures=2, login_refill_seconds=60)
    record = register(svc.client)
    rotate(svc.client)  # the stored record is now stale: next success refreshes
    assert _ver(svc.client, "alice", "wrong", record, "attacker").json() == {"ok": False}
    r = _ver(svc.client, "alice", "correct horse battery staple", record, "mine")
    assert r.status_code == 200 and r.json().get("ok") is True
    refreshed = r.json()["record"]
    assert refreshed != record
    # The refresh counted as a success: the bucket refilled to full...
    for _ in range(2):
        assert _ver(svc.client, "alice", "wrong", refreshed, "attacker").json() == {"ok": False}
    assert _ver(svc.client, "alice", "wrong", refreshed, "attacker").status_code == 429
    # ...and (alice, "mine") is trusted, so it can still log in.
    r = _ver(svc.client, "alice", "correct horse battery staple", refreshed, "mine")
    assert r.status_code == 200 and r.json() == {"ok": True}


def test_trust_does_not_transfer_between_users(tmp_path, monkeypatch):
    clock = FakeClock()
    svc = _limited(tmp_path, clock, login_failures=2, login_refill_seconds=60)
    alice_record = register(svc.client)
    bob_record = _reg(svc.client, "bob", "bob correct password").json()["record"]
    good_alice = "correct horse battery staple"
    # (alice, "mine") becomes trusted; bob's bucket is then emptied.
    assert _ver(svc.client, "alice", good_alice, alice_record, "mine").json() == {"ok": True}
    for _ in range(2):
        assert _ver(svc.client, "bob", "wrong", bob_record, "attacker").json() == {"ok": False}
    calls = _count_argon(monkeypatch)
    # The same client string is not trusted for bob: refused before Argon2.
    r = _ver(svc.client, "bob", "bob correct password", bob_record, "mine")
    assert r.status_code == 429 and len(calls) == 0
    # Control: empty alice's bucket and the trusted pair still gets in.
    for _ in range(2):
        assert _ver(svc.client, "alice", "wrong", alice_record, "attacker").json() == {"ok": False}
    r = _ver(svc.client, "alice", good_alice, alice_record, "mine")
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert len(calls) == 3


def test_503_returns_reserved_user_token(tmp_path, monkeypatch):
    clock = FakeClock()
    svc = _limited(
        tmp_path,
        clock,
        login_failures=1,
        login_refill_seconds=60,
        max_concurrent_argon=1,
    )
    record = register(svc.client)
    entered = threading.Event()
    release = threading.Event()
    real = app_module.argon2id_hash

    def slow(password, salt, params=TEST_ONLY):
        entered.set()
        release.wait(timeout=10)
        return real(password, salt, params)

    monkeypatch.setattr(app_module, "argon2id_hash", slow)
    results = {}

    def verify_wrong(key):
        results[key] = _ver(svc.client, "alice", "wrong", record)

    # First verify reserves the sole user token, then blocks in Argon2.
    t = threading.Thread(target=verify_wrong, args=("first",))
    t.start()
    try:
        assert entered.wait(timeout=10)
        # A concurrent attempt now finds the token already reserved.
        assert _ver(svc.client, "alice", "wrong", record).status_code == 429
    finally:
        release.set()
        t.join(timeout=10)
    assert not t.is_alive()
    assert results["first"].status_code == 200
    assert results["first"].json() == {"ok": False}

    # Refill one token, occupy the Argon2 slot with a register blocker,
    # and make the next verify end in 503 before answering.
    clock.advance(60)
    entered.clear()
    release.clear()

    def blocker():
        results["blocker"] = _reg(svc.client, "bob", "pw-bob")

    bt = threading.Thread(target=blocker)
    bt.start()
    try:
        assert entered.wait(timeout=10)
        r = _ver(svc.client, "alice", "wrong", record)
        assert r.status_code == 503 and r.headers["Retry-After"] == "1"
    finally:
        release.set()
        bt.join(timeout=10)
    assert not bt.is_alive()
    assert results["blocker"].status_code == 200
    # The 503 gave the reserved token back: one failure is allowed...
    r = _ver(svc.client, "alice", "wrong", record)
    assert r.status_code == 200 and r.json() == {"ok": False}
    # ...and that failure spends it again.
    assert _ver(svc.client, "alice", "wrong", record).status_code == 429


@pytest.mark.parametrize(
    "kw",
    [
        {"login_failures": -1},
        {"client_attempts": -1},
        {"login_failures": 1.5},
        {"login_failures": True},
        {"login_refill_seconds": 0},
        {"login_refill_seconds": -5},
        {"client_refill_seconds": 0},
        {"clock": 123},
        {"limiter_max_entries": 0},
    ],
)
def test_create_app_rejects_bad_limit_config(tmp_path, kw):
    ks = Keystore.create(tmp_path / "s.bin", generate_master_key())
    with pytest.raises(ValueError):
        create_app(ks, api_token=API_TOKEN, admin_token=ADMIN_TOKEN, **kw)


def _cli_state(tmp_path, monkeypatch):
    master = generate_master_key()
    state = tmp_path / "s.bin"
    Keystore.create(state, master)
    monkeypatch.setenv("ROTAPASS_MASTER_KEY", _b64(master))
    monkeypatch.setenv("ROTAPASS_API_TOKEN", API_TOKEN)
    monkeypatch.setenv("ROTAPASS_ADMIN_TOKEN", ADMIN_TOKEN)
    for name in _LIMIT_ENV:
        monkeypatch.delenv(name, raising=False)
    return state


def _b64(data: bytes) -> str:
    import base64

    return base64.b64encode(data).decode("ascii")


def _capture_serve(monkeypatch):
    import uvicorn

    captured = {}

    def fake_run(app, *args, **kwargs):
        captured["app"] = app

    monkeypatch.setattr(uvicorn, "run", fake_run)
    return captured


def test_cli_serve_limit_flags(tmp_path, monkeypatch):
    state = _cli_state(tmp_path, monkeypatch)
    captured = _capture_serve(monkeypatch)
    rc = cli_main(
        [
            "serve",
            "--state",
            str(state),
            "--login-failures",
            "2",
            "--login-refill-seconds",
            "30",
            "--client-attempts",
            "3",
            "--client-refill-seconds",
            "5",
        ]
    )
    assert rc == 0
    client = TestClient(captured["app"], raise_server_exceptions=False)
    record = register(client)
    assert _ver(client, "alice", "wrong", record).json() == {"ok": False}
    assert _ver(client, "alice", "wrong", record).json() == {"ok": False}
    r = _ver(client, "alice", "wrong", record)
    assert r.status_code == 429
    assert int(r.headers["Retry-After"]) >= 29


def test_cli_serve_limit_env(tmp_path, monkeypatch):
    state = _cli_state(tmp_path, monkeypatch)
    monkeypatch.setenv("ROTAPASS_LOGIN_FAILURES", "1")
    monkeypatch.setenv("ROTAPASS_LOGIN_REFILL_SECONDS", "45")
    captured = _capture_serve(monkeypatch)
    assert cli_main(["serve", "--state", str(state)]) == 0
    client = TestClient(captured["app"], raise_server_exceptions=False)
    record = register(client)
    assert _ver(client, "alice", "wrong", record).json() == {"ok": False}
    r = _ver(client, "alice", "wrong", record)
    assert r.status_code == 429
    assert int(r.headers["Retry-After"]) >= 44


def test_cli_serve_flag_overrides_env(tmp_path, monkeypatch):
    state = _cli_state(tmp_path, monkeypatch)
    monkeypatch.setenv("ROTAPASS_LOGIN_FAILURES", "1")
    captured = _capture_serve(monkeypatch)
    assert cli_main(["serve", "--state", str(state), "--login-failures", "3"]) == 0
    client = TestClient(captured["app"], raise_server_exceptions=False)
    record = register(client)
    for _ in range(3):
        assert _ver(client, "alice", "wrong", record).json() == {"ok": False}
    assert _ver(client, "alice", "wrong", record).status_code == 429


@pytest.mark.parametrize(
    "env",
    [
        {"ROTAPASS_LOGIN_FAILURES": "-1"},
        {"ROTAPASS_LOGIN_FAILURES": "x"},
        {"ROTAPASS_LOGIN_REFILL_SECONDS": "0"},
        {"ROTAPASS_CLIENT_ATTEMPTS": "-2"},
        {"ROTAPASS_CLIENT_ATTEMPTS": "1.5"},
        {"ROTAPASS_CLIENT_REFILL_SECONDS": "0"},
    ],
)
def test_cli_serve_rejects_bad_limit_env(tmp_path, monkeypatch, env):
    state = _cli_state(tmp_path, monkeypatch)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    captured = _capture_serve(monkeypatch)
    assert cli_main(["serve", "--state", str(state)]) != 0
    assert "app" not in captured


@pytest.mark.parametrize(
    "extra",
    [
        ["--login-failures", "-1"],
        ["--login-refill-seconds", "0"],
        ["--client-attempts", "x"],
        ["--client-refill-seconds", "-1"],
        ["--client-attempts", "1.5"],
    ],
)
def test_cli_serve_rejects_bad_limit_flags(tmp_path, monkeypatch, extra):
    state = _cli_state(tmp_path, monkeypatch)
    with pytest.raises(SystemExit) as excinfo:
        cli_main(["serve", "--state", str(state), *extra])
    assert excinfo.value.code != 0


def _bare_limiter(failures, **kw):
    from rotapass.service.limits import LoginLimiter

    return LoginLimiter(
        login_failures=failures,
        login_refill_seconds=60,
        client_attempts=0,
        client_refill_seconds=1,
        clock=kw.pop("clock", FakeClock()),
        **kw,
    )


def test_refunded_bypass_can_bypass_again_and_mints_no_token():
    limiter = _bare_limiter(1)
    limiter.record_success(_begin(limiter, b"alice", b"mine"))
    _fail(limiter, b"alice", b"attacker")  # bucket empty
    bypass = _begin(limiter, b"alice", b"mine")
    bypass.refund()  # no answer: trust restored, no user token created
    assert limiter.begin_verify(b"alice", b"attacker") == 60
    again = _begin(limiter, b"alice", b"mine")  # the pair may bypass again
    limiter.record_failure(again)
    assert limiter.begin_verify(b"alice", b"mine") == 60


def test_eviction_scans_only_a_few_entries():
    from collections import OrderedDict

    class CountingDict(OrderedDict):
        yielded = 0

        def items(self):
            for item in super().items():
                CountingDict.yielded += 1
                yield item

    limiter = _bare_limiter(10, max_entries=1000)
    users = CountingDict()
    limiter._users = users
    for i in range(1000):
        _fail(limiter, f"u{i}".encode())
    CountingDict.yielded = 0
    for i in range(50):
        _fail(limiter, f"new{i}".encode())
    assert len(limiter._users) <= 1000
    assert CountingDict.yielded <= 50 * 16


def test_bypass_spends_trust_not_user_tokens():
    # F=2, one trusted pair. After a success, the attacker gets exactly
    # F reserved wrong guesses plus one per trusted pair.
    limiter = _bare_limiter(2)
    limiter.record_success(_begin(limiter, b"alice", b"mine"))
    winner = _begin(limiter, b"alice", b"attacker")
    other = _begin(limiter, b"alice", b"attacker")  # bucket empty
    bypass = _begin(limiter, b"alice", b"mine")
    limiter.record_success(winner)  # refill to F minus "other" in flight
    limiter.record_failure(other)
    limiter.record_failure(bypass)  # costs the pair's trust, not a token
    limiter.record_failure(_begin(limiter, b"alice", b"attacker"))
    assert limiter.begin_verify(b"alice", b"attacker") == 60
    assert limiter.begin_verify(b"alice", b"mine") == 60


def test_wrong_guesses_after_a_success_never_exceed_f_plus_trusted_pairs():
    # More bypasses in flight than F when the success settles, then each
    # bypass refunded and retried: still at most F + trusted pairs.
    failures = 2
    limiter = _bare_limiter(failures)
    trusted = [b"t1", b"t2", b"t3", b"real"]
    for client in trusted:
        limiter.record_success(_begin(limiter, b"alice", client))
    success = _begin(limiter, b"alice", b"real")
    _fail(limiter, b"alice", b"attacker")  # bucket empty
    bypasses = [_begin(limiter, b"alice", c) for c in trusted[:3]]
    limiter.record_success(success)
    wrong = 0
    for bypass in bypasses:
        bypass.refund()
        attempt = limiter.begin_verify(b"alice", b"attacker")
        if not isinstance(attempt, int):
            limiter.record_failure(attempt)
            wrong += 1
    for client in [b"attacker", *trusted]:
        while True:
            attempt = limiter.begin_verify(b"alice", client)
            if isinstance(attempt, int):
                break
            limiter.record_failure(attempt)
            wrong += 1
    assert wrong <= failures + len(trusted)


def test_pair_eviction_scans_only_a_few_entries():
    from collections import OrderedDict

    class CountingDict(OrderedDict):
        yielded = 0

        def items(self):
            for item in super().items():
                CountingDict.yielded += 1
                yield item

    limiter = _bare_limiter(10, max_entries=1000)
    limiter._pairs = CountingDict()
    for i in range(1000):
        limiter.record_success(_begin(limiter, b"alice", f"c{i}".encode()))
    CountingDict.yielded = 0
    for i in range(50):
        limiter.record_success(_begin(limiter, b"alice", f"n{i}".encode()))
    assert len(limiter._pairs) <= 1000
    assert CountingDict.yielded <= 50 * 16


@pytest.mark.parametrize("settle_x", ["refund", "success"])
def test_attempt_begun_before_trust_cannot_free_a_bypass_slot(settle_x):
    # X and Y start before the pair is trusted; Y's success creates trust.
    # X settling later must not free the bypass slot B holds.
    limiter = _bare_limiter(2)
    x = _begin(limiter, b"alice", b"mine")
    y = _begin(limiter, b"alice", b"mine")
    limiter.record_success(y)  # pair trusted; tokens = F - 1 (X in flight)
    _begin(limiter, b"alice", b"attacker")  # takes the last token
    b = _begin(limiter, b"alice", b"mine")  # the one bypass
    assert b.bypass
    if settle_x == "refund":
        x.refund()  # token back to the bucket
        _begin(limiter, b"alice", b"attacker")  # takes it again
    else:
        limiter.record_success(x)
        while not isinstance(limiter.begin_verify(b"alice", b"attacker"), int):
            pass
    second = limiter.begin_verify(b"alice", b"mine")
    assert isinstance(second, int), "a second concurrent bypass from the same pair"


def test_pair_with_attempt_in_flight_is_never_evicted():
    # Reviewer's sequence: evicting the pair while its bypass is in flight,
    # then recreating it by a success, must not allow a second bypass.
    limiter = _bare_limiter(2, max_entries=16)
    s = _begin(limiter, b"alice", b"mine")  # begun before the pair is trusted
    limiter.record_success(_begin(limiter, b"alice", b"mine"))
    _fail(limiter, b"alice", b"attacker")  # bucket empty
    b1 = _begin(limiter, b"alice", b"mine")
    assert b1.bypass
    held = []
    for i in range(15):  # decoy trusted pairs, each with an attempt held open
        user = f"decoy{i}".encode()
        limiter.record_success(_begin(limiter, user, b"c"))
        held.append(_begin(limiter, user, b"c"))
    limiter.record_success(_begin(limiter, b"trigger", b"c"))  # table overflows
    limiter.record_success(s)  # refills; must not recreate a fresh pair slot
    _fail(limiter, b"alice", b"attacker")
    _fail(limiter, b"alice", b"attacker")  # bucket empty again
    assert isinstance(limiter.begin_verify(b"alice", b"mine"), int)
    for attempt in held:
        attempt.refund()
    limiter.record_failure(b1)


def test_success_refill_clamps_at_zero_when_attempts_span_refills():
    clock = FakeClock()
    limiter = _bare_limiter(2, clock=clock)
    first = [_begin(limiter, b"alice", None) for _ in range(2)]
    clock.advance(120)  # refilled while both are still in flight
    second = [_begin(limiter, b"alice", None) for _ in range(2)]
    limiter.record_success(first[0])
    for attempt in [first[1], *second]:
        limiter.record_failure(attempt)
    assert limiter.begin_verify(b"alice", None) == 60


def test_pair_table_exceeds_bound_only_by_pairs_in_flight():
    limiter = _bare_limiter(2, max_entries=16)
    held = []
    for i in range(16):  # the 16 oldest pairs all have an attempt in flight
        user = f"held{i}".encode()
        limiter.record_success(_begin(limiter, user, b"c"))
        held.append(_begin(limiter, user, b"c"))
    for n in range(500):
        limiter.record_success(_begin(limiter, f"new{n}".encode(), b"c"))
    assert len(limiter._pairs) <= 16 + len(held)
    for attempt in held:
        attempt.refund()
