"""Tests for built-in login/attempt limiting (service/limits.py)."""

from __future__ import annotations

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


def test_correct_password_with_clean_client_bypasses_empty_user_bucket(tmp_path, monkeypatch):
    clock = FakeClock()
    svc = _limited(tmp_path, clock, login_failures=2, login_refill_seconds=60)
    record = register(svc.client)
    calls = _count_argon(monkeypatch)
    good = "correct horse battery staple"

    # Exhaust alice's bucket from client A.
    for _ in range(2):
        assert _ver(svc.client, "alice", "wrong", record, "client-a").json() == {"ok": False}
    # No client: refused without Argon2, even with the right password.
    r = _ver(svc.client, "alice", good, record)
    assert r.status_code == 429 and len(calls) == 2
    # Client A already failed for alice: refused without Argon2.
    r = _ver(svc.client, "alice", good, record, "client-a")
    assert r.status_code == 429 and len(calls) == 2
    # A clean client (no failures for alice) still gets in, and resets the bucket.
    r = _ver(svc.client, "alice", good, record, "client-b")
    assert r.status_code == 200 and r.json() == {"ok": True}

    # Exhaust again from A; a wrong guess from clean client C spends C's
    # one bypass (and makes C dirty), so C cannot then log in either.
    for _ in range(2):
        assert _ver(svc.client, "alice", "wrong", record, "client-a").json() == {"ok": False}
    before = len(calls)
    assert _ver(svc.client, "alice", "wrong", record, "client-c").json() == {"ok": False}
    assert len(calls) == before + 1  # bypass attempt did run Argon2
    r = _ver(svc.client, "alice", good, record, "client-c")
    assert r.status_code == 429 and len(calls) == before + 1
    r = _ver(svc.client, "alice", good, record, "client-d")
    assert r.status_code == 200 and r.json() == {"ok": True}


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
        limiter.record_failure(f"user{i}".encode(), f"client{i}".encode())
        assert limiter.begin_register(f"client{i}".encode()) is None
    assert len(limiter._users) == 3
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
    limiter.record_failure(b"alice", None)
    other.record_failure(b"alice", None)
    assert list(limiter._users) != list(other._users)  # per-process random key


def test_limiter_record_failure_is_thread_safe():
    from rotapass.service.limits import LoginLimiter

    clock = FakeClock()
    limiter = LoginLimiter(
        login_failures=10,
        login_refill_seconds=60,
        client_attempts=0,
        client_refill_seconds=1,
        clock=clock,
    )
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda _: limiter.record_failure(b"alice", None), range(50)))
    (bucket,) = limiter._users.values()
    assert bucket.tokens == 0
    assert limiter.begin_verify(b"alice", None) == 60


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
