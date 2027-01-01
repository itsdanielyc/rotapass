"""Tests for the rotapass HTTP service (rotapass.service.app endpoints)."""

from __future__ import annotations

import base64
import inspect
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest
from starlette.testclient import TestClient

from rotapass.crypto.hashing import TEST_ONLY, Argon2Params
from rotapass.service import app as app_module
from rotapass.service.app import ApiError, _ArgonLimiter, create_app
from rotapass.service.envelope import decode_envelope, encode_envelope
from rotapass.service.keystore import Keystore, generate_master_key

from ..conftest import (
    ADMIN_HEADERS,
    ADMIN_TOKEN,
    API_HEADERS,
    API_TOKEN,
    make_service,
    register,
    rekey,
    retire,
    rotate,
    verify,
)


def _rotate_and_retire_once(svc):
    state = {"done": False}

    def fire():
        if not state["done"]:
            state["done"] = True
            svc.ks.rotate()
            svc.ks.retire(svc.ks.snapshot().epoch)

    return fire


def _hook_argon(monkeypatch, call_index, action):
    import rotapass.service.app as app_mod

    real = app_mod.argon2id_hash
    calls = {"n": 0}

    def hooked(*a, **k):
        out = real(*a, **k)
        calls["n"] += 1
        if calls["n"] == call_index:
            action()
        return out

    monkeypatch.setattr(app_mod, "argon2id_hash", hooked)


def test_create_app_rejects_bad_tokens(tmp_path):
    ks = Keystore.create(tmp_path / "s.bin", generate_master_key())
    with pytest.raises(ValueError):
        create_app(ks, api_token="short", admin_token=ADMIN_TOKEN)
    with pytest.raises(ValueError):
        create_app(ks, api_token=API_TOKEN, admin_token="short")
    with pytest.raises(ValueError):
        create_app(ks, api_token=API_TOKEN, admin_token=API_TOKEN)
    with pytest.raises(ValueError):
        create_app(ks, api_token=API_TOKEN, admin_token=ADMIN_TOKEN, max_concurrent_argon=0)


def test_health_needs_no_token(svc):
    r = svc.client.get("/v1/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "epoch": 0, "min_creation_epoch": 0, "role": "primary"}
    rotate(svc.client)
    assert svc.client.get("/v1/health").json() == {
        "status": "ok",
        "epoch": 1,
        "min_creation_epoch": 0,
        "role": "primary",
    }


@pytest.mark.parametrize(
    "path,body",
    [
        ("/v1/register", {"user": "alice", "password": "pw"}),
        ("/v1/verify", {"user": "alice", "password": "pw", "record": None}),
        ("/v1/apply", {"records": []}),
        ("/v1/rekey", {"records": []}),
        ("/v1/rotate", {}),
        ("/v1/retire", {"before_epoch": 0}),
    ],
)
def test_missing_and_wrong_tokens_rejected(svc, path, body):
    assert svc.client.post(path, json=body).status_code == 401
    bad = {"Authorization": "Bearer wrong-token-that-is-long-enough"}
    assert svc.client.post(path, json=body, headers=bad).status_code == 401
    assert svc.client.get("/v1/tokens").status_code == 401
    assert svc.client.get("/v1/tokens", headers=bad).status_code == 401


def test_token_roles_are_separate(svc):
    # API token must not rotate/retire; admin token must not do routine work.
    assert svc.client.post("/v1/rotate", json={}, headers=API_HEADERS).status_code == 403
    assert svc.client.post("/v1/retire", json={"before_epoch": 0}, headers=API_HEADERS).status_code == 403
    r = svc.client.post(
        "/v1/register",
        json={"user": "a", "password": "pw"},
        headers=ADMIN_HEADERS,
    )
    assert r.status_code == 401
    assert svc.client.get("/v1/tokens", headers=ADMIN_HEADERS).status_code == 401
    assert svc.client.post("/v1/rekey", json={"records": []}, headers=ADMIN_HEADERS).status_code == 401


def test_register_then_verify_current_epoch_no_refresh(svc):
    record = register(svc.client)
    assert record.startswith("rpv2.")
    env = decode_envelope(record)
    assert env.epoch == 0 and env.params == TEST_ONLY and len(env.salt) == 16
    r = verify(svc.client, "alice", "correct horse battery staple", record)
    assert r.json() == {"ok": True}


def test_verify_never_true_for_wrong_inputs(svc):
    alice = register(svc.client, "alice", "alice-password")
    bob = register(svc.client, "bob", "bob-password")
    cases = [
        ("alice", "wrong-password", alice),  # wrong password
        ("mallory", "alice-password", alice),  # wrong user
        ("alice", "bob-password", bob),  # other user's record+pw
        ("alice", "alice-password", bob),  # other user's record
        ("bob", "alice-password", alice),  # swapped
        ("alice", "alice-password", None),  # null record
        ("alice", "alice-password", "garbage"),  # garbage record
        ("alice", "alice-password", ""),  # empty record
        ("nobody", "whatever", None),  # unknown user
    ]
    for user, password, record in cases:
        r = verify(svc.client, user, password, record)
        assert r.status_code == 200, (user, r.text)
        assert r.json() == {"ok": False}, (user, password, record)
    # Missing record field is treated like null.
    r = svc.client.post(
        "/v1/verify",
        json={"user": "alice", "password": "alice-password"},
        headers=API_HEADERS,
    )
    assert r.json() == {"ok": False}


def test_verify_rejects_record_from_other_keyholder(tmp_path, svc):
    record = register(svc.client, "alice", "same-password")
    other = make_service(tmp_path, "other.bin")
    other_record = register(other.client, "alice", "same-password")
    r = verify(svc.client, "alice", "same-password", other_record)
    assert r.json() == {"ok": False}
    r = verify(other.client, "alice", "same-password", record)
    assert r.json() == {"ok": False}


def test_verify_after_rotation_returns_refreshed_record(svc):
    old = register(svc.client)
    rotate(svc.client)
    r = verify(svc.client, "alice", "wrong", old)
    assert r.json() == {"ok": False}
    r = verify(svc.client, "alice", "correct horse battery staple", old)
    body = r.json()
    assert body["ok"] is True and body["record"] != old
    env = decode_envelope(body["record"])
    assert env.epoch == 1
    assert int.from_bytes(env.record[1:9], "big") == 1  # created at epoch 1
    r2 = verify(svc.client, "alice", "correct horse battery staple", body["record"])
    assert r2.json() == {"ok": True}  # current epoch: no further refresh


def test_verify_refreshes_when_argon_params_change(svc):
    old = register(svc.client)
    stronger = Argon2Params(time_cost=1, memory_kib=128, parallelism=1)
    app2 = create_app(svc.ks, api_token=API_TOKEN, admin_token=ADMIN_TOKEN, argon_params=stronger)
    client2 = TestClient(app2, raise_server_exceptions=False)
    r = verify(client2, "alice", "correct horse battery staple", old)
    body = r.json()
    assert body["ok"] is True and body["record"] != old
    env = decode_envelope(body["record"])
    assert env.params == stronger
    assert env.salt != decode_envelope(old).salt
    r2 = verify(client2, "alice", "correct horse battery staple", body["record"])
    assert r2.json() == {"ok": True}
    assert verify(client2, "alice", "wrong", body["record"]).json() == {"ok": False}


def test_verify_always_runs_argon2(svc, monkeypatch):
    record = register(svc.client)
    real = app_module.argon2id_hash
    calls = []

    def counting(password, salt, params=TEST_ONLY):
        calls.append((salt, params))
        return real(password, salt, params)

    monkeypatch.setattr(app_module, "argon2id_hash", counting)
    assert verify(svc.client, "ghost", "pw", None).json() == {"ok": False}
    assert len(calls) == 1
    calls.clear()
    assert verify(svc.client, "alice", "pw", "garbage").json() == {"ok": False}
    assert len(calls) == 1
    calls.clear()
    assert verify(svc.client, "alice", "wrong", record).json() == {"ok": False}
    assert len(calls) == 1


@pytest.mark.parametrize(
    "body",
    [
        {"password": "pw"},
        {"user": "alice"},
        {"user": "", "password": "pw"},
        {"user": "alice", "password": ""},
        {"user": 42, "password": "pw"},
        {"user": "alice", "password": ["pw"]},
        {"user": None, "password": "pw"},
        {"user": "a" * 257, "password": "pw"},
        {"user": "é" * 129, "password": "pw"},  # 258 UTF-8 bytes
        {"user": "alice", "password": "p" * 1025},
        {"user": "alice", "password": "é" * 513},  # 1026 UTF-8 bytes
    ],
)
def test_register_validation(svc, body):
    r = svc.client.post("/v1/register", json=body, headers=API_HEADERS)
    assert r.status_code == 400, body


def test_register_boundary_lengths_ok(svc):
    r = svc.client.post(
        "/v1/register",
        json={"user": "é" * 128, "password": "é" * 512},  # 256 / 1024 bytes
        headers=API_HEADERS,
    )
    assert r.status_code == 200, r.text


def test_verify_validation(svc):
    record = register(svc.client)
    for body in (
        {"user": "alice", "password": "pw", "record": 42},
        {"user": "alice", "password": "pw", "record": {"x": 1}},
        {"user": "alice", "password": "p" * 2000, "record": record},
        {"password": "pw", "record": record},
    ):
        r = svc.client.post("/v1/verify", json=body, headers=API_HEADERS)
        assert r.status_code == 400, body


def test_non_json_and_wrong_shape_bodies(svc):
    h = {**API_HEADERS, "Content-Type": "application/json"}
    assert svc.client.post("/v1/register", content=b"{not json", headers=h).status_code == 400
    assert svc.client.post("/v1/register", content=b"", headers=h).status_code == 400
    assert svc.client.post("/v1/register", json=[1, 2], headers=h).status_code == 400
    assert svc.client.post("/v1/register", json="str", headers=h).status_code == 400


def test_body_size_limits(svc):
    h = {**API_HEADERS, "Content-Type": "application/json"}
    big = b"{" + b" " * (1024 * 1024 + 10) + b"}"
    assert svc.client.post("/v1/register", content=big, headers=h).status_code == 413
    # /v1/apply allows up to 8 MiB but not more.
    r = svc.client.post(
        "/v1/apply",
        content=b'{"records": ["' + b"x" * (8 * 1024 * 1024) + b'"]}',
        headers=h,
    )
    assert r.status_code == 413


def test_wrong_method_and_path_not_5xx(svc):
    assert svc.client.get("/v1/register", headers=API_HEADERS).status_code == 405
    assert svc.client.post("/v1/health", headers=API_HEADERS).status_code == 405
    assert svc.client.get("/v1/nope").status_code == 404


def test_rotate_endpoint(svc):
    r = svc.client.post("/v1/rotate", json={}, headers=ADMIN_HEADERS)
    assert r.json() == {"epoch": 1, "token_bytes": 11561}
    r = svc.client.post("/v1/rotate", headers=ADMIN_HEADERS)  # no body at all
    assert r.json() == {"epoch": 2, "token_bytes": 11561}
    assert Keystore.load(svc.state, svc.master).epoch == 2


def test_tokens_endpoint(svc):
    r = svc.client.get("/v1/tokens", headers=API_HEADERS)
    assert r.json() == {"epoch": 0, "tokens": []}
    rotate(svc.client)
    rotate(svc.client)
    r = svc.client.get("/v1/tokens", headers=API_HEADERS)
    body = r.json()
    assert body["epoch"] == 2 and len(body["tokens"]) == 2
    decoded = [base64.b64decode(t) for t in body["tokens"]]
    assert all(len(t) == 11561 for t in decoded)
    assert decoded == list(svc.ks.public_snapshot()[1])


def test_apply_brings_records_to_current_epoch(svc):
    alice = register(svc.client, "alice", "alice-password")
    bob = register(svc.client, "bob", "bob-password")
    rotate(svc.client)
    rotate(svc.client)
    r = svc.client.post(
        "/v1/apply",
        json={"records": [alice, bob, "garbage"]},
        headers=API_HEADERS,
    )
    assert r.status_code == 200, r.text
    out = r.json()["records"]
    assert out[2:] == ["garbage"]
    for updated, user, pw in (
        (out[0], "alice", "alice-password"),
        (out[1], "bob", "bob-password"),
    ):
        assert updated != (alice if user == "alice" else bob)
        assert decode_envelope(updated).epoch == 2
        assert verify(svc.client, user, pw, updated).json()["ok"] is True
        assert verify(svc.client, user, "wrong", updated).json() == {"ok": False}
    # Already-current records are returned unchanged.
    r = svc.client.post("/v1/apply", json={"records": out[:2]}, headers=API_HEADERS)
    assert r.json()["records"] == out[:2]


def test_apply_validation(svc):
    assert svc.client.post("/v1/apply", json={"records": "nope"}, headers=API_HEADERS).status_code == 400
    assert svc.client.post("/v1/apply", json={}, headers=API_HEADERS).status_code == 400
    too_many = svc.client.post("/v1/apply", json={"records": ["x"] * 1001}, headers=API_HEADERS)
    assert too_many.status_code == 400
    exactly = svc.client.post("/v1/apply", json={"records": ["x"] * 1000}, headers=API_HEADERS)
    assert exactly.status_code == 200
    assert exactly.json()["records"] == ["x"] * 1000


def test_apply_endpoint_cannot_reach_secret(svc, monkeypatch):
    record = register(svc.client)
    rotate(svc.client)

    def boom(self):
        raise AssertionError("apply path touched the secret key")

    monkeypatch.setattr(Keystore, "current_key", property(boom))
    r = svc.client.post("/v1/apply", json={"records": [record]}, headers=API_HEADERS)
    assert r.status_code == 200, r.text
    assert decode_envelope(r.json()["records"][0]).epoch == 1

    # Structural check: the handler (and the _apply_envelopes helper it
    # delegates to) must not reference the secret key; snapshots are taken
    # by the shared stable-snapshot retry wrapper and the helper uses
    # only the snapshot's public epoch/tokens.
    source = inspect.getsource(app_module)
    segment = source[source.index("async def apply") : source.index("async def rekey")]
    helper = source[source.index("def _apply_envelopes") : source.index("def _validate_envelope_entries")]
    combined = segment + helper
    assert "_at_stable_snapshot" in segment
    assert "current_key" not in combined
    assert ".key" not in combined.replace("keystore", "")
    assert "snap.tokens" in helper and "snap.epoch" in helper


def test_argon_limiter_unit():
    limiter = _ArgonLimiter(1)
    limiter.acquire()
    with pytest.raises(ApiError) as exc:
        limiter.acquire()
    assert exc.value.status == 503
    assert exc.value.headers.get("Retry-After") == "1"
    limiter.release()
    limiter.acquire()
    limiter.release()


def test_argon_limit_returns_503_with_retry_after(svc, monkeypatch):
    entered = threading.Event()
    release = threading.Event()
    real = app_module.argon2id_hash

    def slow(password, salt, params=TEST_ONLY):
        entered.set()
        release.wait(timeout=10)
        return real(password, salt, params)

    monkeypatch.setattr(app_module, "argon2id_hash", slow)
    app = create_app(
        svc.ks,
        api_token=API_TOKEN,
        admin_token=ADMIN_TOKEN,
        argon_params=TEST_ONLY,
        max_concurrent_argon=1,
    )
    client = TestClient(app, raise_server_exceptions=False)
    results = {}

    def first():
        results["first"] = client.post(
            "/v1/register",
            json={"user": "alice", "password": "pw-alice"},
            headers=API_HEADERS,
        )

    t = threading.Thread(target=first)
    t.start()
    try:
        assert entered.wait(timeout=10)
        second = client.post(
            "/v1/register",
            json={"user": "bob", "password": "pw-bob"},
            headers=API_HEADERS,
        )
        assert second.status_code == 503
        assert second.headers.get("retry-after") == "1"
    finally:
        release.set()
        t.join(timeout=10)
    assert results["first"].status_code == 200


def test_concurrent_rotate_and_verify(svc):
    alice = register(svc.client, "alice", "alice-password")
    bob = register(svc.client, "bob", "bob-password")

    def do_verify(i):
        user, pw, rec = (
            ("alice", "alice-password", alice)
            if i % 2 == 0
            else (
                "bob",
                "bob-password",
                bob,
            )
        )
        r = verify(svc.client, user, pw, rec)
        assert r.status_code == 200
        body = r.json()
        assert body["ok"] is True
        return (user, pw, body.get("record", rec))

    def do_rotate(_i):
        return rotate(svc.client)

    def do_register(i):
        r = svc.client.post(
            "/v1/register",
            json={"user": f"user{i}", "password": f"password-{i}"},
            headers=API_HEADERS,
        )
        assert r.status_code == 200
        return r.json()["record"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = []
        for i in range(6):
            futures.append(pool.submit(do_verify, i))
        for i in range(3):
            futures.append(pool.submit(do_rotate, i))
        for i in range(3):
            futures.append(pool.submit(do_register, i))
        results = [f.result(timeout=60) for f in futures]

    assert svc.ks.epoch == 3
    assert Keystore.load(svc.state, svc.master).epoch == 3
    for user, pw, rec in results[:6]:
        assert verify(svc.client, user, pw, rec).json()["ok"] is True
    for i, rec in enumerate(results[9:]):
        assert verify(svc.client, f"user{i}", f"password-{i}", rec).json()["ok"] is True
    assert verify(svc.client, "alice", "alice-password", alice).json()["ok"] is True


def test_persistence_across_restart(tmp_path):
    svc1 = make_service(tmp_path)
    record = register(svc1.client)
    rotate(svc1.client)
    # Simulate a restart: fresh keystore loaded from disk, fresh app.
    ks2 = Keystore.load(svc1.state, svc1.master)
    app2 = create_app(ks2, api_token=API_TOKEN, admin_token=ADMIN_TOKEN, argon_params=TEST_ONLY)
    client2 = TestClient(app2, raise_server_exceptions=False)
    r = verify(client2, "alice", "correct horse battery staple", record)
    assert r.json()["ok"] is True


def test_rekey_endpoint_recreates_at_current_epoch(svc):
    alice = register(svc.client, "alice", "alice-password")
    bob = register(svc.client, "bob", "bob-password")
    rotate(svc.client)
    rotate(svc.client)  # epoch 2; alice/bob still envelopes at epoch 0
    body = rekey(svc.client, [alice, bob, "garbage"])
    assert body["failed"] == [2]
    assert body["records"][2] == "garbage"
    for original, updated, user, pw in (
        (alice, body["records"][0], "alice", "alice-password"),
        (bob, body["records"][1], "bob", "bob-password"),
    ):
        assert updated != original
        env_old, env_new = decode_envelope(original), decode_envelope(updated)
        assert env_new.epoch == 2
        assert int.from_bytes(env_new.record[1:9], "big") == 2  # created now
        assert env_new.salt == env_old.salt and env_new.params == env_old.params
        assert verify(svc.client, user, pw, updated).json() == {"ok": True}
        assert verify(svc.client, user, "wrong", updated).json() == {"ok": False}
    # Rekeying current-epoch records is a deterministic no-op success.
    again = rekey(svc.client, body["records"][:2])
    assert again == {"records": body["records"][:2], "failed": []}


def test_retire_endpoint_floor_and_rejections(svc):
    alice = register(svc.client, "alice", "alice-password")  # creation epoch 0
    rotate(svc.client)  # epoch 1
    alice_new = rekey(svc.client, [alice])["records"][0]  # creation epoch 1
    # Validation: beyond current epoch, wrong types, decrease.
    assert retire(svc.client, 2).status_code == 400
    assert retire(svc.client, "1").status_code == 400
    assert retire(svc.client, True).status_code == 400
    assert svc.client.post("/v1/retire", json={}, headers=ADMIN_HEADERS).status_code == 400
    r = retire(svc.client, 1)
    assert r.status_code == 200, r.text
    assert r.json() == {"epoch": 1, "min_creation_epoch": 1}
    assert svc.client.get("/v1/health").json()["min_creation_epoch"] == 1
    # Rekeyed record (creation 1) still verifies; the epoch-0 one is retired.
    assert verify(svc.client, "alice", "alice-password", alice_new).json() == {"ok": True}
    assert verify(svc.client, "alice", "alice-password", alice).json() == {"ok": False}
    # ... and rekey refuses it too (returned unchanged, listed failed).
    body = rekey(svc.client, [alice])
    assert body == {"records": [alice], "failed": [0]}
    # The floor can never decrease; equal is an idempotent no-op.
    assert retire(svc.client, 0).status_code == 400
    assert retire(svc.client, 1).status_code == 200
    # Rotation preserves the floor, and retirement persists across reload.
    rotate(svc.client)
    assert svc.ks.min_creation_epoch == 1
    loaded = Keystore.load(svc.state, svc.master)
    assert loaded.min_creation_epoch == 1 and loaded.snapshot().epoch == 2


def test_cheap_verify_rejections_run_dummy_argon2_with_configured_params(svc, monkeypatch):
    record = register(svc.client)
    env = decode_envelope(record)
    stronger = Argon2Params(time_cost=1, memory_kib=128, parallelism=1)
    future = encode_envelope(env.epoch + 5, stronger, env.salt, env.record)
    real = app_module.argon2id_hash
    calls = []

    def counting(password, salt, params=TEST_ONLY):
        calls.append((salt, params))
        return real(password, salt, params)

    monkeypatch.setattr(app_module, "argon2id_hash", counting)
    r = verify(svc.client, "alice", "correct horse battery staple", future)
    assert r.json() == {"ok": False}
    # Rejected before Argon2 on the envelope's (stronger) parameters:
    # exactly one dummy hash with the configured parameters instead.
    assert len(calls) == 1 and calls[0][1] == TEST_ONLY and calls[0][1] != stronger
    # Retired creation epoch: same dummy treatment.
    calls.clear()
    rotate(svc.client)
    svc.ks.retire(1)
    retired_env = encode_envelope(1, stronger, env.salt, env.record)
    r = verify(svc.client, "alice", "correct horse battery staple", retired_env)
    assert r.json() == {"ok": False}
    assert len(calls) == 1 and calls[0][1] == TEST_ONLY


def test_malformed_json_never_500(svc):
    h = {**API_HEADERS, "Content-Type": "application/json"}
    assert (
        svc.client.post(
            "/v1/register",
            content=b'{"user": ' + b"9" * 6000 + b', "password": "x"}',
            headers=h,
        ).status_code
        == 400
    )
    assert svc.client.post("/v1/register", content=b"[" * 50000 + b"]" * 50000, headers=h).status_code in (
        400,
        413,
    )
    assert (
        svc.client.post("/v1/register", content=b'{"user": NaN, "password": "x"}', headers=h).status_code
        == 400
    )
    assert (
        svc.client.post(
            "/v1/register",
            content=b'{"user": "alice", "password": -Infinity}',
            headers=h,
        ).status_code
        == 400
    )
    assert (
        svc.client.post(
            "/v1/register",
            content=b'{"user": "\\ud800", "password": "pw"}',
            headers=h,
        ).status_code
        == 400
    )


@pytest.mark.parametrize("path", ["/v1/apply", "/v1/rekey"])
def test_apply_rekey_entry_validation(svc, path):
    h = {**API_HEADERS, "Content-Type": "application/json"}
    for records in ([42], [None], [["x"]], ["x" * 65_537]):
        r = svc.client.post(path, json={"records": records}, headers=API_HEADERS)
        assert r.status_code == 400, (path, records)
    # Lone surrogates and non-JSON constants are 400, never 500.
    assert svc.client.post(path, content=b'{"records": ["\\ud800"]}', headers=h).status_code == 400
    assert svc.client.post(path, content=b'{"records": [NaN]}', headers=h).status_code == 400
    # Exactly 64 KiB is accepted (and returned unchanged: not an envelope).
    ok = svc.client.post(path, json={"records": ["x" * 65_536]}, headers=API_HEADERS)
    assert ok.status_code == 200, ok.text
    assert ok.json()["records"] == ["x" * 65_536]


def test_create_app_rejects_tokens_with_space_or_non_ascii(tmp_path):
    ks = Keystore.create(tmp_path / "s.bin", generate_master_key())
    bad_tokens = [
        "api token with spaces in it........",
        "a" * 31 + "\t" + "a" * 8,
        "é" + "a" * 40,
        "a" * 40 + "\x7f",
    ]
    for bad in bad_tokens:
        with pytest.raises(ValueError):
            create_app(ks, api_token=bad, admin_token=ADMIN_TOKEN)
        with pytest.raises(ValueError):
            create_app(ks, api_token=API_TOKEN, admin_token=bad)


def test_create_app_rejects_unusable_argon_params(tmp_path):
    from rotapass.crypto.hashing import Argon2Params

    with pytest.raises(ValueError):
        make_service(tmp_path, params=Argon2Params(time_cost=1, memory_kib=8, parallelism=8))


def test_retire_floor_uses_creation_epoch_not_envelope_epoch(svc):
    old = register(svc.client, "alice", "alice-password")  # created at epoch 0
    rotate(svc.client)  # epoch 1
    r = svc.client.post("/v1/apply", json={"records": [old]}, headers=API_HEADERS)
    applied = r.json()["records"][0]  # envelope epoch 1, creation epoch still 0
    assert decode_envelope(applied).epoch == 1
    assert retire(svc.client, 1).status_code == 200
    assert verify(svc.client, "alice", "alice-password", applied).json() == {"ok": False}
    assert rekey(svc.client, [applied]) == {"records": [applied], "failed": [0]}


def test_register_snapshot_taken_after_hashing(svc, monkeypatch):
    # A retire that lands while Argon2 runs must not yield an already-retired record.
    import rotapass.service.app as app_mod

    real = app_mod.argon2id_hash
    state = {"done": False}

    def slow_hash(*a, **k):
        out = real(*a, **k)
        if not state["done"]:
            state["done"] = True
            svc.ks.rotate()
            svc.ks.retire(1)
        return out

    monkeypatch.setattr(app_mod, "argon2id_hash", slow_hash)
    rec = register(svc.client, "alice", "alice-password")
    monkeypatch.setattr(app_mod, "argon2id_hash", real)
    assert decode_envelope(rec).epoch == 1
    assert verify(svc.client, "alice", "alice-password", rec).json() == {"ok": True}


def test_params_refresh_respects_retire_during_fresh_hash(tmp_path, monkeypatch):
    from rotapass.crypto.hashing import Argon2Params

    old = make_service(tmp_path, name="s.bin", params=Argon2Params(1, 64, 1))
    rec = register(old.client, "alice", "alice-password")
    new = SimpleNamespace(ks=old.ks)
    app = create_app(
        old.ks, api_token=API_TOKEN, admin_token=ADMIN_TOKEN, argon_params=Argon2Params(1, 128, 1)
    )
    new.client = TestClient(app, raise_server_exceptions=False)
    _hook_argon(monkeypatch, 2, _rotate_and_retire_once(new))  # the fresh-salt hash
    body = verify(new.client, "alice", "alice-password", rec).json()
    assert body["ok"] is True and decode_envelope(body["record"]).epoch == 1
    assert verify(new.client, "alice", "alice-password", body["record"]).json()["ok"] is True


def test_verify_refreshes_when_retire_lands_during_hash(svc, monkeypatch):
    rec = register(svc.client, "alice", "alice-password")  # current epoch: no refresh due
    _hook_argon(monkeypatch, 1, _rotate_and_retire_once(svc))
    body = verify(svc.client, "alice", "alice-password", rec).json()
    assert body["ok"] is True and "record" in body
    assert verify(svc.client, "alice", "alice-password", body["record"]).json() == {"ok": True}


def test_mint_retries_when_retire_lands_during_protect(svc, monkeypatch):
    import rotapass.service.app as app_mod

    real = app_mod._protect
    fire = _rotate_and_retire_once(svc)

    def hooked(*a, **k):
        out = real(*a, **k)
        fire()
        return out

    monkeypatch.setattr(app_mod, "_protect", hooked)
    rec = register(svc.client, "alice", "alice-password")
    assert decode_envelope(rec).epoch == 1
    assert verify(svc.client, "alice", "alice-password", rec).json() == {"ok": True}


def test_rekey_batch_redone_when_retire_lands_mid_batch(svc, monkeypatch):
    import rotapass.service.app as app_mod

    recs = [register(svc.client, u, "pw-" + u) for u in ("a", "b")]
    rotate(svc.client)  # epoch 1
    real = app_mod._rekey_envelopes
    fire = _rotate_and_retire_once(svc)  # -> epoch 2, floor 2

    def hooked(*a, **k):
        out = real(*a, **k)
        fire()
        return out

    monkeypatch.setattr(app_mod, "_rekey_envelopes", hooked)
    body = rekey(svc.client, recs)
    # The retire (floor 2) landed before these creation-0 records were
    # rekeyed, so they are retired: they must come back as failed, never as
    # "rekeyed" records below the floor that would silently fail to verify.
    assert body == {"records": recs, "failed": [0, 1]}


def test_verify_never_says_ok_with_a_dead_record(svc, monkeypatch):
    # Retire lands after every mint attempt: refresh cannot succeed, and the
    # stored record is below the floor, so the answer must be 503 (retry), not ok.
    import rotapass.service.app as app_mod

    rec = register(svc.client, "alice", "alice-password")  # creation 0
    rotate(svc.client)  # epoch 1: refresh due
    real = app_mod._protect

    def hooked(*a, **k):
        out = real(*a, **k)
        svc.ks.rotate()
        svc.ks.retire(svc.ks.snapshot().epoch)
        return out

    monkeypatch.setattr(app_mod, "_protect", hooked)
    r = verify(svc.client, "alice", "alice-password", rec)
    assert r.status_code == 503 and r.headers.get("Retry-After") == "1"


def test_verify_ok_without_refresh_when_record_still_live(svc, monkeypatch):
    # Refresh fails but nothing was retired: best-effort ok without a record.
    import rotapass.service.app as app_mod

    rec = register(svc.client, "alice", "alice-password")
    rotate(svc.client)

    def boom(*a, **k):
        raise RuntimeError("protect failed")

    monkeypatch.setattr(app_mod, "_protect", boom)
    r = verify(svc.client, "alice", "alice-password", rec)
    assert r.status_code == 200 and r.json() == {"ok": True}


def test_verify_limiter_busy_on_params_refresh_with_dead_record(tmp_path, monkeypatch, caplog):
    # Params differ, the fresh-salt hash finds the limiter busy, and a retire
    # landed during the first hash: clean 503, and no ERROR log.
    import logging

    import rotapass.service.app as app_mod
    from rotapass.crypto.hashing import Argon2Params

    old = make_service(tmp_path, name="s.bin", params=Argon2Params(1, 64, 1))
    rec = register(old.client, "alice", "alice-password")  # creation 0
    app = create_app(
        old.ks, api_token=API_TOKEN, admin_token=ADMIN_TOKEN, argon_params=Argon2Params(1, 128, 1)
    )
    client = TestClient(app, raise_server_exceptions=False)
    real = app_mod.argon2id_hash
    calls = {"n": 0}

    def hooked(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            out = real(*a, **k)
            old.ks.rotate()
            old.ks.retire(1)
            return out
        raise app_mod.ApiError(503, "busy", headers={"Retry-After": "1"})

    monkeypatch.setattr(app_mod, "argon2id_hash", hooked)
    with caplog.at_level(logging.ERROR, logger=app_mod.logger.name):
        r = verify(client, "alice", "alice-password", rec)
    assert r.status_code == 503 and r.headers.get("Retry-After") == "1"
    assert not [x for x in caplog.records if x.levelno >= logging.ERROR]
