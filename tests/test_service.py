"""Tests for the rotapass HTTP service, envelope and keystore."""

from __future__ import annotations

import base64
import inspect
import json
import os
import struct
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest
from starlette.testclient import TestClient

from rotapass.hashing import TEST_ONLY, Argon2Params
from rotapass.mrcv import ModuleRCV
from rotapass.service import app as app_module
from rotapass.service.app import ApiError, _ArgonLimiter, create_app
from rotapass.service.cli import main as cli_main
from rotapass.service.envelope import (
    apply_tokens_to_envelope,
    decode_envelope,
    encode_envelope,
)
from rotapass.service.keystore import (
    Keystore,
    KeystoreError,
    acquire_state_lock,
    atomic_write,
    decode_master_key,
    generate_master_key,
    load_master_key_from_env,
)

API_TOKEN = "api-token-" + "a" * 40
ADMIN_TOKEN = "admin-token-" + "b" * 40
API_HEADERS = {"Authorization": f"Bearer {API_TOKEN}"}
ADMIN_HEADERS = {"Authorization": f"Bearer {ADMIN_TOKEN}"}
SALT = bytes(range(16))
RECORD = b"\x01" + b"\x00" * 8 + b"record-body"


def make_service(tmp_path, name="state.bin", master=None, params=TEST_ONLY, **kw):
    master = master or generate_master_key()
    state = tmp_path / name
    ks = Keystore.create(state, master)
    app = create_app(
        ks, api_token=API_TOKEN, admin_token=ADMIN_TOKEN, argon_params=params, **kw
    )
    client = TestClient(app, raise_server_exceptions=False)
    return SimpleNamespace(
        client=client, ks=ks, master=master, state=state, app=app
    )


@pytest.fixture()
def svc(tmp_path):
    return make_service(tmp_path)


def register(client, user="alice", password="correct horse battery staple"):
    r = client.post(
        "/v1/register",
        json={"user": user, "password": password},
        headers=API_HEADERS,
    )
    assert r.status_code == 200, r.text
    return r.json()["record"]


def verify(client, user, password, record):
    return client.post(
        "/v1/verify",
        json={"user": user, "password": password, "record": record},
        headers=API_HEADERS,
    )


def rotate(client):
    r = client.post("/v1/rotate", json={}, headers=ADMIN_HEADERS)
    assert r.status_code == 200, r.text
    return r.json()


def retire(client, before_epoch):
    return client.post(
        "/v1/retire", json={"before_epoch": before_epoch}, headers=ADMIN_HEADERS
    )


def rekey(client, records):
    r = client.post("/v1/rekey", json={"records": records}, headers=API_HEADERS)
    assert r.status_code == 200, r.text
    return r.json()


# -- envelope ---------------------------------------------------------------


def _raw_envelope(**over):
    fields = dict(fmt=1, epoch=0, m=64, t=1, p=1, salt=SALT, record=RECORD)
    fields.update(over)
    return struct.pack(">BQIHB16s", fields["fmt"], fields["epoch"], fields["m"],
                       fields["t"], fields["p"], fields["salt"]) + fields["record"]


def _to_env_string(raw: bytes) -> str:
    return "rpv1." + base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def test_envelope_round_trip():
    text = encode_envelope(7, TEST_ONLY, SALT, RECORD)
    assert text.startswith("rpv1.") and "=" not in text
    env = decode_envelope(text)
    assert env.epoch == 7
    assert env.params == TEST_ONLY
    assert env.salt == SALT
    assert env.record == RECORD


@pytest.mark.parametrize(
    "raw",
    [
        _raw_envelope(fmt=2),
        _raw_envelope(fmt=0),
        _raw_envelope(m=0),
        _raw_envelope(m=1),
        _raw_envelope(m=262_145),
        _raw_envelope(m=131_072, t=3),  # m*t over the work cap
        _raw_envelope(m=4_000_000_000),
        _raw_envelope(t=0),
        _raw_envelope(t=21),
        _raw_envelope(p=0),
        _raw_envelope(p=17),
        _raw_envelope()[:20],
        _raw_envelope()[:32],  # header only, no record
    ],
)
def test_envelope_decode_rejects_bad_fields(raw):
    with pytest.raises(ValueError):
        decode_envelope(_to_env_string(raw))


@pytest.mark.parametrize(
    "text",
    [
        "",
        "rpv1.",
        "rpv1.!!!",
        "rpv1.AQID",  # too short
        "v1." + _to_env_string(_raw_envelope())[5:],
        _to_env_string(_raw_envelope()) + "=",  # padding not allowed
        _to_env_string(_raw_envelope()) + " ",  # whitespace
        _to_env_string(_raw_envelope())[:-1] + "!",  # bad char
    ],
)
def test_envelope_decode_rejects_malformed_strings(text):
    with pytest.raises(ValueError):
        decode_envelope(text)


def test_envelope_tampered_fields_fail_verify(svc):
    env_str = register(svc.client)
    env = decode_envelope(env_str)
    rec = bytearray(env.record)
    rec[-1] ^= 1
    mutations = [
        encode_envelope(env.epoch + 1, env.params, env.salt, env.record),
        encode_envelope(env.epoch, Argon2Params(1, 128, 1), env.salt, env.record),
        encode_envelope(env.epoch, Argon2Params(2, 64, 1), env.salt, env.record),
        encode_envelope(env.epoch, Argon2Params(1, 64, 2), env.salt, env.record),
        encode_envelope(env.epoch, env.params, bytes([env.salt[0] ^ 1]) + env.salt[1:], env.record),
        encode_envelope(env.epoch, env.params, env.salt, bytes(rec)),
        env_str[:-4] + ("A" if env_str[-4] != "A" else "B") + env_str[-3:],
    ]
    bad_fmt = _raw_envelope(fmt=9, m=64, t=1, p=1, record=env.record)
    mutations.append(_to_env_string(bad_fmt))
    for mutated in mutations:
        r = verify(svc.client, "alice", "correct horse battery staple", mutated)
        assert r.status_code == 200, r.text
        assert r.json() == {"ok": False}


# -- keystore ---------------------------------------------------------------


def test_state_round_trip_and_encryption(tmp_path):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    key = ks.current_key
    raw = state.read_bytes()
    with pytest.raises(ValueError):
        json.loads(raw)
    assert key.s not in raw
    assert base64.b64encode(key.s) not in raw
    loaded = Keystore.load(state, master)
    assert loaded.epoch == 0
    assert loaded.current_key == key
    assert loaded.public_snapshot() == (0, ())


def test_state_wrong_master_key_and_corruption(tmp_path):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    Keystore.create(state, master).rotate()
    with pytest.raises(KeystoreError, match="wrong master key"):
        Keystore.load(state, generate_master_key())
    data = bytearray(state.read_bytes())
    data[-1] ^= 1
    state.write_bytes(bytes(data))
    with pytest.raises(KeystoreError):
        Keystore.load(state, master)
    state.write_bytes(b"tiny")
    with pytest.raises(KeystoreError):
        Keystore.load(state, master)
    with pytest.raises(KeystoreError):
        Keystore.load(tmp_path / "missing.bin", master)


def test_state_create_refuses_overwrite(tmp_path):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    Keystore.create(state, master)
    with pytest.raises(KeystoreError, match="already exists"):
        Keystore.create(state, master)


def test_atomic_write_replaces_and_cleans_up(tmp_path):
    target = tmp_path / "f.bin"
    atomic_write(target, b"one")
    atomic_write(target, b"two-two")
    assert target.read_bytes() == b"two-two"
    assert list(tmp_path.glob(".rotapass-state-*")) == []


def test_atomic_write_failure_leaves_original(tmp_path, monkeypatch):
    target = tmp_path / "f.bin"
    atomic_write(target, b"original")

    def boom(*a, **kw):
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        atomic_write(target, b"new content")
    monkeypatch.undo()
    assert target.read_bytes() == b"original"
    assert list(tmp_path.glob(".rotapass-state-*")) == []


def test_rotate_persist_failure_keeps_old_epoch(tmp_path, monkeypatch):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)

    def fail(*a):
        raise OSError("disk full")

    monkeypatch.setattr(ks, "_persist", fail)
    with pytest.raises(OSError):
        ks.rotate()
    assert ks.epoch == 0
    monkeypatch.undo()
    ks.rotate()
    assert ks.epoch == 1
    assert Keystore.load(state, master).epoch == 1


def test_master_key_decoding_and_env(tmp_path):
    master = generate_master_key()
    text = base64.b64encode(master).decode()
    assert decode_master_key(text) == master
    assert decode_master_key(text.rstrip("=")) == master
    assert decode_master_key(base64.urlsafe_b64encode(master).decode()) == master
    with pytest.raises(KeystoreError):
        decode_master_key("not base64!")
    with pytest.raises(KeystoreError):
        decode_master_key(base64.b64encode(b"short").decode())
    key_file = tmp_path / "master.key"
    key_file.write_text(text)
    assert (
        load_master_key_from_env({"ROTAPASS_MASTER_KEY_FILE": str(key_file)})
        == master
    )
    # File takes precedence over the env var (Docker secrets style).
    other = generate_master_key()
    env = {
        "ROTAPASS_MASTER_KEY_FILE": str(key_file),
        "ROTAPASS_MASTER_KEY": base64.b64encode(other).decode(),
    }
    assert load_master_key_from_env(env) == master
    assert (
        load_master_key_from_env({"ROTAPASS_MASTER_KEY": base64.b64encode(other).decode()})
        == other
    )
    with pytest.raises(KeystoreError):
        load_master_key_from_env({})
    with pytest.raises(KeystoreError):
        load_master_key_from_env({"ROTAPASS_MASTER_KEY_FILE": str(tmp_path / "nope")})


def test_mrcv_resume_continues_chain():
    scheme = ModuleRCV()
    scheme.keygen()  # epoch 0
    k1 = scheme.keygen()
    resumed = ModuleRCV.resume(k1.epoch, k1.s, k1.issued_tokens)
    k2 = resumed.keygen()
    assert k2.epoch == 2
    assert len(k2.issued_tokens) == 2
    # The new token really links k1 -> k2.
    assert scheme.tokens(k1, k2, [b""]) == [k2.issued_tokens[1]]
    x = b"\x07" * 32
    record = scheme.protect(k1, b"alice", x)
    moved = scheme.apply(k2.issued_tokens[1], record)
    assert scheme.verify(k2, b"alice", x, moved)
    with pytest.raises(ValueError):
        ModuleRCV.resume(2, k1.s, k1.issued_tokens)  # epoch/token mismatch
    with pytest.raises(ValueError):
        ModuleRCV.resume(0, b"short", ())
    with pytest.raises(ValueError):
        ModuleRCV.resume(-1, k1.s, ())


def test_reload_then_rotate_chain_verifies(tmp_path):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    ks.rotate()
    key1 = ks.current_key
    reloaded = Keystore.load(state, master)
    key2 = reloaded.rotate()
    scheme = ModuleRCV()
    assert scheme.tokens(key1, key2, [b""]) == [key2.issued_tokens[1]]


# -- app factory / auth -----------------------------------------------------


def test_create_app_rejects_bad_tokens(tmp_path):
    ks = Keystore.create(tmp_path / "s.bin", generate_master_key())
    with pytest.raises(ValueError):
        create_app(ks, api_token="short", admin_token=ADMIN_TOKEN)
    with pytest.raises(ValueError):
        create_app(ks, api_token=API_TOKEN, admin_token="short")
    with pytest.raises(ValueError):
        create_app(ks, api_token=API_TOKEN, admin_token=API_TOKEN)
    with pytest.raises(ValueError):
        create_app(
            ks, api_token=API_TOKEN, admin_token=ADMIN_TOKEN, max_concurrent_argon=0
        )


def test_health_needs_no_token(svc):
    r = svc.client.get("/v1/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "epoch": 0, "min_creation_epoch": 0}
    rotate(svc.client)
    assert svc.client.get("/v1/health").json() == {
        "status": "ok",
        "epoch": 1,
        "min_creation_epoch": 0,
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
    assert (
        svc.client.post("/v1/retire", json={"before_epoch": 0}, headers=API_HEADERS).status_code
        == 403
    )
    r = svc.client.post(
        "/v1/register",
        json={"user": "a", "password": "pw"},
        headers=ADMIN_HEADERS,
    )
    assert r.status_code == 401
    assert svc.client.get("/v1/tokens", headers=ADMIN_HEADERS).status_code == 401
    assert (
        svc.client.post("/v1/rekey", json={"records": []}, headers=ADMIN_HEADERS).status_code
        == 401
    )


# -- register / verify ------------------------------------------------------


def test_register_then_verify_current_epoch_no_refresh(svc):
    record = register(svc.client)
    assert record.startswith("rpv1.")
    env = decode_envelope(record)
    assert env.epoch == 0 and env.params == TEST_ONLY and len(env.salt) == 16
    r = verify(svc.client, "alice", "correct horse battery staple", record)
    assert r.json() == {"ok": True}


def test_verify_never_true_for_wrong_inputs(svc):
    alice = register(svc.client, "alice", "alice-password")
    bob = register(svc.client, "bob", "bob-password")
    cases = [
        ("alice", "wrong-password", alice),          # wrong password
        ("mallory", "alice-password", alice),        # wrong user
        ("alice", "bob-password", bob),              # other user's record+pw
        ("alice", "alice-password", bob),            # other user's record
        ("bob", "alice-password", alice),            # swapped
        ("alice", "alice-password", None),           # null record
        ("alice", "alice-password", "garbage"),      # garbage record
        ("alice", "alice-password", ""),             # empty record
        ("nobody", "whatever", None),                # unknown user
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
    app2 = create_app(
        svc.ks, api_token=API_TOKEN, admin_token=ADMIN_TOKEN, argon_params=stronger
    )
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


# -- validation -------------------------------------------------------------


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


# -- rotate / tokens / apply ------------------------------------------------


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
    assert svc.client.post(
        "/v1/apply", json={"records": "nope"}, headers=API_HEADERS
    ).status_code == 400
    assert svc.client.post(
        "/v1/apply", json={}, headers=API_HEADERS
    ).status_code == 400
    too_many = svc.client.post(
        "/v1/apply", json={"records": ["x"] * 1001}, headers=API_HEADERS
    )
    assert too_many.status_code == 400
    exactly = svc.client.post(
        "/v1/apply", json={"records": ["x"] * 1000}, headers=API_HEADERS
    )
    assert exactly.status_code == 200
    assert exactly.json()["records"] == ["x"] * 1000


def test_apply_helper_uses_only_public_tokens(svc):
    record = register(svc.client)
    rotate(svc.client)
    epoch, tokens = svc.ks.public_snapshot()
    moved = apply_tokens_to_envelope(record, tokens, epoch)
    assert decode_envelope(moved).epoch == 1
    assert apply_tokens_to_envelope("garbage", tokens, epoch) == "garbage"
    assert verify(svc.client, "alice", "correct horse battery staple", moved).json()["ok"]


def test_apply_endpoint_cannot_reach_secret(svc, monkeypatch):
    record = register(svc.client)
    rotate(svc.client)

    def boom(self):
        raise AssertionError("apply path touched the secret key")

    monkeypatch.setattr(Keystore, "current_key", property(boom))
    r = svc.client.post(
        "/v1/apply", json={"records": [record]}, headers=API_HEADERS
    )
    assert r.status_code == 200, r.text
    assert decode_envelope(r.json()["records"][0]).epoch == 1

    # Structural check: the handler source must not reference the key
    # (it takes one snapshot and uses only its public epoch/tokens).
    source = inspect.getsource(app_module)
    segment = source[source.index("async def apply") : source.index("async def rekey")]
    assert "snapshot()" in segment
    assert "current_key" not in segment
    assert ".key" not in segment.replace("keystore", "")


# -- concurrency ------------------------------------------------------------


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
        user, pw, rec = ("alice", "alice-password", alice) if i % 2 == 0 else (
            "bob",
            "bob-password",
            bob,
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
    app2 = create_app(
        ks2, api_token=API_TOKEN, admin_token=ADMIN_TOKEN, argon_params=TEST_ONLY
    )
    client2 = TestClient(app2, raise_server_exceptions=False)
    r = verify(client2, "alice", "correct horse battery staple", record)
    assert r.json()["ok"] is True


# -- CLI --------------------------------------------------------------------


def test_cli_gen_init_status_rotate(tmp_path, monkeypatch, capsys):
    assert cli_main(["gen-master-key"]) == 0
    printed_key = capsys.readouterr().out.strip()
    assert len(decode_master_key(printed_key)) == 32

    master_text = base64.b64encode(generate_master_key()).decode()
    monkeypatch.setenv("ROTAPASS_MASTER_KEY", master_text)
    state = tmp_path / "cli-state.bin"
    assert cli_main(["init", "--state", str(state)]) == 0
    assert state.exists()
    assert cli_main(["init", "--state", str(state)]) != 0  # refuses overwrite
    capsys.readouterr()

    assert cli_main(["status", "--state", str(state)]) == 0
    out = capsys.readouterr().out
    assert "epoch: 0" in out and "tokens: 0" in out and "min_creation_epoch: 0" in out
    assert master_text not in out

    assert cli_main(["rotate", "--state", str(state)]) == 0
    out = capsys.readouterr().out
    assert "epoch: 1" in out
    ks = Keystore.load(state, decode_master_key(master_text))
    assert ks.epoch == 1
    epoch, tokens = ks.public_snapshot()
    assert base64.b64encode(tokens[0]).decode() not in out  # never prints secrets


def test_cli_serve_refuses_bad_config(tmp_path, monkeypatch):
    state = tmp_path / "s.bin"
    Keystore.create(state, generate_master_key())
    monkeypatch.setenv("ROTAPASS_MASTER_KEY", base64.b64encode(generate_master_key()).decode())
    monkeypatch.delenv("ROTAPASS_API_TOKEN", raising=False)
    monkeypatch.delenv("ROTAPASS_ADMIN_TOKEN", raising=False)
    assert cli_main(["serve", "--state", str(state)]) != 0
    monkeypatch.setenv("ROTAPASS_API_TOKEN", API_TOKEN)
    monkeypatch.setenv("ROTAPASS_ADMIN_TOKEN", ADMIN_TOKEN)
    # Wrong master key (state was created with a different one): refuse.
    assert cli_main(["serve", "--state", str(state)]) != 0
    assert cli_main(["status", "--state", str(state)]) != 0


def test_cli_status_and_rotate_need_master_key(tmp_path, monkeypatch):
    state = tmp_path / "s.bin"
    Keystore.create(state, generate_master_key())
    monkeypatch.delenv("ROTAPASS_MASTER_KEY", raising=False)
    monkeypatch.delenv("ROTAPASS_MASTER_KEY_FILE", raising=False)
    assert cli_main(["status", "--state", str(state)]) != 0
    assert cli_main(["rotate", "--state", str(state)]) != 0


# -- rekey / retire -----------------------------------------------------------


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


def test_keystore_snapshot_consistency(tmp_path):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    snap0 = ks.snapshot()
    assert (snap0.epoch, snap0.tokens, snap0.min_creation_epoch) == (0, (), 0)
    assert snap0.key == ks.current_key
    ks.rotate()
    snap1 = ks.snapshot()
    assert snap1 is not snap0 and snap0.epoch == 0  # old snapshot untouched
    assert (snap1.epoch, len(snap1.tokens)) == (1, 1)
    assert ks.public_snapshot() == (1, snap1.key.issued_tokens)
    ks.retire(1)
    snap2 = ks.snapshot()
    assert snap2.min_creation_epoch == 1 and snap2.key == snap1.key
    with pytest.raises(KeystoreError):
        ks.retire(0)  # never decreases
    with pytest.raises(KeystoreError):
        ks.retire(2)  # beyond current epoch
    assert ks.snapshot().min_creation_epoch == 1


def test_retire_persist_failure_keeps_old_floor(tmp_path, monkeypatch):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    ks.rotate()

    def fail(*a):
        raise OSError("disk full")

    monkeypatch.setattr(ks, "_persist", fail)
    with pytest.raises(OSError):
        ks.retire(1)
    assert ks.snapshot().min_creation_epoch == 0
    monkeypatch.undo()
    ks.retire(1)
    assert Keystore.load(state, master).min_creation_epoch == 1


def test_old_state_format_without_floor_defaults_to_zero(tmp_path):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    ks.rotate()
    key = ks.current_key
    obj = {
        "format": 1,
        "epoch": key.epoch,
        "s": base64.b64encode(key.s).decode(),
        "tokens": [base64.b64encode(t).decode() for t in key.issued_tokens],
    }
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = os.urandom(12)
    ct = AESGCM(master).encrypt(
        nonce, json.dumps(obj).encode(), b"rpv-keyholder-state-v1"
    )
    state.write_bytes(nonce + ct)
    loaded = Keystore.load(state, master)
    assert loaded.epoch == 1 and loaded.min_creation_epoch == 0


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


# -- input hardening ----------------------------------------------------------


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
    assert (
        svc.client.post(
            "/v1/register", content=b"[" * 50000 + b"]" * 50000, headers=h
        ).status_code
        in (400, 413)
    )
    assert (
        svc.client.post(
            "/v1/register", content=b'{"user": NaN, "password": "x"}', headers=h
        ).status_code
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
    assert (
        svc.client.post(path, content=b'{"records": ["\\ud800"]}', headers=h).status_code
        == 400
    )
    assert (
        svc.client.post(path, content=b'{"records": [NaN]}', headers=h).status_code == 400
    )
    # Exactly 64 KiB is accepted (and returned unchanged: not an envelope).
    ok = svc.client.post(
        path, json={"records": ["x" * 65_536]}, headers=API_HEADERS
    )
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


def test_cli_serve_rejects_token_with_space(tmp_path, monkeypatch):
    state = tmp_path / "s.bin"
    Keystore.create(state, generate_master_key())
    monkeypatch.setenv("ROTAPASS_MASTER_KEY", base64.b64encode(generate_master_key()).decode())
    monkeypatch.setenv("ROTAPASS_API_TOKEN", "has a space " + "a" * 32)
    monkeypatch.setenv("ROTAPASS_ADMIN_TOKEN", ADMIN_TOKEN)
    assert cli_main(["serve", "--state", str(state)]) != 0


# -- CLI retire + interprocess lock -------------------------------------------


def test_cli_retire_and_status(tmp_path, monkeypatch, capsys):
    master_text = base64.b64encode(generate_master_key()).decode()
    monkeypatch.setenv("ROTAPASS_MASTER_KEY", master_text)
    state = tmp_path / "cli-state.bin"
    assert cli_main(["init", "--state", str(state)]) == 0
    assert cli_main(["rotate", "--state", str(state)]) == 0
    capsys.readouterr()
    assert cli_main(["retire", "--state", str(state), "--before-epoch", "1"]) == 0
    out = capsys.readouterr().out
    assert "epoch: 1" in out and "min_creation_epoch: 1" in out
    assert cli_main(["status", "--state", str(state)]) == 0
    assert "min_creation_epoch: 1" in capsys.readouterr().out
    assert cli_main(["retire", "--state", str(state), "--before-epoch", "0"]) != 0
    assert cli_main(["retire", "--state", str(state), "--before-epoch", "2"]) != 0
    ks = Keystore.load(state, decode_master_key(master_text))
    assert ks.epoch == 1 and ks.min_creation_epoch == 1


def test_state_lock_refuses_second_holder(tmp_path, monkeypatch):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    Keystore.create(state, master)
    lock_path = Path(str(state) + ".lock")
    with acquire_state_lock(state):
        assert lock_path.exists()
        with pytest.raises(KeystoreError, match="locked"):
            acquire_state_lock(state)
        monkeypatch.setenv("ROTAPASS_MASTER_KEY", base64.b64encode(master).decode())
        # Offline mutating commands refuse while the lock is held.
        assert cli_main(["rotate", "--state", str(state)]) != 0
        assert cli_main(["retire", "--state", str(state), "--before-epoch", "0"]) != 0
        assert cli_main(["init", "--state", str(state)]) != 0
    # After release the lock can be taken again and commands work.
    with acquire_state_lock(state):
        pass
    assert cli_main(["rotate", "--state", str(state)]) == 0
    assert Keystore.load(state, master).epoch == 1


# -- Argon2 parameter floor and creation-vs-envelope epoch (checker Shrike) --


@pytest.mark.parametrize("m,p", [(8, 8), (15, 2), (31, 4), (63, 8)])
def test_envelope_params_below_argon2_lane_minimum_fail_closed(svc, m, p):
    # Argon2 needs >= 8 KiB per lane; such an envelope must give ok:false, not 500.
    text = _to_env_string(_raw_envelope(m=m, t=1, p=p))
    with pytest.raises(ValueError):
        decode_envelope(text)
    r = verify(svc.client, "alice", "pw", text)
    assert r.status_code == 200 and r.json() == {"ok": False}


def test_create_app_rejects_unusable_argon_params(tmp_path):
    from rotapass.hashing import Argon2Params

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


def test_params_refresh_respects_retire_during_fresh_hash(tmp_path, monkeypatch):
    from rotapass.hashing import Argon2Params

    old = make_service(tmp_path, name="s.bin", params=Argon2Params(1, 64, 1))
    rec = register(old.client, "alice", "alice-password")
    new = SimpleNamespace(ks=old.ks)
    app = create_app(old.ks, api_token=API_TOKEN, admin_token=ADMIN_TOKEN,
                     argon_params=Argon2Params(1, 128, 1))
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


@pytest.mark.parametrize("bad", [(1, 64.0, 1), (1.0, 64, 1), (1, 64, True), ("1", 64, 1)])
def test_params_acceptable_requires_ints(bad):
    from rotapass.hashing import Argon2Params
    from rotapass.service.envelope import params_acceptable

    t, m, p = bad
    assert params_acceptable(Argon2Params(time_cost=t, memory_kib=m, parallelism=p)) is False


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


def test_params_acceptable_rejects_non_params():
    from rotapass.service.envelope import params_acceptable

    assert params_acceptable(None) is False


def test_verify_limiter_busy_on_params_refresh_with_dead_record(tmp_path, monkeypatch, caplog):
    # Params differ, the fresh-salt hash finds the limiter busy, and a retire
    # landed during the first hash: clean 503, and no ERROR log.
    import logging

    import rotapass.service.app as app_mod
    from rotapass.hashing import Argon2Params

    old = make_service(tmp_path, name="s.bin", params=Argon2Params(1, 64, 1))
    rec = register(old.client, "alice", "alice-password")  # creation 0
    app = create_app(old.ks, api_token=API_TOKEN, admin_token=ADMIN_TOKEN,
                     argon_params=Argon2Params(1, 128, 1))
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
