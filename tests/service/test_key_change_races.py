"""Regression tests for key-change races and corrupt-load handling.

Each race test uses a monkeypatched computation hook (as in test_api.py)
to land a rotate/retire in the middle of a request, rather than relying
on sleeping threads.
"""

from __future__ import annotations

import base64
import json
import os

import pytest

from rotapass.service import app as app_module
from rotapass.service.envelope import decode_envelope, encode_envelope
from rotapass.service.keystore import Keystore, KeystoreError, generate_master_key, load_master_key_from_env

from ..conftest import API_HEADERS, register, rotate, verify


def _fire_once(action):
    state = {"done": False}

    def fire():
        if not state["done"]:
            state["done"] = True
            action()

    return fire


def _rotate_once(svc):
    return _fire_once(lambda: svc.ks.rotate())


def _rotate_and_retire_once(svc):
    def action():
        svc.ks.rotate()
        svc.ks.retire(svc.ks.snapshot().epoch)

    return _fire_once(action)


def _creation_epoch(envelope_text: str) -> int:
    env = decode_envelope(envelope_text)
    return int.from_bytes(env.record[1:9], "big")


def test_rekey_rotate_mid_batch_returns_no_stale_epoch_records(svc, monkeypatch):
    recs = [register(svc.client, u, "pw-" + u) for u in ("a", "b")]
    rotate(svc.client)  # epoch 1
    real = app_module._rekey_envelopes
    fire = _rotate_once(svc)  # -> epoch 2, floor unchanged

    def hooked(records, snap):
        out = real(records, snap)
        fire()
        return out

    monkeypatch.setattr(app_module, "_rekey_envelopes", hooked)
    r = svc.client.post("/v1/rekey", json={"records": recs}, headers=API_HEADERS)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["failed"] == []
    for updated in body["records"]:
        assert decode_envelope(updated).epoch == 2
        assert _creation_epoch(updated) == 2
    assert verify(svc.client, "a", "pw-a", body["records"][0]).json() == {"ok": True}
    assert verify(svc.client, "b", "pw-b", body["records"][1]).json() == {"ok": True}
    # After retiring everything below epoch 2 the rekeyed records still work.
    svc.ks.retire(2)
    assert verify(svc.client, "a", "pw-a", body["records"][0]).json() == {"ok": True}


def test_apply_rotate_and_retire_mid_batch(svc, monkeypatch):
    record = register(svc.client, "alice", "alice-password")  # creation epoch 0
    rotate(svc.client)  # epoch 1
    real = app_module.apply_tokens_to_envelopes
    fire = _rotate_and_retire_once(svc)  # -> epoch 2, floor 2

    def hooked(records, tokens, target_epoch):
        out = real(records, tokens, target_epoch)
        fire()
        return out

    monkeypatch.setattr(app_module, "apply_tokens_to_envelopes", hooked)
    r = svc.client.post("/v1/apply", json={"records": [record]}, headers=API_HEADERS)
    assert r.status_code == 200, r.text
    body = r.json()
    # The record is below the new floor: returned unchanged and in failed,
    # never silently moved into a state that verifies as ok:false.
    assert body["records"] == [record]
    assert body["failed"] == [0]


def test_register_rotate_and_retire_between_mint_and_response(svc, monkeypatch):
    real = app_module.encode_envelope
    fire = _rotate_and_retire_once(svc)  # 0 -> epoch 1, floor 1

    def hooked(*a, **k):
        out = real(*a, **k)
        fire()
        return out

    monkeypatch.setattr(app_module, "encode_envelope", hooked)
    r = svc.client.post(
        "/v1/register",
        json={"user": "alice", "password": "alice-password"},
        headers=API_HEADERS,
    )
    assert r.status_code == 200, r.text
    record = r.json()["record"]
    assert decode_envelope(record).epoch == svc.ks.snapshot().epoch == 1
    assert _creation_epoch(record) == 1
    assert verify(svc.client, "alice", "alice-password", record).json() == {"ok": True}


def test_verify_refresh_rotate_and_retire_between_mint_and_response(svc, monkeypatch):
    old = register(svc.client, "alice", "alice-password")  # creation epoch 0
    rotate(svc.client)  # epoch 1: a refresh is due at login
    real = app_module.encode_envelope
    fire = _rotate_and_retire_once(svc)  # -> epoch 2, floor 2

    def hooked(*a, **k):
        out = real(*a, **k)
        fire()
        return out

    monkeypatch.setattr(app_module, "encode_envelope", hooked)
    r = verify(svc.client, "alice", "alice-password", old)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True
    assert decode_envelope(body["record"]).epoch == svc.ks.snapshot().epoch == 2
    assert _creation_epoch(body["record"]) == 2
    assert verify(svc.client, "alice", "alice-password", body["record"]).json() == {"ok": True}


def test_apply_failed_list_covers_unparsable_future_and_below_floor(svc):
    alice = register(svc.client, "alice", "alice-password")  # creation epoch 0
    rotate(svc.client)  # epoch 1
    svc.ks.retire(1)  # floor 1: alice is below it
    carol = register(svc.client, "carol", "carol-password")  # creation epoch 1, envelope epoch 1
    rotate(svc.client)  # epoch 2
    dave = register(svc.client, "dave", "dave-password")  # current epoch 2
    carol_env = decode_envelope(carol)
    future = encode_envelope(carol_env.epoch + 97, carol_env.params, carol_env.salt, carol_env.record)
    records = [carol, "garbage", future, alice, dave]
    r = svc.client.post("/v1/apply", json={"records": records}, headers=API_HEADERS)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["failed"] == [1, 2, 3]
    assert body["records"][1] == "garbage"
    assert body["records"][2] == future
    assert body["records"][3] == alice  # below-floor entries are not moved
    assert body["records"][4] == dave  # already current: unchanged, not failed
    moved = body["records"][0]
    assert decode_envelope(moved).epoch == 2
    # Applied (not refreshed) record still verifies; verify may also
    # return a refreshed copy because its creation epoch is older.
    assert verify(svc.client, "carol", "carol-password", moved).json()["ok"] is True


def test_unknown_path_and_wrong_method_return_json_errors(svc):
    r = svc.client.get("/v1/nope")
    assert r.status_code == 404
    assert r.headers["content-type"].startswith("application/json")
    assert r.json() == {"error": "Not Found"}
    r = svc.client.get("/v1/register", headers=API_HEADERS)
    assert r.status_code == 405
    assert r.headers["content-type"].startswith("application/json")
    assert r.json() == {"error": "Method Not Allowed"}
    assert "POST" in r.headers.get("allow", "")


def _write_state(path, master: bytes, obj: dict | str) -> None:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    plaintext = obj.encode("utf-8") if isinstance(obj, str) else json.dumps(obj).encode("utf-8")
    nonce = os.urandom(12)
    ct = AESGCM(master).encrypt(nonce, plaintext, b"rpv-keyholder-state-v1")
    path.write_bytes(nonce + ct)


def _state_obj(key, **over):
    obj = {
        "format": 1,
        "epoch": key.epoch,
        "s": base64.b64encode(key.s).decode("ascii"),
        "tokens": [base64.b64encode(t).decode("ascii") for t in key.issued_tokens],
        "min_creation_epoch": 0,
    }
    obj.update(over)
    return obj


def test_master_key_file_invalid_utf8_raises_keystore_error(tmp_path):
    key_file = tmp_path / "master.key"
    key_file.write_bytes(b"\xff\xfe\xfd not utf-8")
    with pytest.raises(KeystoreError):
        load_master_key_from_env({"ROTAPASS_MASTER_KEY_FILE": str(key_file)})


def test_state_format_true_raises_keystore_error(tmp_path):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    ks.rotate()
    _write_state(state, master, _state_obj(ks.current_key, format=True))
    with pytest.raises(KeystoreError, match="format"):
        Keystore.load(state, master)


def test_state_token_from_another_chain_raises_keystore_error(tmp_path):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    ks.rotate()
    # The genuine chain loads.
    assert Keystore.load(state, master).epoch == 1
    other = Keystore.create(tmp_path / "other.bin", generate_master_key())
    other.rotate()
    foreign_token = other.current_key.issued_tokens[0]
    _write_state(
        state, master, _state_obj(ks.current_key, tokens=[base64.b64encode(foreign_token).decode("ascii")])
    )
    with pytest.raises(KeystoreError):
        Keystore.load(state, master)


def test_state_huge_epoch_integer_raises_keystore_error(tmp_path):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    ks.rotate()
    key = ks.current_key
    text = (
        '{"format":1,"epoch":'
        + "9" * 6000
        + ',"s":"'
        + base64.b64encode(key.s).decode("ascii")
        + '","tokens":[],"min_creation_epoch":0}'
    )
    _write_state(state, master, text)
    with pytest.raises(KeystoreError):
        Keystore.load(state, master)


@pytest.mark.parametrize("position", [0, 1, 2])
def test_state_foreign_token_rejected_in_every_position(tmp_path, position):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    other = Keystore.create(tmp_path / "other.bin", generate_master_key())
    for _ in range(3):
        ks.rotate()
        other.rotate()
    assert Keystore.load(state, master).epoch == 3
    tokens = list(ks.current_key.issued_tokens)
    tokens[position] = other.current_key.issued_tokens[position]  # same epoch header, other chain
    _write_state(
        state,
        master,
        _state_obj(ks.current_key, tokens=[base64.b64encode(t).decode("ascii") for t in tokens]),
    )
    with pytest.raises(KeystoreError):
        Keystore.load(state, master)


def test_state_deeply_nested_json_raises_keystore_error(tmp_path):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    Keystore.create(state, master)
    _write_state(state, master, "[" * 100_000 + "]" * 100_000)
    with pytest.raises(KeystoreError):
        Keystore.load(state, master)


def _rotate_every_time(svc):
    return lambda: svc.ks.rotate()


def test_register_answers_503_when_rotations_keep_landing(svc, monkeypatch):
    real = app_module.encode_envelope
    fire = _rotate_every_time(svc)

    def hooked(*a, **k):
        out = real(*a, **k)
        fire()
        return out

    monkeypatch.setattr(app_module, "encode_envelope", hooked)
    r = svc.client.post("/v1/register", json={"user": "alice", "password": "pw"}, headers=API_HEADERS)
    assert r.status_code == 503
    assert r.headers["Retry-After"] == "1"


def test_rekey_answers_503_when_rotations_keep_landing(svc, monkeypatch):
    rec = register(svc.client, "alice", "pw")
    real = app_module._rekey_envelopes
    fire = _rotate_every_time(svc)

    def hooked(records, snap):
        out = real(records, snap)
        fire()
        return out

    monkeypatch.setattr(app_module, "_rekey_envelopes", hooked)
    r = svc.client.post("/v1/rekey", json={"records": [rec]}, headers=API_HEADERS)
    assert r.status_code == 503
    assert r.headers["Retry-After"] == "1"


def test_apply_answers_503_when_rotations_keep_landing(svc, monkeypatch):
    rec = register(svc.client, "alice", "pw")
    real = app_module.apply_tokens_to_envelopes
    fire = _rotate_every_time(svc)

    def hooked(records, tokens, target_epoch):
        out = real(records, tokens, target_epoch)
        fire()
        return out

    monkeypatch.setattr(app_module, "apply_tokens_to_envelopes", hooked)
    r = svc.client.post("/v1/apply", json={"records": [rec]}, headers=API_HEADERS)
    assert r.status_code == 503
    assert r.headers["Retry-After"] == "1"
