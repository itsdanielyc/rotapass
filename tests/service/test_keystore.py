"""Tests for rotapass.service.keystore (the encrypted state file)."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest

from rotapass.crypto.mrcv import ModuleRCV
from rotapass.service.cli import main as cli_main
from rotapass.service.keystore import (
    Keystore,
    KeystoreError,
    acquire_state_lock,
    atomic_write,
    decode_master_key,
    generate_master_key,
    load_master_key_from_env,
)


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
