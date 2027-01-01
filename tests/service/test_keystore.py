"""Tests for rotapass.service.keystore (the encrypted state file)."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest

from rotapass.crypto.mrcv import ModuleRCV
from rotapass.service import keystore as keystore_module
from rotapass.service.cli import main as cli_main
from rotapass.service.keystore import (
    Keystore,
    KeystoreError,
    acquire_state_lock,
    atomic_write,
    change_master_key,
    generate_master_key,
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
    ct = AESGCM(master).encrypt(nonce, json.dumps(obj).encode(), b"rpv-keyholder-state-v1")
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


def _patch_second_load(monkeypatch, behaviour):
    """Make Keystore.load raise/return `behaviour` on its 2nd call (verification)."""
    orig_load = Keystore.load
    calls = {"n": 0}

    def flaky(cls, path, master_key):
        calls["n"] += 1
        if calls["n"] == 2:
            return behaviour()
        return orig_load(path, master_key)

    monkeypatch.setattr(Keystore, "load", classmethod(flaky))
    return orig_load


def test_change_master_key_verification_exception_restores_old_state(tmp_path, monkeypatch):
    old, new = generate_master_key(), generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, old)
    ks.rotate()
    original = ks.snapshot()

    def boom():
        raise RuntimeError("injected verification failure")

    orig_load = _patch_second_load(monkeypatch, boom)
    with pytest.raises(RuntimeError, match="injected verification failure"):
        change_master_key(state, old, new)
    assert orig_load(state, old).snapshot() == original
    with pytest.raises(KeystoreError):
        orig_load(state, new)
    backups = list(tmp_path.glob("state.bin.bak-*"))
    assert len(backups) == 1
    assert orig_load(backups[0], old).snapshot() == original


def test_change_master_key_verification_snapshot_mismatch_is_caught(tmp_path, monkeypatch):
    old, new = generate_master_key(), generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, old)
    original = ks.snapshot()
    other_state = tmp_path / "other.bin"
    other_master = generate_master_key()
    Keystore.create(other_state, other_master)

    pre_patch_load = Keystore.load

    def wrong_snapshot():
        return pre_patch_load(other_state, other_master)

    orig_load = _patch_second_load(monkeypatch, wrong_snapshot)
    with pytest.raises(KeystoreError, match="restored"):
        change_master_key(state, old, new)
    assert orig_load(state, old).snapshot() == original
    with pytest.raises(KeystoreError):
        orig_load(state, new)


def test_change_master_key_restore_failure_is_reported(tmp_path, monkeypatch):
    old, new = generate_master_key(), generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, old)
    original = ks.snapshot()

    def boom():
        raise KeystoreError("injected verification failure")

    orig_load = _patch_second_load(monkeypatch, boom)
    orig_atomic_write = keystore_module.atomic_write
    calls = {"n": 0}

    def flaky_atomic_write(path, data):
        calls["n"] += 1
        if calls["n"] == 5:  # state backup, log backup, log rekey, persist, failing restore
            raise OSError("injected restore failure")
        return orig_atomic_write(path, data)

    monkeypatch.setattr(keystore_module, "atomic_write", flaky_atomic_write)
    with pytest.raises(KeystoreError) as excinfo:
        change_master_key(state, old, new)
    msg = str(excinfo.value)
    backups = list(tmp_path.glob("state.bin.bak-*"))
    assert len(backups) == 1
    assert "state file is now encrypted with the NEW key; backup under the OLD key at " in msg
    assert str(backups[0]) in msg
    # Persist succeeded and the restore failed: the file is under the NEW key.
    assert orig_load(state, new).snapshot() == original
    with pytest.raises(KeystoreError):
        orig_load(state, old)


def test_change_master_key_keyboard_interrupt_restores_and_names_backup(tmp_path, monkeypatch):
    old, new = generate_master_key(), generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, old)
    original = ks.snapshot()

    def interrupt():
        raise KeyboardInterrupt

    orig_load = _patch_second_load(monkeypatch, interrupt)
    with pytest.raises(KeyboardInterrupt) as excinfo:
        change_master_key(state, old, new)
    assert orig_load(state, old).snapshot() == original
    backups = list(tmp_path.glob("state.bin.bak-*"))
    assert len(backups) == 1
    assert getattr(excinfo.value, "backup_path", None) == backups[0]


def test_change_master_key_restore_failure_before_persist_does_not_claim_new_key(tmp_path, monkeypatch):
    old, new = generate_master_key(), generate_master_key()
    state = tmp_path / "state.bin"
    Keystore.create(state, old)
    orig_atomic_write = keystore_module.atomic_write
    calls = {"n": 0}

    def flaky_atomic_write(path, data):
        calls["n"] += 1
        if calls["n"] >= 3:  # both backups succeed; the log rekey and the restore both fail
            raise OSError("injected disk full")
        return orig_atomic_write(path, data)

    monkeypatch.setattr(keystore_module, "atomic_write", flaky_atomic_write)
    with pytest.raises(KeystoreError) as excinfo:
        change_master_key(state, old, new)
    msg = str(excinfo.value)
    assert "NEW key" not in msg
    assert "state file is now encrypted with the OLD key" in msg
    assert Keystore.load(state, old).epoch == 0
