"""Tests for rotapass.service.cli (the `rotapass` command)."""

from __future__ import annotations

import base64
import shlex
import sys

import pytest
from starlette.testclient import TestClient

from rotapass.crypto.hashing import TEST_ONLY
from rotapass.service.app import create_app
from rotapass.service.cli import main as cli_main
from rotapass.service.keystore import (
    Keystore,
    KeystoreError,
    acquire_state_lock,
    decode_master_key,
    generate_master_key,
)

from ..conftest import ADMIN_TOKEN, API_TOKEN, register, verify

_MASTER_ENV_VARS = (
    "ROTAPASS_MASTER_KEY",
    "ROTAPASS_MASTER_KEY_FILE",
    "ROTAPASS_MASTER_KEY_COMMAND",
    "ROTAPASS_NEW_MASTER_KEY",
    "ROTAPASS_NEW_MASTER_KEY_FILE",
    "ROTAPASS_NEW_MASTER_KEY_COMMAND",
)


def _clear_master_env(monkeypatch):
    for name in _MASTER_ENV_VARS:
        monkeypatch.delenv(name, raising=False)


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
    monkeypatch.delenv("ROTAPASS_MASTER_KEY_COMMAND", raising=False)
    assert cli_main(["status", "--state", str(state)]) != 0
    assert cli_main(["rotate", "--state", str(state)]) != 0


def test_cli_serve_rejects_token_with_space(tmp_path, monkeypatch):
    state = tmp_path / "s.bin"
    Keystore.create(state, generate_master_key())
    monkeypatch.setenv("ROTAPASS_MASTER_KEY", base64.b64encode(generate_master_key()).decode())
    monkeypatch.setenv("ROTAPASS_API_TOKEN", "has a space " + "a" * 32)
    monkeypatch.setenv("ROTAPASS_ADMIN_TOKEN", ADMIN_TOKEN)
    assert cli_main(["serve", "--state", str(state)]) != 0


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


def _client_for(ks):
    app = create_app(ks, api_token=API_TOKEN, admin_token=ADMIN_TOKEN, argon_params=TEST_ONLY)
    return TestClient(app, raise_server_exceptions=False)


def test_cli_change_master_key_preserves_records(tmp_path, monkeypatch, capsys):
    old = generate_master_key()
    new = generate_master_key()
    old_text = base64.b64encode(old).decode()
    new_text = base64.b64encode(new).decode()
    state = tmp_path / "cli-state.bin"
    ks_old = Keystore.create(state, old)
    ks_old.rotate()
    record = register(_client_for(ks_old))
    original = ks_old.snapshot()

    _clear_master_env(monkeypatch)
    monkeypatch.setenv("ROTAPASS_MASTER_KEY", old_text)
    monkeypatch.setenv("ROTAPASS_NEW_MASTER_KEY", new_text)
    assert cli_main(["change-master-key", "--state", str(state)]) == 0
    out = capsys.readouterr().out
    backups = sorted(tmp_path.glob("cli-state.bin.bak-*"))
    assert len(backups) == 1
    assert str(backups[0]) in out
    assert old_text not in out and new_text not in out

    # The backup still loads with the OLD key; the new file does not.
    assert Keystore.load(backups[0], old).snapshot() == original
    with pytest.raises(KeystoreError):
        Keystore.load(backups[0], new)
    with pytest.raises(KeystoreError):
        Keystore.load(state, old)

    # The swapped state loads with the new key and verifies the record.
    ks_new = Keystore.load(state, new)
    assert ks_new.snapshot() == original
    client = _client_for(ks_new)
    assert verify(client, "alice", "correct horse battery staple", record).json()["ok"] is True
    assert verify(client, "alice", "wrong password", record).json() == {"ok": False}

    # status works with the new key and refuses the old one.
    monkeypatch.setenv("ROTAPASS_MASTER_KEY", new_text)
    assert cli_main(["status", "--state", str(state)]) == 0
    capsys.readouterr()
    monkeypatch.setenv("ROTAPASS_MASTER_KEY", old_text)
    assert cli_main(["status", "--state", str(state)]) != 0


def test_cli_change_master_key_refuses_same_key(tmp_path, monkeypatch, capsys):
    master = generate_master_key()
    text = base64.b64encode(master).decode()
    state = tmp_path / "s.bin"
    Keystore.create(state, master)
    before = state.read_bytes()

    _clear_master_env(monkeypatch)
    monkeypatch.setenv("ROTAPASS_MASTER_KEY", text)
    monkeypatch.setenv("ROTAPASS_NEW_MASTER_KEY", text)
    assert cli_main(["change-master-key", "--state", str(state)]) == 2
    err = capsys.readouterr().err
    assert "same" in err
    assert text not in err
    assert state.read_bytes() == before
    assert list(tmp_path.glob("s.bin.bak-*")) == []


def test_cli_change_master_key_refuses_while_locked(tmp_path, monkeypatch, capsys):
    old = generate_master_key()
    new = generate_master_key()
    state = tmp_path / "s.bin"
    Keystore.create(state, old)
    before = state.read_bytes()

    _clear_master_env(monkeypatch)
    monkeypatch.setenv("ROTAPASS_MASTER_KEY", base64.b64encode(old).decode())
    monkeypatch.setenv("ROTAPASS_NEW_MASTER_KEY", base64.b64encode(new).decode())
    with acquire_state_lock(state):
        assert cli_main(["change-master-key", "--state", str(state)]) != 0
    capsys.readouterr()
    assert state.read_bytes() == before
    assert list(tmp_path.glob("s.bin.bak-*")) == []
    # After the lock is released the swap works.
    assert cli_main(["change-master-key", "--state", str(state)]) == 0
    assert Keystore.load(state, new).epoch == 0


def test_cli_change_master_key_from_new_command_and_status_from_command(tmp_path, monkeypatch, capsys):
    old = generate_master_key()
    new = generate_master_key()
    old_text = base64.b64encode(old).decode()
    new_text = base64.b64encode(new).decode()
    state = tmp_path / "s.bin"
    Keystore.create(state, old)

    def py_print(text):
        return f"{shlex.quote(sys.executable)} -c {shlex.quote(f'print({text!r})')}"

    _clear_master_env(monkeypatch)
    monkeypatch.setenv("ROTAPASS_MASTER_KEY_COMMAND", py_print(old_text))
    assert cli_main(["status", "--state", str(state)]) == 0
    capsys.readouterr()

    monkeypatch.setenv("ROTAPASS_NEW_MASTER_KEY_COMMAND", py_print(new_text))
    assert cli_main(["change-master-key", "--state", str(state)]) == 0
    out = capsys.readouterr().out
    assert old_text not in out and new_text not in out
    assert Keystore.load(state, new).epoch == 0
    with pytest.raises(KeystoreError):
        Keystore.load(state, old)


def test_cli_change_master_key_from_new_file(tmp_path, monkeypatch):
    old = generate_master_key()
    new = generate_master_key()
    state = tmp_path / "s.bin"
    Keystore.create(state, old)
    new_file = tmp_path / "new.key"
    new_file.write_text(base64.b64encode(new).decode())

    _clear_master_env(monkeypatch)
    monkeypatch.setenv("ROTAPASS_MASTER_KEY", base64.b64encode(old).decode())
    monkeypatch.setenv("ROTAPASS_NEW_MASTER_KEY_FILE", str(new_file))
    assert cli_main(["change-master-key", "--state", str(state)]) == 0
    assert Keystore.load(state, new).epoch == 0


def test_cli_change_master_key_keyboard_interrupt_exits_nonzero_and_names_backup(
    tmp_path, monkeypatch, capsys
):
    old = generate_master_key()
    new = generate_master_key()
    state = tmp_path / "s.bin"
    ks = Keystore.create(state, old)
    original = ks.snapshot()

    orig_load = Keystore.load
    calls = {"n": 0}

    def flaky(cls, path, master_key):
        calls["n"] += 1
        if calls["n"] == 2:  # verification load inside change_master_key
            raise KeyboardInterrupt
        return orig_load(path, master_key)

    monkeypatch.setattr(Keystore, "load", classmethod(flaky))
    _clear_master_env(monkeypatch)
    monkeypatch.setenv("ROTAPASS_MASTER_KEY", base64.b64encode(old).decode())
    monkeypatch.setenv("ROTAPASS_NEW_MASTER_KEY", base64.b64encode(new).decode())
    assert cli_main(["change-master-key", "--state", str(state)]) == 2
    err = capsys.readouterr().err
    backups = list(tmp_path.glob("s.bin.bak-*"))
    assert len(backups) == 1
    assert str(backups[0]) in err
    assert len(err.strip().splitlines()) == 1
    # The interrupted swap was rolled back to the old key.
    assert orig_load(state, old).snapshot() == original
    with pytest.raises(KeystoreError):
        orig_load(state, new)
