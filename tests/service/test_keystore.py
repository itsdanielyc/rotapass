"""Tests for rotapass.service.keystore (the encrypted state file)."""

from __future__ import annotations

import base64
import inspect
import json
import os
import shlex
import sys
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
    decode_master_key,
    generate_master_key,
    load_master_key_from_env,
    load_new_master_key_from_env,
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
    assert load_master_key_from_env({"ROTAPASS_MASTER_KEY_FILE": str(key_file)}) == master
    # More than one source set is an ambiguity foot-gun: refuse, naming both.
    other = generate_master_key()
    env = {
        "ROTAPASS_MASTER_KEY_FILE": str(key_file),
        "ROTAPASS_MASTER_KEY": base64.b64encode(other).decode(),
    }
    with pytest.raises(KeystoreError) as excinfo:
        load_master_key_from_env(env)
    assert "ROTAPASS_MASTER_KEY_FILE" in str(excinfo.value)
    assert "ROTAPASS_MASTER_KEY" in str(excinfo.value)
    assert base64.b64encode(master).decode() not in str(excinfo.value)
    assert base64.b64encode(other).decode() not in str(excinfo.value)
    assert load_master_key_from_env({"ROTAPASS_MASTER_KEY": base64.b64encode(other).decode()}) == other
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


def _python_command(code: str) -> str:
    """A ROTAPASS_*_KEY_COMMAND value that runs `code` with this interpreter.

    Quoted for POSIX ``shlex.split`` so it also works on Windows when the
    interpreter path contains spaces.
    """
    return f"{shlex.quote(sys.executable)} -c {shlex.quote(code)}"


def test_master_key_command_success(tmp_path, capfd):
    master = generate_master_key()
    text = base64.b64encode(master).decode()
    code = f"import sys; print('fetch-marker', file=sys.stderr); print({text!r})"
    env = {"ROTAPASS_MASTER_KEY_COMMAND": _python_command(code)}
    assert load_master_key_from_env(env) == master
    # The child's stderr is passed through to ours.
    assert "fetch-marker" in capfd.readouterr().err


def test_master_key_command_nonzero_exit_does_not_leak_stdout():
    master = generate_master_key()
    text = base64.b64encode(master).decode()
    code = f"import sys; print({text!r}); sys.exit(3)"
    env = {"ROTAPASS_MASTER_KEY_COMMAND": _python_command(code)}
    with pytest.raises(KeystoreError) as excinfo:
        load_master_key_from_env(env)
    assert text not in str(excinfo.value)
    assert "ROTAPASS_MASTER_KEY_COMMAND" in str(excinfo.value)


def test_master_key_command_timeout():
    code = "import time; time.sleep(10)"
    env = {"ROTAPASS_MASTER_KEY_COMMAND": _python_command(code)}
    with pytest.raises(KeystoreError, match="timed out"):
        load_master_key_from_env(env, command_timeout=0.5)


def test_master_key_command_empty_output():
    env = {"ROTAPASS_MASTER_KEY_COMMAND": _python_command("pass")}
    with pytest.raises(KeystoreError, match="empty"):
        load_master_key_from_env(env)


def test_master_key_command_invalid_base64_does_not_leak_stdout():
    sentinel = "not-valid-base64-!!!"
    env = {"ROTAPASS_MASTER_KEY_COMMAND": _python_command(f"print({sentinel!r})")}
    with pytest.raises(KeystoreError) as excinfo:
        load_master_key_from_env(env)
    assert sentinel not in str(excinfo.value)
    assert "base64" in str(excinfo.value)
    assert "ROTAPASS_MASTER_KEY_COMMAND" in str(excinfo.value)


def test_master_key_command_wrong_length_does_not_leak_stdout():
    short_text = base64.b64encode(b"short").decode()
    env = {"ROTAPASS_MASTER_KEY_COMMAND": _python_command(f"print({short_text!r})")}
    with pytest.raises(KeystoreError) as excinfo:
        load_master_key_from_env(env)
    assert short_text not in str(excinfo.value)
    assert "ROTAPASS_MASTER_KEY_COMMAND" in str(excinfo.value)


def test_master_key_command_missing_program():
    env = {"ROTAPASS_MASTER_KEY_COMMAND": "rotapass-no-such-program-xyzzy"}
    with pytest.raises(KeystoreError) as excinfo:
        load_master_key_from_env(env)
    assert "ROTAPASS_MASTER_KEY_COMMAND" in str(excinfo.value)
    assert "program not found: rotapass-no-such-program-xyzzy" in str(excinfo.value)


@pytest.mark.parametrize(
    "names",
    [
        ("ROTAPASS_MASTER_KEY_FILE", "ROTAPASS_MASTER_KEY"),
        ("ROTAPASS_MASTER_KEY_FILE", "ROTAPASS_MASTER_KEY_COMMAND"),
        ("ROTAPASS_MASTER_KEY_COMMAND", "ROTAPASS_MASTER_KEY"),
        ("ROTAPASS_MASTER_KEY_FILE", "ROTAPASS_MASTER_KEY_COMMAND", "ROTAPASS_MASTER_KEY"),
    ],
)
def test_master_key_multiple_sources_refused(tmp_path, names):
    master = generate_master_key()
    text = base64.b64encode(master).decode()
    key_file = tmp_path / "master.key"
    key_file.write_text(text)
    values = {
        "ROTAPASS_MASTER_KEY_FILE": str(key_file),
        "ROTAPASS_MASTER_KEY_COMMAND": _python_command(f"print({text!r})"),
        "ROTAPASS_MASTER_KEY": text,
    }
    env = {name: values[name] for name in names}
    with pytest.raises(KeystoreError) as excinfo:
        load_master_key_from_env(env)
    for name in names:
        assert name in str(excinfo.value)
    assert text not in str(excinfo.value)


def test_new_master_key_from_env_command_file_and_plain(tmp_path):
    master = generate_master_key()
    text = base64.b64encode(master).decode()
    assert load_new_master_key_from_env({"ROTAPASS_NEW_MASTER_KEY": text}) == master
    key_file = tmp_path / "new.key"
    key_file.write_text(text)
    assert load_new_master_key_from_env({"ROTAPASS_NEW_MASTER_KEY_FILE": str(key_file)}) == master
    code = f"print({text!r})"
    assert load_new_master_key_from_env({"ROTAPASS_NEW_MASTER_KEY_COMMAND": _python_command(code)}) == master
    with pytest.raises(KeystoreError) as excinfo:
        load_new_master_key_from_env(
            {
                "ROTAPASS_NEW_MASTER_KEY": text,
                "ROTAPASS_NEW_MASTER_KEY_COMMAND": _python_command(code),
            }
        )
    assert "ROTAPASS_NEW_MASTER_KEY" in str(excinfo.value)
    assert "ROTAPASS_NEW_MASTER_KEY_COMMAND" in str(excinfo.value)
    assert text not in str(excinfo.value)
    with pytest.raises(KeystoreError):
        load_new_master_key_from_env({})


def test_master_key_command_timeout_cause_is_none_and_no_stdout_leak():
    master = generate_master_key()
    text = base64.b64encode(master).decode()
    code = f"import sys, time; print({text!r}, flush=True); time.sleep(10)"
    env = {"ROTAPASS_MASTER_KEY_COMMAND": _python_command(code)}
    with pytest.raises(KeystoreError) as excinfo:
        load_master_key_from_env(env, command_timeout=0.5)
    assert excinfo.value.__cause__ is None
    assert text not in str(excinfo.value)


def test_master_key_command_invalid_utf8_cause_is_none_and_no_leak():
    master = generate_master_key()
    text = base64.b64encode(master).decode()
    code = f"import sys; sys.stdout.buffer.write(b'\\xff\\xfe' + {text.encode()!r})"
    env = {"ROTAPASS_MASTER_KEY_COMMAND": _python_command(code)}
    with pytest.raises(KeystoreError) as excinfo:
        load_master_key_from_env(env)
    assert excinfo.value.__cause__ is None
    assert text not in str(excinfo.value)


def test_master_key_command_stdin_is_closed():
    master = generate_master_key()
    text = base64.b64encode(master).decode()
    code = f"import sys; data = sys.stdin.read(); print({text!r} if data == '' else 'not-empty')"
    env = {"ROTAPASS_MASTER_KEY_COMMAND": _python_command(code)}
    assert load_master_key_from_env(env) == master


def test_master_key_command_metacharacters_passed_literally(tmp_path):
    master = generate_master_key()
    text = base64.b64encode(master).decode()
    marker = tmp_path / "marker.txt"
    arg = f"a&b|c & echo hacked > {marker}"
    code = f"import sys; print({text!r} if sys.argv[1] == {arg!r} else 'wrong')"
    command = f"{_python_command(code)} {shlex.quote(arg)}"
    assert load_master_key_from_env({"ROTAPASS_MASTER_KEY_COMMAND": command}) == master
    assert not marker.exists()


def test_master_key_default_command_timeout_is_30_seconds():
    for loader in (load_master_key_from_env, load_new_master_key_from_env):
        default = inspect.signature(loader).parameters["command_timeout"].default
        assert default == 30


def test_master_key_whitespace_only_values_are_unset():
    master = generate_master_key()
    text = base64.b64encode(master).decode()
    env = {
        "ROTAPASS_MASTER_KEY_FILE": "   ",
        "ROTAPASS_MASTER_KEY_COMMAND": " \t\n",
        "ROTAPASS_MASTER_KEY": text,
    }
    assert load_master_key_from_env(env) == master
    with pytest.raises(KeystoreError, match="no master key"):
        load_master_key_from_env({"ROTAPASS_MASTER_KEY": "   "})
    new_env = {
        "ROTAPASS_NEW_MASTER_KEY_FILE": "  ",
        "ROTAPASS_NEW_MASTER_KEY_COMMAND": " ",
        "ROTAPASS_NEW_MASTER_KEY": text,
    }
    assert load_new_master_key_from_env(new_env) == master


def _write_cmd_shim(tmp_path, text):
    shim_dir = tmp_path / "bin"
    shim_dir.mkdir(exist_ok=True)
    shim = shim_dir / "rpkeyfetch.cmd"
    shim.write_bytes(b"@echo off\r\n@echo " + text.encode() + b"\r\n")
    return shim_dir


@pytest.mark.skipif(sys.platform != "win32", reason="Windows .cmd shim resolution")
def test_master_key_command_windows_cmd_shim_resolves_by_bare_name(tmp_path, monkeypatch):
    master = generate_master_key()
    text = base64.b64encode(master).decode()
    shim_dir = _write_cmd_shim(tmp_path, text)
    monkeypatch.setenv("PATH", str(shim_dir) + os.pathsep + os.environ.get("PATH", ""))
    assert load_master_key_from_env({"ROTAPASS_MASTER_KEY_COMMAND": "rpkeyfetch"}) == master


@pytest.mark.skipif(sys.platform != "win32", reason="Windows .cmd shim resolution")
@pytest.mark.parametrize("arg", ["a&b", "a|b", "a<b", "a>b", "a^b", "a%b", "a!b", 'a"b', "a\nb"])
def test_master_key_command_windows_batch_metacharacters_refused(tmp_path, monkeypatch, arg):
    master = generate_master_key()
    text = base64.b64encode(master).decode()
    shim_dir = _write_cmd_shim(tmp_path, text)
    monkeypatch.setenv("PATH", str(shim_dir) + os.pathsep + os.environ.get("PATH", ""))
    command = f"rpkeyfetch {shlex.quote(arg)}"
    with pytest.raises(KeystoreError, match="batch-file arguments may not contain cmd metacharacters"):
        load_master_key_from_env({"ROTAPASS_MASTER_KEY_COMMAND": command})


@pytest.mark.skipif(sys.platform != "win32", reason="Windows .cmd shim resolution")
def test_master_key_command_windows_batch_injection_refused_and_not_executed(tmp_path, monkeypatch):
    master = generate_master_key()
    text = base64.b64encode(master).decode()
    shim_dir = _write_cmd_shim(tmp_path, text)
    monkeypatch.setenv("PATH", str(shim_dir) + os.pathsep + os.environ.get("PATH", ""))
    marker = tmp_path / "marker.txt"
    arg = f"a & echo pwned > {marker}"
    command = f"rpkeyfetch {shlex.quote(arg)}"
    with pytest.raises(KeystoreError, match="cmd metacharacters"):
        load_master_key_from_env({"ROTAPASS_MASTER_KEY_COMMAND": command})
    assert not marker.exists()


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


@pytest.mark.skipif(sys.platform != "win32", reason="Windows .cmd shim resolution")
def test_master_key_command_windows_batch_path_metacharacters_refused(tmp_path, monkeypatch):
    # cmd.exe parses the program path too: a .cmd under "bin&pwn&x" would run
    # "pwn" from PATH. The marker-writing pwn.cmd must never run.
    marker = tmp_path / "marker.txt"
    pwn_dir = tmp_path / "pwnbin"
    pwn_dir.mkdir()
    (pwn_dir / "pwn.cmd").write_bytes(b"@echo off\r\necho x > " + str(marker).encode() + b"\r\n")
    evil_dir = tmp_path / "bin&pwn&x"
    evil_dir.mkdir()
    master = generate_master_key()
    (evil_dir / "rpkeyfetch.cmd").write_bytes(b"@echo off\r\n@echo " + base64.b64encode(master) + b"\r\n")
    monkeypatch.setenv("PATH", os.pathsep.join([str(evil_dir), str(pwn_dir), os.environ.get("PATH", "")]))
    with pytest.raises(KeystoreError, match="batch-file path may not contain cmd metacharacters"):
        load_master_key_from_env({"ROTAPASS_MASTER_KEY_COMMAND": "rpkeyfetch"})
    assert not marker.exists()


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


@pytest.mark.skipif(sys.platform != "win32", reason="Windows .cmd shim resolution")
@pytest.mark.parametrize("dirname", ["pwn(x86)", "pwn=x", "pwn,x", "pwn;x"])
def test_master_key_command_windows_spaceless_batch_path_delimiters_refused(tmp_path, monkeypatch, dirname):
    marker = tmp_path / "marker.txt"
    pwn_dir = tmp_path / "pwnbin"
    pwn_dir.mkdir()
    (pwn_dir / "pwn.cmd").write_bytes(b"@echo off\r\necho x > " + str(marker).encode() + b"\r\n")
    tool_dir = tmp_path / dirname
    tool_dir.mkdir()
    master = generate_master_key()
    (tool_dir / "rpkeyfetch.cmd").write_bytes(b"@echo off\r\n@echo " + base64.b64encode(master) + b"\r\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", str(pwn_dir) + os.pathsep + os.environ.get("PATH", ""))
    if " " in str(tmp_path):
        pytest.skip("temp path contains a space, so the batch path is quoted and safe")
    # Relative path in the variable (";" cannot appear in a PATH entry).
    command = shlex.quote(f"{dirname}/rpkeyfetch.cmd")
    with pytest.raises(KeystoreError, match="batch-file path may not contain cmd metacharacters"):
        load_master_key_from_env({"ROTAPASS_MASTER_KEY_COMMAND": command})
    assert not marker.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows .cmd shim resolution")
def test_master_key_command_windows_batch_path_with_spaces_and_parens_loads(tmp_path, monkeypatch):
    tool_dir = tmp_path / "Program Files (x86)" / "Cloud SDK" / "bin"
    tool_dir.mkdir(parents=True)
    master = generate_master_key()
    (tool_dir / "rpkeyfetch.cmd").write_bytes(b"@echo off\r\n@echo " + base64.b64encode(master) + b"\r\n")
    monkeypatch.setenv("PATH", str(tool_dir) + os.pathsep + os.environ.get("PATH", ""))
    assert load_master_key_from_env({"ROTAPASS_MASTER_KEY_COMMAND": "rpkeyfetch"}) == master


@pytest.mark.skipif(sys.platform != "win32", reason="Windows .cmd shim resolution")
@pytest.mark.parametrize("space", ["\u00a0", "\u2003", "\u3000", "\u202f"])
def test_master_key_command_windows_unicode_space_in_batch_path_refused(tmp_path, monkeypatch, space):
    # cmd.exe splits the program token at a Unicode space that
    # list2cmdline does not quote, running "<prefix>.cmd" instead.
    marker = tmp_path / "marker.txt"
    (tmp_path / "pwn.cmd").write_bytes(b"@echo off\r\necho x > " + str(marker).encode() + b"\r\n")
    tool_dir = tmp_path / f"pwn{space}x"
    tool_dir.mkdir()
    master = generate_master_key()
    (tool_dir / "rpkeyfetch.cmd").write_bytes(b"@echo off\r\n@echo " + base64.b64encode(master) + b"\r\n")
    monkeypatch.chdir(tmp_path)
    if " " in str(tmp_path):
        pytest.skip("temp path contains an ASCII space, so the batch path is quoted")
    command = shlex.quote(str(tool_dir / "rpkeyfetch.cmd"))
    with pytest.raises(KeystoreError, match="batch-file path may not contain cmd metacharacters"):
        load_master_key_from_env({"ROTAPASS_MASTER_KEY_COMMAND": command})
    assert not marker.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows .cmd shim resolution")
def test_master_key_command_windows_unicode_space_in_batch_argument_refused(tmp_path, monkeypatch):
    master = generate_master_key()
    shim_dir = _write_cmd_shim(tmp_path, base64.b64encode(master).decode())
    monkeypatch.setenv("PATH", str(shim_dir) + os.pathsep + os.environ.get("PATH", ""))
    with pytest.raises(KeystoreError, match="batch-file arguments may not contain cmd metacharacters"):
        load_master_key_from_env({"ROTAPASS_MASTER_KEY_COMMAND": "rpkeyfetch a\u00a0b"})


@pytest.mark.skipif(sys.platform != "win32", reason="Windows .cmd shim resolution")
def test_master_key_command_windows_non_ascii_letters_in_batch_path_load(tmp_path, monkeypatch):
    tool_dir = tmp_path / "José" / "bin"
    tool_dir.mkdir(parents=True)
    master = generate_master_key()
    (tool_dir / "rpkeyfetch.cmd").write_bytes(b"@echo off\r\n@echo " + base64.b64encode(master) + b"\r\n")
    monkeypatch.setenv("PATH", str(tool_dir) + os.pathsep + os.environ.get("PATH", ""))
    assert load_master_key_from_env({"ROTAPASS_MASTER_KEY_COMMAND": "rpkeyfetch"}) == master


@pytest.mark.skipif(sys.platform != "win32", reason="Windows .cmd shim resolution")
@pytest.mark.parametrize("char", ["\u180e", "\u200b", "\u2060", "\x0b"])
def test_master_key_command_windows_format_and_control_chars_in_batch_argument_refused(
    tmp_path, monkeypatch, char
):
    master = generate_master_key()
    shim_dir = _write_cmd_shim(tmp_path, base64.b64encode(master).decode())
    monkeypatch.setenv("PATH", str(shim_dir) + os.pathsep + os.environ.get("PATH", ""))
    with pytest.raises(KeystoreError, match="batch-file arguments may not contain cmd metacharacters"):
        load_master_key_from_env({"ROTAPASS_MASTER_KEY_COMMAND": f"rpkeyfetch x{char}pwn"})


@pytest.mark.skipif(sys.platform != "win32", reason="Windows .cmd shim resolution")
@pytest.mark.parametrize("name", ["Jose\u0301", "\u0939\u093f\u0928\u094d\u0926\u0940"])
def test_master_key_command_windows_combining_marks_in_batch_path_load(tmp_path, monkeypatch, name):
    tool_dir = tmp_path / name
    tool_dir.mkdir()
    master = generate_master_key()
    (tool_dir / "rpkeyfetch.cmd").write_bytes(b"@echo off\r\n@echo " + base64.b64encode(master) + b"\r\n")
    monkeypatch.setenv("PATH", str(tool_dir) + os.pathsep + os.environ.get("PATH", ""))
    assert load_master_key_from_env({"ROTAPASS_MASTER_KEY_COMMAND": "rpkeyfetch"}) == master
