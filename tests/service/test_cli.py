"""Tests for rotapass.service.cli (the `rotapass` command)."""

from __future__ import annotations

import base64

from rotapass.service.cli import main as cli_main
from rotapass.service.keystore import Keystore, decode_master_key, generate_master_key

from ..conftest import ADMIN_TOKEN, API_TOKEN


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
