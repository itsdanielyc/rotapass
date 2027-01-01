"""Tests for the tamper-evident key-change log (rotapass.service.audit)."""

from __future__ import annotations

import base64
import hmac
import json
import logging
import os
from datetime import datetime, timezone

import pytest
from starlette.testclient import TestClient

from rotapass.crypto.hashing import TEST_ONLY
from rotapass.service import audit
from rotapass.service.app import create_app
from rotapass.service.cli import main as cli_main
from rotapass.service.keystore import Keystore, KeystoreError, change_master_key, generate_master_key

from ..conftest import ADMIN_HEADERS, ADMIN_TOKEN, API_HEADERS, API_TOKEN, register

_MASTER_ENV_VARS = (
    "ROTAPASS_MASTER_KEY",
    "ROTAPASS_MASTER_KEY_FILE",
    "ROTAPASS_MASTER_KEY_COMMAND",
    "ROTAPASS_NEW_MASTER_KEY",
    "ROTAPASS_NEW_MASTER_KEY_FILE",
    "ROTAPASS_NEW_MASTER_KEY_COMMAND",
)


def _lines(state):
    return audit.read_events(audit.log_path_for(state))


def _verified(state, master):
    ks = Keystore.load(state, master)
    return audit.load_and_verify(audit.log_path_for(state), master, ks.log_seq, ks.log_mac)


def _tamper_field(state, index, field, value):
    path = audit.log_path_for(state)
    events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
    events[index][field] = value
    path.write_text("".join(json.dumps(e, separators=(",", ":")) + "\n" for e in events), encoding="utf-8")


def _craft_event(seq, prev_mac, master, *, event="rotate", epoch=0, floor=0, via="cli"):
    fields = {
        "seq": seq,
        "time": "2027-01-01T00:00:00.000000Z",
        "event": event,
        "epoch": epoch,
        "min_creation_epoch": floor,
        "via": via,
    }
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    mac = hmac.new(audit.derive_log_key(master), canonical + bytes.fromhex(prev_mac), "sha256").hexdigest()
    return {**fields, "mac": mac}


def _write_state(path, master, key, *, log_seq=None, log_mac=None):
    obj = {
        "format": 1,
        "epoch": key.epoch,
        "s": base64.b64encode(key.s).decode(),
        "tokens": [base64.b64encode(t).decode() for t in key.issued_tokens],
    }
    if log_seq is not None:
        obj["log_seq"] = log_seq
        obj["log_mac"] = log_mac
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = os.urandom(12)
    ct = AESGCM(master).encrypt(nonce, json.dumps(obj).encode(), b"rpv-keyholder-state-v1")
    path.write_bytes(nonce + ct)


def _set_master_env(monkeypatch, master):
    for name in _MASTER_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ROTAPASS_MASTER_KEY", base64.b64encode(master).decode())


def test_init_appends_one_init_event(tmp_path):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    events = _lines(state)
    assert len(events) == 1
    event = events[0]
    assert event["seq"] == 1
    assert event["event"] == "init"
    assert event["epoch"] == 0
    assert event["min_creation_epoch"] == 0
    assert event["via"] == "cli"
    assert len(event["mac"]) == 64
    parsed = datetime.fromisoformat(event["time"].replace("Z", "+00:00"))
    assert parsed.tzinfo == timezone.utc
    events2, reason = _verified(state, master)
    assert reason is None and events2 == events
    assert ks.log_seq == 1 and ks.log_mac == event["mac"]


def test_http_rotate_and_retire_append_events(svc):
    assert svc.client.post("/v1/rotate", json={}, headers=ADMIN_HEADERS).status_code == 200
    assert svc.client.post("/v1/retire", json={"before_epoch": 1}, headers=ADMIN_HEADERS).status_code == 200
    events = _lines(svc.state)
    assert [(e["seq"], e["event"], e["epoch"], e["min_creation_epoch"], e["via"]) for e in events] == [
        (1, "init", 0, 0, "cli"),
        (2, "rotate", 1, 0, "http"),
        (3, "retire", 1, 1, "http"),
    ]
    # A no-op retire changes nothing and adds no line.
    assert svc.client.post("/v1/retire", json={"before_epoch": 1}, headers=ADMIN_HEADERS).status_code == 200
    assert len(_lines(svc.state)) == 3
    _events, reason = _verified(svc.state, svc.master)
    assert reason is None


def test_cli_rotate_and_retire_append_events(tmp_path, monkeypatch, capsys):
    master = generate_master_key()
    _set_master_env(monkeypatch, master)
    state = tmp_path / "state.bin"
    assert cli_main(["init", "--state", str(state)]) == 0
    assert cli_main(["rotate", "--state", str(state)]) == 0
    assert cli_main(["retire", "--state", str(state), "--before-epoch", "1"]) == 0
    capsys.readouterr()
    events = _lines(state)
    assert [(e["event"], e["via"]) for e in events] == [("init", "cli"), ("rotate", "cli"), ("retire", "cli")]
    _events, reason = _verified(state, master)
    assert reason is None


def test_cli_log_and_status(tmp_path, monkeypatch, capsys):
    master = generate_master_key()
    _set_master_env(monkeypatch, master)
    state = tmp_path / "state.bin"
    assert cli_main(["init", "--state", str(state)]) == 0
    assert cli_main(["rotate", "--state", str(state)]) == 0
    capsys.readouterr()
    assert cli_main(["log", "--state", str(state)]) == 0
    out = capsys.readouterr().out
    assert "init" in out and "rotate" in out and "cli" in out
    assert cli_main(["log", "--state", str(state), "--verify"]) == 0
    capsys.readouterr()
    assert cli_main(["status", "--state", str(state)]) == 0
    assert "log: 2 events, chain OK" in capsys.readouterr().out


def test_edited_field_is_detected(tmp_path, monkeypatch, capsys):
    master = generate_master_key()
    _set_master_env(monkeypatch, master)
    state = tmp_path / "state.bin"
    Keystore.create(state, master).rotate()
    _tamper_field(state, 1, "epoch", 99)
    _events, reason = _verified(state, master)
    assert reason is not None and "line 2" in reason
    assert cli_main(["log", "--state", str(state), "--verify"]) == 2
    captured = capsys.readouterr()
    lines = [line for line in captured.err.strip().splitlines() if line]
    assert len(lines) == 1 and "line 2" in lines[0]
    assert cli_main(["status", "--state", str(state)]) == 0
    assert "chain FAILED" in capsys.readouterr().out


def test_deleted_and_reordered_lines_are_detected(tmp_path):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    ks.rotate()
    ks.rotate()
    path = audit.log_path_for(state)
    original = path.read_text(encoding="utf-8").splitlines()
    # Deleting the middle line breaks the sequence.
    path.write_text("\n".join([original[0], original[2]]) + "\n", encoding="utf-8")
    _events, reason = _verified(state, master)
    assert reason is not None
    # Reordering also breaks it.
    path.write_text("\n".join([original[0], original[2], original[1]]) + "\n", encoding="utf-8")
    _events, reason = _verified(state, master)
    assert reason is not None


def test_truncated_tail_is_detected_via_state(tmp_path):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    ks.rotate()
    path = audit.log_path_for(state)
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text(lines[0] + "\n", encoding="utf-8")  # drop the rotate line
    _events, reason = _verified(state, master)
    assert reason is not None and "truncat" in reason.lower()


def test_change_master_key_rekeys_the_log(tmp_path):
    old, new = generate_master_key(), generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, old)
    ks.rotate()
    before = _lines(state)
    change_master_key(state, old, new)
    after = _lines(state)
    assert len(after) == 3
    strip = lambda e: {k: e[k] for k in e if k != "mac"}  # noqa: E731
    assert [strip(e) for e in after[:2]] == [strip(e) for e in before]
    assert [e["mac"] for e in after[:2]] != [e["mac"] for e in before]
    assert after[2]["event"] == "change-master-key"
    assert (after[2]["seq"], after[2]["epoch"], after[2]["min_creation_epoch"], after[2]["via"]) == (
        3,
        1,
        0,
        "cli",
    )
    events, reason = _verified(state, new)
    assert reason is None and len(events) == 3
    # The old key no longer verifies the (re-MACed) chain.
    _events, reason_old = audit.load_and_verify(
        audit.log_path_for(state), old, after[-1]["seq"], after[-1]["mac"]
    )
    assert reason_old is not None


def test_log_write_failure_after_persist_succeeds_then_gap(tmp_path, monkeypatch, caplog):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    real_append = audit.append_events

    def boom(*a, **kw):
        raise OSError("injected log failure")

    monkeypatch.setattr(audit, "append_events", boom)
    with caplog.at_level(logging.ERROR, logger="rotapass.service.keystore"):
        new_key = ks.rotate()
    assert new_key.epoch == 1  # the rotation itself succeeded
    assert len(_lines(state)) == 1  # no line for it yet
    assert any("key-change log" in r.message for r in caplog.records if r.levelno >= logging.ERROR)
    monkeypatch.undo()
    assert real_append is audit.append_events
    ks.rotate()
    events = _lines(state)
    assert [e["event"] for e in events] == ["init", "gap", "rotate"]
    assert [e["seq"] for e in events] == [1, 2, 3]
    _events, reason = _verified(state, master)
    assert reason is None


def test_persist_failure_writes_no_log_line(tmp_path, monkeypatch):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)

    def fail(*a):
        raise OSError("disk full")

    monkeypatch.setattr(ks, "_persist", fail)
    with pytest.raises(OSError):
        ks.rotate()
    monkeypatch.undo()
    assert ks.epoch == 0
    assert len(_lines(state)) == 1
    ks.rotate()
    assert [e["event"] for e in _lines(state)] == ["init", "rotate"]


def test_events_endpoint_auth_paging_and_bounds(svc):
    svc.client.post("/v1/rotate", json={}, headers=ADMIN_HEADERS)
    svc.client.post("/v1/retire", json={"before_epoch": 1}, headers=ADMIN_HEADERS)
    assert svc.client.get("/v1/events").status_code == 401
    assert svc.client.get("/v1/events", headers=API_HEADERS).status_code == 403
    r = svc.client.get("/v1/events", headers=ADMIN_HEADERS)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["verified"] is True
    assert [e["seq"] for e in body["events"]] == [1, 2, 3]
    page = svc.client.get("/v1/events?after=1&limit=1", headers=ADMIN_HEADERS).json()
    assert [e["seq"] for e in page["events"]] == [2] and page["verified"] is True
    page = svc.client.get("/v1/events?after=3", headers=ADMIN_HEADERS).json()
    assert page["events"] == [] and page["verified"] is True
    for query in ("limit=0", "limit=1001", "limit=abc", "after=-1", "after=abc", "after=1.5"):
        assert svc.client.get(f"/v1/events?{query}", headers=ADMIN_HEADERS).status_code == 400, query
    assert svc.client.get("/v1/events?limit=1000", headers=ADMIN_HEADERS).status_code == 200
    # Tampering flips `verified` to false (the endpoint still answers).
    _tamper_field(svc.state, 1, "epoch", 99)
    body = svc.client.get("/v1/events", headers=ADMIN_HEADERS).json()
    assert body["verified"] is False


def test_no_secrets_in_log(svc):
    record = register(svc.client, "alice", "correct horse battery staple")
    svc.client.post("/v1/rotate", json={}, headers=ADMIN_HEADERS)
    ks = Keystore.load(svc.state, svc.master)
    raw = audit.log_path_for(svc.state).read_bytes()
    secrets = [
        svc.master,
        ks.current_key.s,
        ks.snapshot().tokens[-1],
        API_TOKEN.encode(),
        ADMIN_TOKEN.encode(),
        b"correct horse battery staple",
        record.encode(),
    ]
    for secret in secrets:
        assert secret not in raw
        assert base64.b64encode(secret) not in raw
        assert base64.urlsafe_b64encode(secret) not in raw
    assert b"alice" not in raw


def test_old_state_without_log_fields_loads_as_no_log_yet(tmp_path):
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
    audit.log_path_for(state).unlink()
    loaded = Keystore.load(state, master)
    assert loaded.epoch == 1 and loaded.log_seq == 0
    events, reason = audit.load_and_verify(audit.log_path_for(state), master, 0, loaded.log_mac)
    assert events == [] and reason is None
    loaded.rotate()
    events = _lines(state)
    assert [(e["seq"], e["event"]) for e in events] == [(1, "rotate")]
    _events, reason = _verified(state, master)
    assert reason is None


def test_torn_partial_tail_is_repaired_then_gap_filled(tmp_path):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    ks.rotate()
    path = audit.log_path_for(state)
    lines = path.read_text(encoding="utf-8").splitlines()
    # Crash mid-append of the seq-2 line: half a line, no newline.
    path.write_text("\n".join([lines[0], lines[1][:40]]), encoding="utf-8")
    ks.rotate()
    events = _lines(state)
    assert [e["event"] for e in events] == ["init", "gap", "rotate"]
    assert [e["seq"] for e in events] == [1, 2, 3]
    assert (events[1]["epoch"], events[1]["min_creation_epoch"]) == (1, 0)
    assert path.read_bytes().endswith(b"\n")
    _events, reason = _verified(state, master)
    assert reason is None


@pytest.mark.parametrize("complete", [False, True])
def test_torn_only_line_is_repaired(tmp_path, complete):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    path = audit.log_path_for(state)
    raw = path.read_bytes()
    path.write_bytes(raw[:-1] if complete else raw[:40])
    ks.rotate()
    events = _lines(state)
    if complete:
        assert [(e["seq"], e["event"]) for e in events] == [(1, "init"), (2, "rotate")]
    else:
        assert [(e["seq"], e["event"]) for e in events] == [(1, "gap"), (2, "rotate")]
    _events, reason = _verified(state, master)
    assert reason is None


def test_torn_complete_unterminated_tail_is_terminated(tmp_path):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    ks.rotate()
    path = audit.log_path_for(state)
    raw = path.read_bytes()
    assert raw.endswith(b"\n")
    path.write_bytes(raw[:-1])  # complete final line, missing its newline
    ks.rotate()
    events = _lines(state)
    assert [(e["seq"], e["event"], e["epoch"]) for e in events] == [
        (1, "init", 0),
        (2, "rotate", 1),
        (3, "rotate", 2),
    ]
    assert path.read_bytes().endswith(b"\n")
    _events, reason = _verified(state, master)
    assert reason is None


@pytest.mark.parametrize("kind", ["edited", "faked"])
def test_change_master_key_refuses_tampered_log(tmp_path, kind):
    old, new = generate_master_key(), generate_master_key()
    state = tmp_path / "state.bin"
    Keystore.create(state, old).rotate()
    path = audit.log_path_for(state)
    if kind == "edited":
        _tamper_field(state, 1, "epoch", 99)
    else:
        fake = _craft_event(3, "00" * 32, old)
        fake["mac"] = "ab" * 32
        with path.open("a", encoding="utf-8") as f:
            f.write(audit.serialize_event(fake) + "\n")
    state_before, log_before = state.read_bytes(), path.read_bytes()
    with pytest.raises(KeystoreError) as excinfo:
        change_master_key(state, old, new)
    assert "\n" not in str(excinfo.value) and "does not verify" in str(excinfo.value)
    assert state.read_bytes() == state_before
    assert path.read_bytes() == log_before
    assert list(tmp_path.glob("state.bin.bak-*")) == []
    assert list(tmp_path.glob("state.bin.log.bak-*")) == []
    assert Keystore.load(state, old).epoch == 1


def test_change_master_key_refuses_log_longer_than_state_head(tmp_path):
    old, new = generate_master_key(), generate_master_key()
    state = tmp_path / "state.bin"
    Keystore.create(state, old).rotate()
    path = audit.log_path_for(state)
    genuine = _craft_event(3, _lines(state)[-1]["mac"], old, epoch=1)
    with path.open("a", encoding="utf-8") as f:
        f.write(audit.serialize_event(genuine) + "\n")
    _events, reason = _verified(state, old)
    assert reason is not None and "longer" in reason
    state_before, log_before = state.read_bytes(), path.read_bytes()
    with pytest.raises(KeystoreError, match="longer"):
        change_master_key(state, old, new)
    assert state.read_bytes() == state_before and path.read_bytes() == log_before


def test_change_master_key_refuses_seq_preserving_splice(tmp_path):
    old, new = generate_master_key(), generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, old)
    ks.rotate()
    ks.rotate()
    path = audit.log_path_for(state)
    events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    # Swap the chained content of lines 2 and 3 but keep seq order and macs.
    for field in ("time", "event", "epoch", "min_creation_epoch", "via"):
        events[1][field], events[2][field] = events[2][field], events[1][field]
    path.write_text("".join(json.dumps(e, separators=(",", ":")) + "\n" for e in events), encoding="utf-8")
    _events, reason = _verified(state, old)
    assert reason is not None and "mac mismatch" in reason
    state_before, log_before = state.read_bytes(), path.read_bytes()
    with pytest.raises(KeystoreError, match="mac mismatch"):
        change_master_key(state, old, new)
    assert state.read_bytes() == state_before and path.read_bytes() == log_before


def test_change_master_key_log_backup_restored_together_with_state(tmp_path):
    old, new = generate_master_key(), generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, old)
    ks.rotate()
    before = _lines(state)
    state_bytes, log_bytes = state.read_bytes(), audit.log_path_for(state).read_bytes()
    state_backup, log_backup = change_master_key(state, old, new)
    assert log_backup is not None and log_backup.read_bytes() == log_bytes
    assert state_backup.read_bytes() == state_bytes
    assert log_backup.name == state_backup.name.replace(".bak-", ".log.bak-", 1)
    _events, reason = _verified(state, new)
    assert reason is None
    # Crash recovery: restore both backups together, old key again.
    state.write_bytes(state_backup.read_bytes())
    audit.log_path_for(state).write_bytes(log_backup.read_bytes())
    events, reason = _verified(state, old)
    assert reason is None and events == before
    assert Keystore.load(state, old).epoch == 1


def test_change_master_key_rollback_restores_log_on_persist_failure(tmp_path, monkeypatch):
    old, new = generate_master_key(), generate_master_key()
    state = tmp_path / "state.bin"
    Keystore.create(state, old).rotate()
    state_before = state.read_bytes()
    log_before = audit.log_path_for(state).read_bytes()

    def boom(self, *a, **kw):
        raise OSError("injected persist failure")

    monkeypatch.setattr(Keystore, "_persist", boom)
    with pytest.raises(KeystoreError, match="previous state restored"):
        change_master_key(state, old, new)
    monkeypatch.undo()
    assert state.read_bytes() == state_before
    assert audit.log_path_for(state).read_bytes() == log_before
    log_backups = list(tmp_path.glob("state.bin.log.bak-*"))
    assert len(log_backups) == 1 and log_backups[0].read_bytes() == log_before
    assert Keystore.load(state, old).epoch == 1


def test_stray_log_beside_head0_state_is_refused(tmp_path):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    ks.rotate()
    _write_state(state, master, ks.current_key)  # pre-log format: no log head
    loaded = Keystore.load(state, master)
    assert loaded.log_seq == 0
    log_before = audit.log_path_for(state).read_bytes()
    with pytest.raises(KeystoreError, match="stray"):
        loaded.rotate()
    assert loaded.epoch == 1
    assert audit.log_path_for(state).read_bytes() == log_before


def test_events_endpoint_only_verifies_new_lines(tmp_path, monkeypatch):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks0 = Keystore.create(state, master)
    count = 2000
    crafted = []
    prev_mac = audit.ZERO_MAC_HEX
    for seq in range(1, count + 1):
        event = _craft_event(seq, prev_mac, master)
        crafted.append(event)
        prev_mac = event["mac"]
    audit.log_path_for(state).write_text(
        "".join(audit.serialize_event(e) + "\n" for e in crafted), encoding="utf-8"
    )
    _write_state(state, master, ks0.current_key, log_seq=count, log_mac=prev_mac)
    ks = Keystore.load(state, master)
    app = create_app(ks, api_token=API_TOKEN, admin_token=ADMIN_TOKEN, argon_params=TEST_ONLY)
    client = TestClient(app, raise_server_exceptions=False)
    r = client.get(f"/v1/events?after={count}&limit=1", headers=ADMIN_HEADERS)
    assert r.json() == {"events": [], "verified": True}

    calls = {"n": 0}
    real_mac = audit._mac_hex

    def counting(*a, **kw):
        calls["n"] += 1
        return real_mac(*a, **kw)

    monkeypatch.setattr(audit, "_mac_hex", counting)
    ks.rotate()
    calls["n"] = 0
    r = client.get(f"/v1/events?after={count}", headers=ADMIN_HEADERS)
    body = r.json()
    assert body["verified"] is True
    assert [e["seq"] for e in body["events"]] == [count + 1]
    assert calls["n"] <= 2, calls
    # A range starting inside the verified prefix also re-macs only the tail.
    calls["n"] = 0
    r = client.get("/v1/events?after=0&limit=2", headers=ADMIN_HEADERS)
    body = r.json()
    assert body["verified"] is True
    assert [e["seq"] for e in body["events"]] == [1, 2]
    assert calls["n"] <= 2, calls


def test_cli_log_without_verify_warns(tmp_path, monkeypatch, capsys):
    master = generate_master_key()
    _set_master_env(monkeypatch, master)
    state = tmp_path / "state.bin"
    Keystore.create(state, master).rotate()
    _tamper_field(state, 1, "epoch", 99)
    assert cli_main(["log", "--state", str(state)]) == 0
    out = capsys.readouterr().out
    assert "warning" in out and "does not verify" in out


def _warm_service(tmp_path):
    from rotapass.service.keystore import Keystore, generate_master_key

    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    for _ in range(3):
        ks.rotate()
    events, verified = ks.events_after(0, 100)
    assert verified and len(events) == 4
    return ks, state


def _tamper_line_same_size(log, line_no):
    lines = log.read_bytes().split(b"\n")
    before = lines[line_no - 1]
    after = before.replace(b'"epoch":1', b'"epoch":9', 1)
    assert after != before and len(after) == len(before)
    lines[line_no - 1] = after
    st = log.stat()
    log.write_bytes(b"\n".join(lines))
    os.utime(log, ns=(st.st_atime_ns, st.st_mtime_ns))


def test_events_cache_detects_same_size_edit_with_restored_mtime(tmp_path):
    ks, state = _warm_service(tmp_path)
    _tamper_line_same_size(ks.log_path, 2)
    _events, verified = ks.events_after(0, 100)
    assert verified is False
    _events, verified = ks.events_after(3, 100)
    assert verified is False


def test_events_cache_is_not_laundered_by_a_later_append(tmp_path):
    ks, state = _warm_service(tmp_path)
    _tamper_line_same_size(ks.log_path, 2)
    ks.rotate()  # a legitimate append after the tamper
    _events, verified = ks.events_after(0, 100)
    assert verified is False


@pytest.mark.parametrize("warm", [False, True])
def test_edit_during_verification_is_not_cached_as_verified(tmp_path, monkeypatch, warm):
    # The attacker edits line 2 while the service is verifying (after it
    # has read the file). The edit must not end up inside the cached prefix.
    from rotapass.service import audit as audit_module
    from rotapass.service.keystore import Keystore, generate_master_key

    master = generate_master_key()
    state = tmp_path / "state.bin"
    ks = Keystore.create(state, master)
    for _ in range(3):
        ks.rotate()
    if warm:
        assert ks.events_after(0, 100)[1]
        ks.rotate()  # a new line after the cached prefix, verified by segment
    fired = {"done": False}
    real_chain, real_segment = audit_module.verify_chain, audit_module.verify_segment

    def tamper_then(real):
        def wrapped(*args, **kwargs):
            if not fired["done"]:
                fired["done"] = True
                _tamper_line_same_size(ks.log_path, 2)
            return real(*args, **kwargs)

        return wrapped

    monkeypatch.setattr(audit_module, "verify_chain", tamper_then(real_chain))
    monkeypatch.setattr(audit_module, "verify_segment", tamper_then(real_segment))
    ks.events_after(0, 100)  # verifies the pre-edit snapshot
    assert fired["done"]
    for after in (0, 3, 4, 999):
        assert ks.events_after(after, 100)[1] is False
    ks.rotate()
    assert ks.events_after(0, 100)[1] is False
