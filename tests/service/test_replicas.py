"""Tests for read-only replicas (``serve --replica``): a primary and any
number of replicas sharing one state file, where replicas reload the
state file on each request and never write it."""

from __future__ import annotations

import base64
import os
import threading
from types import SimpleNamespace

import pytest
import uvicorn
from starlette.testclient import TestClient

from rotapass.crypto.hashing import TEST_ONLY
from rotapass.service import app as app_module
from rotapass.service.app import create_app
from rotapass.service.cli import main as cli_main
from rotapass.service.envelope import decode_envelope
from rotapass.service.keystore import Keystore, acquire_state_lock, generate_master_key

from ..conftest import (
    ADMIN_HEADERS,
    ADMIN_TOKEN,
    API_HEADERS,
    API_TOKEN,
    register,
    rekey,
    rotate,
    verify,
)


def _make_pair(tmp_path):
    """A primary app and a replica app on the same state file."""
    master = generate_master_key()
    state = tmp_path / "state.bin"
    primary_ks = Keystore.create(state, master)
    primary_app = create_app(primary_ks, api_token=API_TOKEN, admin_token=ADMIN_TOKEN, argon_params=TEST_ONLY)
    replica_ks = Keystore.load(state, master)
    replica_app = create_app(
        replica_ks,
        api_token=API_TOKEN,
        admin_token=ADMIN_TOKEN,
        argon_params=TEST_ONLY,
        replica=True,
    )
    return SimpleNamespace(
        master=master,
        state=state,
        primary_ks=primary_ks,
        replica_ks=replica_ks,
        primary=TestClient(primary_app, raise_server_exceptions=False),
        replica=TestClient(replica_app, raise_server_exceptions=False),
    )


def test_primary_rotates_replica_picks_up_on_next_request(tmp_path):
    pair = _make_pair(tmp_path)
    old = register(pair.primary, "alice", "alice-password")
    assert pair.replica.get("/v1/health").json() == {
        "status": "ok",
        "epoch": 0,
        "min_creation_epoch": 0,
        "role": "replica",
        "state": "current",
    }
    rotate(pair.primary)  # epoch 1, persisted by the primary only

    health = pair.replica.get("/v1/health").json()
    assert health["epoch"] == 1 and health["role"] == "replica" and health["state"] == "current"

    # The replica's next verify refreshes the record to the new epoch.
    r = verify(pair.replica, "alice", "alice-password", old)
    body = r.json()
    assert body["ok"] is True and "record" in body
    assert decode_envelope(body["record"]).epoch == 1

    # Register, tokens, apply/rekey and events all work on the replica.
    bob = register(pair.replica, "bob", "bob-password")
    assert decode_envelope(bob).epoch == 1
    assert pair.replica.get("/v1/tokens", headers=API_HEADERS).json()["epoch"] == 1
    out = rekey(pair.replica, [old])
    assert out["failed"] == [] and decode_envelope(out["records"][0]).epoch == 1
    events = pair.replica.get("/v1/events", headers=ADMIN_HEADERS).json()
    assert events["verified"] is True
    assert [e["event"] for e in events["events"]] == ["init", "rotate"]


def test_primary_health_role(tmp_path):
    pair = _make_pair(tmp_path)
    assert pair.primary.get("/v1/health").json() == {
        "status": "ok",
        "epoch": 0,
        "min_creation_epoch": 0,
        "role": "primary",
    }


def test_replica_refuses_rotate_and_retire(tmp_path):
    pair = _make_pair(tmp_path)
    record = register(pair.replica)
    for path, body in (("/v1/rotate", {}), ("/v1/retire", {"before_epoch": 0})):
        # Unauthenticated (and wrong-role) callers still get 401/403, not 409.
        assert pair.replica.post(path, json=body).status_code == 401
        assert pair.replica.post(path, json=body, headers=API_HEADERS).status_code == 403
        r = pair.replica.post(path, json=body, headers=ADMIN_HEADERS)
        assert r.status_code == 409
        assert r.json() == {"error": "read-only replica"}
    # Nothing changed, and the keystore object itself refuses too.
    assert pair.replica.get("/v1/health").json()["epoch"] == 0
    assert Keystore.load(pair.state, pair.master).epoch == 0
    assert verify(pair.replica, "alice", "correct horse battery staple", record).json()["ok"] is True
    with pytest.raises(Exception, match="read-only replica"):
        pair.replica_ks.rotate()
    with pytest.raises(Exception, match="read-only replica"):
        pair.replica_ks.retire(0)


@pytest.mark.parametrize("kind", ["corrupt", "wrong-key"])
def test_replica_stale_on_bad_reload_then_recovers(tmp_path, kind):
    pair = _make_pair(tmp_path)
    record = register(pair.replica, "alice", "alice-password")
    good = pair.state.read_bytes()
    if kind == "corrupt":
        pair.state.write_bytes(b"this is not a state file at all, truncated garbage")
    else:
        # A complete, valid state file encrypted under a different master key.
        other = tmp_path / "other.bin"
        Keystore.create(other, generate_master_key())
        pair.state.write_bytes(other.read_bytes())

    health = pair.replica.get("/v1/health")
    assert health.status_code == 200  # health stays 200 so load balancers decide
    body = health.json()
    assert body["state"] == "stale" and body["role"] == "replica"
    assert body["epoch"] == 0  # last good snapshot is still served
    assert isinstance(body["error"], str) and body["error"] and "\n" not in body["error"]
    # Serving continues from the last good snapshot.
    assert verify(pair.replica, "alice", "alice-password", record).json() == {"ok": True}

    # Fixing the file is picked up on the next request.
    pair.state.write_bytes(good)
    body = pair.replica.get("/v1/health").json()
    assert body["state"] == "current" and "error" not in body
    assert verify(pair.replica, "alice", "alice-password", record).json() == {"ok": True}


def test_replica_refuses_backwards_epoch(tmp_path):
    pair = _make_pair(tmp_path)
    epoch0_bytes = pair.state.read_bytes()
    rotate(pair.primary)
    assert pair.replica.get("/v1/health").json()["epoch"] == 1
    epoch1_bytes = pair.state.read_bytes()

    pair.state.write_bytes(epoch0_bytes)  # restored-old-backup mistake
    body = pair.replica.get("/v1/health").json()
    assert body["epoch"] == 1 and body["state"] == "stale" and "backwards" in body["error"]

    pair.state.write_bytes(epoch1_bytes)
    body = pair.replica.get("/v1/health").json()
    assert body["epoch"] == 1 and body["state"] == "current"


def test_replica_refuses_backwards_floor(tmp_path):
    pair = _make_pair(tmp_path)
    rotate(pair.primary)  # epoch 1, floor 0
    epoch1_floor0 = pair.state.read_bytes()
    assert pair.primary.post("/v1/retire", json={"before_epoch": 1}, headers=ADMIN_HEADERS).status_code == 200
    epoch1_floor1 = pair.state.read_bytes()
    body = pair.replica.get("/v1/health").json()
    assert body["epoch"] == 1 and body["min_creation_epoch"] == 1 and body["state"] == "current"

    pair.state.write_bytes(epoch1_floor0)  # same epoch, lower floor
    body = pair.replica.get("/v1/health").json()
    assert body["min_creation_epoch"] == 1 and body["state"] == "stale"
    assert "backwards" in body["error"]

    pair.state.write_bytes(epoch1_floor1)
    body = pair.replica.get("/v1/health").json()
    assert body["min_creation_epoch"] == 1 and body["state"] == "current"


def test_two_replicas_start_while_locked_and_primary_serve_refuses(tmp_path, monkeypatch):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    Keystore.create(state, master)
    monkeypatch.setenv("ROTAPASS_MASTER_KEY", base64.b64encode(master).decode())
    monkeypatch.setenv("ROTAPASS_API_TOKEN", API_TOKEN)
    monkeypatch.setenv("ROTAPASS_ADMIN_TOKEN", ADMIN_TOKEN)
    captured = {}

    def fake_run(app, host=None, port=None, log_level=None):
        captured["app"] = app

    monkeypatch.setattr(uvicorn, "run", fake_run)
    with acquire_state_lock(state):  # as a running primary serve would hold it
        clients = [
            TestClient(
                create_app(
                    Keystore.load(state, master),
                    api_token=API_TOKEN,
                    admin_token=ADMIN_TOKEN,
                    argon_params=TEST_ONLY,
                    replica=True,
                ),
                raise_server_exceptions=False,
            )
            for _ in range(2)
        ]
        for client in clients:
            health = client.get("/v1/health").json()
            assert health["role"] == "replica" and health["state"] == "current"

        # A second primary serve refuses, still.
        assert cli_main(["serve", "--state", str(state), "--port", "8798"]) != 0
        assert "app" not in captured
        # serve --replica does not take the lock and starts anyway.
        assert cli_main(["serve", "--replica", "--state", str(state), "--port", "8799"]) == 0
        assert "app" in captured
        client = TestClient(captured["app"], raise_server_exceptions=False)
        assert client.get("/v1/health").json()["role"] == "replica"


def test_offline_rotate_while_only_replicas_run_is_picked_up(tmp_path, monkeypatch):
    pair = _make_pair(tmp_path)
    monkeypatch.setenv("ROTAPASS_MASTER_KEY", base64.b64encode(pair.master).decode())
    # No lock is held (the replica took none), so the offline command runs.
    assert cli_main(["rotate", "--state", str(pair.state)]) == 0
    body = pair.replica.get("/v1/health").json()
    assert body["epoch"] == 1 and body["state"] == "current"


def test_replica_check_is_at_most_one_stat_per_request(tmp_path, monkeypatch):
    pair = _make_pair(tmp_path)
    assert pair.replica.get("/v1/health").status_code == 200  # warm up
    real_stat = os.stat
    state_text = str(pair.state)
    calls = {"n": 0}

    def counting(path, *args, **kwargs):
        if str(path) == state_text:
            calls["n"] += 1
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", counting)
    requests = 200
    for _ in range(requests):
        assert pair.replica.get("/v1/health").status_code == 200
    assert calls["n"] <= requests


def test_in_flight_request_during_replica_reload_does_not_crash(tmp_path, monkeypatch):
    pair = _make_pair(tmp_path)
    record = register(pair.replica, "alice", "alice-password")
    entered = threading.Event()
    release = threading.Event()
    real = app_module.argon2id_hash

    def slow(password, salt, params=TEST_ONLY):
        entered.set()
        release.wait(timeout=10)
        return real(password, salt, params)

    monkeypatch.setattr(app_module, "argon2id_hash", slow)
    results = {}

    def do_verify():
        results["r"] = verify(pair.replica, "alice", "alice-password", record)

    thread = threading.Thread(target=do_verify)
    thread.start()
    try:
        assert entered.wait(timeout=10)  # verify is in flight on the old snapshot
        rotate(pair.primary)  # state file changes under it
        # Another request triggers the reload while the first is in flight.
        health = pair.replica.get("/v1/health").json()
        assert health["epoch"] == 1 and health["state"] == "current"
    finally:
        release.set()
        thread.join(timeout=10)
    assert not thread.is_alive()
    r = results["r"]
    assert r.status_code == 200 and r.json()["ok"] is True
    # And the replica keeps serving at the new epoch afterwards.
    assert pair.replica.get("/v1/health").json()["epoch"] == 1
