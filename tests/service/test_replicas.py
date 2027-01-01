"""Tests for read-only replicas (``serve --replica``): a primary and any
number of replicas sharing one state file, where replicas reload the
state file on each request and never write it."""

from __future__ import annotations

import base64
import hashlib
import os
import threading
from pathlib import Path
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
    retire,
    rotate,
    verify,
)


class _FakeClock:
    """Controllable monotonic clock for replica check-interval tests."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def _make_pair(tmp_path, *, clock=None):
    """A primary app and a replica app on the same state file."""
    master = generate_master_key()
    state = tmp_path / "state.bin"
    primary_ks = Keystore.create(state, master)
    primary_app = create_app(primary_ks, api_token=API_TOKEN, admin_token=ADMIN_TOKEN, argon_params=TEST_ONLY)
    replica_ks = Keystore.load(state, master)
    extra = {"clock": clock} if clock is not None else {}
    replica_app = create_app(
        replica_ks,
        api_token=API_TOKEN,
        admin_token=ADMIN_TOKEN,
        argon_params=TEST_ONLY,
        replica=True,
        **extra,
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
    # A frozen clock keeps the once-per-interval content check out of the
    # count (with the real clock a slow runner crosses the interval).
    pair = _make_pair(tmp_path, clock=_FakeClock())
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


def _stat_tuple(path):
    st = os.stat(path)
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def test_retire_with_identical_stat_tuple_picked_up_after_check_interval(tmp_path, monkeypatch):
    clock = _FakeClock()
    pair = _make_pair(tmp_path, clock=clock)
    record = register(pair.primary, "alice", "alice-password")  # creation epoch 0
    rotate(pair.primary)  # epoch 1, floor 0
    assert pair.replica.get("/v1/health").json()["min_creation_epoch"] == 0
    forced = _stat_tuple(pair.state)

    # Retire on the primary: same file size (single-digit seq/floor), then
    # make os.stat report the pre-retire tuple for the state file, as a
    # coarse-mtime filesystem or an mtime-preserving copy would.
    assert retire(pair.primary, 1).status_code == 200
    assert pair.state.stat().st_size == forced[1]
    real_stat = os.stat

    def fake_stat(path, *args, **kwargs):
        if str(path) == str(pair.state):
            return SimpleNamespace(st_mtime_ns=forced[0], st_size=forced[1], st_ino=forced[2])
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", fake_stat)
    # Past the replica check interval (default 1.0s on the fake clock), the
    # periodic content hash must notice despite the identical stat tuple.
    clock.advance(1.01)
    body = pair.replica.get("/v1/health").json()
    assert body["min_creation_epoch"] == 1 and body["state"] == "current"
    # And the retired record is no longer accepted.
    assert verify(pair.replica, "alice", "alice-password", record).json() == {"ok": False}


def _deny_state_open(monkeypatch, state, *, times=None):
    """Make Path.open(state) raise PermissionError; `times` limits how many
    opens are denied (None = all, until monkeypatch is undone)."""
    real_open = Path.open
    calls = {"n": 0}

    def fake_open(self, *args, **kwargs):
        if str(self) == str(state) and (times is None or calls["n"] < times):
            calls["n"] += 1
            raise PermissionError(13, "Permission denied", str(state))
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", fake_open)
    return calls


def test_transient_read_oserror_retried_next_request(tmp_path, monkeypatch):
    pair = _make_pair(tmp_path)
    rotate(pair.primary)  # epoch 1 on disk; replica still at 0
    with monkeypatch.context() as m:
        _deny_state_open(m, pair.state, times=1)  # first read attempt fails
        body = pair.replica.get("/v1/health").json()
        assert body["state"] == "stale" and body["epoch"] == 0
    # The transient failure was not memoized: the next request reads fine.
    body = pair.replica.get("/v1/health").json()
    assert body["epoch"] == 1 and body["state"] == "current" and "error" not in body


def test_permission_failure_fixed_without_stat_change_recovers(tmp_path, monkeypatch):
    pair = _make_pair(tmp_path)
    rotate(pair.primary)
    stat_at_failure = _stat_tuple(pair.state)
    with monkeypatch.context() as m:
        _deny_state_open(m, pair.state)  # sustained Permission denied (ACL-style)
        body = pair.replica.get("/v1/health").json()
        assert body["state"] == "stale" and body["epoch"] == 0
    # ACL fixed; the file itself (and its stat tuple) untouched meanwhile.
    assert _stat_tuple(pair.state) == stat_at_failure
    body = pair.replica.get("/v1/health").json()
    assert body["epoch"] == 1 and body["state"] == "current"


def test_swap_between_read_and_load_not_remembered_under_wrong_stat(tmp_path, monkeypatch):
    pair = _make_pair(tmp_path)
    rotate(pair.primary)  # epoch 1
    epoch1_bytes = pair.state.read_bytes()
    rotate(pair.primary)  # epoch 2
    epoch2_bytes = pair.state.read_bytes()
    pair.state.write_bytes(epoch1_bytes)  # disk: epoch 1 file before the request

    real_load_bytes = Keystore.load_bytes

    def swapping_load_bytes(cls, path, master, data):
        # The file is swapped to epoch 2 between the replica's read/hash
        # and its decrypt, but decrypt must use the bytes it hashed.
        pair.state.write_bytes(epoch2_bytes)
        return real_load_bytes(path, master, data)

    monkeypatch.setattr(Keystore, "load_bytes", classmethod(swapping_load_bytes))
    body = pair.replica.get("/v1/health").json()
    assert body["epoch"] == 1 and body["state"] == "current"
    assert pair.replica_ks._content_hash == hashlib.sha256(epoch1_bytes).hexdigest()
    # The next request notices the swap (stored hash/stat are epoch 1's).
    monkeypatch.undo()
    body = pair.replica.get("/v1/health").json()
    assert body["epoch"] == 2 and body["state"] == "current"


def test_same_corrupt_bytes_decrypted_once_new_bytes_tried(tmp_path, monkeypatch):
    clock = _FakeClock()
    pair = _make_pair(tmp_path, clock=clock)
    calls = {"n": 0}
    real_decrypt = Keystore._decrypt

    def counting(data, master):
        calls["n"] += 1
        return real_decrypt(data, master)

    monkeypatch.setattr(Keystore, "_decrypt", staticmethod(counting))
    pair.state.write_bytes(b"corrupt-bytes-one!")
    assert pair.replica.get("/v1/health").json()["state"] == "stale"
    assert calls["n"] == 1
    assert pair.replica.get("/v1/health").json()["state"] == "stale"
    assert pair.replica.get("/v1/health").json()["state"] == "stale"
    assert calls["n"] == 1  # same bad bytes: memoized by content hash

    # New bad bytes with the *same* stat tuple (same size/inode, mtime
    # restored): tried after the check interval, by content hash.
    before = pair.state.stat()
    pair.state.write_bytes(b"corrupt-bytes-two!")
    os.utime(pair.state, ns=(before.st_atime_ns, before.st_mtime_ns))
    clock.advance(1.01)
    assert pair.replica.get("/v1/health").json()["state"] == "stale"
    assert calls["n"] == 2


def test_stale_error_has_no_filesystem_path(tmp_path, monkeypatch):
    pair = _make_pair(tmp_path)
    rotate(pair.primary)
    with monkeypatch.context() as m:
        _deny_state_open(m, pair.state)
        body = pair.replica.get("/v1/health").json()
    assert body["state"] == "stale"
    assert str(pair.state) not in body["error"]
    assert str(tmp_path) not in body["error"]


def test_enable_replica_after_create_app_still_refreshes(tmp_path):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    primary_ks = Keystore.create(state, master)
    primary = TestClient(
        create_app(primary_ks, api_token=API_TOKEN, admin_token=ADMIN_TOKEN, argon_params=TEST_ONLY),
        raise_server_exceptions=False,
    )
    replica_ks = Keystore.load(state, master)
    app = create_app(
        replica_ks, api_token=API_TOKEN, admin_token=ADMIN_TOKEN, argon_params=TEST_ONLY, replica=False
    )
    replica = TestClient(app, raise_server_exceptions=False)
    assert replica.get("/v1/health").json()["role"] == "primary"

    replica_ks.enable_replica()  # enabled after app creation
    rotate(primary)
    body = replica.get("/v1/health").json()
    assert body["role"] == "replica" and body["epoch"] == 1 and body["state"] == "current"
    assert replica.post("/v1/rotate", json={}, headers=ADMIN_HEADERS).status_code == 409


def test_cli_replica_check_seconds_minimum(tmp_path, monkeypatch):
    master = generate_master_key()
    state = tmp_path / "state.bin"
    Keystore.create(state, master)
    monkeypatch.setenv("ROTAPASS_MASTER_KEY", base64.b64encode(master).decode())
    monkeypatch.setenv("ROTAPASS_API_TOKEN", API_TOKEN)
    monkeypatch.setenv("ROTAPASS_ADMIN_TOKEN", ADMIN_TOKEN)
    captured = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **k: captured.setdefault("app", app))
    # Below the 0.1s minimum: argparse refuses before serving.
    with pytest.raises(SystemExit):
        cli_main(["serve", "--replica", "--replica-check-seconds", "0.05", "--state", str(state)])
    assert cli_main(["serve", "--replica", "--replica-check-seconds", "0.5", "--state", str(state)]) == 0
    assert "app" in captured


def test_request_waits_for_a_reload_in_progress(tmp_path):
    # Another request is mid-reload (holding the reload lock) when the
    # primary retires: a request now must wait and see the new floor,
    # never answer "current" with the old one.
    clock = _FakeClock()
    pair = _make_pair(tmp_path, clock=clock)
    rotate(pair.primary)
    assert pair.replica.get("/v1/health").json()["epoch"] == 1
    pair.replica_ks._replica_lock.acquire()
    pair.primary_ks.retire(1)
    clock.advance(5)
    release = threading.Timer(0.3, pair.replica_ks._replica_lock.release)
    release.start()
    body = pair.replica.get("/v1/health").json()
    release.join()
    assert body["min_creation_epoch"] == 1
    assert body["state"] == "current"


def test_first_refresh_after_enable_always_hashes(tmp_path, monkeypatch):
    from rotapass.service import keystore as keystore_module

    master = generate_master_key()
    state = tmp_path / "state.bin"
    Keystore.create(state, master)
    ks = Keystore.load(state, master)
    reads = {"n": 0}
    real_read = keystore_module._read_state_bytes

    def counting(path):
        reads["n"] += 1
        return real_read(path)

    monkeypatch.setattr(keystore_module, "_read_state_bytes", counting)
    ks.enable_replica(check_seconds=3600)
    ks.refresh_from_disk()
    assert reads["n"] == 1


def test_create_does_not_pair_a_replaced_file_with_its_snapshot(tmp_path, monkeypatch):
    # The file is replaced (by a valid epoch-1 state) while create() is
    # finishing; the replica must end up on what is on disk, not report
    # epoch 0 as current forever.
    master = generate_master_key()
    other = tmp_path / "other.bin"
    other_ks = Keystore.create(other, master)
    other_ks.rotate()
    state = tmp_path / "state.bin"
    real_append = Keystore._append_planned

    def swap_then_append(self, lines):
        real_append(self, lines)
        if self._path == state:
            state.write_bytes(other.read_bytes())

    monkeypatch.setattr(Keystore, "_append_planned", swap_then_append)
    ks = Keystore.create(state, master)
    monkeypatch.setattr(Keystore, "_append_planned", real_append)
    ks.enable_replica(check_seconds=3600)
    ks.refresh_from_disk()
    assert ks.epoch == 1


def test_corrupt_bytes_touched_are_not_decrypted_again(tmp_path, monkeypatch):
    pair = _make_pair(tmp_path)
    calls = {"n": 0}
    real_decrypt = Keystore._decrypt

    def counting(data, master):
        calls["n"] += 1
        return real_decrypt(data, master)

    monkeypatch.setattr(Keystore, "_decrypt", staticmethod(counting))
    pair.state.write_bytes(b"corrupt-bytes-one!")
    assert pair.replica.get("/v1/health").json()["state"] == "stale"
    st = pair.state.stat()
    os.utime(pair.state, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))  # stat moves, bytes same
    assert pair.replica.get("/v1/health").json()["state"] == "stale"
    assert calls["n"] == 1


def test_request_during_a_periodic_reload_waits_for_it(tmp_path, monkeypatch):
    # Same-stat retire picked up by a periodic reload: a request arriving
    # while that reload is still decrypting must wait, not answer "current"
    # with the old floor.
    from rotapass.service import keystore as keystore_module

    clock = _FakeClock()
    pair = _make_pair(tmp_path, clock=clock)
    rotate(pair.primary)
    assert pair.replica.get("/v1/health").json()["epoch"] == 1
    frozen = keystore_module._state_fingerprint(pair.state)
    monkeypatch.setattr(keystore_module, "_state_fingerprint", lambda path: frozen)
    pair.primary_ks.retire(1)
    clock.advance(5)
    entered, release = threading.Event(), threading.Event()
    real_load = Keystore.load_bytes

    def slow_load(path, master, data):
        entered.set()
        release.wait(5)
        return real_load(path, master, data)

    monkeypatch.setattr(Keystore, "load_bytes", staticmethod(slow_load))
    reloader = threading.Thread(target=pair.replica_ks.refresh_from_disk)
    reloader.start()
    assert entered.wait(5)
    threading.Timer(0.3, release.set).start()
    body = pair.replica.get("/v1/health").json()
    reloader.join(5)
    assert body["min_creation_epoch"] == 1
    assert body["state"] == "current"
