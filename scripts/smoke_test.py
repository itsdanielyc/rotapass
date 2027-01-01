"""End-to-end check against a running rotapass service, using only the standard library.

    ROTAPASS_API_TOKEN=... ROTAPASS_ADMIN_TOKEN=... python scripts/smoke_test.py http://127.0.0.1:8000

Registers a user, logs in, rotates the key, logs in again (the record must be
refreshed), and checks that a wrong password is refused. Exits non-zero on the
first failure. It rotates the key, so point it only at a throwaway instance.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request


def call(base: str, path: str, token: str | None = None, body: dict | None = None) -> dict:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, method="GET" if body is None else "POST")
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read())


def wait_ready(base: str, seconds: float = 60) -> dict:
    deadline = time.monotonic() + seconds
    while True:
        try:
            return call(base, "/v1/health")
        except (urllib.error.URLError, ConnectionError, OSError):
            if time.monotonic() > deadline:
                raise
            time.sleep(1)


def check(cond: bool, what: str) -> None:
    if not cond:
        sys.exit(f"FAIL: {what}")
    print(f"ok: {what}")


def main() -> None:
    base = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://127.0.0.1:8000"
    api = os.environ["ROTAPASS_API_TOKEN"]
    admin = os.environ["ROTAPASS_ADMIN_TOKEN"]

    health = wait_ready(base)
    check(health.get("status") == "ok", "health")
    epoch = health["epoch"]

    record = call(base, "/v1/register", api, {"user": "smoke-user", "password": "pw-1"})["record"]
    check(record.startswith("rpv1."), "register returns a record")
    check(
        call(base, "/v1/verify", api, {"user": "smoke-user", "password": "pw-1", "record": record})
        == {"ok": True},
        "correct password accepted",
    )
    check(
        call(base, "/v1/verify", api, {"user": "smoke-user", "password": "nope", "record": record})
        == {"ok": False},
        "wrong password refused",
    )

    call(base, "/v1/rotate", admin, {})
    check(call(base, "/v1/health")["epoch"] == epoch + 1, "rotate advances the epoch")
    after = call(base, "/v1/verify", api, {"user": "smoke-user", "password": "pw-1", "record": record})
    check(after.get("ok") is True and "record" in after, "old record still logs in and is refreshed")
    check(
        call(base, "/v1/verify", api, {"user": "smoke-user", "password": "pw-1", "record": after["record"]})
        == {"ok": True},
        "refreshed record logs in",
    )


if __name__ == "__main__":
    main()
