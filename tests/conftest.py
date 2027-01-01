"""Shared fixtures and helpers for the rotapass service tests."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from starlette.testclient import TestClient

from rotapass.crypto.hashing import TEST_ONLY
from rotapass.service.app import create_app
from rotapass.service.keystore import Keystore, generate_master_key

API_TOKEN = "api-token-" + "a" * 40
ADMIN_TOKEN = "admin-token-" + "b" * 40
API_HEADERS = {"Authorization": f"Bearer {API_TOKEN}"}
ADMIN_HEADERS = {"Authorization": f"Bearer {ADMIN_TOKEN}"}


def make_service(tmp_path, name="state.bin", master=None, params=TEST_ONLY, **kw):
    master = master or generate_master_key()
    state = tmp_path / name
    ks = Keystore.create(state, master)
    app = create_app(
        ks, api_token=API_TOKEN, admin_token=ADMIN_TOKEN, argon_params=params, **kw
    )
    client = TestClient(app, raise_server_exceptions=False)
    return SimpleNamespace(
        client=client, ks=ks, master=master, state=state, app=app
    )


@pytest.fixture()
def svc(tmp_path):
    return make_service(tmp_path)


def register(client, user="alice", password="correct horse battery staple"):
    r = client.post(
        "/v1/register",
        json={"user": user, "password": password},
        headers=API_HEADERS,
    )
    assert r.status_code == 200, r.text
    return r.json()["record"]


def verify(client, user, password, record):
    return client.post(
        "/v1/verify",
        json={"user": user, "password": password, "record": record},
        headers=API_HEADERS,
    )


def rotate(client):
    r = client.post("/v1/rotate", json={}, headers=ADMIN_HEADERS)
    assert r.status_code == 200, r.text
    return r.json()


def retire(client, before_epoch):
    return client.post(
        "/v1/retire", json={"before_epoch": before_epoch}, headers=ADMIN_HEADERS
    )


def rekey(client, records):
    r = client.post("/v1/rekey", json={"records": records}, headers=API_HEADERS)
    assert r.status_code == 200, r.text
    return r.json()
