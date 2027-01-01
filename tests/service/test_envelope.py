"""Tests for rotapass.service.envelope (the `rpv2.` record string format)."""

from __future__ import annotations

import base64
import struct

import pytest

from rotapass.crypto.hashing import TEST_ONLY, Argon2Params
from rotapass.service.envelope import (
    apply_tokens_to_envelope,
    decode_envelope,
    encode_envelope,
)

from ..conftest import register, rotate, verify

SALT = bytes(range(16))
RECORD = b"\x02" + b"\x00" * 8 + b"record-body"


def _raw_envelope(**over):
    fields = dict(fmt=2, epoch=0, m=64, t=1, p=1, salt=SALT, record=RECORD)
    fields.update(over)
    return (
        struct.pack(
            ">BQIHB16s", fields["fmt"], fields["epoch"], fields["m"], fields["t"], fields["p"], fields["salt"]
        )
        + fields["record"]
    )


def _to_env_string(raw: bytes) -> str:
    return "rpv2." + base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def test_envelope_round_trip():
    text = encode_envelope(7, TEST_ONLY, SALT, RECORD)
    assert text.startswith("rpv2.") and "=" not in text
    env = decode_envelope(text)
    assert env.epoch == 7
    assert env.params == TEST_ONLY
    assert env.salt == SALT
    assert env.record == RECORD


@pytest.mark.parametrize(
    "raw",
    [
        _raw_envelope(fmt=1),  # the v1 envelope format is rejected
        _raw_envelope(fmt=3),
        _raw_envelope(fmt=0),
        _raw_envelope(m=0),
        _raw_envelope(m=1),
        _raw_envelope(m=262_145),
        _raw_envelope(m=131_072, t=3),  # m*t over the work cap
        _raw_envelope(m=4_000_000_000),
        _raw_envelope(t=0),
        _raw_envelope(t=21),
        _raw_envelope(p=0),
        _raw_envelope(p=17),
        _raw_envelope()[:20],
        _raw_envelope()[:32],  # header only, no record
    ],
)
def test_envelope_decode_rejects_bad_fields(raw):
    with pytest.raises(ValueError):
        decode_envelope(_to_env_string(raw))


@pytest.mark.parametrize(
    "text",
    [
        "",
        "rpv2.",
        "rpv2.!!!",
        "rpv2.AQID",  # too short
        "rpv1." + _to_env_string(_raw_envelope())[5:],  # v1 prefix rejected
        "v1." + _to_env_string(_raw_envelope())[5:],
        _to_env_string(_raw_envelope()) + "=",  # padding not allowed
        _to_env_string(_raw_envelope()) + " ",  # whitespace
        _to_env_string(_raw_envelope())[:-1] + "!",  # bad char
    ],
)
def test_envelope_decode_rejects_malformed_strings(text):
    with pytest.raises(ValueError):
        decode_envelope(text)


def test_envelope_tampered_fields_fail_verify(svc):
    env_str = register(svc.client)
    env = decode_envelope(env_str)
    rec = bytearray(env.record)
    rec[-1] ^= 1
    mutations = [
        encode_envelope(env.epoch + 1, env.params, env.salt, env.record),
        encode_envelope(env.epoch, Argon2Params(1, 128, 1), env.salt, env.record),
        encode_envelope(env.epoch, Argon2Params(2, 64, 1), env.salt, env.record),
        encode_envelope(env.epoch, Argon2Params(1, 64, 2), env.salt, env.record),
        encode_envelope(env.epoch, env.params, bytes([env.salt[0] ^ 1]) + env.salt[1:], env.record),
        encode_envelope(env.epoch, env.params, env.salt, bytes(rec)),
        env_str[:-4] + ("A" if env_str[-4] != "A" else "B") + env_str[-3:],
    ]
    bad_fmt = _raw_envelope(fmt=9, m=64, t=1, p=1, record=env.record)
    mutations.append(_to_env_string(bad_fmt))
    for mutated in mutations:
        r = verify(svc.client, "alice", "correct horse battery staple", mutated)
        assert r.status_code == 200, r.text
        assert r.json() == {"ok": False}


def test_apply_helper_uses_only_public_tokens(svc):
    record = register(svc.client)
    rotate(svc.client)
    epoch, tokens = svc.ks.public_snapshot()
    moved = apply_tokens_to_envelope(record, tokens, epoch)
    assert decode_envelope(moved).epoch == 1
    assert apply_tokens_to_envelope("garbage", tokens, epoch) == "garbage"
    assert verify(svc.client, "alice", "correct horse battery staple", moved).json()["ok"]


@pytest.mark.parametrize("m,p", [(8, 8), (15, 2), (31, 4), (63, 8)])
def test_envelope_params_below_argon2_lane_minimum_fail_closed(svc, m, p):
    # Argon2 needs >= 8 KiB per lane; such an envelope must give ok:false, not 500.
    text = _to_env_string(_raw_envelope(m=m, t=1, p=p))
    with pytest.raises(ValueError):
        decode_envelope(text)
    r = verify(svc.client, "alice", "pw", text)
    assert r.status_code == 200 and r.json() == {"ok": False}


@pytest.mark.parametrize("bad", [(1, 64.0, 1), (1.0, 64, 1), (1, 64, True), ("1", 64, 1)])
def test_params_acceptable_requires_ints(bad):
    from rotapass.crypto.hashing import Argon2Params
    from rotapass.service.envelope import params_acceptable

    t, m, p = bad
    assert params_acceptable(Argon2Params(time_cost=t, memory_kib=m, parallelism=p)) is False


def test_params_acceptable_rejects_non_params():
    from rotapass.service.envelope import params_acceptable

    assert params_acceptable(None) is False
