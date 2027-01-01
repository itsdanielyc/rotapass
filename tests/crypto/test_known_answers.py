"""Known-answer tests: fixed randomness in, fixed bytes out.

os.urandom is replaced by a seeded stream, so keys, tokens, records,
apply results, verify answers and rekey results are fully determined.
Their SHA-256 fingerprints for the version-2 (compressed-record)
format were generated from this implementation (whose fast paths are
cross-checked against the slow reference in test_mrcv_identity.py).
Any change to an output byte, including a change that is
self-consistent (protect, apply and verify all wrong in the same way),
fails here. A deliberate format change must update these values.
"""

from __future__ import annotations

import hashlib
import random

import pytest

import rotapass.crypto.mrcv as mrcv

EXPECTED = {
    "keys": "f01a57a2f6ce9e17d5ccaad3e14f3cfc364081bf78d36fd9805d3f87c0220e82",
    "tokens": "0d46461766cca7e7201ab489f08cbb0c8105cb216e4cd0982bd2bdab0a7b0b37",
    "records": "03fffbb065070a6fc4af7680ecffc28adb2f5f0a45d29eb4d88cb6db8f7657bc",
    "apply": "70ee92fb9da1b56b3f2358ca2c8054704868c30e1d17def628955fe3285976aa",
    "verify": "ac330696935a06349538c667f594379a95c374970f16cda32119b619355de8c9",
    "rekey": "b3231c728eabffe4f9032a1743a4f6b25163726fcdfae09e0956e6e1cc6953dd",
}


@pytest.fixture
def seeded_urandom(monkeypatch):
    rng = random.Random(20270101)
    monkeypatch.setattr(mrcv.os, "urandom", lambda n: bytes(rng.getrandbits(8) for _ in range(n)))


def _fingerprints() -> dict[str, str]:
    h = {k: hashlib.sha256() for k in EXPECTED}
    scheme = mrcv.ModuleRCV()
    keys = [scheme.keygen() for _ in range(6)]
    last = keys[-1]
    for k in keys:
        h["keys"].update(k.s)
    for t in last.issued_tokens:
        h["tokens"].update(t)
    users = [(f"user{i}".encode(), hashlib.sha256(b"x%d" % i).digest()) for i in range(4)]
    for created, key in enumerate(keys):
        for uid, x in users:
            record = scheme.protect(key, uid, x)
            h["records"].update(record)
            current = record
            for epoch in range(created, last.epoch):
                current = scheme.apply(last.issued_tokens[epoch], current)
                h["apply"].update(current)
            h["verify"].update(
                bytes(
                    [
                        scheme.verify(last, uid, x, current),
                        scheme.verify(last, uid, b"\0" * 32, current),
                        scheme.verify(last, b"other", x, current),
                    ]
                )
            )
            h["rekey"].update(scheme.rekey(last, current) or b"none")
            tampered = bytearray(current)
            tampered[-1] ^= 1
            h["rekey"].update(scheme.rekey(last, bytes(tampered)) or b"none")
            h["verify"].update(bytes([scheme.verify(last, uid, x, bytes(tampered))]))
    return {k: v.hexdigest() for k, v in h.items()}


def test_known_answers(seeded_urandom):
    assert _fingerprints() == EXPECTED
