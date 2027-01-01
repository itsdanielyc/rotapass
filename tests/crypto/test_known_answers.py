"""Known-answer tests: fixed randomness in, fixed bytes out.

os.urandom is replaced by a seeded stream, so keys, tokens, records,
apply results, verify answers and rekey results are fully determined.
Their SHA-256 fingerprints were recorded from the original convolution
implementation. Any change to an output byte, including a change that is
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
    "tokens": "4846e59a29e47ec8812aa2de69f712e57e248378a494bb63bbab687a794bc864",
    "records": "4331073e22fa836486f88ecbaf2bb766a76b1384d1aed45997112a302a05dbb3",
    "apply": "ae75c9bd0470accd3736364ca066913c2121d588695226d8d5a02ba6a004fdc5",
    "verify": "ac330696935a06349538c667f594379a95c374970f16cda32119b619355de8c9",
    "rekey": "eee3bd17c474a129bb4773f0eca172b3862a5b2b114b4974e6c670b8d0da8ded",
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
