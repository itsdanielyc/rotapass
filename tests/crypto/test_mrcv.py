"""Tests for rotapass.crypto.mrcv.ModuleRCV (Module-LWE RCV)."""

from __future__ import annotations

import hashlib
import os

import numpy as np
import pytest

import rotapass.crypto.mrcv as mrcv
from rotapass.crypto.mrcv import (
    _BASE,
    _K,
    _L,
    _Q,
    _T_A,
    _T_B,
    ModuleRCV,
    MRCVKey,
    _alpha_array,
    _cbd_from_seed,
    _centred,
    _compress,
    _decompress,
    _derive_previous_secret,
    _error_poly,
    _history_ok,
    _inner,
    _pack_bits,
    _parse_record,
    _parse_token,
    _uniform_mod_q,
    _unpack_bits,
)

_HEADER_LEN = 9  # version byte || creation epoch (8 bytes BE)


def _x() -> bytes:
    return os.urandom(32)


def _creation_epoch(record: bytes) -> int:
    return int.from_bytes(record[1:9], "big")


def _rotate_one(scheme, old_key, new_key, record: bytes) -> bytes:
    token = scheme.tokens(old_key, new_key, [scheme.header(record)])[0]
    return scheme.apply(token, record)


def _expected_message(uid: bytes, x: bytes) -> bytes:
    return hashlib.sha256(len(uid).to_bytes(8, "big") + uid + x).digest()


def _pack3(arr: np.ndarray) -> bytes:
    """Independent 3-byte little-endian packing (for token searches)."""
    v = (np.asarray(arr, dtype=np.int64).reshape(-1) % _Q).astype(np.int64)
    out = np.empty((v.size, 3), dtype=np.uint8)
    out[:, 0] = v & 0xFF
    out[:, 1] = (v >> 8) & 0xFF
    out[:, 2] = (v >> 16) & 0xFF
    return out.tobytes()


def test_decrypts_correctly_after_30_rotations():
    """Key-switch algebra: b' - <a', s_new> must still round to m after
    every rotation (a wrong sign, digit split or alpha/beta pairing
    breaks this immediately, long before the noise margin matters)."""
    scheme = ModuleRCV()
    keys = [scheme.keygen()]
    x = _x()
    record = scheme.protect(keys[0], b"alice", x)
    expected = _expected_message(b"alice", x)
    assert scheme.decrypt_bits(keys[0], record) == expected
    for _ in range(30):
        keys.append(scheme.keygen())
        record = _rotate_one(scheme, keys[-2], keys[-1], record)
        assert scheme.decrypt_bits(keys[-1], record) == expected
    assert scheme.verify(keys[-1], b"alice", x, record)  # epoch 30


def test_backward_derivation_recovers_every_old_secret():
    """New key + tokens give old keys, exactly, all the way down."""
    scheme = ModuleRCV()
    keys = [scheme.keygen() for _ in range(6)]  # epochs 0..5
    snapshots = [k.secret.copy() for k in keys]
    current = keys[5].secret
    for epoch in range(5, 0, -1):
        current = _derive_previous_secret(current, keys[5].issued_tokens[epoch - 1])
        assert np.array_equal(current, snapshots[epoch - 1])
    # Sanity: successive epoch secrets really are different keys.
    assert not np.array_equal(snapshots[0], snapshots[5])


def test_token_has_no_key_difference_and_old_key_cannot_go_forward():
    scheme = ModuleRCV()
    k0, k1 = scheme.keygen(), scheme.keygen()
    x = _x()
    token = scheme.tokens(k0, k1, [b""])[0]
    diff = (k1.secret - k0.secret) % _Q
    # The additive difference (either sign) is not in the token: unlike
    # LWEUE's ds, nothing here computes s_new from s_old.
    assert _pack3(diff) not in token
    assert _pack3((-diff) % _Q) not in token
    # Even using the token honestly, guessing s_new = s_old fails: the
    # record switched with this token verifies under k1, not under a
    # fabricated epoch-1 key holding s_old, and does not decrypt there.
    record0 = scheme.protect(k0, b"alice", x)
    switched = scheme.apply(token, record0)
    assert scheme.verify(k1, b"alice", x, switched)
    guessed = MRCVKey(epoch=1, s=k0.s, issued_tokens=(token,))
    assert not scheme.verify(guessed, b"alice", x, switched)
    assert scheme.decrypt_bits(guessed, switched) != _expected_message(b"alice", x)
    # Treating s_old as if it were s_new does not recover s_old from the
    # token: the backward step is out of CBD range and raises.
    with pytest.raises(ValueError):
        _derive_previous_secret(k0.secret, token)


def test_skipped_double_foreign_and_reverse_tokens_rejected():
    scheme = ModuleRCV()
    keys = [scheme.keygen() for _ in range(4)]  # epochs 0..3
    x = _x()
    record0 = scheme.protect(keys[0], b"alice", x)
    t01 = scheme.tokens(keys[0], keys[1], [b""])[0]
    t12 = scheme.tokens(keys[1], keys[2], [b""])[0]
    t23 = scheme.tokens(keys[2], keys[3], [b""])[0]
    other = ModuleRCV()
    o0, o1 = other.keygen(), other.keygen()
    foreign = other.tokens(o0, o1, [b""])[0]

    def apply_all(tokens, start=record0):
        rec = start
        for tok in tokens:
            rec = scheme.apply(tok, rec)
        return rec

    honest = apply_all([t01, t12, t23])
    assert scheme.verify(keys[3], b"alice", x, honest)
    for name, bad in [
        ("skipped", apply_all([t12, t23])),
        ("applied twice", apply_all([t01, t01, t12, t23])),
        ("foreign chain", apply_all([foreign, t12, t23])),
        ("reverse order", apply_all([t23, t12, t01])),
    ]:
        assert bad != honest, name
        assert not scheme.verify(keys[3], b"alice", x, bad), name


def test_tokens_reject_nonconsecutive_and_mixed_chains():
    scheme = ModuleRCV()
    k0, k1, k2 = scheme.keygen(), scheme.keygen(), scheme.keygen()
    assert scheme.tokens(k0, k1, [b""])[0] == k1.issued_tokens[0]
    with pytest.raises(ValueError):
        scheme.tokens(k0, k2, [b""])  # skips an epoch
    with pytest.raises(ValueError):
        scheme.tokens(k1, k0, [b""])  # backwards
    with pytest.raises(ValueError):
        scheme.tokens(k1, k1, [b""])  # same epoch
    other = ModuleRCV()
    other.keygen()
    o1 = other.keygen()
    with pytest.raises(ValueError):
        scheme.tokens(k0, o1, [b""])  # token does not link these secrets


def test_refresh_resets_creation_epoch():
    scheme = ModuleRCV()
    keys = [scheme.keygen() for _ in range(3)]  # epochs 0..2
    x = _x()
    record = scheme.protect(keys[0], b"alice", x)
    record = _rotate_one(scheme, keys[0], keys[1], record)
    record = _rotate_one(scheme, keys[1], keys[2], record)
    refreshed = scheme.refresh(keys[2], b"alice", x, record)
    assert refreshed is not None
    assert _creation_epoch(refreshed) == 2
    assert refreshed == scheme.protect(keys[2], b"alice", x)
    assert scheme.verify(keys[2], b"alice", x, refreshed)
    assert scheme.refresh(keys[2], b"alice", _x(), record) is None


def test_verify_malformed_inputs_never_raise():
    scheme = ModuleRCV()
    key = scheme.keygen()
    x = _x()
    record = scheme.protect(key, b"alice", x)
    assert scheme.verify(key, b"alice", x, record) is True
    for bad_record in (None, 123, {}, "str", b"", object(), record[:-1], record + b"\x00"):
        assert scheme.verify(key, b"alice", x, bad_record) is False
    bad_version = bytearray(record)
    bad_version[0] ^= 1
    assert scheme.verify(key, b"alice", x, bytes(bad_version)) is False
    forged_epoch = bytearray(record)
    forged_epoch[1:9] = (99).to_bytes(8, "big")
    assert scheme.verify(key, b"alice", x, bytes(forged_epoch)) is False
    for bad_uid in (None, 123):
        assert scheme.verify(key, bad_uid, x, record) is False
    for bad_x in (None, 123, b"short", x + b"\x00"):
        assert scheme.verify(key, b"alice", bad_x, record) is False
    assert scheme.verify(None, b"alice", x, record) is False
    assert scheme.verify("nope", b"alice", x, record) is False
    broken = MRCVKey(epoch=-1, s=b"", issued_tokens=())
    assert scheme.verify(broken, b"alice", x, record) is False
    wrong_len = MRCVKey(epoch=0, s=b"\x00" * 10, issued_tokens=())
    assert scheme.verify(wrong_len, b"alice", x, record) is False


def test_shake_uniform_sampling_range_and_determinism():
    vals = _uniform_mod_q(b"rotapass-test-uniform", 20000)
    assert int(vals.min()) >= 0
    assert int(vals.max()) < _Q  # fails if rejection sampling is dropped
    assert np.array_equal(vals, _uniform_mod_q(b"rotapass-test-uniform", 20000))
    assert not np.array_equal(vals[:100], _uniform_mod_q(b"rotapass-test-other", 20000)[:100])
    assert len(set(vals.tolist())) >= 19500  # genuinely spread over [0, q)


def test_shake_cbd_sampling_range_and_distribution():
    vals = _cbd_from_seed(b"rotapass-test-cbd", 20000)
    assert set(vals.tolist()) <= {-2, -1, 0, 1, 2}
    assert int(vals.max()) <= 2 and int(vals.min()) >= -2
    assert np.array_equal(vals, _cbd_from_seed(b"rotapass-test-cbd", 20000))
    # CBD(2) shape: P(0) = 6/16, P(+/-2) = 1/16 each. A flat draw on
    # [-2, 2] (20% zeros) or a wider error would fail these bounds.
    zeros = int((vals == 0).sum())
    assert 6500 <= zeros <= 8500
    assert 500 <= int((vals == 2).sum()) <= 2000
    assert 500 <= int((vals == -2).sum()) <= 2000
    assert abs(float(vals.mean())) < 0.05


def test_uniform_sampler_is_rejection_not_modulo_biased():
    # 23-bit draws cover [0, 2^23) and 2^23 = q + 8191, so a "% q"
    # sampler would put double weight on values below 8191 (two draw
    # values map there): expected fraction 2*8191/2^23, about twice the
    # honest 8191/q.  With 200k samples the honest count is about 195
    # (sd about 14); the bounds below are decisive either way.
    vals = _uniform_mod_q(b"rotapass-test-uniform-bias", 200_000)
    below = int((vals < 8191).sum())
    assert 140 <= below <= 270, below


def test_token_errors_are_secret_cbd_and_not_derivable_from_sigma():
    # The one-way property rests on the token errors being secret CBD
    # values: dropping them (all-zero residuals) or seeding them from
    # the public sigma would let anyone with s_old solve for s_new.
    scheme = ModuleRCV()
    k0, k1 = scheme.keygen(), scheme.keygen()
    token = scheme.tokens(k0, k1, [b""])[0]
    parsed = _parse_token(token)
    assert parsed is not None
    _epoch, sigma, betas = parsed
    residuals = []
    sigma_derived = []
    for i in range(_K):
        for j in range(_L):
            alpha = _alpha_array(sigma, i, j)
            residual = _centred((betas[i, j] - _inner(alpha, k1.secret) - ((_BASE**j) * k0.secret[i])) % _Q)
            residuals.append(residual)
            sigma_derived.append(_error_poly(sigma, i, j))
    residuals_arr = np.stack(residuals)
    sigma_arr = np.stack(sigma_derived)
    assert int(np.abs(residuals_arr).max()) <= 2  # CBD(2) range
    assert bool(np.any(residuals_arr != 0))  # error term really present
    # Not the error you would get by seeding the CBD sampler with sigma.
    assert int((residuals_arr != sigma_arr).sum()) > residuals_arr.size // 2


def test_parse_rejects_noncanonical_coefficients():
    scheme = ModuleRCV()
    k0, k1 = scheme.keygen(), scheme.keygen()
    token = scheme.tokens(k0, k1, [b""])[0]
    x = _x()
    record = scheme.protect(k0, b"alice", x)
    # Token betas are still 3-byte canonical values: a beta == q is rejected.
    q_bytes = _Q.to_bytes(3, "little")
    bad_token = bytearray(token)
    bad_token[41:44] = q_bytes  # first beta coefficient == q
    assert _parse_token(bytes(bad_token)) is None
    with pytest.raises(ValueError):
        scheme.apply(bytes(bad_token), record)
    # Honest encodings still parse, at version 2.
    assert record[0] == 2 and token[0] == 2
    assert _parse_record(record) is not None
    assert _parse_token(token) is not None
    # Version-1 records/tokens are rejected as unparsable, like garbage.
    v1_record = bytearray(record)
    v1_record[0] = 1
    assert _parse_record(bytes(v1_record)) is None
    assert not scheme.verify(k0, b"alice", x, bytes(v1_record))
    with pytest.raises(ValueError):
        scheme.apply(token, bytes(v1_record))
    v1_token = bytearray(token)
    v1_token[0] = 1
    assert _parse_token(bytes(v1_token)) is None
    with pytest.raises(ValueError):
        scheme.apply(bytes(v1_token), record)


def test_compression_round_trip_bounds_and_bit_packing():
    rng = np.random.default_rng(20270101)
    for t in (4, 7, 10, 11, 12, 14):
        vals = rng.integers(0, _Q, size=100_000).astype(np.int64)
        packed_vals = _compress(vals, t)
        assert int(packed_vals.min()) >= 0 and int(packed_vals.max()) < (1 << t)
        # Kyber compression error is at most q / 2^(t+1) (plus < 1).
        restored = _decompress(packed_vals, t)
        err = restored.astype(np.int64) - vals
        err = np.where(err > _Q // 2, err - _Q, np.where(err < -(_Q // 2), err + _Q, err))
        assert int(np.abs(err).max()) <= _Q // (1 << (t + 1)) + 1
        # Compress is idempotent on decompressed values, for every y.
        every_y = np.arange(1 << t, dtype=np.int64)
        assert np.array_equal(_compress(_decompress(every_y, t), t), every_y)
    # Bit packing round-trips, including counts whose total bit length
    # is not a multiple of 8 (so the final byte has padding bits).
    for t, count in ((11, 1280), (7, 256), (11, 3), (7, 5), (4, 1), (12, 7)):
        vals = rng.integers(0, 1 << t, size=count).astype(np.int64)
        data = _pack_bits(vals, t)
        assert len(data) == (count * t + 7) // 8
        assert np.array_equal(_unpack_bits(data, count, t), vals)


def test_canonical_encoding_rejection():
    # Nonzero padding bits, and wrong lengths, are rejected.  (The
    # record's own sections have no padding bits -- 1280*11 and 256*7
    # are multiples of 8 -- so this is exercised on the packing helper
    # with counts that do pad, which is the same strict code path.)
    vals = np.array([1, 2, 3], dtype=np.int64)  # 3 * 11 = 33 bits in 5 bytes
    data = bytearray(_pack_bits(vals, 11))
    assert _unpack_bits(bytes(data), 3, 11) is not None
    data[-1] |= 1  # lowest bit of the final byte is a padding bit
    assert _unpack_bits(bytes(data), 3, 11) is None
    packed = _pack_bits(vals, 11)
    assert _unpack_bits(packed[:-1], 3, 11) is None
    assert _unpack_bits(packed + b"\x00", 3, 11) is None
    # Every byte string of the right length decodes to values < 2^t.
    raw = b"\xab" * 1760
    decoded = _unpack_bits(raw, 1280, 11)
    assert decoded is not None and int(decoded.max()) < (1 << 11)


def test_backward_derivation_with_version2_token():
    scheme = ModuleRCV()
    k0, k1, k2 = scheme.keygen(), scheme.keygen(), scheme.keygen()
    token = scheme.tokens(k1, k2, [b""])[0]
    assert token[0] == 2
    assert np.array_equal(_derive_previous_secret(k2.secret, token), k1.secret)
    assert np.array_equal(
        _derive_previous_secret(_derive_previous_secret(k2.secret, token), k1.issued_tokens[0]),
        k0.secret,
    )
    v1_token = bytearray(token)
    v1_token[0] = 1
    with pytest.raises(ValueError):
        _derive_previous_secret(k2.secret, bytes(v1_token))


def test_rekey_succeeds_up_to_documented_age_limit():
    # The documented limit is 16 applies since creation/last rekey
    # (see docs/keyholder.md); rekey -- which decrypts -- must succeed
    # at every age up to and including it, with real rotations.
    scheme = ModuleRCV()
    keys = [scheme.keygen()]
    x = _x()
    record = scheme.protect(keys[0], b"alice", x)
    expected = _expected_message(b"alice", x)
    for age in range(1, 17):
        keys.append(scheme.keygen())
        record = _rotate_one(scheme, keys[-2], keys[-1], record)
        assert scheme.decrypt_bits(keys[-1], record) == expected, age
        rekeyed = scheme.rekey(keys[-1], record)
        assert rekeyed is not None, age
        assert _creation_epoch(rekeyed) == age
        assert scheme.verify(keys[-1], b"alice", x, rekeyed), age


def test_tampered_compressed_records_fail_verify_and_rekey():
    scheme = ModuleRCV()
    keys = [scheme.keygen() for _ in range(3)]
    x = _x()
    record = scheme.protect(keys[0], b"alice", x)
    record = _rotate_one(scheme, keys[0], keys[1], record)
    record = _rotate_one(scheme, keys[1], keys[2], record)
    assert len(record) == 9 + 160 * _T_A + 32 * _T_B
    assert scheme.verify(keys[2], b"alice", x, record)
    # Header epoch, first/middle a byte, and b-section bytes.
    for pos in (1, 9, 1000, 9 + 160 * _T_A, len(record) - 1):
        for flip in (1, 0xFF):
            bad = bytearray(record)
            bad[pos] ^= flip
            assert not scheme.verify(keys[2], b"alice", x, bytes(bad)), (pos, flip)
            assert scheme.rekey(keys[2], bytes(bad)) is None, (pos, flip)
    # A tampered compressed record still applies as some (wrong)
    # public record, but the result does not verify under the new key.
    scheme4 = ModuleRCV()
    keys4 = [scheme4.keygen() for _ in range(3)]
    rec4 = scheme4.protect(keys4[1], b"alice", x)
    bad4 = bytearray(rec4)
    bad4[-1] ^= 1
    honest_moved = scheme4.apply(keys4[2].issued_tokens[1], rec4)
    moved = scheme4.apply(keys4[2].issued_tokens[1], bytes(bad4))
    assert moved != honest_moved
    assert not scheme4.verify(keys4[2], b"alice", x, moved)


def test_history_ok_validates_token_headers_without_unpacking_betas():
    scheme = ModuleRCV()
    k0, k1 = scheme.keygen(), scheme.keygen()
    token = scheme.tokens(k0, k1, [b""])[0]
    # A beta-payload corruption that _parse_token rejects (>= q) still
    # passes the cheap header/length/epoch history check.
    bad_beta = bytearray(token)
    bad_beta[41:44] = _Q.to_bytes(3, "little")
    assert _parse_token(bytes(bad_beta)) is None
    assert _history_ok(MRCVKey(epoch=1, s=k1.s, issued_tokens=(bytes(bad_beta),))) is True
    # Header faults are still rejected.
    bad_epoch = bytearray(token)
    bad_epoch[1:9] = (7).to_bytes(8, "big")
    assert _history_ok(MRCVKey(epoch=1, s=k1.s, issued_tokens=(bytes(bad_epoch),))) is False
    assert _history_ok(MRCVKey(epoch=1, s=k1.s, issued_tokens=(token[:-1],))) is False
    assert _history_ok(MRCVKey(epoch=1, s=k1.s, issued_tokens=(token,))) is True


def test_rekey_recreates_record_at_current_epoch_without_x():
    scheme = ModuleRCV()
    keys = [scheme.keygen() for _ in range(3)]  # epochs 0..2
    x = _x()
    record = scheme.protect(keys[0], b"alice", x)
    brought = _rotate_one(scheme, keys[0], keys[1], record)
    brought = _rotate_one(scheme, keys[1], keys[2], brought)
    rekeyed = scheme.rekey(keys[2], brought)
    assert rekeyed is not None
    assert _creation_epoch(rekeyed) == 2
    assert rekeyed != brought
    assert rekeyed == scheme.protect(keys[2], b"alice", x)  # deterministic at epoch 2
    assert scheme.verify(keys[2], b"alice", x, rekeyed)
    assert not scheme.verify(keys[2], b"alice", _x(), rekeyed)
    # Noise reset: the fresh record decrypts cleanly under the current key.
    assert scheme.decrypt_bits(keys[2], rekeyed) == _expected_message(b"alice", x)
    # Rekeying an already-current record returns the same record.
    assert scheme.rekey(keys[2], rekeyed) == rekeyed


def test_rekey_rejects_modified_malformed_and_stale_records():
    scheme = ModuleRCV()
    keys = [scheme.keygen() for _ in range(3)]
    x = _x()
    record0 = scheme.protect(keys[0], b"alice", x)
    brought = _rotate_one(scheme, keys[0], keys[1], record0)
    brought = _rotate_one(scheme, keys[1], keys[2], brought)
    for pos in (0, 9, 200, len(brought) - 1):
        bad = bytearray(brought)
        bad[pos] ^= 1
        assert scheme.rekey(keys[2], bytes(bad)) is None, pos
    for junk in (None, 123, "str", b"", object(), brought[:-1], brought + b"\x00"):
        assert scheme.rekey(keys[2], junk) is None
    # A record not yet brought forward to the key's epoch is rejected.
    assert scheme.rekey(keys[2], record0) is None
    # Malformed keys never raise either.
    assert scheme.rekey(None, brought) is None
    assert scheme.rekey("nope", brought) is None
    assert scheme.rekey(MRCVKey(epoch=-1, s=b"", issued_tokens=()), brought) is None


def test_old_key_forgery_documented_limit_and_rekeyed_record_creation_epoch():
    scheme = ModuleRCV()
    keys = [scheme.keygen() for _ in range(3)]  # epochs 0..2
    x_honest, x_attacker = _x(), _x()
    # Documented limitation: holder of the epoch-0 secret forges a record
    # for a chosen x, created at epoch 0 and brought forward with the
    # public tokens; it verifies under the newest key.
    forged = scheme.protect(keys[0], b"alice", x_attacker)
    forged = _rotate_one(scheme, keys[0], keys[1], forged)
    forged = _rotate_one(scheme, keys[1], keys[2], forged)
    assert scheme.verify(keys[2], b"alice", x_attacker, forged)
    assert _creation_epoch(forged) == 0
    # Rekeying the honest record moves its creation epoch to the current
    # epoch, which is what retiring older epochs then protects: the
    # forged record above still claims epoch 0, the rekeyed one claims 2.
    honest = scheme.protect(keys[0], b"alice", x_honest)
    honest = _rotate_one(scheme, keys[0], keys[1], honest)
    honest = _rotate_one(scheme, keys[1], keys[2], honest)
    rekeyed = scheme.rekey(keys[2], honest)
    assert rekeyed is not None
    assert _creation_epoch(rekeyed) == 2
    assert scheme.verify(keys[2], b"alice", x_honest, rekeyed)
    assert not scheme.verify(keys[2], b"alice", x_attacker, rekeyed)


def test_mrcv_resume_continues_chain():
    scheme = ModuleRCV()
    scheme.keygen()  # epoch 0
    k1 = scheme.keygen()
    resumed = ModuleRCV.resume(k1.epoch, k1.s, k1.issued_tokens)
    k2 = resumed.keygen()
    assert k2.epoch == 2
    assert len(k2.issued_tokens) == 2
    # The new token really links k1 -> k2.
    assert scheme.tokens(k1, k2, [b""]) == [k2.issued_tokens[1]]
    x = b"\x07" * 32
    record = scheme.protect(k1, b"alice", x)
    moved = scheme.apply(k2.issued_tokens[1], record)
    assert scheme.verify(k2, b"alice", x, moved)
    with pytest.raises(ValueError):
        ModuleRCV.resume(2, k1.s, k1.issued_tokens)  # epoch/token mismatch
    with pytest.raises(ValueError):
        ModuleRCV.resume(0, b"short", ())
    with pytest.raises(ValueError):
        ModuleRCV.resume(-1, k1.s, ())


def test_record_format_v2_sizes_and_compression_pinned():
    # The shipped parameters were chosen by scripts/noise_budget.py; a
    # change must be deliberate and re-measured, so pin them here.
    assert (mrcv._T_A, mrcv._T_B) == (11, 7)
    assert mrcv._RECORD_SIZE == 1993
    # Decompress has exactly one tie per width (q/2 = 4190208.5); it
    # rounds half up, and that value compresses back to the same code.
    for t, tie in ((11, 1024), (7, 64)):
        y = np.array([tie], dtype=np.int64)
        assert int(mrcv._decompress(y, t)[0]) == 4190209
        assert int(mrcv._compress(mrcv._decompress(y, t), t)[0]) == tie


def test_noise_budget_failure_estimate_is_two_sided():
    import importlib.util
    import math
    from pathlib import Path

    path = Path(__file__).resolve().parents[2] / "scripts" / "noise_budget.py"
    spec = importlib.util.spec_from_file_location("noise_budget", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    sigma = 191_856.0
    z = (mrcv._Q / 4) / sigma
    expected = math.log2(512 * 0.5 * math.erfc(z / math.sqrt(2)))
    assert math.isclose(mod._log2_failure(sigma), expected, rel_tol=1e-12)
    assert mod._log2_failure(sigma) < -64
