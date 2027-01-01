"""Byte-identity tests for the fast ModuleRCV internals.

A slow reference implementation (the original np.convolve-based code)
is kept here and compared against the fast implementation on the same
inputs, including edge cases (zero digits, coefficients at q-1, centred
extremes, tampered records/tokens).  A full scheme sequence is also run
under a patched os.urandom stream for both implementations and every
output (keys, tokens, records, booleans, Nones and exception
type/message) must match exactly.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from concurrent.futures import ThreadPoolExecutor

import numpy as np
import pytest

import rotapass.crypto.mrcv as mrcv
from rotapass.crypto.mrcv import (
    _BASE,
    _HALF,
    _HALF_CENTER,
    _K,
    _L,
    _N,
    _Q,
    _T_A,
    _T_B,
    ModuleRCV,
    MRCVKey,
    _apply_body,
    _cbd_from_seed,
    _decompose_all,
    _derive_previous_secret,
    _inner,
    _token_links,
    _uniform_mod_q,
)

_X_LEN = 32
_FO_DOMAIN = b"rpv-mrcv-fo"
_SECRET_COEFFS = _K * _N
_SECRET_BYTES = _SECRET_COEFFS * 3
_A_BYTES = (_K * _N * _T_A + 7) // 8
_B_BYTES = (_N * _T_B + 7) // 8
_RECORD_SIZE = 9 + _A_BYTES + _B_BYTES
_TOKEN_BETAS = _K * _L * _N
_TOKEN_SIZE = 1 + 8 + 32 + _TOKEN_BETAS * 3


# -- slow reference implementation (original code paths) --------------------


def _ref_pack_values(arr: np.ndarray) -> bytes:
    v = np.asarray(arr, dtype=np.int64).reshape(-1) % _Q
    out = np.empty((v.size, 3), dtype=np.uint8)
    out[:, 0] = v & 0xFF
    out[:, 1] = (v >> 8) & 0xFF
    out[:, 2] = (v >> 16) & 0xFF
    return out.tobytes()


def _ref_unpack_values(data: bytes, count: int) -> np.ndarray:
    a = np.frombuffer(bytes(data), dtype=np.uint8).reshape(-1, 3).astype(np.int64)
    return a[:, 0] | (a[:, 1] << 8) | (a[:, 2] << 16)


def _ref_compress(arr: np.ndarray, t: int) -> np.ndarray:
    v = np.asarray(arr, dtype=np.int64) % _Q
    return (((v << (t + 1)) + _Q) // (2 * _Q)) % (1 << t)


def _ref_decompress(y: np.ndarray, t: int) -> np.ndarray:
    return (_Q * np.asarray(y, dtype=np.int64) + (1 << (t - 1))) >> t


def _ref_pack_bits(vals: np.ndarray, t: int) -> bytes:
    v = np.asarray(vals, dtype=np.int64).reshape(-1)
    shifts = np.arange(t - 1, -1, -1, dtype=np.int64)
    bits = ((v[:, None] >> shifts) & 1).astype(np.uint8)
    return np.packbits(bits.reshape(-1)).tobytes()


def _ref_unpack_bits(data: bytes, count: int, t: int):
    if len(data) != (count * t + 7) // 8:
        return None
    bits = np.unpackbits(np.frombuffer(bytes(data), dtype=np.uint8))
    if bits.size < count * t or bool(np.any(bits[count * t :])):
        return None
    weights = 1 << np.arange(t - 1, -1, -1, dtype=np.int64)
    return bits[: count * t].reshape(count, t).astype(np.int64) @ weights


def _ref_pack_record_body(a: np.ndarray, b: np.ndarray) -> bytes:
    return _ref_pack_bits(_ref_compress(a, _T_A), _T_A) + _ref_pack_bits(_ref_compress(b, _T_B), _T_B)


def _ref_poly_mul(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    conv = np.convolve(np.asarray(a, dtype=np.int64), np.asarray(b, dtype=np.int64))
    folded = conv[:_N].copy()
    folded[: _N - 1] -= conv[_N:]
    return folded % _Q


def _ref_inner(a: np.ndarray, s: np.ndarray) -> np.ndarray:
    total = np.zeros(_N, dtype=np.int64)
    for t in range(_K):
        total = (total + _ref_poly_mul(a[t], s[t])) % _Q
    return total


def _ref_centred(v: np.ndarray) -> np.ndarray:
    v = np.asarray(v, dtype=np.int64) % _Q
    return np.where(v <= _HALF_CENTER, v, v - _Q)


def _ref_uniform_mod_q(seed: bytes, count: int) -> np.ndarray:
    out = np.empty(count, dtype=np.int64)
    if count == 0:
        return out
    shake = hashlib.shake_256(bytes(seed))
    filled = 0
    offset = 0
    while filled < count:
        need = count - filled
        draws = need + 64
        buf = shake.digest(offset + draws * 3)[offset : offset + draws * 3]
        offset += draws * 3
        a = np.frombuffer(buf, dtype=np.uint8).reshape(-1, 3).astype(np.int64)
        vals = (a[:, 0] | (a[:, 1] << 8) | (a[:, 2] << 16)) & 0x7FFFFF
        vals = vals[vals < _Q]
        take = min(int(vals.size), need)
        out[filled : filled + take] = vals[:take]
        filled += take
    return out


def _ref_cbd_from_seed(seed: bytes, count: int) -> np.ndarray:
    if count == 0:
        return np.empty(0, dtype=np.int64)
    nbits = count * 4
    buf = hashlib.shake_256(bytes(seed)).digest((nbits + 7) // 8)
    bits = np.unpackbits(np.frombuffer(buf, dtype=np.uint8))[:nbits].reshape(count, 4)
    bits = bits.astype(np.int64)
    return bits[:, 0] + bits[:, 1] - bits[:, 2] - bits[:, 3]


def _ref_alpha_array(sigma: bytes, i: int, j: int) -> np.ndarray:
    seed = b"rpv-mrcv-alpha" + bytes(sigma) + bytes((i, j))
    return _ref_uniform_mod_q(seed, _K * _N).reshape(_K, _N)


def _ref_error_poly(err_seed: bytes, i: int, j: int) -> np.ndarray:
    seed = b"rpv-mrcv-tok-err" + bytes(err_seed) + bytes((i, j))
    return _ref_cbd_from_seed(seed, _N)


def _ref_sample_secret() -> np.ndarray:
    vals = _ref_cbd_from_seed(b"rpv-mrcv-sk" + os.urandom(32), _SECRET_COEFFS)
    return (vals % _Q).reshape(_K, _N)


def _ref_decompose(a_i: np.ndarray) -> np.ndarray:
    c = _ref_centred(np.asarray(a_i, dtype=np.int64) % _Q)
    d0 = ((c + 128) % 256) - 128
    rem = (c - d0) // 256
    d1 = ((rem + 128) % 256) - 128
    d2 = (rem - d1) // 256
    return np.stack([d0, d1, d2])


def _ref_apply_body(a, b, sigma, betas):
    a_new = np.zeros((_K, _N), dtype=np.int64)
    b_new = (np.asarray(b, dtype=np.int64) % _Q).copy()
    for i in range(_K):
        digits = _ref_decompose(a[i])
        for j in range(_L):
            d = digits[j]
            if not bool(np.any(d)):
                continue
            alpha = _ref_alpha_array(sigma, i, j)
            for t in range(_K):
                a_new[t] = (a_new[t] - _ref_poly_mul(d, alpha[t])) % _Q
            b_new = (b_new - _ref_poly_mul(d, betas[i, j])) % _Q
    return a_new, b_new


def _ref_parse_token(token):
    if not isinstance(token, (bytes, bytearray, memoryview)):
        return None
    tok = bytes(token)
    if len(tok) != _TOKEN_SIZE or tok[0] != 2:
        return None
    betas_flat = _ref_unpack_values(tok[41:], _TOKEN_BETAS)
    if int(betas_flat.max()) >= _Q:
        return None
    return int.from_bytes(tok[1:9], "big"), tok[9:41], betas_flat.reshape(_K, _L, _N)


def _ref_token_header_ok(token, expected_epoch: int) -> bool:
    if not isinstance(token, (bytes, bytearray, memoryview)):
        return False
    tok = bytes(token)
    if len(tok) != _TOKEN_SIZE or tok[0] != 2:
        return False
    return int.from_bytes(tok[1:9], "big") == expected_epoch


def _ref_parse_record(record):
    if not isinstance(record, (bytes, bytearray, memoryview)):
        return None
    rec = bytes(record)
    if len(rec) != _RECORD_SIZE or rec[0] != 2:
        return None
    a_vals = _ref_unpack_bits(rec[9 : 9 + _A_BYTES], _K * _N, _T_A)
    b_vals = _ref_unpack_bits(rec[9 + _A_BYTES :], _N, _T_B)
    if a_vals is None or b_vals is None:
        return None
    return (
        int.from_bytes(rec[1:9], "big"),
        _ref_decompress(a_vals, _T_A).reshape(_K, _N),
        _ref_decompress(b_vals, _T_B),
    )


def _ref_history_ok(key) -> bool:
    if not isinstance(key, MRCVKey):
        return False
    try:
        epoch = key.epoch
        if type(epoch) is not int or epoch < 0:
            return False
        if not isinstance(key.s, (bytes, bytearray, memoryview)) or len(key.s) != _SECRET_BYTES:
            return False
        arr = _ref_unpack_values(bytes(key.s), _SECRET_COEFFS)
        if int(arr.max()) >= _Q:
            return False
        centred = _ref_centred(arr)
        if int(centred.min()) < -2 or int(centred.max()) > 2:
            return False
        toks = key.issued_tokens
        if not isinstance(toks, (tuple, list)) or len(toks) != epoch:
            return False
        return all(_ref_token_header_ok(tok, idx + 1) for idx, tok in enumerate(toks))
    except Exception:
        return False


def _ref_make_token(s_old, s_new, new_epoch: int) -> bytes:
    sigma = os.urandom(32)
    err_seed = os.urandom(32)
    betas = np.empty((_K, _L, _N), dtype=np.int64)
    for i in range(_K):
        for j in range(_L):
            alpha = _ref_alpha_array(sigma, i, j)
            betas[i, j] = (
                _ref_inner(alpha, s_new) + _ref_error_poly(err_seed, i, j) + ((_BASE**j) * s_old[i])
            ) % _Q
    return bytes([2]) + int(new_epoch).to_bytes(8, "big") + bytes(sigma) + _ref_pack_values(betas)


def _ref_token_links(token, s_old, s_new) -> bool:
    parsed = _ref_parse_token(token)
    if parsed is None:
        return False
    _epoch, sigma, betas = parsed
    for i in range(_K):
        for j in range(_L):
            alpha = _ref_alpha_array(sigma, i, j)
            residual = (betas[i, j] - _ref_inner(alpha, s_new) - ((_BASE**j) * s_old[i])) % _Q
            if int(np.abs(_ref_centred(residual)).max()) > 2:
                return False
    return True


def _ref_derive_previous_secret(s_new, token):
    parsed = _ref_parse_token(token)
    if parsed is None:
        raise ValueError("malformed token")
    _epoch, sigma, betas = parsed
    top = _BASE ** (_L - 1)
    s_old = np.empty((_K, _N), dtype=np.int64)
    for i in range(_K):
        alpha = _ref_alpha_array(sigma, i, _L - 1)
        diff = _ref_centred((betas[i, _L - 1] - _ref_inner(alpha, s_new)) % _Q)
        quot = np.where(diff >= 0, (diff + top // 2) // top, -(((-diff) + top // 2) // top))
        rem = diff - quot * top
        if int(np.abs(quot).max()) > 2 or int(np.abs(rem).max()) > 2:
            raise ValueError("token does not match s_new (backward derivation out of range)")
        s_old[i] = quot % _Q
    return s_old


def _ref_message_digest(uid: bytes, x: bytes) -> bytes:
    if len(x) != _X_LEN:
        raise ValueError(f"x must be {_X_LEN} bytes (Argon2id output)")
    return hashlib.sha256(len(uid).to_bytes(8, "big") + uid + x).digest()


def _ref_deterministic_arrays(s, m_digest: bytes):
    if len(m_digest) != 32:
        raise ValueError("message digest must be 32 bytes")
    s_arr = np.asarray(s, dtype=np.int64) % _Q
    k_fo = hashlib.sha256(_FO_DOMAIN + _ref_pack_values(s_arr)).digest()
    rho = hmac.new(k_fo, bytes(m_digest), hashlib.sha256).digest()
    a = _ref_uniform_mod_q(b"rpv-mrcv-enc-a" + rho, _K * _N).reshape(_K, _N)
    e = _ref_cbd_from_seed(b"rpv-mrcv-enc-e" + rho, _N)
    m = np.unpackbits(np.frombuffer(bytes(m_digest), dtype=np.uint8)).astype(np.int64)
    b = (_ref_inner(a, s_arr) + e + _HALF * m) % _Q
    return a, b


def _ref_decrypt_poly_bits(s, a, b) -> bytes:
    v = (np.asarray(b, dtype=np.int64) - _ref_inner(a, s)) % _Q
    dist0 = np.minimum(v, _Q - v)
    gap = np.abs(v - _HALF)
    dist1 = np.minimum(gap, _Q - gap)
    return np.packbits((dist1 < dist0).astype(np.uint8)).tobytes()


def _bytes_like(value, what: str) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{what} must be bytes-like")


class _RefModuleRCV:
    """The original ModuleRCV logic on the slow reference helpers."""

    def __init__(self) -> None:
        self._head_s = None
        self._tokens: list[bytes] = []
        self._next_epoch = 0

    @classmethod
    def resume(cls, epoch, s, issued_tokens):
        if type(epoch) is not int or epoch < 0:
            raise ValueError("epoch must be a non-negative int")
        if not isinstance(s, (bytes, bytearray, memoryview)) or len(s) != _SECRET_BYTES:
            raise ValueError(f"s must be {_SECRET_BYTES} packed bytes")
        arr = _ref_unpack_values(bytes(s), _SECRET_COEFFS)
        centred = _ref_centred(arr)
        if int(arr.max()) >= _Q or int(centred.min()) < -2 or int(centred.max()) > 2:
            raise ValueError("s coefficients are not a CBD secret")
        if isinstance(issued_tokens, (bytes, str)) or issued_tokens is None:
            raise ValueError("issued_tokens must be a sequence of token bytes")
        toks = tuple(issued_tokens)
        if len(toks) != epoch:
            raise ValueError("len(issued_tokens) must equal epoch")
        for idx, tok in enumerate(toks):
            parsed = _ref_parse_token(tok)
            if parsed is None or parsed[0] != idx + 1:
                raise ValueError(f"token {idx} is malformed or out of sequence")
        inst = cls()
        inst._head_s = arr.reshape(_K, _N)
        inst._tokens = [bytes(t) for t in toks]
        inst._next_epoch = epoch + 1
        return inst

    def keygen(self) -> MRCVKey:
        s_new = _ref_sample_secret()
        epoch = self._next_epoch
        if self._head_s is not None:
            self._tokens.append(_ref_make_token(self._head_s, s_new, epoch))
        self._head_s = s_new.copy()
        self._next_epoch += 1
        return MRCVKey(epoch=epoch, s=_ref_pack_values(s_new), issued_tokens=tuple(self._tokens))

    def protect(self, key, uid, x):
        if not isinstance(key, MRCVKey):
            raise TypeError("key must be an MRCVKey from this scheme's keygen()")
        if not _ref_history_ok(key):
            raise ValueError("MRCVKey history is not consecutive from epoch 0")
        uid = _bytes_like(uid, "uid")
        x = _bytes_like(x, "x")
        if len(x) != _X_LEN:
            raise ValueError(f"x must be {_X_LEN} bytes (Argon2id output)")
        a, b = _ref_deterministic_arrays(key.secret, _ref_message_digest(uid, x))
        return bytes([2]) + int(key.epoch).to_bytes(8, "big") + _ref_pack_record_body(a, b)

    def verify(self, key, uid, x, record) -> bool:
        try:
            return self._verify(key, uid, x, record)
        except Exception:
            return False

    def _verify(self, key, uid, x, record) -> bool:
        if not isinstance(key, MRCVKey) or not _ref_history_ok(key):
            return False
        uid = _bytes_like(uid, "uid")
        x = _bytes_like(x, "x")
        if len(x) != _X_LEN:
            return False
        record = _bytes_like(record, "record")
        if len(record) != _RECORD_SIZE or record[0] != 2:
            return False
        c = int.from_bytes(record[1:9], "big")
        if c > key.epoch:
            return False
        s_c = key.secret
        for epoch in range(key.epoch, c, -1):
            s_c = _ref_derive_previous_secret(s_c, key.issued_tokens[epoch - 1])
        a, b = _ref_deterministic_arrays(s_c, _ref_message_digest(uid, x))
        current = bytes([2]) + int(c).to_bytes(8, "big") + _ref_pack_record_body(a, b)
        for epoch in range(c, key.epoch):
            current = self.apply(key.issued_tokens[epoch], current)
        return hmac.compare_digest(current, record)

    def tokens(self, old_key, new_key, headers):
        if not isinstance(old_key, MRCVKey) or not isinstance(new_key, MRCVKey):
            raise TypeError("keys must be MRCVKeys from this scheme's keygen()")
        if not _ref_history_ok(old_key) or not _ref_history_ok(new_key):
            raise ValueError("MRCVKey history is not consecutive from epoch 0")
        if new_key.epoch != old_key.epoch + 1:
            raise ValueError(f"non-consecutive keys: epoch {old_key.epoch} -> {new_key.epoch}")
        if tuple(old_key.issued_tokens) != tuple(new_key.issued_tokens[: old_key.epoch]):
            raise ValueError("keys are not consecutive keys from the same chain")
        token = new_key.issued_tokens[old_key.epoch]
        if not _ref_token_links(token, old_key.secret, new_key.secret):
            raise ValueError("keys are not consecutive keys from the same chain")
        return [token] * len(headers)

    def apply(self, token, record):
        token = _bytes_like(token, "token")
        parsed_token = _ref_parse_token(token)
        if parsed_token is None:
            raise ValueError(f"expected {_TOKEN_SIZE} token bytes, got {len(token)}")
        parsed = _ref_parse_record(record)
        if parsed is None:
            raise ValueError("malformed record")
        c, a, b = parsed
        _epoch, sigma, betas = parsed_token
        a_new, b_new = _ref_apply_body(a, b, sigma, betas)
        return bytes([2]) + int(c).to_bytes(8, "big") + _ref_pack_record_body(a_new, b_new)

    def refresh(self, key, uid, x, record):
        if not self.verify(key, uid, x, record):
            return None
        return self.protect(key, uid, x)

    def rekey(self, key, record):
        try:
            return self._rekey(key, record)
        except Exception:
            return None

    def _rekey(self, key, record):
        if not isinstance(key, MRCVKey) or not _ref_history_ok(key):
            return None
        record = _bytes_like(record, "record")
        parsed = _ref_parse_record(record)
        if parsed is None:
            return None
        c, a, b = parsed
        if c > key.epoch:
            return None
        m_prime = _ref_decrypt_poly_bits(key.secret, a, b)
        if len(m_prime) != 32:
            return None
        s_c = key.secret
        for epoch in range(key.epoch, c, -1):
            s_c = _ref_derive_previous_secret(s_c, key.issued_tokens[epoch - 1])
        a_cur, b_cur = _ref_deterministic_arrays(s_c, m_prime)
        current = bytes([2]) + int(c).to_bytes(8, "big") + _ref_pack_record_body(a_cur, b_cur)
        for epoch in range(c, key.epoch):
            current = self.apply(key.issued_tokens[epoch], current)
        if not hmac.compare_digest(current, record):
            return None
        a_cur, b_cur = _ref_deterministic_arrays(key.secret, m_prime)
        return bytes([2]) + int(key.epoch).to_bytes(8, "big") + _ref_pack_record_body(a_cur, b_cur)

    def decrypt_bits(self, key, record) -> bytes:
        if not isinstance(key, MRCVKey):
            raise TypeError("key must be an MRCVKey from this scheme's keygen()")
        if not _ref_history_ok(key):
            raise ValueError("MRCVKey history is not consecutive from epoch 0")
        parsed = _ref_parse_record(record)
        if parsed is None:
            raise ValueError("malformed record")
        _c, a, b = parsed
        return _ref_decrypt_poly_bits(key.secret, a, b)


# -- direct helper comparisons -----------------------------------------------


def test_samplers_match_reference() -> None:
    for seed in (b"", b"a", b"seed" * 8, bytes(range(32))):
        for count in (0, 1, 2, 3, 17, 255, 256, 257, 1280, 5000):
            assert np.array_equal(_uniform_mod_q(seed, count), _ref_uniform_mod_q(seed, count))
            assert np.array_equal(_cbd_from_seed(seed, count), _ref_cbd_from_seed(seed, count))
    # Larger draw exercises the rejection loop's later blocks.
    assert np.array_equal(_uniform_mod_q(b"big", 200_000), _ref_uniform_mod_q(b"big", 200_000))


def _attempt(fn):
    try:
        return ("ok", fn())
    except Exception as exc:  # noqa: BLE001 - compared verbatim below
        return ("err", type(exc).__name__, str(exc))


def test_inner_and_poly_match_reference_on_edge_cases() -> None:
    rng = np.random.default_rng(20240101)
    centred_extremes = np.array([-4190208, -128, -2, -1, 0, 1, 2, 127, 128, 4190208], dtype=np.int64)
    a_cases = [
        np.zeros((_K, _N), dtype=np.int64),
        np.full((_K, _N), _Q - 1, dtype=np.int64),
        np.full((_K, _N), _HALF_CENTER, dtype=np.int64),
        np.tile(np.array([0, _Q - 1], dtype=np.int64), (_K, _N // 2)),
        rng.integers(0, _Q, size=(_K, _N)).astype(np.int64),
        centred_extremes[rng.integers(0, centred_extremes.size, size=(_K, _N))] % _Q,
    ]
    s_cases = [
        np.zeros((_K, _N), dtype=np.int64),
        np.full((_K, _N), _Q - 1, dtype=np.int64),
        np.full((_K, _N), _Q - 2, dtype=np.int64),
        (rng.integers(-2, 3, size=(_K, _N)) % _Q).astype(np.int64),
        (rng.integers(-128, 129, size=(_K, _N)) % _Q).astype(np.int64),
        (rng.integers(-129, 130, size=(_K, _N)) % _Q).astype(np.int64),
        rng.integers(0, _Q, size=(_K, _N)).astype(np.int64),
        np.full((_K, _N), 2, dtype=np.int64),
    ]
    for a in a_cases:
        for s in s_cases:
            assert np.array_equal(_inner(a, s), _ref_inner(a, s))
            assert np.array_equal(mrcv._poly_mul(a[0], s[0]), _ref_poly_mul(a[0], s[0]))


def test_apply_body_and_decompose_match_reference_on_edge_cases() -> None:
    rng = np.random.default_rng(777)
    sigmas = [b"\x00" * 32, b"\x11" * 32, bytes(range(32))]
    beta_cases = [
        np.zeros((_K, _L, _N), dtype=np.int64),
        np.full((_K, _L, _N), _Q - 1, dtype=np.int64),
        rng.integers(0, _Q, size=(_K, _L, _N)).astype(np.int64),
    ]
    centred_cases = [
        np.zeros((_K, _N), dtype=np.int64),
        np.full((_K, _N), -1, dtype=np.int64),
        np.full((_K, _N), -128, dtype=np.int64),
        np.full((_K, _N), 127, dtype=np.int64),
        np.full((_K, _N), 128, dtype=np.int64),
        np.full((_K, _N), _HALF_CENTER, dtype=np.int64),
        np.full((_K, _N), -_HALF_CENTER, dtype=np.int64),
        rng.integers(-4190208, 4190209, size=(_K, _N)).astype(np.int64),
    ]
    for centred in centred_cases:
        a = (centred % _Q).astype(np.int64)
        expected_digits = np.stack([_ref_decompose(row) for row in a]).reshape(_K * _L, _N)
        assert np.array_equal(_decompose_all(a), expected_digits)
        for sigma in sigmas:
            for betas in beta_cases:
                b = rng.integers(0, _Q, size=_N).astype(np.int64)
                got_a, got_b = _apply_body(a, b, sigma, betas)
                exp_a, exp_b = _ref_apply_body(a, b, sigma, betas)
                assert np.array_equal(got_a, exp_a)
                assert np.array_equal(got_b, exp_b)


def test_derive_and_token_links_match_reference() -> None:
    scheme = ModuleRCV()
    keys = [scheme.keygen() for _ in range(4)]
    for epoch in range(3, 0, -1):
        token = keys[3].issued_tokens[epoch - 1]
        fast = _attempt(lambda token=token, epoch=epoch: _derive_previous_secret(keys[epoch].secret, token))
        ref = _attempt(
            lambda token=token, epoch=epoch: _ref_derive_previous_secret(keys[epoch].secret, token)
        )
        if fast[0] == "ok":
            assert ref[0] == "ok" and np.array_equal(fast[1], ref[1])
        else:
            assert fast == ref
    # Wrong secret must fail identically.
    token = keys[1].issued_tokens[0]
    assert _attempt(lambda: _derive_previous_secret(keys[0].secret, token)) == _attempt(
        lambda: _ref_derive_previous_secret(keys[0].secret, token)
    )
    assert _token_links(token, keys[0].secret, keys[1].secret) is True
    assert _ref_token_links(token, keys[0].secret, keys[1].secret) is True
    # Tampered beta (still canonical): both reject the link, derive agrees.
    parsed = mrcv._parse_token(token)
    assert parsed is not None
    _epoch, sigma, betas = parsed
    tampered_betas = betas.copy()
    tampered_betas[0, 0, 0] = (int(tampered_betas[0, 0, 0]) + 100) % _Q
    tampered = mrcv._build_token(1, sigma, tampered_betas)
    assert _token_links(tampered, keys[0].secret, keys[1].secret) is False
    assert _ref_token_links(tampered, keys[0].secret, keys[1].secret) is False
    fast = _attempt(lambda: _derive_previous_secret(keys[1].secret, tampered))
    ref = _attempt(lambda: _ref_derive_previous_secret(keys[1].secret, tampered))
    if fast[0] == "ok":
        assert ref[0] == "ok" and np.array_equal(fast[1], ref[1])
    else:
        assert fast == ref


# -- full scheme sequence under a patched urandom stream ---------------------


class _FakeUrandom:
    def __init__(self) -> None:
        self._buf = hashlib.shake_256(b"mrcv-identity-test-stream").digest(65536)
        self._off = 0

    def __call__(self, n: int) -> bytes:
        out = self._buf[self._off : self._off + n]
        assert len(out) == n
        self._off += n
        return out


def _run_sequence(scheme_cls) -> list:
    out: list = []
    scheme = scheme_cls()
    keys = []
    for _ in range(4):
        key = scheme.keygen()
        keys.append(key)
        out.append(("key", key.epoch, key.s, key.issued_tokens))
    xs = [bytes(32), bytes(range(32)), b"\xff" * 32]
    records = []
    for idx, (uid, x) in enumerate([(b"alice", xs[1]), (b"", xs[0]), (b"bob\x00uid", xs[2])]):
        rec = scheme.protect(keys[0], uid, x)
        records.append(rec)
        out.append((f"protect{idx}", rec))
        out.append((f"verify0-{idx}", scheme.verify(keys[0], uid, x, rec)))
    # Forward record 0 through every token, verifying at each epoch.
    forwarded = records[0]
    for epoch in range(1, 4):
        token = scheme.tokens(keys[epoch - 1], keys[epoch], [b""])[0]
        out.append((f"token{epoch}", _attempt(lambda token=token: token)))
        forwarded = scheme.apply(token, forwarded)
        out.append((f"forwarded{epoch}", forwarded))
        out.append((f"verify-at-{epoch}", scheme.verify(keys[epoch], b"alice", xs[1], forwarded)))
        out.append((f"verify-wrongx-{epoch}", scheme.verify(keys[epoch], b"alice", xs[0], forwarded)))
        out.append((f"decrypt-{epoch}", scheme.decrypt_bits(keys[epoch], forwarded)))
    # Tampered / malformed inputs.
    for pos in (0, 1, 9, 200, len(forwarded) - 1):
        bad = bytearray(forwarded)
        bad[pos] ^= 1
        out.append((f"tamper{pos}", scheme.verify(keys[3], b"alice", xs[1], bytes(bad))))
        out.append((f"rekey-tamper{pos}", scheme.rekey(keys[3], bytes(bad))))
    forged_epoch = bytearray(forwarded)
    forged_epoch[1:9] = (99).to_bytes(8, "big")
    out.append(("forged-epoch", scheme.verify(keys[3], b"alice", xs[1], bytes(forged_epoch))))
    out.append(("truncated", scheme.verify(keys[3], b"alice", xs[1], forwarded[:-1])))
    out.append(("empty-record", scheme.verify(keys[3], b"alice", xs[1], b"")))
    out.append(("bad-uid", scheme.verify(keys[3], None, xs[1], forwarded)))
    out.append(("bad-x", scheme.verify(keys[3], b"alice", b"short", forwarded)))
    out.append(("bad-key", scheme.verify(None, b"alice", xs[1], forwarded)))
    q_bytes = _Q.to_bytes(3, "little")
    bad_record = bytearray(forwarded)
    bad_record[9:12] = q_bytes
    out.append(("noncanonical-record-verify", scheme.verify(keys[3], b"alice", xs[1], bytes(bad_record))))
    out.append(
        (
            "noncanonical-record-apply",
            _attempt(lambda: scheme.apply(keys[3].issued_tokens[2], bytes(bad_record))),
        )
    )
    good_token = keys[3].issued_tokens[2]
    bad_token = bytearray(good_token)
    bad_token[41:44] = q_bytes
    out.append(("noncanonical-token-apply", _attempt(lambda: scheme.apply(bytes(bad_token), forwarded))))
    out.append(("short-token-apply", _attempt(lambda: scheme.apply(good_token[:-1], forwarded))))
    out.append(("tokens-skip", _attempt(lambda: scheme.tokens(keys[0], keys[2], [b""]))))
    out.append(("tokens-backwards", _attempt(lambda: scheme.tokens(keys[2], keys[0], [b""]))))
    out.append(("protect-bad-x", _attempt(lambda: scheme.protect(keys[0], b"alice", b"short"))))
    out.append(("protect-bad-key", _attempt(lambda: scheme.protect("nope", b"alice", xs[1]))))
    out.append(("refresh-ok", scheme.refresh(keys[3], b"alice", xs[1], forwarded)))
    out.append(("refresh-bad", scheme.refresh(keys[3], b"alice", xs[0], forwarded)))
    out.append(("rekey-ok", scheme.rekey(keys[3], forwarded)))
    out.append(("rekey-stale", scheme.rekey(keys[3], records[0])))
    out.append(("rekey-current", scheme.rekey(keys[3], scheme.protect(keys[3], b"alice", xs[1]))))
    # Double-apply and skipped-token records must not verify.
    twice = scheme.apply(keys[1].issued_tokens[0], scheme.apply(keys[1].issued_tokens[0], records[0]))
    twice = scheme.apply(keys[2].issued_tokens[1], twice)
    twice = scheme.apply(keys[3].issued_tokens[2], twice)
    out.append(("double-apply-verify", scheme.verify(keys[3], b"alice", xs[1], twice)))
    # Resume and continue the chain.
    resumed = scheme_cls.resume(keys[2].epoch, keys[2].s, keys[2].issued_tokens)
    k_next = resumed.keygen()
    out.append(("resumed-key", (k_next.epoch, k_next.s, k_next.issued_tokens)))
    out.append(("resume-bad-epoch", _attempt(lambda: scheme_cls.resume(2, keys[1].s, keys[1].issued_tokens))))
    out.append(("resume-bad-s", _attempt(lambda: scheme_cls.resume(0, b"short", ()))))
    out.append(("resume-negative", _attempt(lambda: scheme_cls.resume(-1, keys[0].s, ()))))
    return out


def test_scheme_outputs_identical_under_patched_urandom(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "urandom", _FakeUrandom())
    fast_results = _run_sequence(ModuleRCV)
    monkeypatch.setattr(os, "urandom", _FakeUrandom())
    ref_results = _run_sequence(_RefModuleRCV)
    assert fast_results == ref_results


def test_caches_are_bounded() -> None:
    scheme = ModuleRCV()
    keys = [scheme.keygen()]
    x = bytes(range(32))
    record = scheme.protect(keys[0], b"alice", x)
    for _ in range(40):
        keys.append(scheme.keygen())
        record = scheme.apply(keys[-1].issued_tokens[-1], record)
    assert len(mrcv._alpha_cache) <= mrcv._CACHE_MAX
    assert len(mrcv._token_cache) <= mrcv._CACHE_MAX


def test_apply_is_thread_safe_and_consistent() -> None:
    scheme = ModuleRCV()
    keys = [scheme.keygen() for _ in range(6)]
    x = bytes(range(32))
    records = [scheme.protect(keys[0], f"user-{i}".encode(), x) for i in range(16)]
    tokens = [keys[i + 1].issued_tokens[i] for i in range(5)]
    jobs = [(tokens[i % len(tokens)], records[i % len(records)]) for i in range(64)]
    expected = [scheme.apply(tok, rec) for tok, rec in jobs]
    with ThreadPoolExecutor(max_workers=8) as pool:
        got = list(pool.map(lambda job: scheme.apply(job[0], job[1]), jobs))
    assert got == expected
