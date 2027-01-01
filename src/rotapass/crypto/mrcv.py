"""ModuleRCV: RCV exact recomputation over Module-LWE with key switching.

RCV's idea (see the research repository,
pq-rotatable-password-verifiers) needs no decryption at login, so the
stored record cannot leak the secret through login answers. RCV sits on
plain-LWE LWEUE, which costs about 1 MB per record and whose updates are
bi-directional (old key + token gives the new key). ModuleRCV keeps the
same exact-recomputation shell but replaces the base scheme with a
Module-LWE updatable encryption whose updates are key switches, so a
record is 1,993 bytes and updates are one-way in the forward direction.

Ring and parameters: ``R_q = Z_q[X]/(X^256+1)`` with ``q = 8380417``
(the ML-DSA prime), module rank ``k = 5`` (dimension ``n = 1280``).
Polynomials are NumPy int64 arrays with coefficients in ``[0, q)``.
Batched products use a length-512 FFT (see ``_large_spec``): inputs are
exactly representable float64 integers, single products stay below
``2^38`` and accumulated sums (up to 15 terms in ``apply``) below
``2^43``, and callers verify the inverse transform lands within
0.05 of an integer before rounding (observed deviations are <= 1e-3
even for all-``q-1`` operands), falling back to the direct
``np.convolve`` negacyclic product otherwise.  Expansions of a token's
public alpha/beta polynomials are cached (at most 32 tokens, thread-safe;
only public material derived from the token/sigma is ever cached).  All
randomness comes from SHAKE-256:
uniform mod-``q`` values by rejection sampling of 23-bit little-endian
chunks (3 bytes, mask ``0x7FFFFF``, reject ``>= q``) and centred
binomial errors/secrets with ``eta = 2`` as in ML-KEM (coefficients in
``[-2, 2]``).  Seeds are domain-separated; fresh secrets and token
errors come from ``os.urandom(32)`` seeds that are discarded after use.

Record layout (version 2): ``version (1 byte, 0x02) || creation epoch
c (8 bytes BE) || a || b``, where ``a`` (k polys) and ``b`` (1 poly)
are stored Kyber-style compressed and bit-packed: ``Compress(x, t) =
round(2^t * x / q) mod 2^t`` with ``t_a = 11`` bits per ``a``
coefficient and ``t_b = 7`` bits per ``b`` coefficient (1,760 + 224
body bytes, 1,993 bytes total).  The stored coefficients are the
decompressed values ``Decompress(y, t) = round(q * y / 2^t)``;
``protect`` computes the full record then compresses it, and
``apply`` decompresses, key-switches, and compresses again, so the
stored record is a public function of the uncompressed one (no
security change) that only adds noise, which matters solely for
``rekey``/decryption.  The creation epoch never changes under
``apply``; ``refresh`` replaces a record with a fresh one created at the
current epoch (as in RCV).

Deterministic protection at epoch ``e`` under secret ``s_e`` (CBD
coefficients): the message digest is
``m = SHA-256(len(uid)_8BE || uid || x)`` (the same derivation as
``message_bits`` in the research repository's LWEUE), bit ``i`` becoming
coefficient ``i`` of a polynomial; ``k_fo = SHA-256(b"rpv-mrcv-fo" ||
packed s_e)`` and ``rho = HMAC-SHA256(k_fo, m)``.  Keying ``rho`` by the
32-byte digest ``m`` (uid stays bound inside ``m``) is what makes a
record recomputable from ``m`` alone, which ``rekey`` relies on.  ``a``
is uniform mod ``q`` from ``SHAKE(rho, "a")``, the error ``e`` is
CBD(2) from ``SHAKE(rho, "e")``, and
``b = <a, s_e> + e + floor(q/2) * m``.

Key-switch token ``s_old -> s_new``: a public 32-byte seed ``sigma``
determines ``alpha_ij`` (uniform in ``R_q^k``) for ``i in 0..k-1``,
``j in 0..l-1`` with ``l = 3`` and base ``B = 2^8``.  The errors
``e_ij`` are CBD(2) from a secret seed that is never stored or derived
from ``sigma`` -- if they were public, anyone holding ``s_old`` and the
token could solve the exact linear system for ``s_new``.
``beta_ij = <alpha_ij, s_new> + e_ij + B^j * s_old[i]``.  Token layout
(version 2): ``version (1 byte) || new epoch (8 bytes BE) || sigma
(32 bytes) || all beta_ij packed`` (11,561 bytes; betas are not
compressed).  ``apply`` is deterministic and keyless: centring each
decompressed ``a_i`` and splitting it into balanced base-256
digits ``d_ij`` in ``[-128, 128)`` with ``a_i = sum_j d_ij B^j``, it
sets ``a' = -sum_ij d_ij * alpha_ij`` and ``b' = b - sum_ij
d_ij * beta_ij``, so ``b' - <a', s_new> = b - <a, s_old> - sum_ij
d_ij * e_ij``.  Decryption (test-only, ``decrypt_bits``) rounds
``b - <a, s>`` to the nearest of ``{0, q/2}``.  Compression adds
noise at protect and at every ``apply`` (plus the key-switch noise
above), so decryption -- and therefore ``rekey``, the only operation
that depends on it -- is reliable only for a limited number of
applies since creation/last rekey: measured std is about 192k at 16
applies against the q/4 ~= 2.1M margin (estimated failure at most
2^-64 per record; see ``scripts/noise_budget.py``).  Rekey at least
every 16 rotations; ``verify`` never decrypts and is unaffected.

Backward leak, plainly: the old secret is derivable from the new
secret plus the token, ``s_old[i] = round((beta_{i,2} -
<alpha_{i,2}, s_new>) centred / 2^16)`` (the CBD(2) error is far below
``2^15``), and down the chain.  So a new key plus the stored tokens
gives every older key, while an old key plus tokens does not give the
new key (that needs solving Module-LWE).  That is why the key object
stores only the current secret plus the issued tokens: older secrets
are re-derived backwards when verifying a record created at an older
epoch.  It is also the forward-security cost: compromise of the key
holder at epoch ``e`` exposes every older snapshot.

``verify`` recomputes the deterministic record at the creation epoch
``c``, forms its stored (compressed) form, applies the tokens
``c..e-1`` re-compressing after each exactly as the database does
in ``apply``, and compares byte for byte with
``hmac.compare_digest``; its cost grows with epochs since creation, so
``refresh`` at login keeps it small (and ``rekey`` resets the noise: a
rekeyed record carries only its fresh compression and CBD(2) error).
Verification never
decrypts, so it does not depend on the noise accumulated by updates.

Retired-secret sensitivity, plainly: protection randomness is
deterministic, so anyone holding a retired epoch-``c`` secret plus the
public tokens can (1) run an offline password dictionary attack against
any record created at epoch ``<= c`` (recompute candidate records at
``c`` and apply the tokens forward), and (2) forge a record for a victim
with a password of their choosing, created at epoch ``c`` and brought
forward with the public tokens, which verifies under the newest key.
Without ``rekey`` plus retiring old creation epochs at the caller, a
retired secret therefore stays sensitive for records created at or
before its epoch: a rotation alone heals only users who log in (login
``refresh`` needs ``x``).  ``rekey`` (keyed, passwordless) recreates a
record brought forward to the current epoch (decrypt to ``m``, prove by
exact recomputation at ``c`` that the record is untouched, then emit a
fresh deterministic record for ``m`` created at the current epoch); once
every stored record has been rekeyed and creation epochs below the new
epoch are retired, one rotation suffices even after a key theft, as
the stolen key can neither recreate records created at the new epoch
(one-way updates: the old secret and tokens do not yield the new
secret) nor forge records at retired epochs the caller still accepts.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import threading
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

import numpy as np

from .scheme import X_LEN, SchemeInfo

__all__ = ["MRCVKey", "ModuleRCV", "validate_token_chain"]

_N = 256  # ring degree
_Q = 8380417  # ML-DSA prime
_K = 5  # module rank
_L = 3  # balanced base-2^8 digits per coefficient
_BASE = 256
_HALF = _Q // 2  # message offset floor(q/2) = 4190208
_HALF_CENTER = (_Q - 1) // 2  # centred representatives lie in (-q/2, q/2]

_VERSION = 2
_TOKEN_VERSION = 2
_HEADER_LEN = 1 + 8  # version byte || creation epoch (8 bytes BE)
_FO_DOMAIN = b"rpv-mrcv-fo"

# Stored-record compression (see the module docstring): Kyber-style
# Compress/Decompress with _T_A bits per a coefficient and _T_B bits
# per b coefficient, bit-packed.  Chosen by measurement (scripts/
# noise_budget.py) as the smallest record whose decryption noise
# after 16 applies stays below q/4 with estimated failure <= 2^-64.
_T_A = 11
_T_B = 7
_A_BYTES = (_K * _N * _T_A + 7) // 8
_B_BYTES = (_N * _T_B + 7) // 8

_SECRET_COEFFS = _K * _N
_SECRET_BYTES = _SECRET_COEFFS * 3
_BODY_BYTES = _A_BYTES + _B_BYTES
_RECORD_SIZE = _HEADER_LEN + _BODY_BYTES
_TOKEN_BETAS = _K * _L * _N
_TOKEN_SIZE = 1 + 8 + 32 + _TOKEN_BETAS * 3

# A "small" operand for the FFT path: centred magnitudes up to this keep
# every convolution coefficient below 2^38 in magnitude.
_SMALL_MAX = 128
# Inverse-FFT results must land this close to an integer to be rounded.
_FFT_TOL = 0.05
# Public-material caches (alpha spectra keyed by sigma, beta spectra and
# coefficients keyed by the full token bytes).  Bounded LRU, thread-safe;
# no secret material is ever stored in them.
_CACHE_MAX = 32
_cache_lock = threading.Lock()
_alpha_cache: OrderedDict[bytes, np.ndarray] = OrderedDict()
_token_cache: OrderedDict[bytes, tuple[bytes, np.ndarray, np.ndarray]] = OrderedDict()
_POWERS = np.array([_BASE**j for j in range(_L)], dtype=np.int64)


def _cache_get(cache: Any, key: bytes) -> Any:
    with _cache_lock:
        val = cache.get(key)
        if val is not None:
            cache.move_to_end(key)
        return val


def _cache_put(cache: Any, key: bytes, val: Any) -> None:
    with _cache_lock:
        cache[key] = val
        cache.move_to_end(key)
        while len(cache) > _CACHE_MAX:
            cache.popitem(last=False)


def _len_prefixed(uid: bytes) -> bytes:
    return len(uid).to_bytes(8, "big") + uid


def _bytes_like(value: Any, what: str) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{what} must be bytes-like")


def _pack_canonical(v: np.ndarray) -> bytes:
    """Pack coefficients already in [0, q) as 3 bytes little-endian each."""
    v = np.asarray(v, dtype=np.int64).reshape(-1)
    out = np.empty((v.size, 3), dtype=np.uint8)
    out[:, 0] = v
    out[:, 1] = v >> 8
    out[:, 2] = v >> 16
    return out.tobytes()


def _unpack_values(data: bytes, count: int) -> np.ndarray:
    if len(data) != count * 3:
        raise ValueError(f"expected {count * 3} bytes, got {len(data)}")
    a = np.frombuffer(bytes(data), dtype=np.uint8).reshape(-1, 3).astype(np.int64)
    return a[:, 0] | (a[:, 1] << 8) | (a[:, 2] << 16)


def _compress(values: np.ndarray, t: int) -> np.ndarray:
    """Kyber ``Compress(x, t) = round(2^t * x / q) mod 2^t`` for values
    already in ``[0, q)``.  Exact integer form of round-half-up (no
    ties occur: ``2^t * x / q`` is never half-integral for odd q)."""
    v = np.asarray(values, dtype=np.int64) % _Q
    return (((v << (t + 1)) + _Q) // (2 * _Q)) % (1 << t)


def _decompress(values: np.ndarray, t: int) -> np.ndarray:
    """Kyber ``Decompress(y, t) = round(q * y / 2^t)`` for ``y < 2^t``
    (the result is then ``< q`` for the ``t`` values used here)."""
    v = np.asarray(values, dtype=np.int64)
    return (_Q * v + (1 << (t - 1))) >> t


def _pack_bits(values: np.ndarray, t: int) -> bytes:
    """Bit-pack values in ``[0, 2^t)``, ``t`` bits each, most
    significant bit first; final-byte padding bits are zero."""
    v = np.asarray(values, dtype=np.int64).reshape(-1)
    if t <= 8:
        bits = np.unpackbits(v.astype(np.uint8)).reshape(-1, 8)[:, 8 - t :]
    elif t <= 16:
        bits = np.unpackbits(v.astype(">u2").view(np.uint8)).reshape(-1, 16)[:, 16 - t :]
    else:  # pragma: no cover - the record format uses t_a=11, t_b=7
        shifts = np.arange(t - 1, -1, -1, dtype=np.int64)
        bits = ((v[:, None] >> shifts) & 1).astype(np.uint8)
    return np.packbits(bits.reshape(-1)).tobytes()


def _unpack_bits(data: bytes, count: int, t: int) -> np.ndarray | None:
    """Strict inverse of ``_pack_bits``: exact length, and any padding
    bits past ``count * t`` must be zero.  Values are ``< 2^t`` by
    construction.  Returns None on any non-canonical encoding."""
    if count < 0 or t <= 0 or len(data) != (count * t + 7) // 8:
        return None
    bits = np.unpackbits(np.frombuffer(bytes(data), dtype=np.uint8))
    if bits.size < count * t or bool(np.any(bits[count * t :])):
        return None
    bits_2d = bits[: count * t].reshape(count, t)
    if t <= 8:
        padded = np.zeros(count * 8, dtype=np.uint8)
        padded.reshape(count, 8)[:, 8 - t :] = bits_2d
        return np.packbits(padded).astype(np.int64)
    if t <= 16:
        padded = np.zeros(count * 16, dtype=np.uint8)
        padded.reshape(count, 16)[:, 16 - t :] = bits_2d
        return np.packbits(padded).view(">u2").astype(np.int64)
    weights = 1 << np.arange(t - 1, -1, -1, dtype=np.int64)  # pragma: no cover
    return bits_2d.astype(np.int64) @ weights  # pragma: no cover


def _roundtrip_values(values: np.ndarray, t: int) -> np.ndarray:
    """The stored (decompressed) form of ``values`` at ``t`` bits."""
    return _decompress(_compress(values, t), t)


def _pack_record_body(a: np.ndarray, b: np.ndarray) -> bytes:
    return _pack_bits(_compress(a, _T_A), _T_A) + _pack_bits(_compress(b, _T_B), _T_B)


def _roundtrip_arrays(a: np.ndarray, b: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Decompressed stored form of a fresh/updated (a, b) body, exactly
    as ``apply`` (and ``protect``) would store it."""
    return _roundtrip_values(a, _T_A), _roundtrip_values(b, _T_B)


def _poly_mul(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """Negacyclic product in R_q.  Callers keep inputs < q (or small
    signed digits times values < q), so int64 convolution is exact."""
    conv = np.convolve(np.asarray(a, dtype=np.int64), np.asarray(b, dtype=np.int64))
    folded = conv[:_N].copy()
    folded[: _N - 1] -= conv[_N:]
    return folded % _Q


def _inner_slow(a: np.ndarray, s: np.ndarray) -> np.ndarray:
    total = np.zeros(_N, dtype=np.int64)
    for t in range(_K):
        total = (total + _poly_mul(a[t], s[t])) % _Q
    return total


def _centred(v: np.ndarray) -> np.ndarray:
    """Representatives of Z_q values in (-q/2, q/2]."""
    v = np.asarray(v, dtype=np.int64) % _Q
    return np.where(v <= _HALF_CENTER, v, v - _Q)


# -- FFT multiplication ----------------------------------------------------
# Products are _large_ (< q, hence exact in float64) times _small_
# (|coeff| <= 128).  A length-512 FFT computes the linear convolution;
# its coefficients are integers of magnitude <= 256 * 128 * (q-1) < 2^38,
# far inside float64's exact-integer range, and _folded_coeffs reports
# the deviation from the nearest integer so callers can fall back to
# direct convolution if it ever approaches the rounding threshold.


def _large_spec(polys: np.ndarray) -> np.ndarray:
    """rFFT (n=512) of polynomials with coefficients in [0, q)."""
    arr = np.asarray(polys, dtype=np.int64)
    spec = np.fft.rfft(arr.reshape(-1, _N).astype(np.float64), n=512, axis=-1)
    return spec.reshape(arr.shape[:-1] + (257,))


def _small_spec(polys: np.ndarray) -> np.ndarray:
    """rFFT (n=512) of polynomials with small signed coefficients."""
    return np.fft.rfft(np.asarray(polys, dtype=np.float64), n=512, axis=-1)


def _folded_coeffs(spec: np.ndarray, check: bool = True) -> tuple[np.ndarray, float]:
    """Inverse FFT, round, negacyclic fold.  Returns (coeffs, deviation)
    where deviation is the largest distance from an integer seen (0.0
    when ``check`` is false; callers skip the check only where the
    operand bounds make the FFT rounding error negligible, see
    ``_inner_coeffs``)."""
    conv = np.fft.irfft(np.asarray(spec), n=512, axis=-1)
    if check:
        rounded = np.rint(conv)
        ints = rounded.astype(np.int64)[..., : 2 * _N - 1]
        np.subtract(conv, rounded, out=rounded)
        np.abs(rounded, out=rounded)
        dev = float(rounded.max(initial=0.0)) if conv.size else 0.0
    else:
        np.rint(conv, out=conv)
        ints = conv.astype(np.int64)[..., : 2 * _N - 1]
        dev = 0.0
    # ints is freshly owned, so fold in place on its first-256 view
    # (source columns 256.. are disjoint from destination 0..254).
    folded = ints[..., :_N]
    folded[..., : _N - 1] -= ints[..., _N:]
    return folded, dev


def _inner_coeffs(
    alpha_spec: np.ndarray, s_centred: np.ndarray, check: bool = True
) -> tuple[np.ndarray, float]:
    """Exact (unreduced) inner-product coeffs for stacked alpha spectra
    (..., k, 257) against centred small secret polys (k, 256).  With
    ``check=False`` (only for |s| <= 2, where coefficients stay below
    2^36 and observed FFT errors are <= 5e-6) the deviation check
    is skipped and 0.0 is returned."""
    spec = np.asarray(alpha_spec)
    flat = spec.reshape(-1, spec.shape[-2], 257)
    acc = np.einsum("atf,tf->af", flat, _small_spec(s_centred))
    coeffs, dev = _folded_coeffs(acc, check=check)
    return coeffs.reshape(spec.shape[:-2] + (_N,)), dev


def _inner_coeffs_single(
    a_arr: np.ndarray, s_centred: np.ndarray, check: bool = True
) -> tuple[np.ndarray, float]:
    """``_inner_coeffs`` for one (k, 256) pair, with both operands'
    spectra computed in a single rFFT call."""
    buf = np.empty((2 * _K, _N), dtype=np.float64)
    buf[:_K] = a_arr
    buf[_K:] = s_centred
    spec = np.fft.rfft(buf, n=512, axis=-1)
    acc = (spec[:_K] * spec[_K:]).sum(axis=0)
    coeffs, dev = _folded_coeffs(acc[None], check=check)
    return coeffs[0], dev


def _centred_small(v: np.ndarray) -> tuple[np.ndarray, bool, int]:
    """Centred form of ``v``, whether it is a small operand (<= 128),
    and its largest centred magnitude."""
    arr = np.asarray(v, dtype=np.int64)
    if arr.size and int(arr.min(initial=0)) >= 0 and int(arr.max(initial=0)) < _Q:
        c = np.where(arr <= _HALF_CENTER, arr, arr - _Q)
    else:
        c = _centred(arr)
    maxabs = int(np.abs(c).max(initial=0)) if c.size else 0
    return c, maxabs <= _SMALL_MAX, maxabs


def _inner(a: np.ndarray, s: np.ndarray) -> np.ndarray:
    a_arr = np.asarray(a, dtype=np.int64)
    s_arr = np.asarray(s, dtype=np.int64)
    if a_arr.shape != (_K, _N) or s_arr.shape != (_K, _N):
        return _inner_slow(a_arr, s_arr)
    if int(a_arr.min(initial=0)) < 0 or int(a_arr.max(initial=0)) >= _Q:
        return _inner_slow(a_arr, s_arr)
    s_centred, small, maxabs = _centred_small(s_arr)
    if not small:
        return _inner_slow(a_arr, s_arr)
    coeffs, dev = _inner_coeffs_single(a_arr, s_centred, check=maxabs > 2)
    if dev > _FFT_TOL:
        return _inner_slow(a_arr, s_arr)
    return coeffs % _Q


# -- SHAKE-256 sampling ----------------------------------------------------


def _uniform_mod_q(seed: bytes, count: int) -> np.ndarray:
    """``count`` uniform values in [0, q) from SHAKE-256(seed), by
    rejection sampling 23-bit little-endian chunks (3 bytes, mask)."""
    if count < 0:
        raise ValueError("count must be non-negative")
    out = np.empty(count, dtype=np.int64)
    if count == 0:
        return out
    shake = hashlib.shake_256(bytes(seed))
    filled = 0
    offset = 0
    while filled < count:
        need = count - filled
        draws = need + 64
        # Read the 3-byte chunks as a strided u32 view (stride 3): each
        # u32's 4th byte is the next chunk's first byte, and the 23-bit
        # mask discards it.  The +4 lookahead bytes keep the last read
        # in bounds; the stream offset still advances by draws*3.
        buf = shake.digest(offset + draws * 3 + 4)[offset : offset + draws * 3 + 4]
        offset += draws * 3
        vals = np.ndarray(shape=(draws,), dtype="<u4", buffer=buf, strides=(3,)) & 0x7FFFFF
        vals = vals[vals < _Q]
        take = min(int(vals.size), need)
        out[filled : filled + take] = vals[:take]
        filled += take
    return out


# Per-byte CBD(2) contribution of its two 4-bit groups, MSB first (the
# bit order of the SHAKE stream read by _cbd_from_seed).
_cbd_bits = np.unpackbits(np.arange(256, dtype=np.uint8)).reshape(256, 8).astype(np.int64)
_CBD_BYTE_PAIRS = np.stack(
    [
        _cbd_bits[:, 0] + _cbd_bits[:, 1] - _cbd_bits[:, 2] - _cbd_bits[:, 3],
        _cbd_bits[:, 4] + _cbd_bits[:, 5] - _cbd_bits[:, 6] - _cbd_bits[:, 7],
    ],
    axis=1,
)
del _cbd_bits
_CBD_BYTE_PAIRS_MOD_Q = _CBD_BYTE_PAIRS % _Q


def _cbd_from_seed(seed: bytes, count: int) -> np.ndarray:
    """``count`` centred-binomial CBD(eta=2) values in [-2, 2]."""
    if count < 0:
        raise ValueError("count must be non-negative")
    if count == 0:
        return np.empty(0, dtype=np.int64)
    nbits = count * 4
    buf = hashlib.shake_256(bytes(seed)).digest((nbits + 7) // 8)
    pairs = _CBD_BYTE_PAIRS[np.frombuffer(buf, dtype=np.uint8)]
    return pairs.reshape(-1)[:count]


def _alpha_array(sigma: bytes, i: int, j: int) -> np.ndarray:
    seed = b"rpv-mrcv-alpha" + bytes(sigma) + bytes((i, j))
    return _uniform_mod_q(seed, _K * _N).reshape(_K, _N)


def _error_poly(err_seed: bytes, i: int, j: int) -> np.ndarray:
    seed = b"rpv-mrcv-tok-err" + bytes(err_seed) + bytes((i, j))
    return _cbd_from_seed(seed, _N)


def _error_polys(err_seed: bytes) -> np.ndarray:
    """All token errors (k,l,256) with one table lookup over the joined
    SHAKE streams (identical values to ``_error_poly`` per (i,j))."""
    bufs = [
        hashlib.shake_256(b"rpv-mrcv-tok-err" + bytes(err_seed) + bytes((i, j))).digest((_N * 4 + 7) // 8)
        for i in range(_K)
        for j in range(_L)
    ]
    pairs = _CBD_BYTE_PAIRS[np.frombuffer(b"".join(bufs), dtype=np.uint8)]
    return pairs.reshape(-1)[: _K * _L * _N].reshape(_K, _L, _N)


def _sample_secret() -> np.ndarray:
    # Mod-q table: identical values to CBD-then-%q without a division pass.
    seed = b"rpv-mrcv-sk" + os.urandom(32)
    buf = hashlib.shake_256(seed).digest((_SECRET_COEFFS * 4 + 7) // 8)
    vals = _CBD_BYTE_PAIRS_MOD_Q[np.frombuffer(buf, dtype=np.uint8)].reshape(-1)
    return vals.reshape(_K, _N)


def _message_digest(uid: bytes, x: bytes) -> bytes:
    """SHA-256(len(uid)_8BE || uid || x); same as lweue.message_bits."""
    if len(x) != X_LEN:
        raise ValueError(f"x must be {X_LEN} bytes (Argon2id output)")
    return hashlib.sha256(_len_prefixed(uid) + x).digest()


def _message_poly(uid: bytes, x: bytes) -> np.ndarray:
    digest = _message_digest(uid, x)
    return np.unpackbits(np.frombuffer(digest, dtype=np.uint8)).astype(np.int64)


def _message_bits_from_digest(digest: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(bytes(digest), dtype=np.uint8)).astype(np.int64)


# -- tokens ----------------------------------------------------------------


def _build_token(new_epoch: int, sigma: bytes, betas: np.ndarray) -> bytes:
    # Callers pass betas already reduced mod q.
    return bytes([_TOKEN_VERSION]) + int(new_epoch).to_bytes(8, "big") + bytes(sigma) + _pack_canonical(betas)


def _parse_token(token: Any) -> tuple[int, bytes, np.ndarray] | None:
    if not isinstance(token, (bytes, bytearray, memoryview)):
        return None
    tok = bytes(token)
    if len(tok) != _TOKEN_SIZE or tok[0] != _TOKEN_VERSION:
        return None
    new_epoch = int.from_bytes(tok[1:9], "big")
    sigma = tok[9:41]
    betas_flat = _unpack_values(tok[41:], _TOKEN_BETAS)
    if int(betas_flat.max()) >= _Q:  # non-canonical encoding
        return None
    betas = betas_flat.reshape(_K, _L, _N)
    return new_epoch, sigma, betas


def _token_header_ok(token: Any, expected_epoch: int) -> bool:
    """Header/length check only (no beta unpacking): bytes-like, exact
    length, version byte, and the linking (new) epoch.  Used by
    ``_history_ok`` so validating a long token history stays cheap;
    full canonical/beta checks happen when a token is actually applied
    or used for derivation (``_parse_token``)."""
    if not isinstance(token, (bytes, bytearray, memoryview)):
        return False
    tok = bytes(token)
    if len(tok) != _TOKEN_SIZE or tok[0] != _TOKEN_VERSION:
        return False
    return int.from_bytes(tok[1:9], "big") == expected_epoch


def _alpha_entry(sigma: bytes) -> np.ndarray:
    """Alpha FFT spectra (k,l,k,257) for ``sigma``, cached.  Alpha is a
    public function of sigma only.  Blocks are written straight into
    the FFT input buffer (no stacked int64 copy)."""
    key = bytes(sigma)
    hit = _cache_get(_alpha_cache, key)
    if hit is not None:
        return hit
    flat = np.empty((_K * _L * _K, _N), dtype=np.float64)
    idx = 0
    for i in range(_K):
        for j in range(_L):
            flat[idx : idx + _K] = _alpha_array(key, i, j)
            idx += _K
    spec = np.fft.rfft(flat, n=512, axis=-1).reshape(_K, _L, _K, 257)
    _cache_put(_alpha_cache, key, spec)
    return spec


def _token_entry(tok: bytes) -> tuple[bytes, np.ndarray, np.ndarray] | None:
    """(sigma, betas int32 (k,l,256), beta FFT spectra) for a token,
    cached by the full token bytes; None when the token is malformed
    (exactly the ``_parse_token`` rejection cases)."""
    hit = _cache_get(_token_cache, tok)
    if hit is not None:
        return hit
    parsed = _parse_token(tok)
    if parsed is None:
        return None
    _epoch, sigma, betas = parsed
    entry = (sigma, betas.astype(np.int32), _large_spec(betas))
    _cache_put(_token_cache, tok, entry)
    return entry


def _make_token(s_old: np.ndarray, s_new: np.ndarray, new_epoch: int) -> bytes:
    sigma = os.urandom(32)
    err_seed = os.urandom(32)  # secret; discarded, never derived from sigma
    alpha_spec = _alpha_entry(sigma)
    s_new_arr = np.asarray(s_new, dtype=np.int64)
    inner_coeffs: np.ndarray | None = None
    if s_new_arr.shape == (_K, _N):
        s_centred, small, maxabs = _centred_small(s_new_arr)
        if small:
            coeffs, dev = _inner_coeffs(alpha_spec, s_centred, check=maxabs > 2)
            if dev <= _FFT_TOL:
                inner_coeffs = coeffs
    if inner_coeffs is None:
        inner_coeffs = np.stack(
            [_inner_slow(_alpha_array(sigma, i, j), s_new_arr) for i in range(_K) for j in range(_L)]
        ).reshape(_K, _L, _N)
    errors = _error_polys(err_seed)
    term = np.asarray(s_old, dtype=np.int64)[:, None, :] * _POWERS[None, :, None]
    betas = inner_coeffs
    betas += errors
    betas += term
    betas %= _Q
    token = _build_token(new_epoch, sigma, betas)
    _cache_put(_token_cache, token, (sigma, betas.astype(np.int32), _large_spec(betas)))
    return token


def _token_links(token: bytes, s_old: np.ndarray, s_new: np.ndarray) -> bool:
    """Check beta_ij - <alpha_ij, s_new> - B^j s_old[i] is a CBD error."""
    if not isinstance(token, (bytes, bytearray, memoryview)):
        return False
    entry = _token_entry(bytes(token))
    if entry is None:
        return False
    sigma, betas, _beta_spec = entry
    s_new_arr = np.asarray(s_new, dtype=np.int64)
    s_old_arr = np.asarray(s_old, dtype=np.int64)
    inner_coeffs: np.ndarray | None = None
    if s_new_arr.shape == (_K, _N) and s_old_arr.shape == (_K, _N):
        s_centred, small, maxabs = _centred_small(s_new_arr)
        if small:
            alpha_spec = _alpha_entry(sigma)
            coeffs, dev = _inner_coeffs(alpha_spec, s_centred, check=maxabs > 2)
            if dev <= _FFT_TOL:
                inner_coeffs = coeffs
    if inner_coeffs is None:
        for i in range(_K):
            for j in range(_L):
                alpha = _alpha_array(sigma, i, j)
                residual = (betas[i, j] - _inner_slow(alpha, s_new_arr) - ((_BASE**j) * s_old_arr[i])) % _Q
                if int(np.abs(_centred(residual)).max(initial=0)) > 2:
                    return False
        return True
    term = s_old_arr[:, None, :] * _POWERS[None, :, None]
    centred = _centred(betas.astype(np.int64) - inner_coeffs - term)
    return int(np.abs(centred).max(initial=0)) <= 2


def _derive_previous_secret(s_new: np.ndarray, token: bytes) -> np.ndarray:
    """Backward derivation: s_old from s_new and the token linking them.

    Raises ValueError on a malformed token or when the recovered
    coefficients/remainders fall outside the CBD(2) range, which for an
    honest token never happens.
    """
    if not isinstance(token, (bytes, bytearray, memoryview)):
        raise ValueError("malformed token")
    entry = _token_entry(bytes(token))
    if entry is None:
        raise ValueError("malformed token")
    sigma, betas, _beta_spec = entry
    s_new_arr = np.asarray(s_new, dtype=np.int64)
    coeffs: np.ndarray | None = None
    if s_new_arr.shape == (_K, _N):
        s_centred, small, maxabs = _centred_small(s_new_arr)
        if small:
            alpha_spec = _alpha_entry(sigma)
            top_coeffs, dev = _inner_coeffs(alpha_spec[:, _L - 1], s_centred, check=maxabs > 2)
            if dev <= _FFT_TOL:
                coeffs = top_coeffs
    if coeffs is None:
        coeffs = np.stack([_inner_slow(_alpha_array(sigma, i, _L - 1), s_new_arr) for i in range(_K)])
    return _quot_from_coeffs(betas[:, _L - 1], coeffs) % _Q


def _quot_from_coeffs(betas_top: np.ndarray, coeffs: np.ndarray) -> np.ndarray:
    """Centred quotient (in [-2, 2] when no error) of
    (beta_top - <alpha_top, s>) / B^(l-1), raising ValueError when the
    quotient or remainder leaves the CBD(2) range."""
    top = _BASE ** (_L - 1)  # 2^16
    diff = _centred(betas_top.astype(np.int64) - coeffs)
    # Round half away from zero as quot_mag with the sign of diff (the
    # same quotient as the per-sign formula, one division instead of two).
    quot_mag = (np.abs(diff) + top // 2) // top
    quot = np.where(diff >= 0, quot_mag, -quot_mag)
    rem = diff - quot * top
    if int(np.abs(quot).max(initial=0)) > 2 or int(np.abs(rem).max(initial=0)) > 2:
        raise ValueError("token does not match s_new (backward derivation out of range)")
    return quot


def _derive_previous_centred(s_centred: np.ndarray, token: Any) -> np.ndarray:
    """Backward derivation in centred form for the verify/rekey loops:
    ``s_centred`` must lie in [-2, 2] (validated keys and previous
    derivations guarantee this), and the result is the centred previous
    secret, ready for the next step without re-centring/re-modding."""
    if not isinstance(token, (bytes, bytearray, memoryview)):
        raise ValueError("malformed token")
    entry = _token_entry(bytes(token))
    if entry is None:
        raise ValueError("malformed token")
    # The unchecked FFT below is exact only for |s| <= 2; enforce it
    # rather than trust every caller.
    if bool(np.any((s_centred > 2) | (s_centred < -2))):
        raise ValueError("secret is not a CBD(2) secret")
    sigma, betas, _beta_spec = entry
    alpha_spec = _alpha_entry(sigma)
    coeffs, _dev = _inner_coeffs(alpha_spec[:, _L - 1], s_centred, check=False)
    return _quot_from_coeffs(betas[:, _L - 1], coeffs)


def _decompose(a_i: np.ndarray) -> np.ndarray:
    """Balanced base-256 digits (3, 256) in [-128, 128) of centred a_i."""
    c = _centred(np.asarray(a_i, dtype=np.int64) % _Q)
    d0 = ((c + 128) % 256) - 128
    rem = (c - d0) // 256
    d1 = ((rem + 128) % 256) - 128
    d2 = (rem - d1) // 256
    return np.stack([d0, d1, d2])


def _decompose_all(a: np.ndarray) -> np.ndarray:
    """Balanced base-256 digits of every centred ``a`` row, flattened
    i-major to (k*l, 256) in [-128, 128); same digits as ``_decompose``
    applied row-wise.  Precondition: values in [0, q) (all callers pass
    parsed or freshly reduced rows; ``_apply_body`` checks).  Digit
    extraction uses &255 / >>8 instead of %256 / //256: c - d0 is an
    exact multiple of 256, so the arithmetic shift is exact."""
    v = np.asarray(a, dtype=np.int64)
    c = np.where(v <= _HALF_CENTER, v, v - _Q)
    d0 = ((c + 128) & 0xFF) - 128
    q1 = (c - d0) >> 8
    d1 = ((q1 + 128) & 0xFF) - 128
    d2 = (q1 - d1) >> 8
    return np.stack([d0, d1, d2], axis=-2).reshape(-1, _N)


def _apply_body_slow(
    a: np.ndarray, b: np.ndarray, sigma: bytes, betas: np.ndarray
) -> tuple[np.ndarray, np.ndarray]:
    a_new = np.zeros((_K, _N), dtype=np.int64)
    b_new = (np.asarray(b, dtype=np.int64) % _Q).copy()
    for i in range(_K):
        digits = _decompose(a[i])
        for j in range(_L):
            d = digits[j]
            if not bool(np.any(d)):
                continue
            alpha = _alpha_array(sigma, i, j)
            for t in range(_K):
                a_new[t] = (a_new[t] - _poly_mul(d, alpha[t])) % _Q
            b_new = (b_new - _poly_mul(d, betas[i, j])) % _Q
    return a_new, b_new


def _apply_with_specs(
    a: np.ndarray,
    b: np.ndarray,
    alpha_spec: np.ndarray,
    beta_spec: np.ndarray,
    slow_args: tuple[bytes, np.ndarray],
) -> tuple[np.ndarray, np.ndarray]:
    """One key switch in the FFT domain: digit spectra are multiplied
    against the cached alpha/beta spectra and accumulated there, so a
    single inverse transform (k+1 polys) finishes the switch."""
    digits = _decompose_all(a)
    d_spec = _small_spec(digits)
    acc_a = np.einsum("if,itf->tf", d_spec, alpha_spec.reshape(_K * _L, _K, 257))
    acc_b = np.einsum("if,if->f", d_spec, beta_spec.reshape(_K * _L, 257))
    acc = np.concatenate([acc_a, acc_b[None]], axis=0)
    coeffs, dev = _folded_coeffs(acc)
    if dev > _FFT_TOL:
        return _apply_body_slow(a, b, slow_args[0], slow_args[1])
    a_new = (-coeffs[:_K]) % _Q
    b_new = (np.asarray(b, dtype=np.int64) % _Q - coeffs[_K]) % _Q
    return a_new, b_new


def _apply_body(
    a: np.ndarray, b: np.ndarray, sigma: bytes, betas: np.ndarray
) -> tuple[np.ndarray, np.ndarray]:
    a_arr = np.asarray(a, dtype=np.int64)
    betas_arr = np.asarray(betas, dtype=np.int64)
    if (
        a_arr.shape != (_K, _N)
        or betas_arr.shape != (_K, _L, _N)
        or int(a_arr.min(initial=0)) < 0
        or int(a_arr.max(initial=0)) >= _Q
        or int(betas_arr.min(initial=0)) < 0
        or int(betas_arr.max(initial=0)) >= _Q
    ):
        return _apply_body_slow(a_arr, b, sigma, betas_arr)
    alpha_spec = _alpha_entry(sigma)
    return _apply_with_specs(a_arr, b, alpha_spec, _large_spec(betas_arr), (bytes(sigma), betas_arr))


def _apply_token_arrays(a: np.ndarray, b: np.ndarray, token: Any) -> tuple[np.ndarray, np.ndarray]:
    """Array-domain key switch for a stored token (used by verify/rekey so
    intermediate records are never packed/unpacked between epochs)."""
    if not isinstance(token, (bytes, bytearray, memoryview)):
        raise ValueError("malformed token")
    entry = _token_entry(bytes(token))
    if entry is None:
        raise ValueError("malformed token")
    sigma, betas, beta_spec = entry
    alpha_spec = _alpha_entry(sigma)
    return _apply_with_specs(a, b, alpha_spec, beta_spec, (sigma, betas))


# -- record layout ---------------------------------------------------------


def _build_record(c: int, body: bytes) -> bytes:
    return bytes([_VERSION]) + int(c).to_bytes(8, "big") + bytes(body)


def _parse_record(record: Any) -> tuple[int, np.ndarray, np.ndarray] | None:
    """Strict parse: (creation epoch, decompressed a, decompressed b),
    or None if malformed (wrong length/version, or a non-canonical
    compressed encoding)."""
    if not isinstance(record, (bytes, bytearray, memoryview)):
        return None
    rec = bytes(record)
    if len(rec) != _RECORD_SIZE or rec[0] != _VERSION:
        return None
    c = int.from_bytes(rec[1:9], "big")
    a_vals = _unpack_bits(rec[_HEADER_LEN : _HEADER_LEN + _A_BYTES], _K * _N, _T_A)
    b_vals = _unpack_bits(rec[_HEADER_LEN + _A_BYTES : _HEADER_LEN + _BODY_BYTES], _N, _T_B)
    if a_vals is None or b_vals is None:
        return None
    return c, _decompress(a_vals, _T_A).reshape(_K, _N), _decompress(b_vals, _T_B)


def _parse_record_header(record: Any) -> tuple[int, bytes] | None:
    if not isinstance(record, (bytes, bytearray, memoryview)):
        return None
    rec = bytes(record)
    if len(rec) != _RECORD_SIZE or rec[0] != _VERSION:
        return None
    return int.from_bytes(rec[1:9], "big"), rec[_HEADER_LEN:]


def _deterministic_arrays_from_m(s: np.ndarray, m_digest: bytes) -> tuple[np.ndarray, np.ndarray]:
    """(a, b) arrays of the deterministic body for digest ``m`` under ``s``."""
    if len(m_digest) != 32:
        raise ValueError("message digest must be 32 bytes")
    s_arr = np.asarray(s, dtype=np.int64)
    if s_arr.shape != (_K, _N) or int(s_arr.min(initial=0)) < 0 or int(s_arr.max(initial=0)) >= _Q:
        s_arr = s_arr % _Q
    k_fo = hashlib.sha256(_FO_DOMAIN + _pack_canonical(s_arr)).digest()
    rho = hmac.new(k_fo, bytes(m_digest), hashlib.sha256).digest()
    a = _uniform_mod_q(b"rpv-mrcv-enc-a" + rho, _K * _N).reshape(_K, _N)
    e = _cbd_from_seed(b"rpv-mrcv-enc-e" + rho, _N)
    m = _message_bits_from_digest(m_digest)
    # s_arr is already reduced mod q, so its centred form needs no re-mod;
    # fall back to the checked _inner for non-small secrets.
    s_centred = np.where(s_arr <= _HALF_CENTER, s_arr, s_arr - _Q)
    inner: np.ndarray | None = None
    maxabs = int(np.abs(s_centred).max(initial=0)) if s_centred.size else 0
    if s_arr.shape == (_K, _N) and maxabs <= _SMALL_MAX:
        coeffs, dev = _inner_coeffs_single(a, s_centred, check=maxabs > 2)
        if dev <= _FFT_TOL:
            inner = coeffs % _Q
    if inner is None:
        inner = _inner(a, s_arr)
    b = (inner + e + _HALF * m) % _Q
    return a, b


def _deterministic_body_from_m(s: np.ndarray, m_digest: bytes) -> bytes:
    """Deterministic body for message digest ``m`` under secret ``s``.

    Shared by protect/verify/rekey: ``rho`` is keyed by ``m`` alone, so
    any of them can recompute the body given only ``s`` and ``m``.
    """
    a, b = _deterministic_arrays_from_m(s, m_digest)
    return _pack_record_body(a, b)


def _deterministic_body(s: np.ndarray, uid: bytes, x: bytes) -> bytes:
    return _deterministic_body_from_m(s, _message_digest(uid, x))


def _decrypt_poly_bits(s: np.ndarray, a: np.ndarray, b: np.ndarray) -> bytes:
    """Round b - <a, s> to the nearest of {0, q/2} (circular)."""
    v = (np.asarray(b, dtype=np.int64) - _inner(a, s)) % _Q
    dist0 = np.minimum(v, _Q - v)
    gap = np.abs(v - _HALF)
    dist1 = np.minimum(gap, _Q - gap)
    bits = (dist1 < dist0).astype(np.uint8)
    return np.packbits(bits).tobytes()


def _validated_secret(key: Any) -> np.ndarray | None:
    """The key's secret array when the whole key history is valid (the
    ``_history_ok`` checks), else None.  Lets callers validate and use
    the secret without unpacking it twice.  With values < q already
    established, centred coefficients lie in [-2, 2] exactly when
    arr <= 2 or arr >= q-2."""
    if not isinstance(key, MRCVKey):
        return None
    try:
        epoch = key.epoch
        if type(epoch) is not int or epoch < 0:
            return None
        if not isinstance(key.s, (bytes, bytearray, memoryview)):
            return None
        if len(key.s) != _SECRET_BYTES:
            return None
        arr = _unpack_values(bytes(key.s), _SECRET_COEFFS)
        if int(arr.max()) >= _Q:
            return None
        if bool(((arr > 2) & (arr < _Q - 2)).any()):
            return None
        toks = key.issued_tokens
        if not isinstance(toks, (tuple, list)) or len(toks) != epoch:
            return None
        for idx, tok in enumerate(toks):
            if not _token_header_ok(tok, idx + 1):
                return None
        return arr.reshape(_K, _N)
    except Exception:
        return None


def _history_ok(key: Any) -> bool:
    return _validated_secret(key) is not None


@dataclass(frozen=True)
class MRCVKey:
    """Immutable ModuleRCV key for the current epoch ``epoch``.

    Holds only the current secret ``s`` (packed coefficients, 3 bytes
    little-endian each, values in ``[0, q)``; see the ``secret``
    property for the array form) plus ``issued_tokens`` -- the token
    linking epoch ``i`` to ``i+1`` at index ``i``, so
    ``len(issued_tokens) == epoch``.  Older secrets are not stored;
    they are derived backwards from ``s`` and the tokens (see the
    module docstring for the backward leak this implies).
    """

    epoch: int
    s: bytes
    issued_tokens: tuple[bytes, ...]

    @property
    def secret(self) -> np.ndarray:
        """The epoch secret as a fresh (k, 256) int64 array in [0, q)."""
        return _unpack_values(bytes(self.s), _SECRET_COEFFS).reshape(_K, _N)


def validate_token_chain(epoch: int, s: bytes, tokens: tuple[bytes, ...]) -> None:
    """Verify every token links the secret pair it claims to link.

    ``resume`` only checks token parsing/headers, so a token from a
    different chain would load.  Walk backwards from the current
    secret: deriving each previous secret from the current one and
    its token fails (or yields a secret the token does not link) for
    a foreign token.  Cost is linear in the epoch and paid only at
    load/startup (measured ~0.2 s for 50 epochs); a state with zero
    tokens is trivially consistent.

    Raises :class:`ValueError` if the chain is inconsistent (or a
    token/secret cannot even be unpacked for the walk).
    """
    if not tokens:
        return
    s_new = MRCVKey(epoch=epoch, s=bytes(s), issued_tokens=tuple(tokens)).secret
    try:
        for idx in range(epoch - 1, -1, -1):
            token = tokens[idx]
            s_old = _derive_previous_secret(s_new, token)
            if not _token_links(token, s_old, s_new):
                raise ValueError("token chain is inconsistent")
            s_new = s_old
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("token chain is inconsistent") from exc


class ModuleRCV:
    """ModuleRCV: RCV exact recomputation over Module-LWE key switching."""

    info = SchemeInfo(
        name="ModuleRCV over Module-LWE",
        ciphertext_independent=True,
        post_quantum=True,
        integrity=True,
        unidirectional=True,
        notes=(
            "Integrity comes from exact recomputation: verify rebuilds the "
            "one record the key holder expects for (uid, x) -- deterministic "
            "Module-LWE encryption at the record's creation epoch, then the "
            "deterministic keyless key-switch for every token up to the "
            "key's epoch -- and compares byte for byte, so any tampered, "
            "skipped or wrongly updated record is rejected however it "
            "decrypts. Verify cost grows with epochs since creation or "
            "refresh; refresh() at login keeps it small. "
            "Unidirectional is backward-leak unidirectional: an old key "
            "plus the token does NOT give the new key (that would need "
            "solving Module-LWE), but the new key plus the token DOES give "
            "the old key, s_old[i] = round((beta_{i,2} - <alpha_{i,2}, "
            "s_new>) centred / 2^16), and likewise down the chain. So if "
            "the key holder is compromised at epoch e, every older "
            "snapshot (any epoch <= e) is exposed; expired-key leaks alone "
            "do not expose current records. "
            "Determinism leak: the same uid and password within an epoch "
            "give byte-identical records. "
            "Retired-secret sensitivity: anyone holding a retired "
            "epoch-c secret plus the public tokens can offline-attack "
            "records created at epoch <= c and forge records claiming "
            "creation epoch c that verify under the newest key, so "
            "without rekey() plus retiring old creation epochs at the "
            "caller, a retired secret stays sensitive for records "
            "created at or before its epoch (rotation alone heals only "
            "users who log in). "
            "Rollback is not prevented: a database keeping an old record "
            "and applying later tokens produces a valid record for the old "
            "password after a change (needs key-holder state, "
            "section 4.3 of research/02-threat-model.md in the research "
            "repository pq-rotatable-password-verifiers). "
            "Security level measured with the lattice estimator "
            "(scripts/lattice_estimate.py): about 177 bits classical for "
            "records and tokens, flattened to plain LWE (n = 1280); "
            "unaudited by humans. "
            "Stored records are compressed (11 bits per a coefficient, "
            "7 per b; 1,993 bytes), and the compression plus key-switch "
            "noise grows to a measured std of about 192k after 16 "
            "rotations without rekey, against a q/4 ~= 2.1 million "
            "margin (estimated decryption failure at most 2^-64 per "
            "record at 16 rotations; see scripts/noise_budget.py). "
            "Rekey at least every 16 rotations: rekey() decrypts, so "
            "it depends on the noise, while verify() recomputes "
            "byte-exactly (re-compressing as the database does) and "
            "does not, and login refresh() likewise resets the noise "
            "without decrypting. A rekeyed record carries only its "
            "fresh compression and CBD error."
        ),
    )

    def __init__(self) -> None:
        """Fresh chain state; each keygen() advances it by one epoch."""
        self._head_s: np.ndarray | None = None
        self._tokens: list[bytes] = []
        self._next_epoch = 0

    @classmethod
    def resume(cls, epoch: int, s: bytes, issued_tokens: tuple[bytes, ...] | list[bytes]) -> ModuleRCV:
        """Rebuild chain state from persisted (epoch, secret, tokens) so
        the next keygen() continues the same chain. Raises ValueError on
        malformed persisted state."""
        if type(epoch) is not int or epoch < 0:
            raise ValueError("epoch must be a non-negative int")
        if not isinstance(s, (bytes, bytearray, memoryview)) or len(s) != _SECRET_BYTES:
            raise ValueError(f"s must be {_SECRET_BYTES} packed bytes")
        arr = _unpack_values(bytes(s), _SECRET_COEFFS)
        centred = _centred(arr)
        if int(arr.max()) >= _Q or int(centred.min()) < -2 or int(centred.max()) > 2:
            raise ValueError("s coefficients are not a CBD secret")
        if isinstance(issued_tokens, (bytes, str)) or issued_tokens is None:
            raise ValueError("issued_tokens must be a sequence of token bytes")
        toks = tuple(issued_tokens)
        if len(toks) != epoch:
            raise ValueError("len(issued_tokens) must equal epoch")
        for idx, tok in enumerate(toks):
            parsed = _parse_token(tok)
            if parsed is None or parsed[0] != idx + 1:
                raise ValueError(f"token {idx} is malformed or out of sequence")
        inst = cls()
        inst._head_s = arr.reshape(_K, _N)
        inst._tokens = [bytes(t) for t in toks]
        inst._next_epoch = epoch + 1
        return inst

    # -- VerifierScheme protocol ------------------------------------------

    def keygen(self) -> MRCVKey:
        """Return the next epoch's key: a fresh CBD secret plus the token
        from the previous secret, which is stored into the new key."""
        s_new = _sample_secret()
        epoch = self._next_epoch
        if self._head_s is not None:
            self._tokens.append(_make_token(self._head_s, s_new, epoch))
        self._head_s = s_new.copy()
        self._next_epoch += 1
        return MRCVKey(
            epoch=epoch,
            s=_pack_canonical(s_new),
            issued_tokens=tuple(self._tokens),
        )

    def protect(self, key: MRCVKey, uid: bytes, x: bytes) -> bytes:
        """Deterministic record for (uid, x) created at ``key.epoch``."""
        if not isinstance(key, MRCVKey):
            raise TypeError("key must be an MRCVKey from this scheme's keygen()")
        s = _validated_secret(key)
        if s is None:
            raise ValueError("MRCVKey history is not consecutive from epoch 0")
        uid = _bytes_like(uid, "uid")
        x = _bytes_like(x, "x")
        if len(x) != X_LEN:
            raise ValueError(f"x must be {X_LEN} bytes (Argon2id output)")
        return _build_record(key.epoch, _deterministic_body(s, uid, x))

    def verify(self, key: MRCVKey, uid: bytes, x: bytes, record: bytes) -> bool:
        """Exact-recomputation check.  Returns False on any malformation
        and never raises."""
        try:
            return self._verify(key, uid, x, record)
        except Exception:
            return False

    def header(self, record: bytes) -> bytes:
        return b""

    def tokens(self, old_key: MRCVKey, new_key: MRCVKey, headers: list[bytes]) -> list[bytes]:
        """The single stored token linking ``old_key`` to ``new_key``,
        repeated once per header.  Non-consecutive or mixed-chain keys
        are rejected (the token must actually key-switch these secrets:
        every residual beta_ij - <alpha_ij, s_new> - B^j s_old[i] must be
        a CBD(2) error)."""
        if not isinstance(old_key, MRCVKey) or not isinstance(new_key, MRCVKey):
            raise TypeError("keys must be MRCVKeys from this scheme's keygen()")
        s_old = _validated_secret(old_key)
        s_new = _validated_secret(new_key)
        if s_old is None or s_new is None:
            raise ValueError("MRCVKey history is not consecutive from epoch 0")
        if new_key.epoch != old_key.epoch + 1:
            raise ValueError(f"non-consecutive keys: epoch {old_key.epoch} -> {new_key.epoch}")
        if tuple(old_key.issued_tokens) != tuple(new_key.issued_tokens[: old_key.epoch]):
            raise ValueError("keys are not consecutive keys from the same chain")
        token = new_key.issued_tokens[old_key.epoch]
        if not _token_links(token, s_old, s_new):
            raise ValueError("keys are not consecutive keys from the same chain")
        return [token] * len(headers)

    def apply(self, token: bytes, record: bytes) -> bytes:
        """DB side of rotation: deterministic key switch, no key needed,
        creation epoch kept."""
        token = _bytes_like(token, "token")
        entry = _token_entry(token)
        if entry is None:
            raise ValueError(f"expected {_TOKEN_SIZE} token bytes, got {len(token)}")
        parsed = _parse_record(record)
        if parsed is None:
            raise ValueError("malformed record")
        c, a, b = parsed
        sigma, betas, beta_spec = entry
        alpha_spec = _alpha_entry(sigma)
        a_new, b_new = _apply_with_specs(a, b, alpha_spec, beta_spec, (sigma, betas))
        return _build_record(c, _pack_record_body(a_new, b_new))

    def refresh(self, key: MRCVKey, uid: bytes, x: bytes, record: bytes) -> bytes | None:
        """If ``record`` verifies, return a fresh record created at
        ``key.epoch`` (used at login to keep verify cost small);
        otherwise return None."""
        if not self.verify(key, uid, x, record):
            return None
        return self.protect(key, uid, x)

    def rekey(self, key: MRCVKey, record: bytes) -> bytes | None:
        """Keyed rekey without the password: recreate ``record`` (which
        must already be brought forward to ``key.epoch`` with the public
        tokens) as a fresh deterministic record created at
        ``key.epoch``.

        Decrypts with the current secret to get the message digest
        ``m'``, recomputes the deterministic record at the creation
        epoch ``c`` from ``m'`` (secret derived backwards as in
        ``verify``), applies tokens ``c..epoch-1`` and requires a
        byte-exact ``compare_digest`` match; only then is a fresh record
        for ``m'`` at the current epoch returned.  Any modified record
        therefore yields ``None`` whatever it decrypts to, so a caller
        (e.g. a database) submitting tampered records learns nothing.
        Never raises on malformed input: returns ``None``.
        """
        try:
            return self._rekey(key, record)
        except Exception:
            return None

    def _rekey(self, key: MRCVKey, record: bytes) -> bytes | None:
        s_current = _validated_secret(key)
        if s_current is None:
            return None
        record = _bytes_like(record, "record")
        parsed = _parse_record(record)
        if parsed is None:
            return None
        c, a, b = parsed
        if c > key.epoch:
            return None
        m_prime = _decrypt_poly_bits(s_current, a, b)
        if len(m_prime) != 32:
            return None
        # Validated secrets are CBD: keep the backward chain centred.
        s_c = np.where(s_current <= _HALF_CENTER, s_current, s_current - _Q)
        for epoch in range(key.epoch, c, -1):
            s_c = _derive_previous_centred(s_c, key.issued_tokens[epoch - 1])
        a_cur, b_cur = _deterministic_arrays_from_m(s_c, m_prime)
        a_cur, b_cur = _roundtrip_arrays(a_cur, b_cur)
        for epoch in range(c, key.epoch):
            a_cur, b_cur = _apply_token_arrays(a_cur, b_cur, key.issued_tokens[epoch])
            a_cur, b_cur = _roundtrip_arrays(a_cur, b_cur)
        current = _build_record(c, _pack_record_body(a_cur, b_cur))
        if not hmac.compare_digest(current, record):
            return None
        return _build_record(key.epoch, _deterministic_body_from_m(s_current, m_prime))

    def decrypt_bits(self, key: MRCVKey, record: bytes) -> bytes:
        """Test-only decryption under ``key``'s epoch secret: round
        ``b - <a, s>`` to the nearest of {0, q/2}.  Not used by verify."""
        if not isinstance(key, MRCVKey):
            raise TypeError("key must be an MRCVKey from this scheme's keygen()")
        s = _validated_secret(key)
        if s is None:
            raise ValueError("MRCVKey history is not consecutive from epoch 0")
        parsed = _parse_record(record)
        if parsed is None:
            raise ValueError("malformed record")
        _c, a, b = parsed
        return _decrypt_poly_bits(s, a, b)

    # -- internals ----------------------------------------------------------

    def _verify(self, key: MRCVKey, uid: bytes, x: bytes, record: bytes) -> bool:
        s_current = _validated_secret(key)
        if s_current is None:
            return False
        uid = _bytes_like(uid, "uid")
        x = _bytes_like(x, "x")
        if len(x) != X_LEN:
            return False
        record = _bytes_like(record, "record")
        parsed = _parse_record_header(record)
        if parsed is None:
            return False
        c, _body = parsed
        if c > key.epoch:
            return False
        s_c = np.where(s_current <= _HALF_CENTER, s_current, s_current - _Q)
        for epoch in range(key.epoch, c, -1):
            s_c = _derive_previous_centred(s_c, key.issued_tokens[epoch - 1])
        a_cur, b_cur = _deterministic_arrays_from_m(s_c, _message_digest(uid, x))
        a_cur, b_cur = _roundtrip_arrays(a_cur, b_cur)
        for epoch in range(c, key.epoch):
            a_cur, b_cur = _apply_token_arrays(a_cur, b_cur, key.issued_tokens[epoch])
            a_cur, b_cur = _roundtrip_arrays(a_cur, b_cur)
        current = _build_record(c, _pack_record_body(a_cur, b_cur))
        return hmac.compare_digest(current, record)
