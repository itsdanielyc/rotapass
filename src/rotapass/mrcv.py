"""ModuleRCV: RCV exact recomputation over Module-LWE with key switching.

RCV's idea (see the research repository,
pq-rotatable-password-verifiers) needs no decryption at login, so the
stored record cannot leak the secret through login answers. RCV sits on
plain-LWE LWEUE, which costs about 1 MB per record and whose updates are
bi-directional (old key + token gives the new key). ModuleRCV keeps the
same exact-recomputation shell but replaces the base scheme with a
Module-LWE updatable encryption whose updates are key switches, so a
record is 4,617 bytes and updates are one-way in the forward direction.

Ring and parameters: ``R_q = Z_q[X]/(X^256+1)`` with ``q = 8380417``
(the ML-DSA prime), module rank ``k = 5`` (dimension ``n = 1280``).
Polynomials are NumPy int64 arrays with coefficients in ``[0, q)``;
multiplication is ``np.convolve`` followed by the negacyclic fold
``res[:256] - res[256:]`` mod ``q`` (inputs below ``q`` keep every
intermediate below ``2^63``).  All randomness comes from SHAKE-256:
uniform mod-``q`` values by rejection sampling of 23-bit little-endian
chunks (3 bytes, mask ``0x7FFFFF``, reject ``>= q``) and centred
binomial errors/secrets with ``eta = 2`` as in ML-KEM (coefficients in
``[-2, 2]``).  Seeds are domain-separated; fresh secrets and token
errors come from ``os.urandom(32)`` seeds that are discarded after use.

Record layout: ``version (1 byte, 0x01) || creation epoch c (8 bytes BE)
|| body``, where ``body = a (k polys) || b``, each coefficient packed
as 3 bytes little-endian.  The creation epoch never changes under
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
``beta_ij = <alpha_ij, s_new> + e_ij + B^j * s_old[i]``.  Token layout:
``version (1 byte) || new epoch (8 bytes BE) || sigma (32 bytes) ||
all beta_ij packed`` (11,561 bytes).  ``apply`` is deterministic and
keyless: centring each ``a_i`` and splitting it into balanced base-256
digits ``d_ij`` in ``[-128, 128)`` with ``a_i = sum_j d_ij B^j``, it
sets ``a' = -sum_ij d_ij * alpha_ij`` and ``b' = b - sum_ij
d_ij * beta_ij``, so ``b' - <a', s_new> = b - <a, s_old> - sum_ij
d_ij * e_ij``.  Decryption (test-only, ``decrypt_bits``) rounds
``b - <a, s>`` to the nearest of ``{0, q/2}``.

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
``c``, applies the tokens ``c..e-1``, and compares byte for byte with
``hmac.compare_digest``; its cost grows with epochs since creation, so
``refresh`` at login keeps it small (and ``rekey`` resets the noise: a
rekeyed record carries only its fresh CBD(2) error).  Verification never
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
from dataclasses import dataclass
from typing import Any

import numpy as np

from .interface import X_LEN, SchemeInfo

__all__ = ["MRCVKey", "ModuleRCV"]

_N = 256  # ring degree
_Q = 8380417  # ML-DSA prime
_K = 5  # module rank
_L = 3  # balanced base-2^8 digits per coefficient
_BASE = 256
_HALF = _Q // 2  # message offset floor(q/2) = 4190208
_HALF_CENTER = (_Q - 1) // 2  # centred representatives lie in (-q/2, q/2]

_VERSION = 1
_TOKEN_VERSION = 1
_HEADER_LEN = 1 + 8  # version byte || creation epoch (8 bytes BE)
_FO_DOMAIN = b"rpv-mrcv-fo"

_SECRET_COEFFS = _K * _N
_SECRET_BYTES = _SECRET_COEFFS * 3
_BODY_COEFFS = (_K + 1) * _N
_BODY_BYTES = _BODY_COEFFS * 3
_RECORD_SIZE = _HEADER_LEN + _BODY_BYTES
_TOKEN_BETAS = _K * _L * _N
_TOKEN_SIZE = 1 + 8 + 32 + _TOKEN_BETAS * 3


def _len_prefixed(uid: bytes) -> bytes:
    return len(uid).to_bytes(8, "big") + uid


def _bytes_like(value: Any, what: str) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{what} must be bytes-like")


def _pack_values(arr: np.ndarray) -> bytes:
    """Pack coefficients mod q as 3 bytes little-endian each."""
    v = np.asarray(arr, dtype=np.int64).reshape(-1) % _Q
    out = np.empty((v.size, 3), dtype=np.uint8)
    out[:, 0] = v & 0xFF
    out[:, 1] = (v >> 8) & 0xFF
    out[:, 2] = (v >> 16) & 0xFF
    return out.tobytes()


def _unpack_values(data: bytes, count: int) -> np.ndarray:
    if len(data) != count * 3:
        raise ValueError(f"expected {count * 3} bytes, got {len(data)}")
    a = np.frombuffer(bytes(data), dtype=np.uint8).reshape(-1, 3).astype(np.int64)
    return a[:, 0] | (a[:, 1] << 8) | (a[:, 2] << 16)


def _poly_mul(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """Negacyclic product in R_q.  Callers keep inputs < q (or small
    signed digits times values < q), so int64 convolution is exact."""
    conv = np.convolve(np.asarray(a, dtype=np.int64), np.asarray(b, dtype=np.int64))
    folded = conv[:_N].copy()
    folded[: _N - 1] -= conv[_N:]
    return folded % _Q


def _inner(a: np.ndarray, s: np.ndarray) -> np.ndarray:
    total = np.zeros(_N, dtype=np.int64)
    for t in range(_K):
        total = (total + _poly_mul(a[t], s[t])) % _Q
    return total


def _centred(v: np.ndarray) -> np.ndarray:
    """Representatives of Z_q values in (-q/2, q/2]."""
    v = np.asarray(v, dtype=np.int64) % _Q
    return np.where(v <= _HALF_CENTER, v, v - _Q)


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
        buf = shake.digest(offset + draws * 3)[offset : offset + draws * 3]
        offset += draws * 3
        a = np.frombuffer(buf, dtype=np.uint8).reshape(-1, 3).astype(np.int64)
        vals = (a[:, 0] | (a[:, 1] << 8) | (a[:, 2] << 16)) & 0x7FFFFF
        vals = vals[vals < _Q]
        take = min(int(vals.size), need)
        out[filled : filled + take] = vals[:take]
        filled += take
    return out


def _cbd_from_seed(seed: bytes, count: int) -> np.ndarray:
    """``count`` centred-binomial CBD(eta=2) values in [-2, 2]."""
    if count < 0:
        raise ValueError("count must be non-negative")
    if count == 0:
        return np.empty(0, dtype=np.int64)
    nbits = count * 4
    buf = hashlib.shake_256(bytes(seed)).digest((nbits + 7) // 8)
    bits = np.unpackbits(np.frombuffer(buf, dtype=np.uint8))[:nbits].reshape(count, 4)
    bits = bits.astype(np.int64)
    return bits[:, 0] + bits[:, 1] - bits[:, 2] - bits[:, 3]


def _alpha_array(sigma: bytes, i: int, j: int) -> np.ndarray:
    seed = b"rpv-mrcv-alpha" + bytes(sigma) + bytes((i, j))
    return _uniform_mod_q(seed, _K * _N).reshape(_K, _N)


def _error_poly(err_seed: bytes, i: int, j: int) -> np.ndarray:
    seed = b"rpv-mrcv-tok-err" + bytes(err_seed) + bytes((i, j))
    return _cbd_from_seed(seed, _N)


def _sample_secret() -> np.ndarray:
    vals = _cbd_from_seed(b"rpv-mrcv-sk" + os.urandom(32), _SECRET_COEFFS)
    return (vals % _Q).reshape(_K, _N)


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
    return (
        bytes([_TOKEN_VERSION])
        + int(new_epoch).to_bytes(8, "big")
        + bytes(sigma)
        + _pack_values(betas)
    )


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


def _make_token(s_old: np.ndarray, s_new: np.ndarray, new_epoch: int) -> bytes:
    sigma = os.urandom(32)
    err_seed = os.urandom(32)  # secret; discarded, never derived from sigma
    betas = np.empty((_K, _L, _N), dtype=np.int64)
    for i in range(_K):
        for j in range(_L):
            alpha = _alpha_array(sigma, i, j)
            betas[i, j] = (
                _inner(alpha, s_new) + _error_poly(err_seed, i, j) + ((_BASE**j) * s_old[i])
            ) % _Q
    return _build_token(new_epoch, sigma, betas)


def _token_links(token: bytes, s_old: np.ndarray, s_new: np.ndarray) -> bool:
    """Check beta_ij - <alpha_ij, s_new> - B^j s_old[i] is a CBD error."""
    parsed = _parse_token(token)
    if parsed is None:
        return False
    _epoch, sigma, betas = parsed
    for i in range(_K):
        for j in range(_L):
            alpha = _alpha_array(sigma, i, j)
            residual = (betas[i, j] - _inner(alpha, s_new) - ((_BASE**j) * s_old[i])) % _Q
            centred = _centred(residual)
            if int(np.abs(centred).max()) > 2:
                return False
    return True


def _derive_previous_secret(s_new: np.ndarray, token: bytes) -> np.ndarray:
    """Backward derivation: s_old from s_new and the token linking them.

    Raises ValueError on a malformed token or when the recovered
    coefficients/remainders fall outside the CBD(2) range, which for an
    honest token never happens.
    """
    parsed = _parse_token(token)
    if parsed is None:
        raise ValueError("malformed token")
    _epoch, sigma, betas = parsed
    top = _BASE ** (_L - 1)  # 2^16
    s_old = np.empty((_K, _N), dtype=np.int64)
    for i in range(_K):
        alpha = _alpha_array(sigma, i, _L - 1)
        diff = _centred((betas[i, _L - 1] - _inner(alpha, s_new)) % _Q)
        quot = np.where(
            diff >= 0,
            (diff + top // 2) // top,
            -(((-diff) + top // 2) // top),
        )
        rem = diff - quot * top
        if int(np.abs(quot).max()) > 2 or int(np.abs(rem).max()) > 2:
            raise ValueError("token does not match s_new (backward derivation out of range)")
        s_old[i] = quot % _Q
    return s_old


def _decompose(a_i: np.ndarray) -> np.ndarray:
    """Balanced base-256 digits (3, 256) in [-128, 128) of centred a_i."""
    c = _centred(np.asarray(a_i, dtype=np.int64) % _Q)
    d0 = ((c + 128) % 256) - 128
    rem = (c - d0) // 256
    d1 = ((rem + 128) % 256) - 128
    d2 = (rem - d1) // 256
    return np.stack([d0, d1, d2])


def _apply_body(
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


# -- record layout ---------------------------------------------------------


def _build_record(c: int, body: bytes) -> bytes:
    return bytes([_VERSION]) + int(c).to_bytes(8, "big") + bytes(body)


def _parse_record(record: Any) -> tuple[int, np.ndarray, np.ndarray] | None:
    """Strict parse: (creation epoch, a, b), or None if malformed."""
    if not isinstance(record, (bytes, bytearray, memoryview)):
        return None
    rec = bytes(record)
    if len(rec) != _RECORD_SIZE or rec[0] != _VERSION:
        return None
    c = int.from_bytes(rec[1:9], "big")
    vals = _unpack_values(rec[_HEADER_LEN:], _BODY_COEFFS)
    if int(vals.max()) >= _Q:  # non-canonical encoding
        return None
    a = vals[: _K * _N].reshape(_K, _N)
    b = vals[_K * _N :]
    return c, a, b


def _parse_record_header(record: Any) -> tuple[int, bytes] | None:
    if not isinstance(record, (bytes, bytearray, memoryview)):
        return None
    rec = bytes(record)
    if len(rec) != _RECORD_SIZE or rec[0] != _VERSION:
        return None
    return int.from_bytes(rec[1:9], "big"), rec[_HEADER_LEN:]


def _deterministic_body_from_m(s: np.ndarray, m_digest: bytes) -> bytes:
    """Deterministic body for message digest ``m`` under secret ``s``.

    Shared by protect/verify/rekey: ``rho`` is keyed by ``m`` alone, so
    any of them can recompute the body given only ``s`` and ``m``.
    """
    if len(m_digest) != 32:
        raise ValueError("message digest must be 32 bytes")
    s_arr = np.asarray(s, dtype=np.int64) % _Q
    k_fo = hashlib.sha256(_FO_DOMAIN + _pack_values(s_arr)).digest()
    rho = hmac.new(k_fo, bytes(m_digest), hashlib.sha256).digest()
    a = _uniform_mod_q(b"rpv-mrcv-enc-a" + rho, _K * _N).reshape(_K, _N)
    e = _cbd_from_seed(b"rpv-mrcv-enc-e" + rho, _N)
    m = _message_bits_from_digest(m_digest)
    b = (_inner(a, s_arr) + e + _HALF * m) % _Q
    return _pack_values(a) + _pack_values(b)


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


def _history_ok(key: Any) -> bool:
    if not isinstance(key, MRCVKey):
        return False
    try:
        epoch = key.epoch
        if type(epoch) is not int or epoch < 0:
            return False
        if not isinstance(key.s, (bytes, bytearray, memoryview)):
            return False
        if len(key.s) != _SECRET_BYTES:
            return False
        arr = _unpack_values(bytes(key.s), _SECRET_COEFFS)
        if int(arr.max()) >= _Q:
            return False
        centred = _centred(arr)
        if int(centred.min()) < -2 or int(centred.max()) > 2:
            return False
        toks = key.issued_tokens
        if not isinstance(toks, (tuple, list)) or len(toks) != epoch:
            return False
        for idx, tok in enumerate(toks):
            if not _token_header_ok(tok, idx + 1):
                return False
        return True
    except Exception:
        return False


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
            "Security level is an estimate by analogy only (same q and "
            "secret distribution as ML-DSA, module rank 5, n = 1280), NOT "
            "run through the lattice estimator. "
            "Noise grows by roughly 3,970 (std) per rotation, "
            "accumulating as about 3,970*sqrt(t) (about 28k at 50 and "
            "56k at 200 rotations) against a q/4 ~= 2.1 million margin, "
            "so decryption stays correct for thousands of rotations; "
            "verify itself does not depend on decryption, so it is "
            "unaffected by accumulated noise, and rekey() resets the "
            "noise (a rekeyed record carries only its fresh error)."
        ),
    )

    def __init__(self) -> None:
        """Fresh chain state; each keygen() advances it by one epoch."""
        self._head_s: np.ndarray | None = None
        self._tokens: list[bytes] = []
        self._next_epoch = 0

    @classmethod
    def resume(
        cls, epoch: int, s: bytes, issued_tokens: tuple[bytes, ...] | list[bytes]
    ) -> ModuleRCV:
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
            s=_pack_values(s_new),
            issued_tokens=tuple(self._tokens),
        )

    def protect(self, key: MRCVKey, uid: bytes, x: bytes) -> bytes:
        """Deterministic record for (uid, x) created at ``key.epoch``."""
        if not isinstance(key, MRCVKey):
            raise TypeError("key must be an MRCVKey from this scheme's keygen()")
        if not _history_ok(key):
            raise ValueError("MRCVKey history is not consecutive from epoch 0")
        uid = _bytes_like(uid, "uid")
        x = _bytes_like(x, "x")
        if len(x) != X_LEN:
            raise ValueError(f"x must be {X_LEN} bytes (Argon2id output)")
        return _build_record(key.epoch, _deterministic_body(key.secret, uid, x))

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
        if not _history_ok(old_key) or not _history_ok(new_key):
            raise ValueError("MRCVKey history is not consecutive from epoch 0")
        if new_key.epoch != old_key.epoch + 1:
            raise ValueError(
                f"non-consecutive keys: epoch {old_key.epoch} -> {new_key.epoch}"
            )
        if tuple(old_key.issued_tokens) != tuple(new_key.issued_tokens[: old_key.epoch]):
            raise ValueError("keys are not consecutive keys from the same chain")
        token = new_key.issued_tokens[old_key.epoch]
        if not _token_links(token, old_key.secret, new_key.secret):
            raise ValueError("keys are not consecutive keys from the same chain")
        return [token] * len(headers)

    def apply(self, token: bytes, record: bytes) -> bytes:
        """DB side of rotation: deterministic key switch, no key needed,
        creation epoch kept."""
        token = _bytes_like(token, "token")
        parsed_token = _parse_token(token)
        if parsed_token is None:
            raise ValueError(f"expected {_TOKEN_SIZE} token bytes, got {len(token)}")
        parsed = _parse_record(record)
        if parsed is None:
            raise ValueError("malformed record")
        c, a, b = parsed
        _epoch, sigma, betas = parsed_token
        a_new, b_new = _apply_body(a, b, sigma, betas)
        return _build_record(c, _pack_values(a_new) + _pack_values(b_new))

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
        if not isinstance(key, MRCVKey) or not _history_ok(key):
            return None
        record = _bytes_like(record, "record")
        parsed = _parse_record(record)
        if parsed is None:
            return None
        c, a, b = parsed
        if c > key.epoch:
            return None
        m_prime = _decrypt_poly_bits(key.secret, a, b)
        if len(m_prime) != 32:
            return None
        s_c = key.secret
        for epoch in range(key.epoch, c, -1):
            s_c = _derive_previous_secret(s_c, key.issued_tokens[epoch - 1])
        current = _build_record(c, _deterministic_body_from_m(s_c, m_prime))
        for epoch in range(c, key.epoch):
            current = self.apply(key.issued_tokens[epoch], current)
        if not hmac.compare_digest(current, record):
            return None
        return _build_record(
            key.epoch, _deterministic_body_from_m(key.secret, m_prime)
        )

    def decrypt_bits(self, key: MRCVKey, record: bytes) -> bytes:
        """Test-only decryption under ``key``'s epoch secret: round
        ``b - <a, s>`` to the nearest of {0, q/2}.  Not used by verify."""
        if not isinstance(key, MRCVKey):
            raise TypeError("key must be an MRCVKey from this scheme's keygen()")
        if not _history_ok(key):
            raise ValueError("MRCVKey history is not consecutive from epoch 0")
        parsed = _parse_record(record)
        if parsed is None:
            raise ValueError("malformed record")
        _c, a, b = parsed
        return _decrypt_poly_bits(key.secret, a, b)

    # -- internals ----------------------------------------------------------

    def _verify(self, key: MRCVKey, uid: bytes, x: bytes, record: bytes) -> bool:
        if not isinstance(key, MRCVKey) or not _history_ok(key):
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
        s_c = key.secret
        for epoch in range(key.epoch, c, -1):
            s_c = _derive_previous_secret(s_c, key.issued_tokens[epoch - 1])
        current = _build_record(c, _deterministic_body(s_c, uid, x))
        for epoch in range(c, key.epoch):
            current = self.apply(key.issued_tokens[epoch], current)
        return hmac.compare_digest(current, record)
