"""Measure ModuleRCV decryption noise vs. stored-record compression.

    uv run python scripts/noise_budget.py                  # 2,000 records
    uv run python scripts/noise_budget.py --records 200

For each candidate (a-bits t_a, b-bits t_b, token digits L x base B)
this ages fresh records through a real 16-token key-switch chain,
re-compressing after protect and after every apply exactly as the
database path does (the bit packing itself is lossless, so the
compress/decompress round-trip in the array domain is the stored
record), and measures the centred decryption noise
``b - <a, s> - floor(q/2) * m`` at every age 1..16 over --records
records (default 2,000; the same secrets and fresh records for every
candidate, tokens rebuilt per L).  It fits the noise variance
linearly in age, estimates the per-record decryption failure
probability at age 16 as ``512 * Q((q/4) / sigma_16)`` (256
coefficients, two-sided tail), cross-checks
the measured sigmas against the analytic variance budget, verifies
backward secret derivation for each token choice, and prints the
candidate table from which the shipped parameters were chosen:
smallest record first, then smallest token, subject to estimated
failure at most 2^-64 per record at 16 applies.
"""

from __future__ import annotations

import argparse
import math
import statistics

import numpy as np

import rotapass.crypto.mrcv as mrcv
from rotapass.crypto.mrcv import (
    _BASE,
    _HALF,
    _K,
    _L,
    _N,
    _Q,
    _alpha_array,
    _centred,
    _decompose_all,
    _error_poly,
    _folded_coeffs,
    _inner,
    _large_spec,
    _poly_mul,
    _roundtrip_values,
    _small_spec,
)

_AGES = 16
# (t_a, t_b, L, B) -- the frontier of the t_a in 10..14, t_b in 4..12
# grid, plus the L=2 token alternative at its smallest passing
# record.  The analytic cross-check covers the logic for the whole
# grid; these are the candidates measured in full.
_CANDIDATES: list[tuple[int, int, int, int]] = [
    (10, 12, 3, 256),  # t_a=10 at its best (largest t_b in the grid)
    (11, 5, 3, 256),
    (11, 6, 3, 256),
    (11, 7, 3, 256),  # shipped choice (see _T_A/_T_B in mrcv.py)
    (11, 8, 3, 256),
    (12, 6, 3, 256),
    (11, 7, 2, 4096),  # same record as shipped, smaller token
    (12, 7, 2, 4096),
    (12, 8, 2, 4096),  # smallest passing record with L=2 tokens
]


def _cbd(rng: np.random.Generator, shape: tuple[int, ...]) -> np.ndarray:
    """CBD(2) values in [-2, 2] (sum of 4 Bernoulli bits minus 2)."""
    return rng.integers(0, 2, size=shape + (4,)).sum(axis=-1) - 2


def _decompose_generic(a: np.ndarray, base: int, digits_l: int) -> np.ndarray:
    """Balanced base-``base`` digits of centred ``a``, (k*l, 256)."""
    r = _centred(a)
    out = []
    for _ in range(digits_l - 1):
        d = ((r + base // 2) & (base - 1)) - base // 2
        out.append(d)
        r = (r - d) // base
    out.append(r)
    return np.stack(out, axis=-2).reshape(-1, _N)


def _build_tokens(
    rng: np.random.Generator,
    secrets_c: np.ndarray,
    digits_l: int,
    base: int,
) -> list[tuple[np.ndarray, np.ndarray, bytes, np.ndarray]]:
    """One token per epoch transition for the given digit parameters,
    built with the scheme's own alpha/error samplers (betas are not
    compressed).  Also checks that backward derivation from the top
    token digit recovers the previous secret exactly."""
    secrets = secrets_c % _Q
    tokens = []
    for epoch in range(1, _AGES + 1):
        sigma = rng.integers(0, 256, size=32, dtype=np.uint8).tobytes()
        err_seed = rng.integers(0, 256, size=32, dtype=np.uint8).tobytes()
        alphas = np.stack([_alpha_array(sigma, i, j) for i in range(_K) for j in range(digits_l)]).reshape(
            _K, digits_l, _K, _N
        )
        errors = np.stack([_error_poly(err_seed, i, j) for i in range(_K) for j in range(digits_l)]).reshape(
            _K, digits_l, _N
        )
        betas = np.empty((_K, digits_l, _N), dtype=np.int64)
        for i in range(_K):
            for j in range(digits_l):
                betas[i, j] = (
                    _inner(alphas[i, j], secrets[epoch]) + errors[i, j] + (base**j) * secrets_c[epoch - 1, i]
                ) % _Q
        tokens.append((_large_spec(alphas).reshape(_K, digits_l, _K, 257), _large_spec(betas), sigma, betas))
        top = base ** (digits_l - 1)
        for i in range(_K):
            diff = _centred(betas[i, -1] - _inner(alphas[i, -1], secrets[epoch]))
            quot_mag = (np.abs(diff) + top // 2) // top
            quot = np.where(diff >= 0, quot_mag, -quot_mag)
            assert np.array_equal(quot, secrets_c[epoch - 1, i]), "backward derivation failed"
    return tokens


def _apply_generic(
    a: np.ndarray,
    b: np.ndarray,
    spec: tuple[np.ndarray, np.ndarray, bytes, np.ndarray],
    digits_l: int,
    base: int,
) -> tuple[np.ndarray, np.ndarray]:
    alpha_spec, beta_spec, sigma, betas = spec
    if (digits_l, base) == (_L, _BASE):
        digits = _decompose_all(a)
    else:
        digits = _decompose_generic(a, base, digits_l)
    d_spec = _small_spec(digits)
    acc_a = np.einsum("if,itf->tf", d_spec, alpha_spec.reshape(_K * digits_l, _K, 257))
    acc_b = np.einsum("if,if->f", d_spec, beta_spec.reshape(_K * digits_l, 257))
    coeffs, dev = _folded_coeffs(np.concatenate([acc_a, acc_b[None]], axis=0))
    if dev > mrcv._FFT_TOL:  # pragma: no cover - never observed; slow fallback
        a_new = np.zeros((_K, _N), dtype=np.int64)
        b_new = (np.asarray(b, dtype=np.int64) % _Q).copy()
        d_all = digits.reshape(_K, digits_l, _N)
        for i in range(_K):
            for j in range(digits_l):
                if not bool(np.any(d_all[i, j])):
                    continue
                alpha = _alpha_array(sigma, i, j)
                for t in range(_K):
                    a_new[t] = (a_new[t] - _poly_mul(d_all[i, j], alpha[t])) % _Q
                b_new = (b_new - _poly_mul(d_all[i, j], betas[i, j])) % _Q
        return a_new, b_new
    return (-coeffs[:_K]) % _Q, (np.asarray(b, dtype=np.int64) % _Q - coeffs[_K]) % _Q


def _digit_second_moments(base: int, digits_l: int, rng: np.random.Generator) -> float:
    """Mean E[d^2] averaged over digit positions, for uniform a."""
    sample = _decompose_generic(rng.integers(0, _Q, size=(2000, _N)), base, digits_l)
    return float((sample.astype(np.float64) ** 2).mean())


def _analytic_sigma(age: int, t_a: int, t_b: int, ks_var: float) -> float:
    """sqrt((age+1)*(V_a+V_b) + age*V_ks + 1) from the brief's budget:
    a-compression inner-product noise
    ``(q/2^(t_a+1))/sqrt(3) * sqrt(k*n) * CBD-std``, b-compression
    noise ``<= q/2^(t_b+1)`` (std ``bound/sqrt(3)``), and the
    per-apply key-switch noise ``sqrt(k*n*l) * digit-std * CBD-std``
    with CBD variance 1 folded into ``ks_var``."""
    v_a = ((_Q / 2 ** (t_a + 1)) / math.sqrt(3)) ** 2 * _K * _N
    v_b = ((_Q / 2 ** (t_b + 1)) / math.sqrt(3)) ** 2
    return math.sqrt((age + 1) * (v_a + v_b) + age * ks_var + 1.0)


def _log2_failure(sigma: float) -> float:
    z = (_Q / 4) / sigma
    tail = 0.5 * math.erfc(z / math.sqrt(2))  # one side of the Gaussian
    if tail <= 0.0:
        return -1000.0
    # Decryption fails if any of the 256 coefficients strays past q/4 on
    # either side: 256 coefficients x 2 sides.
    return math.log2(512.0 * tail)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--records", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=20270101)
    args = parser.parse_args()
    if args.records < 1:
        parser.error("--records must be at least 1")
    rng = np.random.default_rng(args.seed)

    # One secret chain, reused for every candidate; tokens are
    # rebuilt per digit choice.  Fresh records are likewise common:
    # uniform a, message bits m, CBD error e, b = <a, s0> + e +
    # floor(q/2) m at epoch 0.
    secrets_c = _cbd(rng, (_AGES + 1, _K, _N)).astype(np.int64)
    secrets = secrets_c % _Q
    tokens_by_digits = {
        (3, 256): _build_tokens(rng, secrets_c, 3, 256),
        (2, 4096): _build_tokens(rng, secrets_c, 2, 4096),
    }
    records_a = rng.integers(0, _Q, size=(args.records, _K, _N)).astype(np.int64)
    records_m = rng.integers(0, 2, size=(args.records, _N)).astype(np.int64)
    records_e = _cbd(rng, (args.records, _N)).astype(np.int64)
    fresh_b = [
        (_inner(records_a[r], secrets[0]) + records_e[r] + _HALF * records_m[r]) % _Q
        for r in range(args.records)
    ]

    ks_var = {
        (256, 3): _K * _N * 3 * _digit_second_moments(256, 3, rng),
        (4096, 2): _K * _N * 2 * _digit_second_moments(4096, 2, rng),
    }
    print("backward derivation: OK for L=3/B=256 and L=2/B=4096 (all 16 tokens, all coefficients)")
    print(f"analytic key-switch variance per apply: L=3 {ks_var[(256, 3)]:.3e}, L=2 {ks_var[(4096, 2)]:.3e}")
    print()
    print(
        f"{'cand':<16} {'rec B':>6} {'tok B':>6} {'sig1':>9} {'sig4':>9} {'sig16':>9} "
        f"{'fit16':>9} {'ana16':>9} {'log2fail16':>11}  verdict"
    )

    results = []
    for t_a, t_b, digits_l, base in _CANDIDATES:
        tokens = tokens_by_digits[(digits_l, base)]
        sums = np.zeros(_AGES + 1)
        sumsqs = np.zeros(_AGES + 1)
        counts = np.zeros(_AGES + 1)
        max_abs_16 = 0
        for r in range(args.records):
            a = _roundtrip_values(records_a[r], t_a)
            b = _roundtrip_values(fresh_b[r], t_b)
            m = records_m[r]
            for age in range(1, _AGES + 1):
                a, b = _apply_generic(a, b, tokens[age - 1], digits_l, base)
                a = _roundtrip_values(a, t_a)
                b = _roundtrip_values(b, t_b)
                noise = _centred(b - _inner(a, secrets[age]) - _HALF * m)
                sums[age] += float(noise.astype(np.float64).sum())
                sumsqs[age] += float((noise.astype(np.float64) ** 2).sum())
                counts[age] += noise.size
                if age == _AGES:
                    max_abs_16 = max(max_abs_16, int(np.abs(noise).max()))
        sigmas = []
        for age in range(1, _AGES + 1):
            mean = sums[age] / counts[age]
            var = sumsqs[age] / counts[age] - mean * mean
            sigmas.append(math.sqrt(max(var, 0.0)))
        slope, intercept = np.polyfit(np.arange(1, _AGES + 1), np.square(sigmas), 1)
        fit16 = math.sqrt(max(intercept + slope * _AGES, 0.0))
        ana16 = _analytic_sigma(_AGES, t_a, t_b, ks_var[(base, digits_l)])
        log2_fail = _log2_failure(sigmas[_AGES - 1])
        record_bytes = 9 + (_K * _N * t_a + 7) // 8 + (_N * t_b + 7) // 8
        token_bytes = 41 + _K * digits_l * _N * 3
        ok = log2_fail <= -64.0
        results.append(
            (record_bytes, token_bytes, t_a, t_b, digits_l, base, sigmas, fit16, ana16, log2_fail, ok)
        )
        label = f"ta{t_a}/tb{t_b}/L{digits_l}"
        print(
            f"{label:<16} {record_bytes:>6} {token_bytes:>6} {sigmas[0]:>9.0f} {sigmas[3]:>9.0f} "
            f"{sigmas[_AGES - 1]:>9.0f} {fit16:>9.0f} {ana16:>9.0f} {log2_fail:>11.1f}  "
            f"{'PASS' if ok else 'fail'}",
            flush=True,
        )
        print(
            f"{'':<16} {'':>6} {'':>6} ana1={_analytic_sigma(1, t_a, t_b, ks_var[(base, digits_l)]):.0f} "
            f"ana4={_analytic_sigma(4, t_a, t_b, ks_var[(base, digits_l)]):.0f} "
            f"fit slope={slope:.3e} intercept={intercept:.3e} max|noise|16={max_abs_16}",
            flush=True,
        )

    passing = sorted((row for row in results if row[10]), key=lambda row: (row[0], row[1]))
    best = passing[0]
    print()
    print(
        f"choice (smallest record, then smallest token, passing): "
        f"t_a={best[2]} t_b={best[3]} L={best[4]} B={best[5]} "
        f"record={best[0]} B token={best[1]} B log2fail16={best[9]:.1f}"
    )
    print(f"shipped constants in mrcv.py: _T_A={mrcv._T_A} _T_B={mrcv._T_B} _L={mrcv._L} _BASE={mrcv._BASE}")
    med_ratio = statistics.median(r[6][15] / r[8] for r in results)
    print(f"median measured/analytic sigma16 ratio over candidates: {med_ratio:.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
