# Machine-checked proofs for ModuleRCV

The Lean 4 project in [`lean/`](../lean) (Lake project
`rotapass_proofs`, pinned to Lean `v4.21.0` in
[`lean/lean-toolchain`](../lean/lean-toolchain) and Mathlib `v4.21.0`
in [`lean/lakefile.lean`](../lean/lakefile.lean)) proves the exact
algebraic and integer facts that ModuleRCV's construction in
[`src/rotapass/crypto/mrcv.py`](../src/rotapass/crypto/mrcv.py) relies
on. Build and check locally with:

```sh
cd lean
lake exe cache get   # downloads Mathlib's prebuilt cache
lake build
```

CI ([`.github/workflows/lean.yml`](../.github/workflows/lean.yml))
runs the same build on pull requests touching `lean/**`, weekly, and
on manual dispatch, and fails on any `sorry`/`admit`/`axiom`/
`native_decide` in the sources or in the build log.

What this does **not** cover, overall: the Python implementation
itself (NumPy arrays, the FFT path and its runtime deviation check
with fallback, packing/parsing, `int64` ranges), lattice hardness or
any security reduction, constant-time behaviour, and the noise
distribution / failure-probability estimates. Each section below
lists the items relevant to that theorem. The numbered statements
mirror the design brief; where the brief was wrong or imprecise, the
Lean statement is the corrected one and the section says so.

![What the Lean proofs cover: six facts proved; lattice hardness, the Python code, noise failure odds and constant time are not proved and are covered other ways or not promised](../assets/proofs.svg)

## 1. Key-switch correctness

**Claim.** In any commutative ring `R`, for module vectors over `R`
of length `k`, digits `d i j`, base `B`, if
`a i = ∑ⱼ d i j * B^j` and
`β i j = ⟪α i j, s_new⟫ + e i j + B^j * s_old i`, then with
`a' = -∑_{i,j} d i j • α i j` and `b' = b - ∑_{i,j} d i j * β i j`,

```
b' - ⟪a', s_new⟫ = b - ⟪a, s_old⟫ - ∑_{i,j} d i j * e i j.
```

**Lean.** [`lean/RotapassProofs/KeySwitch.lean`](../lean/RotapassProofs/KeySwitch.lean):
`key_switch_correctness` (with `dotProd`, `switchedA`, `switchedB`).

**Python.** `ModuleRCV.apply`,
`src/rotapass/crypto/mrcv.py:1136-1150` (formula at `:748-749` in
`_apply_body_slow` and `:771-772` in `_apply_with_specs`, called at
`:1149`); token entries built in `_make_token` (`:588-612`, the beta
entries at `:604-610`).

**Not covered.** Polynomial multiplication in `R_q` (the inner
products are abstracted to a dot product over the module components),
mod-`q` reduction, the FFT evaluation of the same formulas, and
whether the Python code computes these sums without overflow. The
hypothesis `a i = ∑ⱼ d i j * B^j` is assumed here; §2 proves the
digits with that property for centred coefficients.

## 2. Balanced base-256 decomposition

**Claim.** For every integer `c` with `|c| ≤ (q-1)/2`,
`q = 8380417`, the digits computed as in `_decompose`
(`d0 = ((c+128) mod 256) - 128`, `r = (c-d0)/256`,
`d1 = ((r+128) mod 256) - 128`, `d2 = (r-d1)/256`) satisfy
`c = d0 + 256*d1 + 65536*d2`, `d0, d1 ∈ [-128, 128)`, and
`|d2| ≤ 64`. Proved for all `c` in the range, not by enumeration.

**Lean.** [`lean/RotapassProofs/Decompose.lean`](../lean/RotapassProofs/Decompose.lean):
`decompose_balanced` (via the one-step lemma `balanced_step`; digits
are `balancedDigit`/`balancedNext`).

**Python.** `_decompose`, `src/rotapass/crypto/mrcv.py:709-716`.

**Not covered.** `_centred`'s reduction into `(-q/2, q/2]`, the
equivalent bit-trick digit extraction in `_decompose_all`
(`:719-732`), and NumPy array handling. The bound is sharp:
`|d2| = 64` occurs at `c = ±4190208`.

## 3. Backward secret derivation

**Claim.** Rounding `(e + B*s)/B` half away from zero gives `s`
with remainder `e`, whenever `B ≥ 8` and `|e| ≤ 2` (the rounding
itself needs no bound on `s`). Instantiated at `B = 65536 = 2^16`.
The Python additionally refuses a quotient or remainder outside
`[-2, 2]` (`_quot_from_coeffs`), which is how it detects a token that
does not match the secret; honest tokens always pass that check.

**Lean.** [`lean/RotapassProofs/Backward.lean`](../lean/RotapassProofs/Backward.lean):
`backward_round_general`, `backward_secret_65536`
(quotient function `roundHalfAwayQuot`).

**Python.** `_quot_from_coeffs`, `src/rotapass/crypto/mrcv.py:673-686`,
used by `_derive_previous_secret` (`:646-670`) and
`_derive_previous_centred` (`:689-706`).

**Not covered.** That the centred integer the Python code feeds to
the rounding actually equals `e + 65536*s` (that uses the token
construction, centring mod `q`, and the inner-product computation,
including its FFT path). The load-bearing hypothesis is
`|e| < B/2`, so no rounding tie can occur at the actual parameters.

## 4. Decryption

**Claim.** For odd `q`, `m ∈ {0, 1}`, and noise `n` with
`2*|n| < ⌊q/2⌋`, the value `(n + m*⌊q/2⌋) mod q` is decoded to `m`
by “nearest of `0` and `⌊q/2⌋`, circular” (ties decode to `0`).

**Lean.** [`lean/RotapassProofs/Decrypt.lean`](../lean/RotapassProofs/Decrypt.lean):
`decryptBit_correct` (definitions `circDist`, `decryptBit`).

**Python.** `_decrypt_poly_bits`, `src/rotapass/crypto/mrcv.py:881-888`.

**Correction to the brief.** The brief's condition `|n| < q/4`
(`4*|n| < q`) is **false** as stated, at the boundary layer
`4*|n| = q - 1`: at the actual parameters `q = 8380417`, `m = 1`,
`n = -2095104` satisfies `4*|n| = 8380416 < q`, but both circular
distances equal `2095104`, and Python's strict `<` outputs `0 ≠ m`.
The sharp symmetric condition is `2*|n| < ⌊q/2⌋` (for odd `q`,
equivalently `4*|n| < q - 1`), which is what is proved. For `m = 0`
the boundary `2*|n| = ⌊q/2⌋` still decodes correctly (ties favour
`0`); the symmetric statement excludes it. What the Python scheme
relies on is that the accumulated noise stays in the strict
interior — the `q/4` margin quoted in the module docstring should
be read as the slightly stronger `4*|n| < q - 1` for odd `q`.

**Not covered.** The distribution and tail bound of the accumulated
noise (compression and key-switch errors over up to 16 applies; see
`scripts/noise_budget.py`), and the `_inner` computation of
`b - ⟪a, s⟫`.

## 5. Compression (format v2)

**Claim.** With `Compress(x, t)` and `Decompress(y, t)` as in the
Python formulas (round-half-up; see below), `t ≥ 1`, `2^t < q`:

- round-trip: `Compress(Decompress(y)) = y` for all `0 ≤ y < 2^t`
  (oddness of `q` is not needed for this direction);
- circular error: for odd `q` and `x ∈ [0, q)`, the circular
  distance `min(|Decompress(Compress(x)) - x|,
  q - |Decompress(Compress(x)) - x|)` is at most `⌈q / 2^(t+1)⌉`.

Instantiated at `q = 8380417`: `t = 11` gives `2047`, `t = 7` gives
`32737`.

**Lean.** [`lean/RotapassProofs/Compression.lean`](../lean/RotapassProofs/Compression.lean):
`compress_decompress_of_lt`, `decompress_compress_error`, and the
instantiations `compress_decompress_8380417_t11`,
`compress_decompress_8380417_t7`,
`decompress_compress_error_8380417_t11`,
`decompress_compress_error_8380417_t7`
(definitions `compressVal`, `decompressVal`, `ceilDiv`).

**Python.** `_compress`, `src/rotapass/crypto/mrcv.py:228-233`;
`_decompress`, `:236-240`; `_roundtrip_values`, `:279-281` (with
`t_a = 11`, `t_b = 7` at `:158-159`).

**Rounding convention (matched exactly).** `Compress` is
`((2^(t+1) * (x mod q) + q) // (2q)) mod 2^t`, i.e.
`round(2^t * x / q)` half-up; for odd `q` no tie can occur.
`Decompress` is `(q*y + 2^(t-1)) // 2^t`, i.e. `round(q*y / 2^t)`
half-up, ties rounding up. Two clarifications to the brief: the
condition `q > 2^(t+1)` is stronger than needed (`2^t < q`
suffices, with oddness used in the error bound to exclude a
compression tie), and “`|·| mod q`” must be read as circular
distance — the plain absolute difference fails near the wrap
(at the shipped `t = 7` and `t = 11`, where `q ≥ 2^(t+1)`,
`x = q - 1` compresses to `0`: plain difference `q - 1`, circular
distance `1`).

**Not covered.** Bit packing (`_pack_bits`/`_unpack_bits`, padding
bits), `int64` overflow in the shift/multiply forms, and the noise
added by compression in `protect`/`apply` (only the per-coefficient
worst-case bound above is proved).

## 6. FFT-path magnitude bounds

**Claim.** At `q = 8380417`:
`256·2·(q−1)·5 < 2^35`, `256·128·(q−1) < 2^38`, and
`15·256·128·(q−1) < 2^42` (hence also `< 2^43`). Pure `norm_num`
arithmetic facts.

**Lean.** [`lean/RotapassProofs/FftBounds.lean`](../lean/RotapassProofs/FftBounds.lean):
`fft_bound_small_coeff`, `fft_bound_single_product`,
`fft_bound_accumulated`.

**Python.** The claims at `src/rotapass/crypto/mrcv.py:15-18` and
`:319` (and the `2^36` remark for `|s| ≤ 2` at `:367`, implied by
the first bound).

**Not covered.** Any statement about floating-point FFT rounding
error (the code's runtime deviation check and fallback to direct
convolution are Python/runtime behaviour, not proved here).
