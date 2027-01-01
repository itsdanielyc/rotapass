import Mathlib.Tactic
import RotapassProofs.Decrypt

namespace RotapassProofs

/-- Kyber-style compression exactly as `_compress`
(`src/rotapass/crypto/mrcv.py:228-233`): reduce mod `q`, then
`(((x % q) * 2^(t+1) + q) / (2q)) % 2^t`. For `x ∈ [0, q)` this is
`round(2^t * x / q) mod 2^t` with round-half-up (floor of value
`+ 1/2`); ties never occur for odd `q`. -/
def compressVal (q x : ℤ) (t : ℕ) : ℤ :=
  (((x % q) * (2 : ℤ) ^ (t + 1) + q) / (2 * q)) % (2 : ℤ) ^ t

/-- Kyber-style decompression exactly as `_decompress`
(`mrcv.py:236-240`): `(q * y + 2^(t-1)) / 2^t`, i.e.
`round(q * y / 2^t)` with round-half-up (ties round up). Stated for
`t ≥ 1`, as used in the record format (`t = 11` and `t = 7`). -/
def decompressVal (q y : ℤ) (t : ℕ) : ℤ :=
  (q * y + (2 : ℤ) ^ (t - 1)) / (2 : ℤ) ^ t

/-- Ceiling division `⌈a / b⌉` for the positive denominators below,
written as `(a + b - 1) / b`. -/
def ceilDiv (a b : ℤ) : ℤ := (a + b - 1) / b

private theorem ediv_eq_zero_of_nonneg_lt {a b : ℤ} (h0 : 0 ≤ a) (hlt : a < b)
    (hb : 0 < b) : a / b = 0 := by
  apply le_antisymm
  · have hlt1 : a / b < 1 := (Int.ediv_lt_iff_lt_mul hb).mpr (by simpa using hlt)
    omega
  · exact Int.ediv_nonneg h0 hb.le

private theorem ediv_eq_of_le_lt {a b c : ℤ} (hb : 0 < b) (h1 : c * b ≤ a)
    (h2 : a < (c + 1) * b) : a / b = c := by
  apply le_antisymm
  · have hlt : a / b < c + 1 := (Int.ediv_lt_iff_lt_mul hb).mpr h2
    omega
  · exact (Int.le_ediv_iff_mul_le hb).mpr h1

private theorem le_ceilDiv_of_mul_lt {q M a : ℤ} (hM : 0 < M)
    (h : (2 * M) * a < q + M) : a ≤ ceilDiv q (2 * M) := by
  have hden : 0 < 2 * M := by omega
  have hceil : q ≤ (2 * M) * ceilDiv q (2 * M) := by
    unfold ceilDiv
    have hrep := Int.ediv_add_emod (q + (2 * M) - 1) (2 * M)
    have hrem := Int.emod_lt_of_pos (q + (2 * M) - 1) hden
    omega
  by_contra hcon
  push_neg at hcon
  have hmul : (2 * M) * (ceilDiv q (2 * M) + 1) ≤ (2 * M) * a :=
    Int.mul_le_mul_of_nonneg_left hcon hden.le
  have hexpand : (2 * M) * (ceilDiv q (2 * M) + 1)
      = (2 * M) * ceilDiv q (2 * M) + 2 * M := by ring
  omega

private theorem two_pow_eq {t : ℕ} (ht : 1 ≤ t) :
    (2 : ℤ) ^ t = 2 * (2 : ℤ) ^ (t - 1) := by
  have ht' : t - 1 + 1 = t := Nat.sub_add_cancel ht
  calc (2 : ℤ) ^ t = (2 : ℤ) ^ ((t - 1) + 1) := by rw [ht']
    _ = (2 : ℤ) ^ (t - 1) * 2 := by rw [pow_succ]
    _ = 2 * (2 : ℤ) ^ (t - 1) := by ring

private theorem two_pow_succ_eq {t : ℕ} :
    (2 : ℤ) ^ (t + 1) = 2 * (2 : ℤ) ^ t := by
  rw [pow_succ]
  ring

private theorem compress_decompress_core {q M K y : ℤ} (hM : 0 < M)
    (hMK : M = 2 * K) (hqM : M < q) (hy0 : 0 ≤ y) (hyM : y < M) :
    ((((q * y + K) / M) % q) * (2 * M) + q) / (2 * q) % M = y := by
  set d := (q * y + K) / M with hd
  have hrep := Int.ediv_add_emod (q * y + K) M
  rw [← hd] at hrep
  have hr0 : 0 ≤ (q * y + K) % M := Int.emod_nonneg _ (ne_of_gt hM)
  have hrM : (q * y + K) % M < M := Int.emod_lt_of_pos _ hM
  have hd1 : M * d ≤ q * y + K := by omega
  have hd2 : q * y + K < M * d + M := by omega
  have hd0 : 0 ≤ d := by
    have hqy : 0 ≤ q * y := Int.mul_nonneg (by omega) hy0
    have hnn := Int.ediv_nonneg (a := q * y + K) (b := M) (by omega) hM.le
    rwa [← hd] at hnn
  have hdltq : d < q := by
    have hlt : q * y + K < q * M := by
      have hy_le : y ≤ M - 1 := by omega
      have hqy : q * y ≤ q * (M - 1) :=
        Int.mul_le_mul_of_nonneg_left hy_le (by omega)
      have hKq : K < q := by omega
      have hexp : q * (M - 1) = q * M - q := by ring
      omega
    have hlt2 := (Int.ediv_lt_iff_lt_mul hM).mpr hlt
    rwa [← hd] at hlt2
  have hmod : d % q = d := Int.emod_eq_of_lt hd0 hdltq
  rw [hmod]
  have hquot : (d * (2 * M) + q) / (2 * q) = y := by
    apply ediv_eq_of_le_lt (by omega)
    · nlinarith [hd2]
    · nlinarith [hd1]
  rw [hquot]
  exact Int.emod_eq_of_lt hy0 hyM

/-- Compress∘Decompress round-trip (`_roundtrip_values`,
`mrcv.py:279-281`): for `0 < 2^t < q` (oddness of `q` is not needed
here) and `0 ≤ y < 2^t`, `Compress(Decompress(y)) = y`. -/
theorem compress_decompress_of_lt {q : ℤ} {t : ℕ} (ht : 1 ≤ t)
    (hqM : (2 : ℤ) ^ t < q) {y : ℤ} (hy0 : 0 ≤ y) (hyM : y < (2 : ℤ) ^ t) :
    compressVal q (decompressVal q y t) t = y := by
  have hMK : (2 : ℤ) ^ t = 2 * (2 : ℤ) ^ (t - 1) := two_pow_eq ht
  unfold compressVal decompressVal
  rw [two_pow_succ_eq]
  exact compress_decompress_core (by positivity) hMK hqM hy0 hyM

private theorem compress_error_core {q M K x : ℤ} (hqodd : Odd q) (hM : 0 < M)
    (hMK : M = 2 * K) (hK : 0 < K) (hqM : M < q) (hx0 : 0 ≤ x) (hxq : x < q) :
    circDist q ((q * (((x * (2 * M) + q) / (2 * q)) % M) + K) / M) x
      ≤ ceilDiv q (2 * M) := by
  obtain ⟨k, hk⟩ := hqodd
  have hqpos : 0 < q := by omega
  set w := (x * (2 * M) + q) / (2 * q) with hw
  set y := w % M with hy
  have hrep1 := Int.ediv_add_emod (x * (2 * M) + q) (2 * q)
  rw [← hw] at hrep1
  set r1 := (x * (2 * M) + q) % (2 * q) with hr1def
  have hr1_0 : 0 ≤ r1 := Int.emod_nonneg _ (by omega)
  have hr1_lt : r1 < 2 * q := Int.emod_lt_of_pos _ (by omega)
  have hw0 : 0 ≤ w := by
    have hprod : 0 ≤ x * (2 * M) := Int.mul_nonneg hx0 (by omega)
    have hnn := Int.ediv_nonneg (a := x * (2 * M) + q) (b := 2 * q) (by omega) (by omega)
    rwa [← hw] at hnn
  have hwle : w ≤ M := by
    have hlt : (x * (2 * M) + q) / (2 * q) < M + 1 :=
      (Int.ediv_lt_iff_lt_mul (by omega)).mpr (by
        have hx_le : x ≤ q - 1 := by omega
        have hmul : (2 * M) * x ≤ (2 * M) * (q - 1) :=
          Int.mul_le_mul_of_nonneg_left hx_le (by omega)
        nlinarith [hmul])
    rw [← hw] at hlt
    omega
  set d := (q * y + K) / M with hd
  have hrep2 := Int.ediv_add_emod (q * y + K) M
  rw [← hd] at hrep2
  set r2 := (q * y + K) % M with hr2def
  have hr2_0 : 0 ≤ r2 := Int.emod_nonneg _ (ne_of_gt hM)
  have hr2_lt : r2 < M := Int.emod_lt_of_pos _ hM
  rcases lt_or_eq_of_le hwle with hltw | heqw
  · -- No wrap: `y = w`, and the scaled error is `q - r1 + M - 2 * r2`.
    have hy_eq : y = w := by
      rw [hy]
      exact Int.emod_eq_of_lt hw0 hltw
    rw [hy_eq] at hrep2
    have hS : (2 * M) * (d - x) = q - r1 + M - 2 * r2 := by
      have hkey : q * ((2 * M) * (d - x)) = q * (q - r1 + M - 2 * r2) := by
        linear_combination 2 * q * hrep2 + q * hrep1 - q * hMK
      exact Int.eq_of_mul_eq_mul_left (ne_of_gt hqpos) hkey
    have hr1pos : 0 < r1 := by
      have hne : r1 ≠ 0 := by
        intro hz
        have heven : q = 2 * (q * w - M * x) := by
          rw [hz] at hrep1
          linear_combination -hrep1
        omega
      omega
    have hupper : (2 * M) * (d - x) < q + M := by omega
    have hlower : -(q + M) < (2 * M) * (d - x) := by omega
    have habs_lt : (2 * M) * |d - x| < q + M := by
      have h1 : |(2 * M) * (d - x)| < q + M := abs_lt.mpr ⟨hlower, hupper⟩
      have h2 : |(2 * M) * (d - x)| = (2 * M) * |d - x| := by
        rw [abs_mul, abs_of_nonneg (show (0 : ℤ) ≤ 2 * M by omega)]
      rwa [h2] at h1
    have hle : |d - x| ≤ ceilDiv q (2 * M) :=
      le_ceilDiv_of_mul_lt hM habs_lt
    unfold circDist
    exact le_trans (min_le_left _ _) hle
  · -- Wrap: `w = M`, so `y = 0`, `d = 0`, and `q - x` is the circular error.
    have hy0 : y = 0 := by
      rw [hy, heqw]
      exact Int.emod_self
    have hd0 : d = 0 := by
      rw [hd, hy0]
      have harg : q * 0 + K = K := by ring
      rw [harg]
      exact ediv_eq_zero_of_nonneg_lt hK.le (by omega) hM
    have hscaled : (2 * M) * (q - x) ≤ q := by
      rw [heqw] at hrep1
      have hring : (2 * M) * (q - x) = (2 * q) * M - x * (2 * M) := by ring
      rw [hring]
      omega
    have hlt : (2 * M) * (q - x) < q + M := by omega
    have hle : q - x ≤ ceilDiv q (2 * M) :=
      le_ceilDiv_of_mul_lt hM hlt
    unfold circDist
    rw [hd0]
    have habs : |0 - x| = x := by
      rw [zero_sub, abs_neg, abs_of_nonneg hx0]
    rw [habs]
    exact le_trans (min_le_right _ _) hle

/-- Circular compression error (`_roundtrip_values`, `mrcv.py:279-281`):
for odd `q`, `0 < 2^t < q`, `t ≥ 1` and `x ∈ [0, q)`, the circular
distance between `Decompress(Compress(x))` and `x` is at most
`⌈q / 2^(t+1)⌉`. (The weaker assumption `q > 2^(t+1)` from the brief
also works; `2^t < q` plus oddness is what the proof uses: oddness
rules out a compression tie, which is the only way the scaled error
could reach `q + 2^t`.) -/
theorem decompress_compress_error {q : ℤ} {t : ℕ} (ht : 1 ≤ t) (hqodd : Odd q)
    (hqM : (2 : ℤ) ^ t < q) {x : ℤ} (hx0 : 0 ≤ x) (hxq : x < q) :
    circDist q (decompressVal q (compressVal q x t) t) x
      ≤ ceilDiv q ((2 : ℤ) ^ (t + 1)) := by
  have hMK : (2 : ℤ) ^ t = 2 * (2 : ℤ) ^ (t - 1) := two_pow_eq ht
  unfold compressVal decompressVal
  rw [Int.emod_eq_of_lt hx0 hxq, two_pow_succ_eq]
  exact compress_error_core hqodd (by positivity) hMK (by positivity) hqM hx0 hxq

/-- Round-trip at `q = 8380417`, `t = 11` (the `a` coefficients). -/
theorem compress_decompress_8380417_t11 {y : ℤ} (hy0 : 0 ≤ y)
    (hyM : y < (2 : ℤ) ^ 11) :
    compressVal 8380417 (decompressVal 8380417 y 11) 11 = y :=
  compress_decompress_of_lt (by norm_num) (by norm_num) hy0 hyM

/-- Round-trip at `q = 8380417`, `t = 7` (the `b` coefficients). -/
theorem compress_decompress_8380417_t7 {y : ℤ} (hy0 : 0 ≤ y)
    (hyM : y < (2 : ℤ) ^ 7) :
    compressVal 8380417 (decompressVal 8380417 y 7) 7 = y :=
  compress_decompress_of_lt (by norm_num) (by norm_num) hy0 hyM

/-- Circular compression error at `q = 8380417`, `t = 11`: at most
`⌈8380417 / 4096⌉ = 2047`. -/
theorem decompress_compress_error_8380417_t11 {x : ℤ} (hx0 : 0 ≤ x)
    (hxq : x < 8380417) :
    circDist 8380417 (decompressVal 8380417 (compressVal 8380417 x 11) 11) x
      ≤ 2047 := by
  have hodd : Odd (8380417 : ℤ) := ⟨4190208, by norm_num⟩
  have h := decompress_compress_error (q := (8380417 : ℤ)) (t := 11)
    (by norm_num) hodd (by norm_num) hx0 hxq
  have hceil : ceilDiv 8380417 ((2 : ℤ) ^ (11 + 1)) = 2047 := by
    norm_num [ceilDiv]
  rwa [hceil] at h

/-- Circular compression error at `q = 8380417`, `t = 7`: at most
`⌈8380417 / 256⌉ = 32737`. -/
theorem decompress_compress_error_8380417_t7 {x : ℤ} (hx0 : 0 ≤ x)
    (hxq : x < 8380417) :
    circDist 8380417 (decompressVal 8380417 (compressVal 8380417 x 7) 7) x
      ≤ 32737 := by
  have hodd : Odd (8380417 : ℤ) := ⟨4190208, by norm_num⟩
  have h := decompress_compress_error (q := (8380417 : ℤ)) (t := 7)
    (by norm_num) hodd (by norm_num) hx0 hxq
  have hceil : ceilDiv 8380417 ((2 : ℤ) ^ (7 + 1)) = 32737 := by
    norm_num [ceilDiv]
  rwa [hceil] at h

end RotapassProofs
