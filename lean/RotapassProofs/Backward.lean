import Mathlib.Tactic

namespace RotapassProofs

/-- Round-half-away-from-zero quotient of `x` by `B`, exactly as
`_quot_from_coeffs` computes it (`mrcv.py:686-687`):
`(|x| + B/2) / B` with the sign of `x` (ties, i.e. the remainder
`|x| mod B` equal to `B/2`, round away from zero). -/
def roundHalfAwayQuot (x B : ℤ) : ℤ :=
  if 0 ≤ x then (|x| + B / 2) / B else -((|x| + B / 2) / B)

private theorem ediv_eq_zero_of_bounds {a b : ℤ} (h0 : 0 ≤ a) (hlt : a < b)
    (hb : 0 < b) : a / b = 0 := by
  apply le_antisymm
  · have hlt1 : a / b < 1 := (Int.ediv_lt_iff_lt_mul hb).mpr (by simpa using hlt)
    omega
  · exact Int.ediv_nonneg h0 hb.le

private theorem ediv_eq_of_mul_add {B s k : ℤ} (hB : 0 < B) (hk0 : 0 ≤ k)
    (hk : k < B) : (B * s + k) / B = s := by
  have h1 : (B * s + k) / B = k / B + s := by
    rw [show B * s + k = k + B * s by ring]
    exact Int.add_mul_ediv_left k s (ne_of_gt hB)
  rw [h1, ediv_eq_zero_of_bounds hk0 hk hB, zero_add]

/-- Backward secret derivation, general base (`_quot_from_coeffs`,
`mrcv.py:682-691`, applied by `_derive_previous_secret` at `:675`):
if `B ≥ 8` and `|e| ≤ 2`, then rounding `(e + B * s) / B` half away
from zero gives `s` and the remainder is `e`. (No bound on `s` is
needed; the hypothesis `|s| ≤ 2` of the brief is more than enough.)
The side condition that matters is `|e| < B / 2`, so no tie occurs. -/
theorem backward_round_general {B s e : ℤ} (hB : 8 ≤ B) (he : |e| ≤ 2) :
    roundHalfAwayQuot (e + B * s) B = s
      ∧ (e + B * s) - roundHalfAwayQuot (e + B * s) B * B = e := by
  obtain ⟨helo, hehi⟩ := abs_le.mp he
  have hBpos : 0 < B := by omega
  have hhalf_lo : 0 ≤ e + B / 2 := by omega
  have hhalf_hi : e + B / 2 < B := by omega
  have hhalf_lo' : 0 ≤ -e + B / 2 := by omega
  have hhalf_hi' : -e + B / 2 < B := by omega
  have hquot : roundHalfAwayQuot (e + B * s) B = s := by
    unfold roundHalfAwayQuot
    by_cases hspos : 0 < s
    · have hBs : B ≤ B * s := by
        calc B = B * 1 := by ring
          _ ≤ B * s := Int.mul_le_mul_of_nonneg_left hspos (by omega)
      have hxpos : 0 ≤ e + B * s := by omega
      rw [if_pos hxpos, abs_of_nonneg hxpos]
      have harg : e + B * s + B / 2 = B * s + (e + B / 2) := by ring
      rw [harg]
      exact ediv_eq_of_mul_add hBpos hhalf_lo hhalf_hi
    · by_cases hs0 : s = 0
      · subst hs0
        have hx : e + B * 0 = e := by ring
        rw [hx]
        have hnum0 : 0 ≤ |e| + B / 2 := by
          have h1 := abs_nonneg e
          omega
        have hnumlt : |e| + B / 2 < B := by omega
        have hzero : (|e| + B / 2) / B = 0 :=
          ediv_eq_zero_of_bounds hnum0 hnumlt hBpos
        split_ifs <;> simp [hzero]
      · have hsneg : s < 0 := by omega
        have hBs : B * s ≤ B * (-1) :=
          Int.mul_le_mul_of_nonneg_left (by omega) (by omega)
        have hxneg : e + B * s < 0 := by
          rw [mul_neg, mul_one] at hBs
          omega
        rw [if_neg (not_le.mpr hxneg)]
        have hxabs : |e + B * s| = B * (-s) + (-e) := by
          rw [abs_of_neg hxneg]
          ring
        rw [hxabs]
        have harg : B * (-s) + -e + B / 2 = B * (-s) + (-e + B / 2) := by ring
        rw [harg, ediv_eq_of_mul_add hBpos hhalf_lo' hhalf_hi']
        simp
  exact ⟨hquot, by rw [hquot]; ring⟩

/-- Backward secret derivation at the actual base `B = 2^16`
(`_quot_from_coeffs`, `mrcv.py:678-691`): for a CBD error `e` with
`|e| ≤ 2` (and any secret coefficient `s`, in particular
`|s| ≤ 2`), rounding `(e + 65536 * s) / 65536` half away from zero
gives `s`, with remainder `e`. -/
theorem backward_secret_65536 {s e : ℤ} (he : |e| ≤ 2) :
    roundHalfAwayQuot (e + 65536 * s) 65536 = s
      ∧ (e + 65536 * s) - roundHalfAwayQuot (e + 65536 * s) 65536 * 65536 = e :=
  backward_round_general (by norm_num) he

end RotapassProofs
