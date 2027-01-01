import Mathlib.Tactic

namespace RotapassProofs

/-- One balanced base-256 digit: `((x + 128) % 256) - 128`, in `[-128, 128)`.
Mirrors `_decompose` in `src/rotapass/crypto/mrcv.py:717` (and line 719
for the second digit). Lean's `Int` `%`/`/` are floor division with a
non-negative remainder for the positive divisor `256`, exactly as
Python's `%`/`//` are at these lines. -/
def balancedDigit (x : ℤ) : ℤ := ((x + 128) % 256) - 128

/-- The quotient after removing the balanced digit:
`(x - balancedDigit x) / 256`. Mirrors lines 718 and 720. -/
def balancedNext (x : ℤ) : ℤ := (x - balancedDigit x) / 256

/-- One step of `_decompose`: `x = d + 256 * r` with `d ∈ [-128, 128)`. -/
theorem balanced_step (x : ℤ) :
    x = balancedDigit x + 256 * balancedNext x
      ∧ -128 ≤ balancedDigit x ∧ balancedDigit x < 128 := by
  unfold balancedNext balancedDigit
  have hm0 : 0 ≤ (x + 128) % 256 := Int.emod_nonneg _ (by norm_num)
  have hm1 : (x + 128) % 256 < 256 := Int.emod_lt_of_pos _ (by norm_num)
  have hdecomp := Int.ediv_add_emod (x + 128) 256
  have hdiv : (x - (((x + 128) % 256) - 128)) / 256 = (x + 128) / 256 := by
    have heq : x - (((x + 128) % 256) - 128) = 256 * ((x + 128) / 256) := by omega
    rw [heq]
    exact Int.mul_ediv_cancel_left _ (by norm_num)
  refine ⟨?_, by omega, by omega⟩
  rw [hdiv]
  omega

/-- Balanced base-256 decomposition (`_decompose`,
`src/rotapass/crypto/mrcv.py:714-721`): for every integer `c` with
`|c| ≤ (q - 1) / 2` at `q = 8380417`, the three digits satisfy
`c = d0 + 256 * d1 + 65536 * d2`, `d0, d1 ∈ [-128, 128)` and
`|d2| ≤ 64`. Proved for all `c` in the range (two applications of
`balanced_step` plus linear arithmetic), not by enumeration. -/
theorem decompose_balanced {c : ℤ} (hc : |c| ≤ 4190208) :
    c = balancedDigit c
        + 256 * balancedDigit (balancedNext c)
        + 65536 * balancedNext (balancedNext c)
      ∧ -128 ≤ balancedDigit c ∧ balancedDigit c < 128
      ∧ -128 ≤ balancedDigit (balancedNext c)
        ∧ balancedDigit (balancedNext c) < 128
      ∧ |balancedNext (balancedNext c)| ≤ 64 := by
  have h1 := balanced_step c
  have h2 := balanced_step (balancedNext c)
  obtain ⟨hc1, hc2⟩ := abs_le.mp hc
  refine ⟨by omega, h1.2.1, h1.2.2, h2.2.1, h2.2.2, ?_⟩
  rw [abs_le]
  omega

end RotapassProofs
