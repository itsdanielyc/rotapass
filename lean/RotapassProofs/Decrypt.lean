import Mathlib.Tactic

namespace RotapassProofs

/-- Circular distance on `ℤ / q`: `min |a - b| (q - |a - b|)`. -/
def circDist (q a b : ℤ) : ℤ := min |a - b| (q - |a - b|)

/-- One bit of `_decrypt_poly_bits` (`src/rotapass/crypto/mrcv.py:886-893`)
at a single coefficient: reduce `x` mod `q`, then output `1` iff the
circular distance to `⌊q/2⌋` is strictly less than the circular
distance to `0` (ties output `0`, as `dist1 < dist0` does in Python;
for `v ∈ [0, q)` the distance to `0` is `min v (q - v)`, as Python
computes it). -/
def decryptBit (q x : ℤ) : ℤ :=
  if circDist q (x % q) (q / 2) < circDist q (x % q) 0 then 1 else 0

private theorem emod_of_neg_add {q x : ℤ} (h1 : -q < x) (h2 : x < 0) :
    x % q = x + q := by
  have h : x % q = (x + q) % q := by
    calc x % q = (x + q * 1) % q := (Int.add_mul_emod_self_left x q 1).symm
      _ = (x + q) % q := by rw [mul_one]
  rw [h]
  exact Int.emod_eq_of_lt (by omega) (by omega)

/-- Decryption (`_decrypt_poly_bits`, `mrcv.py:886-893`): for odd
`q`, a bit `m ∈ {0, 1}` and noise `n` with `2 * |n| < ⌊q/2⌋`, the
value `(n + m * ⌊q/2⌋) mod q` decodes to `m`.

The condition is the sharp symmetric one. The brief's `|n| < q / 4`
(`4 * |n| < q`) is false at the boundary layer `4 * |n| = q - 1`:
at `q = 8380417`, `m = 1`, `n = -2095104` the two circular distances
tie, Python's strict `<` outputs `0`, and the bit is wrong. Under
`2 * |n| < ⌊q/2⌋` (for odd `q`, equivalently `4 * |n| < q - 1`)
every case decodes strictly correctly. -/
theorem decryptBit_correct {q m n : ℤ} (hqodd : Odd q) (hm : m = 0 ∨ m = 1)
    (hn : 2 * |n| < q / 2) :
    decryptBit q (n + m * (q / 2)) = m := by
  obtain ⟨k, hk⟩ := hqodd
  subst hk
  have hH : (2 * k + 1) / 2 = k := by omega
  rw [hH] at hn
  have hkpos : 0 < k := by
    have h1 := abs_nonneg n
    omega
  unfold decryptBit circDist
  rw [hH]
  rcases hm with rfl | rfl
  · -- m = 0
    simp only [zero_mul, add_zero]
    rcases le_or_gt 0 n with hn0 | hn0
    · have hna : |n| = n := abs_of_nonneg hn0
      have hv : n % (2 * k + 1) = n :=
        Int.emod_eq_of_lt hn0 (by omega)
      have e1 : |n - k| = k - n := by
        rw [abs_of_nonpos (by omega)]
        ring
      have e2 : |n - 0| = n := by rw [sub_zero, abs_of_nonneg hn0]
      rw [hv, e1, e2]
      rw [if_neg (by
        rw [min_eq_left (by omega), min_eq_left (by omega)]
        omega)]
    · have hna : |n| = -n := abs_of_neg hn0
      have hv : n % (2 * k + 1) = n + (2 * k + 1) :=
        emod_of_neg_add (by omega) hn0
      have e1 : |n + (2 * k + 1) - k| = k + 1 + n := by
        rw [abs_of_nonneg (by omega)]
        ring
      have e2 : |n + (2 * k + 1) - 0| = n + (2 * k + 1) := by
        rw [sub_zero, abs_of_nonneg (by omega)]
      rw [hv, e1, e2]
      rw [if_neg (by
        rw [min_eq_left (by omega), min_eq_right (by omega)]
        omega)]
  · -- m = 1
    simp only [one_mul]
    rcases le_or_gt 0 n with hn0 | hn0
    · have hna : |n| = n := abs_of_nonneg hn0
      have hv : (n + k) % (2 * k + 1) = n + k :=
        Int.emod_eq_of_lt (by omega) (by omega)
      have e1 : |n + k - k| = n := by
        rw [add_sub_cancel_right, abs_of_nonneg hn0]
      have e2 : |n + k - 0| = n + k := by
        rw [sub_zero, abs_of_nonneg (by omega)]
      rw [hv, e1, e2,
        if_pos (lt_of_le_of_lt (min_le_left _ _) (lt_min (by omega) (by omega)))]
    · have hna : |n| = -n := abs_of_neg hn0
      have hv : (n + k) % (2 * k + 1) = n + k :=
        Int.emod_eq_of_lt (by omega) (by omega)
      have e1 : |n + k - k| = -n := by
        rw [add_sub_cancel_right, abs_of_neg hn0]
      have e2 : |n + k - 0| = n + k := by
        rw [sub_zero, abs_of_nonneg (by omega)]
      rw [hv, e1, e2,
        if_pos (lt_of_le_of_lt (min_le_left _ _) (lt_min (by omega) (by omega)))]

end RotapassProofs
