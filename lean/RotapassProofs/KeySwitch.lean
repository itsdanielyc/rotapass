import Mathlib.Tactic
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Ring.Finset

namespace RotapassProofs

variable {R : Type*} [CommRing R] {k l : ℕ}

/-- The module dot product `⟪v, w⟫ = ∑ i, v i * w i` over a
commutative ring. In `mrcv.py` this is `_inner` applied coefficientwise
in each polynomial of `R_q`; here the polynomials are abstracted away
and only the sum over the module components remains. -/
def dotProd (v w : Fin k → R) : R := ∑ i, v i * w i

/-- The switched `a' = -∑_{i,j} d i j • α i j`, written pointwise.
This is the assignment in `_apply_body_slow`
(`src/rotapass/crypto/mrcv.py:753`, accumulating over `t` there) and
in `_apply_with_specs` (`:776`). -/
def switchedA (d : Fin k → Fin l → R) (α : Fin k → Fin l → Fin k → R) :
    Fin k → R :=
  fun t => -∑ i, ∑ j, d i j * α i j t

/-- The switched `b' = b - ∑_{i,j} d i j * β i j` (`mrcv.py:754` and
`:777`). -/
def switchedB (b : R) (d : Fin k → Fin l → R) (β : Fin k → Fin l → R) : R :=
  b - ∑ i, ∑ j, d i j * β i j

/-- Key-switch correctness, the heart of `apply`
(`mrcv.py:1111-1125`, via `_apply_with_specs` at `:1124`): in any
commutative ring, for module vectors of length `k` (`Fin k → R`),
digits `d`, base `B`, with `a i = ∑ j, d i j * B ^ j` (the balanced
decomposition `_decompose`/`_decompose_all` provides exactly this)
and token entries
`β i j = ⟪α i j, s_new⟫ + e i j + B ^ j * s_old i`
(`_make_token`, `mrcv.py:610-614`), the switched pair satisfies

`b' - ⟪a', s_new⟫ = b - ⟪a, s_old⟫ - ∑_{i,j} d i j * e i j`,

i.e. the decryption value is preserved up to the explicit
key-switch noise `∑ d i j * e i j`. Pure ring algebra with `Finset`
sums; no hypothesis on `R`, `k` or `l` beyond commutativity. -/
theorem key_switch_correctness (a : Fin k → R) (b : R) (s_old s_new : Fin k → R)
    (d : Fin k → Fin l → R) (B : R) (α : Fin k → Fin l → Fin k → R)
    (β e : Fin k → Fin l → R)
    (ha : ∀ i, a i = ∑ j, d i j * B ^ j.val)
    (hβ : ∀ i j, β i j = dotProd (α i j) s_new + e i j + B ^ j.val * s_old i) :
    switchedB b d β - dotProd (switchedA d α) s_new
      = b - dotProd a s_old - ∑ i, ∑ j, d i j * e i j := by
  have hA' : dotProd (switchedA d α) s_new
      = -∑ i, ∑ j, d i j * dotProd (α i j) s_new := by
    unfold dotProd switchedA
    calc (∑ t, (-∑ i, ∑ j, d i j * α i j t) * s_new t)
        = -∑ t, (∑ i, ∑ j, d i j * α i j t) * s_new t := by
          simp only [neg_mul, Finset.sum_neg_distrib]
      _ = -∑ t, ∑ i, ∑ j, (d i j * α i j t) * s_new t := by
          congr 1
          refine Finset.sum_congr rfl (fun t _ => ?_)
          rw [Finset.sum_mul]
          exact Finset.sum_congr rfl (fun i _ => Finset.sum_mul ..)
      _ = -∑ i, ∑ j, ∑ t, (d i j * α i j t) * s_new t := by
          congr 1
          rw [Finset.sum_comm]
          exact Finset.sum_congr rfl (fun i _ => Finset.sum_comm)
      _ = -∑ i, ∑ j, d i j * dotProd (α i j) s_new := by
          congr 1
          refine Finset.sum_congr rfl (fun i _ => Finset.sum_congr rfl (fun j _ => ?_))
          show (∑ t, (d i j * α i j t) * s_new t) = d i j * dotProd (α i j) s_new
          unfold dotProd
          rw [Finset.mul_sum]
          exact Finset.sum_congr rfl (fun t _ => by ring)
  have hBsum : (∑ i, ∑ j, d i j * β i j)
      = (∑ i, ∑ j, d i j * dotProd (α i j) s_new)
        + (∑ i, ∑ j, d i j * e i j)
        + (∑ i, ∑ j, d i j * (B ^ j.val * s_old i)) := by
    calc (∑ i, ∑ j, d i j * β i j)
        = ∑ i, ∑ j, (d i j * dotProd (α i j) s_new + d i j * e i j
            + d i j * (B ^ j.val * s_old i)) := by
          refine Finset.sum_congr rfl (fun i _ => Finset.sum_congr rfl (fun j _ => ?_))
          rw [hβ i j]
          ring
      _ = (∑ i, ∑ j, d i j * dotProd (α i j) s_new)
          + (∑ i, ∑ j, d i j * e i j)
          + (∑ i, ∑ j, d i j * (B ^ j.val * s_old i)) := by
          simp [Finset.sum_add_distrib]
  have hAold : dotProd a s_old = ∑ i, ∑ j, d i j * (B ^ j.val * s_old i) := by
    unfold dotProd
    calc (∑ i, a i * s_old i)
        = ∑ i, (∑ j, d i j * B ^ j.val) * s_old i := by
          exact Finset.sum_congr rfl (fun i _ => by rw [ha i])
      _ = ∑ i, ∑ j, (d i j * B ^ j.val) * s_old i := by
          exact Finset.sum_congr rfl (fun i _ => Finset.sum_mul ..)
      _ = ∑ i, ∑ j, d i j * (B ^ j.val * s_old i) := by
          refine Finset.sum_congr rfl (fun i _ => Finset.sum_congr rfl (fun j _ => ?_))
          ring
  unfold switchedB
  rw [hA', hBsum, hAold]
  abel

end RotapassProofs
