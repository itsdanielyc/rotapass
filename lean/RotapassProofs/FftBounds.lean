import Mathlib.Tactic

namespace RotapassProofs

/-- FFT-path magnitude bound for `q = 8380417` (see the comments at
`src/rotapass/crypto/mrcv.py:15-18` and `:319`): a small-secret
convolution coefficient built from `256` products of a value `< q`
and a secret coefficient of magnitude `≤ 2`, over `5` module
components. -/
theorem fft_bound_small_coeff :
    (256 * 2 * (8380417 - 1) * 5 : ℕ) < 2 ^ 35 := by
  norm_num

/-- FFT-path magnitude bound (`mrcv.py:319`): a product of
coefficients bounded by `256 * 128 * (q - 1)` stays below `2^38`. -/
theorem fft_bound_single_product :
    (256 * 128 * (8380417 - 1) : ℕ) < 2 ^ 38 := by
  norm_num

/-- FFT-path magnitude bound (`mrcv.py:15-18`): an accumulated sum of
`15` such products stays below `2^42` (hence also below the `2^43`
quoted in the module docstring). -/
theorem fft_bound_accumulated :
    (15 * 256 * 128 * (8380417 - 1) : ℕ) < 2 ^ 42 := by
  norm_num

end RotapassProofs
