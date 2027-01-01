import Lake

open Lake DSL

package rotapass_proofs where
  leanOptions := #[⟨`pp.unicode.fun, true⟩]

require mathlib from git
  "https://github.com/leanprover-community/mathlib4" @ "v4.21.0"

@[default_target]
lean_lib RotapassProofs where
