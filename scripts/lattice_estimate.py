"""Measure ModuleRCV's security level with the lattice estimator.

Runs malb/lattice-estimator (needs SageMath) on plain-LWE flattenings of
ModuleRCV's parameters, read from rotapass.crypto.mrcv, and prints the
cheapest rough and full attack per case. Exits non-zero if any gated
(record/token) case's estimate is below --min-bits.

Usage (in the sagemath container, see .github/workflows/lattice-estimate.yml):

    sage -python scripts/lattice_estimate.py [--mode rough|full|both]

    PYTHONPATH=lattice-estimator sage -python scripts/lattice_estimate.py

Cases: one stored record is 256 LWE samples (m=256); records sharing an
epoch secret add up (m=1280 for 5); given the old secret, a rotation
token is plain LWE for the new secret with m = k*l*256 = 3840 samples.
The k=4 and Kyber512 rows are reference/sensitivity only, not gated.
"""

from __future__ import annotations

import argparse
import math
import sys
from dataclasses import dataclass
from pathlib import Path

_REPO = Path(__file__).resolve().parent.parent
for _p in (_REPO / "src", _REPO / "lattice-estimator"):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

_FALLBACK = (256, 8380417, 5, 3)  # _N, _Q, _K, _L as in rotapass.crypto.mrcv
try:
    from rotapass.crypto.mrcv import _K, _L, _N, _Q

    _FROM_MRCV = True
except ImportError:  # running without the rotapass package installed
    _N, _Q, _K, _L = _FALLBACK
    _FROM_MRCV = False


@dataclass(frozen=True)
class Case:
    key: str
    label: str
    n: int
    m: int
    gated: bool


def build_cases() -> list[Case]:
    return [
        Case("record_m256", "record (1)", _K * _N, _N, True),
        Case("record_m1280", "records sharing secret (5)", _K * _N, 5 * _N, True),
        Case("token_given_old", "token given old secret", _K * _N, _K * _L * _N, True),
        Case("k4_sensitivity", "k=4 sensitivity (not deployed)", 4 * _N, 4 * _L * _N, False),
    ]


def _best(res: dict) -> tuple[str, float]:
    """(attack name, log2 rop) of the cheapest entry, or ('-', inf)."""
    best_attack, best_bits = "-", math.inf
    for attack, cost in res.items():
        try:
            rop = float(cost["rop"])
        except (KeyError, TypeError, ValueError, OverflowError):
            continue
        bits = math.log2(rop) if math.isfinite(rop) and rop > 0 else math.inf
        if bits < best_bits:
            best_attack, best_bits = attack, bits
    return best_attack, best_bits


def _fmt(attack: str, bits: float) -> str:
    if attack == "-":
        return "-"
    return "inf" if math.isinf(bits) else f"{bits:.1f}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--min-bits", type=float, default=128.0, help="gate for record/token cases")
    ap.add_argument("--mode", choices=["rough", "full", "both"], default="both")
    args = ap.parse_args()

    from estimator import LWE, ND, schemes  # lazy: needs Sage, absent under pytest

    cbd2 = ND.CenteredBinomial(2)
    rows: list[tuple[str, bool, str, float, str, float]] = []

    def run(label: str, params: object, gated: bool) -> None:
        rough = (
            _best(LWE.estimate.rough(params, quiet=True))
            if args.mode in ("rough", "both")
            else ("-", math.inf)
        )
        full = _best(LWE.estimate(params, quiet=True)) if args.mode in ("full", "both") else ("-", math.inf)
        rows.append((label, gated, rough[0], rough[1], full[0], full[1]))

    for case in build_cases():
        params = LWE.Parameters(n=case.n, q=_Q, Xs=cbd2, Xe=cbd2, m=case.m, tag=case.label)
        run(case.label, params, case.gated)
    run("Kyber512 (reference)", schemes.Kyber512, False)

    source = "rotapass.crypto.mrcv" if _FROM_MRCV else "built-in fallback (see warning)"
    print(f"ModuleRCV lattice-estimate (n={_K * _N}, q={_Q}, CBD(2); parameters from {source})")
    print("classical rop, log2 bits; attack = cheapest")
    print(f"{'case':<36} {'rough attack':<16} {'rough':>8}  {'full attack':<16} {'full':>8}")
    for label, _gated, r_attack, r_bits, f_attack, f_bits in rows:
        print(
            f"{label:<36} {r_attack:<16} {_fmt(r_attack, r_bits):>8}  "
            f"{f_attack:<16} {_fmt(f_attack, f_bits):>8}"
        )

    if not _FROM_MRCV:
        print("warning: rotapass.crypto.mrcv not importable; used fallback constants", file=sys.stderr)
    failures = [
        label
        for label, gated, r_attack, r_bits, f_attack, f_bits in rows
        if gated and (f_bits if args.mode != "rough" else r_bits) < args.min_bits
    ]
    if failures:
        print(f"FAIL: below {args.min_bits:g} bits: {', '.join(failures)}", file=sys.stderr)
        return 1
    which = "rough" if args.mode == "rough" else "full"
    print(f"ok: all gated cases >= {args.min_bits:g} bits ({which} classical rop)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
