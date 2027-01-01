"""scripts/lattice_estimate.py must track rotapass.crypto.mrcv parameters."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import rotapass.crypto.mrcv as mrcv


def _load_script():
    path = Path(__file__).resolve().parent.parent / "scripts" / "lattice_estimate.py"
    spec = importlib.util.spec_from_file_location("lattice_estimate", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # dataclasses look the module up here
    spec.loader.exec_module(mod)
    return mod


def test_lattice_script_parameters_match_mrcv():
    mod = _load_script()
    expected = (mrcv._N, mrcv._Q, mrcv._K, mrcv._L)
    assert (mod._N, mod._Q, mod._K, mod._L) == expected
    assert mod._FALLBACK == expected


def test_lattice_script_cases():
    mod = _load_script()
    cases = {case.key: case for case in mod.build_cases()}
    record = cases["record_m256"]
    assert record.n == mrcv._K * mrcv._N == 1280
    assert record.m == mrcv._N == 256 and record.gated
    assert cases["record_m1280"].m == 5 * mrcv._N == 1280
    token = cases["token_given_old"]
    assert token.m == mrcv._K * mrcv._L * mrcv._N == 3840 and token.gated
    assert cases["k4_sensitivity"].n == 4 * mrcv._N == 1024
    assert cases["k4_sensitivity"].m == 4 * mrcv._L * mrcv._N == 3072
