"""Speed and size of the ModuleRCV operations behind each service call.

    uv run python scripts/bench.py            # default: 7 runs per measurement
    uv run python scripts/bench.py --runs 21

Prints the median and range in milliseconds for each operation, and the
record and token sizes. Verify and rekey answers are checked (a correct
password verifies, a wrong one does not), so a fast-but-broken change shows
up as FAIL rather than as a speed-up. This cannot catch a change that is
wrong but self-consistent; byte-exactness is what
tests/crypto/test_known_answers.py checks, so run the tests too. Argon2id is not included:
it costs the same whatever the scheme does (about 20 ms at OWASP minimum).
"""

from __future__ import annotations

import argparse
import statistics
import sys
import time
from collections.abc import Callable

from rotapass.crypto.hashing import OWASP_MIN
from rotapass.crypto.mrcv import ModuleRCV
from rotapass.service.envelope import encode_envelope

UID = b"bench-user"
X = bytes(range(32))
WRONG_X = bytes(range(1, 33))


def timed(fn: Callable[[], object], runs: int) -> tuple[list[float], object]:
    times = []
    result: object = None
    for _ in range(runs):
        t0 = time.perf_counter()
        result = fn()
        times.append((time.perf_counter() - t0) * 1000)
    return times, result


def report(name: str, times: list[float], ok: bool = True) -> bool:
    med = statistics.median(times)
    status = "" if ok else "   FAIL"
    print(f"{name:<34} {med:9.2f} ms   ({min(times):.2f} .. {max(times):.2f}){status}")
    return ok


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=7)
    parser.add_argument("--max-age", type=int, default=20, help="largest epochs-since-creation to time")
    args = parser.parse_args()
    if args.runs < 1 or args.max_age < 1:
        parser.error("--runs and --max-age must be at least 1")
    runs = args.runs
    all_ok = True

    scheme = ModuleRCV()
    keys = [scheme.keygen()]
    ages = sorted({1, 5, args.max_age})
    # One record created at epoch 0, brought forward one epoch at a time.
    record0 = scheme.protect(keys[0], UID, X)

    times, rec = timed(lambda: scheme.protect(keys[0], UID, X), runs)
    all_ok &= report("protect (register)", times, rec == record0)

    times, ok = timed(lambda: scheme.verify(keys[0], UID, X, record0), runs)
    wrong = scheme.verify(keys[0], UID, WRONG_X, record0)
    all_ok &= report("verify, record current", times, ok is True and wrong is False)

    rotate_times = []
    apply_times = []
    forwarded = {0: record0}
    current = record0
    for epoch in range(1, max(ages) + 1):
        t0 = time.perf_counter()
        keys.append(scheme.keygen())
        rotate_times.append((time.perf_counter() - t0) * 1000)
        token = keys[-1].issued_tokens[-1]
        t0 = time.perf_counter()
        current = scheme.apply(token, current)
        apply_times.append((time.perf_counter() - t0) * 1000)
        forwarded[epoch] = current
    all_ok &= report("rotate (new key + token)", rotate_times)
    all_ok &= report("apply one token to one record", apply_times)

    for age in ages:
        key = keys[age]
        rec = forwarded[age]
        times, ok = timed(lambda key=key, rec=rec: scheme.verify(key, UID, X, rec), runs)
        wrong = scheme.verify(key, UID, WRONG_X, rec)
        all_ok &= report(f"verify, record {age} epoch(s) old", times, ok is True and wrong is False)

    for age in ages:
        key = keys[age]
        rec = forwarded[age]
        times, fresh = timed(lambda key=key, rec=rec: scheme.rekey(key, rec), runs)
        ok = isinstance(fresh, bytes) and scheme.verify(key, UID, X, fresh)
        all_ok &= report(f"rekey, record {age} epoch(s) old", times, ok)

    token = keys[-1].issued_tokens[-1]
    envelope = encode_envelope(0, OWASP_MIN, bytes(16), record0)
    print(f"{'record (raw bytes)':<34} {len(record0):9d} B")
    print(f"{'record (stored string)':<34} {len(envelope):9d} chars")
    print(f"{'rotation token':<34} {len(token):9d} B")
    print("all results correct" if all_ok else "SOME RESULTS WRONG")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
