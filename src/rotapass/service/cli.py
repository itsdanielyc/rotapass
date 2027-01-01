"""Command line interface for rotapass."""

from __future__ import annotations

import argparse
import base64
import logging
import math
import os
import sys
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from ..crypto.hashing import OWASP_MIN, TEST_ONLY
from .app import create_app
from .keystore import (
    Keystore,
    KeystoreError,
    acquire_state_lock,
    change_master_key,
    generate_master_key,
    load_master_key_from_env,
    load_new_master_key_from_env,
)

__all__ = ["main"]

_MIN_TOKEN_CHARS = 32


def _load_keystore(state: Path) -> Keystore:
    return Keystore.load(state, load_master_key_from_env())


def _print_events(events: list[dict[str, Any]]) -> None:
    print(f"{'seq':<4} {'time':<28} {'event':<18} {'epoch':<6} {'min_creation_epoch':<18} via")
    for event in events:
        print(
            f"{int(event['seq']):<4} {str(event['time']):<28} {str(event['event']):<18} "
            f"{int(event['epoch']):<6} {int(event['min_creation_epoch']):<18} {str(event['via'])}"
        )


def _non_negative_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid integer value: {text!r}") from None
    if value < 0:
        raise argparse.ArgumentTypeError("value must be non-negative")
    return value


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid integer value: {text!r}") from None
    if value <= 0:
        raise argparse.ArgumentTypeError("value must be positive")
    return value


def _replica_check_seconds(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid number value: {text!r}") from None
    if not math.isfinite(value) or value < 0.1:
        raise argparse.ArgumentTypeError("value must be at least 0.1")
    return value


def _limit_from_env(name: str, flag_value: int | None, default: int, *, positive: bool = False) -> int:
    if flag_value is not None:
        return flag_value
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise KeystoreError(f"{name} must be an integer") from None
    if positive and value <= 0:
        raise KeystoreError(f"{name} must be positive")
    if not positive and value < 0:
        raise KeystoreError(f"{name} must be non-negative")
    return value


def _serve_limit_kwargs(args: argparse.Namespace) -> dict[str, int]:
    return {
        "login_failures": _limit_from_env("ROTAPASS_LOGIN_FAILURES", args.login_failures, 10),
        "login_refill_seconds": _limit_from_env(
            "ROTAPASS_LOGIN_REFILL_SECONDS", args.login_refill_seconds, 60, positive=True
        ),
        "client_attempts": _limit_from_env("ROTAPASS_CLIENT_ATTEMPTS", args.client_attempts, 100),
        "client_refill_seconds": _limit_from_env(
            "ROTAPASS_CLIENT_REFILL_SECONDS", args.client_refill_seconds, 1, positive=True
        ),
    }


def _check_tokens() -> tuple[str, str]:
    api = os.environ.get("ROTAPASS_API_TOKEN", "")
    admin = os.environ.get("ROTAPASS_ADMIN_TOKEN", "")
    for name, value in (("ROTAPASS_API_TOKEN", api), ("ROTAPASS_ADMIN_TOKEN", admin)):
        if len(value) < _MIN_TOKEN_CHARS:
            raise KeystoreError(f"{name} must be set and at least {_MIN_TOKEN_CHARS} characters")
        if any(not 33 <= ord(ch) <= 126 for ch in value):
            raise KeystoreError(f"{name} must contain only printable non-space ASCII characters")
    if api == admin:
        raise KeystoreError("ROTAPASS_API_TOKEN and ROTAPASS_ADMIN_TOKEN must be different")
    return api, admin


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="rotapass",
        description="HTTP+JSON password-verifier key holder (ModuleRCV).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("gen-master-key", help="print a new random master key (base64, 32 bytes)")

    p_init = sub.add_parser("init", help="create a fresh epoch-0 state file")
    p_init.add_argument("--state", required=True, type=Path, help="state file path")

    p_serve = sub.add_parser("serve", help="run the HTTP service")
    p_serve.add_argument("--state", required=True, type=Path, help="state file path")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", default=8000, type=int)
    p_serve.add_argument(
        "--replica",
        action="store_true",
        help=(
            "run as a read-only replica: take no state lock, refuse rotate/retire, "
            "and reload the state file whenever the primary changes it"
        ),
    )
    p_serve.add_argument(
        "--replica-check-seconds",
        type=_replica_check_seconds,
        default=1.0,
        help=(
            "replica only: re-read and hash the state file at least this often "
            "(seconds, minimum 0.1, default 1.0), catching changes whose stat "
            "tuple does not move"
        ),
    )
    p_serve.add_argument(
        "--argon2",
        choices=["owasp", "test"],
        default="owasp",
        help="Argon2id parameter set for new/refreshed records (default: owasp)",
    )
    p_serve.add_argument(
        "--login-failures",
        type=_non_negative_int,
        default=None,
        help=(
            "failed logins allowed per user before 429 (0 disables; default 10, env ROTAPASS_LOGIN_FAILURES)"
        ),
    )
    p_serve.add_argument(
        "--login-refill-seconds",
        type=_positive_int,
        default=None,
        help=("seconds per refilled failed-login token (default 60, env ROTAPASS_LOGIN_REFILL_SECONDS)"),
    )
    p_serve.add_argument(
        "--client-attempts",
        type=_non_negative_int,
        default=None,
        help=(
            "verify/register attempts allowed per client before 429 "
            "(0 disables; default 100, env ROTAPASS_CLIENT_ATTEMPTS)"
        ),
    )
    p_serve.add_argument(
        "--client-refill-seconds",
        type=_positive_int,
        default=None,
        help=("seconds per refilled client-attempt token (default 1, env ROTAPASS_CLIENT_REFILL_SECONDS)"),
    )

    p_rotate = sub.add_parser("rotate", help="rotate to the next epoch offline (service stopped)")
    p_rotate.add_argument("--state", required=True, type=Path, help="state file path")

    p_retire = sub.add_parser(
        "retire",
        help="retire records created before an epoch (offline; service stopped)",
    )
    p_retire.add_argument("--state", required=True, type=Path, help="state file path")
    p_retire.add_argument("--before-epoch", required=True, type=int, help="reject creation epochs below this")

    p_change = sub.add_parser(
        "change-master-key",
        help="re-encrypt state with a new master key (offline; service stopped)",
    )
    p_change.add_argument("--state", required=True, type=Path, help="state file path")

    p_status = sub.add_parser(
        "status", help="show epoch, token count, min_creation_epoch and log summary"
    )
    p_status.add_argument("--state", required=True, type=Path, help="state file path")

    p_log = sub.add_parser("log", help="show the key-change log for a state file")
    p_log.add_argument("--state", required=True, type=Path, help="state file path")
    p_log.add_argument(
        "--verify",
        action="store_true",
        help="verify the log mac chain and head against the state file (exit 2 on failure)",
    )

    args = parser.parse_args(argv)

    try:
        if args.command == "gen-master-key":
            print(base64.b64encode(generate_master_key()).decode("ascii"))
            return 0

        if args.command == "init":
            with acquire_state_lock(args.state):
                Keystore.create(args.state, load_master_key_from_env(), "cli")
            print(f"initialized key-holder state at epoch 0: {args.state}")
            return 0

        if args.command == "status":
            ks = _load_keystore(args.state)
            snap = ks.snapshot()
            print(f"epoch: {snap.epoch}")
            print(f"tokens: {len(snap.tokens)}")
            print(f"min_creation_epoch: {snap.min_creation_epoch}")
            events, reason = ks.verify_key_change_log()
            if reason is None:
                print(f"log: {len(events)} events, chain OK")
            else:
                print(f"log: {len(events)} events, chain FAILED: {reason}")
            return 0

        if args.command == "log":
            ks = _load_keystore(args.state)
            events, reason = ks.verify_key_change_log()
            _print_events(events)
            if reason is not None and not args.verify:
                print(f"warning: key-change log does not verify: {reason}")
            if args.verify and reason is not None:
                print(f"error: {reason}", file=sys.stderr)
                return 2
            return 0

        if args.command == "rotate":
            with acquire_state_lock(args.state):
                ks = _load_keystore(args.state)
                new_key = ks.rotate("cli")
            token = new_key.issued_tokens[-1] if new_key.issued_tokens else b""
            print(f"epoch: {new_key.epoch}")
            print(f"token_bytes: {len(token)}")
            return 0

        if args.command == "retire":
            with acquire_state_lock(args.state):
                ks = _load_keystore(args.state)
                snap = ks.retire(args.before_epoch, "cli")
            print(f"epoch: {snap.epoch}")
            print(f"min_creation_epoch: {snap.min_creation_epoch}")
            return 0

        if args.command == "change-master-key":
            with acquire_state_lock(args.state):
                backup, log_backup = change_master_key(
                    args.state,
                    load_master_key_from_env(),
                    load_new_master_key_from_env(),
                )
            print(f"master key changed: {args.state}")
            print(f"backup: {backup}")
            if log_backup is not None:
                print(f"log backup: {log_backup}")
            return 0

        if args.command == "serve":
            api_token, admin_token = _check_tokens()
            limit_kwargs = _serve_limit_kwargs(args)
            # A primary holds the state lock for its lifetime; a replica
            # takes no lock (any number may run beside the primary) and
            # reloads the file the primary writes.
            with ExitStack() as stack:
                if not args.replica:
                    stack.enter_context(acquire_state_lock(args.state))
                ks = _load_keystore(args.state)
                params = OWASP_MIN if args.argon2 == "owasp" else TEST_ONLY
                app = create_app(
                    ks,
                    api_token=api_token,
                    admin_token=admin_token,
                    argon_params=params,
                    login_failures=limit_kwargs["login_failures"],
                    login_refill_seconds=limit_kwargs["login_refill_seconds"],
                    client_attempts=limit_kwargs["client_attempts"],
                    client_refill_seconds=limit_kwargs["client_refill_seconds"],
                    replica=args.replica,
                    replica_check_seconds=args.replica_check_seconds,
                )
                logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
                import uvicorn

                role = "replica" if args.replica else "primary"
                print(
                    f"rotapass serving on {args.host}:{args.port} "
                    f"(epoch {ks.epoch}, role={role}, argon2={args.argon2})",
                    flush=True,
                )
                uvicorn.run(app, host=args.host, port=args.port, log_level="info")
            return 0
    except KeystoreError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc.strerror or exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt as exc:
        if args.command == "change-master-key":
            # An interrupted swap must not look like success: the state was
            # rolled back (or never replaced) and a backup may exist.
            interrupted_backup: Path | None = getattr(exc, "backup_path", None)
            if interrupted_backup is None:
                candidates = list(args.state.parent.glob(f"{args.state.name}.bak-*"))
                if candidates:
                    try:
                        interrupted_backup = max(candidates, key=lambda p: p.stat().st_mtime_ns)
                    except OSError:
                        interrupted_backup = sorted(candidates)[-1]
            if interrupted_backup is not None:
                message = (
                    f"error: interrupted while changing master key; "
                    f"backup under the OLD key at {interrupted_backup}"
                )
                stamp = interrupted_backup.name.removeprefix(f"{args.state.name}.bak-")
                log_candidate = args.state.parent / f"{args.state.name}.log.bak-{stamp}"
                if interrupted_backup.name.startswith(f"{args.state.name}.bak-") and log_candidate.exists():
                    message += f"; log backup at {log_candidate}"
                print(message, file=sys.stderr)
            else:
                print("error: interrupted while changing master key", file=sys.stderr)
            return 2
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
