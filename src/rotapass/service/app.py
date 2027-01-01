"""HTTP+JSON front end for the key holder service.

All password cryptography happens here: the calling application stores
one opaque envelope string per user and POSTs a password to register or
verify.  Passwords, records and keys are never logged.

Authentication is a single bearer token per role: ``ROTAPASS_API_TOKEN`` for
register/verify/apply/rekey/tokens and ``ROTAPASS_ADMIN_TOKEN`` for
rotate/retire/events.  The
tokens are distinct shared secrets held by the calling application; the
service is meant to run on a loopback/private network, behind TLS if it
is reachable over a network at all.

``create_app(..., replica=True)`` runs a read-only replica: it shares
the primary's state file, reloads it when the file changes, and refuses
rotate/retire with 409.
"""

from __future__ import annotations

import asyncio
import base64
import functools
import hashlib
import hmac
import json
import logging
import os
import threading
import time
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar

from starlette.applications import Starlette
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from ..crypto.hashing import OWASP_MIN, Argon2Params, argon2id_hash
from ..crypto.mrcv import ModuleRCV, MRCVKey
from .envelope import (
    SALT_LEN,
    apply_tokens_to_envelopes,
    decode_envelope,
    encode_envelope,
    params_acceptable,
    record_creation_epoch,
)
from .keystore import Keystore, KeystoreError, KeystoreSnapshot
from .limits import LoginLimiter

__all__ = ["create_app", "ApiError"]

logger = logging.getLogger("rotapass.service")

_BODY_LIMIT = 1024 * 1024  # 1 MiB
_APPLY_BODY_LIMIT = 8 * 1024 * 1024  # 8 MiB
_MAX_USER_BYTES = 256
_MAX_PASSWORD_BYTES = 1024
_MAX_CLIENT_BYTES = 64
_MAX_APPLY_RECORDS = 1000
_MAX_ENVELOPE_BYTES = 64 * 1024  # per-entry cap for /v1/apply and /v1/rekey
_MIN_TOKEN_CHARS = 32
_DRAIN_EXTRA = 16 * 1024 * 1024
_DUMMY_SALT = hashlib.sha256(b"rpv-keyholder-dummy-salt-v1").digest()[:SALT_LEN]


class ApiError(Exception):
    def __init__(self, status: int, message: str, headers: dict[str, str] | None = None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.headers = headers or {}


class _ArgonLimiter:
    """Non-blocking bound on concurrent Argon2 computations."""

    def __init__(self, maximum: int) -> None:
        if maximum < 1:
            raise ValueError("max concurrent Argon2 computations must be >= 1")
        self._sem = threading.BoundedSemaphore(maximum)
        self.maximum = maximum

    def acquire(self) -> None:
        if not self._sem.acquire(blocking=False):
            raise ApiError(
                503,
                "too many concurrent password hashes; retry shortly",
                headers={"Retry-After": "1"},
            )

    def release(self) -> None:
        self._sem.release()


async def _argon(password: bytes, salt: bytes, params: Argon2Params, limiter: _ArgonLimiter) -> bytes:
    limiter.acquire()
    try:
        return await asyncio.to_thread(argon2id_hash, password, salt, params)
    finally:
        limiter.release()


def _protect(key: MRCVKey, uid: bytes, x: bytes) -> bytes:
    return ModuleRCV().protect(key, uid, x)


def _verify(key: MRCVKey, uid: bytes, x: bytes, record: bytes) -> bool:
    return ModuleRCV().verify(key, uid, x, record)


def _bring_record(record: bytes, tokens: tuple[bytes, ...]) -> bytes:
    scheme = ModuleRCV()
    for token in tokens:
        record = scheme.apply(token, record)
    return record


def _rekey_one(text: str, snap: KeystoreSnapshot) -> str | None:
    """Bring one envelope to the snapshot epoch and rekey it; None on any
    rejection (caller keeps the entry unchanged and reports it failed)."""
    try:
        env = decode_envelope(text)
    except ValueError:
        return None
    creation = record_creation_epoch(env.record)
    if (
        creation is None
        or env.epoch > snap.epoch
        or creation > env.epoch
        or creation > snap.epoch
        or creation < snap.min_creation_epoch
    ):
        return None
    record = env.record
    if env.epoch < snap.epoch:
        try:
            record = _bring_record(record, tuple(snap.tokens[env.epoch : snap.epoch]))
        except Exception:
            return None
    try:
        rekeyed = ModuleRCV().rekey(snap.key, record)
    except Exception:
        return None
    if rekeyed is None:
        return None
    try:
        return encode_envelope(snap.epoch, env.params, env.salt, rekeyed)
    except Exception:
        return None


_T = TypeVar("_T")


async def _at_stable_snapshot(
    keystore: Keystore, work: Callable[[KeystoreSnapshot], Awaitable[_T]]
) -> tuple[KeystoreSnapshot, _T]:
    """Run ``work(snap)`` and return its result only if the key state did
    not change while it ran.

    ``work`` must do all of its computation, including any envelope
    encoding, so the recheck happens as late as possible: a record handed
    out is at the snapshot epoch and at or above its floor at the moment
    of the final check.  If the epoch or the floor changed, the work is
    redone at the new snapshot (up to 3 tries), then 503 + Retry-After.
    """
    for _ in range(3):
        snap = keystore.snapshot()
        result = await work(snap)
        now = keystore.snapshot()
        if now.epoch == snap.epoch and now.min_creation_epoch == snap.min_creation_epoch:
            return snap, result
    raise ApiError(503, "key state is changing; retry", headers={"Retry-After": "1"})


def _apply_envelopes(records: list[str], snap: KeystoreSnapshot) -> tuple[list[str], list[int]]:
    """Bring envelopes to ``snap.epoch`` with public tokens only.

    Returns ``(records, failed)``: entries that cannot be moved --
    unparsable, a future envelope epoch, an inconsistent creation epoch,
    or a creation epoch below the retire floor -- come back unchanged
    and are listed in ``failed``.  Only ``snap.epoch``/``snap.tokens``
    are used here, never the secret.
    """
    moved = apply_tokens_to_envelopes(records, snap.tokens, snap.epoch)
    out: list[str] = []
    failed: list[int] = []
    for idx, text in enumerate(records):
        moved_text = moved[idx]
        try:
            env = decode_envelope(text)
        except ValueError:
            out.append(text)
            failed.append(idx)
            continue
        creation = record_creation_epoch(env.record)
        if (
            creation is None
            or env.epoch > snap.epoch
            or creation > env.epoch
            or creation > snap.epoch
            or creation < snap.min_creation_epoch
            or not isinstance(moved_text, str)
        ):
            out.append(text)
            failed.append(idx)
            continue
        if env.epoch < snap.epoch and moved_text == text:
            # Parsable and live, but token application could not move it.
            out.append(text)
            failed.append(idx)
            continue
        out.append(moved_text)
    return out, failed


def _rekey_envelopes(records: list[str], snap: KeystoreSnapshot) -> tuple[list[str], list[int]]:
    out: list[str] = []
    failed: list[int] = []
    for idx, text in enumerate(records):
        new = _rekey_one(text, snap)
        if new is None:
            out.append(text)
            failed.append(idx)
        else:
            out.append(new)
    return out, failed


def _validate_envelope_entries(records: object) -> list[str]:
    """Shared /v1/apply + /v1/rekey input validation: a list of at most
    1000 strings, each UTF-8-encodable and at most 64 KiB, else 400."""
    if not isinstance(records, list):
        raise ApiError(400, "records must be an array")
    if len(records) > _MAX_APPLY_RECORDS:
        raise ApiError(400, f"records must contain at most {_MAX_APPLY_RECORDS} entries")
    for entry in records:
        if not isinstance(entry, str):
            raise ApiError(400, "records entries must be strings")
        try:
            encoded = entry.encode("utf-8")
        except UnicodeEncodeError:
            raise ApiError(400, "records entries must be valid UTF-8 text") from None
        if len(encoded) > _MAX_ENVELOPE_BYTES:
            raise ApiError(400, "records entries must be at most 64 KiB")
    return records


async def _read_body_limited(request: Request, limit: int) -> bytes:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared = int(content_length)
        except ValueError:
            declared = -1
        if declared > limit + _DRAIN_EXTRA:
            raise ApiError(413, "request body too large")
    chunks: list[bytes] = []
    total = 0
    too_large = False
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > limit:
            too_large = True
            chunks.clear()
            if total > limit + _DRAIN_EXTRA:
                break
        elif not too_large:
            chunks.append(chunk)
    if too_large:
        raise ApiError(413, "request body too large")
    return b"".join(chunks)


async def _read_json_object(request: Request, limit: int, *, allow_empty: bool = False) -> dict[str, Any]:
    body = await _read_body_limited(request, limit)
    if not body.strip():
        if allow_empty:
            return {}
        raise ApiError(400, "request body must be a JSON object")

    def _reject_constant(value: str) -> Any:
        raise ValueError(f"invalid JSON constant {value!r}")

    try:
        data = json.loads(body.decode("utf-8"), parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        # ValueError covers JSONDecodeError and oversized integers
        # (Python's int-digit limit); RecursionError covers deeply
        # nested bodies.  NaN/Infinity are rejected via parse_constant.
        raise ApiError(400, "request body is not valid JSON") from None
    if not isinstance(data, dict):
        raise ApiError(400, "request body must be a JSON object")
    return data


def _field_bytes(data: dict[str, Any], name: str, max_len: int) -> bytes:
    value = data.get(name)
    if not isinstance(value, str):
        raise ApiError(400, f"{name} must be a string")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        raise ApiError(400, f"{name} is not valid UTF-8 text") from None
    if not 1 <= len(encoded) <= max_len:
        raise ApiError(400, f"{name} must be 1..{max_len} UTF-8 bytes")
    return encoded


def _client_field(data: dict[str, Any]) -> bytes | None:
    """Optional ``client`` string: absent means no per-client limit."""
    if "client" not in data:
        return None
    return _field_bytes(data, "client", _MAX_CLIENT_BYTES)


def _presented_token(request: Request) -> str | None:
    auth = request.headers.get("authorization")
    if not auth:
        return None
    scheme, _, token = auth.partition(" ")
    if scheme.lower() != "bearer" or not token or token.strip() != token or " " in token:
        return None
    return token


def _token_matches(presented: str | None, expected: str) -> bool:
    if presented is None:
        return False
    return hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8"))


async def _json_http_error(request: Request, exc: Exception) -> JSONResponse:
    """Framework errors (unknown path, wrong method, ...) as JSON, like
    every other response body, keeping the status and any headers
    (e.g. ``Allow`` on a 405)."""
    detail = getattr(exc, "detail", None)
    message = detail if isinstance(detail, str) and detail else "error"
    status_code = getattr(exc, "status_code", 500)
    raw_headers = getattr(exc, "headers", None)
    headers = {k: v for k, v in raw_headers.items()} if raw_headers else None
    return JSONResponse({"error": message}, status_code=status_code, headers=headers)


_Handler = Callable[[Request], Awaitable[JSONResponse]]


def _endpoint(fn: _Handler) -> _Handler:
    @functools.wraps(fn)
    async def wrapper(request: Request) -> JSONResponse:
        try:
            return await fn(request)
        except ApiError as exc:
            return JSONResponse({"error": exc.message}, status_code=exc.status, headers=exc.headers)
        except Exception:
            logger.exception("unhandled error in %s", getattr(fn, "__name__", "endpoint"))
            return JSONResponse({"error": "internal error"}, status_code=500)

    return wrapper


class _ReplicaRefreshMiddleware:
    """Before each HTTP request, let a replica keystore reload the state
    file if the primary changed it.  Installed unconditionally (a no-op
    for a primary), so enabling replica mode on the keystore after
    ``create_app`` still refreshes — the app and the keystore cannot
    disagree about the role.  The check (one ``os.stat``, a read+hash
    only when the stat moved or the check interval elapsed) runs in a
    thread.  While a reload is in progress, or when one is due, a request
    waits for it rather than answer from an older snapshot; otherwise it
    costs one ``os.stat``.  ``refresh_from_disk`` never raises."""

    def __init__(self, app: Any, keystore: Keystore) -> None:
        self._app = app
        self._keystore = keystore

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") == "http" and self._keystore.is_replica:
            await asyncio.to_thread(self._keystore.refresh_from_disk)
        await self._app(scope, receive, send)


def create_app(
    keystore: Keystore,
    *,
    api_token: str,
    admin_token: str,
    argon_params: Argon2Params = OWASP_MIN,
    max_concurrent_argon: int = 8,
    login_failures: int = 10,
    login_refill_seconds: float = 60,
    client_attempts: int = 100,
    client_refill_seconds: float = 1,
    clock: Callable[[], float] = time.monotonic,
    limiter_max_entries: int = 100_000,
    replica: bool = False,
    replica_check_seconds: float = 1.0,
) -> Starlette:
    for name, token in (("api token", api_token), ("admin token", admin_token)):
        if not isinstance(token, str) or len(token) < _MIN_TOKEN_CHARS:
            raise ValueError(f"{name} must be at least {_MIN_TOKEN_CHARS} characters")
        if any(not 33 <= ord(ch) <= 126 for ch in token):
            raise ValueError(f"{name} must contain only printable non-space ASCII characters")
    if hmac.compare_digest(api_token, admin_token):
        raise ValueError("api token and admin token must be different")
    if not params_acceptable(argon_params):
        raise ValueError("argon_params are outside the accepted range")
    limiter = _ArgonLimiter(max_concurrent_argon)
    login_limiter = LoginLimiter(
        login_failures=login_failures,
        login_refill_seconds=login_refill_seconds,
        client_attempts=client_attempts,
        client_refill_seconds=client_refill_seconds,
        clock=clock,
        max_entries=limiter_max_entries,
    )
    if replica:
        # The app clock drives both the login limiter and the replica's
        # periodic content-hash check.
        keystore.enable_replica(check_seconds=replica_check_seconds, clock=clock)

    def require_api(request: Request) -> None:
        if not _token_matches(_presented_token(request), api_token):
            logger.warning("rejected request with missing or bad api token")
            raise ApiError(
                401,
                "unauthorized",
                headers={"WWW-Authenticate": "Bearer"},
            )

    def require_admin(request: Request) -> None:
        presented = _presented_token(request)
        if _token_matches(presented, admin_token):
            return
        logger.warning("rejected request with missing or bad admin token")
        if _token_matches(presented, api_token):
            raise ApiError(403, "admin token required")
        raise ApiError(401, "unauthorized", headers={"WWW-Authenticate": "Bearer"})

    @_endpoint
    async def health(request: Request) -> JSONResponse:
        # One snapshot object: role, state, epoch, floor and error can
        # never be paired across a reload.
        snap = keystore.snapshot()
        body: dict[str, Any] = {
            "status": "ok",
            "epoch": snap.epoch,
            "min_creation_epoch": snap.min_creation_epoch,
            "role": "replica" if snap.is_replica else "primary",
        }
        if snap.is_replica:
            # A stale replica still answers 200 (with its last good epoch)
            # so load balancers can decide; operators should alert on it.
            body["state"] = "stale" if snap.replica_error else "current"
            if snap.replica_error:
                body["error"] = snap.replica_error
        return JSONResponse(body)

    async def mint(
        uid: bytes, x: bytes, encode: Callable[[KeystoreSnapshot, bytes], str]
    ) -> tuple[KeystoreSnapshot, str]:
        """Create and encode a fresh record at the latest epoch.

        The encoding happens inside the stable-snapshot work, so a
        rotate/retire landing after protection but before the response
        can never make us return a stale-epoch or already-retired record.
        """

        async def work(snap: KeystoreSnapshot) -> str:
            record = await asyncio.to_thread(_protect, snap.key, uid, x)
            return encode(snap, record)

        return await _at_stable_snapshot(keystore, work)

    @_endpoint
    async def register(request: Request) -> JSONResponse:
        require_api(request)
        data = await _read_json_object(request, _BODY_LIMIT)
        uid = _field_bytes(data, "user", _MAX_USER_BYTES)
        password = _field_bytes(data, "password", _MAX_PASSWORD_BYTES)
        client_id = _client_field(data)
        if (retry_after := login_limiter.begin_register(client_id)) is not None:
            raise ApiError(429, "too many attempts", headers={"Retry-After": str(retry_after)})
        try:
            salt = os.urandom(SALT_LEN)
            x = await _argon(password, salt, argon_params, limiter)
            _snap, envelope = await mint(
                uid,
                x,
                lambda snap, record: encode_envelope(snap.epoch, argon_params, salt, record),
            )
        except Exception:
            # No answer was produced (e.g. 503): refund the client token,
            # like a verify attempt's tokens are refunded.
            login_limiter.refund_register_attempt(client_id)
            raise
        return JSONResponse({"record": envelope})

    @_endpoint
    async def verify(request: Request) -> JSONResponse:
        require_api(request)
        data = await _read_json_object(request, _BODY_LIMIT)
        uid = _field_bytes(data, "user", _MAX_USER_BYTES)
        password = _field_bytes(data, "password", _MAX_PASSWORD_BYTES)
        client_id = _client_field(data)
        record_field = data.get("record")
        if record_field is not None and not isinstance(record_field, str):
            raise ApiError(400, "record must be a string or null")
        # Refuse here, before Argon2 and before touching the record, when
        # the per-user failure bucket (or the per-client attempt bucket)
        # is empty -- unless this is a trusted (user, client) pair not
        # already in flight.  An allowed attempt reserves its tokens
        # immediately, so concurrent attempts cannot all pass against the
        # same tokens; the finally below refunds the reserved user and
        # client tokens if no answer is produced.
        gate = login_limiter.begin_verify(uid, client_id)
        if isinstance(gate, int):
            raise ApiError(429, "too many attempts", headers={"Retry-After": str(gate)})
        attempt = gate

        def fail() -> JSONResponse:
            login_limiter.record_failure(attempt)
            return JSONResponse({"ok": False})

        def succeed() -> JSONResponse:
            login_limiter.record_success(attempt)
            return JSONResponse({"ok": True})

        try:
            snap = keystore.snapshot()
            snapshot = snap.key
            env = None
            if isinstance(record_field, str):
                try:
                    env = decode_envelope(record_field)
                except ValueError:
                    env = None
            # Cheap envelope checks first (unparsable, future epoch, creation
            # epoch inconsistent or retired below the floor).  On rejection
            # run the dummy Argon2 with the configured parameters, so the
            # timing does not reveal which case happened (envelope params
            # and chain length of accepted records remain visible by
            # construction; Argon2 dominates the rest).
            creation = record_creation_epoch(env.record) if env is not None else None
            if (
                env is None
                or creation is None
                or env.epoch > snap.epoch
                or creation > env.epoch
                or creation > snap.epoch
                or creation < snap.min_creation_epoch
            ):
                await _argon(password, _DUMMY_SALT, argon_params, limiter)
                return fail()
            x = await _argon(password, env.salt, env.params, limiter)
            record = env.record
            if env.epoch < snapshot.epoch:
                try:
                    record = await asyncio.to_thread(
                        _bring_record,
                        record,
                        tuple(snapshot.issued_tokens[env.epoch : snapshot.epoch]),
                    )
                except Exception:
                    return fail()
            try:
                ok = await asyncio.to_thread(_verify, snapshot, uid, x, record)
            except Exception:
                ok = False
            if not ok:
                return fail()
            # Decide on a refresh against the LATEST key state, so a rotate or
            # retire that landed during Argon2 is respected.
            latest = keystore.snapshot()
            if creation >= latest.epoch and env.params == argon_params:
                return succeed()
            # Refresh: move the record to the current epoch, and to the
            # configured Argon2 parameters (with a fresh salt) if they differ.
            refreshed = None
            try:
                if env.params != argon_params:
                    salt, params = os.urandom(SALT_LEN), argon_params
                    fresh_x = await _argon(password, salt, params, limiter)
                else:
                    salt, params, fresh_x = env.salt, env.params, x
                _snap, refreshed = await mint(
                    uid,
                    fresh_x,
                    lambda snap, fresh_record: encode_envelope(snap.epoch, params, salt, fresh_record),
                )
            except ApiError as exc:
                # 503 = limiter busy or mint retries exhausted: expected, not an error.
                if exc.status != 503:
                    logger.exception("could not build a refreshed record")
            except Exception:
                logger.exception("could not build a refreshed record")
            if refreshed is not None:
                login_limiter.record_success(attempt)
                return JSONResponse({"ok": True, "record": refreshed})
            # Best effort: the stored record still works, so say ok without a new
            # one. But if a retire made the stored record dead meanwhile, "ok"
            # would strand the user: ask the caller to retry instead.
            if creation < keystore.snapshot().min_creation_epoch:
                raise ApiError(503, "key state is changing; retry", headers={"Retry-After": "1"})
            return succeed()
        finally:
            attempt.refund()

    @_endpoint
    async def rotate(request: Request) -> JSONResponse:
        require_admin(request)
        if keystore.is_replica:
            raise ApiError(409, "read-only replica")
        await _read_json_object(request, _BODY_LIMIT, allow_empty=True)
        try:
            new_key = await asyncio.to_thread(keystore.rotate, "http")
        except Exception:
            logger.exception("key rotation failed")
            raise ApiError(500, "rotation failed") from None
        token = new_key.issued_tokens[-1] if new_key.issued_tokens else b""
        logger.info("rotated to epoch %d", new_key.epoch)
        return JSONResponse({"epoch": new_key.epoch, "token_bytes": len(token)})

    @_endpoint
    async def apply(request: Request) -> JSONResponse:
        require_api(request)
        data = await _read_json_object(request, _APPLY_BODY_LIMIT)
        records = _validate_envelope_entries(data.get("records"))

        async def work(snap: KeystoreSnapshot) -> tuple[list[str], list[int]]:
            return await asyncio.to_thread(_apply_envelopes, records, snap)

        _snap, (updated, failed) = await _at_stable_snapshot(keystore, work)
        return JSONResponse({"records": updated, "failed": failed})

    @_endpoint
    async def rekey(request: Request) -> JSONResponse:
        require_api(request)
        data = await _read_json_object(request, _APPLY_BODY_LIMIT)
        records = _validate_envelope_entries(data.get("records"))

        async def work(snap: KeystoreSnapshot) -> tuple[list[str], list[int]]:
            return await asyncio.to_thread(_rekey_envelopes, records, snap)

        _snap, (updated, failed) = await _at_stable_snapshot(keystore, work)
        return JSONResponse({"records": updated, "failed": failed})

    @_endpoint
    async def tokens(request: Request) -> JSONResponse:
        require_api(request)
        snap = keystore.snapshot()
        return JSONResponse(
            {
                "epoch": snap.epoch,
                "tokens": [base64.b64encode(t).decode("ascii") for t in snap.tokens],
            }
        )

    @_endpoint
    async def retire(request: Request) -> JSONResponse:
        require_admin(request)
        if keystore.is_replica:
            raise ApiError(409, "read-only replica")
        data = await _read_json_object(request, _BODY_LIMIT)
        before_epoch = data.get("before_epoch")
        if type(before_epoch) is not int:
            raise ApiError(400, "before_epoch must be an integer")
        snap = keystore.snapshot()
        if before_epoch > snap.epoch:
            raise ApiError(400, "before_epoch must not exceed the current epoch")
        if before_epoch < snap.min_creation_epoch:
            raise ApiError(400, "min_creation_epoch can never decrease")
        try:
            new_snap = await asyncio.to_thread(keystore.retire, before_epoch, "http")
        except KeystoreError as exc:
            raise ApiError(400, str(exc)) from None
        except Exception:
            logger.exception("retire failed")
            raise ApiError(500, "retire failed") from None
        return JSONResponse(
            {
                "epoch": new_snap.epoch,
                "min_creation_epoch": new_snap.min_creation_epoch,
            }
        )

    @_endpoint
    async def events(request: Request) -> JSONResponse:
        require_admin(request)
        try:
            after = int(request.query_params.get("after", "0"))
            limit = int(request.query_params.get("limit", "100"))
        except ValueError:
            raise ApiError(400, "after and limit must be integers") from None
        if after < 0:
            raise ApiError(400, "after must be non-negative")
        if not 1 <= limit <= 1000:
            raise ApiError(400, "limit must be between 1 and 1000")
        selected, verified = await asyncio.to_thread(keystore.events_after, after, limit)
        return JSONResponse({"events": selected, "verified": verified})

    app = Starlette(
        routes=[
            Route("/v1/health", health, methods=["GET"]),
            Route("/v1/register", register, methods=["POST"]),
            Route("/v1/verify", verify, methods=["POST"]),
            Route("/v1/rotate", rotate, methods=["POST"]),
            Route("/v1/apply", apply, methods=["POST"]),
            Route("/v1/rekey", rekey, methods=["POST"]),
            Route("/v1/tokens", tokens, methods=["GET"]),
            Route("/v1/retire", retire, methods=["POST"]),
            Route("/v1/events", events, methods=["GET"]),
        ],
        exception_handlers={
            404: _json_http_error,
            405: _json_http_error,
            StarletteHTTPException: _json_http_error,
        },
        middleware=[Middleware(_ReplicaRefreshMiddleware, keystore=keystore)],
    )
    app.state.keystore = keystore
    app.state.argon_params = argon_params
    app.state.max_concurrent_argon = max_concurrent_argon
    app.state.login_limiter = login_limiter
    return app
