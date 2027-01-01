"""Persisted, encrypted ModuleRCV key state.

The state file is ``nonce (12 B) || AES-256-GCM ciphertext`` where the
plaintext is JSON ``{format: 1, epoch, s: base64, tokens: [base64...],
min_creation_epoch: int, log_seq: int, log_mac: hex}`` (the last three
default when absent — floor 0, log head "no log yet" — so older format-1
files still load) encrypted under the master key with
associated data ``b"rpv-keyholder-state-v1"``.  ``log_seq``/``log_mac``
record the predicted head of the append-only key-change log (see
``audit.py``) so truncating that log is detectable.  Only the current epoch
secret is stored; older secrets are re-derived backwards from it and
the public tokens (see the ModuleRCV module docstring for that backward
leak).  ``min_creation_epoch`` is the retirement floor: records created
below it are rejected.

The live state (key, epoch, tokens, retirement floor) is kept in one
immutable :class:`KeystoreSnapshot` swapped by a single assignment, so
readers always see a consistent (epoch, tokens, floor, key) tuple even
during rotation.  ``serve`` and the offline mutating commands hold an
interprocess lock on ``<state>.lock`` (see :class:`StateFileLock`) so
two processes cannot write the same state file.  A ``serve --replica``
process instead takes no lock and writes nothing: it stats the state
file per request, re-reads and hashes it when the stat moves or at
least once per ``--replica-check-seconds``, and reloads it when the
primary has changed it (see :meth:`Keystore.refresh_from_disk`).

Writes are atomic: write a temp file in the same directory, fsync,
``os.replace``, fsync the directory where the platform allows it.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import math
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..crypto.mrcv import ModuleRCV, MRCVKey, _derive_previous_secret, _token_links
from . import audit

__all__ = [
    "KeystoreError",
    "Keystore",
    "KeystoreSnapshot",
    "StateFileLock",
    "acquire_state_lock",
    "change_master_key",
    "decode_master_key",
    "load_master_key_from_env",
    "load_new_master_key_from_env",
    "generate_master_key",
]

logger = logging.getLogger("rotapass.service.keystore")

_AD = b"rpv-keyholder-state-v1"
_NONCE_LEN = 12
_MASTER_KEY_LEN = 32
_FORMAT = 1
_MASTER_KEY_COMMAND_TIMEOUT = 30.0
# cmd.exe metacharacters: batch files (.bat/.cmd) are launched through
# cmd.exe even with shell=False on Windows, so these in an argument would
# be interpreted instead of passed literally.
_BATCH_METACHARS = '&|<>^%"!'
# Batch-file paths are checked against an allowlist instead: letters
# and digits (any script), ASCII space, and this punctuation. "(),;=" split
# an unquoted path, so they are allowed only when the path contains an
# ASCII space (then it is quoted, e.g. C:\\Program Files (x86)\\...).
_BATCH_PATH_PUNCT = "\\/:._-~@#$+'[]{}"
_BATCH_PATH_PUNCT_QUOTED = "(),;="


def _batch_path_ok(path: str) -> bool:
    allowed = _BATCH_PATH_PUNCT + (_BATCH_PATH_PUNCT_QUOTED if " " in path else "")
    # Letters, digits and combining marks of any script (so decomposed and
    # Indic names work), ASCII space, and the allowed punctuation.
    return all(c.isalnum() or unicodedata.category(c)[0] == "M" or c == " " or c in allowed for c in path)


def _batch_arg_ok(arg: str) -> bool:
    # Metacharacters would be interpreted; separators, control and format
    # characters other than ASCII space and tab are refused so cmd.exe
    # cannot split on something list2cmdline does not quote (U+180E, for
    # one, is a format character that cmd.exe still treats as a space).
    return not any(
        c in _BATCH_METACHARS or (unicodedata.category(c)[0] in "ZC" and c not in " \t") for c in arg
    )


class KeystoreError(Exception):
    """Refuse-to-start error: wrong master key, corrupt state, bad config."""


@dataclass(frozen=True)
class KeystoreSnapshot:
    """One immutable view of the live state: current key (hence epoch
    and public tokens) plus the retirement floor.  The keystore swaps
    this object in a single assignment on rotate/retire, so a reader
    holding one snapshot sees a consistent tuple throughout.  On a
    replica the same assignment also carries ``is_replica`` /
    ``replica_error``, so health reads role, state, epoch, floor and
    error from one consistent object."""

    key: MRCVKey
    min_creation_epoch: int = 0
    is_replica: bool = False
    replica_error: str | None = None

    @property
    def epoch(self) -> int:
        return self.key.epoch

    @property
    def tokens(self) -> tuple[bytes, ...]:
        return self.key.issued_tokens


class StateFileLock:
    """Non-blocking interprocess lock on ``<state path>.lock``.

    Held by ``serve`` for its lifetime and by offline ``init`` /
    ``rotate`` / ``retire`` / ``change-master-key`` for their duration.  A second holder gets
    :class:`KeystoreError` immediately instead of racing writes to the
    state file.  Windows uses ``msvcrt.locking``; POSIX uses
    ``fcntl.flock``.
    """

    def __init__(self, path: Path) -> None:
        self._state_path = Path(path)
        self._lock_path = Path(str(path) + ".lock")
        self._fd: int | None = None

    @property
    def lock_path(self) -> Path:
        return self._lock_path

    def acquire(self) -> StateFileLock:
        if self._fd is not None:
            return self
        parent = self._lock_path.parent
        if str(parent):
            parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self._lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if sys.platform == "win32":
                import msvcrt

                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            raise KeystoreError(
                f"state file {self._state_path} is locked by another "
                "rotapass process; stop it before running this command"
            ) from exc
        self._fd = fd
        return self

    def release(self) -> None:
        if self._fd is None:
            return
        fd, self._fd = self._fd, None
        try:
            if sys.platform == "win32":
                import msvcrt

                try:
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            else:
                import fcntl

                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
        finally:
            os.close(fd)

    def __enter__(self) -> StateFileLock:
        return self.acquire()

    def __exit__(self, *exc: object) -> None:
        self.release()


def acquire_state_lock(path: Path) -> StateFileLock:
    """Acquire the :class:`StateFileLock` for ``path`` (non-blocking)."""
    return StateFileLock(path).acquire()


def generate_master_key() -> bytes:
    return os.urandom(_MASTER_KEY_LEN)


def decode_master_key(text: str) -> bytes:
    """Decode a base64 master key (standard or urlsafe, padding optional)."""
    if not isinstance(text, str):
        raise KeystoreError("master key must be base64 text")
    cleaned = "".join(text.split())
    if not cleaned:
        raise KeystoreError("master key is empty")
    candidate = cleaned.translate(str.maketrans("-_", "+/"))
    candidate += "=" * (-len(candidate) % 4)
    try:
        raw = base64.b64decode(candidate, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise KeystoreError("master key is not valid base64") from exc
    if len(raw) != _MASTER_KEY_LEN:
        raise KeystoreError(f"master key must decode to {_MASTER_KEY_LEN} bytes, got {len(raw)}")
    return raw


def _run_master_key_command(command: str, var_name: str, *, timeout: float) -> bytes:
    """Run a master-key command (no shell) and decode its stdout as the key.

    The command is split with POSIX ``shlex`` on every platform, argv[0] is
    resolved with :func:`shutil.which` (PATHEXT-aware on Windows, so bare
    names of ``.exe``/``.cmd`` shims resolve), run with stdin closed and
    stderr inherited (passed through), and its stdout -- stripped of
    surrounding whitespace -- must be the base64 master key.  Error
    messages name the variable but never the command's output.
    """
    try:
        argv = shlex.split(command, posix=True)
    except ValueError as exc:
        raise KeystoreError(f"{var_name} is not a valid command") from exc
    if not argv:
        raise KeystoreError(f"{var_name} is empty")
    resolved = shutil.which(argv[0])
    if resolved is None:
        raise KeystoreError(f"master key command {var_name}: program not found: {argv[0]}")
    resolved = os.path.abspath(resolved)
    argv = [resolved, *argv[1:]]
    if sys.platform == "win32" and resolved.lower().endswith((".bat", ".cmd")):
        # cmd.exe also parses the program path itself (C:\R&D, a Unicode
        # space, or an unquoted "(" would split it), hence the allowlist.
        if not _batch_path_ok(resolved):
            raise KeystoreError(
                f"master key command {var_name}: batch-file path may not contain cmd metacharacters"
            )
        if not all(_batch_arg_ok(arg) for arg in argv[1:]):
            raise KeystoreError(
                f"master key command {var_name}: batch-file arguments may not contain cmd metacharacters"
            )
    try:
        result = subprocess.run(
            argv,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=None,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        # `from None`: TimeoutExpired.output can hold the key.
        raise KeystoreError(f"master key command {var_name} timed out after {timeout:g} seconds") from None
    except OSError as exc:
        raise KeystoreError(
            f"cannot run master key command {var_name}: {exc.strerror or 'cannot execute'}"
        ) from exc
    if result.returncode != 0:
        raise KeystoreError(f"master key command {var_name} failed with exit code {result.returncode}")
    try:
        text = result.stdout.decode("utf-8")
    except UnicodeDecodeError:
        # `from None`: UnicodeDecodeError.object can hold the key.
        raise KeystoreError(f"master key command {var_name} did not produce UTF-8 output") from None
    stripped = text.strip()
    if not stripped:
        raise KeystoreError(f"master key command {var_name} produced empty output")
    try:
        return decode_master_key(stripped)
    except KeystoreError as exc:
        raise KeystoreError(
            f"master key command {var_name} did not produce a valid master key: {exc}"
        ) from exc


def _load_master_key_from_prefixed_env(
    env: Mapping[str, str], prefix: str, *, command_timeout: float
) -> bytes:
    """Load a master key from ``<prefix>_MASTER_KEY[_FILE|_COMMAND]``.

    Exactly one source may be set; more than one is refused (ambiguity in
    secrets configuration is a foot-gun).  Empty and whitespace-only
    values count as unset.
    """
    file_name = f"{prefix}_MASTER_KEY_FILE"
    command_name = f"{prefix}_MASTER_KEY_COMMAND"
    plain_name = f"{prefix}_MASTER_KEY"
    names = (file_name, command_name, plain_name)
    set_sources = [(name, value) for name in names if (value := env.get(name)) and value.strip()]
    if len(set_sources) > 1:
        set_names = ", ".join(name for name, _ in set_sources)
        raise KeystoreError(
            f"multiple master key sources are set ({set_names}); "
            f"set only one of {file_name}, {command_name}, or {plain_name}"
        )
    if not set_sources:
        raise KeystoreError(
            f"no master key: set {plain_name} (base64), "
            f"{file_name} (path to a file containing it), or "
            f"{command_name} (command that prints it)"
        )
    name, value = set_sources[0]
    if name == file_name:
        try:
            text = Path(value).read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise KeystoreError(f"master key file {value!r} is not valid UTF-8") from exc
        except OSError as exc:
            raise KeystoreError(f"cannot read master key file {value!r}: {exc.strerror or exc}") from exc
        return decode_master_key(text)
    if name == command_name:
        return _run_master_key_command(value, command_name, timeout=command_timeout)
    return decode_master_key(value)


def load_master_key_from_env(
    env: Mapping[str, str] | None = None,
    *,
    command_timeout: float = _MASTER_KEY_COMMAND_TIMEOUT,
) -> bytes:
    """Master key from ROTAPASS_MASTER_KEY_FILE, ROTAPASS_MASTER_KEY_COMMAND,
    or ROTAPASS_MASTER_KEY (exactly one must be set)."""
    return _load_master_key_from_prefixed_env(
        os.environ if env is None else env, "ROTAPASS", command_timeout=command_timeout
    )


def load_new_master_key_from_env(
    env: Mapping[str, str] | None = None,
    *,
    command_timeout: float = _MASTER_KEY_COMMAND_TIMEOUT,
) -> bytes:
    """Replacement master key from the ROTAPASS_NEW_* variables (same rules)."""
    return _load_master_key_from_prefixed_env(
        os.environ if env is None else env, "ROTAPASS_NEW", command_timeout=command_timeout
    )


def _fingerprint_of_stat(st: os.stat_result) -> tuple[int, int, int]:
    return (st.st_mtime_ns, st.st_size, int(getattr(st, "st_ino", 0) or 0))


def _state_fingerprint(path: Path) -> tuple[int, int, int] | None:
    """``(st_mtime_ns, st_size, st_ino)`` for ``path``, or None if it cannot
    be stat'ed.  One ``os.stat``; ``st_ino`` may be 0 on some Windows
    filesystems, so size+mtime carry the check there."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return _fingerprint_of_stat(st)


def _read_state_bytes(path: Path) -> tuple[bytes, tuple[int, int, int] | None]:
    """Read the state file once; return ``(bytes, stat of the opened file)``.

    The fingerprint comes from ``os.fstat`` on the open handle, so the
    bytes, their hash and the stored stat always describe the same file
    version even if the path is swapped (atomically replaced) between
    the read and the decrypt.  Raises ``OSError`` (e.g. Permission
    denied while a primary replaces the file on Windows)."""
    with path.open("rb") as f:
        try:
            fingerprint: tuple[int, int, int] | None = _fingerprint_of_stat(os.fstat(f.fileno()))
        except OSError:
            fingerprint = None
        data = f.read()
    return data, fingerprint


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(text: object, what: str) -> bytes:
    if not isinstance(text, str):
        raise KeystoreError(f"state field {what!r} must be a base64 string")
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise KeystoreError(f"state field {what!r} is not valid base64") from exc


def _fsync_dir(directory: Path) -> None:
    try:
        fd = os.open(str(directory), getattr(os, "O_RDONLY", 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def atomic_write(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path`` atomically (tempfile, fsync, replace)."""
    path = Path(path)
    directory = path.parent if str(path.parent) else Path(".")
    directory.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".rotapass-state-", suffix=".tmp", dir=str(directory))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    _fsync_dir(directory)


@dataclass(frozen=True)
class _LogHeadCache:
    """A log prefix already mac-verified by this process: ``seq``/``mac``
    of its last line, its length ``offset`` in bytes, and the SHA-256 of
    those bytes.  Trust is reused only while the file's first ``offset``
    bytes still hash to ``prefix_hash`` (re-hashed on every use: cheap,
    no JSON or HMAC work, and it catches any in-place edit whatever the
    file's size or mtime); lines after the prefix are mac-verified."""

    seq: int
    mac: str
    offset: int
    prefix_hash: str


class Keystore:
    """Thread-safe holder of the current ModuleRCV key + public tokens.

    All live fields sit in one immutable :class:`KeystoreSnapshot`
    (``self._snapshot``); rotate/retire swap it in a single assignment
    after persisting, so readers never see a torn (epoch, tokens, key)
    combination.
    """

    def __init__(
        self,
        path: Path,
        master_key: bytes,
        epoch: int,
        s: bytes,
        tokens: tuple[bytes, ...],
        min_creation_epoch: int = 0,
        log_seq: int = 0,
        log_mac: str = audit.ZERO_MAC_HEX,
    ) -> None:
        if len(master_key) != _MASTER_KEY_LEN:
            raise KeystoreError(f"master key must be {_MASTER_KEY_LEN} bytes")
        if type(min_creation_epoch) is not int or not 0 <= min_creation_epoch <= epoch:
            raise KeystoreError("state file min_creation_epoch is invalid")
        if type(log_seq) is not int or log_seq < 0:
            raise KeystoreError("state file log_seq is invalid")
        try:
            log_mac_bytes = bytes.fromhex(log_mac) if isinstance(log_mac, str) else b""
        except ValueError:
            log_mac_bytes = b""
        if (
            len(log_mac_bytes) != 32
            or log_mac != log_mac.lower()
            or (log_seq == 0 and log_mac_bytes != b"\x00" * 32)
        ):
            raise KeystoreError("state file log_mac is invalid")
        self._log_seq = log_seq
        self._log_mac = log_mac
        self._log_cache: _LogHeadCache | None = None
        try:
            scheme = ModuleRCV.resume(epoch, bytes(s), tuple(tokens))
        except ValueError as exc:
            raise KeystoreError(f"invalid persisted ModuleRCV state: {exc}") from exc
        self._validate_token_chain(epoch, bytes(s), tuple(bytes(t) for t in tokens))
        self._path = Path(path)
        self._master = bytes(master_key)
        self._scheme = scheme
        key = MRCVKey(epoch=epoch, s=bytes(s), issued_tokens=tuple(bytes(t) for t in tokens))
        self._snapshot = KeystoreSnapshot(key=key, min_creation_epoch=min_creation_epoch)
        self._lock = threading.Lock()
        # Read-only replica mode (see enable_replica): this process never
        # holds the state lock and never writes; refresh_from_disk()
        # reloads the file the primary maintains.  _content_hash is the
        # SHA-256 of the bytes behind the current good snapshot and
        # _state_stat the stat of the last read whose bytes were hashed
        # (good or content-failed); _failed_hash memoizes content
        # failures by that hash.  The health-visible error lives in the
        # snapshot itself (see KeystoreSnapshot).
        self._replica = False
        self._replica_lock = threading.Lock()
        self._content_hash: str | None = None
        self._failed_hash: str | None = None
        self._state_stat: tuple[int, int, int] | None = None
        self._read_error_pending = False
        self._replica_check_seconds = 1.0
        self._clock: Callable[[], float] = time.monotonic
        self._last_hash_check = 0.0
        self._logged_replica_error: str | None = None

    @staticmethod
    def _validate_token_chain(epoch: int, s: bytes, tokens: tuple[bytes, ...]) -> None:
        """Verify every token links the secret pair it claims to link.

        ``resume`` only checks token parsing/headers, so a token from a
        different chain would load.  Walk backwards from the current
        secret: deriving each previous secret from the current one and
        its token fails (or yields a secret the token does not link) for
        a foreign token.  Cost is linear in the epoch and paid only at
        load/startup (measured ~0.2 s for 50 epochs); a state with zero
        tokens is trivially consistent.
        """
        if not tokens:
            return
        s_new = MRCVKey(epoch=epoch, s=bytes(s), issued_tokens=tuple(tokens)).secret
        try:
            for idx in range(epoch - 1, -1, -1):
                token = tokens[idx]
                s_old = _derive_previous_secret(s_new, token)
                if not _token_links(token, s_old, s_new):
                    raise KeystoreError("state file token chain is inconsistent")
                s_new = s_old
        except KeystoreError:
            raise
        except Exception as exc:
            raise KeystoreError("state file token chain is inconsistent") from exc

    # -- construction ------------------------------------------------------

    @classmethod
    def create(cls, path: Path, master_key: bytes, via: str = "cli") -> Keystore:
        """Create a fresh epoch-0 state file; refuse to overwrite.

        The ``init`` key-change event is appended only after the state
        file (which records the new log head) has persisted; a stale
        non-empty log next to a fresh state path is refused rather than
        silently continued.
        """
        if via not in ("http", "cli"):
            raise KeystoreError("via must be 'http' or 'cli'")
        path = Path(path)
        if path.exists():
            raise KeystoreError(f"state file already exists: {path}")
        log_path = audit.log_path_for(path)
        try:
            stale_log = log_path.is_file() and log_path.stat().st_size > 0
        except OSError as exc:
            raise KeystoreError(f"cannot inspect key-change log {log_path}: {exc.strerror or exc}") from exc
        if stale_log:
            raise KeystoreError(f"stray key-change log {log_path} already exists; move it aside and retry")
        scheme = ModuleRCV()
        key = scheme.keygen()
        ks = cls(path, master_key, key.epoch, key.s, tuple(key.issued_tokens))
        lines = ks._plan_log_lines(
            event="init",
            epoch=key.epoch,
            min_creation_epoch=0,
            via=via,
            gap_epoch=key.epoch,
            gap_min_creation_epoch=0,
        )
        ks._persist(
            key.epoch, key.s, tuple(key.issued_tokens), 0, int(lines[-1]["seq"]), str(lines[-1]["mac"])
        )
        ks._log_seq = int(lines[-1]["seq"])
        ks._log_mac = str(lines[-1]["mac"])
        ks._append_planned(lines)
        # No content hash yet: re-reading the file here could pick up a
        # file replaced meanwhile and pair its hash with this snapshot.  A
        # replica's first refresh hashes and (re)loads whatever is on disk.
        ks._content_hash = None
        ks._state_stat = None
        return ks

    @classmethod
    def load(cls, path: Path, master_key: bytes) -> Keystore:
        path = Path(path)
        try:
            data, fingerprint = _read_state_bytes(path)
        except OSError as exc:
            raise KeystoreError(f"cannot read state file {path}: {exc.strerror or exc}") from exc
        ks = cls.load_bytes(path, master_key, data)
        ks._state_stat = fingerprint
        return ks

    @classmethod
    def load_bytes(cls, path: Path, master_key: bytes, data: bytes) -> Keystore:
        """Build a keystore from state-file ``data`` already read by the caller.

        Used by replica refresh so the bytes that are hashed and the
        bytes that are decrypted are the same snapshot, even if the
        file at ``path`` is replaced in between.  The instance records
        the SHA-256 of ``data`` as its content hash."""
        path = Path(path)
        epoch, s, tokens, min_creation_epoch, log_seq, log_mac = cls._decrypt(data, master_key)
        ks = cls(path, master_key, epoch, s, tokens, min_creation_epoch, log_seq, log_mac)
        ks._content_hash = hashlib.sha256(data).hexdigest()
        return ks

    @staticmethod
    def _decrypt(data: bytes, master_key: bytes) -> tuple[int, bytes, tuple[bytes, ...], int, int, str]:
        if len(master_key) != _MASTER_KEY_LEN:
            raise KeystoreError(f"master key must be {_MASTER_KEY_LEN} bytes")
        if len(data) <= _NONCE_LEN + 16:
            raise KeystoreError("state file is corrupt (too short)")
        nonce, ct = data[:_NONCE_LEN], data[_NONCE_LEN:]
        try:
            plaintext = AESGCM(master_key).decrypt(nonce, ct, _AD)
        except InvalidTag as exc:
            raise KeystoreError("cannot decrypt state file: wrong master key or corrupt state file") from exc
        try:
            obj = json.loads(plaintext.decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            # Covers UnicodeDecodeError, JSONDecodeError, oversized
            # integers (a thousands-of-digits epoch is a plain ValueError
            # from the int-digit limit on newer Pythons) and absurdly deep
            # nesting (RecursionError).
            raise KeystoreError("state file plaintext is corrupt (not JSON)") from exc
        if not isinstance(obj, dict):
            raise KeystoreError("state file has an unsupported format")
        fmt = obj.get("format")
        if type(fmt) is not int or fmt != _FORMAT:
            raise KeystoreError("state file has an unsupported format")
        epoch = obj.get("epoch")
        if type(epoch) is not int or epoch < 0:
            raise KeystoreError("state file epoch is invalid")
        s = _unb64(obj.get("s"), "s")
        raw_tokens = obj.get("tokens")
        if not isinstance(raw_tokens, list):
            raise KeystoreError("state file tokens must be a list")
        tokens = tuple(_unb64(t, "tokens") for t in raw_tokens)
        if len(tokens) != epoch:
            raise KeystoreError("state file token count does not match epoch")
        min_creation_epoch = obj.get("min_creation_epoch", 0)
        if type(min_creation_epoch) is not int or not 0 <= min_creation_epoch <= epoch:
            raise KeystoreError("state file min_creation_epoch is invalid")
        # Log head: older format-1 files have neither field and load as
        # "no log yet" (seq 0 chaining from the zero mac).
        if ("log_seq" in obj) != ("log_mac" in obj):
            raise KeystoreError("state file log head is invalid")
        log_seq = obj.get("log_seq", 0)
        log_mac = obj.get("log_mac", audit.ZERO_MAC_HEX)
        if type(log_seq) is not int or log_seq < 0:
            raise KeystoreError("state file log_seq is invalid")
        try:
            log_mac_bytes = bytes.fromhex(log_mac) if isinstance(log_mac, str) else b""
        except ValueError:
            log_mac_bytes = b""
        if (
            len(log_mac_bytes) != 32
            or not isinstance(log_mac, str)
            or log_mac != log_mac.lower()
            or (log_seq == 0 and log_mac_bytes != b"\x00" * 32)
        ):
            raise KeystoreError("state file log_mac is invalid")
        return epoch, s, tokens, min_creation_epoch, log_seq, log_mac

    # -- persistence -------------------------------------------------------

    def _persist(
        self,
        epoch: int,
        s: bytes,
        tokens: tuple[bytes, ...],
        min_creation_epoch: int = 0,
        log_seq: int = 0,
        log_mac: str = audit.ZERO_MAC_HEX,
    ) -> None:
        obj = {
            "format": _FORMAT,
            "epoch": epoch,
            "s": _b64(bytes(s)),
            "tokens": [_b64(t) for t in tokens],
            "min_creation_epoch": min_creation_epoch,
            "log_seq": log_seq,
            "log_mac": log_mac,
        }
        plaintext = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        nonce = os.urandom(_NONCE_LEN)
        ct = AESGCM(self._master).encrypt(nonce, plaintext, _AD)
        atomic_write(self._path, nonce + ct)

    # -- snapshots ---------------------------------------------------------

    def snapshot(self) -> KeystoreSnapshot:
        """The current immutable snapshot (one assignment swaps it)."""
        return self._snapshot

    @property
    def current_key(self) -> MRCVKey:
        """Immutable snapshot of the current key (safe to read lock-free:
        rotation swaps the whole snapshot in one assignment)."""
        return self._snapshot.key

    @property
    def epoch(self) -> int:
        return self._snapshot.key.epoch

    @property
    def min_creation_epoch(self) -> int:
        return self._snapshot.min_creation_epoch

    @property
    def log_seq(self) -> int:
        """Last key-change log sequence recorded in the state file."""
        return self._log_seq

    @property
    def log_mac(self) -> str:
        """Last key-change log mac (hex) recorded in the state file."""
        return self._log_mac

    @property
    def log_path(self) -> Path:
        return audit.log_path_for(self._path)

    # -- read-only replica mode ---------------------------------------------
    #
    # A replica shares the state file with the one primary process (which
    # holds the state lock and performs every write) but takes no lock and
    # writes nothing.  refresh_from_disk() -- called once per request by
    # the app -- stats the file (the fast path: one os.stat).  It reads
    # and hashes the file (SHA-256) when the stat changed since the last
    # hashed read, when a transient read error is pending retry, or at
    # least once per _replica_check_seconds -- the periodic hash catches
    # changes whose stat tuple does not move (a same-size retire on a
    # coarse-mtime filesystem, an mtime-preserving copy).  The bytes
    # hashed are the bytes decrypted (load_bytes), and the stored hash /
    # stat are those of that one read, so a swap between stat, read and
    # decrypt cannot be remembered under the wrong identity.  Content
    # failures (decrypt/corrupt/backwards) are memoized by content hash;
    # read errors (OSError opening/reading, e.g. a transient Windows
    # sharing denial during the primary's replace) are never memoized
    # and are retried on the next request.  Failures keep the last good
    # snapshot and set replica_error on it for /v1/health ("stale").

    @property
    def is_replica(self) -> bool:
        return self._replica

    @property
    def replica_error(self) -> str | None:
        """Short reason the last replica reload failed, or None if current.

        Read from the current snapshot, so it is consistent with the
        epoch/floor a health reply pairs it with."""
        return self._snapshot.replica_error

    def enable_replica(self, check_seconds: float = 1.0, clock: Callable[[], float] = time.monotonic) -> None:
        """Mark this keystore a read-only replica of its state file.

        ``check_seconds`` bounds how long a same-stat change can go
        unnoticed (the periodic content hash); ``clock`` is injectable
        for tests.  The content hash/stat recorded by ``load`` are the
        baseline (``create`` records none); the first refresh after
        enabling always reads and hashes the file."""
        if isinstance(check_seconds, bool):
            raise ValueError("replica check interval must be at least 0.1 seconds")
        try:
            seconds = float(check_seconds)
        except (TypeError, ValueError):
            raise ValueError("replica check interval must be at least 0.1 seconds") from None
        if not math.isfinite(seconds) or seconds < 0.1:
            raise ValueError("replica check interval must be at least 0.1 seconds")
        self._replica_check_seconds = seconds
        self._clock = clock
        self._failed_hash = None
        self._read_error_pending = False
        self._logged_replica_error = None
        # In the past, so the first request after enabling always hashes.
        self._last_hash_check = -math.inf
        with self._lock:
            self._replica = True
            self._snapshot = replace(self._snapshot, is_replica=True)

    def _set_replica_error(
        self, short_reason: str, full_reason: str, *, failed_hash: str | None, read_pending: bool
    ) -> None:
        """Record a replica failure.  Caller holds ``_replica_lock``.

        The health-visible reason is short and carries no path; the full
        reason (with path) is logged server-side, once per distinct
        failure.  The error is swapped into the snapshot under ``_lock``
        so health never pairs a new epoch with a stale error (or the
        reverse)."""
        short = " ".join(short_reason.split())[:200] or "state file reload failed"
        self._failed_hash = failed_hash
        self._read_error_pending = read_pending
        with self._lock:
            self._snapshot = replace(self._snapshot, replica_error=short)
        if self._logged_replica_error != full_reason:
            self._logged_replica_error = full_reason
            logger.error("replica keeping last good state: %s", full_reason)

    def _clear_replica_error(self) -> None:
        """Caller holds ``_replica_lock``; the file content is current again."""
        self._failed_hash = None
        self._read_error_pending = False
        self._logged_replica_error = None
        with self._lock:
            if self._snapshot.replica_error is not None:
                self._snapshot = replace(self._snapshot, replica_error=None)

    def refresh_from_disk(self) -> None:
        """Replica only, once per request: reload if the state file changed.

        Never raises.  Fast path (lock-free): one ``os.stat`` and no read.
        A read+hash is due when the stat moved since the last hashed read,
        when a transient read error is pending, or when the check interval
        has elapsed; then the caller takes the reload lock and WAITS for
        any reload already in progress, so no request is served from a
        snapshot older than the documented bound while a reload runs.
        """
        if not self._replica:
            return
        quick = _state_fingerprint(self._path)
        if (
            not self._replica_lock.locked()  # a reload in progress is waited for
            and quick is not None
            and quick == self._state_stat
            and not self._read_error_pending
            and float(self._clock()) - self._last_hash_check < self._replica_check_seconds
        ):
            return
        self._replica_lock.acquire()
        try:
            fingerprint = _state_fingerprint(self._path)
            if fingerprint is None:
                self._set_replica_error(
                    "cannot stat state file",
                    f"cannot stat state file {self._path}",
                    failed_hash=self._failed_hash,
                    read_pending=True,
                )
                return
            periodic_due = float(self._clock()) - self._last_hash_check >= self._replica_check_seconds
            if fingerprint == self._state_stat and not periodic_due and not self._read_error_pending:
                return
            try:
                data, read_stat = _read_state_bytes(self._path)
            except OSError as exc:
                self._set_replica_error(
                    "cannot read state file",
                    f"cannot read state file {self._path}: {exc.strerror or exc}",
                    failed_hash=self._failed_hash,
                    read_pending=True,
                )
                return
            if read_stat is None:
                read_stat = fingerprint
            content_hash = hashlib.sha256(data).hexdigest()
            self._last_hash_check = float(self._clock())
            self._read_error_pending = False
            if content_hash == self._content_hash:
                self._state_stat = read_stat
                self._clear_replica_error()
                return
            if content_hash == self._failed_hash:
                self._state_stat = read_stat
                return  # same bad bytes as last time: stay stale, no decrypt
            try:
                fresh = Keystore.load_bytes(self._path, self._master, data)
            except Exception as exc:
                self._state_stat = read_stat
                if isinstance(exc, KeystoreError):
                    short = " ".join(str(exc).split()) or "state file reload failed"
                    short = short.replace(str(self._path), "state file")
                else:
                    short = "state file is corrupt or cannot be decrypted"
                self._set_replica_error(
                    short,
                    f"replica reload of {self._path} failed: {exc!r}",
                    failed_hash=content_hash,
                    read_pending=False,
                )
                return
            new_snap = fresh.snapshot()
            current = self._snapshot
            backwards: str | None = None
            if new_snap.epoch < current.epoch:
                backwards = (
                    f"state file epoch went backwards ({new_snap.epoch} < {current.epoch}); refusing it"
                )
            elif new_snap.min_creation_epoch < current.min_creation_epoch:
                backwards = (
                    "state file min_creation_epoch went backwards "
                    f"({new_snap.min_creation_epoch} < {current.min_creation_epoch}); refusing it"
                )
            if backwards is not None:
                self._state_stat = read_stat
                self._set_replica_error(
                    backwards,
                    f"replica reload of {self._path} refused: {backwards}",
                    failed_hash=content_hash,
                    read_pending=False,
                )
                return
            with self._lock:
                self._snapshot = replace(new_snap, is_replica=True, replica_error=None)
                self._scheme = fresh._scheme
                self._log_seq = fresh._log_seq
                self._log_mac = fresh._log_mac
                self._log_cache = fresh._log_cache
            self._content_hash = content_hash
            self._state_stat = read_stat
            self._failed_hash = None
            self._logged_replica_error = None
        except Exception as exc:  # a replica refresh must never fail a request
            try:
                self._set_replica_error(
                    "state file reload failed",
                    f"replica refresh of {self._path} failed: {exc!r}",
                    failed_hash=self._failed_hash,
                    read_pending=True,
                )
            except Exception:
                pass
        finally:
            self._replica_lock.release()

    @staticmethod
    def _prefix_end(data: bytes, seq: int) -> int | None:
        """Byte offset just after line ``seq`` in ``data`` (0 for seq 0)."""
        offset = 0
        for _ in range(seq):
            nl = data.find(b"\n", offset)
            if nl < 0:
                return None
            offset = nl + 1
        return offset

    def _set_log_cache(self, data: bytes, seq: int, mac: str) -> None:
        """Remember that lines 1..``seq`` *of this very snapshot* verified:
        the cached prefix is exactly those bytes, so neither a later
        append nor an edit made after the snapshot was read is covered."""
        offset = self._prefix_end(data, seq)
        if offset is None:
            self._log_cache = None
            return
        self._log_cache = _LogHeadCache(seq, mac, offset, hashlib.sha256(data[:offset]).hexdigest())

    def _cache_for(self, data: bytes) -> _LogHeadCache | None:
        """The cached verified prefix, if ``data`` still starts with exactly
        the bytes that were verified."""
        cache = self._log_cache
        if cache is None or len(data) < cache.offset:
            return None
        if hashlib.sha256(data[: cache.offset]).hexdigest() != cache.prefix_hash:
            return None
        return cache

    def _known_log_tail(self) -> tuple[int, str, int] | None:
        """Cached ``(seq, mac, offset)`` for planning, only when the log
        file is exactly the cached verified prefix."""
        try:
            data = audit.read_log_bytes(self.log_path)
        except audit.AuditError:
            return None
        cache = self._cache_for(data)
        if cache is None or len(data) != cache.offset:
            return None
        return (cache.seq, cache.mac, cache.offset)

    def _verify_snapshot(self, data: bytes, after: int = 0) -> tuple[list[dict[str, Any]], str | None]:
        """Parse and verify one snapshot of the log (caller holds the
        lock) and return the events with ``seq > after``.  When ``data``
        still starts with the cached verified prefix, only the lines after
        it are mac-checked, and the prefix is parsed only if the caller
        asked for events inside it.  A snapshot that verifies refreshes
        the cache."""
        cache = self._cache_for(data)
        try:
            if cache is not None:
                tail = audit.parse_events(data[cache.offset :], cache.seq + 1)
                prefix = audit.parse_events(data[: cache.offset]) if after < cache.seq else []
            else:
                tail, prefix = audit.parse_events(data), []
        except audit.AuditError as exc:
            return [], str(exc)
        base_seq, base_mac = (cache.seq, cache.mac) if cache is not None else (0, audit.ZERO_MAC_HEX)
        wanted = [e for e in prefix + tail if int(e["seq"]) > after]
        try:
            audit.verify_segment(tail, self._master, base_mac)
        except audit.AuditError as exc:
            return wanted, str(exc)
        total = base_seq + len(tail)
        head_mac = str(tail[-1]["mac"]) if tail else base_mac
        self._set_log_cache(data, total, head_mac)
        return wanted, audit.head_reason_for(total, head_mac, self._log_seq, self._log_mac)

    def _verify_full_locked(self, after: int = 0) -> tuple[list[dict[str, Any]], str | None]:
        try:
            data = audit.read_log_bytes(self.log_path)
        except audit.AuditError as exc:
            return [], str(exc)
        return self._verify_snapshot(data, after)

    def verify_key_change_log(self) -> tuple[list[dict[str, Any]], str | None]:
        """``(events, reason)`` for the whole log; ``reason`` is None iff
        the mac chain verifies and its head matches this state."""
        with self._lock:
            return self._verify_full_locked()

    def events_after(self, after: int, limit: int) -> tuple[list[dict[str, Any]], bool]:
        """Events with ``seq > after`` (at most ``limit``) and whether the
        whole log verifies against this state (chain + head).  The file is
        read once; events, mac checks and the cached prefix all come from
        that one snapshot, and lines inside the still-identical verified
        prefix are not re-mac'd."""
        with self._lock:
            events, reason = self._verify_full_locked(after)
            return events[:limit], reason is None

    def _plan_log_lines(
        self,
        *,
        event: str,
        epoch: int,
        min_creation_epoch: int,
        via: str,
        gap_epoch: int,
        gap_min_creation_epoch: int,
    ) -> list[dict[str, Any]]:
        try:
            return audit.plan_append(
                self.log_path,
                self._master,
                expected_seq=self._log_seq,
                expected_mac=self._log_mac,
                event=event,
                epoch=epoch,
                min_creation_epoch=min_creation_epoch,
                via=via,
                gap_epoch=gap_epoch,
                gap_min_creation_epoch=gap_min_creation_epoch,
                known_tail=self._known_log_tail(),
            )
        except audit.AuditError as exc:
            raise KeystoreError(str(exc)) from exc

    def _append_planned(self, lines: list[dict[str, Any]]) -> None:
        """Append planned lines after their state change persisted.

        A failure here never fails the (already persisted) operation:
        it is logged, and the next successful append first writes a
        ``gap`` event for the missing sequence slot(s) (see
        :func:`audit.plan_append`).  The in-memory verified head is left
        where it was: appended lines are verified as a segment on the
        next read, chaining from that head."""
        try:
            audit.append_events(self.log_path, lines)
        except Exception:
            logger.exception(
                "failed to append to key-change log %s; the state change stands "
                "and a gap event will be written on the next append",
                self.log_path,
            )

    def public_snapshot(self) -> tuple[int, tuple[bytes, ...]]:
        """(epoch, public tokens) only -- no secret is exposed here."""
        snap = self._snapshot
        return snap.key.epoch, snap.key.issued_tokens

    # -- rotation ----------------------------------------------------------

    def rotate(self, via: str = "cli") -> MRCVKey:
        """Advance one epoch, persist atomically, then swap the snapshot.

        Holds the lock for the whole operation so concurrent rotations
        cannot interleave; registrations/verifications keep using their
        own immutable snapshot and are unaffected.  The key-change log
        line is appended under the same lock, only after the new state
        (carrying the predicted log head) has persisted; a log failure
        does not fail the rotation (see :meth:`_append_planned`).
        """
        if via not in ("http", "cli"):
            raise KeystoreError("via must be 'http' or 'cli'")
        if self._replica:
            raise KeystoreError("read-only replica")
        with self._lock:
            old = self._snapshot
            new_key = self._scheme.keygen()
            try:
                lines = self._plan_log_lines(
                    event="rotate",
                    epoch=new_key.epoch,
                    min_creation_epoch=old.min_creation_epoch,
                    via=via,
                    gap_epoch=old.key.epoch,
                    gap_min_creation_epoch=old.min_creation_epoch,
                )
                self._persist(
                    new_key.epoch,
                    new_key.s,
                    tuple(new_key.issued_tokens),
                    old.min_creation_epoch,
                    int(lines[-1]["seq"]),
                    str(lines[-1]["mac"]),
                )
            except BaseException:
                # The scheme advanced in memory but nothing was persisted;
                # rebuild it from the persisted state so a retry rotates
                # cleanly from the old epoch.
                self._scheme = ModuleRCV.resume(old.key.epoch, old.key.s, old.key.issued_tokens)
                raise
            self._snapshot = KeystoreSnapshot(key=new_key, min_creation_epoch=old.min_creation_epoch)
            self._log_seq = int(lines[-1]["seq"])
            self._log_mac = str(lines[-1]["mac"])
            self._append_planned(lines)
            return new_key

    def retire(self, before_epoch: int, via: str = "cli") -> KeystoreSnapshot:
        """Raise the retirement floor to ``before_epoch`` and persist it.

        ``before_epoch`` must be an int no greater than the current epoch
        and never less than the current floor (the floor can never
        decrease).  Raises :class:`KeystoreError` otherwise; on a persist
        failure the live snapshot is unchanged.  A retire that does not
        move the floor is a no-op and writes no log line; an effective
        one is logged (under the same lock) only after it persists.
        """
        if via not in ("http", "cli"):
            raise KeystoreError("via must be 'http' or 'cli'")
        if self._replica:
            raise KeystoreError("read-only replica")
        with self._lock:
            old = self._snapshot
            if type(before_epoch) is not int:
                raise KeystoreError("before_epoch must be an integer")
            if before_epoch > old.key.epoch:
                raise KeystoreError("before_epoch must not exceed the current epoch")
            if before_epoch < old.min_creation_epoch:
                raise KeystoreError("min_creation_epoch can never decrease")
            if before_epoch == old.min_creation_epoch:
                return old
            lines = self._plan_log_lines(
                event="retire",
                epoch=old.key.epoch,
                min_creation_epoch=before_epoch,
                via=via,
                gap_epoch=old.key.epoch,
                gap_min_creation_epoch=old.min_creation_epoch,
            )
            self._persist(
                old.key.epoch,
                old.key.s,
                old.key.issued_tokens,
                before_epoch,
                int(lines[-1]["seq"]),
                str(lines[-1]["mac"]),
            )
            self._snapshot = KeystoreSnapshot(key=old.key, min_creation_epoch=before_epoch)
            self._log_seq = int(lines[-1]["seq"])
            self._log_mac = str(lines[-1]["mac"])
            self._append_planned(lines)
            return self._snapshot


def _which_key_opens(path: Path, old_master_key: bytes, new_master_key: bytes) -> str:
    """Describe which key the state file opens with now, by trying both."""
    for key, name in ((new_master_key, "NEW"), (old_master_key, "OLD")):
        try:
            Keystore.load(path, key)
        except Exception:
            continue
        return f"state file is now encrypted with the {name} key"
    return "state file does not open with either key"


def change_master_key(path: Path, old_master_key: bytes, new_master_key: bytes) -> tuple[Path, Path | None]:
    """Re-encrypt the state file at ``path`` under ``new_master_key``.

    The caller must hold the state lock.  The epoch, secret, tokens, and
    retirement floor are unchanged, so every stored record keeps working.
    Before anything is replaced, a copy of the old state file (still
    encrypted under the old key) is written atomically next to it as
    ``<state>.bak-<UTC timestamp>`` and, when a log exists, the old log
    as ``<state>.log.bak-<same timestamp>``; both paths are returned
    (the log backup is ``None`` when there was no log).  The persist and
    the verifying load (which must hold the same snapshot) run in one
    protected block: any caught exception after the backups triggers a
    restore of the old bytes (state and log), after which
    KeystoreError/OSError are re-raised wrapped with the backup paths, a
    KeyboardInterrupt is re-raised with a ``backup_path`` attribute for
    the CLI, and any other exception is re-raised unchanged.  If the
    restore itself fails, the KeystoreError says which key the state
    file opens with now (found by trying both) and names the backups
    under the OLD key.  A crash (not a caught failure) between the log
    rewrite and the state replace can still leave old-key state with a
    new-key log; recover by restoring both ``.bak`` files together
    under the old key.

    The existing log chain is first verified under the OLD master key
    (and its head against the state, allowing a cleanly truncated tail
    to gap-fill); if it does not verify, nothing is changed — no
    backups, no rewrite.  Only then is the log re-keyed as part of the
    same operation, before the state file is replaced: every existing
    line is re-MACed under a log key derived from the NEW master key
    (same seq/time/event/epoch/floor/via content), any ``gap`` lines
    owed for earlier failed appends and the ``change-master-key``
    event itself are added, and the log is rewritten atomically.  The
    new state file then records the new log head.
    """
    path = Path(path)
    if len(new_master_key) != _MASTER_KEY_LEN:
        raise KeystoreError(f"master key must be {_MASTER_KEY_LEN} bytes")
    if bytes(old_master_key) == bytes(new_master_key):
        raise KeystoreError("new master key is the same as the current master key")
    ks = Keystore.load(path, old_master_key)
    snap = ks.snapshot()
    try:
        old_bytes = path.read_bytes()
    except OSError as exc:
        raise KeystoreError(f"cannot read state file {path}: {exc.strerror or exc}") from exc
    log_path = audit.log_path_for(path)
    try:
        old_log_bytes: bytes | None = log_path.read_bytes()
    except FileNotFoundError:
        old_log_bytes = None
    except OSError as exc:
        raise KeystoreError(f"cannot read key-change log {log_path}: {exc.strerror or exc}") from exc
    # Verify the existing chain under the OLD key before touching
    # anything: a tampered log must never be laundered by re-MACing it
    # under the new key.  A cleanly truncated tail is allowed here and
    # gap-filled below.
    try:
        existing = audit.read_events(log_path)
        audit.verify_existing_chain(existing, old_master_key, ks.log_seq, ks.log_mac)
    except audit.AuditError as exc:
        raise KeystoreError(f"cannot change master key: key-change log does not verify: {exc}") from exc
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    suffix = 0
    while True:
        backup = Path(f"{path}.bak-{timestamp}") if suffix == 0 else Path(f"{path}.bak-{timestamp}-{suffix}")
        log_backup = (
            Path(f"{path}.log.bak-{timestamp}")
            if suffix == 0
            else Path(f"{path}.log.bak-{timestamp}-{suffix}")
        )
        if not backup.exists() and not log_backup.exists():
            break
        suffix += 1
    backup_note = f"backup under the OLD key at {backup}"
    if old_log_bytes is not None:
        backup_note += f"; log backup at {log_backup}"
    atomic_write(backup, old_bytes)
    log_rewritten = False
    try:
        if old_log_bytes is not None:
            atomic_write(log_backup, old_log_bytes)
        contents: list[dict[str, Any]] = [
            {name: value for name, value in event.items() if name != "mac"} for event in existing
        ]
        for offset in range(max(0, ks.log_seq - len(existing))):
            contents.append(
                {
                    "seq": len(existing) + offset + 1,
                    "time": audit.now_iso(),
                    "event": "gap",
                    "epoch": snap.key.epoch,
                    "min_creation_epoch": snap.min_creation_epoch,
                    "via": "cli",
                }
            )
        contents.append(
            {
                "seq": len(contents) + 1,
                "time": audit.now_iso(),
                "event": "change-master-key",
                "epoch": snap.key.epoch,
                "min_creation_epoch": snap.min_creation_epoch,
                "via": "cli",
            }
        )
        new_events = audit.remac_events(contents, bytes(new_master_key))
        atomic_write(
            log_path,
            "".join(audit.serialize_event(event) + "\n" for event in new_events).encode("utf-8"),
        )
        log_rewritten = True
        new_ks = Keystore(
            path,
            bytes(new_master_key),
            snap.key.epoch,
            snap.key.s,
            tuple(snap.key.issued_tokens),
            snap.min_creation_epoch,
            int(new_events[-1]["seq"]),
            str(new_events[-1]["mac"]),
        )
        new_ks._persist(
            snap.key.epoch,
            snap.key.s,
            tuple(snap.key.issued_tokens),
            snap.min_creation_epoch,
            int(new_events[-1]["seq"]),
            str(new_events[-1]["mac"]),
        )
        verified = Keystore.load(path, new_master_key)
        if verified.snapshot() != snap:
            raise KeystoreError("state file changed unexpectedly while changing the master key")
    except BaseException as exc:
        try:
            atomic_write(path, old_bytes)
        except BaseException as restore_exc:
            where = _which_key_opens(path, old_master_key, new_master_key)
            raise KeystoreError(f"cannot change master key: {exc!r}; {where}; {backup_note}") from restore_exc
        if log_rewritten:
            # The old state is back in place; put the original log back too.
            try:
                if old_log_bytes is None:
                    log_path.unlink(missing_ok=True)
                else:
                    atomic_write(log_path, old_log_bytes)
            except BaseException as log_restore_exc:
                raise KeystoreError(
                    f"cannot change master key: {exc!r}; previous state restored but the "
                    f"key-change log could not be restored; {backup_note}"
                ) from log_restore_exc
        if isinstance(exc, KeyboardInterrupt):
            exc.backup_path = backup  # type: ignore[attr-defined]
            raise
        if isinstance(exc, (KeystoreError, OSError, audit.AuditError)):
            raise KeystoreError(
                f"cannot change master key: {exc}; previous state restored; {backup_note}"
            ) from exc
        raise
    return backup, log_backup if old_log_bytes is not None else None
