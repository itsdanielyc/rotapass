"""Persisted, encrypted ModuleRCV key state.

The state file is ``nonce (12 B) || AES-256-GCM ciphertext`` where the
plaintext is JSON ``{format: 1, epoch, s: base64, tokens: [base64...],
min_creation_epoch: int}`` (the last field defaults to 0 when absent, so
older format-1 files still load) encrypted under the master key with
associated data ``b"rpv-keyholder-state-v1"``.  Only the current epoch
secret is stored; older secrets are re-derived backwards from it and
the public tokens (see the ModuleRCV module docstring for that backward
leak).  ``min_creation_epoch`` is the retirement floor: records created
below it are rejected.

The live state (key, epoch, tokens, retirement floor) is kept in one
immutable :class:`KeystoreSnapshot` swapped by a single assignment, so
readers always see a consistent (epoch, tokens, floor, key) tuple even
during rotation.  ``serve`` and the offline mutating commands hold an
interprocess lock on ``<state>.lock`` (see :class:`StateFileLock`) so
two processes cannot write the same state file.

Writes are atomic: write a temp file in the same directory, fsync,
``os.replace``, fsync the directory where the platform allows it.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..crypto.mrcv import ModuleRCV, MRCVKey, _derive_previous_secret, _token_links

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
    holding one snapshot sees a consistent tuple throughout."""

    key: MRCVKey
    min_creation_epoch: int = 0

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
    ) -> None:
        if len(master_key) != _MASTER_KEY_LEN:
            raise KeystoreError(f"master key must be {_MASTER_KEY_LEN} bytes")
        if type(min_creation_epoch) is not int or not 0 <= min_creation_epoch <= epoch:
            raise KeystoreError("state file min_creation_epoch is invalid")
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
    def create(cls, path: Path, master_key: bytes) -> Keystore:
        """Create a fresh epoch-0 state file; refuse to overwrite."""
        path = Path(path)
        if path.exists():
            raise KeystoreError(f"state file already exists: {path}")
        scheme = ModuleRCV()
        key = scheme.keygen()
        ks = cls(path, master_key, key.epoch, key.s, tuple(key.issued_tokens))
        ks._persist(key.epoch, key.s, tuple(key.issued_tokens), 0)
        return ks

    @classmethod
    def load(cls, path: Path, master_key: bytes) -> Keystore:
        path = Path(path)
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise KeystoreError(f"cannot read state file {path}: {exc.strerror or exc}") from exc
        epoch, s, tokens, min_creation_epoch = cls._decrypt(data, master_key)
        return cls(path, master_key, epoch, s, tokens, min_creation_epoch)

    @staticmethod
    def _decrypt(data: bytes, master_key: bytes) -> tuple[int, bytes, tuple[bytes, ...], int]:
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
        return epoch, s, tokens, min_creation_epoch

    # -- persistence -------------------------------------------------------

    def _persist(
        self,
        epoch: int,
        s: bytes,
        tokens: tuple[bytes, ...],
        min_creation_epoch: int = 0,
    ) -> None:
        obj = {
            "format": _FORMAT,
            "epoch": epoch,
            "s": _b64(bytes(s)),
            "tokens": [_b64(t) for t in tokens],
            "min_creation_epoch": min_creation_epoch,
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

    def public_snapshot(self) -> tuple[int, tuple[bytes, ...]]:
        """(epoch, public tokens) only -- no secret is exposed here."""
        snap = self._snapshot
        return snap.key.epoch, snap.key.issued_tokens

    # -- rotation ----------------------------------------------------------

    def rotate(self) -> MRCVKey:
        """Advance one epoch, persist atomically, then swap the snapshot.

        Holds the lock for the whole operation so concurrent rotations
        cannot interleave; registrations/verifications keep using their
        own immutable snapshot and are unaffected.
        """
        with self._lock:
            old = self._snapshot
            new_key = self._scheme.keygen()
            try:
                self._persist(
                    new_key.epoch,
                    new_key.s,
                    tuple(new_key.issued_tokens),
                    old.min_creation_epoch,
                )
            except BaseException:
                # The scheme advanced in memory but nothing was persisted;
                # rebuild it from the persisted state so a retry rotates
                # cleanly from the old epoch.
                self._scheme = ModuleRCV.resume(old.key.epoch, old.key.s, old.key.issued_tokens)
                raise
            self._snapshot = KeystoreSnapshot(key=new_key, min_creation_epoch=old.min_creation_epoch)
            return new_key

    def retire(self, before_epoch: int) -> KeystoreSnapshot:
        """Raise the retirement floor to ``before_epoch`` and persist it.

        ``before_epoch`` must be an int no greater than the current epoch
        and never less than the current floor (the floor can never
        decrease).  Raises :class:`KeystoreError` otherwise; on a persist
        failure the live snapshot is unchanged.
        """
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
            self._persist(
                old.key.epoch,
                old.key.s,
                old.key.issued_tokens,
                before_epoch,
            )
            self._snapshot = KeystoreSnapshot(key=old.key, min_creation_epoch=before_epoch)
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


def change_master_key(path: Path, old_master_key: bytes, new_master_key: bytes) -> Path:
    """Re-encrypt the state file at ``path`` under ``new_master_key``.

    The caller must hold the state lock.  The epoch, secret, tokens, and
    retirement floor are unchanged, so every stored record keeps working.
    Before the file is replaced, a copy of the old file (still encrypted
    under the old key) is written atomically next to it as
    ``<state>.bak-<UTC timestamp>``; that backup path is returned.  The
    persist and the verifying load (which must hold the same snapshot)
    run in one protected block: any exception after the backup triggers
    a restore of the old bytes, after which KeystoreError/OSError are
    re-raised wrapped with the backup path, a KeyboardInterrupt is
    re-raised with a ``backup_path`` attribute for the CLI, and any other
    exception is re-raised unchanged.  If the restore itself fails, the
    KeystoreError says which key the state file opens with now (found by
    trying both) and names the backup under the OLD key.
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
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = Path(f"{path}.bak-{timestamp}")
    suffix = 1
    while backup.exists():
        backup = Path(f"{path}.bak-{timestamp}-{suffix}")
        suffix += 1
    atomic_write(backup, old_bytes)
    try:
        new_ks = Keystore(
            path,
            bytes(new_master_key),
            snap.key.epoch,
            snap.key.s,
            tuple(snap.key.issued_tokens),
            snap.min_creation_epoch,
        )
        new_ks._persist(
            snap.key.epoch,
            snap.key.s,
            tuple(snap.key.issued_tokens),
            snap.min_creation_epoch,
        )
        verified = Keystore.load(path, new_master_key)
        if verified.snapshot() != snap:
            raise KeystoreError("state file changed unexpectedly while changing the master key")
    except BaseException as exc:
        try:
            atomic_write(path, old_bytes)
        except BaseException as restore_exc:
            where = _which_key_opens(path, old_master_key, new_master_key)
            raise KeystoreError(
                f"cannot change master key: {exc!r}; {where}; backup under the OLD key at {backup}"
            ) from restore_exc
        if isinstance(exc, KeyboardInterrupt):
            exc.backup_path = backup  # type: ignore[attr-defined]
            raise
        if isinstance(exc, (KeystoreError, OSError)):
            raise KeystoreError(
                f"cannot change master key: {exc}; previous state restored; "
                f"backup under the OLD key at {backup}"
            ) from exc
        raise
    return backup
