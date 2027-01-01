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
import sys
import tempfile
import threading
from collections.abc import Mapping
from dataclasses import dataclass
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
    "decode_master_key",
    "load_master_key_from_env",
    "generate_master_key",
]

_AD = b"rpv-keyholder-state-v1"
_NONCE_LEN = 12
_MASTER_KEY_LEN = 32
_FORMAT = 1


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
    ``rotate`` / ``retire`` for their duration.  A second holder gets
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


def load_master_key_from_env(env: Mapping[str, str] | None = None) -> bytes:
    """Master key from ROTAPASS_MASTER_KEY_FILE if set, else ROTAPASS_MASTER_KEY."""
    env = os.environ if env is None else env
    path = env.get("ROTAPASS_MASTER_KEY_FILE")
    if path:
        try:
            text = Path(path).read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise KeystoreError(f"master key file {path!r} is not valid UTF-8") from exc
        except OSError as exc:
            raise KeystoreError(f"cannot read master key file {path!r}: {exc.strerror or exc}") from exc
        return decode_master_key(text)
    value = env.get("ROTAPASS_MASTER_KEY")
    if value:
        return decode_master_key(value)
    raise KeystoreError(
        "no master key: set ROTAPASS_MASTER_KEY (base64) or "
        "ROTAPASS_MASTER_KEY_FILE (path to a file containing it)"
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
