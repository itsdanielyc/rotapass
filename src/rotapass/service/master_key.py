"""Master-key generation, decoding and loading for the key holder.

A master key (32 bytes) may be supplied as base64 text directly, via a
file containing it, or via a command that prints it
(``ROTAPASS_MASTER_KEY[_FILE|_COMMAND]``, or the ``ROTAPASS_NEW_*``
variants used when changing the master key); see
:func:`load_master_key_from_env`.  Errors are :class:`KeystoreError`, so
callers handling keystore failures need not distinguish the source.
"""

from __future__ import annotations

import base64
import binascii
import os
import shlex
import shutil
import subprocess
import sys
import unicodedata
from collections.abc import Mapping
from pathlib import Path

from .errors import KeystoreError

__all__ = [
    "decode_master_key",
    "generate_master_key",
    "load_master_key_from_env",
    "load_new_master_key_from_env",
]

_MASTER_KEY_LEN = 32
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
