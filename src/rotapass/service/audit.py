"""Tamper-evident, append-only log of key-state changes.

The log file sits next to the state file as ``<state>.log``, one JSON
object per line (JSON Lines).  Every line has the fields ``seq`` (1, 2,
...), ``time`` (UTC ISO-8601 with ``Z``), ``event`` (``init``, ``rotate``,
``retire``, ``change-master-key`` or ``gap``), ``epoch``,
``min_creation_epoch``, ``via`` (``http`` or ``cli``) and ``mac``.

``mac`` is the lowercase hex of HMAC-SHA256 under a log key derived from
the master key with HKDF-SHA256 (``info=b"rotapass key-change log v1"``),
computed over the canonical JSON of the other fields (sorted keys,
compact separators) followed by the previous line's raw 32-byte ``mac``
(the first line chains from 32 zero bytes).  Anyone holding the master
key can verify the whole chain; editing, deleting or reordering a line
breaks it.  Truncating the tail is detected by comparing the last
``seq``/``mac`` against the copy recorded in the encrypted state file.

A ``gap`` line fills the sequence slot of an event whose log write
failed after its state change had already persisted (see
``keystore.Keystore``); it carries the epoch/floor the state had reached
when the missing event should have been written.
"""

from __future__ import annotations

import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

__all__ = [
    "ZERO_MAC_HEX",
    "AuditError",
    "append_events",
    "derive_log_key",
    "load_and_verify",
    "log_path_for",
    "now_iso",
    "plan_append",
    "read_events",
    "remac_events",
    "serialize_event",
    "verify_chain",
]

ZERO_MAC_HEX = "00" * 32
_LOG_KEY_INFO = b"rotapass key-change log v1"
_FIELD_ORDER = ("seq", "time", "event", "epoch", "min_creation_epoch", "via", "mac")
_CONTENT_FIELDS = _FIELD_ORDER[:-1]
_EVENTS = frozenset({"init", "rotate", "retire", "change-master-key", "gap"})
_VIAS = frozenset({"http", "cli"})


class AuditError(ValueError):
    """The key-change log is unreadable or does not verify (one line)."""


def log_path_for(state_path: Path) -> Path:
    """The key-change log path for a state file path: ``<state>.log``."""
    return Path(str(state_path) + ".log")


def derive_log_key(master_key: bytes) -> bytes:
    """HKDF-SHA256 log key derived from the master key (32 bytes)."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_LOG_KEY_INFO).derive(bytes(master_key))


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _canonical(fields: dict[str, Any]) -> bytes:
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _mac_hex(log_key: bytes, prev_mac_hex: str, fields: dict[str, Any]) -> str:
    return hmac.new(log_key, _canonical(fields) + bytes.fromhex(prev_mac_hex), "sha256").hexdigest()


def _ordered(fields: dict[str, Any], mac: str) -> dict[str, Any]:
    event = {name: fields[name] for name in _CONTENT_FIELDS}
    event["mac"] = mac
    return event


def _valid_mac_hex(text: object) -> str | None:
    if not isinstance(text, str) or text != text.lower():
        return None
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        return None
    return text if len(raw) == 32 else None


def serialize_event(event: dict[str, Any]) -> str:
    """One log line (no trailing newline) for a complete event dict."""
    return json.dumps(_ordered(event, str(event["mac"])), separators=(",", ":"), ensure_ascii=False)


def append_events(path: Path, events: list[dict[str, Any]]) -> None:
    """Append whole lines, one write per line, flushing and fsyncing each."""
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        for event in events:
            f.write(serialize_event(event) + "\n")
            f.flush()
            os.fsync(f.fileno())


def _read_tail(path: Path) -> tuple[int, str] | None:
    """(seq, mac) of the last parseable line; ``(0, ZERO_MAC_HEX)`` for a
    missing/empty log, ``None`` when the tail cannot be understood."""
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return (0, ZERO_MAC_HEX)
    except OSError:
        return None
    lines = [line for line in data.splitlines() if line.strip()]
    if not lines:
        return (0, ZERO_MAC_HEX)
    try:
        obj = json.loads(lines[-1].decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(obj, dict):
        return None
    seq, mac = obj.get("seq"), _valid_mac_hex(obj.get("mac"))
    if type(seq) is not int or seq < 0 or mac is None:
        return None
    return seq, mac


def plan_append(
    path: Path,
    master_key: bytes,
    *,
    expected_seq: int,
    expected_mac: str,
    event: str,
    epoch: int,
    min_creation_epoch: int,
    via: str,
    gap_epoch: int,
    gap_min_creation_epoch: int,
) -> list[dict[str, Any]]:
    """Build the event lines for one state change, plus any ``gap`` lines
    for sequence slots the state file records but the log is missing
    (a previous append failed after its state change persisted).

    The caller persists the state file with the last returned line's
    ``seq``/``mac`` as predicted head, then appends the lines only after
    that persist succeeds.  An unreadable tail falls back to the
    state-recorded head, so a log problem alone never blocks the change.
    """
    tail = _read_tail(path)
    if tail is None:
        base_seq, base_mac = expected_seq, expected_mac
    else:
        base_seq, base_mac = tail
    gaps = expected_seq - base_seq if expected_seq > base_seq else 0
    log_key = derive_log_key(master_key)
    events: list[dict[str, Any]] = []
    prev_mac = base_mac
    for offset in range(gaps + 1):
        is_gap = offset < gaps
        fields = {
            "seq": base_seq + offset + 1,
            "time": now_iso(),
            "event": "gap" if is_gap else event,
            "epoch": gap_epoch if is_gap else epoch,
            "min_creation_epoch": gap_min_creation_epoch if is_gap else min_creation_epoch,
            "via": via,
        }
        mac = _mac_hex(log_key, prev_mac, fields)
        events.append(_ordered(fields, mac))
        prev_mac = mac
    return events


def _validate_event(obj: object, pos: int) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise AuditError(f"line {pos}: not a JSON object")
    if set(obj) != set(_FIELD_ORDER):
        raise AuditError(f"line {pos}: unexpected fields")
    seq = obj["seq"]
    if type(seq) is not int or seq != pos:
        raise AuditError(f"line {pos}: sequence mismatch")
    time = obj["time"]
    if not isinstance(time, str) or not time.endswith("Z"):
        raise AuditError(f"line {pos}: invalid time")
    if not isinstance(obj["event"], str) or obj["event"] not in _EVENTS:
        raise AuditError(f"line {pos}: invalid event")
    epoch, floor = obj["epoch"], obj["min_creation_epoch"]
    if type(epoch) is not int or epoch < 0 or type(floor) is not int or not 0 <= floor <= epoch:
        raise AuditError(f"line {pos}: invalid epoch fields")
    if not isinstance(obj["via"], str) or obj["via"] not in _VIAS:
        raise AuditError(f"line {pos}: invalid via")
    mac = _valid_mac_hex(obj["mac"])
    if mac is None:
        raise AuditError(f"line {pos}: invalid mac")
    return _ordered({name: obj[name] for name in _CONTENT_FIELDS}, mac)


def read_events(path: Path) -> list[dict[str, Any]]:
    """All events in the log at ``path`` ([] when missing), validated
    field-by-field; raises :class:`AuditError` (one line) otherwise."""
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise AuditError(f"cannot read key-change log: {exc.strerror or exc}") from exc
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise AuditError("key-change log is not valid UTF-8") from None
    events: list[dict[str, Any]] = []
    for pos, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            raise AuditError(f"line {pos}: empty line")
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            raise AuditError(f"line {pos}: invalid JSON") from None
        events.append(_validate_event(obj, pos))
    return events


def verify_chain(events: list[dict[str, Any]], master_key: bytes) -> None:
    """Check every mac in order; raises :class:`AuditError` on mismatch."""
    log_key = derive_log_key(master_key)
    prev_mac = ZERO_MAC_HEX
    for pos, event in enumerate(events, start=1):
        fields = {name: event[name] for name in _CONTENT_FIELDS}
        if not hmac.compare_digest(_mac_hex(log_key, prev_mac, fields), str(event["mac"])):
            raise AuditError(f"line {pos}: mac mismatch")
        prev_mac = str(event["mac"])


def remac_events(contents: list[dict[str, Any]], master_key: bytes) -> list[dict[str, Any]]:
    """Recompute the mac chain of ``contents`` (dicts without ``mac``,
    in seq order) under ``master_key``; same content, new macs."""
    log_key = derive_log_key(master_key)
    events: list[dict[str, Any]] = []
    prev_mac = ZERO_MAC_HEX
    for pos, content in enumerate(contents, start=1):
        fields = {name: content[name] for name in _CONTENT_FIELDS}
        if fields["seq"] != pos:
            raise AuditError(f"line {pos}: sequence mismatch")
        mac = _mac_hex(log_key, prev_mac, fields)
        events.append(_ordered(fields, mac))
        prev_mac = mac
    return events


def load_and_verify(
    path: Path, master_key: bytes, expected_seq: int, expected_mac: str
) -> tuple[list[dict[str, Any]], str | None]:
    """Read the log and verify the chain and the head against the state
    file's last ``seq``/``mac``.  Returns ``(events, reason)`` where
    ``reason`` is ``None`` iff everything verified; on a parse failure
    ``events`` is empty."""
    try:
        events = read_events(path)
    except AuditError as exc:
        return [], str(exc)
    try:
        verify_chain(events, master_key)
    except AuditError as exc:
        return events, str(exc)
    if expected_seq == 0:
        if events:
            return events, f"log has {len(events)} events but state file records no log head"
        return events, None
    if len(events) < expected_seq:
        return events, (
            f"log truncated: state file records seq {expected_seq} but log ends at seq {len(events)}"
        )
    if len(events) > expected_seq:
        return events, (
            f"log longer than state file: state file records seq {expected_seq} "
            f"but log ends at seq {len(events)}"
        )
    if not hmac.compare_digest(events[-1]["mac"], expected_mac.lower()):
        return events, "log last mac does not match state file"
    return events, None
