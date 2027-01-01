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
``keystore.Keystore``).  A gap records only that events were lost: its
``epoch``/``min_creation_epoch`` are those of the state at the time the
gap was written, not those of the missing event(s) (whose content is
not reconstructed).  A torn final line (crash or disk-full mid-append)
is repaired before the next append: a fragment that does not parse as
a complete valid line is truncated back to the last newline, a
complete line missing only its newline is terminated; gap-filling
then proceeds as above.
"""

from __future__ import annotations

import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

__all__ = [
    "ZERO_MAC_HEX",
    "AuditError",
    "append_events",
    "derive_log_key",
    "head_reason_for",
    "last_line_span",
    "load_and_verify",
    "log_path_for",
    "now_iso",
    "plan_append",
    "read_events",
    "read_events_from",
    "remac_events",
    "repair_torn_tail",
    "serialize_event",
    "verify_chain",
    "verify_existing_chain",
    "verify_segment",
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


def _valid_time(text: object) -> bool:
    """Exactly the format :func:`now_iso` writes: 27 chars,
    ``YYYY-MM-DDTHH:MM:SS.ffffffZ`` with in-range fields (datetime
    construction rejects month 13, Feb 30, second 60, ...)."""
    if not isinstance(text, str) or len(text) != 27:
        return False
    if text[4] != "-" or text[7] != "-" or text[10] != "T" or text[13] != ":" or text[16] != ":":
        return False
    if text[19] != "." or text[26] != "Z":
        return False
    digits = text[:4] + text[5:7] + text[8:10] + text[11:13] + text[14:16] + text[17:19] + text[20:26]
    if not digits.isdigit():
        return False
    try:
        datetime(
            int(text[0:4]),
            int(text[5:7]),
            int(text[8:10]),
            int(text[11:13]),
            int(text[14:16]),
            int(text[17:19]),
            int(text[20:26]),
        )
    except ValueError:
        return False
    return True


def serialize_event(event: dict[str, Any]) -> str:
    """One log line (no trailing newline) for a complete event dict."""
    return json.dumps(_ordered(event, str(event["mac"])), separators=(",", ":"), ensure_ascii=False)


def append_events(path: Path, events: list[dict[str, Any]]) -> None:
    """Append whole lines, one write per line, flushing and fsyncing each.

    Any torn final line is repaired first (see :func:`repair_torn_tail`),
    so new lines are never written straight onto a fragment."""
    repair_torn_tail(path)
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        for event in events:
            f.write(serialize_event(event) + "\n")
            f.flush()
            os.fsync(f.fileno())


def _find_newline_before(f: BinaryIO, end: int) -> int:
    """Index of the last ``\\n`` in ``[0, end)``, or -1 (scans backwards)."""
    pos = end
    while pos > 0:
        step = min(8192, pos)
        pos -= step
        f.seek(pos)
        idx = f.read(step).rfind(b"\n")
        if idx != -1:
            return pos + idx
    return -1


def _parse_tail_line(raw: bytes) -> tuple[int, str] | None:
    """(seq, mac) if ``raw`` is a JSON object with a usable seq/mac."""
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(obj, dict):
        return None
    seq, mac = obj.get("seq"), _valid_mac_hex(obj.get("mac"))
    if type(seq) is not int or seq < 0 or mac is None:
        return None
    return seq, mac


def last_line_span(path: Path) -> tuple[int, int] | None:
    """``(start, size)`` of the last line, by seeking (no whole-file read);
    ``(0, 0)`` for an empty log, ``None`` when missing/unreadable."""
    try:
        f = open(path, "rb")
    except OSError:
        return None
    with f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        if size == 0:
            return (0, 0)
        f.seek(size - 1)
        if f.read(1) == b"\n":
            return (_find_newline_before(f, size - 1) + 1, size)
        return (_find_newline_before(f, size) + 1, size)


def repair_torn_tail(
    path: Path, known_tail: tuple[int, str, int] | None = None
) -> tuple[int, str, int] | None:
    """Repair a torn final line in place and return the tail after repair
    as ``(seq, mac, offset)`` (offset = just past the last complete line).

    If the file does not end with a newline: a fragment that parses as a
    complete valid line (the next expected seq, all fields valid) is
    terminated with the missing newline; anything else is truncated back
    to the last newline.  A missing log is created empty, an unreadable
    one yields ``None``.  ``known_tail`` (a caller-verified
    ``(seq, mac, offset)`` for the current file size) short-circuits the
    last-line read.  Seeks only: no whole-file read on the happy path.
    """
    try:
        f = open(path, "r+b")
    except FileNotFoundError:
        try:
            f = open(path, "w+b")
        except OSError:
            return None
    except OSError:
        return None
    with f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        if size == 0:
            return (0, ZERO_MAC_HEX, 0)
        if known_tail is not None and known_tail[2] == size:
            f.seek(size - 1)
            if f.read(1) == b"\n":
                return known_tail
        f.seek(size - 1)
        if f.read(1) == b"\n":
            start = _find_newline_before(f, size - 1) + 1
            f.seek(start)
            parsed = _parse_tail_line(f.read(size - 1 - start))
            return (parsed[0], parsed[1], size) if parsed is not None else None
        last_nl = _find_newline_before(f, size)
        frag_start = last_nl + 1
        prev_tail: tuple[int, str, int] | None = (0, ZERO_MAC_HEX, 0) if frag_start == 0 else None
        pos: int | None = 1 if frag_start == 0 else None
        if frag_start > 0:
            prev_start = _find_newline_before(f, last_nl) + 1
            f.seek(prev_start)
            parsed = _parse_tail_line(f.read(last_nl - prev_start))
            if parsed is not None:
                prev_tail = (parsed[0], parsed[1], frag_start)
                pos = parsed[0] + 1
        f.seek(frag_start)
        frag = f.read(size - frag_start)
        frag_tail: tuple[int, str] | None = None
        if pos is not None:
            try:
                event = _validate_event(json.loads(frag.decode("utf-8")), pos)
                frag_tail = (int(event["seq"]), str(event["mac"]))
            except (ValueError, RecursionError):
                frag_tail = None
        if frag_tail is not None:
            f.seek(size)
            f.write(b"\n")
            f.flush()
            os.fsync(f.fileno())
            return (frag_tail[0], frag_tail[1], size + 1)
        f.truncate(frag_start)
        f.flush()
        os.fsync(f.fileno())
        return prev_tail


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
    known_tail: tuple[int, str, int] | None = None,
) -> list[dict[str, Any]]:
    """Build the event lines for one state change, plus any ``gap`` lines
    for sequence slots the state file records but the log is missing
    (a previous append failed after its state change persisted).

    The caller persists the state file with the last returned line's
    ``seq``/``mac`` as predicted head, then appends the lines only after
    that persist succeeds.  An unreadable tail falls back to the
    state-recorded head, so a log problem alone never blocks the change.
    A torn final line is repaired first (:func:`repair_torn_tail`, which
    seeks rather than reading the whole log; ``known_tail`` may carry a
    caller-verified ``(seq, mac, offset)`` to skip even that).  A
    non-empty log beside a head-0 state is a stray log from elsewhere:
    refuse instead of adopting it (:class:`AuditError`).  Gap lines
    carry ``gap_epoch``/``gap_min_creation_epoch`` — the state at the
    time the gap is written.
    """
    if expected_seq == 0:
        try:
            stray_size = path.stat().st_size
        except OSError:
            stray_size = 0
        if stray_size > 0:
            raise AuditError(
                f"stray key-change log {path} beside a state file with no log head; move it aside and retry"
            )
    tail = repair_torn_tail(path, known_tail=known_tail)
    if tail is None:
        base_seq, base_mac = expected_seq, expected_mac
    else:
        base_seq, base_mac = tail[0], tail[1]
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
    if not _valid_time(obj["time"]):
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
    if text and not text.endswith("\n") and events:
        raise AuditError(f"line {len(events)}: unterminated line")
    return events


def read_events_from(path: Path, offset: int, start_seq: int) -> list[dict[str, Any]]:
    """Events from byte ``offset`` to EOF, expected to start at
    ``start_seq`` (the already-verified cached head is not re-read)."""
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            data = f.read()
    except FileNotFoundError:
        if offset == 0:
            return []
        raise AuditError("cannot read key-change log: file missing") from None
    except OSError as exc:
        raise AuditError(f"cannot read key-change log: {exc.strerror or exc}") from exc
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise AuditError("key-change log is not valid UTF-8") from None
    events: list[dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines()):
        pos = start_seq + idx
        if not line.strip():
            raise AuditError(f"line {pos}: empty line")
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            raise AuditError(f"line {pos}: invalid JSON") from None
        events.append(_validate_event(obj, pos))
    if text and not text.endswith("\n") and events:
        raise AuditError(f"line {len(events) + start_seq - 1}: unterminated line")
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


def verify_segment(events: list[dict[str, Any]], master_key: bytes, prev_mac_hex: str) -> None:
    """Check macs of a tail segment chaining from ``prev_mac_hex`` (the
    caller has already verified everything before it)."""
    log_key = derive_log_key(master_key)
    prev_mac = prev_mac_hex
    for event in events:
        fields = {name: event[name] for name in _CONTENT_FIELDS}
        if not hmac.compare_digest(_mac_hex(log_key, prev_mac, fields), str(event["mac"])):
            raise AuditError(f"line {int(event['seq'])}: mac mismatch")
        prev_mac = str(event["mac"])


def head_reason_for(total_seq: int, total_mac: str, expected_seq: int, expected_mac: str) -> str | None:
    """Reason the log head (``total_seq``/``total_mac``) does not match the
    state file's recorded head, or ``None`` on match."""
    if expected_seq == 0:
        if total_seq:
            return f"log has {total_seq} events but state file records no log head"
        return None
    if total_seq < expected_seq:
        return f"log truncated: state file records seq {expected_seq} but log ends at seq {total_seq}"
    if total_seq > expected_seq:
        return (
            f"log longer than state file: state file records seq {expected_seq} "
            f"but log ends at seq {total_seq}"
        )
    if not hmac.compare_digest(total_mac, expected_mac.lower()):
        return "log last mac does not match state file"
    return None


def verify_existing_chain(
    events: list[dict[str, Any]], master_key: bytes, expected_seq: int, expected_mac: str
) -> None:
    """Verify the chain under ``master_key`` and the head against the
    state, allowing a cleanly truncated tail (fewer events than the
    state records: the caller gap-fills).  Anything else — a mac
    mismatch, a log longer than the state head, a head-mac mismatch —
    raises :class:`AuditError`.  Used before re-MACing on
    ``change-master-key`` so tampered history is never laundered."""
    verify_chain(events, master_key)
    if len(events) > expected_seq:
        raise AuditError(
            f"log longer than state file: state file records seq {expected_seq} "
            f"but log ends at seq {len(events)}"
        )
    if expected_seq == 0 and events:
        raise AuditError("stray key-change log beside a state file with no log head")
    if len(events) == expected_seq and events:
        if not hmac.compare_digest(str(events[-1]["mac"]), expected_mac.lower()):
            raise AuditError("log last mac does not match state file")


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
    total_mac = str(events[-1]["mac"]) if events else ZERO_MAC_HEX
    return events, head_reason_for(len(events), total_mac, expected_seq, expected_mac)
