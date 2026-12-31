"""Structured, hash-chained audit log (JSON Lines).

Each record is canonical JSON with a sequence number, UTC timestamp, event,
session ID, event data and the previous record's SHA-256; the record's own
hash covers all other fields. Modifying, removing or reordering records
inside the chain breaks it, which ``verify_chain`` detects.

Integrity measures (GW-006):

* **Single writer.** The log is held under an exclusive, non-blocking
  ``flock`` for the gateway's lifetime: a second gateway process (for
  example a replacement started on reconnection) cannot open it and refuses
  to start, so the chain cannot fork. Within a process, writes are
  serialised by a lock.
* **Truncation detection.** A hash chain alone cannot reveal removal of the
  *final* records. Checkpoints ``(seq, hash)`` are therefore written to:

  - an optional *anchor file* in a different directory, verified at startup
    (the log must contain the anchored record). In development the anchor
    has the same owner as the log and only detects accidental or naive
    truncation;
  - when ``mirror_stderr`` is enabled, every record (and so every
    checkpoint) is copied to stderr, which systemd sends to the journal: an
    independently protected destination that the gateway account cannot
    modify. ``audit-verify --expect-seq/--expect-hash`` compares the log
    against a checkpoint taken from such a destination.

* **Latched failure (GW-003).** After any write failure the log is latched
  failed: every later ``record`` raises immediately, and the registered
  failure callback is invoked once so that the gateway can stop.

Protection of the file: outside the workspace (enforced by configuration),
``O_APPEND | O_NOFOLLOW``, mode 0600, owned by the gateway account, existing
chain verified at startup. Records never contain file contents or command
output.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import stat
import sys
import threading
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .errors import AuditError

GENESIS = "0" * 64
_O_AUDIT = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _record_hash(rec: dict[str, Any]) -> str:
    body = {k: v for k, v in rec.items() if k != "hash"}
    return hashlib.sha256(canonical(body).encode("ascii")).hexdigest()


@dataclass
class VerifyResult:
    ok: bool
    records: int
    last_hash: str
    error: str | None = None
    hashes: dict[int, str] = field(default_factory=dict, repr=False)
    grant_uses: Counter = field(default_factory=Counter, repr=False)


def verify_chain(path: Path, expect_seq: int | None = None, expect_hash: str | None = None) -> VerifyResult:
    """Verify the chain; optionally require that record ``expect_seq`` has ``expect_hash``."""
    prev, count = GENESIS, 0
    hashes: dict[int, str] = {}
    uses: Counter = Counter()

    def fail(msg: str) -> VerifyResult:
        return VerifyResult(False, count, prev, msg, hashes, uses)

    try:
        with open(path, "rb") as fh:
            for lineno, raw in enumerate(fh, 1):
                try:
                    rec = json.loads(raw)
                except json.JSONDecodeError:
                    return fail(f"line {lineno}: not valid JSON")
                if not isinstance(rec, dict) or "hash" not in rec:
                    return fail(f"line {lineno}: missing hash")
                if rec.get("seq") != count + 1:
                    return fail(f"line {lineno}: unexpected sequence number")
                if rec.get("prev") != prev:
                    return fail(f"line {lineno}: previous-hash mismatch")
                if _record_hash(rec) != rec["hash"]:
                    return fail(f"line {lineno}: record hash mismatch")
                if raw.rstrip(b"\n") != canonical(rec).encode("ascii") or not raw.endswith(b"\n"):
                    return fail(f"line {lineno}: non-canonical or incomplete record")
                prev, count = rec["hash"], count + 1
                hashes[count] = prev
                if rec.get("event") == "session_started":
                    gid = (rec.get("data") or {}).get("grant_id")
                    if isinstance(gid, str):
                        uses[gid] += 1
    except FileNotFoundError:
        pass
    except OSError as exc:
        return fail(f"cannot read audit log: {type(exc).__name__}")
    if expect_seq is not None:
        if count < expect_seq:
            return fail(f"log ends at record {count}, before checkpoint {expect_seq} (truncated)")
        if expect_hash is not None and hashes.get(expect_seq) != expect_hash:
            return fail(f"record {expect_seq} does not match the checkpoint hash")
    return VerifyResult(True, count, prev, None, hashes, uses)


def _read_anchor(path: Path) -> tuple[int, str] | None:
    try:
        data = json.loads(Path(path).read_text(encoding="ascii"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise AuditError(f"audit anchor unreadable ({type(exc).__name__})") from None
    if not isinstance(data, dict) or not isinstance(data.get("seq"), int) or not isinstance(data.get("hash"), str):
        raise AuditError("audit anchor malformed")
    return data["seq"], data["hash"]


class AuditLog:
    def __init__(self, path: Path, fsync: bool = True, mirror_stderr: bool = False,
                 anchor_path: Path | None = None) -> None:
        self.path = Path(path)
        self._fsync = fsync
        self._mirror = mirror_stderr
        self._anchor = Path(anchor_path) if anchor_path else None
        self._lock = threading.Lock()
        self._closed = False
        self.failed: str | None = None
        self._on_failure: Callable[[str], None] | None = None
        if not self.path.parent.is_dir():
            raise AuditError("audit directory does not exist")
        try:
            self._fd = os.open(self.path, _O_AUDIT, 0o600)
        except OSError as exc:
            raise AuditError(f"cannot open audit log: {type(exc).__name__}") from None
        try:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
                    raise AuditError("audit log is in use by another gateway process") from None
                raise AuditError(f"cannot lock audit log: {type(exc).__name__}") from None
            st = os.fstat(self._fd)
            if not stat.S_ISREG(st.st_mode):
                raise AuditError("audit log is not a regular file")
            if st.st_uid != os.geteuid():
                raise AuditError("audit log is not owned by the gateway account")
            if st.st_mode & 0o077:
                raise AuditError("audit log permissions are too broad (require 0600)")
            anchor = _read_anchor(self._anchor) if self._anchor else None
            result = verify_chain(self.path, *(anchor if anchor else (None, None)))
            if not result.ok:
                raise AuditError(f"existing audit chain failed verification: {result.error}")
        except BaseException:
            os.close(self._fd)
            raise
        self._seq, self._prev = result.records, result.last_hash
        self.grant_uses: Counter = result.grant_uses

    def set_failure_callback(self, callback: Callable[[str], None]) -> None:
        self._on_failure = callback

    @property
    def checkpoint(self) -> tuple[int, str]:
        with self._lock:
            return self._seq, self._prev

    def _write_anchor(self, seq: int, h: str) -> None:
        tmp = self._anchor.with_name(self._anchor.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.write(fd, canonical({"seq": seq, "hash": h, "ts": utc_now()}).encode("ascii"))
            if self._fsync:
                os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self._anchor)

    def record(self, event: str, session: str | None = None, **data: Any) -> dict[str, Any]:
        failure: str | None = None
        with self._lock:
            if self.failed:
                raise AuditError(f"audit log is latched failed ({self.failed})")
            if self._closed:
                raise AuditError("audit log is closed")
            rec: dict[str, Any] = {
                "v": 1, "seq": self._seq + 1, "ts": utc_now(), "event": event,
                "session": session, "data": data, "prev": self._prev,
            }
            rec["hash"] = _record_hash(rec)
            line = (canonical(rec) + "\n").encode("ascii")
            try:
                view = memoryview(line)
                while view:
                    view = view[os.write(self._fd, view):]
                if self._fsync:
                    os.fsync(self._fd)
                self._seq += 1
                self._prev = rec["hash"]
                if self._anchor:
                    self._write_anchor(self._seq, self._prev)
            except OSError as exc:
                failure = f"write failed: {type(exc).__name__}"
                self.failed = failure
            if failure is None and self._mirror:
                try:
                    sys.stderr.write("AUDIT " + line.decode("ascii"))
                    sys.stderr.flush()
                except (OSError, ValueError):
                    pass
        if failure is not None:
            self._notify(failure)
            raise AuditError(f"audit {failure}")
        return rec

    def latch(self, reason: str) -> None:
        """Mark the log failed from outside (e.g. an injected or detected fault)."""
        with self._lock:
            if self.failed:
                return
            self.failed = reason
        self._notify(reason)

    def _notify(self, reason: str) -> None:
        cb = self._on_failure
        if cb is not None:
            try:
                cb(reason)
            except Exception:
                pass

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                os.close(self._fd)  # also releases the flock
