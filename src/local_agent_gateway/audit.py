"""Structured, hash-chained audit log (JSON Lines).

Each record is canonical JSON containing a sequence number, a UTC timestamp,
the event type, the session ID, event data and the SHA-256 hash of the
previous record. The record's own hash covers all other fields. Modifying,
removing or reordering records breaks the chain, which ``verify_chain`` (and
the ``audit-verify`` CLI) detects.

Protection in this prototype:

* the log lives outside the workspace (enforced by configuration validation)
  and is therefore unreachable through gateway file tools;
* it is opened ``O_APPEND | O_NOFOLLOW`` with mode 0600 and the gateway
  refuses to start if it is not a regular file owned by the gateway account
  with no group/other permissions, or if its existing chain is broken;
* audit failures are fail-closed: operations are not performed if the
  request record cannot be written.

A hash chain is tamper-evident, not tamper-proof: an actor able to write the
file can rewrite the whole chain. Deployment adds an independent copy
(``audit_mirror_stderr`` to the systemd journal) and OS-level separation;
see docs/threat-model.md.

Audit records never contain file contents or command output; only sizes and
SHA-256 digests.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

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


def verify_chain(path: Path) -> VerifyResult:
    prev, count = GENESIS, 0
    try:
        with open(path, "rb") as fh:
            for lineno, raw in enumerate(fh, 1):
                try:
                    rec = json.loads(raw)
                except json.JSONDecodeError:
                    return VerifyResult(False, count, prev, f"line {lineno}: not valid JSON")
                if not isinstance(rec, dict) or "hash" not in rec:
                    return VerifyResult(False, count, prev, f"line {lineno}: missing hash")
                if rec.get("seq") != count + 1:
                    return VerifyResult(False, count, prev, f"line {lineno}: unexpected sequence number")
                if rec.get("prev") != prev:
                    return VerifyResult(False, count, prev, f"line {lineno}: previous-hash mismatch")
                if _record_hash(rec) != rec["hash"]:
                    return VerifyResult(False, count, prev, f"line {lineno}: record hash mismatch")
                if raw.rstrip(b"\n") != canonical(rec).encode("ascii"):
                    return VerifyResult(False, count, prev, f"line {lineno}: non-canonical encoding")
                prev, count = rec["hash"], count + 1
    except FileNotFoundError:
        return VerifyResult(True, 0, GENESIS)
    except OSError as exc:
        return VerifyResult(False, count, prev, f"cannot read audit log: {type(exc).__name__}")
    return VerifyResult(True, count, prev)


class AuditLog:
    def __init__(self, path: Path, fsync: bool = True, mirror_stderr: bool = False) -> None:
        self.path = Path(path)
        self._fsync = fsync
        self._mirror = mirror_stderr
        self._lock = threading.Lock()
        self._closed = False
        if not self.path.parent.is_dir():
            raise AuditError("audit directory does not exist")
        try:
            self._fd = os.open(self.path, _O_AUDIT, 0o600)
        except OSError as exc:
            raise AuditError(f"cannot open audit log: {type(exc).__name__}") from None
        try:
            st = os.fstat(self._fd)
            if not stat.S_ISREG(st.st_mode):
                raise AuditError("audit log is not a regular file")
            if st.st_uid != os.geteuid():
                raise AuditError("audit log is not owned by the gateway account")
            if st.st_mode & 0o077:
                raise AuditError("audit log permissions are too broad (require 0600)")
            result = verify_chain(self.path)
            if not result.ok:
                raise AuditError(f"existing audit chain failed verification: {result.error}")
        except BaseException:
            os.close(self._fd)
            raise
        self._seq, self._prev = result.records, result.last_hash

    def record(self, event: str, session: str | None = None, **data: Any) -> dict[str, Any]:
        with self._lock:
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
            except OSError as exc:
                raise AuditError(f"audit write failed: {type(exc).__name__}") from None
            self._seq += 1
            self._prev = rec["hash"]
            if self._mirror:
                try:
                    sys.stderr.write("AUDIT " + line.decode("ascii"))
                    sys.stderr.flush()
                except (OSError, ValueError):
                    pass
            return rec

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                os.close(self._fd)
