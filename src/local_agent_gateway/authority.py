"""Owner-controlled authority grants (GW-002).

A gateway session can only exist under an owner-issued grant: a small JSON
file written by the owner (in deployment: root-owned, read-only to the
gateway account) that fixes an absolute authorisation window and scope::

    {
      "version": 1,
      "grant_id": "3f9c0a1b2c3d4e5f",
      "issued_at":  "2026-12-31T10:00:00Z",
      "not_before": "2026-12-31T10:00:00Z",
      "not_after":  "2026-12-31T11:00:00Z",
      "max_sessions": 1,
      "scopes": ["workspace_read", "workspace_write", "command_execute"],
      "policy_sha256": "<sha256 of the command policy file>",
      "workspace": "/var/lib/local-agent-gateway/workspace",
      "note": "synthetic pilot"
    }

Rules enforced by the gateway (application level):

* no grant, an unreadable/invalid grant, or a grant outside its window ⇒ the
  gateway refuses to start;
* the session can never outlive ``not_after`` (absolute wall-clock time),
  whatever the configured TTL, and reconnecting or restarting the gateway
  does not extend it;
* each start consumes one of ``max_sessions`` uses; uses are counted from
  the verified audit log, so replacing the process does not renew authority;
* the grant file is re-checked at every admission: removing or altering it
  revokes the running session immediately (owner revocation);
* ``policy_sha256`` and ``workspace`` bind the grant to one policy and one
  workspace; ``scopes`` limit which tools may run.

What needs external enforcement (deployment): the grant directory must be
writable only by the owner (root), and the audit log that carries the use
count must be protected from the gateway account rewriting it (see
docs/threat-model.md). Optionally, the owner also stops the socket unit at
``not_after`` (systemd timer), independently of the gateway.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .errors import ConfigError

SCOPES = ("workspace_read", "workspace_write", "command_execute")
GRANT_ID_RE = re.compile(r"^[0-9a-f]{16,64}$")
MAX_GRANT_BYTES = 4096
_KEYS = {"version", "grant_id", "issued_at", "not_before", "not_after", "max_sessions",
         "scopes", "policy_sha256", "workspace", "note"}


def parse_time(value: object, name: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ConfigError(f"grant '{name}' must be a UTC timestamp ending in 'Z'")
    try:
        return datetime.fromisoformat(value[:-1]).replace(tzinfo=timezone.utc)
    except ValueError:
        raise ConfigError(f"grant '{name}' is not a valid timestamp") from None


def fmt_time(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def file_fingerprint(st: os.stat_result) -> tuple:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_mode, st.st_uid)


@dataclass(frozen=True)
class Grant:
    grant_id: str
    not_before: datetime
    not_after: datetime
    max_sessions: int
    scopes: frozenset[str]
    policy_sha256: str
    workspace: str
    path: Path
    fingerprint: tuple
    owner_protected: bool

    def remaining_s(self, now: datetime) -> float:
        return (self.not_after - now).total_seconds()

    def describe(self) -> dict:
        return {"grant_id": self.grant_id, "not_before": fmt_time(self.not_before),
                "not_after": fmt_time(self.not_after), "max_sessions": self.max_sessions,
                "scopes": sorted(self.scopes), "owner_protected": self.owner_protected}


def load_grant(path: Path, *, require_root_owned: bool, policy_sha256: str, workspace: Path,
               now: datetime | None = None) -> Grant:
    now = now or datetime.now(timezone.utc)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as exc:
        raise ConfigError(f"no usable authority grant ({type(exc).__name__}); the owner must issue one") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_GRANT_BYTES:
            raise ConfigError("authority grant must be a small regular file")
        raw = os.read(fd, MAX_GRANT_BYTES + 1)
    finally:
        os.close(fd)
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ConfigError("authority grant must not be group- or world-writable")
    if require_root_owned:
        if st.st_uid != 0:
            raise ConfigError("authority grant must be owned by root (owner-issued)")
        parent = os.stat(Path(path).parent)
        if parent.st_uid != 0 or parent.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ConfigError("authority grant directory must be root-owned and not group/world-writable")
    # Development mode (require_root_owned=false) accepts a grant owned by the
    # gateway account; it is then NOT owner-protected and is reported as such.
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        raise ConfigError("authority grant is not valid JSON") from None
    if not isinstance(data, dict) or set(data) - _KEYS or data.get("version") != 1:
        raise ConfigError("authority grant has an unsupported format")
    gid = data.get("grant_id")
    if not isinstance(gid, str) or not GRANT_ID_RE.match(gid):
        raise ConfigError("authority grant has an invalid grant_id")
    nb, na = parse_time(data.get("not_before"), "not_before"), parse_time(data.get("not_after"), "not_after")
    if na <= nb:
        raise ConfigError("authority grant window is empty")
    if now < nb:
        raise ConfigError("authority grant is not yet valid")
    if now >= na:
        raise ConfigError("authority grant has expired")
    ms = data.get("max_sessions", 1)
    if isinstance(ms, bool) or not isinstance(ms, int) or not 1 <= ms <= 100:
        raise ConfigError("authority grant max_sessions must be 1..100")
    scopes = data.get("scopes")
    if not isinstance(scopes, list) or not scopes or set(scopes) - set(SCOPES):
        raise ConfigError(f"authority grant scopes must be a non-empty subset of {SCOPES}")
    if data.get("policy_sha256") != policy_sha256:
        raise ConfigError("authority grant does not match the loaded command policy")
    if data.get("workspace") != str(workspace):
        raise ConfigError("authority grant does not match the configured workspace")
    return Grant(gid, nb, na, ms, frozenset(scopes), policy_sha256, str(workspace), Path(path),
                 file_fingerprint(st), require_root_owned)


def grant_still_valid(grant: Grant, now: datetime | None = None) -> str | None:
    """Return a revocation reason, or None if the grant still authorises the session."""
    now = now or datetime.now(timezone.utc)
    if now >= grant.not_after:
        return "expired"
    try:
        st = os.stat(grant.path, follow_symlinks=False)
    except OSError:
        return "grant_revoked"
    if file_fingerprint(st) != grant.fingerprint:
        return "grant_revoked"
    return None


def issue_grant(*, duration_s: int, scopes: list[str], policy_sha256: str, workspace: str,
                max_sessions: int = 1, note: str = "", now: datetime | None = None) -> dict:
    """Build a grant document for the owner to install (owner tooling; never run by the agent)."""
    if not 60 <= duration_s <= 24 * 3600:
        raise ConfigError("grant duration must be between 60 seconds and 24 hours")
    if set(scopes) - set(SCOPES) or not scopes:
        raise ConfigError(f"scopes must be a non-empty subset of {SCOPES}")
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    return {"version": 1, "grant_id": secrets.token_hex(8), "issued_at": fmt_time(now),
            "not_before": fmt_time(now), "not_after": fmt_time(now + timedelta(seconds=duration_s)),
            "max_sessions": max_sessions, "scopes": sorted(set(scopes)),
            "policy_sha256": policy_sha256, "workspace": workspace, "note": note[:200]}
