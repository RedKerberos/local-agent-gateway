"""Startup identity and capability checks (GW-010).

The gateway refuses to start, and therefore never admits a request, when:

* its real/effective/saved UID or GID is 0, or it belongs to group 0;
* it holds any permitted, effective, inheritable or ambient capability
  (no-new-privileges does NOT remove capabilities a process already has);
* a configured ``expected_user`` does not match the effective account.

There is deliberately no option to override this check.

The capability bounding set is reported but not required to be empty: an
unprivileged process cannot raise capabilities from it, and emptying it
needs CAP_SETPCAP. In deployment systemd empties it (``CapabilityBoundingSet=``).
"""

from __future__ import annotations

import os
import pwd
from dataclasses import dataclass
from typing import Callable

from .errors import ConfigError

_CAP_FIELDS = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")


@dataclass(frozen=True)
class Credentials:
    uids: tuple[int, int, int]
    gids: tuple[int, int, int]
    groups: tuple[int, ...]
    caps: dict[str, int]
    no_new_privs: int

    def summary(self) -> dict:
        return {"uid": self.uids[1], "gid": self.gids[1], "groups": list(self.groups),
                "cap_effective": f"{self.caps.get('CapEff', 0):016x}",
                "cap_permitted": f"{self.caps.get('CapPrm', 0):016x}",
                "cap_bounding": f"{self.caps.get('CapBnd', 0):016x}",
                "no_new_privs": self.no_new_privs}


def read_credentials(status_path: str = "/proc/self/status") -> Credentials:
    fields: dict[str, str] = {}
    with open(status_path, encoding="ascii") as fh:
        for line in fh:
            key, _, value = line.partition(":")
            fields[key] = value.strip()
    uids = tuple(int(x) for x in fields["Uid"].split()[:3])
    gids = tuple(int(x) for x in fields["Gid"].split()[:3])
    caps = {k: int(fields.get(k, "0"), 16) for k in _CAP_FIELDS}
    return Credentials(uids, gids, tuple(os.getgroups()), caps, int(fields.get("NoNewPrivs", "0")))


def check_unprivileged(creds: Credentials, expected_user: str | int | None = None) -> None:
    problems = []
    if 0 in creds.uids:
        problems.append("running with UID 0")
    if 0 in creds.gids or 0 in creds.groups:
        problems.append("running with GID 0 or membership of group 0")
    for field in ("CapPrm", "CapEff", "CapInh", "CapAmb"):
        if creds.caps.get(field, 0):
            problems.append(f"holds capabilities ({field}={creds.caps[field]:016x})")
    if expected_user is not None:
        if isinstance(expected_user, int):
            expected_uid = expected_user
        else:
            try:
                expected_uid = pwd.getpwnam(expected_user).pw_uid
            except KeyError:
                expected_uid = None
                problems.append(f"expected_user '{expected_user}' does not exist")
        if expected_uid is not None and creds.uids[1] != expected_uid:
            problems.append("effective account is not the configured expected_user")
    if problems:
        raise ConfigError("privileged or unexpected identity; refusing to start: " + "; ".join(problems))


CredentialReader = Callable[[], Credentials]
