"""Command policy: an explicit allowlist of named commands.

Clients never supply an executable path or a shell expression. They name an
approved command ID and supply arguments, each validated against that
command's argument specification. The policy file is administrator-controlled,
outside the workspace, and loaded once at startup.

Policy file format (JSON)::

    {
      "version": 1,
      "commands": {
        "echo": {
          "executable": "/usr/bin/echo",
          "description": "Print text",
          "fixed_args": [],
          "args": {"kind": "text", "min": 0, "max": 8,
                   "pattern": "^[A-Za-z0-9 _.,:=+]{1,128}$"},
          "timeout_s": 5
        },
        "list": {
          "executable": "/usr/bin/ls",
          "fixed_args": ["-la", "--"],
          "args": {"kind": "workspace_path", "min": 0, "max": 4}
        }
      }
    }

Argument kinds:

* ``text`` — must fully match ``pattern``; may never begin with ``-`` (no
  option injection); maximum length ``max_length`` (default 128).
* ``workspace_path`` — validated by :meth:`Workspace.check_exec_path` and
  passed as ``./<path>``.

Capability catalogue (GW-007). Every command must declare ``access``:

* ``none`` — touches no workspace path (e.g. ``date``); may not take path
  arguments;
* ``read_workspace`` — reads workspace paths; requires the grant scopes
  ``command_execute`` and ``workspace_read``;
* ``write_workspace`` — may modify the workspace; additionally requires
  ``workspace_write``.

Network or privileged capabilities cannot be declared at all. Optional
``audit_args: "record"`` marks text arguments as non-sensitive (default:
only their length is audited). ``sha256`` pins the executable's content.

Executable trust (fail closed, at load time):

* absolute normalised path with no symbolic links; a regular, executable
  file; not setuid/setgid; not inside the workspace; not one of the
  forbidden programs (shells, interpreters, privilege tools, launchers,
  network clients, tools able to execute other programs);
* neither the file nor any parent directory is writable by the gateway
  account, or group/world-writable;
* ``executable_trust: "strict"`` (deployment default) additionally requires
  the file and every parent directory to be owned by root, and a ``sha256``
  pin for every command; ``"development"`` relaxes only these two
  requirements (needed inside the managed sandbox, where host root appears
  as an unmapped UID) and is reported by ``session_status``;
* a pinned ``sha256`` must match.

At execution time the executable's identity (device, inode, size, mtime,
mode, owner) is compared with the load-time fingerprint; any change denies
execution. A residual window remains between that check and ``execve``; it
is closed only by OS confinement (read-only ``/usr`` via systemd
``ProtectSystem=strict`` and the bubblewrap read-only bind), see
docs/threat-model.md.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import is_within
from .errors import ConfigError, GatewayError
from .workspace import Workspace

COMMAND_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")

# Programs that could escalate privilege, run arbitrary code, launch other
# programs, alter isolation or reach the network. Defence in depth: the policy
# author is trusted, but an accidental entry must fail closed.
FORBIDDEN_EXECUTABLE_RE = re.compile(
    r"^(sudo|sudoedit|su|doas|pkexec|run0|setpriv|capsh|setcap|chroot|unshare|nsenter|"
    r"systemd-run|machinectl|systemctl|bwrap|firejail|docker|podman|"
    r"env|nohup|setsid|xargs|find|timeout|nice|ionice|stdbuf|taskset|chrt|prlimit|"
    r"script|expect|watch|flock|busybox|toybox|"
    r"sh|bash|dash|zsh|ksh|mksh|csh|tcsh|fish|"
    r"python[0-9.]*|pypy[0-9.]*|perl[0-9.]*|ruby[0-9.]*|node|nodejs|deno|bun|"
    r"php[0-9.]*|lua[0-9.]*|tclsh[0-9.]*|wish[0-9.]*|guile[0-9.]*|"
    r"awk|gawk|mawk|nawk|sed|vi|vim|nvim|emacs|nano|ed|less|more|man|"
    r"ssh|scp|sftp|rsync|curl|wget|nc|ncat|netcat|socat|telnet|ftp|"
    r"git|make|gdb|strace|ltrace|tar|zip|unzip)$"
)

ARG_KINDS = ("text", "workspace_path")
ACCESS_LEVELS = ("none", "read_workspace", "write_workspace")
REQUIRED_SCOPES = {
    "none": frozenset({"command_execute"}),
    "read_workspace": frozenset({"command_execute", "workspace_read"}),
    "write_workspace": frozenset({"command_execute", "workspace_read", "workspace_write"}),
}
_COMMAND_KEYS = {"executable", "description", "fixed_args", "args", "timeout_s", "access",
                 "audit_args", "sha256"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ARG_KEYS = {"kind", "min", "max", "pattern", "max_length"}


@dataclass(frozen=True)
class ArgSpec:
    kind: str
    min_count: int
    max_count: int
    pattern: str | None
    max_length: int

    def describe(self) -> dict[str, Any]:
        d: dict[str, Any] = {"kind": self.kind, "min": self.min_count, "max": self.max_count}
        if self.kind == "text":
            d["pattern"] = self.pattern
            d["max_length"] = self.max_length
        return d


@dataclass(frozen=True)
class CommandSpec:
    id: str
    executable: str
    description: str
    fixed_args: tuple[str, ...]
    args: ArgSpec
    timeout_s: int | None
    access: str = "none"
    audit_args: bool = False
    sha256: str | None = None
    fingerprint: tuple = ()

    @property
    def required_scopes(self) -> frozenset[str]:
        return REQUIRED_SCOPES[self.access]


def fingerprint(st: os.stat_result) -> tuple:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_mode, st.st_uid, st.st_gid)


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _check_trusted_location(path: str, trust: str) -> None:
    """The file and every ancestor directory must be non-writable by this account."""
    p = Path(path)
    for node in [p, *p.parents]:
        st = os.stat(node)
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ConfigError(f"'{node}' is group- or world-writable; executable '{path}' is not trustworthy")
        if os.access(node, os.W_OK):
            raise ConfigError(f"'{node}' is writable by the gateway account; executable '{path}' is not trustworthy")
        if trust == "strict" and st.st_uid != 0:
            raise ConfigError(f"'{node}' is not owned by root (executable_trust: strict)")


def check_executable(path: str, workspace: Path, trust: str = "strict") -> os.stat_result:
    """Raise ConfigError unless ``path`` is acceptable as an approved executable."""
    if not isinstance(path, str) or not path.startswith("/") or os.path.normpath(path) != path:
        raise ConfigError("executable must be an absolute, normalised path")
    if FORBIDDEN_EXECUTABLE_RE.match(os.path.basename(path)):
        raise ConfigError(f"executable '{os.path.basename(path)}' is forbidden by gateway policy")
    if os.path.realpath(path) != path:
        raise ConfigError(f"executable '{path}' must not be or traverse a symbolic link")
    if is_within(Path(path), workspace):
        raise ConfigError("executables inside the workspace are forbidden")
    try:
        st = os.stat(path)
    except OSError as exc:
        raise ConfigError(f"executable '{path}' not found") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"executable '{path}' is not a regular file")
    if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
        raise ConfigError(f"executable '{path}' is setuid/setgid; privilege elevation is forbidden")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ConfigError(f"executable '{path}' is group- or world-writable")
    if not os.access(path, os.X_OK):
        raise ConfigError(f"executable '{path}' is not executable")
    _check_trusted_location(path, trust)
    return st


def _parse_args(cid: str, data: Any) -> ArgSpec:
    if data is None:
        return ArgSpec("text", 0, 0, None, 0)
    if not isinstance(data, dict) or set(data) - _ARG_KEYS:
        raise ConfigError(f"{cid}: 'args' must be an object with keys {sorted(_ARG_KEYS)}")
    kind = data.get("kind")
    if kind not in ARG_KINDS:
        raise ConfigError(f"{cid}: args.kind must be one of {ARG_KINDS}")
    lo, hi = data.get("min", 0), data.get("max", 0)
    for v in (lo, hi):
        if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 16:
            raise ConfigError(f"{cid}: args.min/max must be integers 0..16")
    if lo > hi:
        raise ConfigError(f"{cid}: args.min exceeds args.max")
    max_length = data.get("max_length", 128)
    if isinstance(max_length, bool) or not isinstance(max_length, int) or not 1 <= max_length <= 512:
        raise ConfigError(f"{cid}: args.max_length must be 1..512")
    pattern = data.get("pattern")
    if kind == "text":
        if hi and not isinstance(pattern, str):
            raise ConfigError(f"{cid}: text arguments require a 'pattern'")
        if pattern is not None:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ConfigError(f"{cid}: invalid pattern") from exc
    elif pattern is not None:
        raise ConfigError(f"{cid}: 'pattern' applies only to text arguments")
    return ArgSpec(kind, lo, hi, pattern, max_length)


class CommandPolicy:
    def __init__(self, commands: dict[str, CommandSpec], digest: str) -> None:
        self._commands = commands
        self.digest = digest

    @classmethod
    def load(cls, path: Path, workspace: Path, max_timeout_s: int, trust: str = "strict") -> "CommandPolicy":
        try:
            raw = Path(path).read_bytes()
            data = json.loads(raw)
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigError(f"cannot load command policy: {type(exc).__name__}") from exc
        return cls.from_dict(data, workspace, max_timeout_s, hashlib.sha256(raw).hexdigest(), trust)

    @classmethod
    def from_dict(cls, data: Any, workspace: Path, max_timeout_s: int, digest: str = "",
                  trust: str = "strict") -> "CommandPolicy":
        if not isinstance(data, dict) or set(data) != {"version", "commands"}:
            raise ConfigError("policy must be an object with exactly 'version' and 'commands'")
        if data["version"] != 1:
            raise ConfigError("unsupported policy version")
        if not isinstance(data["commands"], dict) or len(data["commands"]) > 64:
            raise ConfigError("'commands' must be an object with at most 64 entries")
        commands: dict[str, CommandSpec] = {}
        for cid, entry in data["commands"].items():
            if not isinstance(cid, str) or not COMMAND_ID_RE.match(cid):
                raise ConfigError(f"invalid command id {cid!r}")
            if not isinstance(entry, dict) or set(entry) - _COMMAND_KEYS or "executable" not in entry:
                raise ConfigError(f"{cid}: invalid command entry")
            st = check_executable(entry["executable"], workspace, trust)
            access = entry.get("access")
            if access not in ACCESS_LEVELS:
                raise ConfigError(f"{cid}: 'access' must be one of {ACCESS_LEVELS}")
            audit_args = entry.get("audit_args", "redact")
            if audit_args not in ("record", "redact"):
                raise ConfigError(f"{cid}: 'audit_args' must be 'record' or 'redact'")
            pin = entry.get("sha256")
            if pin is not None and (not isinstance(pin, str) or not SHA256_RE.match(pin)):
                raise ConfigError(f"{cid}: 'sha256' must be 64 lowercase hex characters")
            if pin is None and trust == "strict":
                raise ConfigError(f"{cid}: a 'sha256' pin is required (executable_trust: strict)")
            if pin is not None and file_sha256(entry["executable"]) != pin:
                raise ConfigError(f"{cid}: executable content does not match its sha256 pin")
            fixed = entry.get("fixed_args", [])
            if (not isinstance(fixed, list) or len(fixed) > 16
                    or not all(isinstance(a, str) and len(a) <= 256 and "\x00" not in a for a in fixed)):
                raise ConfigError(f"{cid}: fixed_args must be a list of at most 16 short strings")
            timeout = entry.get("timeout_s")
            if timeout is not None and (isinstance(timeout, bool) or not isinstance(timeout, int)
                                        or not 1 <= timeout <= max_timeout_s):
                raise ConfigError(f"{cid}: timeout_s must be 1..{max_timeout_s}")
            desc = entry.get("description", "")
            if not isinstance(desc, str) or len(desc) > 200:
                raise ConfigError(f"{cid}: description must be a string of at most 200 characters")
            args = _parse_args(cid, entry.get("args"))
            if args.kind == "workspace_path" and args.max_count and access == "none":
                raise ConfigError(f"{cid}: commands taking workspace paths must declare workspace access")
            commands[cid] = CommandSpec(cid, entry["executable"], desc, tuple(fixed), args, timeout,
                                        access, audit_args == "record", pin, fingerprint(st))
        return cls(commands, digest)

    def ids(self) -> list[str]:
        return sorted(self._commands)

    def get(self, cid: str) -> CommandSpec:
        spec = self._commands.get(cid)
        if spec is None:
            raise GatewayError("policy_denied", "command is not in the approved command policy")
        return spec

    def describe(self) -> list[dict[str, Any]]:
        return [
            {"command": s.id, "description": s.description, "access": s.access,
             "args": s.args.describe(), "timeout_s": s.timeout_s, "pinned": s.sha256 is not None}
            for s in (self._commands[k] for k in self.ids())
        ]

    @staticmethod
    def verify_unchanged(spec: CommandSpec) -> None:
        """Deny execution if the executable changed since the policy was loaded."""
        try:
            st = os.stat(spec.executable, follow_symlinks=False)
        except OSError:
            raise GatewayError("policy_denied", "approved executable is missing") from None
        if fingerprint(st) != spec.fingerprint:
            raise GatewayError("policy_denied", "approved executable changed since the policy was loaded")

    def build_argv(self, spec: CommandSpec, args: list[str], workspace: Workspace) -> list[str]:
        a = spec.args
        if not a.min_count <= len(args) <= a.max_count:
            raise GatewayError("policy_denied",
                               f"'{spec.id}' accepts between {a.min_count} and {a.max_count} arguments")
        out = [spec.executable, *spec.fixed_args]
        for i, value in enumerate(args):
            if "\x00" in value:
                raise GatewayError("policy_denied", f"argument {i} contains a NUL character")
            if a.kind == "text":
                if len(value) > a.max_length:
                    raise GatewayError("policy_denied", f"argument {i} exceeds {a.max_length} characters")
                if value.startswith("-"):
                    raise GatewayError("policy_denied", f"argument {i} must not begin with '-'")
                if not re.fullmatch(a.pattern or "", value):
                    raise GatewayError("policy_denied", f"argument {i} does not match the approved pattern")
                out.append(value)
            else:
                out.append(workspace.check_exec_path(value))
        return out
