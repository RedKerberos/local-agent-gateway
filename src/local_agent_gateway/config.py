"""Gateway configuration.

Configuration is loaded once at startup from an administrator-controlled JSON
file. It is never reloaded, and neither it nor the command policy or audit log
may live inside the agent-writable workspace.
"""

from __future__ import annotations

import dataclasses
import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import ConfigError

ISOLATION_MODES = ("none", "bwrap")


@dataclass(frozen=True)
class Limits:
    max_path_length: int = 1024
    max_read_bytes: int = 256 * 1024
    max_write_bytes: int = 256 * 1024
    max_list_entries: int = 500
    max_output_bytes: int = 64 * 1024  # per stream (stdout, stderr)
    default_timeout_s: int = 10
    max_timeout_s: int = 60
    max_wait_s: int = 30
    max_concurrent_jobs: int = 2
    max_retained_jobs: int = 32
    session_ttl_s: int = 3600
    # Per-process resource limits applied to every worker (setrlimit).
    cpu_seconds: int = 60
    address_space_bytes: int = 1024 * 1024 * 1024
    file_size_bytes: int = 64 * 1024 * 1024
    open_files: int = 64

    def validate(self) -> None:
        for f in dataclasses.fields(self):
            value = getattr(self, f.name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ConfigError(f"limits.{f.name} must be a positive integer")
        if self.default_timeout_s > self.max_timeout_s:
            raise ConfigError("limits.default_timeout_s exceeds limits.max_timeout_s")
        if self.max_retained_jobs < self.max_concurrent_jobs:
            raise ConfigError("limits.max_retained_jobs must be >= limits.max_concurrent_jobs")
        if self.max_path_length > 4096:
            raise ConfigError("limits.max_path_length must be <= 4096")


def _real(p: Path) -> Path:
    return Path(os.path.realpath(p))


def is_within(path: Path, root: Path) -> bool:
    """True if ``path`` (resolved) is ``root`` or inside it."""
    return _real(path).is_relative_to(_real(root))


@dataclass(frozen=True)
class GatewayConfig:
    workspace: Path
    policy_path: Path
    audit_path: Path
    isolation: str = "none"
    audit_fsync: bool = True
    audit_mirror_stderr: bool = False
    limits: Limits = field(default_factory=Limits)

    _KEYS = ("workspace", "policy_path", "audit_path", "isolation",
             "audit_fsync", "audit_mirror_stderr", "limits")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "GatewayConfig":
        if not isinstance(data, dict):
            raise ConfigError("configuration must be a JSON object")
        unknown = sorted(set(data) - set(cls._KEYS))
        if unknown:
            raise ConfigError(f"unknown configuration key(s): {unknown}")
        for key in ("workspace", "policy_path", "audit_path"):
            if not isinstance(data.get(key), str):
                raise ConfigError(f"'{key}' must be a string path")
        limits_data = data.get("limits", {})
        if not isinstance(limits_data, dict):
            raise ConfigError("'limits' must be an object")
        known = {f.name for f in dataclasses.fields(Limits)}
        bad = sorted(set(limits_data) - known)
        if bad:
            raise ConfigError(f"unknown limit(s): {bad}")
        for key in ("audit_fsync", "audit_mirror_stderr"):
            if key in data and not isinstance(data[key], bool):
                raise ConfigError(f"'{key}' must be a boolean")
        cfg = cls(
            workspace=Path(data["workspace"]),
            policy_path=Path(data["policy_path"]),
            audit_path=Path(data["audit_path"]),
            isolation=data.get("isolation", "none"),
            audit_fsync=data.get("audit_fsync", True),
            audit_mirror_stderr=data.get("audit_mirror_stderr", False),
            limits=Limits(**limits_data),
        )
        cfg.validate()
        return cfg

    @classmethod
    def from_file(cls, path: Path) -> "GatewayConfig":
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigError(f"cannot load configuration: {type(exc).__name__}") from exc
        return cls.from_dict(data)

    def validate(self) -> None:
        self.limits.validate()
        if self.isolation not in ISOLATION_MODES:
            raise ConfigError(f"isolation must be one of {ISOLATION_MODES}")
        for name in ("workspace", "policy_path", "audit_path"):
            p: Path = getattr(self, name)
            if not p.is_absolute() or os.path.normpath(p) != str(p):
                raise ConfigError(f"'{name}' must be an absolute, normalised path")
        try:
            st = os.lstat(self.workspace)
        except OSError as exc:
            raise ConfigError("workspace does not exist") from exc
        if not stat.S_ISDIR(st.st_mode):
            raise ConfigError("workspace must be a real directory (not a symbolic link)")
        if _real(self.workspace) != self.workspace:
            raise ConfigError("workspace path must not traverse symbolic links")
        if self.workspace == Path("/"):
            raise ConfigError("workspace must not be the filesystem root")
        # Control files must be unreachable through workspace file tools.
        for name in ("policy_path", "audit_path"):
            if is_within(getattr(self, name), self.workspace):
                raise ConfigError(f"'{name}' must be outside the workspace")
        if is_within(self.workspace, self.audit_path.parent):
            raise ConfigError("workspace must not be inside the audit directory")
