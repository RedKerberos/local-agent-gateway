"""Worker isolation back ends.

``none``  — development mode. Applies only the in-process controls (sanitised
            environment, no shell, rlimits, no_new_privs, process-group kill).
            It is NOT operating-system isolation: the worker runs as the same
            account as the gateway, with the same filesystem and network view.

``bwrap`` — wraps every command in bubblewrap with all namespaces unshared
            (network, PID, IPC, UTS, user, cgroup), a read-only ``/usr``, a
            private ``/tmp``, only the workspace bind-mounted read-write at
            ``/workspace`` and no view of the gateway's files, audit log,
            home directory or ``/proc`` entries. Requires unprivileged user
            namespaces. Availability is probed at startup; if the probe fails
            the gateway refuses all command execution (fail closed).
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from .errors import GatewayError

BWRAP = "/usr/bin/bwrap"
SAFE_PATH = "/usr/bin:/bin"


def base_env(home: str) -> dict[str, str]:
    """A fresh environment. Nothing is inherited from the gateway process."""
    return {"PATH": SAFE_PATH, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC", "HOME": home}


class NoIsolation:
    mode = "none"
    os_isolated = False

    def __init__(self, workspace: Path) -> None:
        self.workspace = workspace
        self.available, self.reason = True, "development mode: in-process controls only"

    def wrap(self, argv: list[str]) -> tuple[list[str], str, dict[str, str]]:
        return argv, str(self.workspace), base_env(str(self.workspace))


class BwrapIsolation:
    mode = "bwrap"
    os_isolated = True
    MOUNT_ROOT = "/workspace"

    def __init__(self, workspace: Path, probe_timeout_s: float = 5.0) -> None:
        self.workspace = workspace
        self.available, self.reason = self._probe(probe_timeout_s)

    def _prefix(self) -> list[str]:
        return [
            BWRAP,
            "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
            "--clearenv",
            "--ro-bind", "/usr", "/usr",
            "--symlink", "usr/bin", "/bin",
            "--symlink", "usr/sbin", "/sbin",
            "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib64", "/lib64",
            "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
            "--proc", "/proc",
            "--dev", "/dev",
            "--tmpfs", "/tmp",
            "--bind", str(self.workspace), self.MOUNT_ROOT,
            "--chdir", self.MOUNT_ROOT,
        ]

    def _probe(self, timeout_s: float) -> tuple[bool, str]:
        try:
            proc = subprocess.run(
                [*self._prefix(), "--", "/usr/bin/true"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                env=base_env("/"), timeout=timeout_s, check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"bubblewrap probe failed to run ({type(exc).__name__})"
        if proc.returncode != 0:
            return False, "bubblewrap probe failed (namespaces unavailable or bwrap missing)"
        return True, "bubblewrap namespaces available"

    def wrap(self, argv: list[str]) -> tuple[list[str], str, dict[str, str]]:
        if not self.available:
            raise GatewayError("isolation_unavailable", f"required isolation is unavailable: {self.reason}")
        if not argv[0].startswith("/usr/"):
            raise GatewayError("isolation_unavailable", "executable is not visible inside the isolation root")
        env = base_env(self.MOUNT_ROOT)
        setenv: list[str] = []
        for key, value in env.items():
            setenv += ["--setenv", key, value]
        return [*self._prefix(), *setenv, "--", *argv], "/", env


def make_isolation(mode: str, workspace: Path):
    if mode == "none":
        return NoIsolation(workspace)
    if mode == "bwrap":
        return BwrapIsolation(workspace)
    raise ValueError(f"unknown isolation mode {mode!r}")
