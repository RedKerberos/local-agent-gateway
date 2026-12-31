"""Session-level aggregate budgets (GW-008).

Per-request limits bound a single action; these bound the whole session:

* requests admitted;
* commands started;
* command execution time: each start reserves its full timeout, and the
  unused part is refunded when the job ends, so the budget can never be
  overrun by concurrent jobs;
* bytes written through ``file_write``;
* command output bytes captured;
* total workspace size and entry count (checked before every write by a
  bounded walk; the walk failing or exceeding its bound denies the write).

Exhausting a budget refuses further actions of that kind for the rest of the
session (``budget_exhausted``). Application budgets do not replace external
limits: deployment must also apply a filesystem quota or size-limited mount
for the workspace and systemd ``MemoryMax``/``TasksMax``/``CPUQuota``.
"""

from __future__ import annotations

import threading

from .config import Limits
from .errors import GatewayError


class SessionBudget:
    def __init__(self, limits: Limits) -> None:
        self.limits = limits
        self._lock = threading.Lock()
        self.requests = 0
        self.commands = 0
        self.command_seconds_reserved = 0.0
        self.bytes_written = 0
        self.output_bytes = 0

    @staticmethod
    def _exhausted(what: str) -> GatewayError:
        return GatewayError("budget_exhausted", f"session {what} budget exhausted")

    def charge_request(self) -> None:
        with self._lock:
            if self.requests >= self.limits.max_session_requests:
                raise self._exhausted("request")
            self.requests += 1

    def reserve_command(self, timeout_s: int) -> None:
        lim = self.limits
        with self._lock:
            if self.commands >= lim.max_session_commands:
                raise self._exhausted("command")
            if self.command_seconds_reserved + timeout_s > lim.max_session_command_seconds:
                raise self._exhausted("execution-time")
            if self.output_bytes >= lim.max_session_output_bytes:
                raise self._exhausted("output")
            self.commands += 1
            self.command_seconds_reserved += timeout_s

    def settle_command(self, reserved_s: int, used_s: float, output_bytes: int) -> None:
        with self._lock:
            self.command_seconds_reserved -= max(0.0, reserved_s - min(used_s, reserved_s))
            self.output_bytes += output_bytes

    def release_command(self, reserved_s: int) -> None:
        """Undo a reservation for a command that never started."""
        with self._lock:
            self.commands -= 1
            self.command_seconds_reserved -= reserved_s

    def check_write(self, nbytes: int, workspace_bytes: int) -> None:
        lim = self.limits
        with self._lock:
            if self.bytes_written + nbytes > lim.max_session_write_bytes:
                raise self._exhausted("write")
        if workspace_bytes + nbytes > lim.max_workspace_bytes:
            raise GatewayError("budget_exhausted", "workspace size limit reached")

    def charge_write(self, nbytes: int) -> None:
        with self._lock:
            self.bytes_written += nbytes

    def snapshot(self) -> dict:
        lim = self.limits
        with self._lock:
            return {
                "requests": [self.requests, lim.max_session_requests],
                "commands": [self.commands, lim.max_session_commands],
                "command_seconds_reserved": [round(self.command_seconds_reserved, 3), lim.max_session_command_seconds],
                "bytes_written": [self.bytes_written, lim.max_session_write_bytes],
                "output_bytes": [self.output_bytes, lim.max_session_output_bytes],
            }
