"""Session lifecycle.

One gateway process serves exactly one session. The session has a fixed
time-to-live set by the administrator; it ends on expiry, explicit
termination by the client, or gateway shutdown. Ending a session kills every
worker it started, and every later request except ``session_status`` is
refused. A session cannot be renewed or extended: a new session requires a
new gateway process, started by the launcher (in deployment, systemd).
"""

from __future__ import annotations

import secrets
import threading
import time
from typing import Callable

from .audit import utc_now
from .errors import GatewayError


class SessionManager:
    def __init__(self, ttl_s: int, on_end: Callable[[str, str], None]) -> None:
        self.id = secrets.token_hex(8)
        self.created_at = utc_now()
        self.ttl_s = ttl_s
        self._expires_mono = time.monotonic() + ttl_s
        self._state = "active"
        self._end_reason: str | None = None
        self._ended_at: str | None = None
        self._on_end = on_end
        self._lock = threading.Lock()
        self._ended = threading.Event()  # set once on_end (worker cleanup, audit) has finished
        self._timer = threading.Timer(ttl_s, self.end, args=("expired",))
        self._timer.daemon = True
        self._timer.start()

    @property
    def state(self) -> str:
        return self._state

    def remaining_s(self) -> float:
        return max(0.0, round(self._expires_mono - time.monotonic(), 3))

    def require_active(self) -> None:
        if self._state == "active" and time.monotonic() >= self._expires_mono:
            self.end("expired")  # do not rely solely on the timer thread
        if self._state != "active":
            raise GatewayError("session_inactive", f"session is {self._state} ({self._end_reason})")

    def end(self, reason: str) -> bool:
        with self._lock:
            if self._state != "active":
                return False
            self._state = "expired" if reason == "expired" else "terminated"
            self._end_reason = reason
            self._ended_at = utc_now()
            self._timer.cancel()
        try:
            self._on_end(self.id, reason)
        finally:
            self._ended.set()
        return True

    def wait_ended(self, timeout_s: float) -> bool:
        """Wait until an in-progress end (possibly on the timer thread) has completed."""
        return self._ended.wait(timeout_s)

    def status(self) -> dict:
        return {
            "session_id": self.id, "state": self._state, "created_at": self.created_at,
            "ttl_s": self.ttl_s, "remaining_s": self.remaining_s() if self._state == "active" else 0,
            "end_reason": self._end_reason, "ended_at": self._ended_at,
        }
