"""Session lifecycle and operation admission (GW-001, GW-002).

One gateway process serves exactly one session. The session ends on expiry
(monotonic TTL or the grant's absolute ``not_after``), explicit client
termination, owner revocation of the grant, a latched security fault, or
gateway shutdown. A session cannot be renewed or extended.

Admission is linearised with revocation by a single lock:

* every side-effecting step (process creation *and* job registration, file
  writes, reads whose result is about to be released) runs inside
  :meth:`admit`, which holds the lock and re-checks the session state, the
  expiry and the external authority check;
* :meth:`end` takes the same lock to flip the state. It therefore waits for
  any in-flight admitted step to finish (and its job to be registered), and
  no step can be admitted after the flip;
* worker cleanup (``on_end``) runs after the flip, outside the lock, and sees
  every job that was ever admitted.

So a request that was validated before termination but reaches admission
afterwards is refused, and a job whose start straddles termination is
registered first and then killed. Admitted steps are short and bounded (one
``fork/exec`` or one bounded write); waiting for command completion happens
outside admission.
"""

from __future__ import annotations

import secrets
import threading
import time
from contextlib import contextmanager
from typing import Callable, Iterator

from .audit import utc_now
from .errors import GatewayError

AuthorityCheck = Callable[[], "str | None"]


class SessionManager:
    def __init__(self, ttl_s: float, on_end: Callable[[str, str], None],
                 deadline_wall: float | None = None, authority_check: AuthorityCheck | None = None) -> None:
        self.id = secrets.token_hex(8)
        self.created_at = utc_now()
        if deadline_wall is not None:
            ttl_s = min(ttl_s, max(0.0, deadline_wall - time.time()))
        self.ttl_s = ttl_s
        self._expires_mono = time.monotonic() + ttl_s
        self._deadline_wall = deadline_wall
        self._authority_check = authority_check
        self._state = "active"
        self._end_reason: str | None = None
        self._ended_at: str | None = None
        self._on_end = on_end
        self._lock = threading.Lock()
        self._ended = threading.Event()  # set once on_end (worker cleanup, audit) has finished
        self._timer = threading.Timer(max(ttl_s, 0.0), self.end, args=("expired",))
        self._timer.daemon = True
        self._timer.start()

    @property
    def state(self) -> str:
        return self._state

    def remaining_s(self) -> float:
        return max(0.0, round(self._expires_mono - time.monotonic(), 3))

    def _revocation_reason_locked(self) -> str | None:
        if time.monotonic() >= self._expires_mono:
            return "expired"
        if self._deadline_wall is not None and time.time() >= self._deadline_wall:
            return "expired"
        if self._authority_check is not None:
            return self._authority_check()
        return None

    def _flip_locked(self, reason: str) -> None:
        self._state = "expired" if reason == "expired" else "terminated"
        self._end_reason = reason
        self._ended_at = utc_now()
        self._timer.cancel()

    def _run_on_end(self, reason: str) -> None:
        try:
            self._on_end(self.id, reason)
        finally:
            self._ended.set()

    @contextmanager
    def admit(self) -> Iterator[None]:
        """Hold the admission lock while performing one bounded side-effecting step."""
        ended_now: str | None = None
        self._lock.acquire()
        try:
            if self._state == "active":
                reason = self._revocation_reason_locked()
                if reason:
                    self._flip_locked(reason)
                    ended_now = reason
            if self._state != "active":
                raise GatewayError("session_inactive", f"session is {self._state} ({self._end_reason})")
            yield
        finally:
            self._lock.release()
            if ended_now:
                self._run_on_end(ended_now)

    def require_active(self) -> None:
        with self.admit():
            pass

    def end(self, reason: str) -> bool:
        with self._lock:
            if self._state != "active":
                return False
            self._flip_locked(reason)
        self._run_on_end(reason)
        return True

    def wait_ended(self, timeout_s: float) -> bool:
        """Wait until an in-progress end (possibly on another thread) has completed."""
        return self._ended.wait(timeout_s)

    def status(self) -> dict:
        return {
            "session_id": self.id, "state": self._state, "created_at": self.created_at,
            "ttl_s": round(self.ttl_s, 3), "remaining_s": self.remaining_s() if self._state == "active" else 0,
            "end_reason": self._end_reason, "ended_at": self._ended_at,
        }
