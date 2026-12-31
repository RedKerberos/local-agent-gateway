"""Restricted command execution worker.

Each approved command runs as a child process with:

* ``shell=False`` and a policy-built argv (no shell interpretation, no
  client-selected executable);
* a fresh environment built from scratch (nothing inherited, so transport
  credentials in the gateway's environment are not passed on);
* stdin from ``/dev/null``; stdout/stderr captured up to a byte limit, after
  which the process group is killed;
* its own session and process group, killed with SIGKILL on timeout,
  cancellation, output overflow or session termination;
* rlimits (CPU, address space, file size, open files, no core dumps), umask
  027 and ``PR_SET_NO_NEW_PRIVS`` so setuid/setgid/file-capability elevation
  cannot take effect;
* a bounded number of concurrently running jobs (excess requests are refused,
  not queued).

Limitation (development mode): grandchildren that create their own session
escape the process-group kill. Approved commands do not do this; deployment
relies on systemd ``KillMode=control-group`` and bubblewrap
``--die-with-parent`` / PID namespaces for complete cleanup.
"""

from __future__ import annotations

import ctypes
import os
import resource
import secrets
import signal
import subprocess
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable

from .audit import utc_now
from .config import Limits
from .errors import GatewayError
from .workspace import sha256_hex

PR_SET_NO_NEW_PRIVS = 38
_libc = ctypes.CDLL(None, use_errno=True)
_prctl = _libc.prctl
_prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
_prctl.restype = ctypes.c_int

TERMINAL_STATES = frozenset({
    "completed", "timed_out", "cancelled", "output_limit_exceeded", "session_terminated",
})


def _child_setup(limits: Limits) -> Callable[[], None]:
    rl = [
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_CPU, limits.cpu_seconds),
        (resource.RLIMIT_AS, limits.address_space_bytes),
        (resource.RLIMIT_FSIZE, limits.file_size_bytes),
        (resource.RLIMIT_NOFILE, limits.open_files),
    ]

    def setup() -> None:  # runs in the child between fork and exec
        os.umask(0o027)
        for res, value in rl:
            soft, hard = resource.getrlimit(res)
            new = value if hard == resource.RLIM_INFINITY else min(value, hard)
            resource.setrlimit(res, (new, new))
        if _prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS failed")

    return setup


@dataclass
class Job:
    id: str
    session_id: str
    command_id: str
    argv: list[str]
    timeout_s: int
    proc: subprocess.Popen
    started_at: str = field(default_factory=utc_now)
    started_mono: float = field(default_factory=time.monotonic)
    state: str = "running"
    stop_reason: str | None = None
    exit_code: int | None = None
    ended_at: str | None = None
    duration_s: float | None = None
    stdout: bytearray = field(default_factory=bytearray)
    stderr: bytearray = field(default_factory=bytearray)
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    done: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def snapshot(self, include_output: bool = True) -> dict[str, Any]:
        with self.lock:
            d: dict[str, Any] = {
                "job_id": self.id, "command": self.command_id, "state": self.state,
                "exit_code": self.exit_code, "started_at": self.started_at,
                "ended_at": self.ended_at, "duration_s": self.duration_s,
                "timeout_s": self.timeout_s,
                "stdout_bytes": len(self.stdout), "stderr_bytes": len(self.stderr),
                "stdout_truncated": self.stdout_truncated, "stderr_truncated": self.stderr_truncated,
            }
            if include_output:
                d["stdout"] = self.stdout.decode("utf-8", "replace")
                d["stderr"] = self.stderr.decode("utf-8", "replace")
            return d


class Executor:
    def __init__(self, limits: Limits, isolation, audit) -> None:
        self.limits = limits
        self.isolation = isolation
        self.audit = audit
        self._slots = threading.BoundedSemaphore(limits.max_concurrent_jobs)
        self._jobs: OrderedDict[str, Job] = OrderedDict()
        self._lock = threading.Lock()
        self._closed = False
        self._setup = _child_setup(limits)

    # -- lifecycle ------------------------------------------------------------
    def start(self, session_id: str, command_id: str, argv: list[str], timeout_s: int) -> Job:
        with self._lock:
            if self._closed:
                raise GatewayError("session_inactive", "executor is shut down")
        full_argv, cwd, env = self.isolation.wrap(argv)  # may raise isolation_unavailable
        if not self._slots.acquire(blocking=False):
            raise GatewayError("concurrency_limit",
                               f"at most {self.limits.max_concurrent_jobs} commands may run concurrently")
        try:
            proc = subprocess.Popen(
                full_argv, shell=False, cwd=cwd, env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                close_fds=True, start_new_session=True, preexec_fn=self._setup,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            self._slots.release()
            raise GatewayError("execution_failed", f"command could not be started ({type(exc).__name__})") from None
        job = Job(secrets.token_hex(8), session_id, command_id, argv, timeout_s, proc)
        with self._lock:
            self._jobs[job.id] = job
            self._prune_locked()
        threading.Thread(target=self._supervise, args=(job,), name=f"job-{job.id}", daemon=True).start()
        return job

    def _prune_locked(self) -> None:
        excess = len(self._jobs) - self.limits.max_retained_jobs
        for jid in [j for j, job in self._jobs.items() if job.done.is_set()][:max(excess, 0)]:
            del self._jobs[jid]

    def _pump(self, job: Job, stream, name: str) -> None:
        cap = self.limits.max_output_bytes
        buf: bytearray = getattr(job, name)
        fd = stream.fileno()
        try:
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                overflow = False
                with job.lock:
                    room = cap - len(buf)
                    if len(chunk) > room:
                        if room > 0:
                            buf += chunk[:room]
                        setattr(job, f"{name}_truncated", True)
                        overflow = True
                    else:
                        buf += chunk
                if overflow:
                    self._kill(job, "output_limit_exceeded")
        except OSError:
            pass
        finally:
            stream.close()

    def _supervise(self, job: Job) -> None:
        pumps = [threading.Thread(target=self._pump, args=(job, job.proc.stdout, "stdout"), daemon=True),
                 threading.Thread(target=self._pump, args=(job, job.proc.stderr, "stderr"), daemon=True)]
        for t in pumps:
            t.start()
        try:
            job.proc.wait(timeout=job.timeout_s)
        except subprocess.TimeoutExpired:
            self._kill(job, "timed_out")
            job.proc.wait()
        for t in pumps:
            t.join(timeout=5)
        with job.lock:
            job.exit_code = job.proc.returncode
            job.state = job.stop_reason or "completed"
            job.ended_at = utc_now()
            job.duration_s = round(time.monotonic() - job.started_mono, 3)
        self._slots.release()
        try:
            self.audit.record(
                "command_finished", session=job.session_id, job_id=job.id, command=job.command_id,
                state=job.state, exit_code=job.exit_code, duration_s=job.duration_s,
                stdout_bytes=len(job.stdout), stdout_sha256=sha256_hex(bytes(job.stdout)),
                stderr_bytes=len(job.stderr), stderr_sha256=sha256_hex(bytes(job.stderr)),
                truncated=job.stdout_truncated or job.stderr_truncated,
            )
        except GatewayError:
            pass  # recorded failure surfaces on the next audited request
        finally:
            job.done.set()

    def _kill(self, job: Job, reason: str) -> bool:
        """Stop a running job by killing its whole process group. First reason wins."""
        with job.lock:
            if job.done.is_set() or job.stop_reason is not None:
                return False
            job.stop_reason = reason
        # The child is not reaped until the supervisor's wait() returns, so its
        # PID (= process-group ID) cannot have been reused yet.
        if job.proc.returncode is None:
            try:
                os.killpg(job.proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        return True

    # -- client operations --------------------------------------------------
    def get(self, session_id: str, job_id: str) -> Job:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None or job.session_id != session_id:
            raise GatewayError("unknown_job", "no such job in this session")
        return job

    def cancel(self, session_id: str, job_id: str) -> Job:
        job = self.get(session_id, job_id)
        self._kill(job, "cancelled")
        job.done.wait(timeout=5)
        return job

    def running_count(self) -> int:
        with self._lock:
            return sum(1 for j in self._jobs.values() if not j.done.is_set())

    def terminate_session(self, session_id: str, wait_s: float = 5.0) -> int:
        with self._lock:
            jobs = [j for j in self._jobs.values() if j.session_id == session_id and not j.done.is_set()]
        stopped = sum(1 for j in jobs if self._kill(j, "session_terminated"))
        deadline = time.monotonic() + wait_s
        for j in jobs:
            j.done.wait(timeout=max(0.0, deadline - time.monotonic()))
        return stopped

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True
            jobs = [j for j in self._jobs.values() if not j.done.is_set()]
        for j in jobs:
            self._kill(j, "session_terminated")
        for j in jobs:
            j.done.wait(timeout=5)
