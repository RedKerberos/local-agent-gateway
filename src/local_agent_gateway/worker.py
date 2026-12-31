"""Restricted command execution worker.

Process creation (GW-004). Workers are started with ``subprocess.Popen``
and **no** ``preexec_fn``: CPython then uses its C-level fork/exec path,
which runs no Python code in the child and is safe in a multi-threaded
process. ``start_new_session`` and ``umask`` are also applied in that C path.
Privilege and resource restrictions are applied by two standard util-linux
programs through ``execve``, before the approved command runs:

    setpriv --no-new-privs --inh-caps=-all --ambient-caps=-all --
      prlimit --core=0 --cpu=N --as=N --fsize=N --nofile=N --
        [bwrap ... --]  <approved executable> <validated args>

The launcher programs are trusted system binaries (no custom privileged
executable). At startup they are checked like approved executables, and a
probe confirms that the chain sets no_new_privs and clears inheritable and
ambient capabilities. If the probe fails, command execution is refused.

Each job also gets: ``shell=False`` and a policy-built argv; a fresh
environment (nothing inherited); stdin from ``/dev/null``; captured
stdout/stderr up to a byte cap, beyond which the job is killed; its own
session and process group; a timeout; and a bounded number of concurrent
jobs (excess requests are refused, not queued).

Termination (GW-005) distinguishes *requested* from *verified*:

* termination is requested by SIGKILL to the job's process group (timeout,
  cancellation, output overflow, session end);
* after the leader exits, for *every* job, remaining group members are
  killed and the group is polled until the kernel reports it empty
  (``ESRCH``), and the output pipes must reach EOF (no descendant still
  holds them). Only then is containment ``verified``.
* if verification does not succeed within ``containment_timeout_s``, the
  job is marked ``unverified`` and the gateway latches a security fault.

Process-group termination cannot contain a descendant that leaves the group
with ``setsid()`` and closes its inherited pipes. Complete descendant
containment needs the kernel's cgroup boundary (systemd
``KillMode=control-group``, a per-session unit) and/or a bubblewrap PID
namespace with ``--die-with-parent``. See docs/architecture.md.
"""

from __future__ import annotations

import os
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
from .errors import ConfigError, GatewayError
from .isolation import base_env
from .workspace import sha256_hex

SETPRIV = "/usr/bin/setpriv"
PRLIMIT = "/usr/bin/prlimit"
UMASK = 0o027


def launcher_prefix(limits: Limits) -> list[str]:
    return [
        SETPRIV, "--no-new-privs", "--inh-caps=-all", "--ambient-caps=-all", "--",
        PRLIMIT, "--core=0", f"--cpu={limits.cpu_seconds}", f"--as={limits.address_space_bytes}",
        f"--fsize={limits.file_size_bytes}", f"--nofile={limits.open_files}", "--",
    ]


def probe_launcher(limits: Limits, trust: str) -> tuple[bool, str]:
    """Check the launcher binaries and confirm the chain applies its restrictions."""
    from .policy import _check_trusted_location  # local import: policy imports workspace only
    import stat as _stat
    try:
        for exe in (SETPRIV, PRLIMIT):
            st = os.stat(exe)
            if not _stat.S_ISREG(st.st_mode) or st.st_mode & (_stat.S_ISUID | _stat.S_ISGID):
                return False, f"launcher '{exe}' is not a plain regular file"
            if os.path.realpath(exe) != exe:
                return False, f"launcher '{exe}' is a symbolic link"
            _check_trusted_location(exe, trust)
    except (OSError, ConfigError) as exc:
        return False, f"launcher check failed: {exc}"
    try:
        proc = subprocess.run(
            [*launcher_prefix(limits), "/usr/bin/grep", "-E", "^(NoNewPrivs|CapInh|CapAmb):", "/proc/self/status"],
            stdin=subprocess.DEVNULL, capture_output=True, env=base_env("/"), timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"launcher probe failed to run ({type(exc).__name__})"
    fields = dict(line.split(":", 1) for line in proc.stdout.decode("ascii", "replace").splitlines() if ":" in line)
    fields = {k: v.strip() for k, v in fields.items()}
    if proc.returncode != 0 or fields.get("NoNewPrivs") != "1" or int(fields.get("CapInh", "1"), 16) \
            or int(fields.get("CapAmb", "1"), 16):
        return False, "launcher probe did not confirm no_new_privs and cleared capabilities"
    return True, "setpriv/prlimit launcher verified"


TERMINAL_STATES = frozenset({
    "completed", "timed_out", "cancelled", "output_limit_exceeded", "session_terminated",
})


@dataclass
class Job:
    id: str
    session_id: str
    command_id: str
    argv: list[str]
    timeout_s: int
    proc: subprocess.Popen
    reserved_s: int = 0
    started_at: str = field(default_factory=utc_now)
    started_mono: float = field(default_factory=time.monotonic)
    state: str = "running"
    stop_reason: str | None = None
    termination_requested_at: str | None = None
    containment: str = "pending"  # pending | verified | unverified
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
                "termination": {
                    "requested": self.stop_reason is not None, "reason": self.stop_reason,
                    "requested_at": self.termination_requested_at,
                    "containment": self.containment,
                },
                "stdout_bytes": len(self.stdout), "stderr_bytes": len(self.stderr),
                "stdout_truncated": self.stdout_truncated, "stderr_truncated": self.stderr_truncated,
            }
            if include_output:
                d["stdout"] = self.stdout.decode("utf-8", "replace")
                d["stderr"] = self.stderr.decode("utf-8", "replace")
            return d


class Executor:
    def __init__(self, limits: Limits, isolation, audit, *, on_fault: Callable[[str], None] | None = None,
                 budget=None, launcher_ok: bool = True, launcher_reason: str = "") -> None:
        self.limits = limits
        self.isolation = isolation
        self.audit = audit
        self.budget = budget
        self.on_fault = on_fault or (lambda reason: None)
        self.launcher_ok = launcher_ok
        self.launcher_reason = launcher_reason
        self._slots = threading.BoundedSemaphore(limits.max_concurrent_jobs)
        self._jobs: OrderedDict[str, Job] = OrderedDict()
        self._lock = threading.Lock()
        self._closed = False
        self._spawn = self._popen  # seam for deterministic concurrency tests

    # -- lifecycle ------------------------------------------------------------
    def _popen(self, argv: list[str], cwd: str, env: dict[str, str]) -> subprocess.Popen:
        return subprocess.Popen(
            argv, shell=False, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
            start_new_session=True, umask=UMASK,
        )

    def start(self, session_id: str, command_id: str, argv: list[str], timeout_s: int,
              reserved_s: int = 0) -> Job:
        """Start and register a job. Callers must hold the session admission lock."""
        with self._lock:
            if self._closed:
                raise GatewayError("session_inactive", "executor is shut down")
        if not self.launcher_ok:
            raise GatewayError("isolation_unavailable", f"process launcher unavailable: {self.launcher_reason}")
        wrapped, cwd, env = self.isolation.wrap(argv)  # may raise isolation_unavailable
        if not self._slots.acquire(blocking=False):
            raise GatewayError("concurrency_limit",
                               f"at most {self.limits.max_concurrent_jobs} commands may run concurrently")
        try:
            proc = self._spawn([*launcher_prefix(self.limits), *wrapped], cwd, env)
        except (OSError, subprocess.SubprocessError) as exc:
            self._slots.release()
            raise GatewayError("execution_failed", f"command could not be started ({type(exc).__name__})") from None
        except BaseException:
            self._slots.release()
            raise
        job = Job(secrets.token_hex(8), session_id, command_id, argv, timeout_s, proc, reserved_s)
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

    def _contain(self, job: Job) -> bool:
        """Kill any remaining members of the job's process group; True once it is empty.

        The leader has been reaped, but Linux does not reuse a PID while it is
        still the ID of a non-empty process group, so signalling the group is
        safe until the kernel reports ESRCH. After that we stop immediately.
        """
        pgid = job.proc.pid
        deadline = time.monotonic() + self.limits.containment_timeout_s
        while True:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                return True
            except PermissionError:
                return False
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.02)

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
        group_empty = self._contain(job)
        deadline = time.monotonic() + self.limits.containment_timeout_s
        for t in pumps:
            t.join(timeout=max(0.0, deadline - time.monotonic()))
        streams_closed = not any(t.is_alive() for t in pumps)
        verified = group_empty and streams_closed
        with job.lock:
            job.exit_code = job.proc.returncode
            job.state = job.stop_reason or "completed"
            job.containment = "verified" if verified else "unverified"
            job.ended_at = utc_now()
            job.duration_s = round(time.monotonic() - job.started_mono, 3)
        self._slots.release()
        if self.budget is not None:
            self.budget.settle_command(job.reserved_s, job.duration_s, len(job.stdout) + len(job.stderr))
        audit_failed = False
        try:
            self.audit.record(
                "command_finished", session=job.session_id, job_id=job.id, command=job.command_id,
                state=job.state, exit_code=job.exit_code, duration_s=job.duration_s,
                containment=job.containment, group_empty=group_empty, streams_closed=streams_closed,
                stdout_bytes=len(job.stdout), stdout_sha256=sha256_hex(bytes(job.stdout)),
                stderr_bytes=len(job.stderr), stderr_sha256=sha256_hex(bytes(job.stderr)),
                truncated=job.stdout_truncated or job.stderr_truncated,
            )
        except GatewayError:
            audit_failed = True
        finally:
            job.done.set()
        # Faults are raised after done is set, so an emergency stop never waits on this job.
        if audit_failed:
            self.on_fault("audit write failed for worker completion")
        if not verified:
            self.on_fault(f"worker containment unverified (job {job.id})")

    def _kill(self, job: Job, reason: str) -> bool:
        """Request termination by killing the job's process group. First reason wins."""
        with job.lock:
            if job.done.is_set() or job.stop_reason is not None:
                return False
            job.stop_reason = reason
            job.termination_requested_at = utc_now()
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
        job.done.wait(timeout=self.limits.containment_timeout_s * 2 + 2)
        return job

    def running_count(self) -> int:
        with self._lock:
            return sum(1 for j in self._jobs.values() if not j.done.is_set())

    def terminate_session(self, session_id: str) -> dict[str, int]:
        """Kill all of a session's running jobs; report requested vs verified terminations."""
        with self._lock:
            jobs = [j for j in self._jobs.values() if j.session_id == session_id and not j.done.is_set()]
        requested = sum(1 for j in jobs if self._kill(j, "session_terminated"))
        deadline = time.monotonic() + self.limits.containment_timeout_s * 2 + 2
        for j in jobs:
            j.done.wait(timeout=max(0.0, deadline - time.monotonic()))
        verified = sum(1 for j in jobs if j.done.is_set() and j.containment == "verified")
        return {"requested": requested, "running": len(jobs), "verified": verified}

    def shutdown(self) -> dict[str, int]:
        with self._lock:
            self._closed = True
            sessions = {j.session_id for j in self._jobs.values() if not j.done.is_set()}
        totals = {"requested": 0, "running": 0, "verified": 0}
        for sid in sessions:
            for k, v in self.terminate_session(sid).items():
                totals[k] += v
        return totals
