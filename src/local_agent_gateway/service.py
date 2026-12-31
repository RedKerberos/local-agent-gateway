"""Gateway service: tool definitions, request validation, policy and audit.

This layer is transport-independent. The MCP adapter, the CLI and the tests
all call :meth:`Gateway.call`.

Startup (refuses to start on any failure):

1. validate configuration; refuse privileged identity or capabilities (GW-010);
2. load the command policy under the configured executable trust (GW-007);
3. open the audit log: exclusive lock, chain and anchor verification (GW-006);
4. load the owner's authority grant; refuse if it is outside its window,
   bound to another policy/workspace, or already used up (GW-002);
5. probe the process launcher and the isolation back end (GW-004);
6. open one session, bounded by both the TTL and the grant's ``not_after``.

Per request:

1. refuse everything if a security fault is latched (GW-003);
2. reject unknown tools; validate arguments; check grant scopes;
3. charge the session request budget (GW-008);
4. write a ``tool_request`` audit record — on failure, latch a fault;
5. run the handler; side effects happen inside session admission (GW-001);
6. screen returned content (GW-009); write a ``tool_result`` record.

Every response is a structured envelope::

    {"ok": true,  "tool": ..., "request_id": ..., "result": {...}}
    {"ok": false, "tool": ..., "request_id": ..., "error": {"code": ..., "message": ...}}
"""

from __future__ import annotations

import secrets
import sys
import threading
from dataclasses import dataclass
from typing import Any, Callable

from .audit import AuditLog
from .authority import grant_still_valid, load_grant
from .budget import SessionBudget
from .config import GatewayConfig
from .errors import AuditError, ConfigError, GatewayError
from .identity import check_unprivileged, read_credentials
from .isolation import make_isolation
from .policy import CommandPolicy
from .schema import validate
from .sensitive import PatternScreen, args_for_audit, path_for_audit
from .session import SessionManager
from .worker import Executor, probe_launcher
from .workspace import Workspace, sha256_hex

PATH_PATTERN = r"^[^\x00-\x1f\x7f]*$"
JOB_ID_SCHEMA = {"type": "string", "pattern": r"^[0-9a-f]{16}$", "minLength": 16, "maxLength": 16,
                 "description": "Job ID returned by command_execute."}


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    schema: dict[str, Any]
    handler: Callable[[dict[str, Any]], dict[str, Any]]
    scopes: frozenset[str] = frozenset()
    requires_active: bool = True


def _obj(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {"type": "object", "properties": properties, "required": required or [],
            "additionalProperties": False}


class Gateway:
    def __init__(self, config: GatewayConfig, *, isolation=None, credential_reader=read_credentials) -> None:
        config.validate()
        self.config = config
        lim = self.limits = config.limits
        self.credentials = credential_reader()
        check_unprivileged(self.credentials, config.expected_user)  # GW-010: before anything else

        self.workspace = Workspace(config.workspace, lim.max_path_length)
        self.policy = CommandPolicy.load(config.policy_path, config.workspace, lim.max_timeout_s,
                                         config.executable_trust)
        self.audit = AuditLog(config.audit_path, config.audit_fsync, config.audit_mirror_stderr,
                              config.audit_anchor_path)
        try:
            self.grant = load_grant(config.grant_path, require_root_owned=config.grant_require_root_owned,
                                    policy_sha256=self.policy.digest, workspace=config.workspace)
            if self.audit.grant_uses[self.grant.grant_id] >= self.grant.max_sessions:
                raise ConfigError("authority grant has already been used; the owner must issue a new grant")
        except BaseException:
            self.audit.close()
            raise
        self.isolation = isolation or make_isolation(config.isolation, config.workspace)
        launcher_ok, launcher_reason = probe_launcher(lim, config.executable_trust)
        self.screen = PatternScreen(config.output_screening)
        self.budget = SessionBudget(lim)

        self._fault: str | None = None
        self._fault_lock = threading.Lock()
        self._fault_thread: threading.Thread | None = None
        self._fault_stopped = threading.Event()  # set when the emergency stop has completed
        self._close_lock = threading.Lock()
        self._closed = False
        self._termination: dict[str, int] = {}
        self._test_pause: Callable[[str], None] | None = None  # deterministic-test seam

        self.executor = Executor(lim, self.isolation, self.audit, on_fault=self._latch_fault,
                                 budget=self.budget, launcher_ok=launcher_ok, launcher_reason=launcher_reason)
        self.audit.set_failure_callback(lambda reason: self._latch_fault(f"audit {reason}"))
        self.session = SessionManager(lim.session_ttl_s, self._on_session_end,
                                      deadline_wall=self.grant.not_after.timestamp(),
                                      authority_check=self._authority_check)
        try:
            self.audit.record(
                "session_started", session=self.session.id, grant_id=self.grant.grant_id,
                grant_not_after=self.grant.describe()["not_after"], ttl_s=self.session.ttl_s,
                isolation=self.isolation.mode, isolation_available=self.isolation.available,
                launcher_ok=launcher_ok, executable_trust=config.executable_trust,
                policy_sha256=self.policy.digest, commands=self.policy.ids(),
                uid=self.credentials.uids[1],
            )
        except AuditError:
            self.close("audit_failure")
            raise
        self._tools = {t.name: t for t in self._define_tools()}
        self._watcher = threading.Thread(target=self._watch_authority, name="authority-watch", daemon=True)
        self._watcher.start()

    def _watch_authority(self) -> None:
        """Re-check the owner grant periodically, so revocation stops idle sessions and workers too."""
        while not self.session.wait_ended(self.limits.authority_poll_s):
            try:
                self.session.require_active()  # runs the authority check under the admission lock
            except GatewayError:
                return

    # -- tool catalogue -------------------------------------------------------
    def _define_tools(self) -> list[Tool]:
        lim = self.limits
        R, W, X = frozenset({"workspace_read"}), frozenset({"workspace_write"}), frozenset({"command_execute"})
        path = {"type": "string", "maxLength": lim.max_path_length, "pattern": PATH_PATTERN,
                "description": "Workspace-relative path using '/' separators. No absolute paths, '.' or '..' components."}
        wait = {"type": "integer", "minimum": 0, "maximum": lim.max_wait_s, "default": 0,
                "description": "Seconds to wait for completion before returning."}
        return [
            Tool("session_status", "Report session state, authority grant, isolation, budgets and limits.",
                 _obj({}), self._session_status, requires_active=False),
            Tool("session_terminate", "End this session now. All running commands are killed and further requests are refused.",
                 _obj({}), self._session_terminate),
            Tool("workspace_list", "List a directory inside the designated workspace. Symbolic links are reported, never followed.",
                 _obj({"path": {**path, "default": "."}}), self._workspace_list, R),
            Tool("file_read", f"Read a UTF-8 text file from the workspace (at most {lim.max_read_bytes} bytes). "
                              "Content is screened for credential-like strings.",
                 _obj({"path": path}, ["path"]), self._file_read, R),
            Tool("file_write", f"Write a UTF-8 text file in the workspace (at most {lim.max_write_bytes} bytes). "
                               "mode 'create' fails if the file exists; 'overwrite' replaces it atomically.",
                 _obj({"path": path,
                       "content": {"type": "string", "maxLength": lim.max_write_bytes},
                       "mode": {"type": "string", "enum": ["create", "overwrite"], "default": "create", "maxLength": 9}},
                      ["path", "content"]), self._file_write, W),
            Tool("command_list", "List the approved commands, their access level and argument rules.",
                 _obj({}), self._command_list, X),
            Tool("command_execute", "Start an approved command by ID. No shell is used and the executable cannot be chosen. "
                                    "Returns a job ID; pass wait_s to wait for the result.",
                 _obj({"command": {"type": "string", "pattern": r"^[a-z][a-z0-9_-]{0,31}$", "maxLength": 32},
                       "args": {"type": "array", "maxItems": 16, "default": [],
                                "items": {"type": "string", "maxLength": 512}},
                       "timeout_s": {"type": "integer", "minimum": 1, "maximum": lim.max_timeout_s},
                       "wait_s": wait},
                      ["command"]), self._command_execute, X),
            Tool("command_status", "Return the state, termination status and screened output of a job in this session.",
                 _obj({"job_id": JOB_ID_SCHEMA, "wait_s": wait}, ["job_id"]), self._command_status, X),
            Tool("command_cancel", "Cancel a running job started in this session.",
                 _obj({"job_id": JOB_ID_SCHEMA}, ["job_id"]), self._command_cancel, X),
        ]

    def list_tools(self) -> list[dict[str, Any]]:
        return [{"name": t.name, "description": t.description, "inputSchema": t.schema}
                for t in self._tools.values()]

    # -- security fault latch (GW-003) ---------------------------------------
    @property
    def fault(self) -> str | None:
        return self._fault

    def _latch_fault(self, reason: str) -> None:
        """Latch a security fault: refuse all requests and stop the session and every worker.

        Safe to call from any thread, repeatedly. The stop runs on its own
        thread so that a caller holding the admission lock or running inside
        a worker supervisor cannot deadlock it.
        """
        with self._fault_lock:
            if self._fault is not None:
                return
            self._fault = reason
        print(f"local-agent-gateway: SECURITY FAULT latched: {reason}", file=sys.stderr, flush=True)
        try:
            self.audit.record("security_fault", session=self.session.id if hasattr(self, "session") else None,
                              reason=reason)
        except AuditError:
            pass
        t = threading.Thread(target=self._emergency_stop, name="security-fault-stop", daemon=True)
        self._fault_thread = t
        t.start()

    def _emergency_stop(self) -> None:
        try:
            if hasattr(self, "session"):
                self.session.end("security_fault")
                self.session.wait_ended(30)
            self.executor.shutdown()
        finally:
            self._fault_stopped.set()

    def wait_fault_stop(self, timeout_s: float) -> bool:
        """Wait until a latched fault's emergency stop has completed (False if none/timeout)."""
        return self._fault_stopped.wait(timeout_s)

    def _authority_check(self) -> str | None:
        if self._fault is not None:
            return "security_fault"
        return grant_still_valid(self.grant)

    # -- dispatch ---------------------------------------------------------------
    def call(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        rid = secrets.token_hex(6)
        tool = self._tools.get(name) if isinstance(name, str) else None
        tool_name = name if tool else "<unknown>"
        if self._fault is not None:
            return self._envelope(rid, tool_name, error=GatewayError(
                "security_fault", "gateway is stopped after a security fault; the owner must investigate"))
        try:
            if tool is None:
                raise GatewayError("unknown_tool", "no such tool")
            args = validate(tool.schema, {} if arguments is None else arguments)
            missing = tool.scopes - self.grant.scopes
            if missing:
                raise GatewayError("scope_denied", f"the authority grant does not include {sorted(missing)}")
            if tool.requires_active:
                self.session.require_active()
                self.budget.charge_request()
        except GatewayError as exc:
            return self._failure(rid, tool_name, exc, "tool_denied")
        try:
            self.audit.record("tool_request", session=self.session.id, request_id=rid, tool=name,
                              args=self._audit_args(name, args))
        except AuditError as exc:
            self._latch_fault("audit write failed (tool_request)")
            return self._envelope(rid, tool_name, error=exc)
        try:
            if self._test_pause is not None:
                self._test_pause(name)
            result = tool.handler(args)
        except AuditError as exc:
            self._latch_fault("audit write failed (during request)")
            return self._envelope(rid, tool_name, error=exc)
        except GatewayError as exc:
            return self._failure(rid, tool_name, exc, "tool_result")
        except Exception as exc:  # never leak internals to the client
            return self._failure(rid, tool_name, GatewayError("internal_error", "internal gateway error"),
                                 "tool_result", detail=type(exc).__name__)
        try:
            self.audit.record("tool_result", session=self.session.id, request_id=rid, tool=name, ok=True,
                              summary=self._audit_summary(name, result))
        except AuditError as exc:
            self._latch_fault("audit write failed (tool_result)")
            return self._envelope(rid, tool_name, error=exc)
        return self._envelope(rid, tool_name, result=result)

    def _failure(self, rid: str, tool: str, exc: GatewayError, event: str, **extra: Any) -> dict[str, Any]:
        try:
            self.audit.record(event, session=self.session.id, request_id=rid, tool=tool, ok=False,
                              error=exc.code, **extra)
        except AuditError as audit_exc:
            self._latch_fault(f"audit write failed ({event})")
            return self._envelope(rid, tool, error=audit_exc)
        return self._envelope(rid, tool, error=exc)

    @staticmethod
    def _envelope(rid: str, tool: str, result: dict | None = None, error: GatewayError | None = None) -> dict:
        if error is not None:
            return {"ok": False, "tool": tool, "request_id": rid, "error": error.to_dict()}
        return {"ok": True, "tool": tool, "request_id": rid, "result": result}

    # -- audit minimisation (GW-009) ----------------------------------------
    def _p(self, path: str) -> str:
        return path_for_audit(path, self.config.audit_paths)

    def _audit_args(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "file_write":
            data = args["content"].encode("utf-8", "surrogatepass")
            return {"path": self._p(args["path"]), "mode": args["mode"], "bytes": len(data),
                    "sha256": sha256_hex(data)}
        if name in ("file_read", "workspace_list"):
            return {"path": self._p(args["path"])}
        if name == "command_execute":
            try:
                spec = self.policy.get(args["command"])
                kind, record = spec.args.kind, spec.audit_args
            except GatewayError:
                kind, record = "text", False
            return {"command": args["command"], "timeout_s": args.get("timeout_s"), "wait_s": args["wait_s"],
                    "args": args_for_audit(args["args"], kind, record, self.config.audit_paths)}
        return args

    def _audit_summary(self, name: str, result: dict[str, Any]) -> dict[str, Any]:
        if name == "file_read":
            return {"path": self._p(result["path"]), "bytes": result["size"], "sha256": result["sha256"],
                    "screening": result["screening"]}
        if name == "workspace_list":
            return {"path": self._p(result["path"]), "entries": len(result["entries"])}
        if name in ("command_execute", "command_status", "command_cancel"):
            return {"job_id": result["job_id"], "state": result["state"], "exit_code": result["exit_code"],
                    "containment": result["termination"]["containment"], "screening": result.get("screening")}
        if name == "file_write":
            return {"path": self._p(result["path"]), "bytes": result["bytes"], "sha256": result["sha256"]}
        if name == "session_terminate":
            return {"termination": result["termination"]}
        return {}

    def _screen_job(self, snap: dict[str, Any]) -> dict[str, Any]:
        screening: dict[str, Any] = {"mode": self.screen.mode, "blocked": False, "findings": {}}
        for stream in ("stdout", "stderr"):
            if stream in snap:
                r = self.screen.screen(snap[stream])
                snap[stream] = r.text
                for k, v in r.findings.items():
                    screening["findings"][k] = screening["findings"].get(k, 0) + v
                screening["blocked"] |= r.blocked
        snap["screening"] = screening
        return snap

    # -- handlers ---------------------------------------------------------------
    def _session_status(self, _: dict) -> dict:
        lim = self.limits
        seq, h = self.audit.checkpoint
        return {
            **self.session.status(),
            "security_fault": self._fault,
            "authority": self.grant.describe(),
            "identity": self.credentials.summary(),
            "isolation": {"mode": self.isolation.mode, "available": self.isolation.available,
                          "os_isolated": self.isolation.os_isolated and self.isolation.available,
                          "detail": self.isolation.reason,
                          "launcher_ok": self.executor.launcher_ok, "launcher_detail": self.executor.launcher_reason},
            "executable_trust": self.config.executable_trust,
            "output_screening": self.screen.mode,
            "running_jobs": self.executor.running_count(),
            "budget": self.budget.snapshot(),
            "audit_checkpoint": {"seq": seq, "hash": h},
            "limits": {"max_read_bytes": lim.max_read_bytes, "max_write_bytes": lim.max_write_bytes,
                       "max_output_bytes": lim.max_output_bytes, "max_timeout_s": lim.max_timeout_s,
                       "max_concurrent_jobs": lim.max_concurrent_jobs},
        }

    def _session_terminate(self, _: dict) -> dict:
        self.session.end("terminated_by_client")
        self.session.wait_ended(30)
        return {"session_id": self.session.id, "state": self.session.state, "termination": dict(self._termination)}

    def _workspace_list(self, args: dict) -> dict:
        with self.session.admit():
            return self.workspace.list_dir(args["path"], self.limits.max_list_entries)

    def _file_read(self, args: dict) -> dict:
        with self.session.admit():
            path, data = self.workspace.read_file(args["path"], self.limits.max_read_bytes)
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise GatewayError("unsupported_content", "file is not valid UTF-8 text") from None
        r = self.screen.screen(text)
        if r.blocked:
            raise GatewayError("output_blocked", "content withheld by output screening")
        return {"path": path, "size": len(data), "sha256": sha256_hex(data), "content": r.text,
                "screening": {"mode": self.screen.mode, "findings": r.findings}}

    def _file_write(self, args: dict) -> dict:
        try:
            data = args["content"].encode("utf-8")
        except UnicodeEncodeError:
            raise GatewayError("invalid_request", "content is not encodable as UTF-8") from None
        if len(data) > self.limits.max_write_bytes:
            raise GatewayError("limit_exceeded", f"content exceeds the {self.limits.max_write_bytes}-byte write limit")
        with self.session.admit():
            usage = self.workspace.usage(self.limits.max_workspace_entries)
            self.budget.check_write(len(data), usage)
            path = self.workspace.write_file(args["path"], data, overwrite=args["mode"] == "overwrite")
            self.budget.charge_write(len(data))
        return {"path": path, "bytes": len(data), "sha256": sha256_hex(data), "mode": args["mode"]}

    def _command_list(self, _: dict) -> dict:
        return {"commands": self.policy.describe(), "isolation": self.isolation.mode,
                "granted_scopes": sorted(self.grant.scopes)}

    def _command_execute(self, args: dict) -> dict:
        spec = self.policy.get(args["command"])
        missing = spec.required_scopes - self.grant.scopes
        if missing:
            raise GatewayError("scope_denied", f"command requires grant scopes {sorted(missing)}")
        argv = self.policy.build_argv(spec, args["args"], self.workspace)
        timeout = args.get("timeout_s") or spec.timeout_s or self.limits.default_timeout_s
        if spec.timeout_s is not None:
            timeout = min(timeout, spec.timeout_s)
        timeout = min(timeout, self.limits.max_timeout_s)
        self.policy.verify_unchanged(spec)
        with self.session.admit():  # GW-001: spawn + registration are atomic with revocation
            self.budget.reserve_command(timeout)
            try:
                job = self.executor.start(self.session.id, spec.id, argv, timeout, reserved_s=timeout)
            except BaseException:
                self.budget.release_command(timeout)
                raise
        try:
            self.audit.record("command_started", session=self.session.id, job_id=job.id, command=spec.id,
                              executable=spec.executable,
                              args=args_for_audit(args["args"], spec.args.kind, spec.audit_args, self.config.audit_paths),
                              timeout_s=timeout, pid=job.proc.pid)
        except AuditError:
            self.executor.cancel(self.session.id, job.id)
            raise
        if args["wait_s"]:
            job.done.wait(args["wait_s"])
        return self._screen_job(job.snapshot())

    def _command_status(self, args: dict) -> dict:
        self.session.require_active()
        job = self.executor.get(self.session.id, args["job_id"])
        if args["wait_s"]:
            job.done.wait(args["wait_s"])
        return self._screen_job(job.snapshot())

    def _command_cancel(self, args: dict) -> dict:
        self.session.require_active()
        snap = self.executor.cancel(self.session.id, args["job_id"]).snapshot(include_output=False)
        snap["screening"] = None
        return snap

    # -- shutdown ---------------------------------------------------------------
    def _on_session_end(self, session_id: str, reason: str) -> None:
        counts = self.executor.terminate_session(session_id)
        self._termination = counts
        try:
            self.audit.record("session_ended", session=session_id, reason=reason,
                              jobs_running=counts["running"], jobs_termination_requested=counts["requested"],
                              jobs_termination_verified=counts["verified"])
        except AuditError:
            print("local-agent-gateway: could not record session end in audit log", file=sys.stderr)
            self._latch_fault("audit write failed (session_ended)")
        if counts["verified"] < counts["running"]:
            self._latch_fault("worker termination not verified at session end")

    def close(self, reason: str = "gateway_shutdown") -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        self.session.end(reason)
        self.session.wait_ended(30)  # an expiry or fault stop may be finishing on another thread
        if self._fault is not None:
            self._fault_stopped.wait(30)
        self.executor.shutdown()
        self.audit.close()
