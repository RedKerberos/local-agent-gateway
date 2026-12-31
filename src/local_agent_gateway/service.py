"""Gateway service: tool definitions, request validation, policy and audit.

This layer is transport-independent. The MCP adapter, the CLI and the tests
all call :meth:`Gateway.call`, which:

1. rejects unknown tools;
2. validates arguments against the tool's explicit, bounded schema;
3. checks that the session is active;
4. writes a ``tool_request`` audit record — if that fails, nothing runs;
5. runs the handler (which applies workspace and command policy);
6. writes a ``tool_result`` audit record.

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
from .config import GatewayConfig
from .errors import AuditError, GatewayError
from .isolation import make_isolation
from .policy import CommandPolicy
from .schema import validate
from .session import SessionManager
from .worker import Executor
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
    requires_active: bool = True


def _obj(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {"type": "object", "properties": properties, "required": required or [],
            "additionalProperties": False}


class Gateway:
    def __init__(self, config: GatewayConfig, *, isolation=None, audit: AuditLog | None = None) -> None:
        config.validate()
        self.config = config
        lim = self.limits = config.limits
        self.workspace = Workspace(config.workspace, lim.max_path_length)
        self.policy = CommandPolicy.load(config.policy_path, config.workspace, lim.max_timeout_s)
        self.audit = audit or AuditLog(config.audit_path, config.audit_fsync, config.audit_mirror_stderr)
        self.isolation = isolation or make_isolation(config.isolation, config.workspace)
        self.executor = Executor(lim, self.isolation, self.audit)
        self._close_lock = threading.Lock()
        self._closed = False
        self.session = SessionManager(lim.session_ttl_s, self._on_session_end)
        self.audit.record(
            "session_started", session=self.session.id, ttl_s=lim.session_ttl_s,
            isolation=self.isolation.mode, isolation_available=self.isolation.available,
            policy_sha256=self.policy.digest, commands=self.policy.ids(),
        )
        self._tools = {t.name: t for t in self._define_tools()}

    # -- tool catalogue -------------------------------------------------------
    def _define_tools(self) -> list[Tool]:
        lim = self.limits
        path = {"type": "string", "maxLength": lim.max_path_length, "pattern": PATH_PATTERN,
                "description": "Workspace-relative path using '/' separators. No absolute paths, '.' or '..' components."}
        wait = {"type": "integer", "minimum": 0, "maximum": lim.max_wait_s, "default": 0,
                "description": "Seconds to wait for completion before returning."}
        return [
            Tool("session_status", "Report the gateway session state, remaining lifetime, isolation mode and limits.",
                 _obj({}), self._session_status, requires_active=False),
            Tool("session_terminate", "End this session now. All running commands are killed and further requests are refused.",
                 _obj({}), self._session_terminate),
            Tool("workspace_list", "List a directory inside the designated workspace. Symbolic links are reported, never followed.",
                 _obj({"path": {**path, "default": "."}}), self._workspace_list),
            Tool("file_read", f"Read a UTF-8 text file from the workspace (at most {lim.max_read_bytes} bytes).",
                 _obj({"path": path}, ["path"]), self._file_read),
            Tool("file_write", f"Write a UTF-8 text file in the workspace (at most {lim.max_write_bytes} bytes). "
                               "mode 'create' fails if the file exists; 'overwrite' replaces it atomically.",
                 _obj({"path": path,
                       "content": {"type": "string", "maxLength": lim.max_write_bytes},
                       "mode": {"type": "string", "enum": ["create", "overwrite"], "default": "create", "maxLength": 9}},
                      ["path", "content"]), self._file_write),
            Tool("command_list", "List the approved commands and their argument rules.",
                 _obj({}), self._command_list),
            Tool("command_execute", "Start an approved command by ID. No shell is used and the executable cannot be chosen. "
                                    "Returns a job ID; pass wait_s to wait for the result.",
                 _obj({"command": {"type": "string", "pattern": r"^[a-z][a-z0-9_-]{0,31}$", "maxLength": 32},
                       "args": {"type": "array", "maxItems": 16, "default": [],
                                "items": {"type": "string", "maxLength": 512}},
                       "timeout_s": {"type": "integer", "minimum": 1, "maximum": lim.max_timeout_s},
                       "wait_s": wait},
                      ["command"]), self._command_execute),
            Tool("command_status", "Return the state and captured output of a job started in this session.",
                 _obj({"job_id": JOB_ID_SCHEMA, "wait_s": wait}, ["job_id"]), self._command_status),
            Tool("command_cancel", "Cancel a running job started in this session.",
                 _obj({"job_id": JOB_ID_SCHEMA}, ["job_id"]), self._command_cancel),
        ]

    def list_tools(self) -> list[dict[str, Any]]:
        return [{"name": t.name, "description": t.description, "inputSchema": t.schema}
                for t in self._tools.values()]

    # -- dispatch ---------------------------------------------------------------
    def call(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        rid = secrets.token_hex(6)
        sid = self.session.id
        tool = self._tools.get(name) if isinstance(name, str) else None
        tool_name = name if tool else "<unknown>"
        try:
            if tool is None:
                raise GatewayError("unknown_tool", "no such tool")
            args = validate(tool.schema, {} if arguments is None else arguments)
            if tool.requires_active:
                self.session.require_active()
        except GatewayError as exc:
            return self._failure(rid, tool_name, exc, "tool_denied")
        try:
            self.audit.record("tool_request", session=sid, request_id=rid, tool=name,
                              args=self._audit_args(name, args))
        except AuditError as exc:
            return self._envelope(rid, tool_name, error=exc)
        try:
            result = tool.handler(args)
        except AuditError as exc:
            self._emergency_stop("audit_failure")
            return self._envelope(rid, tool_name, error=exc)
        except GatewayError as exc:
            return self._failure(rid, tool_name, exc, "tool_result")
        except Exception as exc:  # never leak internals to the client
            return self._failure(rid, tool_name, GatewayError("internal_error", "internal gateway error"),
                                 "tool_result", detail=type(exc).__name__)
        try:
            self.audit.record("tool_result", session=sid, request_id=rid, tool=name, ok=True,
                              summary=self._audit_summary(name, result))
        except AuditError as exc:
            # The action happened but could not be recorded: stop the session (fail closed).
            self._emergency_stop("audit_failure")
            return self._envelope(rid, tool_name, error=exc)
        return self._envelope(rid, tool_name, result=result)

    def _failure(self, rid: str, tool: str, exc: GatewayError, event: str, **extra: Any) -> dict[str, Any]:
        try:
            self.audit.record(event, session=self.session.id, request_id=rid, tool=tool, ok=False,
                              error=exc.code, **extra)
        except AuditError as audit_exc:
            return self._envelope(rid, tool, error=audit_exc)
        return self._envelope(rid, tool, error=exc)

    @staticmethod
    def _envelope(rid: str, tool: str, result: dict | None = None, error: GatewayError | None = None) -> dict:
        if error is not None:
            return {"ok": False, "tool": tool, "request_id": rid, "error": error.to_dict()}
        return {"ok": True, "tool": tool, "request_id": rid, "result": result}

    @staticmethod
    def _audit_args(name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "file_write":
            data = args["content"].encode("utf-8", "surrogatepass")
            return {"path": args["path"], "mode": args["mode"], "bytes": len(data), "sha256": sha256_hex(data)}
        return args

    @staticmethod
    def _audit_summary(name: str, result: dict[str, Any]) -> dict[str, Any]:
        if name == "file_read":
            return {"path": result["path"], "bytes": result["size"], "sha256": result["sha256"]}
        if name == "workspace_list":
            return {"path": result["path"], "entries": len(result["entries"])}
        if name in ("command_execute", "command_status", "command_cancel"):
            return {"job_id": result["job_id"], "state": result["state"], "exit_code": result["exit_code"]}
        if name == "file_write":
            return {"path": result["path"], "bytes": result["bytes"], "sha256": result["sha256"]}
        return {}

    # -- handlers ---------------------------------------------------------------
    def _session_status(self, _: dict) -> dict:
        lim = self.limits
        return {
            **self.session.status(),
            "isolation": {"mode": self.isolation.mode, "available": self.isolation.available,
                          "os_isolated": self.isolation.os_isolated and self.isolation.available,
                          "detail": self.isolation.reason},
            "running_jobs": self.executor.running_count(),
            "limits": {"max_read_bytes": lim.max_read_bytes, "max_write_bytes": lim.max_write_bytes,
                       "max_output_bytes": lim.max_output_bytes, "max_timeout_s": lim.max_timeout_s,
                       "max_concurrent_jobs": lim.max_concurrent_jobs},
        }

    def _session_terminate(self, _: dict) -> dict:
        jobs_before = self.executor.running_count()
        self.session.end("terminated_by_client")
        return {"session_id": self.session.id, "state": self.session.state, "jobs_stopped": jobs_before}

    def _workspace_list(self, args: dict) -> dict:
        return self.workspace.list_dir(args["path"], self.limits.max_list_entries)

    def _file_read(self, args: dict) -> dict:
        path, data = self.workspace.read_file(args["path"], self.limits.max_read_bytes)
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise GatewayError("unsupported_content", "file is not valid UTF-8 text") from None
        return {"path": path, "size": len(data), "sha256": sha256_hex(data), "content": text}

    def _file_write(self, args: dict) -> dict:
        try:
            data = args["content"].encode("utf-8")
        except UnicodeEncodeError:
            raise GatewayError("invalid_request", "content is not encodable as UTF-8") from None
        if len(data) > self.limits.max_write_bytes:
            raise GatewayError("limit_exceeded", f"content exceeds the {self.limits.max_write_bytes}-byte write limit")
        path = self.workspace.write_file(args["path"], data, overwrite=args["mode"] == "overwrite")
        return {"path": path, "bytes": len(data), "sha256": sha256_hex(data), "mode": args["mode"]}

    def _command_list(self, _: dict) -> dict:
        return {"commands": self.policy.describe(), "isolation": self.isolation.mode}

    def _command_execute(self, args: dict) -> dict:
        spec = self.policy.get(args["command"])
        argv = self.policy.build_argv(spec, args["args"], self.workspace)
        timeout = args.get("timeout_s") or spec.timeout_s or self.limits.default_timeout_s
        if spec.timeout_s is not None:
            timeout = min(timeout, spec.timeout_s)
        timeout = min(timeout, self.limits.max_timeout_s)
        job = self.executor.start(self.session.id, spec.id, argv, timeout)
        try:
            self.audit.record("command_started", session=self.session.id, job_id=job.id, command=spec.id,
                              argv=argv, timeout_s=timeout, pid=job.proc.pid)
        except AuditError:
            self.executor.cancel(self.session.id, job.id)
            raise
        if args["wait_s"]:
            job.done.wait(args["wait_s"])
        return job.snapshot()

    def _command_status(self, args: dict) -> dict:
        job = self.executor.get(self.session.id, args["job_id"])
        if args["wait_s"]:
            job.done.wait(args["wait_s"])
        return job.snapshot()

    def _command_cancel(self, args: dict) -> dict:
        return self.executor.cancel(self.session.id, args["job_id"]).snapshot(include_output=False)

    # -- shutdown ---------------------------------------------------------------
    def _on_session_end(self, session_id: str, reason: str) -> None:
        stopped = self.executor.terminate_session(session_id)
        try:
            self.audit.record("session_ended", session=session_id, reason=reason, jobs_stopped=stopped)
        except AuditError:
            print("local-agent-gateway: could not record session end in audit log", file=sys.stderr)

    def _emergency_stop(self, reason: str) -> None:
        self.session.end(reason)
        self.executor.shutdown()

    def close(self, reason: str = "gateway_shutdown") -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        self.session.end(reason)
        self.session.wait_ended(15)  # an expiry may be finishing on the timer thread
        self.executor.shutdown()
        self.audit.close()
