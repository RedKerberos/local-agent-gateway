"""Command-line interface: manual operation without AI.

    python -m local_agent_gateway --config CONFIG check-config
    python -m local_agent_gateway --config CONFIG tools
    python -m local_agent_gateway --config CONFIG call TOOL ['{"json": "arguments"}']
    python -m local_agent_gateway --config CONFIG serve-mcp
    python -m local_agent_gateway audit-verify AUDIT_LOG [--expect-seq N --expect-hash H]

Owner tooling (run by the owner/administrator, never by the agent):

    python -m local_agent_gateway policy-pin POLICY        # print sha256 pins for its executables
    python -m local_agent_gateway issue-grant --policy POLICY --workspace DIR \
        --duration-min 60 [--scope ...] [--max-sessions 1] [--note TEXT]
                                                         # print a grant document (JSON) to stdout

Each ``call`` runs in its own short gateway session (recorded in the audit
log); a started command is waited for before the session ends.

Exit codes: 0 success, 1 tool returned an error, 2 configuration or usage
error, 3 required dependency unavailable, 4 audit verification failed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import signal
import sys
from pathlib import Path

from .audit import verify_chain
from .authority import SCOPES, issue_grant
from .config import GatewayConfig
from .policy import file_sha256
from .errors import AuditError, ConfigError


def _print(obj) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def _load(args) -> GatewayConfig:
    if not args.config:
        raise ConfigError("--config is required")
    return GatewayConfig.from_file(Path(args.config))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="local-agent-gateway", description=__doc__.split("\n")[0])
    p.add_argument("--config", help="gateway configuration JSON (administrator-controlled)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check-config", help="validate configuration, policy, audit log and isolation")
    sub.add_parser("tools", help="print tool definitions and input schemas")
    c = sub.add_parser("call", help="invoke one tool")
    c.add_argument("tool")
    c.add_argument("arguments", nargs="?", default="{}", help="JSON object")
    sub.add_parser("serve-mcp", help="serve MCP over stdio (requires the 'mcp' package)")
    v = sub.add_parser("audit-verify", help="verify an audit log's hash chain")
    v.add_argument("audit_log")
    v.add_argument("--expect-seq", type=int, help="checkpoint sequence number from an independent record")
    v.add_argument("--expect-hash", help="checkpoint hash from an independent record")
    pp = sub.add_parser("policy-pin", help="owner tool: print sha256 pins for a policy's executables")
    pp.add_argument("policy")
    g = sub.add_parser("issue-grant", help="owner tool: print a new authority grant document")
    g.add_argument("--policy", required=True)
    g.add_argument("--workspace", required=True)
    g.add_argument("--duration-min", type=int, required=True)
    g.add_argument("--scope", action="append", choices=list(SCOPES))
    g.add_argument("--max-sessions", type=int, default=1)
    g.add_argument("--note", default="")
    args = p.parse_args(argv)

    if args.cmd == "audit-verify":
        r = verify_chain(Path(args.audit_log), args.expect_seq, args.expect_hash)
        _print({"ok": r.ok, "records": r.records, "last_hash": r.last_hash, "error": r.error})
        return 0 if r.ok else 4
    if args.cmd == "policy-pin":
        try:
            data = json.loads(Path(args.policy).read_text())
            _print({cid: file_sha256(entry["executable"]) for cid, entry in sorted(data["commands"].items())})
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"local-agent-gateway: cannot read policy ({type(exc).__name__})", file=sys.stderr)
            return 2
        return 0
    if args.cmd == "issue-grant":
        try:
            digest = hashlib.sha256(Path(args.policy).read_bytes()).hexdigest()
            _print(issue_grant(duration_s=args.duration_min * 60, scopes=args.scope or list(SCOPES),
                               policy_sha256=digest, workspace=args.workspace,
                               max_sessions=args.max_sessions, note=args.note))
        except (OSError, ConfigError) as exc:
            print(f"local-agent-gateway: {exc}", file=sys.stderr)
            return 2
        return 0

    from .service import Gateway  # imported late so audit-verify has no side effects

    try:
        cfg = _load(args)
        if args.cmd == "call":
            try:
                call_args = json.loads(args.arguments)
            except json.JSONDecodeError:
                raise ConfigError("arguments must be a JSON object") from None
        gw = Gateway(cfg)
    except (ConfigError, AuditError) as exc:
        print(f"local-agent-gateway: {exc}", file=sys.stderr)
        return 2

    def _terminate(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, _terminate)
    signal.signal(signal.SIGHUP, _terminate)
    try:
        if args.cmd == "check-config":
            ready = gw.isolation.available and gw.executor.launcher_ok
            _print({"ok": ready, "status": gw.call("session_status")["result"], "commands": gw.policy.ids()})
            return 0 if ready else 2
        if args.cmd == "tools":
            _print(gw.list_tools())
            return 0
        if args.cmd == "call":
            out = gw.call(args.tool, call_args)
            if out["ok"] and args.tool == "command_execute" and out["result"]["state"] == "running":
                job_id = out["result"]["job_id"]
                while out["ok"] and out["result"]["state"] == "running":
                    out = gw.call("command_status", {"job_id": job_id, "wait_s": gw.limits.max_wait_s})
            _print(out)
            return 0 if out["ok"] else 1
        if args.cmd == "serve-mcp":
            from .mcp_server import DependencyUnavailable, serve_stdio
            try:
                serve_stdio(gw)
            except DependencyUnavailable as exc:
                print(f"local-agent-gateway: {exc}", file=sys.stderr)
                return 3
            return 0
    finally:
        gw.close()
    return 2
