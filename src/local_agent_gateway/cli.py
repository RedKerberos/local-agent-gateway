"""Command-line interface: manual operation without AI.

    python -m local_agent_gateway --config CONFIG check-config
    python -m local_agent_gateway --config CONFIG tools
    python -m local_agent_gateway --config CONFIG call TOOL ['{"json": "arguments"}']
    python -m local_agent_gateway --config CONFIG serve-mcp
    python -m local_agent_gateway audit-verify AUDIT_LOG

Each ``call`` runs in its own short gateway session (recorded in the audit
log); a started command is waited for before the session ends.

Exit codes: 0 success, 1 tool returned an error, 2 configuration or usage
error, 3 required dependency unavailable, 4 audit verification failed.
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
from pathlib import Path

from .audit import verify_chain
from .config import GatewayConfig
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
    args = p.parse_args(argv)

    if args.cmd == "audit-verify":
        r = verify_chain(Path(args.audit_log))
        _print({"ok": r.ok, "records": r.records, "last_hash": r.last_hash, "error": r.error})
        return 0 if r.ok else 4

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
            _print({"ok": gw.isolation.available, "status": gw.call("session_status")["result"],
                    "commands": gw.policy.ids()})
            return 0 if gw.isolation.available else 2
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
