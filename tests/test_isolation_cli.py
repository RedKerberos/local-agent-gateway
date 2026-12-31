"""Isolation fail-closed behaviour, the bubblewrap back end where available,
the manual CLI, and the MCP adapter (skipped unless the SDK is installed)."""

import importlib.util
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from local_agent_gateway.isolation import BwrapIsolation

from .support import GatewayTestCase

ROOT = Path(__file__).resolve().parent.parent
BWRAP_AVAILABLE = BwrapIsolation(Path("/")).available if os.path.exists("/usr/bin/bwrap") else False


class IsolationFailClosedTests(GatewayTestCase):
    isolation_mode = "bwrap"

    @unittest.skipIf(BWRAP_AVAILABLE, "bubblewrap works here; fail-closed path not reachable")
    def test_required_isolation_unavailable_refuses_execution(self):
        gw = self.make_gateway()
        status = self.ok(gw.call("session_status"))
        self.assertFalse(status["isolation"]["available"])
        self.assertFalse(status["isolation"]["os_isolated"])
        self.err(gw.call("command_execute", {"command": "echo", "args": ["x"], "wait_s": 5}),
                 "isolation_unavailable")
        self.assertEqual(len(gw.executor._jobs), 0)
        # File tools are unaffected: they do not start processes.
        self.ok(gw.call("file_read", {"path": "data.txt"}))

    @unittest.skipUnless(BWRAP_AVAILABLE, "bubblewrap namespaces unavailable in this environment")
    def test_bwrap_hides_outside_files_and_network(self):
        gw = self.make_gateway()
        r = self.ok(gw.call("command_execute", {"command": "proc-status", "wait_s": 10}))
        self.assertEqual(r["state"], "completed")
        r = self.ok(gw.call("command_execute", {"command": "printenv", "wait_s": 10}))
        self.assertIn("HOME=/workspace", r["stdout"])
        # An unshared network namespace contains only the loopback interface.
        r = self.ok(gw.call("command_execute", {"command": "net-ifaces", "wait_s": 10}))
        self.assertEqual(r["stdout"].split(), ["lo:"])


class IsolationModeReportingTests(GatewayTestCase):
    def test_development_mode_is_not_reported_as_os_isolation(self):
        gw = self.make_gateway()
        iso = self.ok(gw.call("session_status"))["isolation"]
        self.assertEqual(iso["mode"], "none")
        self.assertFalse(iso["os_isolated"])


class CliTests(GatewayTestCase):
    def cli(self, *args):
        cfg = self.base / "control" / "gateway.json"
        cfg.write_text(json.dumps({"workspace": str(self.config.workspace), "policy_path": str(self.policy_path),
                                   "audit_path": str(self.audit_path), "grant_path": str(self.grant_path),
                                   "audit_anchor_path": str(self.anchor_path), "executable_trust": "development",
                                   "grant_require_root_owned": False, "audit_fsync": False}))
        env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT / "src"), "LANG": "C.UTF-8"}
        return subprocess.run([sys.executable, "-s", "-m", "local_agent_gateway", "--config", str(cfg), *args],
                              capture_output=True, text=True, env=env, timeout=60, cwd=str(self.base))

    def test_manual_call_without_ai(self):
        p = self.cli("call", "command_execute", json.dumps({"command": "echo", "args": ["manual"]}))
        self.assertEqual(p.returncode, 0, p.stderr)
        out = json.loads(p.stdout)
        self.assertEqual((out["result"]["state"], out["result"]["stdout"]), ("completed", "manual\n"))
        p = self.cli("call", "file_read", json.dumps({"path": "../outside/secret.txt"}))
        self.assertEqual(p.returncode, 1)
        self.assertEqual(json.loads(p.stdout)["error"]["code"], "path_denied")

    def test_tools_and_audit_verify(self):
        p = self.cli("tools")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("command_execute", {t["name"] for t in json.loads(p.stdout)})
        env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT / "src")}
        v = subprocess.run([sys.executable, "-s", "-m", "local_agent_gateway", "audit-verify", str(self.audit_path)],
                           capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(v.returncode, 0, v.stdout + v.stderr)
        self.assertTrue(json.loads(v.stdout)["ok"])

    def test_serve_mcp_reports_missing_dependency(self):
        if importlib.util.find_spec("mcp") is not None:
            self.skipTest("mcp installed; covered by MCP adapter tests")
        p = self.cli("serve-mcp")
        self.assertEqual(p.returncode, 3)
        self.assertIn("docs/dependencies.md", p.stderr)


@unittest.skipUnless(importlib.util.find_spec("mcp"), "MCP SDK not installed (pending dependency approval)")
class McpAdapterTests(GatewayTestCase):
    def test_at01_mcp_server_lists_tools(self):
        import anyio
        import mcp.types as types
        from local_agent_gateway.mcp_server import build_server

        server = build_server(self.make_gateway())
        handler = server.request_handlers[types.ListToolsRequest]

        async def go():
            return await handler(types.ListToolsRequest(method="tools/list"))

        names = {t.name for t in anyio.run(go).root.tools}
        self.assertIn("command_execute", names)
