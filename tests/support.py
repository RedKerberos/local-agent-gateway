"""Synthetic test environment.

Every test gets a fresh temporary directory (under $TMPDIR) containing:

    workspace/                 the designated test workspace (synthetic fixtures)
    outside/secret.txt         a synthetic "outside" file used as an escape target
    control/policy.json        test command policy
    audit/audit.jsonl          audit log (directory 0700)

No real data, credentials or infrastructure are used.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from local_agent_gateway.config import GatewayConfig, Limits
from local_agent_gateway.service import Gateway

OUTSIDE_MARKER = "SYNTHETIC-OUTSIDE-MARKER-0f3a"
FAKE_CREDENTIAL_VAR = "OPENAI_API_KEY"
FAKE_CREDENTIAL_VALUE = "synthetic-test-value-not-a-real-key-7c41"

TEST_COMMANDS = {
    "echo": {"executable": "/usr/bin/echo", "description": "Print text",
             "args": {"kind": "text", "min": 0, "max": 8, "pattern": r"^[A-Za-z0-9 _.,:=+]{1,128}$"}},
    "echo-any": {"executable": "/usr/bin/echo", "description": "Print arbitrary text (shell-metacharacter test)",
                 "args": {"kind": "text", "min": 1, "max": 8, "pattern": r"^[^\x00]{1,64}$"}},
    "list": {"executable": "/usr/bin/ls", "fixed_args": ["-1a", "--"],
             "args": {"kind": "workspace_path", "min": 0, "max": 4}},
    "wc-bytes": {"executable": "/usr/bin/wc", "fixed_args": ["-c", "--"],
                 "args": {"kind": "workspace_path", "min": 1, "max": 4}},
    "sleep": {"executable": "/usr/bin/sleep",
              "args": {"kind": "text", "min": 1, "max": 1, "pattern": r"^[0-9]{1,3}$"}},
    "yes": {"executable": "/usr/bin/yes", "description": "Unbounded output generator"},
    "printenv": {"executable": "/usr/bin/printenv", "description": "Show the worker environment"},
    "proc-status": {"executable": "/usr/bin/grep",
                    "fixed_args": ["-E", "^(Uid|Gid|NoNewPrivs|CapEff|CapPrm|CapAmb):", "/proc/self/status"]},
    "id": {"executable": "/usr/bin/id"},
    "net-ifaces": {"executable": "/usr/bin/grep", "fixed_args": ["-oE", "^ *[a-z0-9]+:", "/proc/net/dev"]},
}


class GatewayTestCase(unittest.TestCase):
    commands = TEST_COMMANDS
    limit_overrides: dict = {}
    isolation_mode = "none"

    def setUp(self) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="lag-test-"))
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.ws = self.base / "workspace"
        (self.ws / "notes").mkdir(parents=True)
        (self.ws / "notes" / "hello.txt").write_text("Synthetic fixture: hello\n")
        (self.ws / "data.txt").write_text("alpha\nbeta\n")
        self.outside = self.base / "outside"
        self.outside.mkdir()
        (self.outside / "secret.txt").write_text(OUTSIDE_MARKER + "\n")
        control = self.base / "control"
        control.mkdir()
        self.policy_path = control / "policy.json"
        self.policy_path.write_text(json.dumps({"version": 1, "commands": self.commands}))
        audit_dir = self.base / "audit"
        audit_dir.mkdir(mode=0o700)
        self.audit_path = audit_dir / "audit.jsonl"
        self.config = GatewayConfig(
            workspace=Path(os.path.realpath(self.ws)), policy_path=self.policy_path,
            audit_path=self.audit_path, isolation=self.isolation_mode, audit_fsync=False,
            limits=replace(Limits(), **self.limit_overrides),
        )

    def make_gateway(self, **kwargs) -> Gateway:
        gw = Gateway(self.config, **kwargs)
        self.addCleanup(gw.close)
        return gw

    def ok(self, envelope: dict) -> dict:
        self.assertTrue(envelope["ok"], msg=f"expected success, got {envelope}")
        return envelope["result"]

    def err(self, envelope: dict, code: str) -> dict:
        self.assertFalse(envelope["ok"], msg=f"expected {code}, got success {envelope}")
        self.assertEqual(envelope["error"]["code"], code, msg=str(envelope))
        return envelope["error"]

    def audit_records(self) -> list[dict]:
        with open(self.audit_path, encoding="ascii") as fh:
            return [json.loads(line) for line in fh]
