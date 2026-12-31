"""Synthetic test environment.

Every test gets a fresh temporary directory (under $TMPDIR) containing:

    workspace/                 the designated test workspace (synthetic fixtures)
    outside/secret.txt         a synthetic "outside" file used as an escape target
    control/policy.json        test command policy
    control/grant.json         synthetic owner authority grant (development: not root-owned)
    audit/audit.jsonl          audit log (directory 0700)
    anchor/audit-anchor.json   audit checkpoint anchor (separate directory)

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

from local_agent_gateway.authority import SCOPES, issue_grant
from local_agent_gateway.config import GatewayConfig, Limits
from local_agent_gateway.identity import read_credentials
from local_agent_gateway.service import Gateway

try:
    _CREDS = read_credentials()
    PRIVILEGED = 0 in _CREDS.uids or any(_CREDS.caps.get(k, 0) for k in ("CapPrm", "CapEff", "CapAmb", "CapInh"))
except OSError:
    PRIVILEGED = False
PRIVILEGED_REASON = "privileged account: the gateway refuses to start here by design (GW-010)"

OUTSIDE_MARKER = "SYNTHETIC-OUTSIDE-MARKER-0f3a"
FAKE_CREDENTIAL_VAR = "OPENAI_API_KEY"
FAKE_CREDENTIAL_VALUE = "synthetic-test-value-not-a-real-key-7c41"

TEST_COMMANDS = {
    "echo": {"executable": "/usr/bin/echo", "description": "Print text", "access": "none", "audit_args": "record",
             "args": {"kind": "text", "min": 0, "max": 8, "pattern": r"^[A-Za-z0-9 _.,:=+]{1,128}$"}},
    "echo-any": {"executable": "/usr/bin/echo", "description": "Print arbitrary text (shell-metacharacter test)", "access": "none",
                 "args": {"kind": "text", "min": 1, "max": 8, "pattern": r"^[^\x00]{1,64}$"}},
    "list": {"executable": "/usr/bin/ls", "fixed_args": ["-1a", "--"], "access": "read_workspace",
             "args": {"kind": "workspace_path", "min": 0, "max": 4}},
    "wc-bytes": {"executable": "/usr/bin/wc", "fixed_args": ["-c", "--"], "access": "read_workspace",
                 "args": {"kind": "workspace_path", "min": 1, "max": 4}},
    "sleep": {"executable": "/usr/bin/sleep", "access": "none", "audit_args": "record",
              "args": {"kind": "text", "min": 1, "max": 1, "pattern": r"^[0-9]{1,3}$"}},
    "yes": {"executable": "/usr/bin/yes", "description": "Unbounded output generator", "access": "none"},
    "printenv": {"executable": "/usr/bin/printenv", "description": "Show the worker environment", "access": "none"},
    "proc-status": {"executable": "/usr/bin/grep", "access": "none",
                    "fixed_args": ["-E", "^(Uid|Gid|NoNewPrivs|CapEff|CapPrm|CapAmb):", "/proc/self/status"]},
    "id": {"executable": "/usr/bin/id", "access": "none"},
    "proc-limits": {"executable": "/usr/bin/grep", "access": "none",
                    "fixed_args": ["-E", "^Max (cpu time|file size|open files|address space|core file size) ",
                                   "/proc/self/limits"]},
    "net-ifaces": {"executable": "/usr/bin/grep", "access": "none", "fixed_args": ["-oE", "^ *[a-z0-9]+:", "/proc/net/dev"]},
}


def write_grant(path: Path, policy_path: Path, grant_workspace: Path, **kw) -> dict:
    import hashlib
    # Defaults come from the owner tool; overrides are applied afterwards so
    # that tests can also construct invalid grants.
    doc = issue_grant(duration_s=3600, scopes=list(SCOPES),
                      policy_sha256=hashlib.sha256(policy_path.read_bytes()).hexdigest(),
                      workspace=str(grant_workspace), max_sessions=50, note="synthetic test")
    doc.update(kw)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(doc))
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return doc


class GatewayTestCase(unittest.TestCase):
    commands = TEST_COMMANDS
    limit_overrides: dict = {}
    isolation_mode = "none"
    grant_options: dict = {}
    allow_privileged = False

    def setUp(self) -> None:
        if PRIVILEGED and not self.allow_privileged:
            self.skipTest(PRIVILEGED_REASON)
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
        (self.base / "anchor").mkdir(mode=0o700)
        self.anchor_path = self.base / "anchor" / "audit-anchor.json"
        self.grant_path = control / "grant.json"
        real_ws = Path(os.path.realpath(self.ws))
        self.grant = write_grant(self.grant_path, self.policy_path, real_ws, **dict(self.grant_options))
        self.config = GatewayConfig(
            workspace=real_ws, policy_path=self.policy_path, audit_path=self.audit_path,
            grant_path=self.grant_path, isolation=self.isolation_mode, executable_trust="development",
            grant_require_root_owned=False, audit_fsync=False, audit_anchor_path=self.anchor_path,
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
