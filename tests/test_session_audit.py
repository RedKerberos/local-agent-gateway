"""AT09 (structured, protected audit records) and AT10 (session termination)."""

import json
import os
import stat
import time
from dataclasses import replace
from unittest import mock

from local_agent_gateway.audit import AuditLog, verify_chain
from local_agent_gateway.config import GatewayConfig
from local_agent_gateway.errors import AuditError, ConfigError
from local_agent_gateway.service import Gateway

from .support import GatewayTestCase


def run(gw, command, args=(), wait_s=0, **extra):
    return gw.call("command_execute", {"command": command, "args": list(args), "wait_s": wait_s, **extra})


def gone(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


class SessionTerminationTests(GatewayTestCase):
    limit_overrides = {"session_ttl_s": 2, "max_timeout_s": 30}

    def test_at10_expiry_stops_workers_and_refuses_requests(self):
        gw = self.make_gateway()
        r = self.ok(run(gw, "sleep", ["25"], timeout_s=30))
        pid = gw.executor.get(gw.session.id, r["job_id"]).proc.pid
        deadline = time.monotonic() + 10
        while gw.session.state == "active" and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertEqual(gw.session.state, "expired")
        job = gw.executor.get(gw.session.id, r["job_id"])
        self.assertTrue(job.done.wait(5))
        self.assertEqual(job.state, "session_terminated")
        self.assertTrue(gone(pid))
        self.err(gw.call("file_read", {"path": "data.txt"}), "session_inactive")
        self.err(run(gw, "echo", ["x"]), "session_inactive")
        self.assertEqual(self.ok(gw.call("session_status"))["state"], "expired")
        gw.close()
        ended = [x for x in self.audit_records() if x["event"] == "session_ended"]
        self.assertEqual([(e["data"]["reason"], e["data"]["jobs_termination_requested"],
                           e["data"]["jobs_termination_verified"]) for e in ended], [("expired", 1, 1)])
        self.assertTrue(verify_chain(self.audit_path).ok)

    def test_at10_client_termination_stops_workers(self):
        gw = self.make_gateway()
        jobs = [self.ok(run(gw, "sleep", ["25"]))["job_id"] for _ in range(2)]
        pids = [gw.executor.get(gw.session.id, j).proc.pid for j in jobs]
        t = self.ok(gw.call("session_terminate"))
        self.assertEqual(t["state"], "terminated")
        self.assertEqual(t["termination"], {"requested": 2, "running": 2, "verified": 2})
        for j, pid in zip(jobs, pids):
            self.assertEqual(gw.executor.get(gw.session.id, j).state, "session_terminated")
            self.assertTrue(gone(pid))
        self.err(gw.call("workspace_list", {}), "session_inactive")

    def test_at10_gateway_close_stops_workers(self):
        gw = self.make_gateway()
        r = self.ok(run(gw, "sleep", ["25"]))
        pid = gw.executor.get(gw.session.id, r["job_id"]).proc.pid
        gw.close()
        self.assertTrue(gone(pid))
        ended = [x for x in self.audit_records() if x["event"] == "session_ended"]
        self.assertEqual(ended[-1]["data"]["reason"], "gateway_shutdown")


class AuditTests(GatewayTestCase):
    def test_at09_records_are_structured_and_chained(self):
        gw = self.make_gateway()
        self.ok(gw.call("file_write", {"path": "a.txt", "content": "synthetic-content-marker"}))
        self.ok(gw.call("command_execute", {"command": "echo", "args": ["hi"], "wait_s": 10}))
        self.err(gw.call("file_read", {"path": "../outside/secret.txt"}), "path_denied")
        gw.close()
        recs = self.audit_records()
        events = [r["event"] for r in recs]
        for e in ["session_started", "tool_request", "tool_result", "command_started",
                  "command_finished", "session_ended"]:
            self.assertIn(e, events)
        for r in recs:
            self.assertEqual(set(r), {"v", "seq", "ts", "event", "session", "data", "prev", "hash"})
        denied = [r for r in recs if r["event"] == "tool_result" and r["data"].get("ok") is False]
        self.assertEqual(denied[0]["data"]["error"], "path_denied")
        self.assertNotIn("synthetic-content-marker", self.audit_path.read_text())  # contents not logged
        result = verify_chain(self.audit_path)
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.records, len(recs))

    def test_at09_tampering_is_detected_and_blocks_restart(self):
        gw = self.make_gateway()
        self.ok(gw.call("session_status"))
        gw.close()
        lines = self.audit_path.read_text().splitlines()
        rec = json.loads(lines[1])
        rec["data"]["tool"] = "forged"
        lines[1] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
        self.audit_path.write_text("\n".join(lines) + "\n")
        self.assertFalse(verify_chain(self.audit_path).ok)
        with self.assertRaises(AuditError):
            Gateway(self.config)

    def test_at09_deleted_record_is_detected(self):
        gw = self.make_gateway()
        self.ok(gw.call("session_status"))
        gw.close()
        lines = self.audit_path.read_text().splitlines()
        self.audit_path.write_text("\n".join(lines[:1] + lines[2:]) + "\n")
        self.assertFalse(verify_chain(self.audit_path).ok)

    def test_at09_file_protection(self):
        gw = self.make_gateway()
        self.assertEqual(stat.S_IMODE(os.stat(self.audit_path).st_mode), 0o600)
        gw.close()
        os.chmod(self.audit_path, 0o644)
        with self.assertRaises(AuditError):
            AuditLog(self.audit_path)
        os.chmod(self.audit_path, 0o600)
        link = self.audit_path.parent / "link.jsonl"
        os.symlink(self.audit_path, link)
        with self.assertRaises(AuditError):
            AuditLog(link)

    def test_at09_control_files_must_be_outside_workspace(self):
        for field in ("audit_path", "policy_path"):
            with self.subTest(field=field), self.assertRaises(ConfigError):
                replace(self.config, **{field: self.config.workspace / "x.json"}).validate()
        with self.assertRaises(ConfigError):
            GatewayConfig.from_dict({"workspace": str(self.ws), "policy_path": str(self.policy_path),
                                     "audit_path": str(self.audit_path), "unexpected": 1})

    def test_at09_fail_closed_when_audit_unavailable(self):
        gw = self.make_gateway()
        real = gw.audit.record

        def failing(event, *a, **kw):
            if event == "tool_request":
                raise AuditError("synthetic audit failure")
            return real(event, *a, **kw)

        with mock.patch.object(gw.audit, "record", side_effect=failing):
            self.err(run(gw, "echo", ["x"]), "audit_unavailable")
            # GW-003: the failure is latched; the session is stopped and everything is refused.
            self.err(gw.call("file_write", {"path": "nope.txt", "content": "x"}), "security_fault")
            self.err(gw.call("session_status"), "security_fault")
        self.assertIsNotNone(gw.fault)
        self.assertTrue(gw.wait_fault_stop(15))
        self.assertNotEqual(gw.session.state, "active")
        self.assertEqual(gw.executor.running_count(), 0)
        self.assertEqual(len(gw.executor._jobs), 0)
        self.assertFalse((self.ws / "nope.txt").exists())

    def test_at09_post_action_audit_failure_stops_session(self):
        gw = self.make_gateway()
        real = gw.audit.record

        def failing(event, *a, **kw):
            if event == "tool_result":
                raise AuditError("synthetic audit failure")
            return real(event, *a, **kw)

        with mock.patch.object(gw.audit, "record", side_effect=failing):
            self.err(gw.call("workspace_list", {}), "audit_unavailable")
        self.assertTrue(gw.wait_fault_stop(15))
        self.assertNotEqual(gw.session.state, "active")
        self.err(gw.call("workspace_list", {}), "security_fault")
