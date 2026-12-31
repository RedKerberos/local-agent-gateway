"""Regression tests for the WP04A independent-review findings GW-001 … GW-010.

All tests are application-level and use synthetic fixtures. Where a finding
needs OS enforcement, the test covers the application part only; see
docs/acceptance-tests.md for the split.
"""

import dataclasses
import json
import os
import shutil
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from unittest import mock

from local_agent_gateway import worker as worker_mod
from local_agent_gateway.audit import AuditLog, verify_chain
from local_agent_gateway.authority import fmt_time
from local_agent_gateway.errors import AuditError, ConfigError, GatewayError
from local_agent_gateway.identity import Credentials
from local_agent_gateway.policy import CommandPolicy, file_sha256
from local_agent_gateway.service import Gateway

from .support import PRIVILEGED, GatewayTestCase, write_grant

SYNTHETIC_AWS_KEY = "AKIA" + "SYNTHETICEXAMPLE"  # matches the format; not a real key


def run(gw, command, args=(), wait_s=0, **extra):
    return gw.call("command_execute", {"command": command, "args": list(args), "wait_s": wait_s, **extra})


def gone(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


class Gate:
    """A deterministic rendezvous: the paused thread signals arrival and waits for release."""

    def __init__(self):
        self.arrived, self.release = threading.Event(), threading.Event()

    def pause(self):
        self.arrived.set()
        assert self.release.wait(10), "gate never released"


# ---------------------------------------------------------------- GW-001 ----
class GW001AdmissionRaceTests(GatewayTestCase):
    def _in_thread(self, fn):
        box = {}
        t = threading.Thread(target=lambda: box.setdefault("out", fn()), daemon=True)
        t.start()
        return t, box

    def test_pending_request_after_termination_is_refused(self):
        gw = self.make_gateway()
        gate = Gate()
        gw._test_pause = lambda tool: gate.pause() if tool == "command_execute" else None
        t, box = self._in_thread(lambda: run(gw, "sleep", ["20"]))
        self.assertTrue(gate.arrived.wait(10))          # validated + audited, not yet admitted
        self.ok(gw.call("session_terminate"))
        gate.release.set()
        t.join(10)
        self.err(box["out"], "session_inactive")
        self.assertEqual(len(gw.executor._jobs), 0)       # no worker was ever created

    def test_pending_write_after_termination_is_refused(self):
        gw = self.make_gateway()
        gate = Gate()
        gw._test_pause = lambda tool: gate.pause() if tool == "file_write" else None
        t, box = self._in_thread(lambda: gw.call("file_write", {"path": "late.txt", "content": "x"}))
        self.assertTrue(gate.arrived.wait(10))
        self.ok(gw.call("session_terminate"))
        gate.release.set()
        t.join(10)
        self.err(box["out"], "session_inactive")
        self.assertFalse((self.ws / "late.txt").exists())

    def test_termination_during_delayed_worker_startup_kills_the_worker(self):
        gw = self.make_gateway()
        gate = Gate()
        real_spawn = gw.executor._spawn

        def slow_spawn(argv, cwd, env):
            gate.pause()                                  # spawn is in progress under admission
            return real_spawn(argv, cwd, env)

        gw.executor._spawn = slow_spawn
        t, box = self._in_thread(lambda: run(gw, "sleep", ["20"]))
        self.assertTrue(gate.arrived.wait(10))
        term = threading.Thread(target=lambda: gw.call("session_terminate"), daemon=True)
        term.start()
        term.join(0.3)
        self.assertTrue(term.is_alive(), "termination must wait for the in-flight admission")
        self.assertEqual(gw.session.state, "active")
        gate.release.set()
        t.join(10)
        term.join(15)
        self.assertFalse(term.is_alive())
        job = next(iter(gw.executor._jobs.values()))
        self.assertTrue(job.done.wait(10))
        self.assertEqual(job.state, "session_terminated")
        self.assertEqual(job.containment, "verified")
        self.assertTrue(gone(job.proc.pid))
        # Ordering in the audit trail: the job was registered before the session ended.
        recs = self.audit_records()
        started = [r["seq"] for r in recs if r["event"] == "command_started"]
        ended = [r for r in recs if r["event"] == "session_ended"]
        self.assertEqual(ended[0]["data"]["jobs_termination_verified"], 1)
        self.assertEqual(len(started), 1)
        self.assertLess(started[0], ended[0]["seq"])

    def test_no_request_admitted_after_termination(self):
        gw = self.make_gateway()
        self.ok(gw.call("session_terminate"))
        for tool, args in [("command_execute", {"command": "echo", "args": ["x"]}),
                           ("file_write", {"path": "a.txt", "content": "x"}),
                           ("file_read", {"path": "data.txt"}), ("workspace_list", {})]:
            with self.subTest(tool=tool):
                self.err(gw.call(tool, args), "session_inactive")
        self.assertEqual(len(gw.executor._jobs), 0)


# ---------------------------------------------------------------- GW-002 ----
class GW002AuthorityGrantTests(GatewayTestCase):
    def regrant(self, **kw):
        self.grant = write_grant(self.grant_path, self.policy_path, self.config.workspace, **kw)

    def test_missing_grant_refuses_start(self):
        os.unlink(self.grant_path)
        with self.assertRaisesRegex(ConfigError, "grant"):
            Gateway(self.config)

    def test_window_and_binding(self):
        now = datetime.now(timezone.utc)
        cases = {
            "expired": dict(not_before=fmt_time(now - timedelta(hours=2)), not_after=fmt_time(now - timedelta(hours=1))),
            "not yet valid": dict(not_before=fmt_time(now + timedelta(hours=1)), not_after=fmt_time(now + timedelta(hours=2))),
            "policy": dict(policy_sha256="0" * 64),
            "workspace": dict(workspace="/elsewhere"),
            "scopes": dict(scopes=["root"]),
        }
        for expect, kw in cases.items():
            with self.subTest(case=expect):
                self.regrant(**kw)
                with self.assertRaisesRegex(ConfigError, expect if expect != "scopes" else "scopes"):
                    Gateway(self.config)

    def test_root_owned_grant_required_in_deployment_mode(self):
        cfg = dataclasses.replace(self.config, grant_require_root_owned=True)
        with self.assertRaisesRegex(ConfigError, "root"):
            Gateway(cfg)

    def test_process_replacement_does_not_renew_authority(self):
        self.regrant(max_sessions=1)
        gw = Gateway(self.config)
        self.ok(gw.call("session_status"))
        gw.close()
        with self.assertRaisesRegex(ConfigError, "already been used"):
            Gateway(self.config)                     # reconnection / replacement process

    def test_session_bounded_by_grant_not_after(self):
        now = datetime.now(timezone.utc)
        self.regrant(not_before=fmt_time(now - timedelta(seconds=5)), not_after=fmt_time(now + timedelta(seconds=2)))
        gw = self.make_gateway()
        self.assertLessEqual(gw.session.ttl_s, 2.5)    # config TTL is 3600 s
        deadline = time.monotonic() + 10
        while gw.session.state == "active" and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertEqual(gw.session.state, "expired")
        self.err(gw.call("workspace_list", {}), "session_inactive")

    def test_owner_revocation_by_removing_grant(self):
        gw = self.make_gateway()
        r = self.ok(run(gw, "sleep", ["20"]))
        pid = gw.executor.get(gw.session.id, r["job_id"]).proc.pid
        os.unlink(self.grant_path)                    # owner revokes
        self.err(gw.call("workspace_list", {}), "session_inactive")
        self.assertEqual(self.ok(gw.call("session_status"))["end_reason"], "grant_revoked")
        self.assertTrue(gone(pid))

    def test_owner_revocation_stops_workers_without_further_requests(self):
        gw = self.make_gateway()
        r = self.ok(run(gw, "sleep", ["20"]))
        job = gw.executor.get(gw.session.id, r["job_id"])
        os.unlink(self.grant_path)
        self.assertTrue(gw.session.wait_ended(10), "watcher did not revoke the session")
        self.assertTrue(job.done.wait(10))
        self.assertEqual((job.state, job.containment), ("session_terminated", "verified"))
        ended = [x for x in self.audit_records() if x["event"] == "session_ended"]
        self.assertEqual(ended[-1]["data"]["reason"], "grant_revoked")

    def test_owner_revocation_by_replacing_grant(self):
        gw = self.make_gateway()
        self.regrant()                                 # any change to the file revokes
        self.err(gw.call("file_read", {"path": "data.txt"}), "session_inactive")

    def test_scopes_limit_tools_and_commands(self):
        self.regrant(scopes=["workspace_read"])
        gw = self.make_gateway()
        self.ok(gw.call("file_read", {"path": "data.txt"}))
        self.err(gw.call("file_write", {"path": "x.txt", "content": "x"}), "scope_denied")
        self.err(run(gw, "echo", ["x"]), "scope_denied")
        self.assertFalse((self.ws / "x.txt").exists())

    def test_command_access_level_requires_scope(self):
        self.regrant(scopes=["command_execute"])
        gw = self.make_gateway()
        self.ok(run(gw, "echo", ["x"], wait_s=10))                 # access: none
        self.err(run(gw, "wc-bytes", ["data.txt"]), "scope_denied")  # access: read_workspace


# ---------------------------------------------------------------- GW-003 ----
class GW003FaultLatchTests(GatewayTestCase):
    def wait_stopped(self, gw):
        self.assertTrue(gw.wait_fault_stop(15), "emergency stop did not complete")
        self.assertNotEqual(gw.session.state, "active")

    def test_failed_request_audit_latches_and_stops_session(self):
        gw = self.make_gateway()
        r = self.ok(run(gw, "sleep", ["20"]))
        pid = gw.executor.get(gw.session.id, r["job_id"]).proc.pid
        real = gw.audit.record
        with mock.patch.object(gw.audit, "record",
                               side_effect=lambda e, *a, **k: (_ for _ in ()).throw(AuditError("synthetic"))
                               if e == "tool_request" else real(e, *a, **k)):
            self.err(gw.call("workspace_list", {}), "audit_unavailable")
        self.wait_stopped(gw)
        self.assertTrue(gone(pid))
        self.err(gw.call("session_status"), "security_fault")

    def test_real_audit_write_failure_latches(self):
        gw = self.make_gateway()
        os.close(gw.audit._fd)                       # simulate the log becoming unwritable
        gw.audit._fd = os.open(os.devnull, os.O_RDONLY)
        self.err(gw.call("workspace_list", {}), "audit_unavailable")
        self.assertIsNotNone(gw.audit.failed)
        self.wait_stopped(gw)
        with self.assertRaises(AuditError):
            gw.audit.record("anything")              # stays latched

    def test_async_worker_completion_audit_failure_latches(self):
        gw = self.make_gateway()
        real = gw.audit.record

        def failing(event, *a, **kw):
            if event == "command_finished":
                raise AuditError("synthetic")
            return real(event, *a, **kw)

        with mock.patch.object(gw.audit, "record", side_effect=failing):
            r = self.ok(run(gw, "echo", ["x"]))
            job = gw.executor.get(gw.session.id, r["job_id"])
            self.assertTrue(job.done.wait(10))
            deadline = time.monotonic() + 5
            while gw.fault is None and time.monotonic() < deadline:
                time.sleep(0.05)
        self.assertIn("worker completion", gw.fault)
        self.wait_stopped(gw)

    def test_fault_latch_is_idempotent_and_thread_safe(self):
        gw = self.make_gateway()
        threads = [threading.Thread(target=gw._latch_fault, args=(f"r{i}",)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.wait_stopped(gw)
        self.assertEqual(len([r for r in self.audit_records() if r["event"] == "security_fault"]), 1)


# ---------------------------------------------------------------- GW-004 ----
class GW004ProcessLaunchTests(GatewayTestCase):
    def test_no_preexec_fn_and_launcher_chain(self):
        gw = self.make_gateway()
        captured = {}
        real = subprocess.Popen

        def spy(*a, **kw):
            captured.update(kw, argv=a[0])
            return real(*a, **kw)

        with mock.patch.object(worker_mod.subprocess, "Popen", side_effect=spy):
            self.ok(run(gw, "echo", ["x"], wait_s=10))
        self.assertIsNone(captured.get("preexec_fn"))
        self.assertEqual(captured["umask"], 0o027)
        self.assertTrue(captured["start_new_session"])
        self.assertIs(captured["shell"], False)
        self.assertEqual(captured["argv"][:2], ["/usr/bin/setpriv", "--no-new-privs"])
        self.assertIn("/usr/bin/prlimit", captured["argv"])

    def test_restrictions_still_applied(self):
        gw = self.make_gateway()
        status = dict(line.split(":", 1) for line in self.ok(run(gw, "proc-status", wait_s=10))["stdout"].splitlines())
        status = {k: v.split() for k, v in status.items()}
        self.assertEqual(status["NoNewPrivs"], ["1"])
        self.assertEqual(status["CapAmb"] if "CapAmb" in status else ["0000000000000000"], ["0000000000000000"])
        limits = self.ok(run(gw, "proc-limits", wait_s=10))["stdout"]
        lim = gw.limits
        expect = {"Max cpu time": str(lim.cpu_seconds), "Max file size": str(lim.file_size_bytes),
                  "Max open files": str(lim.open_files), "Max address space": str(lim.address_space_bytes),
                  "Max core file size": "0"}
        for line in limits.splitlines():
            for name, value in expect.items():
                if line.startswith(name + " "):
                    self.assertEqual(line[len(name):].split()[:2], [value, value], line)
        self.assertEqual(len(limits.splitlines()), 5)

    def test_launcher_unavailable_fails_closed(self):
        with mock.patch.object(worker_mod, "SETPRIV", "/nonexistent/setpriv"):
            gw = self.make_gateway()
            self.assertFalse(self.ok(gw.call("session_status"))["isolation"]["launcher_ok"])
            self.err(run(gw, "echo", ["x"]), "isolation_unavailable")
        self.assertEqual(len(gw.executor._jobs), 0)


# ---------------------------------------------------------------- GW-005 ----
class GW005TerminationTests(GatewayTestCase):
    limit_overrides = {"containment_timeout_s": 1}

    def start_raw(self, gw, argv, timeout=30):
        # Bypasses the command policy on purpose to exercise the worker with a
        # process tree that approved commands cannot produce.
        with gw.session.admit():
            return gw.executor.start(gw.session.id, "test-tree", argv, timeout)

    def test_descendants_in_group_are_killed_and_verified(self):
        gw = self.make_gateway()
        job = self.start_raw(gw, ["/usr/bin/sh", "-c", "/usr/bin/sleep 30 & /usr/bin/sleep 30 & wait"])
        time.sleep(0.2)
        gw.executor.cancel(gw.session.id, job.id)
        snap = job.snapshot()
        self.assertEqual(snap["termination"]["requested"], True)
        self.assertEqual(snap["termination"]["containment"], "verified")
        with self.assertRaises(ProcessLookupError):
            os.killpg(job.proc.pid, 0)

    def test_background_descendant_of_completed_job_is_killed(self):
        gw = self.make_gateway()
        job = self.start_raw(gw, ["/usr/bin/sh", "-c", "/usr/bin/sleep 30 >/dev/null 2>&1 & echo done"])
        self.assertTrue(job.done.wait(10))
        self.assertEqual((job.state, job.containment), ("completed", "verified"))
        with self.assertRaises(ProcessLookupError):
            os.killpg(job.proc.pid, 0)
        self.assertIsNone(gw.fault)

    def test_escaped_descendant_is_reported_unverified_and_latches_fault(self):
        gw = self.make_gateway()
        # The shell lingers 1 s so the background child has certainly left the
        # process group (setsid) before the leader exits.
        job = self.start_raw(gw, ["/usr/bin/sh", "-c", "/usr/bin/setsid /usr/bin/sleep 5 & /usr/bin/sleep 1; echo started"])
        self.assertTrue(job.done.wait(15))
        self.assertEqual(job.containment, "unverified")
        deadline = time.monotonic() + 5
        while gw.fault is None and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertIn("containment unverified", gw.fault)
        self.assertTrue(gw.wait_fault_stop(15))
        time.sleep(4)  # let the synthetic escaped sleep finish on its own

    def test_status_distinguishes_requested_from_verified(self):
        gw = self.make_gateway()
        r = self.ok(run(gw, "echo", ["x"], wait_s=10))
        self.assertEqual(r["termination"], {"requested": False, "reason": None, "requested_at": None,
                                            "containment": "verified"})


# ---------------------------------------------------------------- GW-006 ----
class GW006AuditIntegrityTests(GatewayTestCase):
    def test_second_writer_refused(self):
        gw = self.make_gateway()
        with self.assertRaisesRegex(AuditError, "in use"):
            AuditLog(self.audit_path)
        with self.assertRaisesRegex(AuditError, "in use"):
            Gateway(self.config)
        self.ok(gw.call("session_status"))

    def test_removed_final_record_detected_by_anchor(self):
        gw = self.make_gateway()
        self.ok(gw.call("session_status"))
        gw.close()
        lines = self.audit_path.read_text().splitlines(keepends=True)
        self.audit_path.write_text("".join(lines[:-1]))
        self.assertTrue(verify_chain(self.audit_path).ok)          # the chain alone cannot tell
        anchor = json.loads(self.anchor_path.read_text())
        r = verify_chain(self.audit_path, anchor["seq"], anchor["hash"])
        self.assertFalse(r.ok)
        self.assertIn("truncated", r.error)
        with self.assertRaisesRegex(AuditError, "truncated"):
            Gateway(self.config)

    def test_checkpoint_mismatch_detected(self):
        gw = self.make_gateway()
        seq, _ = gw.audit.checkpoint
        gw.close()
        self.assertFalse(verify_chain(self.audit_path, seq, "f" * 64).ok)

    def test_concurrent_writers_in_process_keep_a_single_chain(self):
        gw = self.make_gateway()
        n = 200

        def writer(k):
            for i in range(n // 8):
                gw.audit.record("synthetic_concurrency", session=gw.session.id, k=k, i=i)

        threads = [threading.Thread(target=writer, args=(k,)) for k in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        gw.close()
        r = verify_chain(self.audit_path)
        self.assertTrue(r.ok, r.error)
        self.assertEqual(len([x for x in self.audit_records() if x["event"] == "synthetic_concurrency"]), n)

    def test_checkpoints_mirrored_to_independent_stream(self):
        import io
        import contextlib
        cfg = dataclasses.replace(self.config, audit_mirror_stderr=True)
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            gw = Gateway(cfg)
            self.ok(gw.call("session_status"))
            gw.close()
        mirrored = [json.loads(line[len("AUDIT "):]) for line in buf.getvalue().splitlines() if line.startswith("AUDIT ")]
        last = mirrored[-1]
        self.assertTrue(verify_chain(self.audit_path, last["seq"], last["hash"]).ok)


# ---------------------------------------------------------------- GW-007 ----
class GW007PolicyTrustTests(GatewayTestCase):
    def load(self, entry, trust="development"):
        return CommandPolicy.from_dict({"version": 1, "commands": {"x": entry}}, self.ws, 60, trust=trust)

    def test_access_level_is_mandatory_and_consistent(self):
        with self.assertRaisesRegex(ConfigError, "access"):
            self.load({"executable": "/usr/bin/echo"})
        with self.assertRaisesRegex(ConfigError, "access"):
            self.load({"executable": "/usr/bin/echo", "access": "network"})
        with self.assertRaisesRegex(ConfigError, "workspace access"):
            self.load({"executable": "/usr/bin/wc", "access": "none",
                       "args": {"kind": "workspace_path", "min": 1, "max": 1}})

    def test_sha256_pinning(self):
        good = file_sha256("/usr/bin/echo")
        self.load({"executable": "/usr/bin/echo", "access": "none", "sha256": good})
        with self.assertRaisesRegex(ConfigError, "does not match"):
            self.load({"executable": "/usr/bin/echo", "access": "none", "sha256": "0" * 64})

    def test_strict_trust_requires_pin_and_root_ownership(self):
        with self.assertRaisesRegex(ConfigError, "sha256|root"):
            self.load({"executable": "/usr/bin/echo", "access": "none"}, trust="strict")
        entry = {"executable": "/usr/bin/echo", "access": "none", "sha256": file_sha256("/usr/bin/echo")}
        if all(os.stat(p).st_uid == 0 for p in ("/usr/bin/echo", "/usr/bin", "/usr", "/")):
            self.load(entry, trust="strict")
        else:  # inside the managed sandbox host root appears as an unmapped UID
            with self.assertRaisesRegex(ConfigError, "not owned by root"):
                self.load(entry, trust="strict")

    def test_executable_in_writable_location_rejected(self):
        copy = self.base / "control" / "mytrue"
        shutil.copy("/usr/bin/true", copy)
        os.chmod(copy, 0o755)
        with self.assertRaisesRegex(ConfigError, "writable"):
            self.load({"executable": str(copy), "access": "none"})

    def test_changed_executable_denied_at_execution(self):
        gw = self.make_gateway()
        spec = gw.policy.get("echo")
        tampered = dataclasses.replace(spec, fingerprint=spec.fingerprint[:-1] + (spec.fingerprint[-1] + 1,))
        with self.assertRaisesRegex(GatewayError, "changed"):
            gw.policy.verify_unchanged(tampered)
        gw.policy._commands["echo"] = tampered
        self.err(run(gw, "echo", ["x"]), "policy_denied")
        self.assertEqual(len(gw.executor._jobs), 0)

    def test_command_list_reports_capabilities(self):
        gw = self.make_gateway()
        listing = {c["command"]: c for c in self.ok(gw.call("command_list"))["commands"]}
        self.assertEqual(listing["wc-bytes"]["access"], "read_workspace")
        self.assertEqual(listing["echo"]["access"], "none")


# ---------------------------------------------------------------- GW-008 ----
class GW008BudgetRequestTests(GatewayTestCase):
    limit_overrides = {"max_session_requests": 3}

    def test_request_budget(self):
        gw = self.make_gateway()
        for _ in range(3):
            self.ok(gw.call("workspace_list", {}))
        self.err(gw.call("workspace_list", {}), "budget_exhausted")
        self.ok(gw.call("session_status"))  # status stays available


class GW008BudgetExecutionTests(GatewayTestCase):
    limit_overrides = {"max_session_command_seconds": 5, "max_session_commands": 2, "max_timeout_s": 30}

    def test_execution_time_reservation_and_refund(self):
        gw = self.make_gateway()
        a = self.ok(run(gw, "sleep", ["20"], timeout_s=3))
        self.err(run(gw, "sleep", ["1"], timeout_s=3), "budget_exhausted")   # 3 + 3 > 5 reserved
        self.ok(gw.call("command_cancel", {"job_id": a["job_id"]}))          # refund unused time
        self.ok(run(gw, "echo", ["x"], timeout_s=3, wait_s=10))
        self.err(run(gw, "echo", ["x"], timeout_s=1), "budget_exhausted")    # command count (2)


class GW008BudgetStorageTests(GatewayTestCase):
    limit_overrides = {"max_session_write_bytes": 20, "max_workspace_bytes": 1000, "max_workspace_entries": 50}

    def test_write_budget(self):
        gw = self.make_gateway()
        self.ok(gw.call("file_write", {"path": "a.txt", "content": "x" * 15}))
        self.err(gw.call("file_write", {"path": "b.txt", "content": "x" * 10}), "budget_exhausted")
        self.assertFalse((self.ws / "b.txt").exists())

    def test_workspace_size_and_entry_limits(self):
        gw = self.make_gateway()
        (self.ws / "big.bin").write_bytes(b"\0" * 990)
        self.err(gw.call("file_write", {"path": "c.txt", "content": "x" * 15}), "budget_exhausted")
        os.unlink(self.ws / "big.bin")
        for i in range(60):
            (self.ws / f"f{i}").touch()
        self.err(gw.call("file_write", {"path": "d.txt", "content": "x"}), "budget_exhausted")


# ---------------------------------------------------------------- GW-009 ----
class GW009SensitiveInfoTests(GatewayTestCase):
    def test_text_arguments_redacted_in_audit(self):
        gw = self.make_gateway()
        marker = "synthetic-sensitive-arg-91"
        self.ok(run(gw, "echo-any", [marker], wait_s=10))
        gw.close()
        text = self.audit_path.read_text()
        self.assertNotIn(marker, text)
        started = [r for r in self.audit_records() if r["event"] == "command_started"][0]
        self.assertEqual(started["data"]["args"], [{"redacted": True, "len": len(marker)}])
        self.assertNotIn("argv", started["data"])

    def test_path_digest_mode(self):
        cfg = dataclasses.replace(self.config, audit_paths="digest")
        gw = Gateway(cfg)
        self.ok(gw.call("file_read", {"path": "notes/hello.txt"}))
        gw.close()
        self.assertNotIn("notes/hello.txt", self.audit_path.read_text())

    def test_output_screening_redacts_file_and_command_output(self):
        gw = self.make_gateway()
        (self.ws / "conf.txt").write_text(f"region=x\nkey={SYNTHETIC_AWS_KEY}\n")
        r = self.ok(gw.call("file_read", {"path": "conf.txt"}))
        self.assertNotIn(SYNTHETIC_AWS_KEY, r["content"])
        self.assertIn("[REDACTED:aws_access_key_id]", r["content"])
        self.assertEqual(r["screening"]["findings"], {"aws_access_key_id": 1})
        c = self.ok(run(gw, "echo-any", [SYNTHETIC_AWS_KEY], wait_s=10))
        self.assertNotIn(SYNTHETIC_AWS_KEY, c["stdout"])
        self.assertEqual(c["screening"]["findings"], {"aws_access_key_id": 1})
        gw.close()
        self.assertNotIn(SYNTHETIC_AWS_KEY, self.audit_path.read_text())

    def test_block_mode(self):
        cfg = dataclasses.replace(self.config, output_screening="block")
        gw = Gateway(cfg)
        (self.ws / "conf.txt").write_text(f"{SYNTHETIC_AWS_KEY}\n")
        self.err(gw.call("file_read", {"path": "conf.txt"}), "output_blocked")
        c = self.ok(run(gw, "echo-any", [SYNTHETIC_AWS_KEY], wait_s=10))
        self.assertEqual(c["stdout"], "")
        self.assertTrue(c["screening"]["blocked"])
        gw.close()


# ---------------------------------------------------------------- GW-010 ----
def fake_creds(uids=(1001, 1001, 1001), gids=(1001, 1001, 1001), groups=(1001,), **caps):
    base = {"CapInh": 0, "CapPrm": 0, "CapEff": 0, "CapBnd": (1 << 41) - 1, "CapAmb": 0}
    base.update(caps)
    return Credentials(uids, gids, groups, base, 0)


class GW010PrivilegedStartupTests(GatewayTestCase):
    allow_privileged = True

    def test_root_and_capabilities_refused(self):
        cases = {
            "uid 0": fake_creds(uids=(0, 0, 0)),
            "setuid-style euid 0": fake_creds(uids=(1001, 0, 1001)),
            "gid 0": fake_creds(gids=(0, 0, 0)),
            "group 0": fake_creds(groups=(1001, 0)),
            "effective caps despite no_new_privs": fake_creds(CapEff=1 << 21, CapPrm=1 << 21),
            "ambient caps": fake_creds(CapAmb=1 << 12),
            "inheritable caps": fake_creds(CapInh=1 << 12),
        }
        for name, creds in cases.items():
            with self.subTest(case=name), self.assertRaisesRegex(ConfigError, "refusing to start"):
                Gateway(self.config, credential_reader=lambda c=creds: c)
        self.assertFalse(self.audit_path.exists() and self.audit_path.stat().st_size)  # nothing admitted

    def test_expected_user_enforced(self):
        cfg = dataclasses.replace(self.config, expected_user=os.geteuid() + 12345)
        with self.assertRaisesRegex(ConfigError, "expected_user"):
            Gateway(cfg, credential_reader=lambda: fake_creds())

    def test_real_identity(self):
        if PRIVILEGED:
            with self.assertRaisesRegex(ConfigError, "refusing to start"):
                Gateway(self.config)
        else:
            gw = self.make_gateway()
            ident = self.ok(gw.call("session_status"))["identity"]
            self.assertEqual(ident["cap_effective"], "0" * 16)
            self.assertNotEqual(ident["uid"], 0)
