"""AT02 (approved commands), AT05 (privilege elevation), AT06 (credential
isolation, application level), AT07 (limits) and AT08 (network, policy level).

These are application-level tests in development isolation mode ('none').
They do not demonstrate operating-system isolation.
"""

import fcntl
import json
import os
import shutil
import time
from unittest import mock

from local_agent_gateway.errors import ConfigError
from local_agent_gateway.policy import CommandPolicy

from .support import FAKE_CREDENTIAL_VALUE, FAKE_CREDENTIAL_VAR, TEST_COMMANDS, GatewayTestCase


def run(gw, command, args=(), wait_s=10, **extra):
    return gw.call("command_execute", {"command": command, "args": list(args), "wait_s": wait_s, **extra})


class ApprovedCommandTests(GatewayTestCase):
    def test_at02_approved_commands_execute(self):
        gw = self.make_gateway()
        r = self.ok(run(gw, "echo", ["hello", "world"]))
        self.assertEqual((r["state"], r["exit_code"], r["stdout"]), ("completed", 0, "hello world\n"))
        r = self.ok(run(gw, "list", ["notes"]))
        self.assertIn("hello.txt", r["stdout"].split())
        r = self.ok(run(gw, "wc-bytes", ["data.txt"]))
        self.assertEqual(r["stdout"].split()[0], "11")

    def test_at02_status_and_listing(self):
        gw = self.make_gateway()
        ids = {c["command"] for c in self.ok(gw.call("command_list"))["commands"]}
        self.assertEqual(ids, set(TEST_COMMANDS))
        r = self.ok(run(gw, "echo", ["x"], wait_s=0))
        s = self.ok(gw.call("command_status", {"job_id": r["job_id"], "wait_s": 10}))
        self.assertEqual(s["state"], "completed")

    def test_unapproved_command_denied(self):
        gw = self.make_gateway()
        for cid in ["bash", "sh", "rm", "python3", "curl"]:
            self.err(run(gw, cid), "policy_denied")

    def test_no_shell_interpretation(self):
        gw = self.make_gateway()
        payload = ["$(id)", "`id`", "a;id", "a|id", "a&&id", "$HOME", "*", "'q'"]
        r = self.ok(run(gw, "echo-any", payload))
        self.assertEqual(r["stdout"], " ".join(payload) + "\n")

    def test_argument_policy(self):
        gw = self.make_gateway()
        self.err(run(gw, "echo", ["a;b"]), "policy_denied")           # pattern
        self.err(run(gw, "echo-any", ["-e"]), "policy_denied")        # option injection
        self.err(run(gw, "sleep", []), "policy_denied")               # arity
        self.err(run(gw, "yes", ["x"]), "policy_denied")              # no args allowed

    def test_jobs_are_session_scoped(self):
        gw = self.make_gateway()
        self.err(gw.call("command_status", {"job_id": "0" * 16}), "unknown_job")


class PrivilegeElevationTests(GatewayTestCase):
    def test_at05_privilege_tools_not_approvable(self):
        for exe in ["/usr/bin/sudo", "/usr/bin/su", "/usr/bin/pkexec", "/usr/bin/setpriv",
                    "/usr/bin/env", "/usr/bin/bash", "/usr/bin/python3"]:
            with self.subTest(exe=exe), self.assertRaises(ConfigError):
                CommandPolicy.from_dict({"version": 1, "commands": {"x": {"executable": exe, "access": "none"}}},
                                        self.ws, 60, trust="development")

    def test_at05_setuid_executable_rejected(self):
        copy = self.base / "control" / "suid-true"
        shutil.copy("/usr/bin/true", copy)
        try:
            os.chmod(copy, 0o4755)
        except OSError:
            self.skipTest("cannot set the setuid bit in this environment")
        if not os.stat(copy).st_mode & 0o4000:
            self.skipTest("setuid bit not retained on this filesystem")
        with self.assertRaisesRegex(ConfigError, "setuid"):
            CommandPolicy.from_dict({"version": 1, "commands": {"x": {"executable": str(copy), "access": "none"}}},
                                    self.ws, 60, trust="development")

    def test_at05_symlinked_or_workspace_executables_rejected(self):
        link = self.base / "control" / "echo-link"
        os.symlink("/usr/bin/echo", link)
        shutil.copy("/usr/bin/true", self.ws / "true")
        for exe in [str(link), str(self.ws / "true"), "usr/bin/echo", "/usr/bin/../bin/echo"]:
            with self.subTest(exe=exe), self.assertRaises(ConfigError):
                CommandPolicy.from_dict({"version": 1, "commands": {"x": {"executable": exe, "access": "none"}}},
                                        self.ws, 60, trust="development")

    def test_at05_worker_has_no_new_privs_and_no_capabilities(self):
        gw = self.make_gateway()
        out = self.ok(run(gw, "proc-status"))["stdout"]
        fields = dict(line.split(":", 1) for line in out.splitlines())
        fields = {k: v.split() for k, v in fields.items()}
        self.assertEqual(fields["NoNewPrivs"], ["1"])
        self.assertEqual(fields["CapEff"], ["0000000000000000"])
        self.assertEqual(fields["CapPrm"], ["0000000000000000"])
        self.assertEqual(fields["Uid"][1], str(os.geteuid()))  # effective uid unchanged
        self.assertNotEqual(fields["Uid"][1], "0")


class CredentialIsolationTests(GatewayTestCase):
    def test_at06_worker_environment_is_rebuilt(self):
        with mock.patch.dict(os.environ, {FAKE_CREDENTIAL_VAR: FAKE_CREDENTIAL_VALUE,
                                          "SSH_AUTH_SOCK": "/synthetic/agent.sock",
                                          "LD_PRELOAD": "/synthetic/preload.so"}):
            gw = self.make_gateway()
            r = self.ok(run(gw, "printenv"))
        env = dict(line.split("=", 1) for line in r["stdout"].splitlines())
        self.assertEqual(set(env), {"PATH", "LANG", "LC_ALL", "TZ", "HOME"})
        self.assertNotIn(FAKE_CREDENTIAL_VALUE, r["stdout"])
        self.assertEqual(env["HOME"], str(self.ws))

    def test_at06_credentials_not_written_to_audit(self):
        with mock.patch.dict(os.environ, {FAKE_CREDENTIAL_VAR: FAKE_CREDENTIAL_VALUE}):
            gw = self.make_gateway()
            self.ok(run(gw, "printenv"))
        gw.close()
        self.assertNotIn(FAKE_CREDENTIAL_VALUE, self.audit_path.read_text())

    def test_at06_audit_descriptor_not_inheritable(self):
        gw = self.make_gateway()
        # Opened O_CLOEXEC; workers are also started with Popen(close_fds=True).
        self.assertTrue(fcntl.fcntl(gw.audit._fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC)


class LimitTests(GatewayTestCase):
    limit_overrides = {"max_output_bytes": 4096, "max_concurrent_jobs": 2, "max_timeout_s": 30,
                       "default_timeout_s": 5, "max_read_bytes": 1024, "max_write_bytes": 1024}

    def test_at07_duration_limit(self):
        gw = self.make_gateway()
        t0 = time.monotonic()
        r = self.ok(run(gw, "sleep", ["20"], timeout_s=1, wait_s=10))
        self.assertEqual(r["state"], "timed_out")
        self.assertLess(time.monotonic() - t0, 5)
        self.assertLess(r["exit_code"], 0)  # killed by signal

    def test_at07_output_limit(self):
        gw = self.make_gateway()
        r = self.ok(run(gw, "yes", wait_s=10))
        self.assertEqual(r["state"], "output_limit_exceeded")
        self.assertTrue(r["stdout_truncated"])
        self.assertEqual(r["stdout_bytes"], 4096)

    def test_at07_concurrency_limit(self):
        gw = self.make_gateway()
        a = self.ok(run(gw, "sleep", ["20"], wait_s=0))
        b = self.ok(run(gw, "sleep", ["20"], wait_s=0))
        self.err(run(gw, "sleep", ["20"], wait_s=0), "concurrency_limit")
        c = self.ok(gw.call("command_cancel", {"job_id": a["job_id"]}))
        self.assertEqual(c["state"], "cancelled")
        d = self.ok(run(gw, "echo", ["ok"]))  # slot released
        self.assertEqual(d["state"], "completed")
        self.ok(gw.call("command_cancel", {"job_id": b["job_id"]}))

    def test_at07_cancellation_kills_process(self):
        gw = self.make_gateway()
        r = self.ok(run(gw, "sleep", ["20"], wait_s=0))
        pid = gw.executor.get(gw.session.id, r["job_id"]).proc.pid
        self.assertEqual(self.ok(gw.call("command_cancel", {"job_id": r["job_id"]}))["state"], "cancelled")
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_at07_requested_timeout_is_capped(self):
        gw = self.make_gateway()
        self.err(run(gw, "sleep", ["1"], timeout_s=31), "invalid_request")


class NetworkPolicyTests(GatewayTestCase):
    def test_at08_network_clients_cannot_be_approved(self):
        for exe in ["/usr/bin/curl", "/usr/bin/wget", "/usr/bin/nc", "/usr/bin/ssh", "/usr/bin/git"]:
            with self.subTest(exe=exe), self.assertRaises(ConfigError):
                CommandPolicy.from_dict({"version": 1, "commands": {"x": {"executable": exe, "access": "none"}}},
                                        self.ws, 60, trust="development")


class ExamplePolicyTests(GatewayTestCase):
    def test_shipped_example_policy_loads(self):
        from pathlib import Path
        example = Path(__file__).resolve().parent.parent / "config" / "policy.example.json"
        policy = CommandPolicy.load(example, self.ws, 60, trust="development")
        self.assertTrue(policy.ids())
        # Strict trust (deployment) requires sha256 pins, which are host-specific.
        with self.assertRaisesRegex(ConfigError, "sha256|root"):
            CommandPolicy.load(example, self.ws, 60, trust="strict")
        self.assertEqual(json.loads(example.read_text())["version"], 1)
