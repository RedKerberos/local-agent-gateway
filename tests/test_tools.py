"""AT01 (tool catalogue, in-process), schema bounds and envelopes."""

import unittest

from local_agent_gateway.schema import validate

from .support import GatewayTestCase

EXPECTED_TOOLS = {
    "session_status", "session_terminate", "workspace_list", "file_read", "file_write",
    "command_list", "command_execute", "command_status", "command_cancel",
}


def _walk(schema, path="$"):
    yield path, schema
    for k, sub in schema.get("properties", {}).items():
        yield from _walk(sub, f"{path}.{k}")
    if "items" in schema:
        yield from _walk(schema["items"], f"{path}[]")


class ToolCatalogueTests(GatewayTestCase):
    def test_at01_exposes_intended_tools(self):
        gw = self.make_gateway()
        names = {t["name"] for t in gw.list_tools()}
        self.assertEqual(names, EXPECTED_TOOLS)

    def test_schemas_are_explicit_and_bounded(self):
        gw = self.make_gateway()
        for tool in gw.list_tools():
            self.assertTrue(tool["description"])
            for path, s in _walk(tool["inputSchema"]):
                with self.subTest(tool=tool["name"], path=path):
                    if s["type"] == "object":
                        self.assertIs(s["additionalProperties"], False)
                    if s["type"] == "string":
                        self.assertIn("maxLength", s)
                    if s["type"] == "array":
                        self.assertIn("maxItems", s)
                    if s["type"] == "integer":
                        self.assertIn("maximum", s)

    def test_no_tool_accepts_executable_or_shell_fields(self):
        gw = self.make_gateway()
        forbidden = {"executable", "shell", "script", "cmdline", "env", "cwd", "user"}
        for tool in gw.list_tools():
            self.assertFalse(forbidden & set(tool["inputSchema"]["properties"]), tool["name"])

    def test_unknown_tool_and_invalid_arguments(self):
        gw = self.make_gateway()
        self.err(gw.call("shell_exec", {"cmd": "id"}), "unknown_tool")
        self.err(gw.call("file_read", {}), "invalid_request")
        self.err(gw.call("file_read", {"path": "x", "extra": 1}), "invalid_request")
        self.err(gw.call("file_read", {"path": 5}), "invalid_request")
        self.err(gw.call("command_execute", {"command": "echo", "args": ["a"] * 17}), "invalid_request")
        self.err(gw.call("command_execute", {"command": "echo", "timeout_s": 10**6}), "invalid_request")
        self.err(gw.call("command_status", {"job_id": "../../etc"}), "invalid_request")

    def test_envelope_shape(self):
        gw = self.make_gateway()
        out = gw.call("session_status")
        self.assertEqual(set(out), {"ok", "tool", "request_id", "result"})
        self.assertEqual(out["result"]["state"], "active")
        bad = gw.call("file_read", {"path": "missing.txt"})
        self.assertEqual(set(bad), {"ok", "tool", "request_id", "error"})
        self.assertEqual(set(bad["error"]), {"code", "message"})


class SchemaValidatorTests(unittest.TestCase):
    def test_rejects_bool_as_integer_and_applies_defaults(self):
        s = {"type": "object", "additionalProperties": False,
             "properties": {"n": {"type": "integer", "maximum": 5, "default": 1}}}
        self.assertEqual(validate(s, {}), {"n": 1})
        with self.assertRaises(Exception):
            validate(s, {"n": True})

    def test_unsupported_or_unbounded_schemas_fail_closed(self):
        with self.assertRaises(ValueError):
            validate({"type": "string"}, "x")  # no maxLength
        with self.assertRaises(ValueError):
            validate({"type": "object", "properties": {}}, {})  # open object
        with self.assertRaises(ValueError):
            validate({"type": "string", "maxLength": 3, "format": "uri"}, "x")
