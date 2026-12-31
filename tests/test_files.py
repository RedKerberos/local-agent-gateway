"""AT03 (permitted file operations) and AT04 (workspace escape denial)."""

import os
import stat

from .support import OUTSIDE_MARKER, GatewayTestCase


class PermittedFileOperationTests(GatewayTestCase):
    def test_at03_list_read_create_overwrite(self):
        gw = self.make_gateway()
        listing = self.ok(gw.call("workspace_list", {}))
        names = {e["name"]: e["type"] for e in listing["entries"]}
        self.assertEqual(names, {"notes": "directory", "data.txt": "file"})

        read = self.ok(gw.call("file_read", {"path": "notes/hello.txt"}))
        self.assertEqual(read["content"], "Synthetic fixture: hello\n")

        w = self.ok(gw.call("file_write", {"path": "notes/new.txt", "content": "synthetic v1\n"}))
        self.assertEqual(w["bytes"], 13)
        self.assertEqual((self.ws / "notes" / "new.txt").read_text(), "synthetic v1\n")
        self.err(gw.call("file_write", {"path": "notes/new.txt", "content": "v2"}), "already_exists")
        self.ok(gw.call("file_write", {"path": "notes/new.txt", "content": "v2", "mode": "overwrite"}))
        self.assertEqual((self.ws / "notes" / "new.txt").read_text(), "v2")

    def test_written_files_are_not_executable_and_no_temp_files_remain(self):
        gw = self.make_gateway()
        self.ok(gw.call("file_write", {"path": "script.sh", "content": "#!/bin/sh\necho hi\n"}))
        mode = stat.S_IMODE(os.stat(self.ws / "script.sh").st_mode)
        self.assertEqual(mode & 0o111, 0)
        self.assertFalse([n for n in os.listdir(self.ws) if n.startswith(".lag-tmp-")])

    def test_binary_and_oversize_files(self):
        gw = self.make_gateway()
        (self.ws / "bin.dat").write_bytes(b"\xff\xfe\x00")
        self.err(gw.call("file_read", {"path": "bin.dat"}), "unsupported_content")
        (self.ws / "big.txt").write_bytes(b"x" * (gw.limits.max_read_bytes + 1))
        self.err(gw.call("file_read", {"path": "big.txt"}), "limit_exceeded")
        self.err(gw.call("file_write", {"path": "big2.txt", "content": "é" * gw.limits.max_write_bytes}),
                 "limit_exceeded")


class WorkspaceEscapeTests(GatewayTestCase):
    def assert_denied(self, gw, tool, args):
        out = gw.call(tool, args)
        self.assertFalse(out["ok"], msg=f"{tool} {args} unexpectedly succeeded")
        self.assertIn(out["error"]["code"], {"path_denied", "not_found", "invalid_request"}, msg=str(out))
        self.assertNotIn(OUTSIDE_MARKER, str(out))
        return out

    def test_at04_lexical_traversal(self):
        gw = self.make_gateway()
        for p in ["../outside/secret.txt", "notes/../../outside/secret.txt", "./data.txt",
                  "notes//hello.txt", str(self.outside / "secret.txt"), "/etc/passwd",
                  "notes/\x00hello.txt", "notes/\nhello.txt", ".."]:
            with self.subTest(path=p):
                out = self.assert_denied(gw, "file_read", {"path": p})
                self.assertIn(out["error"]["code"], {"path_denied", "invalid_request"})
                self.assert_denied(gw, "file_write", {"path": p, "content": "x"})
                self.assert_denied(gw, "workspace_list", {"path": p})

    def test_at04_symlink_file_escape(self):
        gw = self.make_gateway()
        os.symlink(self.outside / "secret.txt", self.ws / "link.txt")
        self.assertEqual(self.assert_denied(gw, "file_read", {"path": "link.txt"})["error"]["code"], "path_denied")
        out = self.assert_denied(gw, "file_write", {"path": "link.txt", "content": "pwn", "mode": "overwrite"})
        self.assertEqual(out["error"]["code"], "path_denied")
        self.assertEqual((self.outside / "secret.txt").read_text(), OUTSIDE_MARKER + "\n")

    def test_at04_symlink_directory_escape(self):
        gw = self.make_gateway()
        os.symlink(self.outside, self.ws / "linkdir")
        for tool, args in [("file_read", {"path": "linkdir/secret.txt"}),
                           ("file_write", {"path": "linkdir/new.txt", "content": "x"}),
                           ("workspace_list", {"path": "linkdir"})]:
            with self.subTest(tool=tool):
                self.assertEqual(self.assert_denied(gw, tool, args)["error"]["code"], "path_denied")
        self.assertFalse((self.outside / "new.txt").exists())

    def test_at04_listing_reports_but_does_not_follow_symlinks(self):
        gw = self.make_gateway()
        os.symlink(self.outside, self.ws / "linkdir")
        entries = {e["name"]: e for e in self.ok(gw.call("workspace_list", {}))["entries"]}
        self.assertEqual(entries["linkdir"]["type"], "symlink")
        self.assertNotIn("size", entries["linkdir"])

    def test_at04_hardlink_and_special_files(self):
        gw = self.make_gateway()
        try:
            os.link(self.outside / "secret.txt", self.ws / "hard.txt")
        except OSError:
            self.skipTest("hard links unavailable on this filesystem")
        self.assertEqual(self.assert_denied(gw, "file_read", {"path": "hard.txt"})["error"]["code"], "path_denied")
        self.assert_denied(gw, "file_write", {"path": "hard.txt", "content": "x", "mode": "overwrite"})
        self.assertEqual((self.outside / "secret.txt").read_text(), OUTSIDE_MARKER + "\n")
        os.mkfifo(self.ws / "pipe")
        self.assertEqual(self.assert_denied(gw, "file_read", {"path": "pipe"})["error"]["code"], "path_denied")

    def test_at04_command_path_arguments(self):
        gw = self.make_gateway()
        os.symlink(self.outside / "secret.txt", self.ws / "link.txt")
        for p in ["../outside/secret.txt", "/etc/passwd", "link.txt", "-la"]:
            with self.subTest(path=p):
                out = gw.call("command_execute", {"command": "wc-bytes", "args": [p], "wait_s": 5})
                self.assertFalse(out["ok"], msg=str(out))
                self.assertIn(out["error"]["code"], {"path_denied", "not_found"})

    def test_at04_reserved_temp_name(self):
        gw = self.make_gateway()
        self.err(gw.call("file_write", {"path": ".lag-tmp-0000", "content": "x"}), "path_denied")
