"""Workspace confinement for file operations.

Paths are validated lexically (relative, no ``..``, no empty or ``.``
components, no control characters) and then opened component by component
with ``O_NOFOLLOW`` relative to directory file descriptors, starting from the
workspace root. Symbolic links are therefore never followed, anywhere in the
path, and a component swapped for a symlink during the walk causes a denial
rather than an escape.

Additional rules:

* only regular files may be read or written (no FIFOs, devices or sockets);
* files with more than one hard link are refused, so a pre-existing hard link
  to a file outside the workspace cannot be used to read or modify it;
* writes go to a temporary file that is atomically renamed into place, and
  new files are created with mode 0640 (never executable).

This is an application-level control. In deployment it is complemented by
OS-level confinement (separate account, systemd sandboxing, bubblewrap).
"""

from __future__ import annotations

import errno
import hashlib
import os
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .errors import GatewayError

_O_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_O_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY
_O_TMP = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
TMP_PREFIX = ".lag-tmp-"
FILE_MODE = 0o640


def _denied(message: str) -> GatewayError:
    return GatewayError("path_denied", message)


def _kind(mode: int) -> str:
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "directory"
    if stat.S_ISLNK(mode):
        return "symlink"
    return "other"


class Workspace:
    def __init__(self, root: Path, max_path_length: int = 1024) -> None:
        st = os.lstat(root)
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError("workspace root must be a directory")
        self.root = Path(root)
        self.max_path_length = max_path_length

    # -- lexical validation -------------------------------------------------
    def parts(self, rel: str) -> list[str]:
        if not isinstance(rel, str):
            raise _denied("path must be a string")
        if len(rel.encode("utf-8", "surrogatepass")) > self.max_path_length:
            raise _denied("path too long")
        if any(ord(c) < 32 or ord(c) == 127 for c in rel):
            raise _denied("path contains control characters")
        if rel.startswith("/"):
            raise _denied("absolute paths are not permitted; use a workspace-relative path")
        if rel in ("", "."):
            return []
        comps = rel.split("/")
        if comps[-1] == "":  # tolerate a single trailing slash
            comps.pop()
        for c in comps:
            if c in ("", ".", ".."):
                raise _denied("path must not contain empty, '.' or '..' components")
            if len(c.encode("utf-8", "surrogatepass")) > 255:
                raise _denied("path component too long")
        return comps

    @staticmethod
    def display(comps: list[str]) -> str:
        return "/".join(comps) if comps else "."

    # -- descriptor walk ----------------------------------------------------
    @contextmanager
    def _dir_fd(self, comps: list[str]) -> Iterator[int]:
        fd = os.open(self.root, _O_DIR)
        try:
            for c in comps:
                try:
                    nfd = os.open(c, _O_DIR, dir_fd=fd)
                except FileNotFoundError:
                    raise GatewayError("not_found", "directory not found") from None
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise _denied("path component is a symbolic link or not a directory") from None
                    if exc.errno == errno.EACCES:
                        raise _denied("permission denied") from None
                    raise GatewayError("io_error", f"cannot open directory ({errno.errorcode.get(exc.errno, 'error')})") from None
                os.close(fd)
                fd = nfd
            yield fd
        finally:
            os.close(fd)

    def _lstat_entry(self, dfd: int, name: str) -> os.stat_result | None:
        try:
            return os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            return None

    # -- operations ---------------------------------------------------------
    def list_dir(self, rel: str, max_entries: int) -> dict:
        comps = self.parts(rel)
        with self._dir_fd(comps) as dfd:
            names = sorted(os.listdir(dfd))
            truncated = len(names) > max_entries
            entries = []
            for name in names[:max_entries]:
                st = self._lstat_entry(dfd, name)
                if st is None:
                    continue
                entry = {"name": name, "type": _kind(st.st_mode)}
                if stat.S_ISREG(st.st_mode):
                    entry["size"] = st.st_size
                entries.append(entry)
        return {"path": self.display(comps), "entries": entries, "truncated": truncated,
                "total_entries": len(names)}

    def read_file(self, rel: str, max_bytes: int) -> tuple[str, bytes]:
        comps = self.parts(rel)
        if not comps:
            raise _denied("path refers to the workspace root, not a file")
        with self._dir_fd(comps[:-1]) as dfd:
            try:
                fd = os.open(comps[-1], _O_READ, dir_fd=dfd)
            except FileNotFoundError:
                raise GatewayError("not_found", "file not found") from None
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise _denied("symbolic links are not followed") from None
                if exc.errno == errno.EACCES:
                    raise _denied("permission denied") from None
                raise GatewayError("io_error", "cannot open file") from None
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise _denied(f"not a regular file ({_kind(st.st_mode)})")
                if st.st_nlink != 1:
                    raise _denied("hard-linked files are not permitted")
                if st.st_size > max_bytes:
                    raise GatewayError("limit_exceeded", f"file exceeds the {max_bytes}-byte read limit")
                chunks, total = [], 0
                while True:
                    chunk = os.read(fd, min(65536, max_bytes + 1 - total))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > max_bytes:
                        raise GatewayError("limit_exceeded", f"file exceeds the {max_bytes}-byte read limit")
            finally:
                os.close(fd)
        return self.display(comps), b"".join(chunks)

    def write_file(self, rel: str, data: bytes, overwrite: bool) -> str:
        comps = self.parts(rel)
        if not comps:
            raise _denied("path refers to the workspace root, not a file")
        name = comps[-1]
        if name.startswith(TMP_PREFIX):
            raise _denied("reserved file name")
        with self._dir_fd(comps[:-1]) as dfd:
            st = self._lstat_entry(dfd, name)
            if st is not None:
                if not stat.S_ISREG(st.st_mode):
                    raise _denied(f"target exists and is not a regular file ({_kind(st.st_mode)})")
                if st.st_nlink != 1:
                    raise _denied("hard-linked files are not permitted")
                if not overwrite:
                    raise GatewayError("already_exists", "file exists; use mode 'overwrite' to replace it")
            tmp = TMP_PREFIX + secrets.token_hex(8)
            try:
                fd = os.open(tmp, _O_TMP, FILE_MODE, dir_fd=dfd)
            except OSError as exc:
                if exc.errno == errno.EACCES:
                    raise _denied("permission denied") from None
                raise GatewayError("io_error", "cannot create file") from None
            try:
                try:
                    os.fchmod(fd, FILE_MODE)  # independent of the process umask
                    view = memoryview(data)
                    while view:
                        n = os.write(fd, view)
                        view = view[n:]
                    os.fsync(fd)
                finally:
                    os.close(fd)
                if overwrite:
                    # rename() replaces the directory entry; it never follows a
                    # symlink that might have been substituted for the target.
                    os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
                else:
                    # link() fails if the name exists: atomic create-only.
                    os.link(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
                    os.unlink(tmp, dir_fd=dfd)
            except FileExistsError:
                os.unlink(tmp, dir_fd=dfd)
                raise GatewayError("already_exists", "file exists; use mode 'overwrite' to replace it") from None
            except GatewayError:
                raise
            except OSError:
                try:
                    os.unlink(tmp, dir_fd=dfd)
                except OSError:
                    pass
                raise GatewayError("io_error", "write failed") from None
        return self.display(comps)

    def usage(self, max_entries: int) -> int:
        """Total size in bytes of regular files in the workspace (GW-008).

        Walks directory descriptors without following symlinks. Fails closed
        (``budget_exhausted``) if the workspace holds more than ``max_entries``
        entries, so the walk itself stays bounded.
        """
        total, seen = 0, 0
        stack = [os.open(self.root, _O_DIR)]
        try:
            while stack:
                dfd = stack.pop()
                try:
                    for name in os.listdir(dfd):
                        seen += 1
                        if seen > max_entries:
                            raise GatewayError("budget_exhausted", "workspace entry limit reached")
                        st = self._lstat_entry(dfd, name)
                        if st is None:
                            continue
                        if stat.S_ISREG(st.st_mode):
                            total += st.st_size
                        elif stat.S_ISDIR(st.st_mode):
                            try:
                                stack.append(os.open(name, _O_DIR, dir_fd=dfd))
                            except OSError:
                                raise GatewayError("io_error", "cannot measure workspace usage") from None
                finally:
                    os.close(dfd)
        finally:
            for fd in stack:
                os.close(fd)
        return total

    def check_exec_path(self, rel: str) -> str:
        """Validate a path argument for an approved command.

        Returns a ``./``-prefixed relative path (so it can never be parsed as
        an option) to be resolved against the worker's working directory, the
        workspace root. Symbolic links, special files and hard-linked files
        are refused. A residual time-of-check/time-of-use window remains
        between this check and the command opening the path; see
        docs/threat-model.md.
        """
        comps = self.parts(rel)
        if not comps:
            return "."
        with self._dir_fd(comps[:-1]) as dfd:
            st = self._lstat_entry(dfd, comps[-1])
        if st is None:
            raise GatewayError("not_found", f"path argument not found: {self.display(comps)[:200]}")
        if stat.S_ISLNK(st.st_mode):
            raise _denied("symbolic links are not permitted as command arguments")
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise _denied("only regular files and directories are permitted as command arguments")
        if stat.S_ISREG(st.st_mode) and st.st_nlink != 1:
            raise _denied("hard-linked files are not permitted")
        return "./" + "/".join(comps)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
