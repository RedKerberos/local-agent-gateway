# Known limitations (v0.0.2)

**Recorded:** 2026-12-31

## Not demonstrated in this environment

1. **No OS isolation in development.** Inside the managed Claude sandbox, unprivileged user namespaces are unavailable: `bwrap` reports that it cannot create namespaces, and `unshare` is not permitted. The gateway therefore runs workers in `none` mode, with application-level controls only: the same UID, filesystem view and network view as the gateway. The `bwrap` mode is implemented and its fail-closed path is tested, but its isolation is **not demonstrated**.
2. **`PR_SET_NO_NEW_PRIVS` is not discriminatively tested.** The outer sandbox already sets NoNewPrivs=1 on every process, so the test that workers have NoNewPrivs=1 would pass even if the gateway did not set it.
3. **Network denial for workers is not a gateway control here.** External connections fail in development because of the managed sandbox. The gateway's own network controls (bubblewrap namespace, systemd `PrivateNetwork`) are deferred.
4. **MCP transport is untested.** The `mcp` SDK is not installed (approval required), so `mcp_server.py` has never been executed.
5. **Deployment files are unverified.** The systemd units have not been checked with `systemd-analyze verify` on a host, because that would require installation authority.

## Design limitations

6. **Same-UID worker in development.** A worker could in principle read `/proc/<gateway pid>/environ` or same-user files. No approved command can address such paths, but this is a policy property, not isolation. Fixed in deployment by the separate `agent-gateway` identity and bubblewrap.
7. **Race between check and use for command path arguments.** Path arguments are validated (no symlinks) before the approved command opens them. A symlink swapped in during that window would be followed by the command. Approved commands cannot create symlinks, and bubblewrap would bound the impact.
8. **Process-group kill only.** A worker grandchild that calls `setsid()` escapes the kill in `none` mode. In deployment, systemd `KillMode=control-group` and bubblewrap `--die-with-parent` with a PID namespace close this gap.
9. **The audit chain is tamper-evident, not tamper-proof.** Anyone with write access to the log can rewrite the whole chain. The proposed mitigations are the journald mirror, hiding the log from workers, and off-host anchoring of the last hash. None is implemented yet.
10. **No total disk quota for the workspace.** Each write is bounded, but the number of writes is not. Deployment should use a size-limited filesystem or a quota.
11. **Text-only file tools.** `file_read` and `file_write` handle UTF-8 text only. There is no partial or offset reading, no deletion and no directory creation (deliberately minimal).
12. **Rlimits are per process.** `RLIMIT_AS` and `RLIMIT_CPU` bound each worker process, not the session total. systemd `MemoryMax`/`CPUQuota`/`TasksMax` provide aggregate bounds in deployment.
13. **One session per process, with no per-request human approval.** All approved commands are pre-authorised. Interactive approval of individual sensitive actions is out of scope.
14. **`preexec_fn` is used in a multi-threaded process.** CPython documents a theoretical deadlock risk. The child setup does only `umask`, `setrlimit` and `prctl`. Under systemd, `LimitCORE=` and `NoNewPrivileges=` provide the same guarantees independently.

## Environment notes (accepted for synthetic development)

- The sandbox write denial for the shared knowledge snapshot, and the denial of unsandboxed execution, were verified by configuration and administrator checks, not by experiment (Session 19 sandbox acceptance).
