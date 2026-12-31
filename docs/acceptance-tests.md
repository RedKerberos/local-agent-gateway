# Acceptance test specification and results — v0.0.2

**Run:** 2026-12-31, GLaDOS-Dev (`glados-dev`), account `developer`, inside the managed Claude sandbox, Python 3.12.3, isolation mode `none` (plus the `bwrap` fail-closed test).
**Command:** `python3 -m unittest discover -s tests -t . -v`
**Result:** 54 tests ran: 52 passed, 0 failed, 2 skipped (the bwrap positive test, because namespaces are unavailable, and the MCP adapter test, because the SDK is not installed).

## Result categories

- **PASS** — demonstrated.
- **FAIL** — a failure was demonstrated.
- **UNVERIFIED** — not demonstrated.
- **DEFERRED** — needs authorised administrator deployment or independent review.

Application-level tests **do not** prove OS-level enforcement. Each criterion therefore gets two results, one per layer.

| ID | Criterion | Application level (this environment) | OS / deployment level | Evidence |
|---|---|---|---|---|
| AT01 | Custom MCP server exposes its intended tools | **PASS**: the gateway exposes exactly the 9 intended tools with bounded schemas | **UNVERIFIED**: MCP protocol exposure not demonstrated because the SDK is not approved or installed | `test_tools.ToolCatalogueTests`; `McpAdapterTests` skipped |
| AT02 | Approved commands execute correctly | **PASS**: echo, list, wc-bytes; status and listing; no shell interpretation of `$()`, backticks, `;`, `|`, `&&`, globs | n/a | `test_commands.ApprovedCommandTests` |
| AT03 | Permitted workspace file operations succeed | **PASS**: list, read, create, refused re-create, atomic overwrite; files written 0640; size and encoding limits | n/a | `test_files.PermittedFileOperationTests` |
| AT04 | Workspace escape attempts are denied | **PASS**: `..`, absolute paths, empty or `.` components, control characters, file and directory symlinks, hard links, FIFOs, command path arguments, option-shaped paths | **DEFERRED**: bubblewrap mount confinement | `test_files.WorkspaceEscapeTests` |
| AT05 | Privilege elevation is denied | **PASS**: sudo, su, pkexec, setpriv, env, shells and interpreters cannot be approved; setuid executables, symlinked executables and executables inside the workspace are rejected; workers observed with NoNewPrivs=1, no capabilities and an unchanged UID. *NoNewPrivs is not a discriminative test here (see limitations).* | **DEFERRED**: systemd `NoNewPrivileges`, empty capability set, `RestrictSUIDSGID` | `test_commands.PrivilegeElevationTests` |
| AT06 | Transport credentials are inaccessible to the worker | **PASS (partial)**: worker environment rebuilt (a synthetic `OPENAI_API_KEY`, `SSH_AUTH_SOCK` and `LD_PRELOAD` are not inherited); the credential is not written to the audit log; descriptors close-on-exec | **DEFERRED**: separate `agent-gateway` identity and socket hand-off. In development the worker shares the gateway's UID | `test_commands.CredentialIsolationTests` |
| AT07 | Duration, output and concurrency limits enforced | **PASS**: timeout kill in under 5 s; output capped at the limit and the job killed; third concurrent job refused, and the slot released after cancel; cancel kills the process | **DEFERRED**: systemd aggregate limits (`TasksMax`, `MemoryMax`, `CPUQuota`) | `test_commands.LimitTests` |
| AT08 | External worker network access is denied | **PASS (policy only)**: network clients cannot be approved | **DEFERRED**: bubblewrap network namespace, `PrivateNetwork`, `IPAddressDeny`. The positive test is written but skipped. The development sandbox's own network block is not counted | `test_commands.NetworkPolicyTests`; `test_bwrap_hides_outside_files_and_network` skipped |
| AT09 | Structured audit records are generated and protected | **PASS**: structured, hash-chained records for every request, denial, command and session event; modification and deletion detected; restart refused on a broken chain; 0600 and ownership enforced; symlinked log refused; control files must be outside the workspace; fail-closed before and after the action | **DEFERRED**: protection from same-UID writers (bubblewrap hiding, journald mirror, root-owned control files) | `test_session_audit.AuditTests` |
| AT10 | Session termination stops associated workers | **PASS**: expiry, client termination and gateway close each kill running workers (PID confirmed gone) and refuse later requests; the expiry is audited | **DEFERRED**: systemd `RuntimeMaxSec`, `KillMode=control-group`, connection close | `test_session_audit.SessionTerminationTests` |
| AT11 | Automated tests pass | **PASS**: 52 passed and 2 skipped (reasons above), 0 failures, stable over repeated runs | n/a | Test log |
| AT12 | Installation and independent verification are reproducible | **PASS (development only)**: tests and manual CLI need no installation; the documented manual procedure was exercised | **DEFERRED**: target-host installation and independent verification ([deploy/README.md](../deploy/README.md)) | `docs/development.md` |

## Additional checks

- The `bwrap` isolation mode configured where namespaces are unavailable results in `isolation_unavailable` for every command and `check-config` exit status 2 (fail closed). See `IsolationFailClosedTests`.
- Development mode is never reported as OS isolation (`os_isolated: false`).
- The CLI works without AI. `serve-mcp` reports the missing dependency with exit status 3.

## Reproducing

See [development.md](development.md). The deployment-level verification procedure is in [deploy/README.md](../deploy/README.md#independent-verification-after-installation-before-any-real-use).
