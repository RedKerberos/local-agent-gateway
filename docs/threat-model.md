# Threat model

**Recorded:** 2026-12-31 (Session 19, assignment 19.25.1; revised in WP04A)
**Scope:** v0.0.2 prototype and its proposed deployment.
**Status:** Draft for independent review. Security acceptance is withheld.

## Assets

1. Tunnel and API credentials held by the transport identity (`agent-pilot`).
2. Host integrity: accounts, privileges, system configuration and other projects.
3. Gateway control files: configuration, command policy, authority grants, audit log and anchor.
4. Workspace contents. Synthetic only.
5. Availability of the host: CPU, memory, disk and processes.

## Adversaries and assumptions

- **A1 — Misbehaving or manipulated AI client** (including prompt injection). This is the primary adversary.
- **A2 — Compromised transport.** It has A1's abilities plus the transport credentials. The gateway must not increase its reach.
- **A3 — Malicious workspace content**, such as planted files or symlinks.
- **A4 — A worker process tree** that tries to outlive its job or tamper with gateway files.
- **Trusted:** the owner and administrator, the kernel, systemd, bubblewrap, util-linux `setpriv`/`prlimit`, CPython, the approved executables and the policy author.

## Threats and controls

**Status legend:**
- **[T]** implemented and tested at application level.
- **[P]** proposed external enforcement (`deploy/`).
- **[V]** needs verification in the target environment.
- **[R]** residual risk.

| # | Threat | Controls |
|---|---|---|
| T1 | Arbitrary command execution or shell injection | [T] allowlist of IDs; `shell=False`; fixed executables; pattern-checked text arguments with no leading `-`; shells, interpreters, launchers and network clients forbidden |
| T2 | Executing code the agent wrote | [T] files written 0640; executables inside the workspace or in writable locations rejected; interpreters forbidden. [P] workspace mounted `noexec` |
| T3 | Workspace escape (traversal, absolute paths, symlinks) | [T] lexical validation; `O_NOFOLLOW` descriptor walk. [P] bubblewrap mounts only the workspace |
| T4 | Hard links, FIFOs, devices | [T] regular files only; `nlink == 1`; non-blocking open. [P] `nodev` |
| T5 | Race between path check and use for command path arguments | [R] a symlink swapped in between validation and the command's open would be followed. Approved commands cannot create symlinks. [P] bubblewrap makes the workspace the whole visible filesystem; the workspace is a separate mount |
| T6 | Executable substituted (GW-007) | [T] trusted-location checks (file and ancestors not writable by the gateway or by group/other); strict mode requires root ownership and a sha256 pin; identity re-checked before execution. [R] a window between the check and `execve`. [P] `ProtectSystem=strict`, bubblewrap read-only `/usr`. [V] strict mode on the target |
| T7 | Privilege elevation, or starting with privilege (GW-010) | [T] the gateway refuses to start with UID/GID 0, group 0 or any capability; setuid executables rejected; setpriv sets NNP and clears inheritable and ambient capabilities. [P] `User=agent-gateway`, `NoNewPrivileges`, empty `CapabilityBoundingSet`, `RestrictSUIDSGID`. [V] privileged-run refusal |
| T8 | Theft of transport credentials | [T] fresh worker environment; close-on-exec; the startup identity check. [P] separate `agent-gateway` account; socket hand-off; `InaccessiblePaths` for `agent-pilot` files. [R] in development the worker shares the gateway's UID |
| T9 | Worker network access | [T] network clients forbidden. [P] `PrivateNetwork`, `IPAddressDeny`, `AF_UNIX` only; bwrap network namespace. [V] |
| T10 | Resource exhaustion (GW-008) | [T] per-request limits, rlimits, session budgets (requests, commands, execution seconds, write bytes, output, workspace size and entries). [P] fixed-size workspace filesystem or quota; `MemoryMax`, `TasksMax`, `CPUQuota`. [R] budgets are per session; several sessions under one grant each get a full budget |
| T11 | Workers outliving their session (GW-005) | [T] process-group kill after every job; containment verified (group empty, pipes closed); a fault on unverified containment. [R] a descendant that calls `setsid()` and closes its pipes cannot be detected at application level. [P] per-session cgroup with `KillMode=control-group`; bwrap PID namespace. [V] |
| T12 | Actions after revocation (GW-001) | [T] admission lock linearises side effects with revocation; deterministic race tests |
| T13 | Authority renewal by reconnect or replacement (GW-002) | [T] owner grant with absolute `not_after`; uses counted from the audit log; revocation by removing or changing the grant. [P] root-owned grant directory; owner timer stopping the socket. [R] if the audit log is deleted or rewritten, the use count resets (see T14) |
| T14 | Audit tampering, truncation or forking (GW-006) | [T] exclusive flock (single writer); hash chain; anchor detecting removal of final records; fail-closed fault latch (GW-003); journald mirror option; checkpoint verification. [R] in development the anchor and the log share an owner, so rewriting both is undetected. [P] journald as protected destination with owner-side comparison. [V] |
| T15 | Audit unavailable, but actions continue (GW-003) | [T] any audit write failure on any path latches a fault, refuses all requests and stops the session and workers |
| T16 | Sensitive information disclosure (GW-009) | [T] audit records no contents or output; text arguments as length only; optional path digests; output screening (redact or block). [R] pattern screening misses arbitrary secrets, and the digests of low-entropy paths are guessable. [P] safe-share utility adapter |
| T17 | Modifying policy, configuration or grants through the gateway | [T] all must be outside the workspace; loaded once; grant fingerprint re-checked. [P] root-owned and read-only to the gateway |

## Remaining filesystem races and the OS confinement they need

1. **Path arguments to commands (T5).** These are validated, then opened by the command, so a symlink substituted in between is followed. *Required confinement:* bubblewrap with only the workspace bind-mounted (an escape then reaches nothing else), plus a dedicated workspace mount.
2. **Executable identity against `execve` (T6).** The identity is checked, then the path is executed. *Required confinement:* `/usr` read-only (`ProtectSystem=strict`, a bwrap `--ro-bind`) and root-owned binaries (strict trust).
3. **Grant file (T13).** It is re-checked at each admission and every `authority_poll_s` (1 s), so revocation latency is about one second. The systemd timer provides time-based revocation independently.
4. **Audit anchor and log (T14).** These are written in sequence and are not atomic together. A crash between the two writes leaves the anchor one record behind, which still verifies.

## Out of scope for v0.0.2

Live infrastructure administration, real data, multi-user authorisation, per-action human approval, and tamper-proof remote audit shipping.
