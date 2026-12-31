# Threat model

**Recorded:** 2026-12-31 (Session 19, assignment 19.25.1)
**Scope:** v0.0.2 prototype and its proposed deployment.
**Status:** Draft for independent review.

## Assets

1. Tunnel and API credentials held by the transport identity (`agent-pilot`).
2. Host integrity: accounts, privileges, system configuration and other projects.
3. Gateway control files: configuration, command policy, audit log.
4. Workspace contents. Synthetic only in this version.
5. Availability of the host: CPU, memory, disk and processes.

## Adversaries and assumptions

- **A1 — Misbehaving or manipulated AI client.** This includes prompt injection from content the AI reads. It can send any sequence of well- or ill-formed tool calls. It is the primary adversary.
- **A2 — Compromised transport.** Tunnel-client or the network path is under attacker control. It can do anything A1 can, and it holds the transport credentials. The gateway must not *increase* what it can reach.
- **A3 — Malicious workspace content.** Files or symlinks planted in the workspace, for example by an earlier session or by another tool.
- **Trusted:** the administrator, the kernel, systemd, bubblewrap, the Python interpreter, the approved executables and the policy author. Policy mistakes are mitigated by load-time checks (defence in depth), but the policy is still trusted.

## Threats and controls

| # | Threat | Control (status) |
|---|---|---|
| T1 | Arbitrary command execution or shell injection | Allowlist of command IDs; `shell=False`; executables fixed by policy; text arguments matched by pattern and unable to start with `-`; shells, interpreters and launchers rejected at policy load (**implemented, tested**) |
| T2 | Executing code the agent wrote | Writes are created 0640 (no execute bit); executables inside the workspace are rejected; interpreters are forbidden (**implemented, tested**). Approved tools that execute config files (e.g. `git`, `make`, `find -exec`, `sed e`) are forbidden |
| T3 | Workspace escape by traversal, absolute paths or symlinks | Lexical validation; `O_NOFOLLOW` walk over directory descriptors; symlinks never followed (**implemented, tested**). In deployment, bubblewrap mounts only the workspace (**proposed, deferred**) |
| T4 | Escape through hard links, FIFOs or devices | Regular files only; `st_nlink == 1` required; FIFOs opened non-blocking and refused (**implemented, tested**) |
| T5 | Race between path check and use for command path arguments | **Residual (application level).** A symlink substituted between validation and the command opening the path would be followed by that command. Mitigations: approved commands cannot create symlinks; jobs are short; in deployment, bubblewrap makes the workspace the entire visible filesystem, so an escape reaches nothing else (**deferred**) |
| T6 | Privilege elevation (sudo, setuid, capabilities) | Privilege tools forbidden; setuid/setgid executables rejected; `PR_SET_NO_NEW_PRIVS` set for every worker (**implemented, tested**). In deployment: `NoNewPrivileges=yes`, an empty `CapabilityBoundingSet=` and `RestrictSUIDSGID=yes` (**proposed, deferred**) |
| T7 | Theft of transport credentials | Worker environment rebuilt from scratch; descriptors close-on-exec (**implemented, tested at application level**). In development the worker has the **same UID** as the gateway, so it could in principle read `/proc/<gateway>/environ` or same-user files, but no approved command can address those paths. Real isolation needs the separate `agent-gateway` identity and socket hand-off (**proposed, deferred**) |
| T8 | Network access by workers (exfiltration, lateral movement) | Network clients forbidden in policy (**implemented, tested**). OS-level: bubblewrap network namespace, `PrivateNetwork=yes`, `IPAddressDeny=any` (**proposed, deferred**). In development the managed Claude sandbox blocks the network, but that is not a gateway control |
| T9 | Resource exhaustion | Timeouts, output caps that kill on overflow, a concurrency limit, rlimits on CPU, address space, file size and open files, bounded inputs (**implemented, tested**). systemd `TasksMax`, `MemoryMax`, `CPUQuota` (**proposed**). Disk use by `file_write` is bounded per write but not in total (**limitation**) |
| T10 | Runaway or orphaned workers after session end | Process-group SIGKILL on expiry, termination or shutdown (**implemented, tested**). systemd `KillMode=control-group`, `RuntimeMaxSec`; bubblewrap `--die-with-parent` (**proposed, deferred**) |
| T11 | Tampering with or evading the audit trail | Log outside the workspace; strict ownership and mode; `O_APPEND|O_NOFOLLOW`; hash chain verified at startup; fail-closed on write failure (**implemented, tested**). A same-UID writer can still rewrite the entire chain, because the hash chain is evidence of tampering, not protection against it. Mitigations: journald mirror, bubblewrap hiding the log from workers, periodic off-host anchoring of the last hash (**proposed, deferred**) |
| T12 | Modifying policy or configuration through the gateway | Both must be outside the workspace (enforced); loaded once at startup; root-owned and read-only in deployment (**implemented, partly deferred**) |
| T13 | Information disclosure in errors or audit | Errors carry codes and short messages only, with no contents, environment or host paths; audit records sizes and digests, not contents (**implemented, tested**) |
| T14 | Session reuse or extension | One session per process; no renewal; requests refused after the session ends (**implemented, tested**) |

## Out of scope for v0.0.2

Live infrastructure administration, real data, multi-user authorisation, human approval workflows for individual commands, and remote audit shipping.
