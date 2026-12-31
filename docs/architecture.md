# Architecture

**Recorded:** 2026-12-31 (Session 19: assignment 19.25.1; revised in WP04A)
**Status:** The v0.0.2 prototype is implemented. The WP01–WP03 foundation was accepted by independent review. The deployment architecture is a **proposal**: security acceptance and deployment approval are withheld.

## Principles

The design is local-first and uses deterministic, externally enforced permissions with least privilege. Authority is explicit and revocable, and owner-controlled. The system is usable manually without AI, execution is auditable, and failures are fail-closed. Recurring costs should stay minimal. Mature OS facilities (systemd, bubblewrap, util-linux, Unix accounts) are preferred over custom security infrastructure. Development, deployment and administrative authority are kept separate.

AI instructions are not security boundaries. Every control below is enforced in code or by the OS, whatever the AI client does.

## Components and boundaries

```
 AI client (ChatGPT)
        │  MCP over OpenAI Secure MCP Tunnel
        ▼
┌──────────────────────┐   identity: agent-pilot (holds tunnel/API credentials)
│ 1. MCP transport     │   tunnel-client; v0.0.1 baseline
└─────────┬────────────┘
          │  MCP JSON-RPC over a local Unix socket (proposed)
          ▼
┌───────────────────────────────────────────────────────────┐ identity: agent-gateway
│ 0. Startup guard: identity/capabilities, policy trust,     │ (no credentials,
│    audit lock+anchor, owner grant, launcher probe          │  systemd-sandboxed)
│ 2. Policy & request validation (service.py, policy.py)     │
│ 4. Session lifecycle + admission lock (session.py)         │
│    owner grant window/scopes/revocation (authority.py)     │
│    budgets (budget.py), fault latch                        │
│ 5. Audit (audit.py), screening (sensitive.py)              │
│          │ argv from policy, fresh env                     │
│          ▼                                                 │
│ 3. Worker (worker.py): setpriv → prlimit → [bwrap] → cmd   │
│    process group + containment verification               │
└───────────────────────────────────────────────────────────┘
          ▲
          │ issues grants, installs units/policy/accounts, reads audit + journal
 6. Trusted owner / administrator (root)
```

### 0. Startup guard

The gateway refuses to start, and so admits no request, unless all of the following hold:

1. The account is unprivileged: no UID or GID 0, no group 0, and no permitted, effective, inheritable or ambient capabilities (GW-010).
2. Every policy executable passes the trust checks (GW-007).
3. The audit log can be locked exclusively and its chain and anchor verify (GW-006).
4. A valid, unused owner grant exists for this policy and workspace (GW-002).

If the launcher probe or the configured isolation fails, the gateway still starts, but command execution is refused (fail closed).

### 1. MCP transport

This layer carries MCP messages between the AI client and the gateway. It is untrusted. The adapter (`mcp_server.py`) holds no policy. It is untested until the SDK is approved.

### 2. Policy and request validation

There are nine tools with explicit, bounded JSON schemas. The command policy is a capability catalogue. Each command declares its `access` (`none`, `read_workspace`, `write_workspace`), its argument rules, an optional `sha256` pin and its audit treatment. Clients name a command ID; they never supply an executable, shell, environment or working directory. Executable trust is checked at load and the executable's identity is re-checked before each execution. See `policy.py` for the rules, and the threat model for the races that remain.

### 3. Restricted execution worker

The worker uses `Popen` without `preexec_fn` (GW-004). Restrictions are applied by `execve` through `setpriv` (no_new_privs, clearing inheritable and ambient capabilities) and `prlimit` (CPU, address space, file size, open files, no core). An optional bubblewrap layer adds namespace isolation. Each job gets a fresh environment, stdin from `/dev/null`, capped output, a timeout, a bounded number of concurrent jobs, and its own session and process group.

**Termination (GW-005):** a job reports *requested* termination separately from *verified* containment. After each job, the remaining process-group members are killed. Containment is `verified` only once the kernel reports the group empty and the output pipes have closed. Otherwise the gateway latches a security fault.

**Containment requirements outside the application.** Process groups do not contain descendants that call `setsid()`. Complete containment needs the cgroup boundary: one systemd unit per session, with `KillMode=control-group` and `TasksMax`. Verify it by an empty `cgroup.procs` after stop. A bubblewrap PID namespace with `--die-with-parent` provides it as well. The application does not claim complete containment.

### 4. Session lifecycle, authority and admission

**Owner grant (GW-002).** The owner issues a grant with `issue-grant` and installs it, root-owned, in deployment. The grant fixes:

- an absolute window;
- a maximum number of sessions, counted from the verified audit log;
- scopes (`workspace_read`, `workspace_write`, `command_execute`);
- the policy hash and the workspace.

A session is bounded by `min(TTL, not_after)` and cannot be renewed. Reconnecting starts a new process, which consumes another use or is refused. Removing or changing the grant file revokes the running session at the next admission.

**Admission (GW-001).** Revocation by any route (expiry, client termination, owner revocation, security fault, shutdown) and every side-effecting step (spawn plus job registration, write, read) are serialised by one lock. Nothing is admitted after revocation. A spawn in progress completes registration, and its job is then killed and verified.

**Budgets (GW-008)** cover requests, commands, execution seconds (reserved at start, refunded at end), bytes written, output bytes, and workspace size and entries.

**Fault latch (GW-003).** Any audit failure, on any path including asynchronous worker completion, and any unverified containment latches a security fault. The fault refuses all requests and runs one emergency stop. Recovery requires owner investigation and a new grant, and a gateway restart.

### 5. Audit and sensitive-information handling

The audit log is JSON Lines and hash-chained. It is held under an exclusive `flock`, so there is a single writer. Checkpoints `(seq, hash)` go to an anchor file in a separate directory and, through the stderr mirror, to journald in deployment. `audit-verify --expect-seq/--expect-hash` checks the log against an independent checkpoint (GW-006).

Audit records contain no contents or output. Text arguments are recorded as length only by default, and paths can be recorded as digests. Returned content passes through the `Screen` interface (built-in pattern redaction or blocking), which is the integration point for the owner's safe-share utility (GW-009).

### 6. Trusted owner and administrator

The owner, acting as administrator:

- creates the accounts and installs the code read-only;
- writes the configuration, the policy (pinned with `policy-pin`) and the grants (root-owned);
- installs and activates the systemd units;
- collects the journal checkpoints;
- independently verifies the OS-level controls.

The development implementer has none of these powers. The proposed files are in [deploy/](../deploy/README.md).

## Implemented, external and deferred: summary

| Concern | Implemented and tested here | Proposed external enforcement | Target-environment verification |
|---|---|---|---|
| Admission and revocation | Admission lock; deterministic race tests | — | Repeat the race tests on the target |
| Owner authority | Grant window, uses, scopes, revocation, policy and workspace binding | Root-owned grant directory; owner timer stopping the socket at `not_after` | Grant not writable by `agent-gateway`; expiry stops the unit |
| Privilege | Startup refusal; setpriv NNP and capability clearing | `User=`, `NoNewPrivileges`, empty `CapabilityBoundingSet`, `RestrictSUIDSGID` | `systemd-analyze security`; run the GW-010 tests as root and expect refusal |
| Process containment | Process-group kill and verification; fault on unverified | Per-session unit, `KillMode=control-group`, `TasksMax`; bwrap PID namespace | No tasks remain in the cgroup after stop, expiry or disconnect |
| Network | Network clients forbidden in policy | `PrivateNetwork`, `IPAddressDeny=any`, `AF_UNIX` only; bwrap network namespace | Only `lo` is visible; connections fail |
| Filesystem races | Lexical checks, `O_NOFOLLOW` walk, identity re-check | Read-only `/usr`; bwrap; workspace mounted `noexec,nosuid,nodev` | Mount options; bwrap positive test |
| Storage and resources | Session budgets; rlimits | Fixed-size workspace filesystem or quota; `MemoryMax`, `CPUQuota` | Fill test against the quota |
| Audit integrity | flock; chain; anchor; journald mirror; checkpoint verification | Journald as protected destination; owner-side checkpoint comparison | Truncate or rewrite the log and confirm detection against the journal |
| Sensitive information | Argument redaction; path digests; output screening | Safe-share adapter (pending its interface) | Review audit samples |

**Deferred production requirements:**

- tamper-proof remote audit shipping;
- per-action human approval;
- a separate worker account (this needs a privileged launcher and architectural approval);
- formal data-loss prevention;
- multi-user authorisation.

## Open architectural questions

1. Can tunnel-client reach an MCP server over a Unix socket? If not, which local transport should be used? v0.0.1 used only its embedded tools.
2. Are unprivileged user namespaces available to `agent-gateway` on the target host? bubblewrap needs them.
3. Should a separate worker account replace or complement bubblewrap? That needs a privileged launcher and approval.
4. What is the interface of the owner's safe-share utility, so that a `Screen` adapter can be written?
