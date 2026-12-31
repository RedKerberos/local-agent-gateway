# Architecture

**Recorded:** 2026-12-31 (Session 19, assignment 19.25.1)
**Status:** The v0.0.2 prototype is implemented. The deployment architecture is a **proposal** and needs owner and architecture approval.

## Principles

The design is local-first and uses deterministic, externally enforced permissions with least privilege. Authority is explicit and revocable, the system is usable manually without AI, execution is auditable, and failures are fail-closed. Recurring costs should stay minimal. Mature OS facilities (systemd, bubblewrap, Unix accounts, rlimits) are preferred over custom security infrastructure. Development, deployment and administrative authority are kept separate.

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
┌──────────────────────────────────────────────────────────┐ identity: agent-gateway
│ 2. Gateway policy & request validation (service.py)      │ (no credentials;
│    schema → session check → audit → policy → handler     │  systemd-sandboxed)
│ 4. Session lifecycle (session.py)                        │
│ 5. Protected audit records (audit.py)                    │
│          │ argv built from policy, sanitised env          │
│          ▼                                                │
│ 3. Restricted execution worker (worker.py+isolation.py)  │
│    rlimits, no_new_privs, process group, bwrap namespaces│
└──────────────────────────────────────────────────────────┘
          ▲
          │ installs/approves units, policy, accounts; reads audit
 6. Trusted administrator / deployment authority (owner, root)
```

### 1. MCP transport

This layer carries MCP messages between the AI client and the gateway. In v0.0.1 it was the OpenAI tunnel-client running as `agent-pilot` with temporarily injected API credentials. The transport is untrusted from the gateway's point of view: it can send any request. The adapter (`mcp_server.py`) holds no policy. It converts MCP `tools/list` and `tools/call` requests into `Gateway.list_tools()` and `Gateway.call()`.

### 2. Gateway policy and request validation

`service.py` defines nine tools, each with an explicit, bounded JSON schema. `Gateway.call` handles every request in a fixed order:

1. Reject unknown tools.
2. Validate the arguments deterministically (`schema.py`).
3. Require an active session.
4. Write a `tool_request` audit record. If that fails, stop.
5. Run the handler, which applies the workspace and command policy.
6. Write a `tool_result` audit record. If that fails, stop the session.

`policy.py` holds the command allowlist. Clients name a command ID. They never supply an executable, a shell expression, an environment or a working directory. Arguments are either pattern-checked text (which cannot begin with `-`) or workspace paths (validated and passed as `./path`). Load-time checks reject symlinked, setuid/setgid, writable or in-workspace executables, as well as shells, interpreters, launchers, privilege tools and network clients.

`workspace.py` confines file operations with lexical validation, followed by a walk over directory file descriptors with `O_NOFOLLOW` at every component. Hard-linked and special files are refused, and writes are atomic with mode 0640.

### 3. Restricted execution worker

`worker.py` starts approved commands with `shell=False`, a fresh environment and stdin from `/dev/null`. Each command gets its own session and process group, rlimits (CPU, address space, file size, open files, no core), umask 027 and `PR_SET_NO_NEW_PRIVS`. Output is capped per stream, and an overflow kills the process group. There are per-command and global timeouts, and the number of concurrent jobs is bounded (excess requests are refused, not queued). Cancellation uses SIGKILL on the process group.

`isolation.py` selects the OS isolation back end:

- `none`: development only. **This is not OS isolation**, and `session_status` reports `os_isolated: false`.
- `bwrap`: bubblewrap with every namespace unshared (network, PID, IPC, UTS, user, cgroup), a read-only `/usr`, a private `/tmp`, and only the workspace mounted read-write. The gateway probes it at startup. If it is configured but unavailable, all command execution is refused (fail closed).

### 4. Session lifecycle

One gateway process serves exactly one session, with a fixed TTL that cannot be extended. The session ends on expiry (timer, plus a check on every request), on client `session_terminate`, on gateway shutdown (including SIGTERM and SIGHUP in the CLI) or on an audit failure. Ending a session kills every worker and refuses every later request except `session_status`. In deployment, systemd `RuntimeMaxSec=` and `KillMode=control-group` enforce the same lifecycle independently of the gateway code.

### 5. Protected audit records

`audit.py` writes JSON Lines records with a sequence number, a timestamp, the event, the session, the data and the previous record's hash. Each record's SHA-256 covers all its other fields. The log lives outside the workspace, is opened `O_APPEND|O_NOFOLLOW` with mode 0600, and must be owned by the gateway account with no group or other permissions. The gateway verifies the existing chain at startup and refuses to start if it is broken. File contents and command output are never logged, only sizes and SHA-256 digests. `audit_mirror_stderr` sends a second copy to the systemd journal in deployment.

### 6. Trusted administrator and deployment authority

The owner, acting as administrator, creates the accounts, installs the code read-only, writes the configuration and policy (root-owned, read-only to the gateway), installs and activates the systemd units, and independently verifies OS-level controls. The development implementer has none of these powers. The proposed files are in [deploy/](../deploy/README.md).

## Proposed deployment (requires approval)

- **Identity separation:** the transport runs as `agent-pilot` and is the only holder of tunnel or API credentials. The gateway and its workers run as `agent-gateway`, which has no credentials, no login shell, no sudo and no group membership giving access to `agent-pilot` files.
- **Connection:** a systemd socket unit listens on `/run/local-agent-gateway/mcp.sock` (mode 0660, group `agent-pilot`). Each connection is handed to a new `local-agent-gateway@.service` instance (`Accept=yes`), with the socket as stdin and stdout. The gateway never inherits the transport's environment or descriptors. Each connection is one session.
- **Network denial:** `PrivateNetwork=yes`, `IPAddressDeny=any` and `RestrictAddressFamilies=AF_UNIX` on the gateway service. These apply to every worker, with or without bubblewrap.
- **Worker separation from gateway files:** bubblewrap hides the audit directory, configuration, `/proc` of the gateway and the rest of the filesystem from workers.

**Open architectural questions:**

1. Can tunnel-client reach an MCP server over a Unix socket? If not, which local transport should be used (stdio bridge, or streamable HTTP on loopback with authentication)? v0.0.1 used only tunnel-client's embedded demonstration tools.
2. Are unprivileged user namespaces available to `agent-gateway` on the target host? bubblewrap needs them.
3. Should a separate worker account replace or complement the bubblewrap mount separation? That would need a privileged launcher and therefore architectural approval.
