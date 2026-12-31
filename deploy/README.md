# Proposed deployment (administrator only)

**Status:** PROPOSAL. Nothing in this directory has been installed or activated. Deployment needs:

1. owner approval of v0.0.2 deployment, and a vulnerability-risk decision (the v0.0.1 exception does not carry over);
2. approval of the MCP SDK dependency ([docs/dependencies.md](../docs/dependencies.md));
3. resolution of the open questions in [docs/architecture.md](../docs/architecture.md), in particular how tunnel-client reaches a local MCP server.

The development implementer has no authority to run any of these steps.

## Files

| File | Purpose |
|---|---|
| `systemd/local-agent-gateway.socket` | Unix socket for the transport. `Accept=yes`, so each connection gets its own unit (session) |
| `systemd/local-agent-gateway@.service` | One sandboxed gateway instance per connection: identity, privilege, network, filesystem, cgroup containment, resources |
| `systemd/var-lib-local\x2dagent\x2dgateway-workspace.mount` | Fixed-size `noexec,nosuid,nodev` workspace filesystem |
| `grant-procedure.md` | How the owner issues, installs, times out and revokes authority grants |

## Layout on the target host

| Path | Owner / mode | Purpose |
|---|---|---|
| `/opt/local-agent-gateway/` | `root:root` 0755, read-only | Code at an exact reviewed commit, plus `.venv` |
| `/etc/local-agent-gateway/gateway.json` | `root:agent-gateway` 0640 | Configuration (from `config/gateway.example.json`: strict trust, bwrap, root-owned grants, `expected_user`, journald mirror, anchor) |
| `/etc/local-agent-gateway/policy.json` | `root:agent-gateway` 0640 | Command policy with a `sha256` pin for every command (`policy-pin`) |
| `/etc/local-agent-gateway/grants/` | `root:root` 0755 | Owner grants (`root:agent-gateway` 0640) |
| `/var/lib/local-agent-gateway/workspace/` | fixed-size mount; root of the filesystem `agent-gateway` 0750 | The only agent-writable data location |
| `/var/lib/local-agent-gateway/anchor/` | `agent-gateway` 0700 | Audit checkpoint anchor (a different directory from the log) |
| `/var/log/local-agent-gateway/` | `agent-gateway` 0700 | Audit log (`audit.jsonl`, 0600) |

## Outline of administrator steps (for review; not a script)

```sh
# 0. Verify you are on the intended host as the administrator, and that the
#    code is at the exact reviewed commit.
useradd --system --no-create-home --shell /usr/sbin/nologin agent-gateway
install -d -o root -g root -m 0755 /opt/local-agent-gateway        # controlled transfer of <REVIEWED_COMMIT>
python3 -m venv /opt/local-agent-gateway/.venv
/opt/local-agent-gateway/.venv/bin/pip install --require-hashes -r <approved requirements.lock>
/opt/local-agent-gateway/.venv/bin/pip install --no-deps /opt/local-agent-gateway
install -d -o root -g agent-gateway -m 0750 /etc/local-agent-gateway
install -d -o root -g root -m 0755 /etc/local-agent-gateway/grants
install -o root -g agent-gateway -m 0640 config/gateway.example.json /etc/local-agent-gateway/gateway.json
install -o root -g agent-gateway -m 0640 config/policy.example.json /etc/local-agent-gateway/policy.json
/opt/local-agent-gateway/.venv/bin/python -I -m local_agent_gateway policy-pin /etc/local-agent-gateway/policy.json
#    → add each "sha256" to policy.json (strict trust refuses unpinned commands)
truncate -s 256M /var/lib/local-agent-gateway/workspace.img && mkfs.ext4 -q -m 0 /var/lib/local-agent-gateway/workspace.img
install -d -o agent-gateway -g agent-gateway -m 0700 /var/lib/local-agent-gateway/anchor /var/log/local-agent-gateway
install -m 0644 deploy/systemd/* /etc/systemd/system/
systemctl daemon-reload && systemctl start 'var-lib-local\x2dagent\x2dgateway-workspace.mount'
chown agent-gateway:agent-gateway /var/lib/local-agent-gateway/workspace && chmod 0750 /var/lib/local-agent-gateway/workspace
systemd-analyze verify /etc/systemd/system/local-agent-gateway@.service
systemd-analyze security local-agent-gateway@.service
# Issue a grant (grant-procedure.md). Activation of the socket only after approval.
```

## Target-environment verification (after installation, before any real use)

Run these as the administrator, or as an independent reviewer. Do not use the development implementer. Record the results in `docs/acceptance-tests.md`. Use synthetic data and synthetic credentials only.

| Finding / AT | Procedure | Expected |
|---|---|---|
| Readiness | `sudo -u agent-gateway .venv/bin/python -I -m local_agent_gateway --config /etc/local-agent-gateway/gateway.json check-config` (with a test grant) | Exit 0; `os_isolated: true`; `launcher_ok: true`; `executable_trust: strict`; `authority.owner_protected: true` |
| Suite as `agent-gateway` | `python3 -m unittest discover -s tests -t .` from a copy of the repo | All pass. The bwrap positive test runs (no skip) |
| GW-010 / AT05 | Run the suite as root | Ordinary tests skipped with the GW-010 reason; `GW010PrivilegedStartupTests` pass (refusal) |
| GW-010 | `systemctl show local-agent-gateway@<n> -p User -p NoNewPrivileges -p CapabilityBoundingSet` | `agent-gateway`, `yes`, empty |
| GW-001 | `python3 -m unittest tests.test_corrections.GW001AdmissionRaceTests` on the target, 20 runs | All pass, every run |
| GW-002 | Start a session, close it, reconnect within the window using a single-use grant | Second start refused ("already been used"). Removing the grant ends a live session within about 1 s. The expiry timer stops the units at `not_after` |
| GW-002 | `sudo -u agent-gateway touch /etc/local-agent-gateway/grants/x` | Permission denied |
| GW-005 / AT10 | Start a long approved command; then (a) disconnect, (b) wait for `RuntimeMaxSec`, (c) `systemctl stop`, (d) remove the grant; inspect `systemd-cgls` and `cgroup.procs` | No remaining processes in any case |
| GW-006 / AT09 | Compare the last journald `AUDIT` record's `seq`/`hash` with `audit-verify --expect-seq --expect-hash`; delete the final log line (on a test copy) and restart | Match; restart refused ("truncated") |
| GW-006 | Start two connections at once against the same audit log | Second instance refuses ("in use"); `MaxConnections=1` |
| GW-007 | Replace an approved executable on a test VM (or bind-mount a different file); start, or execute through a running session | Refused at load time ("does not match its sha256 pin") or at execution ("changed") |
| GW-007 | `findmnt /var/lib/local-agent-gateway/workspace` | `noexec,nosuid,nodev`; fixed size |
| GW-008 | Fill the workspace through `file_write` | Refused by the application budget before the filesystem is full; the filesystem limit is the backstop |
| AT06 | Confirm that `agent-gateway` cannot read `agent-pilot` files or `/proc/<tunnel pid>/environ`; inject a synthetic variable into the transport and check the gateway's environment | Denied; absent |
| AT08 | Approved test command reading `/proc/net/dev` in a session; `systemd-run -p PrivateNetwork=yes ... curl` attempt | Only `lo`; connection fails |
| AT12 | Repeat the installation from the reviewed commit and lock file on a clean VM; compare file hashes | Identical |
