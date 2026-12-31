# Proposed deployment (administrator only)

**Status:** PROPOSAL. Nothing in this directory has been installed or activated. Deployment needs:

1. owner approval of v0.0.2 deployment, and a vulnerability-risk decision (the v0.0.1 exception does not carry over);
2. approval of the MCP SDK dependency ([docs/dependencies.md](../docs/dependencies.md));
3. resolution of the open architectural questions in [docs/architecture.md](../docs/architecture.md), in particular how tunnel-client reaches a local MCP server.

The development implementer has no authority to run any of these steps.

## Layout on the target host

| Path | Owner / mode | Purpose |
|---|---|---|
| `/opt/local-agent-gateway/` | `root:root` 0755, read-only | Code at an exact reviewed commit, plus `.venv` |
| `/etc/local-agent-gateway/gateway.json` | `root:agent-gateway` 0640 | Configuration (from `config/gateway.example.json`) |
| `/etc/local-agent-gateway/policy.json` | `root:agent-gateway` 0640 | Command policy (from `config/policy.example.json`) |
| `/var/lib/local-agent-gateway/workspace/` | `agent-gateway:agent-gateway` 0750 | The only agent-writable location |
| `/var/log/local-agent-gateway/` | `agent-gateway:agent-gateway` 0700 | Audit log (`audit.jsonl`, 0600) |
| `/etc/systemd/system/local-agent-gateway.socket`, `local-agent-gateway@.service` | `root:root` 0644 | Units from `deploy/systemd/` |

## Outline of administrator steps (for review; not a script)

```sh
# 0. Verify you are on the intended host as the administrator, and that the
#    code is at the exact reviewed commit.
useradd --system --no-create-home --shell /usr/sbin/nologin agent-gateway
install -d -o root -g root -m 0755 /opt/local-agent-gateway
git -C /opt/local-agent-gateway checkout --detach <REVIEWED_COMMIT>   # after a controlled transfer
python3 -m venv /opt/local-agent-gateway/.venv
/opt/local-agent-gateway/.venv/bin/pip install --require-hashes -r <approved requirements.lock>
/opt/local-agent-gateway/.venv/bin/pip install --no-deps /opt/local-agent-gateway
install -d -o root -g agent-gateway -m 0750 /etc/local-agent-gateway
install -o root -g agent-gateway -m 0640 config/gateway.example.json /etc/local-agent-gateway/gateway.json
install -o root -g agent-gateway -m 0640 config/policy.example.json /etc/local-agent-gateway/policy.json
install -d -o agent-gateway -g agent-gateway -m 0750 /var/lib/local-agent-gateway/workspace
install -d -o agent-gateway -g agent-gateway -m 0700 /var/log/local-agent-gateway
install -m 0644 deploy/systemd/local-agent-gateway.socket deploy/systemd/local-agent-gateway@.service /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/local-agent-gateway@.service
systemd-analyze security local-agent-gateway@.service
# Activation (systemctl enable --now local-agent-gateway.socket) only after approval.
```

## Independent verification (after installation, before any real use)

Run these as the administrator, or as an independent reviewer. Do not use the development implementer. Record the results in docs/acceptance-tests.md.

| Check | Procedure | Expected |
|---|---|---|
| Config and isolation | `sudo -u agent-gateway /opt/local-agent-gateway/.venv/bin/python -I -m local_agent_gateway --config /etc/local-agent-gateway/gateway.json check-config` | Exit 0; `isolation.available: true`, `os_isolated: true` |
| Test suite on target | Run `python3 -m unittest discover -s tests -t .` from a copy of the repo as `agent-gateway` | All pass. The bwrap positive test runs and is not skipped |
| AT05 privilege | In the service: `systemctl show local-agent-gateway@<n> -p NoNewPrivileges -p CapabilityBoundingSet`; run the `proc-status`-style check | `NoNewPrivileges=yes`, empty capability set |
| AT06 credentials | Confirm that `agent-gateway` cannot read any `agent-pilot` file or `/proc/<tunnel pid>/environ`; check the gateway's `/proc/<pid>/environ` for transport variables using a **synthetic** variable injected into the transport | Permission denied; no transport variables |
| AT08 network | From a gateway session, run an approved command in a test policy that reads `/proc/net/dev`; attempt a loopback and an external connection from the service namespace (`systemd-run -p PrivateNetwork=yes ...`) | Only `lo`; connections fail |
| AT09 audit | Confirm the worker cannot see `/var/log/local-agent-gateway` (bwrap); run `audit-verify`; compare against the journald `AUDIT` mirror | Not visible; chain OK; mirror matches |
| AT10 lifecycle | Start a long approved command, then (a) close the client connection, (b) wait for `RuntimeMaxSec`, (c) `systemctl stop` the instance; check `systemd-cgls` | No remaining worker processes in every case |
| AT12 reproducibility | Repeat the install from the reviewed commit and lock file on a clean host or VM; compare file hashes | Identical results |
