# Owner authority grant procedure (PROPOSED; owner/administrator only)

A gateway session can only start under an unused grant issued by the owner. The development implementer never runs these steps.

## Issue a grant (one pilot session, 60 minutes)

```sh
# As the owner/administrator on the target host:
cd /opt/local-agent-gateway
.venv/bin/python -I -m local_agent_gateway issue-grant \
    --policy /etc/local-agent-gateway/policy.json \
    --workspace /var/lib/local-agent-gateway/workspace \
    --duration-min 60 --max-sessions 1 \
    --scope workspace_read --scope command_execute \
    --note "synthetic pilot <date>" > /root/grant.json
install -o root -g agent-gateway -m 0640 /root/grant.json /etc/local-agent-gateway/grants/current.json
# Backstop: stop the gateway independently at the grant's not_after (UTC):
systemd-run --on-calendar="<not_after as 'YYYY-MM-DD HH:MM:SS UTC'>" --timer-property=AccuracySec=1s \
    /usr/bin/systemctl stop local-agent-gateway.socket 'local-agent-gateway@*.service'
```

Grant directory: `/etc/local-agent-gateway/grants/`, owned by `root:root` with mode 0755. Grants are `root:agent-gateway` with mode 0640. With `grant_require_root_owned: true`, the gateway refuses a grant (or grant directory) that is not root-owned or that is group- or world-writable.

## Revoke

`rm /etc/local-agent-gateway/grants/current.json`. The running session ends within about one second (watcher) or at its next request, and all workers are killed. Alternatively, `systemctl stop 'local-agent-gateway@*.service'` revokes it independently of the gateway code.

## Rules

- Do not reuse a grant ID. Each process start consumes a use (counted in the audit log), and reconnection never renews authority.
- After a security fault (`security_fault` in the journal or the audit log), investigate first, then issue a new grant.
- Re-pin the policy (`policy-pin`) after any OS package update that changes an approved executable. A changed executable is refused at load time and at execution time.
