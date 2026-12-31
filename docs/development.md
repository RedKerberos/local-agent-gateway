# Development and testing

## Requirements

- Python 3.12 (standard library only for the core and the tests).
- Linux. The code uses `O_NOFOLLOW`, directory file descriptors, `flock`, `/proc/self/status` and process groups.
- util-linux `setpriv` and `prlimit` in `/usr/bin` (base OS; the worker launcher).
- Optional: `/usr/bin/bwrap` with unprivileged user namespaces, for the `bwrap` isolation mode.
- Optional, **not approved yet**: the `mcp` package for the MCP transport. See [dependencies](dependencies.md).

Nothing has to be installed to run the tests.

## Running the tests

```sh
cd local-agent-gateway
python3 -m unittest discover -s tests -t . -v
```

Each test creates its own temporary directory under `$TMPDIR`, containing a synthetic workspace, an "outside" directory used as an escape target, a test policy and an audit log. Nothing outside that directory is touched.

Tests are skipped automatically when:

- bubblewrap namespaces are unavailable. The positive bwrap test is skipped, and the fail-closed test runs instead;
- the `mcp` package is not installed. The MCP adapter test is skipped.

## Manual operation (no AI)

Every gateway start needs an unused owner grant, and each CLI `call` is one session. The procedure below plays the owner's part with a development grant, which is gateway-owned and therefore reported as `owner_protected: false`.

```sh
export PYTHONPATH=src
base=$(mktemp -d)
mkdir -p "$base/workspace" "$base/control" "$base/anchor" && install -d -m 700 "$base/audit"
echo "synthetic" > "$base/workspace/example.txt"
cp config/policy.example.json "$base/control/policy.json"
ws=$(realpath "$base/workspace")
python3 -m local_agent_gateway policy-pin "$base/control/policy.json"     # pins, for strict trust
python3 -m local_agent_gateway issue-grant --policy "$base/control/policy.json" --workspace "$ws" \
    --duration-min 30 --max-sessions 5 --note "synthetic manual test" > "$base/control/grant.json"
chmod 600 "$base/control/grant.json"
cat > "$base/control/gateway.json" <<JSON
{"workspace": "$ws", "policy_path": "$base/control/policy.json",
 "audit_path": "$base/audit/audit.jsonl", "grant_path": "$base/control/grant.json",
 "audit_anchor_path": "$base/anchor/audit-anchor.json",
 "isolation": "none", "executable_trust": "development", "grant_require_root_owned": false}
JSON
cfg="$base/control/gateway.json"
python3 -m local_agent_gateway --config "$cfg" check-config
python3 -m local_agent_gateway --config "$cfg" call command_list
python3 -m local_agent_gateway --config "$cfg" call command_execute '{"command": "wc", "args": ["example.txt"]}'
python3 -m local_agent_gateway audit-verify "$base/audit/audit.jsonl" \
    --expect-seq SEQ --expect-hash HASH    # values from the anchor file or the journal
```

`check-config` exits with status 2 when the configured isolation or the setpriv/prlimit launcher is unavailable. The sixth start under this grant is refused, because the grant allows five sessions.

## Conventions

- Keep the core standard-library-only unless a dependency is approved.
- Keep every tool schema bounded. `tests/test_tools.py` enforces this.
- Never log file contents or command output to the audit trail.
- Add a test for every new denial path. Concurrency tests must use explicit rendezvous points (see `tests/test_corrections.py`), not sleeps.
- Running the suite as root (or with capabilities) skips the ordinary tests by design, and the GW-010 tests assert the refusal.
- Stage files explicitly. Sandbox placeholder files (such as `.bashrc`, `.mcp.json`, `.vscode`, `.claude/`) can appear in the working tree inside the managed sandbox. Never stage, ignore or delete them.
