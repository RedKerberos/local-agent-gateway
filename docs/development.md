# Development and testing

## Requirements

- Python 3.12 (standard library only for the core and the tests).
- Linux. The code uses `O_NOFOLLOW`, directory file descriptors, `prctl` and process groups.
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

1. Create a synthetic workspace, a control directory and an audit directory outside it:

   ```sh
   base=$(mktemp -d)
   mkdir -p "$base/workspace" "$base/control" && install -d -m 700 "$base/audit"
   echo "synthetic" > "$base/workspace/example.txt"
   cp config/policy.example.json "$base/control/policy.json"
   cat > "$base/control/gateway.json" <<EOF
   {"workspace": "$(realpath "$base/workspace")",
    "policy_path": "$base/control/policy.json",
    "audit_path": "$base/audit/audit.jsonl",
    "isolation": "none"}
   EOF
   ```

2. Use the CLI:

   ```sh
   export PYTHONPATH=src
   cfg="$base/control/gateway.json"
   python3 -m local_agent_gateway --config "$cfg" check-config
   python3 -m local_agent_gateway --config "$cfg" call command_list
   python3 -m local_agent_gateway --config "$cfg" call file_read '{"path": "example.txt"}'
   python3 -m local_agent_gateway --config "$cfg" call command_execute '{"command": "wc", "args": ["example.txt"]}'
   python3 -m local_agent_gateway audit-verify "$base/audit/audit.jsonl"
   ```

`check-config` exits with status 2 when the configured isolation is unavailable. For example, `isolation: "bwrap"` inside the managed Claude sandbox fails this way.

## Conventions

- Keep the core standard-library-only unless a dependency is approved.
- Keep every tool schema bounded. `tests/test_tools.py` enforces this.
- Never log file contents or command output to the audit trail.
- Add a test for every new denial path.
- Stage files explicitly. Sandbox placeholder files (such as `.bashrc`, `.mcp.json`, `.vscode`, `.claude/`) can appear in the working tree inside the managed sandbox. Never stage, ignore or delete them.
