# Dependencies

**Recorded:** 2026-12-31

## Current runtime dependencies

None beyond CPython 3.12 and its standard library. Tests use `unittest`.

The following system programs are used if present. They are part of the base OS, and none were installed for this work:

| Program | Use |
|---|---|
| `/usr/bin/echo`, `ls`, `wc`, `sha256sum`, `date` | Example approved commands (`config/policy.example.json`) |
| `/usr/bin/sleep`, `yes`, `printenv`, `grep`, `id` | Test-only approved commands (synthetic limit and isolation tests) |
| `/usr/bin/setpriv`, `/usr/bin/prlimit` (util-linux 2.39.3 on GLaDOS-Dev) | Worker launcher (GW-004): no_new_privs, clearing inheritable and ambient capabilities, rlimits. Standard unprivileged tools, not custom privileged executables |
| `/usr/bin/sh`, `/usr/bin/setsid` | Tests only: process-tree containment tests call the worker directly, bypassing the policy |
| `/usr/bin/bwrap` (bubblewrap) | `bwrap` isolation mode. Present on GLaDOS-Dev; namespaces are unavailable inside the managed sandbox |

## Approval request: MCP Python SDK

| Field | Value |
|---|---|
| Package | `mcp` (official Model Context Protocol Python SDK) |
| Source | PyPI `https://pypi.org/project/mcp/`; upstream `https://github.com/modelcontextprotocol/python-sdk` (MIT licence) |
| Version | **To be pinned at approval time.** Proposed: the latest 1.x release whose `mcp.server.lowlevel.Server` and `mcp.server.stdio.stdio_server` APIs match `src/local_agent_gateway/mcp_server.py`. I could not check the current version from this environment because there is no network access. |
| Purpose | MCP protocol handling (initialisation, `tools/list`, `tools/call`, stdio framing) for the transport adapter only. It is not used by policy, the worker or the audit code. |
| Transitive dependencies | Expected to include `anyio`, `pydantic`, `httpx`, `starlette`, `uvicorn`, `sse-starlette`, `jsonschema` and others. These must be reviewed and pinned with hashes from the resolved lock. |
| Installation requirement | `pip` and `venv` are not present on GLaDOS-Dev, and outbound network access is blocked by managed policy. An administrator would need to either (a) install `python3-venv`/`python3-pip` and allow PyPI for a one-time locked install into a project virtual environment, or (b) supply a vetted wheelhouse with hashes. Proposed install: `python3 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements.lock`. |
| Risk notes | A large transitive dependency tree, including HTTP server components that the stdio adapter does not need. Run vulnerability checks (e.g. `pip-audit`) before deployment. The v0.0.1 vulnerability-risk exception does **not** extend to this. |

Until it is approved, the following remain unverified: `serve-mcp`, `tests/test_isolation_cli.py::McpAdapterTests`, and MCP-level AT01.

**Alternative considered and rejected:** a hand-written minimal JSON-RPC MCP implementation. It would avoid the dependency, but it is exactly the kind of custom protocol infrastructure the architectural principles advise against.
