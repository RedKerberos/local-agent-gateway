# Local Agent Administration Gateway

**Version:** 0.0.2 (prototype; synthetic data only)
**Branch:** `prototype`
**Status:** Development prototype. Not approved for deployment or for administering live infrastructure.

The gateway will eventually let an AI assistant perform controlled administration of locally hosted infrastructure, so the owner no longer has to relay commands and results by hand. It exposes a small set of tools over MCP. All restrictions are enforced by the gateway and the operating system, not by instructions to the AI.

This version provides:

- a transport-independent gateway core using only the Python standard library. It covers request validation, command policy, workspace confinement, a restricted execution worker, session lifecycle and a hash-chained audit log;
- a thin MCP stdio adapter for the official MCP Python SDK. The SDK is **not yet approved or installed**, so the adapter is untested; see [dependencies](docs/dependencies.md);
- a CLI for manual use without AI;
- 54 automated tests against synthetic fixtures;
- a **proposed** systemd deployment with OS-level isolation. It is not installed or activated; see [deploy/](deploy/README.md).

## Tools

| Tool | Purpose |
|---|---|
| `session_status` | Session state, remaining lifetime, isolation mode, limits |
| `session_terminate` | End the session now; kills all running commands |
| `workspace_list` | List a workspace directory (symlinks reported, never followed) |
| `file_read` | Read a bounded UTF-8 file from the workspace |
| `file_write` | Create or atomically overwrite a bounded UTF-8 file in the workspace |
| `command_list` | Show the approved commands and their argument rules |
| `command_execute` | Start an approved command by ID (no shell, no executable choice) |
| `command_status` | Job state and captured, bounded output |
| `command_cancel` | Kill a running job |

## Quick start (development, synthetic data)

```sh
python3 -m unittest discover -s tests -t . -v

# Manual use without AI: write a local config that points at a synthetic workspace
#   (see docs/development.md), then:
PYTHONPATH=src python3 -m local_agent_gateway --config /path/to/gateway.json tools
PYTHONPATH=src python3 -m local_agent_gateway --config /path/to/gateway.json \
    call command_execute '{"command": "echo", "args": ["hello"]}'
PYTHONPATH=src python3 -m local_agent_gateway audit-verify /path/to/audit.jsonl
```

## Documentation

| Topic | Document |
|---|---|
| Agent and collaboration rules | [AGENTS.md](AGENTS.md) |
| Architecture and component boundaries | [docs/architecture.md](docs/architecture.md) |
| Threat model | [docs/threat-model.md](docs/threat-model.md) |
| Development and testing | [docs/development.md](docs/development.md) |
| Known limitations | [docs/limitations.md](docs/limitations.md) |
| Acceptance test specification and results | [docs/acceptance-tests.md](docs/acceptance-tests.md) |
| Dependencies and approval requests | [docs/dependencies.md](docs/dependencies.md) |
| Historical v0.0.1 connectivity record | [docs/v0.0.1-connectivity-record.md](docs/v0.0.1-connectivity-record.md) |
| Proposed deployment (not activated) | [deploy/README.md](deploy/README.md) |

## Layout

```
src/local_agent_gateway/   gateway core, MCP adapter, CLI
tests/                     unittest suite (synthetic fixtures created per test)
config/                    example configuration and command policy
deploy/                    PROPOSED administrator deployment files (not installed)
docs/                      architecture, threat model, acceptance tests, records
```
