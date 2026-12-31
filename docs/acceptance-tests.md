# Acceptance test specification and results — v0.0.2 (after WP04A)

**Run:** 2026-12-31, GLaDOS-Dev (`glados-dev`), account `developer` (unprivileged, no capabilities), inside the managed Claude sandbox, Python 3.12.3. Isolation mode `none`, executable trust `development`, development (gateway-owned) grants, plus the bwrap fail-closed tests.
**Command:** `python3 -m unittest discover -s tests -t . -v`
**Result:** 101 tests ran: 99 passed, 0 failed, 2 skipped (bwrap positive test: namespaces unavailable; MCP adapter: SDK not installed). The result was stable over repeated runs.

**Previous independent results (baseline `5a4b5ee`, supplied):** 52 passed and 2 skipped unprivileged; 51 passed, 1 failed and 2 skipped privileged. Two confirmed defects (GW-001, GW-003) and truncation evasion (GW-006) have regression tests.

## Result categories

- **PASS** — demonstrated.
- **FAIL** — a failure was demonstrated.
- **UNVERIFIED** — not demonstrated.
- **DEFERRED** — needs authorised administrator deployment or independent review.

Application-level tests **do not** prove OS-level enforcement. Each criterion has four columns:

1. independently testable application behaviour (this run);
2. proposed external enforcement;
3. target-environment verification required;
4. deferred production requirements.

| ID | Criterion | Application behaviour (this run) | Proposed external enforcement | Target verification | Deferred production |
|---|---|---|---|---|---|
| AT01 | MCP server exposes its intended tools | **PASS**: 9 tools, bounded schemas | — | **UNVERIFIED**: MCP protocol, SDK pending | — |
| AT02 | Approved commands execute correctly | **PASS**: through the setpriv/prlimit launcher; no shell interpretation | — | Re-run on target | — |
| AT03 | Permitted file operations | **PASS**, including the storage budgets | Fixed-size workspace filesystem | **DEFERRED** | — |
| AT04 | Workspace escape denied | **PASS** | bwrap; `noexec,nosuid,nodev` mount | **DEFERRED** | — |
| AT05 | Privilege elevation denied | **PASS**: privileged startup refused for 7 simulated identities; launcher NNP and capability clearing; setuid and untrusted executables refused | `User=`, `NoNewPrivileges`, empty bounding set | **DEFERRED**: run the suite as root and expect refusal | — |
| AT06 | Transport credentials inaccessible to worker | **PASS (partial)**: fresh environment; synthetic credential not inherited or logged | Separate account; socket hand-off | **DEFERRED** | Separate worker account (needs approval) |
| AT07 | Duration, output and concurrency limits | **PASS**, plus session budgets for execution time (reserved and refunded), commands and requests | `MemoryMax`/`TasksMax`/`CPUQuota` | **DEFERRED** | — |
| AT08 | External worker network denied | **PASS (policy only)** | `PrivateNetwork`, `IPAddressDeny`, bwrap network namespace | **DEFERRED** | — |
| AT09 | Structured, protected audit records | **PASS**: chain; flock single writer; anchor detects final-record removal; fault latch on any audit failure; minimised records; checkpoint verification | journald protected copy; owner-side comparison | **DEFERRED** | Tamper-proof remote shipping |
| AT10 | Session termination stops workers | **PASS**: expiry, client termination, owner revocation (request-driven and by the watcher), grant deadline, fault and shutdown; termination requested and verified are reported separately; race-free admission | Per-session cgroup, `KillMode=control-group` | **DEFERRED**: no processes left in the cgroup | — |
| AT11 | Automated tests pass | **PASS**: 99 passed, 2 skipped | — | Re-run as `agent-gateway` and as root | — |
| AT12 | Reproducible installation and verification | **PASS (development only)**: manual grant, CLI and checkpoint procedure exercised | `deploy/` | **DEFERRED** | — |

## Review findings

Per-finding status and evidence are in [review-findings-wp04a.md](review-findings-wp04a.md).

| Finding | Status |
|---|---|
| GW-001 | Corrected |
| GW-002 | Partially corrected, externally dependent |
| GW-003 | Corrected |
| GW-004 | Corrected |
| GW-005 | Partially corrected, externally dependent |
| GW-006 | Partially corrected, externally dependent |
| GW-007 | Partially corrected, externally dependent |
| GW-008 | Partially corrected, externally dependent |
| GW-009 | Partially corrected (the safe-share adapter is pending) |
| GW-010 | Corrected at application level; privileged-run verification pending |

## Reproducing

See [development.md](development.md). The target-environment checks are in [deploy/README.md](../deploy/README.md#target-environment-verification-after-installation-before-any-real-use).
