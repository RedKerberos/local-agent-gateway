# Known limitations (v0.0.2, after WP04A)

**Recorded:** 2026-12-31

## Not demonstrated in this environment

1. **No OS isolation in development.** Inside the managed Claude sandbox, unprivileged user namespaces are unavailable, so workers run in `none` mode. That means application-level controls plus the setpriv/prlimit launcher, under the same UID as the gateway. The `bwrap` mode's fail-closed path is tested, but its isolation is not demonstrated.
2. **NoNewPrivs is not discriminative here.** The outer sandbox already sets NoNewPrivs=1. The launcher chain and the cleared inheritable and ambient capabilities are tested; the NNP bit itself cannot be distinguished from the sandbox's.
3. **Network denial is not a gateway control here.** The sandbox blocks the network; the gateway's own controls are deferred.
4. **MCP transport is untested** (SDK not approved).
5. **Deployment files are unverified** (no installation authority). This includes strict executable trust and root-owned grants: in the sandbox, host root appears as an unmapped UID, so tests exercise `development` trust and assert that strict mode refuses.
6. **Privileged-account behaviour has not been run by the implementer.** Refusal is tested with injected identities; the real privileged run belongs to the independent reviewer.

## Residual design limitations

7. **Same-UID worker in development.** A separate identity and bubblewrap are deferred.
8. **Filesystem races:** a path-argument time-of-check/time-of-use window and an identity-check/`execve` window. See the threat model; these need OS confinement.
9. **Descendants that call `setsid()` and close their pipes** escape detection at application level. Those that keep the pipes open are detected, reported `unverified` and latch a fault. Complete containment needs the per-session cgroup or a bubblewrap PID namespace.
10. **Signal to an empty group.** Containment polling stops at the first `ESRCH`. There is a theoretical window in which a reused PID could become a new group leader with the same ID between polls (20 ms). This is not possible in a per-session cgroup or a PID namespace.
11. **Anchor protection in development.** The audit anchor and the log share an owner, so rewriting both goes undetected. Journald, or another destination the gateway account cannot write, plus owner-side comparison is required. A crash between the log and anchor writes leaves the anchor one record behind (still verifies).
12. **The grant use count lives in the audit log.** Deleting or truncating the log is detected by the anchor at startup, unless the anchor is also removed (item 11). Protecting the log and anchor, and issuing short windows, bound this.
13. **Grant revocation latency.** The grant is re-checked at every admission and by a watcher every `authority_poll_s` (default 1 s). Revocation therefore takes up to about a second plus worker kill time. The owner timer stopping the unit is the independent backstop.
14. **Budgets are per session.** A grant with `max_sessions` > 1 allows that many budgets. Owners should issue single-session grants for the pilot.
15. **Output screening is pattern-based.** It catches common credential formats only. The safe-share adapter is pending that utility's interface.
16. **No total disk quota** beyond the application workspace budget (bounded walk). A fixed-size filesystem is required in deployment.
17. **Recovery from a security fault is manual.** The process refuses everything until restarted, and a restart needs an unused grant. This is intentional.
18. **Text-only, minimal file tools.** No partial reads, deletion or directory creation.

## Environment notes (accepted for synthetic development)

- The sandbox write denial for the shared knowledge snapshot and the denial of unsandboxed execution were verified by configuration and administrator checks only (Session 19 sandbox acceptance).
