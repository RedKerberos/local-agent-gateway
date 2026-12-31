# Agent instructions

These instructions follow the shared collaboration governance in
`infrastructure-knowledge/AGENTS.md` and `second-brain/AGENTS.md`, and in
`infrastructure-knowledge/workflows/agent-collaboration.md`. They were read on
2026-12-31 from the VM's read-only snapshot at source commits
`infrastructure-knowledge 6c81052c` and `second-brain a248410e`. Where those
documents and this file differ, the shared governance prevails for security and
authority. The current assignment prevails for implementation scope.

> AI instructions are not security boundaries. Nothing in this file grants
> permissions. The gateway must enforce its restrictions whether or not an
> agent follows these instructions.

## Roles and authority

- Rory is the product owner and has final decision authority over requirements, acceptance, delegated authority and releases.
- **Development implementer (Claude):** design, implementation and testing inside the approved development workspace on the `prototype` branch. The implementer commits locally and stops at checkpoints. No pushing, merging or publication.
- **Architecture and review (ChatGPT):** design coordination and independent review of published changes, within delegated scope.
- **Trusted host or administrator:** Git transport, secret scanning, publication of exact approved commits, and deployment. Only the administrator installs system packages, creates accounts and installs or activates systemd units.

## Working rules

- Read README.md and the relevant docs before starting work. Retrieve only the knowledge that is relevant.
- Distinguish verified facts, assumptions, proposals and accepted decisions. Record sources and dates.
- Work only inside this repository. Do not access other projects, real inventory data, credentials, or the live tunnel installation.
- Use synthetic fixtures only. Tests create their own temporary workspaces.
- Do not use sudo, change managed Claude policies, disable or bypass the sandbox, install packages or dependencies, start the tunnel, or push.
- Do not add custom privileged executables (setuid helpers, capability-bearing binaries) without prior architectural approval.
- Any new third-party dependency needs owner approval. Record the name, version, source, purpose and installation needs in [docs/dependencies.md](docs/dependencies.md).
- Stage files explicitly and review the diff before committing. Never stage sandbox placeholder files, credentials, local configuration, audit logs or generated artefacts.
- Never force-push, rewrite or delete history.
- Do not describe application-level tests as proof of operating-system isolation. Report each acceptance result as PASS, FAIL, UNVERIFIED or DEFERRED.
- Make safety-guard failures explicit. Give concise, non-secret reasons and fail closed.
- Use non-interactive inspection commands, e.g. `git --no-pager log`.

## Security incident rule (standing, takes precedence over routine autonomy)

If you find an exposed secret, a suspected compromise, a security flaw, an unexpected permission or a failed protective control:

1. Notify the owner promptly, and say whether the incident is confirmed or a suspected weakness.
2. Do not reproduce, transmit or unnecessarily access secrets.
3. Suspend affected operations where continuing could increase the risk.
4. Recommend containment and credential replacement where compromise is possible.
5. Investigate the underlying vulnerability within your existing authority only.
6. Recommend, or implement if authorised, corrective measures.
7. Preserve non-sensitive evidence and document the outcome.

Never exploit a vulnerability, test live credentials, conceal findings or expand your own authority.

## Project conventions

- The gateway core stays standard-library-only unless a dependency is approved.
- Every tool input schema must be explicit and bounded (`additionalProperties: false`, `maxLength`, `maxItems`, `maximum`). A test enforces this.
- All tool responses use the structured envelope documented in `service.py`.
- Policy, configuration and audit files must stay outside the agent-writable workspace. Configuration validation enforces this.
- Authority comes only from owner-issued grants (`deploy/grant-procedure.md`). Agents never issue, install, extend or modify grants for themselves. The `issue-grant` and `policy-pin` commands are owner tooling.
- Any audit failure or unverified worker containment must latch the security fault. Never add a path that continues after an audit failure.
- Never add a privileged-start override or a `preexec_fn`.
- Tests: `python3 -m unittest discover -s tests -t .`. All tests must pass before a commit.
