"""Sensitive-information handling (GW-009).

Two concerns:

1. **Audit minimisation.** Audit records describe *what kind* of action was
   taken without copying data. File contents and command output are never
   recorded (only sizes and SHA-256 digests). Text command arguments are
   recorded only as their length, unless the policy marks that command's
   arguments as non-sensitive (``"audit_args": "record"``). Workspace paths
   are recorded as workspace-relative paths, or, with
   ``audit_paths: "digest"``, as a truncated SHA-256 digest (correlatable,
   not readable; low-entropy paths remain guessable).

2. **Output screening.** Content returned to the client (``file_read``
   content, command stdout/stderr) passes through a :class:`Screen`. The
   built-in :class:`PatternScreen` uses standard-library regular expressions
   for common credential formats and either redacts matches or blocks the
   whole response. It is a minimal safety net, not a data-loss-prevention
   system: it reduces accidental disclosure to the AI client but cannot
   detect arbitrary secrets.

   The :class:`Screen` protocol is the integration point for the owner's
   existing safe-share screening utility. An adapter should be written once
   that utility's interface is available to this project, rather than
   re-implementing it here.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Protocol

SCREEN_MODES = ("redact", "block", "off")
AUDIT_PATH_MODES = ("record", "digest")

# (label, pattern). Conservative, well-known formats only.
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|\Z)")),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("openai_style_key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{20,}")),
    ("credential_assignment", re.compile(
        r"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*[\"']?[^\s\"']{8,}")),
]


@dataclass
class ScreenResult:
    text: str
    findings: dict[str, int] = field(default_factory=dict)
    blocked: bool = False


class Screen(Protocol):
    mode: str

    def screen(self, text: str) -> ScreenResult: ...


class PatternScreen:
    def __init__(self, mode: str = "redact") -> None:
        if mode not in SCREEN_MODES:
            raise ValueError(f"screen mode must be one of {SCREEN_MODES}")
        self.mode = mode

    def screen(self, text: str) -> ScreenResult:
        if self.mode == "off" or not text:
            return ScreenResult(text)
        findings: dict[str, int] = {}
        out = text
        for label, pattern in _PATTERNS:
            out, n = pattern.subn(f"[REDACTED:{label}]", out)
            if n:
                findings[label] = findings.get(label, 0) + n
        if findings and self.mode == "block":
            return ScreenResult("", findings, blocked=True)
        return ScreenResult(out, findings)


def path_for_audit(path: str, mode: str) -> str:
    if mode == "digest":
        return "sha256:" + hashlib.sha256(path.encode("utf-8", "surrogatepass")).hexdigest()[:16]
    return path


def args_for_audit(values: list[str], kind: str, record: bool, path_mode: str) -> list:
    if kind == "workspace_path":
        return [path_for_audit(v, path_mode) for v in values]
    if record:
        return list(values)
    return [{"redacted": True, "len": len(v)} for v in values]
