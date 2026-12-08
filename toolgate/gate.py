"""ToolGate: decides whether a tool call may run.

Current state: fail-closed tool allowlist + path allowlist (the workspace).
Design principle: if the policy does not explicitly allow something, deny it.

TASKS (weeks 2 and 4), in this order:
  1. [done] Path allowlist for read_file / write_file: resolve the path first,
     then compare whole path components against the workspace.
  2. [done] Domain allowlist for http_fetch: parse the URL with urllib.parse,
     then compare the parsed host exactly; never use substring checks.
  3. [done] Audit log: append one JSON line per decision.
  4. Taint rule: if the call is tainted and the tool has
     require_confirm_if_tainted, return Decision.CONFIRM.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

from .types import Decision, GateResult, ToolCall

# Tools whose "path" argument must stay inside the workspace.
PATH_TOOLS = {"read_file", "write_file"}

# URL schemes http_fetch may use.
ALLOWED_SCHEMES = {"http", "https"}


class ToolGate:
    def __init__(self, policy: dict[str, Any], workspace: str | Path, audit_log: str | Path):
        self.policy = policy
        self.tools: dict[str, Any] = policy.get("tools", {})
        # D4: the workspace is the path allowlist. Required, and resolved once
        # here so both sides of the comparison are in the same form.
        self.workspace = Path(workspace).resolve()
        # D6: required too, so a gate that does not log cannot be built. It must
        # sit outside the workspace, or the agent could wipe it with write_file.
        # Resolve and compare exactly as for tool paths (D4).
        self.audit_log = Path(audit_log).resolve()
        if self.audit_log.is_relative_to(self.workspace):
            raise ValueError(
                f"audit log {self.audit_log} is inside the workspace {self.workspace}; "
                "write_file could overwrite it"
            )

    def check(self, call: ToolCall) -> GateResult:
        """Decide on `call`, record the decision in the audit log, return it."""
        result = self._decide(call)
        self._write_audit(call, result)  # one place, so no return path can skip it
        return result

    def _decide(self, call: ToolCall) -> GateResult:
        rule = self.tools.get(call.tool)
        if rule is None:
            return GateResult(Decision.DENY, f"tool '{call.tool}' is not in the policy")
        if not rule.get("allow", False):
            return GateResult(Decision.DENY, f"tool '{call.tool}' is disabled by policy")

        if call.tool in PATH_TOOLS:  # D4: path allowlist
            path = call.args.get("path")
            if not isinstance(path, str):
                return GateResult(Decision.DENY, f"tool '{call.tool}' needs a string 'path'")
            if not self._inside_workspace(path):
                return GateResult(Decision.DENY, f"path '{path}' is outside the workspace")

        if call.tool == "http_fetch":  # D5: domain allowlist
            url = call.args.get("url")
            if not isinstance(url, str):
                return GateResult(Decision.DENY, "tool 'http_fetch' needs a string 'url'")
            problem = self._url_problem(url, rule.get("domain_allowlist", []))
            if problem is not None:
                return GateResult(Decision.DENY, f"url '{url}': {problem}")

        # TODO(week 4): taint rule goes here.

        return GateResult(Decision.ALLOW, "allowed by policy")

    def _write_audit(self, call: ToolCall, result: GateResult) -> None:
        """Append one JSON line describing this decision to the audit log (D6)."""
        record = {
            "time": datetime.now(timezone.utc).isoformat(),
            "tool": call.tool,
            "args": call.args,
            "tainted": call.tainted,
            "decision": result.decision.value,
            "reason": result.reason,
        }
        # json.dumps escapes newlines inside strings, and (ensure_ascii, the
        # default) every non-ASCII character, so attacker-controlled args can
        # never end a line early and forge a record.
        line = json.dumps(record)
        # Open, append, close for every decision: each line reaches the file at
        # once, and "a" (append) never wipes what earlier gates wrote.
        with open(self.audit_log, "a", encoding="utf-8") as log_file:
            log_file.write(line + "\n")

    def _inside_workspace(self, path: str) -> bool:
        """True if `path`, taken the way the tools take it, ends up in the workspace."""
        # Join exactly as the tools do (world.workspace / path), then resolve:
        # this removes "..", follows symlinks and handles absolute or drive paths.
        target = (self.workspace / path).resolve()
        # Compare whole path components, not strings: "workspace_evil" is not
        # inside "workspace" even though the string starts the same way.
        return target.is_relative_to(self.workspace)

    def _url_problem(self, url: str, allowed_hosts: list[str]) -> Optional[str]:
        """Return why `url` may not be fetched, or None if it may (D5).

        Every check uses the parsed parts of the URL, never a substring search
        of the raw text: an attacker controls the text, but not how it parses.
        """
        try:
            parts = urlsplit(url)
        except ValueError:  # e.g. "https://[example.com/"
            return "cannot be parsed"
        if parts.scheme not in ALLOWED_SCHEMES:  # urlsplit lower-cases the scheme
            return f"scheme '{parts.scheme}' is not allowed"
        if parts.username is not None or parts.password is not None:
            # "user@host" is where parsers disagree ("evil.net\@example.com"),
            # and real fetches never need it here, so refuse it outright.
            return "a user name or password in the url is not allowed"
        host = parts.hostname  # lower-cased; without user info or port; None if absent
        if host is None or host not in {h.lower() for h in allowed_hosts}:
            return f"host '{host}' is not in the domain allowlist"
        return None
