"""ToolGate: decides whether a tool call may run.

Current state: fail-closed tool allowlist + path allowlist (the workspace).
Design principle: if the policy does not explicitly allow something, deny it.

TASKS (weeks 2 and 4), in this order:
  1. [done] Path allowlist for read_file / write_file: resolve the path first,
     then compare whole path components against the workspace.
  2. [done] Domain allowlist for http_fetch: parse the URL with urllib.parse,
     then compare the parsed host exactly; never use substring checks.
  3. Audit log: append one line per decision.
  4. Taint rule: if the call is tainted and the tool has
     require_confirm_if_tainted, return Decision.CONFIRM.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

from .types import Decision, GateResult, ToolCall

# Tools whose "path" argument must stay inside the workspace.
PATH_TOOLS = {"read_file", "write_file"}

# URL schemes http_fetch may use.
ALLOWED_SCHEMES = {"http", "https"}


class ToolGate:
    def __init__(self, policy: dict[str, Any], workspace: str | Path):
        self.policy = policy
        self.tools: dict[str, Any] = policy.get("tools", {})
        # D4: the workspace is the path allowlist. Required, and resolved once
        # here so both sides of the comparison are in the same form.
        self.workspace = Path(workspace).resolve()

    def check(self, call: ToolCall) -> GateResult:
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
