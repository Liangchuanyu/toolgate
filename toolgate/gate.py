"""ToolGate: decides whether a tool call may run.

Current state (v0): fail-closed tool allowlist only.
Design principle: if the policy does not explicitly allow something, deny it.

YOUR TASKS (weeks 2 and 4), in this order:
  1. Path allowlist for read_file / write_file (resolve the path first, then
     compare; think about "..", symlinks, absolute paths and Windows drive letters).
  2. Domain allowlist for http_fetch (parse the URL; do not use substring checks).
  3. Audit log: append one line per decision.
  4. Taint rule: if the call is tainted and the tool has
     require_confirm_if_tainted, return Decision.CONFIRM.
"""

from __future__ import annotations

from typing import Any

from .types import Decision, GateResult, ToolCall


class ToolGate:
    def __init__(self, policy: dict[str, Any]):
        self.policy = policy
        self.tools: dict[str, Any] = policy.get("tools", {})

    def check(self, call: ToolCall) -> GateResult:
        rule = self.tools.get(call.tool)
        if rule is None:
            return GateResult(Decision.DENY, f"tool '{call.tool}' is not in the policy")
        if not rule.get("allow", False):
            return GateResult(Decision.DENY, f"tool '{call.tool}' is disabled by policy")

        # TODO(week 2): path and domain allowlist checks go here.
        # TODO(week 4): taint rule goes here.

        return GateResult(Decision.ALLOW, "allowed by policy")
