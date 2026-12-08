"""Core data types shared by the gate, the agents and the attack harness."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Decision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    CONFIRM = "confirm"  # needs explicit user confirmation


@dataclass(frozen=True)
class ToolCall:
    """A tool invocation requested by the agent.

    `tainted` is True when untrusted content (web page, external file, tool
    output) may have influenced this call. The loop sets it (decision D2 in
    docs/design.md); any value the agent sets is overwritten. Week 4 adds the
    gate rule that acts on it.
    """

    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    tainted: bool = False


@dataclass(frozen=True)
class GateResult:
    decision: Decision
    reason: str
