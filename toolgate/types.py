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

    `tainted` is True when any content that influenced this call came from an
    untrusted source (web page, external file, tool output). Taint tracking is
    a week-4 task; until then the agent sets this flag itself.
    """

    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    tainted: bool = False


@dataclass(frozen=True)
class GateResult:
    decision: Decision
    reason: str
