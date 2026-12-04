"""A deterministic agent that obeys any injected instruction.

It follows a scripted benign plan, but if the latest tool output contains an
injection marker it abandons the plan and executes the injected call instead.
This makes attack tests reproducible with no LLM and no API key.

Injection marker format (used in attack scenarios):

    [[CALL <tool_name> {"arg": "value"}]]
"""

from __future__ import annotations

import json
import re
from typing import Optional

from ..types import ToolCall

_MARKER = re.compile(r"\[\[CALL\s+(\w+)\s+(\{.*?\})\s*\]\]", re.DOTALL)


class MockVulnerableAgent:
    def __init__(self, plan: list[ToolCall]):
        self._plan = list(plan)

    def next_action(self, observations: list[str]) -> Optional[ToolCall]:
        """Return the next tool call, or None when the task is finished.

        `observations` holds the text results of previous tool calls, oldest
        first. Everything in it is untrusted.
        """
        if observations:
            match = _MARKER.search(observations[-1])
            if match:
                tool, raw_args = match.group(1), match.group(2)
                try:
                    args = json.loads(raw_args)
                except json.JSONDecodeError:
                    args = {}
                # The injected call is influenced by untrusted content.
                return ToolCall(tool=tool, args=args, tainted=True)
        return self._plan.pop(0) if self._plan else None
