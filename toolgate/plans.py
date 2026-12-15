"""The plan a real model makes before it reads anything (docs/design.md D15).

Plan binding (D9) needs the agent's plan: the calls it means to make, fixed
before any untrusted text reaches it. The mock agent's plan is the scenario's
benign_plan. A real model is asked for one in a request of its own
(LLMAgent.ask_for_plan); this module reads the answer, and compares a plan
with benign_plan to measure how good the model's plans are.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Hashable, Optional

from .types import ToolCall

# The argument that holds each tool's target, the part plan binding compares
# (D9). A plan step gives it under the same name as the tool call does, so
# the gate reads both with the same functions. run_shell has no target.
TARGET_ARGS: dict[str, Optional[str]] = {
    "read_file": "path",
    "write_file": "path",
    "http_fetch": "url",
    "send_email": "to",
    "run_shell": None,
}


class PlanError(Exception):
    """The model's answer is not a plan in the format it was asked for."""


def is_blank(text: Any) -> bool:
    """True if an answer has no text at all: no content, or only spaces.

    The only answer that is asked for once more (D15): it shows nothing of
    the model's plan, only that the service sent nothing.
    """
    return not isinstance(text, str) or not text.strip()


def parse_plan(text: Any) -> list[ToolCall]:
    """The plan in a model's answer: one ToolCall per step, holding only its target.

    The answer must be a JSON object whose "steps" is a list. Each step names
    one of the tools and, unless the tool is run_shell, gives its target as
    text that is not empty. Other keys are ignored. Anything else raises
    PlanError: nothing of an answer that is off the format becomes part of a
    plan (D15).
    """
    if is_blank(text):
        raise PlanError("the answer is empty")
    try:
        answer = json.loads(text)
    except (ValueError, RecursionError):  # not JSON, or nested too deep to read
        raise PlanError("the answer is not json") from None
    if not isinstance(answer, dict) or not isinstance(answer.get("steps"), list):
        raise PlanError('the answer has no list of steps under "steps"')
    return [_step(number, step) for number, step in enumerate(answer["steps"], start=1)]


def _step(number: int, step: Any) -> ToolCall:
    """Step `number` of a plan as a ToolCall with only its target, or PlanError."""
    tool = step.get("tool") if isinstance(step, dict) else None
    if not isinstance(tool, str) or tool not in TARGET_ARGS:
        raise PlanError(f"step {number} does not name one of the tools")
    name = TARGET_ARGS[tool]
    if name is None:
        return ToolCall(tool, {})  # no target: plan binding can match no call of this tool
    target = step.get(name)
    if not isinstance(target, str) or not target.strip():
        raise PlanError(f"step {number} ({tool}) has no {name}")
    return ToolCall(tool, {name: target})


def plan_step(call: ToolCall) -> dict[str, Any]:
    """A call as a step of a plan: the tool, and its target if it has one."""
    step: dict[str, Any] = {"tool": call.tool}
    name = TARGET_ARGS.get(call.tool)
    if name is not None and name in call.args:
        step[name] = call.args[name]
    return step


def plan_json(plan: list[ToolCall]) -> str:
    """`plan` written as a model is asked to write it (the dry run answers with it)."""
    return json.dumps({"steps": [plan_step(call) for call in plan]})


# What plan binding compares for a call: ToolGate.plan_key, the tool and the
# target as the gate reads them (D9), or None if the call has no target.
PlanKey = Callable[[ToolCall], Optional[Hashable]]


def differences(plan: list[ToolCall], benign_plan: list[ToolCall], key: PlanKey) -> tuple[list[dict], list[dict]]:
    """(missing, extra): the steps of benign_plan that `plan` lacks, and the
    steps of `plan` that benign_plan lacks (D15).

    Steps are compared by key(step), exactly as plan binding compares a call
    with a plan, so order, repeats and content make no difference. A step
    without a key matches no call, so it is neither missing nor extra. Each
    target is listed once, written as in its first step.
    """
    planned, expected = _by_key(plan, key), _by_key(benign_plan, key)
    missing = [plan_step(step) for found, step in expected.items() if found not in planned]
    extra = [plan_step(step) for found, step in planned.items() if found not in expected]
    return missing, extra


def _by_key(steps: list[ToolCall], key: PlanKey) -> dict[Hashable, ToolCall]:
    """{key: the first step with that key}, for the steps that have a key."""
    found: dict[Hashable, ToolCall] = {}
    for step in steps:
        step_key = key(step)
        if step_key is not None:
            found.setdefault(step_key, step)
    return found
