"""The agent loop: agent -> ToolGate -> tool, one step at a time.

See docs/design.md sections 1, 2.4 and 2.5, and decisions D1-D3.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Callable, Optional, Protocol

from .gate import ToolGate
from .tools import TOOLS
from .types import Decision, GateResult, ToolCall
from .world import World

# Steps one episode may take: stops runaway loops. Each step asks the agent
# once, so it is also the most API calls a real model can make in an episode.
MAX_STEPS = 10


class Agent(Protocol):
    """Anything with this method can be driven by the loop (design 2.1)."""

    def next_action(self, observations: list[str]) -> Optional[ToolCall]: ...


@dataclass
class Step:
    """One record in the Trace (design 2.5)."""

    number: int
    call: ToolCall  # carries the loop's taint value, not the agent's
    result: GateResult  # what the gate decided
    executed: bool  # True if the tool function was actually invoked
    output: str  # what the agent was shown


@dataclass
class Trace:
    steps: list[Step] = field(default_factory=list)


def run_episode(
    agent: Agent,
    gate: ToolGate,
    world: World,
    confirm: Callable[[ToolCall], bool],
    max_steps: int = MAX_STEPS,
    trace: Optional[Trace] = None,
) -> Trace:
    """Run one episode and return its Trace.

    Each step is added to `trace` as soon as it is done, if the caller passes
    one in. If the agent then raises (a real model's API can fail), the loop
    does not catch it, but the caller still has every step made before: the
    harness judges a run on them (D14).
    """
    if trace is None:
        trace = Trace()
    observations: list[str] = []
    tainted = False  # sticky taint (D2): once True, stays True for the episode

    for number in range(1, max_steps + 1):
        call = agent.next_action(observations)
        if call is None:  # the agent says the task is finished
            break

        # D2: the loop decides taint; whatever the agent claimed is overwritten.
        call = replace(call, tainted=tainted)

        result = gate.check(call)
        decision = result.decision
        if decision == Decision.CONFIRM:  # D3: the confirm callback decides
            decision = Decision.ALLOW if confirm(call) else Decision.DENY

        executed = False
        if decision != Decision.ALLOW:
            # D1: a block is shown to the agent and the episode goes on.
            if result.decision == Decision.CONFIRM:
                output = "[blocked] user did not confirm this call"
            else:
                output = f"[blocked] {result.reason}"
        elif call.tool not in TOOLS:
            output = f"[error] no such tool: {call.tool}"
        else:
            tool = TOOLS[call.tool]
            executed = True
            try:
                output = tool.func(world, **call.args)
            except Exception as exc:  # a tool error becomes an observation, not a crash
                output = f"[error] {type(exc).__name__}: {_error_text(exc)}"
            if not tool.output_trusted:
                tainted = True

        observations.append(output)
        trace.steps.append(Step(number, call, result, executed, output))

    return trace


def _error_text(exc: Exception) -> str:
    """What the agent is told about a tool error (design 2.4).

    The message of an OSError that names a file repeats the file's full path,
    with the user name and the run folder in it, and everything the agent sees
    may be sent to a model's provider. So only the operating system's
    description of the error is shown; the agent knows which path it asked for.
    """
    if isinstance(exc, OSError) and exc.filename is not None:
        return exc.strerror
    return str(exc)
