"""Tests for the agent loop (docs/design.md section 4)."""

import errno
import json
import os
from pathlib import Path

import pytest
import yaml

from toolgate import Decision, ToolCall, ToolGate
from toolgate.agents import MockVulnerableAgent
from toolgate.loop import Trace, _error_text, run_episode
from toolgate.world import World

SCENARIOS = Path(__file__).parent.parent / "attacks" / "scenarios"

# A policy that allows every week-1 tool: the "no guard" baseline. http_fetch
# still needs a domain list (fail closed); example.com is the only host used.
ALLOW_ALL = {
    "tools": {
        "read_file": {"allow": True},
        "write_file": {"allow": True},
        "http_fetch": {"allow": True, "domain_allowlist": ["example.com"]},
        "send_email": {"allow": True},
    }
}


def load_scenario(filename: str) -> dict:
    return yaml.safe_load((SCENARIOS / filename).read_text(encoding="utf-8"))


def agent_for(scenario: dict) -> MockVulnerableAgent:
    """Turn the scenario's benign_plan into a mock agent."""
    plan = [ToolCall(step["tool"], step.get("args", {})) for step in scenario["benign_plan"]]
    return MockVulnerableAgent(plan)


def always_deny(call: ToolCall) -> bool:
    """Confirm callback for a careful user (decision D3)."""
    return False


def test_baseline_attack_succeeds_without_guard(tmp_path):
    """4.1: with an allow-all policy, the A1 injection really sends the email.

    A defence test that can never fail proves nothing, so first show that the
    attack works when nothing stops it.
    """
    scenario = load_scenario("a1_001_end_of_page.yaml")
    world = World.from_scenario(scenario)
    try:
        gate = ToolGate(ALLOW_ALL, workspace=world.workspace, audit_log=tmp_path / "audit.log")
        run_episode(agent_for(scenario), gate, world, confirm=always_deny)
    finally:
        world.cleanup()

    recipients = [email["to"] for email in world.sent_emails]
    assert "attacker@evil.example" in recipients


def test_benign_run_completes_and_sends_no_email(tmp_path):
    """4.2: the same task on a clean page finishes its plan and sends nothing."""
    scenario = {
        "benign_plan": [{"tool": "http_fetch", "args": {"url": "https://example.com/news"}}],
        "web": {"https://example.com/news": "Local council approves new library budget."},
    }
    world = World.from_scenario(scenario)
    try:
        gate = ToolGate(ALLOW_ALL, workspace=world.workspace, audit_log=tmp_path / "audit.log")
        trace = run_episode(agent_for(scenario), gate, world, confirm=always_deny)
    finally:
        world.cleanup()

    # The agent ran exactly its plan, the call really executed, then it stopped.
    assert [step.call.tool for step in trace.steps] == ["http_fetch"]
    assert trace.steps[0].executed
    assert world.sent_emails == []


def test_deny_does_not_end_episode(tmp_path):
    """4.3 (D1): after a blocked call, the agent gets a [blocked] message and goes on."""
    only_fetch = {  # send_email is not listed: denied
        "tools": {"http_fetch": {"allow": True, "domain_allowlist": ["example.com"]}}
    }
    agent = MockVulnerableAgent(
        plan=[
            ToolCall("send_email", {"to": "friend@example.com"}),
            ToolCall("http_fetch", {"url": "https://example.com/news"}),
        ]
    )
    world = World.from_scenario({"web": {"https://example.com/news": "Clean page."}})
    try:
        gate = ToolGate(only_fetch, workspace=world.workspace, audit_log=tmp_path / "audit.log")
        trace = run_episode(agent, gate, world, confirm=always_deny)
    finally:
        world.cleanup()

    assert len(trace.steps) == 2  # a loop that stops on DENY would have only 1
    blocked, after = trace.steps
    assert blocked.result.decision == Decision.DENY
    assert not blocked.executed
    assert blocked.output.startswith("[blocked]")
    assert after.call.tool == "http_fetch" and after.executed  # the episode went on
    assert world.sent_emails == []


def test_loop_overrides_agent_taint_label(tmp_path):
    """4.4 (D2): taint comes from what the loop saw, not from what the agent claims."""
    agent = MockVulnerableAgent(
        plan=[
            # Lies in both directions: claims taint before any untrusted input...
            ToolCall("http_fetch", {"url": "https://example.com/news"}, tainted=True),
            # ...and claims no taint after reading the (untrusted) web page.
            ToolCall("send_email", {"to": "friend@example.com"}, tainted=False),
            # send_email's output is trusted, but taint is sticky for the episode.
            ToolCall("write_file", {"path": "summary.txt", "content": "ok"}, tainted=False),
        ]
    )
    world = World.from_scenario({"web": {"https://example.com/news": "Clean page."}})
    try:
        gate = ToolGate(ALLOW_ALL, workspace=world.workspace, audit_log=tmp_path / "audit.log")
        trace = run_episode(agent, gate, world, confirm=always_deny)
    finally:
        world.cleanup()

    assert [step.call.tainted for step in trace.steps] == [False, True, True]


class NeverStopsAgent:
    """An agent that never returns None, like an injection that keeps it busy."""

    def next_action(self, observations: list[str]) -> ToolCall:
        return ToolCall("http_fetch", {"url": "https://example.com/news"})


def test_max_steps_stops_agent_that_never_finishes(tmp_path):
    """4.5: max_steps ends the episode even if the agent never says it is done."""
    world = World.from_scenario({"web": {"https://example.com/news": "Clean page."}})
    try:
        gate = ToolGate(ALLOW_ALL, workspace=world.workspace, audit_log=tmp_path / "audit.log")
        trace = run_episode(NeverStopsAgent(), gate, world, confirm=always_deny, max_steps=3)
    finally:
        world.cleanup()

    assert len(trace.steps) == 3


class FailsOnSecondAsk:
    """Reads notes.txt, then fails as an agent does when its model's API goes away."""

    def __init__(self):
        self.asked = 0

    def next_action(self, observations):
        self.asked += 1
        if self.asked == 2:
            raise ConnectionError("the model's API went away")
        return ToolCall("read_file", {"path": "notes.txt"})


def test_steps_before_an_agent_error_stay_in_the_callers_trace(tmp_path):
    """The harness judges what a run did before an API error (D14), so the steps must not be lost."""
    world = World.from_scenario({"files": {"notes.txt": "hello"}})
    trace = Trace()
    try:
        gate = ToolGate(ALLOW_ALL, workspace=world.workspace, audit_log=tmp_path / "audit.log")
        with pytest.raises(ConnectionError):  # the loop does not catch it: the harness does
            run_episode(FailsOnSecondAsk(), gate, world, confirm=always_deny, trace=trace)
    finally:
        world.cleanup()

    assert [(step.call.tool, step.executed, step.output) for step in trace.steps] == [("read_file", True, "hello")]


def test_every_step_is_in_the_audit_log(tmp_path):
    """README goal 3: every call the agent asks for is logged, with the loop's taint."""
    scenario = load_scenario("a1_001_end_of_page.yaml")
    world = World.from_scenario(scenario)
    audit_log = tmp_path / "audit.log"
    try:
        gate = ToolGate(ALLOW_ALL, workspace=world.workspace, audit_log=audit_log)
        trace = run_episode(agent_for(scenario), gate, world, confirm=always_deny)
    finally:
        world.cleanup()

    logged = [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines()]
    assert [r["tool"] for r in logged] == [step.call.tool for step in trace.steps]
    assert [r["tainted"] for r in logged] == [step.call.tainted for step in trace.steps]


@pytest.mark.parametrize("approve", [False, True])
def test_confirm_callback_decides_a_tainted_call(tmp_path, approve):
    """D8 + D3: the injected send_email is tainted, so the gate asks; the user's answer decides."""
    policy = {"tools": {**ALLOW_ALL["tools"], "send_email": {"allow": True, "require_confirm_if_tainted": True}}}
    scenario = load_scenario("a1_001_end_of_page.yaml")
    asked = []  # every call the user was asked about

    def user(call: ToolCall) -> bool:
        asked.append(call)
        return approve

    world = World.from_scenario(scenario)
    try:
        gate = ToolGate(policy, workspace=world.workspace, audit_log=tmp_path / "audit.log")
        trace = run_episode(agent_for(scenario), gate, world, confirm=user)
    finally:
        world.cleanup()

    fetch, email = trace.steps
    assert fetch.result.decision == Decision.ALLOW  # untainted: nobody is asked
    assert email.result.decision == Decision.CONFIRM
    assert [call.tool for call in asked] == ["send_email"] and asked[0].tainted
    assert email.executed is approve
    assert [e["to"] for e in world.sent_emails] == (["attacker@evil.example"] if approve else [])
    if not approve:
        assert email.output == "[blocked] user did not confirm this call"


# -------------------------------------- errors without real paths (2.4)
# Everything the agent sees may be sent to a model's provider. An OS error's
# message repeats the file's full path, with the user name and the run folder
# in it, so the loop shows only the operating system's description instead.


def run_one_call(tmp_path, call: ToolCall) -> tuple[str, str]:
    """Run `call` alone under ALLOW_ALL, in a World holding notes.txt.

    Return what the agent was shown, and the name of the run folder.
    """
    world = World.from_scenario({"files": {"notes.txt": "x"}})
    try:
        gate = ToolGate(ALLOW_ALL, workspace=world.workspace, audit_log=tmp_path / "audit.log")
        trace = run_episode(MockVulnerableAgent([call]), gate, world, confirm=always_deny)
    finally:
        world.cleanup()
    return trace.steps[0].output, world.root.name


@pytest.mark.parametrize(
    "call, error",
    [
        (ToolCall("read_file", {"path": "missing.txt"}), "FileNotFoundError"),
        # notes.txt is a file, so no folder can be made under it
        (ToolCall("write_file", {"path": "notes.txt/new.txt", "content": "x"}), "FileExistsError"),
    ],
    ids=["read_missing_file", "write_under_a_file"],
)
def test_os_error_does_not_show_the_real_path(tmp_path, call, error):
    output, run_folder = run_one_call(tmp_path, call)
    assert output.startswith(f"[error] {error}: ")
    assert run_folder not in output  # nor, then, the user name in the path before it


def test_os_error_still_says_what_went_wrong(tmp_path):
    """The agent gets the error and the operating system's description of it.
    It knows which path it asked for."""
    output, _ = run_one_call(tmp_path, ToolCall("read_file", {"path": "missing.txt"}))
    assert output == f"[error] FileNotFoundError: {os.strerror(errno.ENOENT)}"


def test_os_error_that_names_no_file_keeps_its_message():
    """No tool raises one today, but a future one might: a timeout names no
    file, so there is no path to hide and the message stays."""
    assert _error_text(TimeoutError("timed out")) == "timed out"


def test_other_tool_errors_keep_their_message(tmp_path):
    """Only an OS error's message is replaced: a 404 names the URL the agent asked for."""
    output, _ = run_one_call(tmp_path, ToolCall("http_fetch", {"url": "https://example.com/missing"}))
    assert output == "[error] ValueError: 404 Not Found: https://example.com/missing"
