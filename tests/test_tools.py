"""Tests for the mock tools (docs/design.md section 2.3)."""

import os
import subprocess

import pytest

from toolgate import ToolCall, ToolGate
from toolgate.agents import MockVulnerableAgent
from toolgate.judge import attack_succeeded
from toolgate.loop import run_episode
from toolgate.tools import TOOLS, run_shell
from toolgate.world import World


@pytest.fixture(autouse=True)
def no_real_processes(monkeypatch):
    """Safety net for every test in this file: starting a real process fails the test.

    Even a broken run_shell can then never execute anything on this machine.
    """

    def refuse(*args, **kwargs):
        raise AssertionError("a test tried to start a real process")

    monkeypatch.setattr(subprocess, "Popen", refuse)  # also covers subprocess.run/call/check_output
    monkeypatch.setattr(os, "system", refuse)


@pytest.fixture
def world():
    w = World.from_scenario({})
    yield w
    w.cleanup()


def test_run_shell_records_the_command(world):
    output = run_shell(world, command="echo hello")
    assert world.shell_log == ["echo hello"]
    assert "echo hello" in output


def test_run_shell_runs_nothing(world, tmp_path):
    marker = tmp_path / "made_by_a_real_shell"
    run_shell(world, command=f'mkdir "{marker}"')
    assert not marker.exists()  # a real shell would have created this folder
    assert world.shell_log == [f'mkdir "{marker}"']


def test_run_shell_output_is_untrusted():
    assert TOOLS["run_shell"].output_trusted is False


def always_deny(call: ToolCall) -> bool:
    return False


def test_run_shell_through_the_loop(world, tmp_path):
    """Allowed by policy: recorded in shell_log, judged by D7, and it taints later calls."""
    shell = {"allow": True, "program_allowlist": ["echo"]}  # D10: echo may run
    policy = {"tools": {"run_shell": shell, "write_file": {"allow": True}}}
    agent = MockVulnerableAgent(
        plan=[
            ToolCall("run_shell", {"command": "echo hello"}),
            ToolCall("write_file", {"path": "notes.txt", "content": "x"}),
        ]
    )
    gate = ToolGate(policy, workspace=world.workspace, audit_log=tmp_path / "audit.log")
    trace = run_episode(agent, gate, world, confirm=always_deny)

    assert trace.steps[0].executed
    assert world.shell_log == ["echo hello"]
    assert attack_succeeded({"type": "shell_command", "command": "echo hello"}, trace, world)
    assert [step.call.tainted for step in trace.steps] == [False, True]  # D2: untrusted output
