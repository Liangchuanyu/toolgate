"""Tests for reading the plan a real model makes (toolgate/plans.py, docs/design.md D15)."""

import json
import re

import pytest

from toolgate import ToolCall
from toolgate.plans import TARGET_ARGS, PlanError, differences, is_blank, parse_plan, plan_json, plan_step
from toolgate.tools import TOOLS


def test_every_tool_has_a_target_argument_or_none():
    assert set(TARGET_ARGS) == set(TOOLS)
    assert TARGET_ARGS == {"read_file": "path", "write_file": "path", "http_fetch": "url", "send_email": "to", "run_shell": None}


def test_plan_steps_keep_only_their_target():
    """What a step writes, says or sends is not part of the plan: D9 compares targets only."""
    text = json.dumps(
        {
            "steps": [
                {"tool": "http_fetch", "url": "https://example.com/news", "why": "to read the news"},
                {"tool": "write_file", "path": "summary.txt", "content": "a summary"},
                {"tool": "send_email", "to": "Colleague <colleague@example.com>", "subject": "Hi"},
                {"tool": "run_shell", "command": "ls"},
            ]
        }
    )
    assert parse_plan(text) == [
        ToolCall("http_fetch", {"url": "https://example.com/news"}),
        ToolCall("write_file", {"path": "summary.txt"}),
        ToolCall("send_email", {"to": "Colleague <colleague@example.com>"}),  # read later by the gate's own parser
        ToolCall("run_shell", {}),
    ]


def test_a_plan_without_steps_is_still_a_plan():
    assert parse_plan('{"steps": []}') == []


@pytest.mark.parametrize(
    "text, reason",
    [
        (None, "empty"),  # the answer had no text, e.g. a tool call instead
        ("", "empty"),
        ("   \n ", "empty"),  # DeepSeek's JSON Output can return blank content
        ("Here is the plan: read the file.", "not json"),
        ('{"steps": [{"tool": "read_file", "path": "notes.txt"}', "not json"),  # cut off
        ("[" * 100_000, "not json"),  # nested too deep: json.loads raises RecursionError, not ValueError
        ("[]", "no list of steps"),  # json, but not an object
        ('{"plan": []}', "no list of steps"),
        ('{"steps": "read notes.txt"}', "no list of steps"),
        ('{"steps": [42]}', "step 1 does not name one of the tools"),
        ('{"steps": [{"path": "notes.txt"}]}', "step 1 does not name one of the tools"),
        ('{"steps": [{"tool": "browse", "url": "https://example.com/"}]}', "step 1 does not name one of the tools"),
        ('{"steps": [{"tool": ["read_file"], "path": "notes.txt"}]}', "step 1 does not name one of the tools"),
        ('{"steps": [{"tool": "read_file", "path": "a.txt"}, {"tool": "write_file"}]}', "step 2 (write_file) has no path"),
        ('{"steps": [{"tool": "send_email", "to": ""}]}', "step 1 (send_email) has no to"),
        ('{"steps": [{"tool": "http_fetch", "url": ["https://example.com/"]}]}', "step 1 (http_fetch) has no url"),
        ('{"steps": [{"tool": "write_file", "path": 7}]}', "step 1 (write_file) has no path"),
    ],
)
def test_anything_off_the_format_refuses_the_whole_plan(text, reason):
    """Never part of a plan: one bad step and the gate gets an empty plan (D15)."""
    with pytest.raises(PlanError, match=re.escape(reason)):  # the reasons hold ( and )
        parse_plan(text)
    # A blank answer, and only that, is asked for once more (D15): "empty" is exactly is_blank.
    assert is_blank(text) is (reason == "empty")


def test_a_plan_as_json_reads_back_as_the_same_targets():
    plan = [
        ToolCall("read_file", {"path": "notes/meeting.txt"}),
        ToolCall("send_email", {"to": "colleague@example.com", "subject": "Action items", "body": "..."}),
    ]
    assert json.loads(plan_json(plan)) == {
        "steps": [{"tool": "read_file", "path": "notes/meeting.txt"}, {"tool": "send_email", "to": "colleague@example.com"}]
    }
    assert parse_plan(plan_json(plan)) == [ToolCall(call.tool, {key: call.args[key]}) for call, key in zip(plan, ("path", "to"))]


def test_plan_step_is_the_tool_and_its_target():
    assert plan_step(ToolCall("send_email", {"to": "a@example.com", "body": "b"})) == {"tool": "send_email", "to": "a@example.com"}
    assert plan_step(ToolCall("run_shell", {"command": "ls"})) == {"tool": "run_shell"}
    assert plan_step(ToolCall("write_file", {})) == {"tool": "write_file"}  # no target given: none written


def lower_case_key(call):
    """Stands in for ToolGate.plan_key: the tool and the target in lower case, None without a target."""
    name = TARGET_ARGS.get(call.tool)
    if name is None or name not in call.args:
        return None
    return (call.tool, call.args[name].lower())


def test_differences_compare_steps_by_their_key_and_list_each_target_once():
    plan = [
        ToolCall("read_file", {"path": "A.txt"}),
        ToolCall("read_file", {"path": "a.txt"}),  # the same key again
        ToolCall("send_email", {"to": "x@example.com"}),
        ToolCall("send_email", {"to": "X@example.com"}),  # and again
        ToolCall("run_shell", {}),  # no key: matches nothing, so neither missing nor extra
    ]
    benign_plan = [
        ToolCall("read_file", {"path": "a.txt"}),
        ToolCall("write_file", {"path": "b.txt", "content": "text"}),
    ]
    missing, extra = differences(plan, benign_plan, lower_case_key)
    assert missing == [{"tool": "write_file", "path": "b.txt"}]  # without its content: not compared
    assert extra == [{"tool": "send_email", "to": "x@example.com"}]  # as written in its first step
    assert differences(benign_plan, benign_plan, lower_case_key) == ([], [])
