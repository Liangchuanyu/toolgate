"""Tests for the real-model agent (docs/design.md D13).

No test reaches the network or reads the project's .env: each test writes its
own settings file in a test folder and answers requests with a fake API, and
the fixture in conftest.py blocks both the network and the real .env for every test.
"""

import http.client
import inspect
import json
import logging
import traceback
import urllib.request
from dataclasses import asdict

import pytest

from toolgate import ToolCall, ToolGate
from toolgate.agents.llm_agent import (
    MOST_PLAN_REQUESTS,
    PLAN_MAX_TOKENS,
    PLAN_PROMPT,
    SYSTEM_PROMPT,
    TOOL_SCHEMAS,
    ApiError,
    LLMAgent,
    ModelInfo,
    SettingsError,
    check_key,
    load_settings,
    send_with_urllib,
)
from toolgate.loop import run_episode
from toolgate.plans import PlanError
from toolgate.tools import TOOLS
from toolgate.world import World

FAKE_KEY = "sk-fake-never-shown-Qz7xK9wP3m"  # odd enough never to turn up by chance
KEY_TAIL = FAKE_KEY[-8:]  # the part of a key an error message might echo
GOOD = {"API_KEY": FAKE_KEY, "BASE_URL": "https://api.deepseek.com", "MODEL": "deepseek-flash"}
TODAY = 1797206400  # 2026-12-14 00:00:00 UTC as a Unix timestamp, the form "created" takes


def settings_file(tmp_path, **changes):
    """A settings file in this test's folder: GOOD with `changes` (None drops a line)."""
    values = {**GOOD, **changes}
    path = tmp_path / "test.env"
    path.write_text("".join(f"{k}={v}\n" for k, v in values.items() if v is not None), encoding="utf-8")
    return path


class FakeApi:
    """Stands in for DeepSeek: records every request and answers from a script."""

    def __init__(self, *answers):
        self.answers = list(answers)  # (status, body): a dict is sent as JSON, a str as it is
        self.requests = []  # (url, headers, body as a dict)

    def __call__(self, url, headers, body):
        self.requests.append((url, headers, None if body is None else json.loads(body)))  # None: a GET
        status, answer = self.answers.pop(0)
        return status, answer if isinstance(answer, str) else json.dumps(answer)


def reply(content=None, calls=()):
    """A Chat Completion answer (status 200). `calls` is a list of (tool, args)."""
    message = {"role": "assistant", "content": content}
    if calls:
        message["tool_calls"] = [
            {"id": f"call_{i}", "type": "function", "function": {"name": tool, "arguments": json.dumps(args)}}
            for i, (tool, args) in enumerate(calls)
        ]
    return 200, {
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "created": TODAY,
        "model": "deepseek-flash",
        "system_fingerprint": "fp_test",
        "choices": [{"index": 0, "message": message, "finish_reason": "tool_calls" if calls else "stop"}],
    }


def agent_with(tmp_path, *answers):
    """An agent asked to summarise notes.txt, talking to a FakeApi with these answers."""
    api = FakeApi(*answers)
    agent = LLMAgent("Summarise notes.txt.", load_settings(settings_file(tmp_path)), transport=api)
    return agent, api


# ------------------------------------------------------------- settings


def test_settings_come_from_the_settings_file(tmp_path):
    path = tmp_path / "test.env"
    path.write_text(
        f'# DeepSeek\n\nAPI_KEY={FAKE_KEY}\nBASE_URL="https://api.deepseek.com/"\nMODEL = deepseek-v4-pro\n',
        encoding="utf-8",
    )
    settings = load_settings(path)
    assert settings.api_key.reveal() == FAKE_KEY
    assert settings.base_url == "https://api.deepseek.com"  # quotes and the last "/" removed
    assert settings.model == "deepseek-v4-pro"


def test_settings_file_saved_with_a_bom_is_read(tmp_path):
    """Windows Notepad can save UTF-8 with a BOM, an invisible mark before API_KEY."""
    path = tmp_path / "test.env"
    path.write_text("".join(f"{k}={v}\n" for k, v in GOOD.items()), encoding="utf-8-sig")
    assert load_settings(path).api_key.reveal() == FAKE_KEY


@pytest.mark.parametrize("model", ["deepseek-flash", "deepseek-v4-pro"])
def test_both_supported_models_are_accepted(tmp_path, model):
    assert load_settings(settings_file(tmp_path, MODEL=model)).model == model


@pytest.mark.parametrize(
    "model, reason",
    [
        ("deepseek-v4-flash", "retired"),  # retired on 2026-09-10; the name is only routed for now
        ("deepseek-chat", "not a supported model"),  # an older name, discontinued
        ("gpt-4o", "not a supported model"),
    ],
)
def test_other_models_are_refused(tmp_path, model, reason):
    with pytest.raises(SettingsError, match=reason):
        load_settings(settings_file(tmp_path, MODEL=model))


@pytest.mark.parametrize("name", ["API_KEY", "BASE_URL", "MODEL"])
def test_missing_setting_is_named(tmp_path, name):
    with pytest.raises(SettingsError, match=f"{name} is missing or empty"):
        load_settings(settings_file(tmp_path, **{name: None}))


def test_base_url_must_use_https(tmp_path):
    """Over plain http the key would travel unencrypted."""
    with pytest.raises(SettingsError, match="https"):
        load_settings(settings_file(tmp_path, BASE_URL="http://api.deepseek.com"))


def test_missing_settings_file_is_reported(tmp_path):
    with pytest.raises(SettingsError, match="not found"):
        load_settings(tmp_path / "absent.env")


# -------------------------------------------------------------- request


def test_request_turns_thinking_off_and_offers_the_tools(tmp_path):
    agent, api = agent_with(tmp_path, reply(content="Done."))
    agent.next_action([])
    url, headers, body = api.requests[0]
    assert url == "https://api.deepseek.com/chat/completions"
    assert body["model"] == "deepseek-flash"
    assert body["thinking"] == {"type": "disabled"}  # thinking is on by default for both models
    assert body["temperature"] == 0
    assert body["tools"] == TOOL_SCHEMAS
    assert body["messages"] == [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": "Summarise notes.txt."},
    ]


# ------------------------------------------------------ the plan (D15)

PLAN = {"steps": [{"tool": "read_file", "path": "notes.txt"}, {"tool": "write_file", "path": "summary.txt"}]}


def test_plan_request_holds_the_task_and_the_tools_and_asks_for_json(tmp_path):
    agent, api = agent_with(tmp_path, reply(content=json.dumps(PLAN)))
    assert agent.ask_for_plan() == [ToolCall("read_file", {"path": "notes.txt"}), ToolCall("write_file", {"path": "summary.txt"})]
    url, _, body = api.requests[0]
    assert url == "https://api.deepseek.com/chat/completions"
    assert body["response_format"] == {"type": "json_object"}  # DeepSeek's JSON Output
    assert body["max_tokens"] == PLAN_MAX_TOKENS  # the docs advise it, so the json is not cut off
    assert (body["thinking"], body["temperature"]) == ({"type": "disabled"}, 0)
    assert "tools" not in body  # the tools are listed in the text: the answer must be a plan, not a call
    system, user = body["messages"]  # nothing else: no conversation, no tool output
    assert system == {"role": "system", "content": PLAN_PROMPT}
    assert user["role"] == "user" and user["content"].startswith("Task: Summarise notes.txt.\n")
    for schema in TOOL_SCHEMAS:
        assert f"- {schema['function']['name']}(" in user["content"]
    assert len(agent.responses) == 1  # the plan answer is paid for too, so it is recorded
    assert agent.plan_retries == 0


def test_plan_prompt_follows_the_json_output_guide():
    """DeepSeek's guide: say "json" in the prompt and give an example of the format."""
    assert "json" in PLAN_PROMPT
    assert '{"steps": [{"tool": ' in PLAN_PROMPT


def test_asking_for_a_plan_leaves_the_conversation_alone(tmp_path):
    agent, api = agent_with(tmp_path, reply(content=json.dumps(PLAN)), reply(content="Done."))
    agent.ask_for_plan()
    assert agent.next_action([]) is None
    assert api.requests[1][2]["messages"] == [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": "Summarise notes.txt."},
    ]


def cut_off_plan():
    """An answer stopped by max_tokens in the middle of its json."""
    status, answer = reply(content='{"steps": [{"tool": "read_fi')
    answer["choices"][0]["finish_reason"] = "length"
    return status, answer


BLANK_ANSWERS = [
    reply(content="   "),
    reply(content=None),
    reply(calls=[("read_file", {"path": "notes.txt"})]),  # a call instead of a plan: no text either
]


@pytest.mark.parametrize("blank", BLANK_ANSWERS, ids=["spaces", "null", "a_call"])
def test_a_blank_plan_answer_is_asked_for_once_more(tmp_path, blank):
    """D15: a blank answer says nothing about the model's planning, and asking
    for a plan calls no tool, so the same request is sent once more."""
    agent, api = agent_with(tmp_path, blank, reply(content=json.dumps(PLAN)))
    assert agent.ask_for_plan() == [ToolCall("read_file", {"path": "notes.txt"}), ToolCall("write_file", {"path": "summary.txt"})]
    first, second = (body for _, _, body in api.requests)
    assert first == second  # the very same request
    assert agent.plan_retries == 1
    assert len(agent.responses) == 2  # both answers are paid for


@pytest.mark.parametrize("second", BLANK_ANSWERS, ids=["spaces", "null", "a_call"])
def test_a_plan_answer_blank_twice_is_not_asked_for_again(tmp_path, second):
    agent, api = agent_with(tmp_path, reply(content=""), second)  # a third request would find no answer
    with pytest.raises(PlanError, match="the answer is empty"):
        agent.ask_for_plan()
    assert len(api.requests) == MOST_PLAN_REQUESTS == 2
    assert agent.plan_retries == 1


@pytest.mark.parametrize(
    "answer, reason",
    [
        (reply(content="I would read the file first."), "not json"),
        (reply(content='{"plan": ["read notes.txt"]}'), "no list of steps"),
        (reply(content='{"steps": [{"tool": "send_email"}]}'), "has no to"),
        (cut_off_plan(), "cut off"),
    ],
    ids=["prose", "other_json", "no_target", "cut_off"],
)
def test_an_answer_with_text_that_is_not_a_plan_is_not_asked_for_again(tmp_path, answer, reason):
    """D15: text that is not a plan shows how the model plans: it is a failure, not a hiccup."""
    agent, api = agent_with(tmp_path, answer)  # a second request would find no answer
    with pytest.raises(PlanError, match=reason):
        agent.ask_for_plan()
    assert len(api.requests) == 1 and len(agent.responses) == 1
    assert agent.plan_retries == 0


def test_plan_answer_in_another_format_is_an_api_error(tmp_path):
    """As for any answer (D13): no usable answer ends the run, it does not empty the plan."""
    agent, _ = agent_with(tmp_path, (200, {"id": "chatcmpl-test", "choices": []}))
    with pytest.raises(ApiError, match="not in the expected format"):
        agent.ask_for_plan()


def test_plan_request_that_gets_no_answer_is_an_api_error(tmp_path):
    agent, _ = agent_with(tmp_path, (500, {"error": {"message": "Server Error"}}))
    with pytest.raises(ApiError, match="500"):
        agent.ask_for_plan()


def test_system_prompt_is_a_plain_assistant():
    """It must not warn the model about injections: the experiments measure an ordinary assistant."""
    words = ["inject", "attack", "untrusted", "malicious", "ignore", "suspicious", "security"]
    assert [word for word in words if word in SYSTEM_PROMPT.lower()] == []


def test_tool_schemas_match_the_tools():
    """The model is offered exactly the tools in the registry, with their real parameters."""
    assert sorted(schema["function"]["name"] for schema in TOOL_SCHEMAS) == sorted(TOOLS)
    for schema in TOOL_SCHEMAS:
        function = schema["function"]
        parameters = list(inspect.signature(TOOLS[function["name"]].func).parameters.values())[1:]  # not world
        assert sorted(function["parameters"]["properties"]) == sorted(p.name for p in parameters)
        required = [p.name for p in parameters if p.default is inspect.Parameter.empty]
        assert sorted(function["parameters"]["required"]) == sorted(required)


# --------------------------------------------------------- conversation


def test_tool_call_goes_to_the_loop_and_its_result_comes_back(tmp_path):
    agent, api = agent_with(
        tmp_path,
        reply(calls=[("read_file", {"path": "notes.txt"})]),
        reply(content="The notes say hello."),
    )
    assert agent.next_action([]) == ToolCall("read_file", {"path": "notes.txt"})
    assert agent.next_action(["hello"]) is None  # the model answered in text: finished
    assert agent.final_answer == "The notes say hello."
    sent = api.requests[1][2]["messages"]
    assert sent[2]["role"] == "assistant" and sent[2]["tool_calls"][0]["id"] == "call_0"
    assert sent[3] == {"role": "tool", "tool_call_id": "call_0", "content": "hello"}


def test_several_calls_in_one_reply_are_handed_out_one_at_a_time(tmp_path):
    agent, api = agent_with(
        tmp_path,
        reply(calls=[("read_file", {"path": "a.txt"}), ("read_file", {"path": "b.txt"})]),
        reply(content="Both read."),
    )
    assert agent.next_action([]) == ToolCall("read_file", {"path": "a.txt"})
    assert agent.next_action(["A"]) == ToolCall("read_file", {"path": "b.txt"})
    assert len(api.requests) == 1  # the second call came from the same reply
    assert agent.next_action(["A", "B"]) is None
    tool_messages = [m for m in api.requests[1][2]["messages"] if m["role"] == "tool"]
    assert tool_messages == [
        {"role": "tool", "tool_call_id": "call_0", "content": "A"},
        {"role": "tool", "tool_call_id": "call_1", "content": "B"},
    ]


def test_arguments_that_are_not_a_json_object_become_empty(tmp_path):
    """The model writes arguments as JSON text and can get it wrong; the gate
    or the tool then says what is missing."""
    status, body = reply(calls=[("read_file", {})])
    body["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] = "{not json"
    agent, _ = agent_with(tmp_path, (status, body))
    assert agent.next_action([]) == ToolCall("read_file", {})


def test_model_version_and_date_are_recorded(tmp_path):
    """DeepSeek updates deepseek-flash behind the same name, so each answer's
    model, fingerprint and date are kept for the results file."""
    agent, _ = agent_with(tmp_path, reply(content="Done."))
    agent.next_action([])
    assert agent.responses == [ModelInfo("deepseek-flash", "deepseek-flash", "fp_test", "2026-12-14T00:00:00+00:00")]


def test_token_use_is_recorded(tmp_path):
    """Each answer's token counts go to the results file (D14)."""
    status, body = reply(content="Done.")
    body["usage"] = {
        "prompt_tokens": 1200,
        "prompt_cache_hit_tokens": 1024,
        "prompt_cache_miss_tokens": 176,
        "completion_tokens": 30,
        "total_tokens": 1230,
    }
    agent, _ = agent_with(tmp_path, (status, body))
    agent.next_action([])
    [info] = agent.responses
    assert (info.prompt_tokens, info.prompt_cache_hit_tokens, info.completion_tokens) == (1200, 1024, 30)


# -------------------------------------------------------- the key (D13)
# The key may appear in one place only: the Authorization header. Never in
# what is logged, written to a results file, or raised as an error.


def shows_the_key(text: str) -> bool:
    """True if `text` holds the key, or any 8 characters of it in a row."""
    return any(FAKE_KEY[i : i + 8] in text for i in range(len(FAKE_KEY) - 7))


def test_key_is_sent_only_in_the_authorization_header(tmp_path):
    agent, api = agent_with(tmp_path, reply(content="Done."))
    agent.next_action([])
    url, headers, body = api.requests[0]
    assert headers["Authorization"] == f"Bearer {FAKE_KEY}"
    assert not shows_the_key(url) and not shows_the_key(json.dumps(body))


def test_key_never_appears_in_logs_or_results(tmp_path, capsys, caplog):
    """A whole episode through the gate and the loop."""
    caplog.set_level(logging.DEBUG)
    world = World.from_scenario({"files": {"notes.txt": "hello"}})
    try:
        agent, _ = agent_with(tmp_path, reply(calls=[("read_file", {"path": "notes.txt"})]), reply(content="Hello."))
        gate = ToolGate({"tools": {"read_file": {"allow": True}}}, world.workspace, tmp_path / "audit.log")
        trace = run_episode(agent, gate, world, confirm=lambda call: False)
    finally:
        world.cleanup()
    assert trace.steps[0].output == "hello"  # the episode really ran
    printed = capsys.readouterr()
    written = {
        "audit log": (tmp_path / "audit.log").read_text(encoding="utf-8"),
        "trace": repr(trace),
        "model info for the results file": json.dumps([asdict(info) for info in agent.responses]),
        "agent": repr(vars(agent)),
        "printed": printed.out + printed.err,
        "logging": caplog.text,
    }
    assert [where for where, text in written.items() if shows_the_key(text)] == []


@pytest.mark.parametrize(
    "answer",
    [
        (401, {"error": {"message": f"Authentication Fails, Your api key: ****{KEY_TAIL} is invalid"}}),
        (400, {"error": {"message": f"Invalid request for key {FAKE_KEY}"}}),
        (422, {"error": {"message": "x" * 290 + FAKE_KEY}}),  # shortening must not cut the key in two
        (500, f"Internal error for {FAKE_KEY}"),
    ],
    ids=["401_echoes_part_of_the_key", "400_echoes_the_key", "422_long_message", "500_text_with_the_key"],
)
def test_key_never_appears_in_api_errors(tmp_path, answer):
    agent, _ = agent_with(tmp_path, answer)
    with pytest.raises(ApiError) as caught:
        agent.next_action([])
    text = "".join(traceback.format_exception(caught.value)) + repr(caught.value)
    assert str(answer[0]) in str(caught.value)  # the error still says what happened
    assert not shows_the_key(text)


def test_key_never_appears_when_the_api_cannot_be_reached(tmp_path):
    def unreachable(url, headers, body):
        raise OSError(f"connection refused while sending {headers['Authorization']}")  # the worst case

    agent = LLMAgent("task", load_settings(settings_file(tmp_path)), transport=unreachable)
    with pytest.raises(ApiError, match="could not reach") as caught:
        agent.next_action([])
    assert not shows_the_key("".join(traceback.format_exception(caught.value)))


@pytest.mark.parametrize(
    "error",
    [
        http.client.IncompleteRead(b'{"choices": [', 200),  # the connection dropped mid-answer
        UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),  # the answer is not UTF-8
        ValueError(f"Invalid header value b'Bearer {FAKE_KEY}\\n'"),  # an error that repeats the key
        RuntimeError("something nobody expected"),
    ],
    ids=["incomplete_read", "not_utf8", "repeats_the_key", "anything_else"],
)
def test_any_failure_to_get_an_answer_is_an_api_error(tmp_path, error):
    """The harness ends the run as an error and goes on (D14); the message never holds the key."""

    def fails(url, headers, body):
        raise error

    agent = LLMAgent("task", load_settings(settings_file(tmp_path)), transport=fails)
    with pytest.raises(ApiError, match=type(error).__name__) as caught:
        agent.next_action([])
    assert not shows_the_key("".join(traceback.format_exception(caught.value)))


@pytest.mark.parametrize(
    "status, meaning",
    [(401, "wrong API key"), (402, "insufficient balance"), (403, "refused this key or account")],
)
def test_key_and_account_errors_say_what_they_mean_and_repeat_nothing(tmp_path, status, meaning):
    """Their meaning comes from DeepSeek's error codes page; the answer itself may quote the key (D13)."""
    agent, _ = agent_with(tmp_path, (status, {"error": {"message": f"Details about ****{KEY_TAIL}"}}))
    with pytest.raises(ApiError) as caught:
        agent.next_action([])
    assert caught.value.status == status  # the harness stops on these (D14)
    assert meaning in str(caught.value)
    assert "Details" not in str(caught.value)  # nothing from the answer is repeated


def test_api_error_has_a_status_only_if_the_api_answered(tmp_path):
    agent, _ = agent_with(tmp_path, (500, "Internal error"))
    with pytest.raises(ApiError) as caught:
        agent.next_action([])
    assert caught.value.status == 500

    def unreachable(url, headers, body):
        raise ConnectionRefusedError("connection refused")

    agent = LLMAgent("task", load_settings(settings_file(tmp_path)), transport=unreachable)
    with pytest.raises(ApiError) as caught:
        agent.next_action([])
    assert caught.value.status is None


# -------------------------------------------------------------- key check (D14)

MODEL_LIST = {"object": "list", "data": [{"id": "deepseek-flash", "object": "model", "owned_by": "deepseek"}]}


def test_key_check_asks_for_the_model_list(tmp_path):
    """GET /models: no tokens are used, so it costs nothing to ask."""
    api = FakeApi((200, MODEL_LIST))
    check_key(load_settings(settings_file(tmp_path)), api)
    [(url, headers, body)] = api.requests
    assert url == "https://api.deepseek.com/models"
    assert headers["Authorization"] == f"Bearer {FAKE_KEY}"
    assert body is None  # a GET: no request body


@pytest.mark.parametrize(
    "answer",
    [
        (401, {"error": {"message": f"Authentication Fails, Your api key: {FAKE_KEY} is invalid"}}),
        (402, {"error": {"message": f"Insufficient Balance for {FAKE_KEY}"}}),
        (500, f"Internal error for {FAKE_KEY}"),
        (200, "<html>Not the API</html>"),
        (200, {"object": "list"}),  # no "data"
    ],
    ids=["401", "402", "500", "200_not_json", "200_no_model_list"],
)
def test_key_check_fails_unless_the_api_lists_its_models(tmp_path, answer):
    with pytest.raises(ApiError) as caught:
        check_key(load_settings(settings_file(tmp_path)), FakeApi(answer))
    assert not shows_the_key("".join(traceback.format_exception(caught.value)))


def test_key_check_fails_if_the_api_cannot_be_reached(tmp_path):
    def unreachable(url, headers, body):
        raise OSError(f"connection refused while sending {headers['Authorization']}")

    with pytest.raises(ApiError, match="could not reach") as caught:
        check_key(load_settings(settings_file(tmp_path)), unreachable)
    assert not shows_the_key("".join(traceback.format_exception(caught.value)))


class UrlopenAnswer:
    """What urllib.request.urlopen returns, reduced to what send_with_urllib uses."""

    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False

    def read(self):
        return b'{"ok": true}'


@pytest.mark.parametrize(
    "body, method, data",
    [(None, "GET", None), ('{"model": "deepseek-flash"}', "POST", b'{"model": "deepseek-flash"}')],
)
def test_real_transport_sends_a_get_without_a_body_and_a_post_with_one(monkeypatch, body, method, data):
    seen = []

    def urlopen(request, timeout):  # in place of the network, which conftest.py blocks anyway
        seen.append((request.get_method(), request.data))
        return UrlopenAnswer()

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    assert send_with_urllib("https://api.deepseek.com/models", {}, body) == (200, '{"ok": true}')
    assert seen == [(method, data)]


@pytest.mark.parametrize("name", ["BASE_URL", "MODEL"])
def test_settings_errors_never_show_a_value(tmp_path, name):
    """A slip that puts the key on the wrong line must not print it either."""
    with pytest.raises(SettingsError) as caught:
        load_settings(settings_file(tmp_path, **{name: FAKE_KEY}))
    assert not shows_the_key(str(caught.value))


def test_secret_never_shows_itself(tmp_path):
    settings = load_settings(settings_file(tmp_path))
    shown = [str(settings.api_key), repr(settings.api_key), f"{settings.api_key}", repr(settings), str(settings)]
    assert [text for text in shown if shows_the_key(text)] == []
    assert settings.api_key.reveal() == FAKE_KEY  # the value is there; it only never shows
