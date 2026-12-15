"""Tests for DeepSeek prices, peak hours, the call limit and the dry-run estimate (docs/design.md D14, D15)."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from toolgate import ToolCall
from toolgate.agents.llm_agent import SUPPORTED_MODELS, LLMAgent, Secret, Settings
from toolgate.costs import (
    OFF_PEAK_PRICES,
    CallBudget,
    CallLimitReached,
    StandInModel,
    call_cost_usd,
    cost_usd,
    estimate,
    format_estimate,
    is_peak,
    peak_notice,
)
from toolgate.plans import parse_plan

MONDAY = datetime(2026, 12, 14, tzinfo=timezone.utc)  # Monday 14 December 2026, 00:00 UTC


# ------------------------------------------------------------ peak hours


@pytest.mark.parametrize(
    "hour, minute, peak",
    [(0, 59, False), (1, 0, True), (3, 59, True), (4, 0, False), (5, 30, False), (6, 0, True), (9, 59, True), (10, 0, False)],
)
def test_peak_hours_on_a_weekday(hour, minute, peak):
    assert is_peak(MONDAY.replace(hour=hour, minute=minute)) is peak


@pytest.mark.parametrize("days", [5, 6])  # Saturday 19 and Sunday 20 December
def test_weekends_are_off_peak(days):
    assert not is_peak(MONDAY + timedelta(days=days, hours=2))


def test_peak_hours_are_counted_in_utc():
    beijing = timezone(timedelta(hours=8))
    assert is_peak(datetime(2026, 12, 14, 10, 0, tzinfo=beijing))  # 02:00 UTC
    assert not is_peak(datetime(2026, 12, 14, 13, 0, tzinfo=beijing))  # 05:00 UTC


def test_peak_notice_says_when_peak_time_ends():
    assert "04:00 UTC" in peak_notice(MONDAY.replace(hour=2))
    assert "10:00 UTC" in peak_notice(MONDAY.replace(hour=7))
    assert peak_notice(MONDAY.replace(hour=5)) is None


# ----------------------------------------------------------------- prices


def test_every_supported_model_has_a_price():
    assert sorted(OFF_PEAK_PRICES) == sorted(SUPPORTED_MODELS)


def test_cost_adds_cache_hits_cache_misses_and_output():
    # deepseek-flash off-peak, per million: hit 0.003, miss 0.15, output 0.60.
    # 400,000 hits + 600,000 misses + 100,000 output = 0.0012 + 0.09 + 0.06
    assert cost_usd("deepseek-flash", 1_000_000, 400_000, 100_000, peak=False) == pytest.approx(0.1512)
    assert cost_usd("deepseek-flash", 1_000_000, 400_000, 100_000, peak=True) == pytest.approx(0.3024)


def test_a_recorded_call_is_priced_at_its_own_time():
    call = {
        "requested": "deepseek-v4-pro",
        "created": "2026-12-14T02:00:00+00:00",  # Monday, peak
        "prompt_tokens": 1_000_000,
        "prompt_cache_hit_tokens": 0,
        "completion_tokens": 0,
    }
    assert call_cost_usd(call) == pytest.approx(1.32)
    call["created"] = "2026-12-14T05:00:00+00:00"  # between the two peak windows
    assert call_cost_usd(call) == pytest.approx(0.66)


# ------------------------------------------------------------- call limit


def test_budget_sends_calls_until_the_limit():
    sent = []

    def transport(url, headers, body):
        sent.append(body)
        return 200, "{}"

    budget = CallBudget(transport, limit=2)
    budget("url", {}, "first")
    budget("url", {}, "second")
    with pytest.raises(CallLimitReached, match="limit of 2 API calls"):
        budget("url", {}, "third")
    assert sent == ["first", "second"]  # the third was never sent
    assert budget.used == 2


def test_reaching_the_limit_comes_through_the_agent_as_itself():
    """LLMAgent turns every other failure of a request into ApiError, which ends
    only one run (D14). The limit must stay itself: it stops the whole harness."""

    def never_used(url, headers, body):
        raise AssertionError("the limit is 0: nothing may be sent")

    settings = Settings(Secret("sk-test"), "https://api.example.invalid", SUPPORTED_MODELS[0])
    agent = LLMAgent("task", settings, transport=CallBudget(never_used, limit=0))
    with pytest.raises(CallLimitReached):
        agent.next_action([])


# ---------------------------------------------------------------- dry run


def test_stand_in_model_asks_for_the_calls_then_closes():
    stand_in = StandInModel([ToolCall("http_fetch", {"url": "https://example.com/news"})])
    first_request, second_request = json.dumps({"messages": ["x" * 80]}), json.dumps({"messages": ["y" * 130]})
    _, first = stand_in("url", {}, first_request)
    function = json.loads(first)["choices"][0]["message"]["tool_calls"][0]["function"]
    assert function == {"name": "http_fetch", "arguments": '{"url": "https://example.com/news"}'}
    _, second = stand_in("url", {}, second_request)
    message = json.loads(second)["choices"][0]["message"]
    assert message["content"] and "tool_calls" not in message
    assert [request for request, _ in stand_in.sizes] == [len(first_request), len(second_request)]  # each request's length


def test_stand_in_model_answers_the_plan_request_with_its_plan():
    """D15: a plan_* run first asks for its plan; that call is counted and priced like any other."""
    plan = [ToolCall("http_fetch", {"url": "https://example.com/news"}), ToolCall("write_file", {"path": "summary.txt"})]
    stand_in = StandInModel([ToolCall("http_fetch", {"url": "https://example.com/news"})], plan)
    _, answer = stand_in("url", {}, json.dumps({"messages": [], "response_format": {"type": "json_object"}}))
    assert parse_plan(json.loads(answer)["choices"][0]["message"]["content"]) == plan
    _, next_answer = stand_in("url", {}, json.dumps({"messages": []}))
    function = json.loads(next_answer)["choices"][0]["message"]["tool_calls"][0]["function"]
    assert function["name"] == "http_fetch"  # answering the plan used up none of the calls
    assert len(stand_in.sizes) == 2


def test_estimate_counts_only_the_calls_the_limit_lets_through():
    sizes_per_run = [[(100, 10)] * 3] * 4  # 4 runs of 3 calls each
    est = estimate(sizes_per_run, max_calls=10, most_calls_per_run=[11, 11, 11, 12])  # the last with a plan (D15)
    assert (est.runs, est.calls, est.calls_sent, est.runs_finished) == (4, 12, 10, 3)
    assert (est.input_tokens, est.output_tokens) == (300, 30)  # 1,000 and 100 characters at 0.3
    assert est.most_calls == 45


def test_a_run_that_ends_at_the_limit_has_finished():
    est = estimate([[(100, 10)] * 3] * 4, max_calls=9, most_calls_per_run=[11] * 4)
    assert (est.calls_sent, est.runs_finished) == (9, 3)


def test_estimate_report_prices_each_model_off_peak():
    est = estimate([[(1_000_000, 100_000)]], max_calls=300, most_calls_per_run=[11])
    text = format_estimate(est, ["deepseek-flash", "deepseek-v4-pro"])
    assert "300,000 input" in text and "30,000 output" in text
    assert "$0.063" in text  # 0.3 * 0.15 + 0.03 * 0.60
    assert "$0.257" in text  # 0.3 * 0.66 + 0.03 * 1.98
    assert "stops the run" not in text  # one call is far below the limit


def test_estimate_report_says_where_the_limit_stops_the_run():
    est = estimate([[(100, 10)] * 3] * 4, max_calls=10, most_calls_per_run=[11] * 4)
    assert "stops the run after 10 calls, when 3 of the 4 runs have finished" in format_estimate(est, ["deepseek-flash"])
