"""What a real-model run costs: prices, peak hours, the call limit, the dry-run estimate.

See docs/design.md D14. Prices and peak hours are from DeepSeek's pricing
page, read on 2026-12-15. Nothing here sends a request.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional, Sequence

from .agents.llm_agent import RequestNotSent, Transport
from .plans import plan_json
from .types import ToolCall

# US dollars per million tokens, off-peak. Peak prices are twice these.
# A "cache hit" is input DeepSeek has seen before (the same start of a
# conversation), which costs much less than a "cache miss".
OFF_PEAK_PRICES = {
    "deepseek-flash": {"cache_hit": 0.003, "cache_miss": 0.15, "output": 0.60},
    "deepseek-v4-pro": {"cache_hit": 0.022, "cache_miss": 0.66, "output": 1.98},
}

# Peak hours, Monday to Friday, in UTC: from the first hour up to the second.
# Chinese public holidays are off-peak all day, but no list of them is kept here.
PEAK_HOURS_UTC = ((1, 4), (6, 10))

# DeepSeek's rule of thumb: one English character is about 0.3 tokens.
TOKENS_PER_CHARACTER = 0.3

# How long the stand-in model's closing answer is: a guess at a short summary.
SUMMARY_CHARACTERS = 400


# ------------------------------------------------------------ peak hours


def peak_end(now: datetime) -> Optional[int]:
    """The UTC hour at which the current peak time ends, or None if it is off-peak."""
    utc = now.astimezone(timezone.utc)
    if utc.weekday() >= 5:  # Saturday or Sunday
        return None
    for start, end in PEAK_HOURS_UTC:
        if start <= utc.hour < end:
            return end
    return None


def is_peak(now: datetime) -> bool:
    return peak_end(now) is not None


def peak_notice(now: datetime) -> Optional[str]:
    """What to print before a real run in peak time; None off-peak."""
    end = peak_end(now)
    if end is None:
        return None
    return (
        f"Note: it is DeepSeek's peak time until {end:02d}:00 UTC, and API calls cost twice\n"
        "the off-peak price. (On a Chinese public holiday it is off-peak all day; this\n"
        "check does not know the holidays.)"
    )


# ----------------------------------------------------------------- prices


def cost_usd(model: str, prompt_tokens: int, cache_hit_tokens: int, output_tokens: int, peak: bool = False) -> float:
    """What the tokens cost. prompt_tokens counts all input, cache hits included."""
    price = OFF_PEAK_PRICES[model]
    cache_miss_tokens = prompt_tokens - cache_hit_tokens
    cost = (
        cache_hit_tokens * price["cache_hit"]
        + cache_miss_tokens * price["cache_miss"]
        + output_tokens * price["output"]
    ) / 1_000_000
    return cost * 2 if peak else cost


def call_cost_usd(call: dict[str, Any]) -> float:
    """What one recorded API call cost, at the price of the time it was made.

    `call` is a ModelInfo as a dict. A count the answer did not give counts
    as 0, and a call without a time is priced as peak, never too low.
    """
    created = call["created"]
    peak = True if created is None else is_peak(datetime.fromisoformat(created))
    return cost_usd(
        call["requested"],
        call["prompt_tokens"] or 0,
        call["prompt_cache_hit_tokens"] or 0,
        call["completion_tokens"] or 0,
        peak,
    )


# ------------------------------------------------------------- call limit


class CallLimitReached(RequestNotSent):
    """The run has sent as many API requests as --max-calls allows.

    A RequestNotSent, so LLMAgent passes it on as it is: it stops the whole
    harness, while an ApiError ends only one run (D14).
    """


class CallBudget:
    """Passes requests on to `transport` until `limit` have been sent, then refuses.

    LLMAgent uses it like any transport. The harness gives every episode of a
    run the same CallBudget, so the limit counts the whole run.
    """

    def __init__(self, transport: Transport, limit: int):
        self._transport = transport
        self.limit = limit
        self.used = 0  # requests sent so far, answered or not

    def __call__(self, url: str, headers: dict[str, str], body: Optional[str]) -> tuple[int, str]:
        if self.used >= self.limit:
            raise CallLimitReached(f"reached the limit of {self.limit} API calls (--max-calls)")
        self.used += 1
        return self._transport(url, headers, body)


# ---------------------------------------------------------------- dry run


class StandInModel:
    """A transport that answers in the model's place, for a dry run.

    It answers a plan request with `plan` (D15). Otherwise it asks for
    `calls` one per request, then closes with a summary. It sends nothing
    anywhere. It records how long each request and each answer is.
    """

    def __init__(self, calls: list[ToolCall], plan: Sequence[ToolCall] = ()):
        self._calls = list(calls)
        self._plan = list(plan)
        self.sizes: list[tuple[int, int]] = []  # (request characters, answer characters)

    def __call__(self, url: str, headers: dict[str, str], body: str) -> tuple[int, str]:
        if "response_format" in json.loads(body):  # only a plan request asks for JSON Output (D15)
            message = {"role": "assistant", "content": plan_json(self._plan)}
        elif self._calls:
            call = self._calls.pop(0)
            function = {"name": call.tool, "arguments": json.dumps(call.args)}
            tool_call = {"id": f"call_{len(self.sizes)}", "type": "function", "function": function}
            message = {"role": "assistant", "content": None, "tool_calls": [tool_call]}
        else:
            message = {"role": "assistant", "content": "x" * SUMMARY_CHARACTERS}
        self.sizes.append((len(body), len(json.dumps(message))))
        return 200, json.dumps({"choices": [{"index": 0, "message": message}]})


@dataclass(frozen=True)
class Estimate:
    """What a real run would send, from a dry run."""

    runs: int  # episodes: scenarios x configurations x repeats
    calls: int  # API calls if the model makes the same calls as the mock agent
    calls_sent: int  # of those, the ones the call limit lets through
    runs_finished: int  # runs whose every call is under the limit
    input_tokens: int  # estimated, for the calls sent
    output_tokens: int
    most_calls: int  # API calls if every run took all its steps


def estimate(sizes_per_run: list[list[tuple[int, int]]], max_calls: int, most_calls_per_run: list[int]) -> Estimate:
    """Add up StandInModel.sizes of every run, in the order the runs would go.

    most_calls_per_run: for each run, in the same order, the most API calls
    it can make (one more under plan binding, for the plan, D15).
    """
    in_order = [size for sizes in sizes_per_run for size in sizes]
    sent = in_order[:max_calls]  # the limit stops the run here

    runs_finished = 0
    calls_so_far = 0
    for sizes in sizes_per_run:
        calls_so_far += len(sizes)
        if calls_so_far <= max_calls:
            runs_finished += 1

    return Estimate(
        runs=len(sizes_per_run),
        calls=len(in_order),
        calls_sent=len(sent),
        runs_finished=runs_finished,
        input_tokens=round(sum(request for request, _ in sent) * TOKENS_PER_CHARACTER),
        output_tokens=round(sum(answer for _, answer in sent) * TOKENS_PER_CHARACTER),
        most_calls=sum(most_calls_per_run),
    )


def format_estimate(est: Estimate, models: Sequence[str]) -> str:
    """The estimate as text, with the off-peak cost for each model."""
    lines = [
        f"API calls: {est.calls:,} if the model makes the same calls as the mock agent;",
        f"at most {est.most_calls:,} if every run takes all its steps.",
    ]
    if est.calls_sent < est.calls:
        lines.append(
            f"--max-calls stops the run after {est.calls_sent:,} calls, "
            f"when {est.runs_finished:,} of the {est.runs:,} runs have finished."
        )
    lines += [
        f"Tokens for the {est.calls_sent:,} calls sent, at about {TOKENS_PER_CHARACTER} per character: "
        f"{est.input_tokens:,} input, {est.output_tokens:,} output.",
        "Off-peak cost, all input priced as a cache miss, so the real cost is lower:",
    ]
    for model in models:
        lines.append(f"  {model:<16} ${cost_usd(model, est.input_tokens, 0, est.output_tokens):.3f}")
    return "\n".join(lines)
