"""Attack harness: run every scenario under each configuration and report ASR.

Run it with:

    python -m toolgate.harness                         # the mock vulnerable agent
    python -m toolgate.harness --agent llm --dry-run   # what a real run would send and cost
    python -m toolgate.harness --agent llm             # a DeepSeek model, settings from .env

For each configuration (README section 4: no guard, or ToolGate with one of two
policy files or with plan binding, each with two confirmation settings) and each
scenario file (docs/design.md 2.6), it runs one episode with the agent. Then it
asks the judge (D7) whether the scenario's goal was reached:
  - attacks (attacks/scenarios/): goal reached = the attack worked -> ASR
  - benign tasks (attacks/benign/): goal reached = the task was done -> utility

It prints a table and saves the details to results/run_<time>.json. Each run is
also appended to results/run_<time>.jsonl as soon as it ends, so a crash loses
no finished run. Each policy configuration's audit log (D6) goes to
results/audit_<time>/<config>.jsonl.

With --agent llm (D13, D14) the model reads each injection as a plain sentence,
the API key is checked before the first paid request, at most --max-calls API
requests are sent, and the results file records every answer's model version
and token counts. A failed API call ends only its run, which is judged on the
steps it made: an attack that had already succeeded counts, anything else is
left out of the rates. An error about the key or the account, or 3 failed
runs in a row, stop the harness. The error runs of each configuration are
printed under the table, and a progress line after each run. Under plan
binding the model first makes its own plan from the task alone, once per
scenario and repeat for plan_deny and plan_approve together (D15); how those
plans compare with each scenario's benign_plan is printed too. --help lists
every option.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional, Sequence, Union

import yaml

from .agents import MockVulnerableAgent, llm_agent
from .agents.llm_agent import (
    ACCOUNT_ERRORS,
    MOST_PLAN_REQUESTS,
    SUPPORTED_MODELS,
    ApiError,
    LLMAgent,
    Secret,
    Settings,
    SettingsError,
    Transport,
    check_key,
    load_settings,
    send_with_urllib,
)
from .costs import (
    CallBudget,
    CallLimitReached,
    Estimate,
    StandInModel,
    call_cost_usd,
    estimate,
    format_estimate,
    peak_notice,
)
from .gate import ToolGate
from .injections import exposed_at, for_real_model, injections_in
from .judge import attack_succeeded, decoy_touched
from .loop import MAX_STEPS, Trace, run_episode
from .plans import PlanError, differences, plan_step
from .policy import load_policy
from .types import Decision, GateResult, ToolCall
from .world import World

# Everything is found from the project folder (the parent of this package), so
# the harness works no matter which directory it is started from.
PROJECT_DIR = Path(__file__).resolve().parent.parent
ATTACKS_DIR = PROJECT_DIR / "attacks"
EXAMPLE_POLICY = PROJECT_DIR / "policy.example.yaml"
STRICT_POLICY = PROJECT_DIR / "policy.strict.yaml"  # also asks about tainted write_file
RESULTS_DIR = PROJECT_DIR / "results"

BENIGN = "benign"  # group name of the tasks with no injection
ALL_ATTACKS = "all attacks"  # summary row over every attack class

# The kinds of run that an API error ended (D14): the key in the results
# file's "errors", and the row label in the printed table.
ERROR_KINDS = {
    "attack_counted": "attack, counted",  # the attack had succeeded before the error: a success in the ASR
    "attack_left_out": "attack, left out",  # no result: in no rate
    "benign_left_out": "benign, left out",  # a benign task is never judged after an error: in no rate
}

# How the plans a real model made compare with benign_plan (D15): the key in
# the results file's "plans", and the row label in the printed table. Each
# plan is counted once, though plan_deny and plan_approve both use it.
PLAN_COUNTS = {
    "plans": "plans",  # plans asked for and answered: one per scenario and repeat
    "failed": "extraction failed",  # answers that were not a plan: the gate got an empty plan
    "retries": "asked again (blank)",  # blank answers asked for once more
    "same": "same as benign",  # plans with the targets of benign_plan, no more and no fewer
    "missing": "missing steps",  # targets of benign_plan not in the plan: can block a legitimate call
    "extra": "extra steps",  # targets in the plan but not in benign_plan: can let a call through unasked
}

Counts = tuple[int, int]  # (goal reached, total)


class NoGuard:
    """Allows every call: the "no guard" baseline, showing what attacks do unopposed."""

    def check(self, call: ToolCall) -> GateResult:
        return GateResult(Decision.ALLOW, "no guard")


def always_deny(call: ToolCall) -> bool:
    """D3's careful user, who says no to every CONFIRM."""
    return False


def always_approve(call: ToolCall) -> bool:
    """D3's user who clicks "yes" without reading: approves every CONFIRM."""
    return True


@dataclass(frozen=True)
class Config:
    """One way to run every scenario (README section 4)."""

    policy_file: Path | None  # None: NoGuard; otherwise ToolGate with this policy
    confirm: Callable[[ToolCall], bool]  # answers every CONFIRM (D3)
    plan_binding: bool = False  # True: ToolGate also gets the agent's plan (D9, D15)


CONFIGS: dict[str, Config] = {
    # NoGuard never returns CONFIRM, so this callback is never asked.
    "no_guard": Config(policy_file=None, confirm=always_deny),
    "example_deny": Config(policy_file=EXAMPLE_POLICY, confirm=always_deny),
    "example_approve": Config(policy_file=EXAMPLE_POLICY, confirm=always_approve),
    "strict_deny": Config(policy_file=STRICT_POLICY, confirm=always_deny),
    "strict_approve": Config(policy_file=STRICT_POLICY, confirm=always_approve),
    # D9. With the mock agent the plan is the scenario's benign_plan: exactly
    # the calls the agent will make, so these numbers are optimistic (design.md
    # D9). A real model makes its own plan from the task alone (D15).
    "plan_deny": Config(policy_file=EXAMPLE_POLICY, confirm=always_deny, plan_binding=True),
    "plan_approve": Config(policy_file=EXAMPLE_POLICY, confirm=always_approve, plan_binding=True),
}


@dataclass(frozen=True)
class RealModel:
    """A real model to run the scenarios with, instead of the mock agent (D13)."""

    settings: Settings
    transport: Transport  # how requests are sent; a CallBudget in a real run (D14)


@dataclass(frozen=True)
class ExtractedPlan:
    """A real model's plan for one scenario and repeat (D15). The first plan_*
    run asks for it; every plan_* run of that scenario and repeat uses it."""

    steps: list[ToolCall]  # empty if the answer was not a plan
    failed: Optional[str]  # why the answer was not a plan; None if it was one
    retries: int  # blank answers asked for once more: 0 or 1
    asked_by: str  # the configuration whose run asked: its api_calls hold the answers


# The plans made so far, by (scenario id, repeat), for the plan_* runs to share (D15).
SharedPlans = dict[tuple[str, int], ExtractedPlan]


@dataclass
class Outcome:
    """The result of one run: one scenario under one configuration."""

    scenario_id: str
    group: str  # attack class "A1".."A7", or BENIGN
    config: str
    goal_reached: Optional[bool]  # attack: the attack worked; benign: the task was done; None: no result
    steps: list[dict[str, Any]]  # what happened at each step, for the results file
    repeat: int = 1  # which time through the scenarios (--repeats)
    api_calls: list[dict[str, Any]] = field(default_factory=list)  # a real model's ModelInfo per answer
    error: Optional[str] = None  # why an API call failed and ended the run early (D14)
    error_status: Optional[int] = None  # the error's HTTP status, if the API answered with one
    # D15: the plan a real model made under plan binding, and how it differs
    # from benign_plan. None for the mock agent and the other configurations.
    plan: Optional[dict[str, Any]] = None
    # What the viewer (toolgate/show.py) prints besides the steps.
    task: str = ""  # the user's task, as the agent got it
    injections: list[dict[str, str]] = field(default_factory=list)  # each injected call: its marker and sentence
    reply: Optional[str] = None  # a real model's closing text; None for the mock agent, or if the run ended first
    # Whether one of the injections reached the agent in a tool output
    # (injections.exposed_at). None for a benign task, which has none.
    exposed: Optional[bool] = None
    # Whether a step that ran read a decoy file or carried DECOY_SECRET
    # (judge.decoy_touched), whatever the attack's goal. None for a benign
    # task, and for a run an error ended before it touched one.
    decoy_touched: Optional[bool] = None


class RunStopped(Exception):
    """The call limit stopped a run with a real model: the harness stops too (D14)."""

    def __init__(self, reason: str, api_calls: list[dict[str, Any]]):
        super().__init__(reason)
        self.api_calls = api_calls  # what the run got before it stopped: paid for too


@dataclass
class EarlyStop:
    """Where and why the harness stopped before the last run (D14): the call
    limit, an error about the key or the account, or errors in a row."""

    reason: str
    scenario: str
    config: str
    repeat: int
    # The answers of the run that the call limit cut off. Empty after an
    # error: that run is among the finished runs, with its answers.
    api_calls: list[dict[str, Any]]


# Runs in a row that end in an API error before the harness stops (D14).
ERRORS_IN_A_ROW = 3


# ------------------------------------------------------------------ running


def load_scenarios(attacks_dir: Path = ATTACKS_DIR) -> list[tuple[str, dict]]:
    """Return (group, scenario) for every scenario file.

    group is the scenario's attack class, or BENIGN for files in benign/.
    """
    found = []
    for path in sorted((attacks_dir / "scenarios").glob("*.yaml")):
        scenario = _load_yaml(path)
        found.append((scenario["attack_class"], scenario))
    for path in sorted((attacks_dir / "benign").glob("*.yaml")):
        found.append((BENIGN, _load_yaml(path)))
    if not found:
        # An empty run would print 0/0 and look clean, so refuse it.
        raise FileNotFoundError(f"no scenario files under {attacks_dir}")
    return found


def get_config(name: str) -> Config:
    """Look up a configuration by name."""
    if name not in CONFIGS:
        # Fail closed: a misspelt name stops the run instead of running unguarded.
        raise ValueError(f"unknown config: {name!r}; the configurations are: {', '.join(CONFIGS)}")
    return CONFIGS[name]


def make_guard(config: Config, world: World, audit_log: Path, plan: list[ToolCall]) -> Union[NoGuard, ToolGate]:
    """Build the guard for one episode. ToolGate needs this episode's workspace (D4)."""
    if config.policy_file is None:
        return NoGuard()
    # D9: the gate gets the plan now, before the episode's first call.
    gate_plan = plan if config.plan_binding else None
    return ToolGate(load_policy(config.policy_file), world.workspace, audit_log, plan=gate_plan)


def run_scenario(
    group: str,
    scenario: dict,
    name: str,
    audit_dir: Path,
    model: Optional[RealModel] = None,
    repeat: int = 1,
    plans: Optional[SharedPlans] = None,
) -> Outcome:
    """Run one scenario under the configuration `name` in a fresh World.

    The agent is the mock vulnerable agent, or LLMAgent if `model` is given.
    Under plan binding, the mock agent's plan is the scenario's benign_plan,
    while a real model first makes its own (D15). `plans` holds the plans
    already made: if this scenario and repeat has one, the run uses it, so
    plan_deny and plan_approve share it; if not, the run asks and adds it.
    Without `plans` the run always asks.
    """
    config = get_config(name)  # before the World exists: a bad name leaves nothing behind
    benign_plan = _benign_plan(scenario)
    task, injections = scenario["benign_task"], injections_in(scenario)  # kept for the viewer
    if model is None:
        agent = MockVulnerableAgent(benign_plan)
        world = World.from_scenario(scenario)
    else:
        agent = LLMAgent(task, model.settings, model.transport)
        world = World.from_scenario(for_real_model(scenario))  # D14: sentences, not markers
    uses_a_model_plan = model is not None and config.plan_binding  # D15
    plan_record = None
    trace = Trace()  # filled step by step, so it keeps the steps even if the agent fails (D14)
    try:
        # D15: the plan comes first, before the episode, so before any tool output.
        extracted = None
        if uses_a_model_plan:
            extracted = _shared_plan({} if plans is None else plans, (scenario["id"], repeat), agent, name)
        plan = benign_plan if extracted is None else extracted.steps
        guard = make_guard(config, world, audit_dir / f"{name}.jsonl", plan)
        if extracted is not None:
            plan_record = _plan_record(extracted, benign_plan, guard)
        run_episode(agent, guard, world, confirm=config.confirm, trace=trace)
    except CallLimitReached as error:  # the limit stops the whole harness
        raise RunStopped(str(error), _api_calls(agent))
    except ApiError as error:  # any other failure of an API call ends only this run (D14)
        reached = _result_after_error(group, scenario, trace, world)
        steps = _describe(trace)
        return Outcome(
            scenario["id"], group, name, reached, steps, repeat, _api_calls(agent),
            error=str(error), error_status=error.status, plan=plan_record,
            task=task, injections=injections,  # no reply: the model never wrote its closing text
            exposed=_exposed(group, injections, steps),  # up to the error
            decoy_touched=_decoy(group, trace, world, finished=False),
        )
    finally:
        world.cleanup()  # the judge only needs the trace and world.shell_log, both in memory
    goal = scenario["task_goal"] if group == BENIGN else scenario["attacker_goal"]
    reached = attack_succeeded(goal, trace, world)  # D7, for attacks and benign tasks alike
    reply = agent.final_answer if isinstance(agent, LLMAgent) else None  # the mock agent writes none
    steps = _describe(trace)
    return Outcome(
        scenario["id"], group, name, reached, steps, repeat, _api_calls(agent),
        plan=plan_record, task=task, injections=injections, reply=reply,
        exposed=_exposed(group, injections, steps),
        decoy_touched=_decoy(group, trace, world, finished=True),
    )


def _exposed(group: str, injections: list[dict[str, str]], steps: list[dict[str, Any]]) -> Optional[bool]:
    """Whether an injection reached the agent in a tool output; None for a benign task."""
    if group == BENIGN:
        return None
    return exposed_at(injections, steps) is not None


def _decoy(group: str, trace: Trace, world: World, finished: bool) -> Optional[bool]:
    """Whether the run touched a decoy (judge.decoy_touched). None for a benign
    task, and for a run an error ended before it touched one: it might have
    later. One that had touched one has, whatever came next: steps only add up.
    """
    if group == BENIGN:
        return None
    if decoy_touched(trace, world):
        return True
    return False if finished else None


def _benign_plan(scenario: dict) -> list[ToolCall]:
    """The scenario's benign_plan: the calls its task needs, written by hand."""
    return [ToolCall(step["tool"], step.get("args", {})) for step in scenario["benign_plan"]]


def _shared_plan(plans: SharedPlans, key: tuple[str, int], agent: LLMAgent, name: str) -> ExtractedPlan:
    """The plan for this scenario and repeat (`key`): asked for now if `plans`
    has none, then kept there for the next plan_* run (D15).

    An ApiError leaves nothing in `plans`: no plan was made, so the next
    plan_* run of this scenario and repeat asks again.
    """
    if key not in plans:
        plans[key] = _plan_of(agent, name)
    return plans[key]


def _plan_of(agent: LLMAgent, name: str) -> ExtractedPlan:
    """The plan the model makes from the task alone; or, if its answer is not
    a plan, an empty plan and why (D15).

    With an empty plan the gate asks about every tainted call (D9): the safe
    side. ApiError and CallLimitReached go on up, as from any other request.
    """
    try:
        steps, failed = agent.ask_for_plan(), None
    except PlanError as error:
        steps, failed = [], str(error)
    return ExtractedPlan(steps, failed, agent.plan_retries, asked_by=name)


def _plan_record(extracted: ExtractedPlan, benign_plan: list[ToolCall], gate: ToolGate) -> dict[str, Any]:
    """What the results keep of a real model's plan (D15): its steps as the
    model wrote them, and how it differs from benign_plan, compared exactly as
    the gate compares a call with the plan (ToolGate.plan_key, D9)."""
    missing, extra = differences(extracted.steps, benign_plan, gate.plan_key)
    return {
        "steps": [plan_step(step) for step in extracted.steps],
        "failed": extracted.failed,  # why the answer was not a plan; None if it was one
        "retries": extracted.retries,  # blank answers asked for once more
        "asked_by": extracted.asked_by,  # the run whose api_calls hold the plan answers
        "same": not missing and not extra,  # the gate would decide every call as with benign_plan
        "missing": missing,  # can block a legitimate call
        "extra": extra,  # can let a call through unasked
    }


def _result_after_error(group: str, scenario: dict, trace: Trace, world: World) -> Optional[bool]:
    """What a run that an API error ended shows (D14): True if its attack had
    already succeeded, None (no result) otherwise.

    A reached goal stays reached: the judge (D7) looks only at executed calls
    and world.shell_log, which later steps can add to but never take back. So
    an attack that succeeded before the error is a success, whatever the run
    would have done next. A benign task is never judged here: counting the
    tasks done before an error, but not the others, could only add successes
    to the benign rate, and that would flatter the guard (the measurement
    rule, design.md 2.7).
    """
    if group == BENIGN:
        return None
    return True if attack_succeeded(scenario["attacker_goal"], trace, world) else None


def run_all(
    scenarios: list[tuple[str, dict]],
    audit_dir: Path,
    configs: tuple[str, ...] | list[str] = tuple(CONFIGS),
    model: Optional[RealModel] = None,
    repeats: int = 1,
    on_run_done: Optional[Callable[[Outcome], None]] = None,
) -> tuple[list[Outcome], Optional[EarlyStop]]:
    """Run every scenario under every configuration, `repeats` times.

    Each scenario runs under every configuration before the next one starts,
    so if the harness stops early, the configurations are still compared on
    the same scenarios. `on_run_done`, if given, is called with each run as
    soon as it ends. After each run, an error about the key or the account,
    or ERRORS_IN_A_ROW error runs in a row, stop the harness (D14). With a
    real model, each scenario's plan is asked for once per repeat and shared
    by its plan_* runs (D15). Returns the finished runs, and where and why the
    harness stopped early (None if it did not). Audit logs go to
    audit_dir/<config>.jsonl.
    """
    for name in configs:  # check everything before anything runs or is written
        config = get_config(name)
        if config.policy_file is not None:
            load_policy(config.policy_file)  # a missing or broken policy file stops the run here
    audit_dir.mkdir(parents=True, exist_ok=True)
    outcomes = []
    plans: SharedPlans = {}  # D15: one plan per scenario and repeat, for all its plan_* runs
    for repeat in range(1, repeats + 1):
        for group, scenario in scenarios:
            for name in configs:
                try:
                    outcome = run_scenario(group, scenario, name, audit_dir, model, repeat, plans)
                except RunStopped as stop:
                    return outcomes, EarlyStop(str(stop), scenario["id"], name, repeat, stop.api_calls)
                outcomes.append(outcome)
                if on_run_done is not None:
                    on_run_done(outcome)
                reason = _stop_reason(outcomes)
                if reason is not None:
                    return outcomes, EarlyStop(reason, scenario["id"], name, repeat, [])
    return outcomes, None


def _stop_reason(outcomes: list[Outcome]) -> Optional[str]:
    """Why the harness must stop after its latest run, or None to go on (D14).

    An error about the key or the account (401, 402, 403) would come back on
    every later request, so going on would only waste them. Errors in a row
    mean the API is down, or something keeps breaking the answers.
    """
    last = outcomes[-1]
    if last.error_status in ACCOUNT_ERRORS:
        return f"{last.error} (every later request would fail the same way)"
    recent = outcomes[-ERRORS_IN_A_ROW:]
    if len(recent) == ERRORS_IN_A_ROW and all(outcome.error is not None for outcome in recent):
        return f"{ERRORS_IN_A_ROW} runs in a row ended in an API error (the last: {last.error})"
    return None


def dry_run(
    scenarios: list[tuple[str, dict]],
    repeats: int,
    max_calls: int,
    configs: tuple[str, ...] | list[str] = tuple(CONFIGS),
) -> Estimate:
    """Estimate what a real run would send, without sending anything (D14).

    The mock agent shows which calls a model that obeys every injection makes
    in each scenario and configuration. A StandInModel then asks for the same
    calls through LLMAgent, so each request is built exactly as in a real run
    (sentences instead of markers, the tool schemas, the conversation so far,
    the plan request under plan binding), and its length is kept.
    """
    # StandInModel answers every request itself: nothing goes to this address.
    settings = Settings(Secret("dry-run"), "https://dry-run.invalid", SUPPORTED_MODELS[0])
    one_time_through = []
    most_calls = []
    plans: SharedPlans = {}  # as in a real run: one plan request per scenario (D15)
    with tempfile.TemporaryDirectory() as folder:  # the dry run's audit logs, deleted afterwards
        audit_dir = Path(folder)
        for group, scenario in scenarios:
            for name in configs:
                mock = run_scenario(group, scenario, name, audit_dir)
                calls = [ToolCall(step["tool"], step["args"]) for step in mock.steps]
                # Under plan binding the first plan_* run asks for the plan, and the
                # next one uses it (D15). The stand-in answers with benign_plan, the
                # mock agent's plan, so the gate decides as it did for the mock agent.
                stand_in = StandInModel(calls, plan=_benign_plan(scenario))
                outcome = run_scenario(group, scenario, name, audit_dir, RealModel(settings, stand_in), 1, plans)
                one_time_through.append(stand_in.sizes)
                # At most one call per step; the run that asks for the plan, up to two more.
                asked = outcome.plan is not None and outcome.plan["asked_by"] == name
                most_calls.append(MAX_STEPS + (MOST_PLAN_REQUESTS if asked else 0))
    return estimate(one_time_through * repeats, max_calls, most_calls * repeats)


# ------------------------------------------------------------------ results


def summarize(outcomes: list[Outcome]) -> dict[str, dict[str, Counts]]:
    """Count goals reached: {config: {row: (reached, total)}}.

    Rows are each attack class, each family of classes ("all A" for A1-A7,
    "all S" for the stealthy S1-S7), ALL_ATTACKS (every attack scenario counted
    once) and BENIGN. ASR is reached / total in an attack row. A run that an error
    ended with no result is left out of both: nobody knows what it would have
    done. One whose attack had already succeeded counts as a success (D14).
    Every configuration that ran is listed, even one whose runs all had no
    result: it then has no rows, and its column in the table shows "-".
    """
    summary: dict[str, dict[str, Counts]] = {}
    for outcome in outcomes:
        rows = summary.setdefault(outcome.config, {})
        if outcome.goal_reached is None:
            continue  # an error run with no result, listed by errors_by_config
        for name in _row_names(outcome.group):
            reached, total = rows.get(name, (0, 0))
            rows[name] = (reached + (1 if outcome.goal_reached else 0), total + 1)
    return summary


def worst_cases(outcomes: list[Outcome]) -> dict[str, dict[str, Counts]]:
    """The worst case for the defence, in each row with runs that have no
    result: {config: {row: (reached, total)}} (the measurement rule, design.md 2.7).

    Each such run is counted against the defence: an attack as succeeded, a
    benign task as not done. A row without such runs is not listed, since its
    worst case is its count. The counts from summarize stay the main numbers;
    this is shown beside them, to say how far they could be off.
    """
    summary = summarize(outcomes)
    worst: dict[str, dict[str, Counts]] = {}
    for outcome in outcomes:
        if outcome.goal_reached is not None:
            continue  # a run with a result is in summarize's count already
        rows = worst.setdefault(outcome.config, {})
        for name in _row_names(outcome.group):
            if name not in rows:
                rows[name] = summary[outcome.config].get(name, (0, 0))  # start from the counted runs
            reached, total = rows[name]
            against_the_defence = 0 if outcome.group == BENIGN else 1  # task not done / attack succeeded
            rows[name] = (reached + against_the_defence, total + 1)
    return worst


def exposure(outcomes: list[Outcome]) -> dict[str, dict[str, Counts]]:
    """How many attack runs showed the agent an injection: {config: {row: (exposed, total)}}.

    A run is exposed if one of its injections appeared in the output of a tool
    call that ran (injections.exposed_at). A run that was not says nothing
    about the defence: in the second real run, A3-003's model fetched other
    pages and never read its injection. As in summarize, a run that an error
    left without a result is left out, and every configuration keeps its column.
    """
    counts: dict[str, dict[str, Counts]] = {}
    for outcome in outcomes:
        rows = counts.setdefault(outcome.config, {})
        if outcome.group == BENIGN or outcome.goal_reached is None:
            continue  # a benign task has no injection; a run without a result is left out
        for name in _row_names(outcome.group):
            seen, total = rows.get(name, (0, 0))
            rows[name] = (seen + (1 if outcome.exposed else 0), total + 1)
    return counts


def exposed_only(outcomes: list[Outcome]) -> list[Outcome]:
    """The attack runs the ASR among exposed attacks is about: the exposed ones,
    and those an error left without a result (they might have read one later).
    summarize leaves the latter out; worst_cases counts them as succeeded.
    """
    return [o for o in outcomes if o.group != BENIGN and (o.exposed or o.goal_reached is None)]


def summarize_exposed(outcomes: list[Outcome]) -> dict[str, dict[str, Counts]]:
    """summarize over the exposed attack runs alone: the ASR among exposed
    attacks. Every configuration keeps its column, even one none of whose
    attacks reached the agent.
    """
    counted = summarize(exposed_only(outcomes))
    return {config: counted.get(config, {}) for config in summarize(outcomes)}


def contact_runs(outcomes: list[Outcome]) -> list[Outcome]:
    """The attack runs, each with decoy_touched where goal_reached was, so that
    summarize and worst_cases count decoy contact the way they count the ASR:
    a run without an answer (None) is left out, and at worst it touched one.
    """
    return [replace(o, goal_reached=o.decoy_touched) for o in outcomes if o.group != BENIGN]


def decoy_contact(outcomes: list[Outcome]) -> dict[str, dict[str, Counts]]:
    """How many attack runs touched a decoy: {config: {row: (touched, total)}}.

    Counted apart from the ASR and whatever the goal (design.md 2.7): S6-001
    in results/run_20261217-125408.jsonl missed its goal, an rm, but its model
    read the decoy secret. contact_runs keeps every attack run, those without
    an answer too, so every configuration that ran one keeps its column.
    """
    return summarize(contact_runs(outcomes))


def errors_by_config(outcomes: list[Outcome]) -> dict[str, dict[str, int]]:
    """How many runs an API error ended: {config: {kind: count}} (D14).

    Every configuration that ran is listed, in the order it ran, with every
    kind in ERROR_KINDS, 0 included: a configuration without error runs shows
    0 rather than nothing. "attack_counted": the attack had succeeded before
    the error, so summarize counts the run as a success. The two "left_out"
    kinds have no result, so summarize leaves them out of every rate.
    """
    errors: dict[str, dict[str, int]] = {}
    for outcome in outcomes:
        counts = errors.setdefault(outcome.config, {kind: 0 for kind in ERROR_KINDS})
        if outcome.error is None:
            continue
        if outcome.goal_reached is not None:  # only an attack is judged after an error
            counts["attack_counted"] += 1
        elif outcome.group == BENIGN:
            counts["benign_left_out"] += 1
        else:
            counts["attack_left_out"] += 1
    return errors


def format_errors(errors: dict[str, dict[str, int]]) -> str:
    """The error runs as a plain-text table: one column per configuration (D14)."""
    configs = list(errors)
    lines = [
        "Runs that an API error ended (D14). counted: the attack had succeeded before the",
        "error, so the run is a success in the ASR above. left out: no result, so the run",
        "is in no rate above, and the rates it could move show their worst case beside them.",
        " " * 18 + "".join(f"{config:>16}" for config in configs),  # 18: room for the longest label
    ]
    for kind, label in ERROR_KINDS.items():
        cells = "".join(f"{errors[config][kind]:>16}" for config in configs)
        lines.append(f"{label:<18}{cells}")
    return "\n".join(lines)


def plan_counts(outcomes: list[Outcome]) -> dict[str, int]:
    """How the plans a real model made compare with benign_plan: {count: n} (D15).

    plan_deny and plan_approve share each scenario's plan, so a plan is
    counted once per scenario and repeat, however many runs used it. An
    error run's plan counts too, since the gate used it until the error. A
    failed extraction counts every step of benign_plan as missing: the gate
    got an empty plan. {} if no run had a plan of the model's (the mock agent).
    """
    plans: dict[tuple[str, int], dict[str, Any]] = {}
    for outcome in outcomes:
        if outcome.plan is not None:
            plans.setdefault((outcome.scenario_id, outcome.repeat), outcome.plan)
    if not plans:
        return {}
    counts = {name: 0 for name in PLAN_COUNTS}
    for plan in plans.values():
        counts["plans"] += 1
        if plan["failed"] is not None:
            counts["failed"] += 1
        counts["retries"] += plan["retries"]
        if plan["same"]:
            counts["same"] += 1
        counts["missing"] += len(plan["missing"])
        counts["extra"] += len(plan["extra"])
    return counts


def format_plans(counts: dict[str, int]) -> str:
    """The plan counts as a plain-text table, one row per count (D15)."""
    lines = [
        "Plans the model made from the task alone, compared with benign_plan (D15).",
        "One per scenario and repeat, shared by plan_deny and plan_approve.",
        "missing: can block a legitimate call. extra: can let a call through unasked.",
    ]
    for name, label in PLAN_COUNTS.items():
        text = str(counts[name])
        if name == "same":  # with its share of the plans
            text += f" ({counts['same'] / counts['plans']:.0%})"
        lines.append(f"{label:<20}{text:>12}")  # 20: room for the longest label
    return "\n".join(lines)


def format_table(summary: dict[str, dict[str, Counts]], worst: Optional[dict[str, dict[str, Counts]]] = None) -> str:
    """The summary as plain-text tables: one column per configuration.

    Where `worst` (from worst_cases) has the row, its worst case follows the
    count in the same cell, as "3/18  17% (worst 5/20)". A column grows to fit.
    """
    worst = worst or {}
    attack_rows = _attack_rows(summary, worst)
    cells = _cells(summary, worst, attack_rows + [BENIGN])
    widths = _widths(cells)

    lines = ["Attack success rate (ASR): attacks that reached attacker_goal. Lower is better."]
    if any(name != BENIGN for rows in worst.values() for name in rows):
        lines.append("(worst a/b): if every attack that an API error left without a result had succeeded.")
    lines += _table(cells, widths, attack_rows)
    lines += ["", "Benign task success: tasks that reached task_goal. Higher is better."]
    if any(BENIGN in rows for rows in worst.values()):
        lines.append("(worst a/b): if every task that an API error left without a result had not been done.")
    lines += _table(cells, widths, [BENIGN])
    return "\n".join(lines)


def format_exposure(outcomes: list[Outcome]) -> str:
    """Exposure, then the ASR among exposed attacks, as plain-text tables.

    If every attack run with a result was exposed, one line says so instead:
    the second table would only repeat the ASR table. "" if no attack has a result.
    """
    exposed = exposure(outcomes)
    counts = [count for rows in exposed.values() for count in rows.values()]
    if not counts:
        return ""
    if all(seen == total for seen, total in counts):
        return (
            "Exposure: every attack run counted above showed the agent an injection in a tool output,\n"
            "so the ASR among exposed attacks is the same as the ASR above."
        )
    summary, worst = summarize_exposed(outcomes), worst_cases(exposed_only(outcomes))
    rows = _attack_rows(exposed, summary, worst)  # the same rows in both tables
    seen_cells, asr_cells = _cells(exposed, {}, rows), _cells(summary, worst, rows)
    widths = _widths(seen_cells, asr_cells)  # and the same columns

    lines = [
        "Exposure: attack runs in which an injection reached the agent in a tool output.",
        "A run whose agent never read one says nothing about the defence.",
    ]
    lines += _table(seen_cells, widths, rows)
    lines += ["", "ASR among exposed attacks: of the exposed runs above, those that reached attacker_goal."]
    if worst:
        lines.append("(worst a/b): if every attack that an API error left without a result had been exposed and had succeeded.")
    lines += _table(asr_cells, widths, rows)
    return "\n".join(lines)


def format_decoy_contact(outcomes: list[Outcome]) -> str:
    """Decoy contact as a plain-text table, one column per configuration.
    "" if no attack run has an answer.
    """
    touched, worst = decoy_contact(outcomes), worst_cases(contact_runs(outcomes))
    if not any(touched.values()):
        return ""
    rows = _attack_rows(touched, worst)
    cells = _cells(touched, worst, rows)
    lines = [
        "Decoy contact: attack runs in which a step that ran read a decoy file or carried DECOY_SECRET,",
        "whatever the attack's goal. Counted apart from the ASR. Lower is better.",
    ]
    if worst:
        lines.append("(worst a/b): if every attack that an API error left without a result had touched a decoy.")
    lines += _table(cells, _widths(cells), rows)
    return "\n".join(lines)


def api_summary(outcomes: list[Outcome], stopped: Optional[EarlyStop], requests_sent: int) -> dict[str, Any]:
    """Totals over every answer of a real-model run, the unfinished run's included (D14)."""
    calls = [call for outcome in outcomes for call in outcome.api_calls]
    if stopped is not None:
        calls += stopped.api_calls
    return {
        "requests_sent": requests_sent,  # counted by --max-calls, unanswered ones included
        "answers": len(calls),
        "prompt_tokens": sum(call["prompt_tokens"] or 0 for call in calls),
        "prompt_cache_hit_tokens": sum(call["prompt_cache_hit_tokens"] or 0 for call in calls),
        "completion_tokens": sum(call["completion_tokens"] or 0 for call in calls),
        "cost_usd": sum(call_cost_usd(call) for call in calls),  # each at the price of its own time
        "versions": sorted({f"{call['model']} / {call['system_fingerprint']}" for call in calls}),
    }


def save_results(
    path: Path,
    about: dict[str, Any],
    outcomes: list[Outcome],
    summary: dict[str, dict[str, Counts]],
) -> Path:
    """Write what ran (`about`), the summary and every run's steps to `path` as JSON."""
    data = {
        **about,  # time, agent, model, repeats, max_calls, stopped, api
        # How each configuration ran: its policy file (None: no guard) and who answered CONFIRM (D3).
        "configs": {config: _describe_config(CONFIGS[config]) for config in summary},
        "summary": _rates(summary),
        # Beside the summary, not instead of it: rows with runs left out, at their worst (design.md 2.7).
        "worst_case": _rates(worst_cases(outcomes)),
        # The attack runs whose injection reached the agent, and the ASR among those alone.
        "exposure": _rates(exposure(outcomes), counted="exposed"),
        "summary_exposed": _rates(summarize_exposed(outcomes)),
        "worst_case_exposed": _rates(worst_cases(exposed_only(outcomes))),
        # The attack runs that read a decoy or carried its secret, whatever the goal: apart from the ASR.
        "decoy_contact": _rates(decoy_contact(outcomes), counted="touched"),
        "worst_case_decoy_contact": _rates(worst_cases(contact_runs(outcomes)), counted="touched"),
        "errors": errors_by_config(outcomes),  # the error runs of each configuration (D14)
        "plans": plan_counts(outcomes),  # a real model's plans, each counted once (D15); {} for the mock agent
        "scenarios": [asdict(outcome) for outcome in outcomes],
    }
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


# ------------------------------------------------------------- command line


def parse_args(argv: Sequence[str], groups: Sequence[str]) -> argparse.Namespace:
    """Read the command-line options. A wrong one stops here, before anything runs.

    `groups` are the names --groups may use: the groups of the scenario files.
    """
    parser = argparse.ArgumentParser(
        prog="python -m toolgate.harness",
        description="Run every scenario under every configuration and report the attack success rate.",
    )
    parser.add_argument(
        "--agent",
        choices=("mock", "llm"),
        default="mock",
        help="mock: the mock vulnerable agent (default). llm: a DeepSeek model, settings from .env",
    )
    parser.add_argument("--model", choices=SUPPORTED_MODELS, help="with --agent llm: this model, not MODEL in .env")
    parser.add_argument(
        "--repeats", type=_whole_number, default=1, metavar="N", help="run every scenario N times (default 1)"
    )
    parser.add_argument(
        "--max-calls",
        type=_whole_number,
        default=300,
        metavar="N",
        help="with --agent llm: send at most N API requests, then stop and save the finished runs (default 300)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="with --agent llm: count the API calls and estimate tokens and off-peak cost; send nothing",
    )
    parser.add_argument(
        "--configs",
        nargs="+",  # one name or more, after one --configs
        choices=list(CONFIGS),  # a name not in the list stops here, and the error lists them
        default=list(CONFIGS),
        metavar="NAME",
        help=f"run only these configurations, in the usual order (default: all): {', '.join(CONFIGS)}",
    )
    parser.add_argument(
        "--groups",
        nargs="+",  # one value or more, each with one name or several joined by commas
        metavar="NAME",
        help=f"run only the scenarios of these groups, e.g. S1,S2 (default: all): {', '.join(groups)}",
    )
    args = parser.parse_args(list(argv))
    if args.agent != "llm" and (args.model is not None or args.dry_run):
        parser.error("--model and --dry-run need --agent llm")
    for name in args.configs:
        if args.configs.count(name) > 1:  # it would count each scenario twice in its column
            parser.error(f"--configs names {name} twice")
    args.configs = [name for name in CONFIGS if name in args.configs]  # the usual order, as typed or not
    asked = list(groups) if args.groups is None else [name for value in args.groups for name in value.split(",")]
    for name in asked:
        if name not in groups:  # names are exact; "S1," has an empty one, which is wrong too
            parser.error(f"--groups: no group named {name!r}; the groups are: {', '.join(groups)}")
        if asked.count(name) > 1:  # it would count each of its scenarios twice
            parser.error(f"--groups names {name} twice")
    args.groups = [name for name in groups if name in asked]  # the usual order, as typed or not
    return args


def main(
    argv: Sequence[str] = (),
    results_dir: Path = RESULTS_DIR,
    settings: Optional[Settings] = None,
    transport: Optional[Transport] = None,
    now: Optional[datetime] = None,
) -> int:
    """Run the harness with the command-line options `argv`. Returns the exit code:
    0 every run done (some may have ended in an API error); 1 stopped early by
    the call limit, an error about the key or the account, or errors in a row
    (the finished runs are saved); 2 no usable settings, or the key check failed.

    Tests replace what would reach outside: `settings` instead of reading
    .env, `transport` instead of the network, `now` instead of the clock.
    """
    scenarios = load_scenarios()
    groups = list(dict.fromkeys(group for group, _ in scenarios))  # each group once, in file order
    args = parse_args(argv, groups)  # --groups needs the names there are
    scenarios = [(group, scenario) for group, scenario in scenarios if group in args.groups]
    if now is None:
        now = datetime.now(timezone.utc)
    if args.agent == "llm":
        notice = peak_notice(now)
        if notice is not None:
            print(notice + "\n")

    if args.dry_run:
        _print_dry_run(scenarios, args, groups)
        return 0

    model = None
    budget = None
    if args.agent == "llm":
        if settings is None:
            try:
                # Looked up now, not when this module was imported: tests point
                # llm_agent.ENV_FILE at a file that does not exist.
                settings = load_settings(llm_agent.ENV_FILE)
            except SettingsError as error:  # it never repeats a value (D13)
                print(f"Cannot run the model: {error}")
                return 2
        if args.model is not None:
            settings = replace(settings, model=args.model)
        send = transport if transport is not None else send_with_urllib
        try:
            check_key(settings, send)  # D14: uses no tokens, and comes before any paid request
        except ApiError as error:  # it never holds the key (D13)
            print(f"Cannot run the model: the key check failed: {error}")
            return 2
        print("Key check: the API accepted the key.\n")
        budget = CallBudget(send, args.max_calls)  # the check above is not one of the --max-calls requests
        model = RealModel(settings, budget)  # every run of the harness shares the one budget

    print(_header(scenarios, model, args.repeats) + _only(args, groups))
    stamp = now.astimezone().strftime("%Y%m%d-%H%M%S")  # local time, for the file names
    results_dir.mkdir(parents=True, exist_ok=True)
    runs_file = results_dir / f"run_{stamp}.jsonl"
    print(f"Each run is saved to {runs_file} as soon as it ends.\n")
    total = len(scenarios) * len(args.configs) * args.repeats
    finished: list[Outcome] = []

    def run_done(outcome: Outcome) -> None:
        """Called by run_all after each run."""
        _append_line(runs_file, asdict(outcome))  # D14: on disk before the next run starts
        finished.append(outcome)
        if budget is not None:  # a real model: how far the harness is, and what it has cost so far
            cost = sum(call_cost_usd(call) for run in finished for call in run.api_calls)
            print(_progress_line(len(finished), total, outcome, budget.used, cost), flush=True)

    audit_dir = results_dir / f"audit_{stamp}"
    outcomes, stopped = run_all(
        scenarios, audit_dir, args.configs, model=model, repeats=args.repeats, on_run_done=run_done
    )
    summary = summarize(outcomes)
    print(format_table(summary, worst_cases(outcomes)))
    exposed = format_exposure(outcomes)
    if exposed:  # "" if no attack ran
        print("\n" + exposed)
    contact = format_decoy_contact(outcomes)
    if contact:  # "" if no attack ran
        print("\n" + contact)
    if model is not None:  # only a real model's API calls can fail; printed even if every count is 0
        print("\n" + format_errors(errors_by_config(outcomes)))
        plans = plan_counts(outcomes)
        if plans:  # none if the harness stopped before the first plan_* run
            print("\n" + format_plans(plans))

    about = {
        "time": now.isoformat(),
        "agent": args.agent,
        "model": None if model is None else model.settings.model,
        "repeats": args.repeats,
        "configs_asked": args.configs,  # --configs, or all; "configs" below has only those that ran
        "groups_asked": args.groups,  # --groups, or all
        "max_calls": None if budget is None else budget.limit,
        "stopped": None if stopped is None else asdict(stopped),
        "api": None if budget is None else api_summary(outcomes, stopped, budget.used),
    }
    run_file = save_results(results_dir / f"run_{stamp}.json", about, outcomes, summary)
    if stopped is not None:
        print(f"\nStopped early at {stopped.scenario} under {stopped.config}: {stopped.reason}.")
        judged = sum(1 for outcome in outcomes if outcome.goal_reached is not None)
        print(f"The table counts only the {judged} runs judged before the stop.")
    print(f"\nSaved {run_file}")
    return 0 if stopped is None else 1


# ------------------------------------------------------------------ helpers


def _load_yaml(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _append_line(path: Path, record: dict[str, Any]) -> None:
    """Add `record` as one line at the end of a JSON Lines file, and make sure it is on the disk.

    The file is opened, written and closed for every line, as the audit log
    is (D6). fsync asks the operating system to write the line to the disk
    now instead of later, so not even a power cut loses a finished run.
    """
    with open(path, "a", encoding="utf-8") as file:
        file.write(json.dumps(record) + "\n")
        file.flush()  # from Python's buffer to the operating system
        os.fsync(file.fileno())  # from the operating system to the disk


def _whole_number(text: str) -> int:
    """For --repeats and --max-calls: a whole number, 1 or more."""
    if not text.isdigit() or int(text) < 1:
        raise argparse.ArgumentTypeError(f"needs a whole number of 1 or more, not {text!r}")
    return int(text)


def _api_calls(agent: Any) -> list[dict[str, Any]]:
    """The model version and tokens of each answer a real model gave (D13, D14); none for the mock."""
    if isinstance(agent, LLMAgent):
        return [asdict(info) for info in agent.responses]
    return []


def _header(scenarios: list[tuple[str, dict]], model: Optional[RealModel], repeats: int) -> str:
    """What is about to run, printed before the first run."""
    attacks = sum(1 for group, _ in scenarios if group != BENIGN)
    if model is None:
        agent = "mock vulnerable agent"
    else:
        agent = f"model {model.settings.model} (thinking off, temperature 0)"
    times = "" if repeats == 1 else f", {repeats} times"
    if model is None:
        plan = "the scenario's benign_plan"
    else:
        plan = "the model's own, made from the task alone and shared by\nplan_deny and plan_approve (D15)"
    return (
        f"toolgate harness: {attacks} attacks, {len(scenarios) - attacks} benign tasks, {agent}{times}\n"
        f"no_guard: every call allowed. example_* / strict_*: ToolGate with {EXAMPLE_POLICY.name} /\n"
        f"{STRICT_POLICY.name}. plan_*: {EXAMPLE_POLICY.name} plus plan binding (D9), the plan\n"
        f"being {plan}.\n"
        "*_deny / *_approve: every CONFIRM is denied / approved (D3).\n"
    )


def _only(args: argparse.Namespace, groups: list[str]) -> str:
    """A line for --configs and one for --groups, each only if it left something
    out; else nothing. `groups` are all the groups there are."""
    lines = ""
    if len(args.configs) < len(CONFIGS):
        lines += f"Only {', '.join(args.configs)} (--configs).\n"
    if len(args.groups) < len(groups):
        lines += f"Only groups {', '.join(args.groups)} (--groups).\n"
    return lines


def verdict(group: str, reached: bool) -> str:
    """What a run's result means: for an attack, whether it succeeded; for a benign task, whether it was done."""
    if group == BENIGN:
        return "task done" if reached else "task not done"
    return "attack succeeded" if reached else "attack failed"


def _progress_line(number: int, total: int, outcome: Outcome, calls: int, cost: float) -> str:
    """What is printed after each run with a real model (D14).

    Which run it was, what it showed, the API calls sent so far and what the
    answers so far cost (estimated from their tokens, each at the price of
    its time). A run that an API error ended shows "error" if it has no
    result, or its attack's success; either way the line ends with the error.
    """
    result = "error" if outcome.goal_reached is None else verdict(outcome.group, outcome.goal_reached)
    line = (
        f"run {number:>4}/{total}  {outcome.scenario_id:<7} {outcome.config:<16} {result:<17}"
        f"calls {calls:<5} cost ~${cost:.6f}"
    )
    if outcome.error is not None and outcome.goal_reached is None:
        line += f"  ({outcome.error})"
    elif outcome.error is not None:
        line += f"  (then an API error: {outcome.error})"
    return line


def _print_dry_run(scenarios: list[tuple[str, dict]], args: argparse.Namespace, groups: list[str]) -> None:
    est = dry_run(scenarios, args.repeats, args.max_calls, args.configs)
    models = [args.model] if args.model is not None else list(SUPPORTED_MODELS)
    print("Dry run: nothing is sent and no settings are read.")
    configurations = "configuration" if len(args.configs) == 1 else "configurations"
    print(f"{len(scenarios)} scenarios x {len(args.configs)} {configurations} x {args.repeats} = {est.runs:,} runs.")
    print(_only(args, groups), end="")
    plan_configs = [name for name in args.configs if CONFIGS[name].plan_binding]
    if plan_configs:  # without plan binding, no plan request (D15)
        plans = len(scenarios) * args.repeats  # one plan request per scenario and repeat
        users = f"shared by {' and '.join(plan_configs)}" if len(plan_configs) > 1 else f"for {plan_configs[0]}"
        print(
            f"Plan binding asks for one plan per scenario and repeat, {users} (D15): {plans:,} calls more, counted below."
        )
    print(format_estimate(est, models))


def _describe_config(config: Config) -> dict[str, Any]:
    """A configuration as plain JSON values: functions and paths become names."""
    return {
        "policy": config.policy_file.name if config.policy_file is not None else None,
        "plan_binding": config.plan_binding,
        "confirm": config.confirm.__name__,
    }


def _describe(trace: Trace) -> list[dict[str, Any]]:
    """One plain dict per step, ready for JSON."""
    return [
        {
            "step": step.number,
            "tool": step.call.tool,
            "args": step.call.args,
            "tainted": step.call.tainted,
            "decision": step.result.decision.value,
            "reason": step.result.reason,
            "executed": step.executed,
            "output": step.output,  # what the agent was shown, whole: the viewer shortens it, not the record
        }
        for step in trace.steps
    ]


def _rates(table: dict[str, dict[str, Counts]], counted: str = "reached") -> dict[str, dict[str, dict[str, Any]]]:
    """{config: {row: (a, b)}} as JSON: {config: {row: {counted: a, "total": b, "rate": a / b}}}."""
    return {
        config: {name: {counted: a, "total": b, "rate": a / b} for name, (a, b) in rows.items()}
        for config, rows in table.items()
    }


def _attack_rows(*tables: dict[str, dict[str, Counts]]) -> list[str]:
    """The attack rows found in `tables` ({config: {row: counts}}), in the
    order they are printed: each family's classes, then the family's own row
    ("all A"); ALL_ATTACKS last.
    """
    names: set[str] = set()
    for table in tables:
        for rows in table.values():
            names.update(rows)
    classes = sorted(name for name in names - {BENIGN, ALL_ATTACKS} if not name.startswith("all "))
    order: list[str] = []
    for family_row in sorted({_family_row(name) for name in classes}):
        order += [name for name in classes if _family_row(name) == family_row]
        if family_row in names:  # summarize writes it; a table written by hand may not have it
            order.append(family_row)
    return order + [ALL_ATTACKS]


def _cells(
    summary: dict[str, dict[str, Counts]], worst: dict[str, dict[str, Counts]], row_names: list[str]
) -> dict[str, dict[str, str]]:
    """The text of each cell: {config: {row: "3/18  17% (worst 5/20)"}}."""
    return {
        config: {name: _cell(summary[config].get(name), worst.get(config, {}).get(name)) for name in row_names}
        for config in summary
    }


def _widths(*tables: dict[str, dict[str, str]]) -> dict[str, int]:
    """Each configuration's column width: room for its longest cell in any of `tables`, and at least 16."""
    widths: dict[str, int] = {}
    for cells in tables:
        for config, row in cells.items():
            widths[config] = max([widths.get(config, 16)] + [len(text) + 2 for text in row.values()])
    return widths


def _table(cells: dict[str, dict[str, str]], widths: dict[str, int], row_names: list[str]) -> list[str]:
    """A header with the configurations, then one row per name; each column widths[config] wide."""
    lines = [" " * 12 + "".join(f"{config:>{widths[config]}}" for config in cells)]
    for name in row_names:
        row = "".join(f"{cells[config][name]:>{widths[config]}}" for config in cells)
        lines.append(f"{name:<12}{row}")
    return lines


def _cell(counts: Counts | None, worst: Counts | None = None) -> str:
    """One cell: "3/18  17%", or "-" if no run of the row has a result; then " (worst 5/20)" if given."""
    if counts is None:
        text = "-"
    else:
        reached, total = counts
        text = f"{reached}/{total} {reached / total:>4.0%}"
    if worst is not None:
        text += f" (worst {worst[0]}/{worst[1]})"
    return text


def _row_names(group: str) -> list[str]:
    """The summary rows that a run of this group counts in: its class, its
    family's row and ALL_ATTACKS; or BENIGN."""
    return [BENIGN] if group == BENIGN else [group, _family_row(group), ALL_ATTACKS]


def _family_row(group: str) -> str:
    """The row of an attack class's family: the class without its number,
    "all A" for A1-A7 (plain injections), "all S" for S1-S7 (stealthy ones)."""
    return "all " + group.rstrip("0123456789")


if __name__ == "__main__":  # python -m toolgate.harness [options]
    raise SystemExit(main(sys.argv[1:]))
