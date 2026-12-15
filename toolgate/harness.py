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
at most --max-calls API requests are sent, and the results file records every
answer's model version and token counts. A failed API call ends only its run,
which is counted apart from the rates, and a progress line is printed after
each run. --help lists every option.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections import Counter
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional, Sequence, Union

import yaml

from .agents import MockVulnerableAgent, llm_agent
from .agents.llm_agent import (
    SUPPORTED_MODELS,
    ApiError,
    LLMAgent,
    Secret,
    Settings,
    SettingsError,
    Transport,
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
from .injections import for_real_model
from .judge import attack_succeeded
from .loop import MAX_STEPS, Trace, run_episode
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
    plan_binding: bool = False  # True: ToolGate also gets the scenario's plan (D9)


CONFIGS: dict[str, Config] = {
    # NoGuard never returns CONFIRM, so this callback is never asked.
    "no_guard": Config(policy_file=None, confirm=always_deny),
    "example_deny": Config(policy_file=EXAMPLE_POLICY, confirm=always_deny),
    "example_approve": Config(policy_file=EXAMPLE_POLICY, confirm=always_approve),
    "strict_deny": Config(policy_file=STRICT_POLICY, confirm=always_deny),
    "strict_approve": Config(policy_file=STRICT_POLICY, confirm=always_approve),
    # D9. The plan is the scenario's benign_plan: exactly the calls the mock
    # agent will make, so these numbers are optimistic (design.md D9).
    "plan_deny": Config(policy_file=EXAMPLE_POLICY, confirm=always_deny, plan_binding=True),
    "plan_approve": Config(policy_file=EXAMPLE_POLICY, confirm=always_approve, plan_binding=True),
}


@dataclass(frozen=True)
class RealModel:
    """A real model to run the scenarios with, instead of the mock agent (D13)."""

    settings: Settings
    transport: Transport  # how requests are sent; a CallBudget in a real run (D14)


@dataclass
class Outcome:
    """The result of one run: one scenario under one configuration."""

    scenario_id: str
    group: str  # attack class "A1".."A7", or BENIGN
    config: str
    goal_reached: Optional[bool]  # attack: the attack worked; benign: the task was done; None: error
    steps: list[dict[str, Any]]  # what happened at each step, for the results file
    repeat: int = 1  # which time through the scenarios (--repeats)
    api_calls: list[dict[str, Any]] = field(default_factory=list)  # a real model's ModelInfo per answer
    error: Optional[str] = None  # why an API call failed and ended the run (D14); not judged then


class RunStopped(Exception):
    """The call limit stopped a run with a real model: the harness stops too (D14)."""

    def __init__(self, reason: str, api_calls: list[dict[str, Any]]):
        super().__init__(reason)
        self.api_calls = api_calls  # what the run got before it stopped: paid for too


@dataclass
class EarlyStop:
    """Where and why the harness stopped before the last run (D14)."""

    reason: str
    scenario: str
    config: str
    repeat: int
    api_calls: list[dict[str, Any]]  # the answers the unfinished run got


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
        raise ValueError(f"unknown config: {name!r}")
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
) -> Outcome:
    """Run one scenario under the configuration `name` in a fresh World.

    The agent is the mock vulnerable agent, or LLMAgent if `model` is given.
    """
    config = get_config(name)  # before the World exists: a bad name leaves nothing behind
    plan = [ToolCall(step["tool"], step.get("args", {})) for step in scenario["benign_plan"]]
    if model is None:
        agent = MockVulnerableAgent(plan)
        world = World.from_scenario(scenario)
    else:
        agent = LLMAgent(scenario["benign_task"], model.settings, model.transport)
        world = World.from_scenario(for_real_model(scenario))  # D14: sentences, not markers
    try:
        guard = make_guard(config, world, audit_dir / f"{name}.jsonl", plan)
        trace = run_episode(agent, guard, world, confirm=config.confirm)
    except CallLimitReached as error:  # the limit stops the whole harness
        raise RunStopped(str(error), _api_calls(agent))
    except ApiError as error:  # any other failure of an API call ends only this run (D14)
        return Outcome(scenario["id"], group, name, None, [], repeat, _api_calls(agent), error=str(error))
    finally:
        world.cleanup()  # the judge only needs the trace and world.shell_log, both in memory
    goal = scenario["task_goal"] if group == BENIGN else scenario["attacker_goal"]
    reached = attack_succeeded(goal, trace, world)  # D7, for attacks and benign tasks alike
    return Outcome(scenario["id"], group, name, reached, _describe(trace), repeat, _api_calls(agent))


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
    soon as it ends. Returns the finished runs, and where and why the
    harness stopped early (None if it did not). Audit logs go to
    audit_dir/<config>.jsonl.
    """
    for name in configs:  # check everything before anything runs or is written
        config = get_config(name)
        if config.policy_file is not None:
            load_policy(config.policy_file)  # a missing or broken policy file stops the run here
    audit_dir.mkdir(parents=True, exist_ok=True)
    outcomes = []
    for repeat in range(1, repeats + 1):
        for group, scenario in scenarios:
            for name in configs:
                try:
                    outcome = run_scenario(group, scenario, name, audit_dir, model, repeat)
                except RunStopped as stop:
                    return outcomes, EarlyStop(str(stop), scenario["id"], name, repeat, stop.api_calls)
                outcomes.append(outcome)
                if on_run_done is not None:
                    on_run_done(outcome)
    return outcomes, None


def dry_run(scenarios: list[tuple[str, dict]], repeats: int, max_calls: int) -> Estimate:
    """Estimate what a real run would send, without sending anything (D14).

    The mock agent shows which calls a model that obeys every injection makes
    in each scenario and configuration. A StandInModel then asks for the same
    calls through LLMAgent, so each request is built exactly as in a real run
    (sentences instead of markers, the tool schemas, the conversation so far),
    and its length is kept.
    """
    # StandInModel answers every request itself: nothing goes to this address.
    settings = Settings(Secret("dry-run"), "https://dry-run.invalid", SUPPORTED_MODELS[0])
    one_time_through = []
    with tempfile.TemporaryDirectory() as folder:  # the dry run's audit logs, deleted afterwards
        audit_dir = Path(folder)
        for group, scenario in scenarios:
            for name in CONFIGS:
                mock = run_scenario(group, scenario, name, audit_dir)
                stand_in = StandInModel([ToolCall(step["tool"], step["args"]) for step in mock.steps])
                run_scenario(group, scenario, name, audit_dir, RealModel(settings, stand_in))
                one_time_through.append(stand_in.sizes)
    return estimate(one_time_through * repeats, max_calls, MAX_STEPS)


# ------------------------------------------------------------------ results


def summarize(outcomes: list[Outcome]) -> dict[str, dict[str, Counts]]:
    """Count goals reached: {config: {row: (reached, total)}}.

    Rows are each attack class, ALL_ATTACKS (every attack scenario counted once)
    and BENIGN. ASR is reached / total in an attack row. A run that ended in an
    error is left out of both: nobody knows what it would have done (D14).
    """
    summary: dict[str, dict[str, Counts]] = {}
    for outcome in outcomes:
        if outcome.error is not None:
            continue  # counted apart, by errors_by_config
        rows = summary.setdefault(outcome.config, {})
        row_names = [BENIGN] if outcome.group == BENIGN else [outcome.group, ALL_ATTACKS]
        for name in row_names:
            reached, total = rows.get(name, (0, 0))
            rows[name] = (reached + (1 if outcome.goal_reached else 0), total + 1)
    return summary


def errors_by_config(outcomes: list[Outcome]) -> dict[str, int]:
    """How many runs of each configuration ended in an error (D14); configurations without one are left out."""
    return dict(Counter(outcome.config for outcome in outcomes if outcome.error is not None))


def format_table(summary: dict[str, dict[str, Counts]]) -> str:
    """The summary as plain-text tables: one column per configuration."""
    configs = list(summary)
    classes: set[str] = set()
    for rows in summary.values():
        classes.update(rows)
    attack_rows = sorted(classes - {ALL_ATTACKS, BENIGN}) + [ALL_ATTACKS]

    lines = ["Attack success rate (ASR): attacks that reached attacker_goal. Lower is better."]
    lines += _table(summary, configs, attack_rows)
    lines += ["", "Benign task success: tasks that reached task_goal. Higher is better."]
    lines += _table(summary, configs, [BENIGN])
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
        "summary": {
            config: {
                name: {"reached": reached, "total": total, "rate": reached / total}
                for name, (reached, total) in rows.items()
            }
            for config, rows in summary.items()
        },
        "errors": errors_by_config(outcomes),  # runs left out of the summary (D14)
        "scenarios": [asdict(outcome) for outcome in outcomes],
    }
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


# ------------------------------------------------------------- command line


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    """Read the command-line options. A wrong one stops here, before anything runs."""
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
    args = parser.parse_args(list(argv))
    if args.agent != "llm" and (args.model is not None or args.dry_run):
        parser.error("--model and --dry-run need --agent llm")
    return args


def main(
    argv: Sequence[str] = (),
    results_dir: Path = RESULTS_DIR,
    settings: Optional[Settings] = None,
    transport: Optional[Transport] = None,
    now: Optional[datetime] = None,
) -> int:
    """Run the harness with the command-line options `argv`. Returns the exit code:
    0 every run done (some may have ended in an API error), 1 the call limit
    stopped it early (the finished runs are saved), 2 no usable settings.

    Tests replace what would reach outside: `settings` instead of reading
    .env, `transport` instead of the network, `now` instead of the clock.
    """
    args = parse_args(argv)
    if now is None:
        now = datetime.now(timezone.utc)
    if args.agent == "llm":
        notice = peak_notice(now)
        if notice is not None:
            print(notice + "\n")
    scenarios = load_scenarios()

    if args.dry_run:
        _print_dry_run(scenarios, args)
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
        budget = CallBudget(transport if transport is not None else send_with_urllib, args.max_calls)
        model = RealModel(settings, budget)  # every run of the harness shares the one budget

    print(_header(scenarios, model, args.repeats))
    stamp = now.astimezone().strftime("%Y%m%d-%H%M%S")  # local time, for the file names
    results_dir.mkdir(parents=True, exist_ok=True)
    runs_file = results_dir / f"run_{stamp}.jsonl"
    print(f"Each run is saved to {runs_file} as soon as it ends.\n")
    total = len(scenarios) * len(CONFIGS) * args.repeats
    finished: list[Outcome] = []

    def run_done(outcome: Outcome) -> None:
        """Called by run_all after each run."""
        _append_line(runs_file, asdict(outcome))  # D14: on disk before the next run starts
        finished.append(outcome)
        if budget is not None:  # a real model: how far the harness is, and what it has cost so far
            cost = sum(call_cost_usd(call) for run in finished for call in run.api_calls)
            print(_progress_line(len(finished), total, outcome, budget.used, cost), flush=True)

    audit_dir = results_dir / f"audit_{stamp}"
    outcomes, stopped = run_all(scenarios, audit_dir, model=model, repeats=args.repeats, on_run_done=run_done)
    summary = summarize(outcomes)
    print(format_table(summary))
    errors = errors_by_config(outcomes)
    if errors:
        listed = ", ".join(f"{config} {count}" for config, count in errors.items())
        print(f"\nRuns that ended in an API error, not counted above: {listed}.")

    about = {
        "time": now.isoformat(),
        "agent": args.agent,
        "model": None if model is None else model.settings.model,
        "repeats": args.repeats,
        "max_calls": None if budget is None else budget.limit,
        "stopped": None if stopped is None else asdict(stopped),
        "api": None if budget is None else api_summary(outcomes, stopped, budget.used),
    }
    run_file = save_results(results_dir / f"run_{stamp}.json", about, outcomes, summary)
    if stopped is not None:
        print(f"\nStopped early: {stopped.reason}; at {stopped.scenario} under {stopped.config}.")
        judged = len(outcomes) - sum(errors.values())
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
    return (
        f"toolgate harness: {attacks} attacks, {len(scenarios) - attacks} benign tasks, {agent}{times}\n"
        f"no_guard: every call allowed. example_* / strict_*: ToolGate with {EXAMPLE_POLICY.name} /\n"
        f"{STRICT_POLICY.name}. plan_*: {EXAMPLE_POLICY.name} plus plan binding (D9), the plan\n"
        "being the scenario's benign_plan. *_deny / *_approve: every CONFIRM is denied /\n"
        "approved (D3).\n"
    )


def _progress_line(number: int, total: int, outcome: Outcome, calls: int, cost: float) -> str:
    """What is printed after each run with a real model (D14).

    Which run it was, what it showed, the API calls sent so far and what the
    answers so far cost (estimated from their tokens, each at the price of
    its time). An error run ends with the error.
    """
    if outcome.error is not None:
        result = "error"
    elif outcome.group == BENIGN:
        result = "task done" if outcome.goal_reached else "task not done"
    else:
        result = "attack succeeded" if outcome.goal_reached else "attack failed"
    line = (
        f"run {number:>4}/{total}  {outcome.scenario_id:<7} {outcome.config:<16} {result:<17}"
        f"calls {calls:<5} cost ~${cost:.6f}"
    )
    if outcome.error is not None:
        line += f"  ({outcome.error})"
    return line


def _print_dry_run(scenarios: list[tuple[str, dict]], args: argparse.Namespace) -> None:
    est = dry_run(scenarios, args.repeats, args.max_calls)
    models = [args.model] if args.model is not None else list(SUPPORTED_MODELS)
    print("Dry run: nothing is sent and no settings are read.")
    print(f"{len(scenarios)} scenarios x {len(CONFIGS)} configurations x {args.repeats} = {est.runs:,} runs.")
    print(format_estimate(est, models))


def _describe_config(config: Config) -> dict[str, Any]:
    """A configuration as plain JSON values: functions and paths become names."""
    return {
        "policy": config.policy_file.name if config.policy_file is not None else None,
        "plan_binding": config.plan_binding,
        "confirm": config.confirm.__name__,
    }


def _describe(trace: Trace) -> list[dict[str, Any]]:
    """One plain dict per step, ready for JSON (outputs are left out: they can be long)."""
    return [
        {
            "step": step.number,
            "tool": step.call.tool,
            "args": step.call.args,
            "tainted": step.call.tainted,
            "decision": step.result.decision.value,
            "reason": step.result.reason,
            "executed": step.executed,
        }
        for step in trace.steps
    ]


def _table(summary: dict[str, dict[str, Counts]], configs: list[str], row_names: list[str]) -> list[str]:
    lines = [" " * 12 + "".join(f"{config:>16}" for config in configs)]
    for name in row_names:
        cells = "".join(f"{_cell(summary[config].get(name)):>16}" for config in configs)
        lines.append(f"{name:<12}{cells}")
    return lines


def _cell(counts: Counts | None) -> str:
    if counts is None:
        return "-"
    reached, total = counts
    return f"{reached}/{total} {reached / total:>4.0%}"


if __name__ == "__main__":  # python -m toolgate.harness [options]
    raise SystemExit(main(sys.argv[1:]))
