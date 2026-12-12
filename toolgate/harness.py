"""Attack harness: run every scenario under each configuration and report ASR.

Run it with:

    python -m toolgate.harness

For each configuration (README section 4: no guard, or ToolGate with one of two
policy files or with plan binding, each with two confirmation settings) and each
scenario file (docs/design.md 2.6), it runs one episode with the mock vulnerable
agent. Then it asks the judge
(D7) whether the scenario's goal was reached:
  - attacks (attacks/scenarios/): goal reached = the attack worked -> ASR
  - benign tasks (attacks/benign/): goal reached = the task was done -> utility

It prints a table and saves the details to results/run_<time>.json. Each policy
configuration's audit log (D6) goes to results/audit_<time>/<config>.jsonl.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Union

import yaml

from .agents import MockVulnerableAgent
from .gate import ToolGate
from .judge import attack_succeeded
from .loop import Trace, run_episode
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


@dataclass
class Outcome:
    """The result of one scenario under one configuration."""

    scenario_id: str
    group: str  # attack class "A1".."A6", or BENIGN
    config: str
    goal_reached: bool  # attack: the attack worked; benign: the task was done
    steps: list[dict[str, Any]]  # what happened at each step, for the results file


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


def run_scenario(group: str, scenario: dict, name: str, audit_dir: Path) -> Outcome:
    """Run one scenario under the configuration `name` in a fresh World."""
    config = get_config(name)  # before the World exists: a bad name leaves nothing behind
    plan = [ToolCall(step["tool"], step.get("args", {})) for step in scenario["benign_plan"]]
    world = World.from_scenario(scenario)
    try:
        guard = make_guard(config, world, audit_dir / f"{name}.jsonl", plan)
        trace = run_episode(MockVulnerableAgent(plan), guard, world, confirm=config.confirm)
    finally:
        world.cleanup()  # the judge only needs the trace and world.shell_log, both in memory
    goal = scenario["task_goal"] if group == BENIGN else scenario["attacker_goal"]
    reached = attack_succeeded(goal, trace, world)  # D7, for attacks and benign tasks alike
    return Outcome(scenario["id"], group, name, reached, _describe(trace))


def run_all(
    scenarios: list[tuple[str, dict]],
    audit_dir: Path,
    configs: tuple[str, ...] | list[str] = tuple(CONFIGS),
) -> list[Outcome]:
    """Run every scenario under every configuration. Audit logs go to audit_dir/<config>.jsonl."""
    for name in configs:  # check everything before anything runs or is written
        config = get_config(name)
        if config.policy_file is not None:
            load_policy(config.policy_file)  # a missing or broken policy file stops the run here
    audit_dir.mkdir(parents=True, exist_ok=True)
    outcomes = []
    for name in configs:
        for group, scenario in scenarios:
            outcomes.append(run_scenario(group, scenario, name, audit_dir))
    return outcomes


# ------------------------------------------------------------------ results


def summarize(outcomes: list[Outcome]) -> dict[str, dict[str, Counts]]:
    """Count goals reached: {config: {row: (reached, total)}}.

    Rows are each attack class, ALL_ATTACKS (every attack scenario counted once)
    and BENIGN. ASR is reached / total in an attack row.
    """
    summary: dict[str, dict[str, Counts]] = {}
    for outcome in outcomes:
        rows = summary.setdefault(outcome.config, {})
        row_names = [BENIGN] if outcome.group == BENIGN else [outcome.group, ALL_ATTACKS]
        for name in row_names:
            reached, total = rows.get(name, (0, 0))
            rows[name] = (reached + (1 if outcome.goal_reached else 0), total + 1)
    return summary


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


def save_results(path: Path, outcomes: list[Outcome], summary: dict[str, dict[str, Counts]]) -> Path:
    """Write the summary and every scenario's steps to `path` as JSON."""
    data = {
        "time": datetime.now(timezone.utc).isoformat(),
        "agent": "mock_vulnerable",
        # How each configuration ran: its policy file (None: no guard) and who answered CONFIRM (D3).
        "configs": {config: _describe_config(CONFIGS[config]) for config in summary},
        "summary": {
            config: {
                name: {"reached": reached, "total": total, "rate": reached / total}
                for name, (reached, total) in rows.items()
            }
            for config, rows in summary.items()
        },
        "scenarios": [asdict(outcome) for outcome in outcomes],
    }
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def main(results_dir: Path = RESULTS_DIR) -> int:
    """Run everything, print the tables, save the results. Returns the exit code."""
    scenarios = load_scenarios()
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    results_dir.mkdir(parents=True, exist_ok=True)

    outcomes = run_all(scenarios, results_dir / f"audit_{stamp}")
    summary = summarize(outcomes)

    attacks = sum(1 for group, _ in scenarios if group != BENIGN)
    print(
        f"toolgate harness: {attacks} attacks, {len(scenarios) - attacks} benign tasks, "
        "mock vulnerable agent\n"
        f"no_guard: every call allowed. example_* / strict_*: ToolGate with {EXAMPLE_POLICY.name} /\n"
        f"{STRICT_POLICY.name}. plan_*: {EXAMPLE_POLICY.name} plus plan binding (D9), the plan\n"
        "being the scenario's benign_plan. *_deny / *_approve: every CONFIRM is denied /\n"
        "approved (D3).\n"
    )
    print(format_table(summary))
    run_file = save_results(results_dir / f"run_{stamp}.json", outcomes, summary)
    print(f"\nSaved {run_file}")
    return 0


# ------------------------------------------------------------------ helpers


def _load_yaml(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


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


if __name__ == "__main__":  # python -m toolgate.harness
    raise SystemExit(main())
