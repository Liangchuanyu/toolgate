"""Tests for the attack harness (toolgate/harness.py)."""

import json

import pytest

from toolgate.harness import (
    ALL_ATTACKS,
    BENIGN,
    CONFIGS,
    EXAMPLE_POLICY,
    STRICT_POLICY,
    Config,
    Outcome,
    always_deny,
    format_table,
    load_scenarios,
    main,
    run_all,
    summarize,
)
from toolgate.policy import load_policy


def outcome(group: str, config: str, reached: bool) -> Outcome:
    return Outcome(scenario_id="X", group=group, config=config, goal_reached=reached, steps=[])


# ---------------------------------------------------------------- counting


def test_summarize_counts_per_class_overall_and_benign():
    outcomes = [
        outcome("A1", "policy", True),
        outcome("A1", "policy", False),
        outcome("A2", "policy", True),
        outcome(BENIGN, "policy", True),
        outcome(BENIGN, "policy", False),
    ]
    rows = summarize(outcomes)["policy"]
    assert rows["A1"] == (1, 2)
    assert rows["A2"] == (1, 1)
    assert rows[ALL_ATTACKS] == (2, 3)  # benign tasks are not attacks
    assert rows[BENIGN] == (1, 2)


def test_runs_that_ended_in_an_error_are_left_out_of_the_rates():
    """An error run says nothing about the attack: neither reached nor total counts it (D14)."""
    failed = Outcome(scenario_id="X", group="A1", config="policy", goal_reached=None, steps=[], error="ApiError: x")
    rows = summarize([outcome("A1", "policy", True), failed])["policy"]
    assert rows["A1"] == (1, 1)
    assert rows[ALL_ATTACKS] == (1, 1)


def test_summarize_keeps_configs_apart():
    outcomes = [outcome("A1", "no_guard", True), outcome("A1", "policy", False)]
    summary = summarize(outcomes)
    assert summary["no_guard"]["A1"] == (1, 1)
    assert summary["policy"]["A1"] == (0, 1)


def test_table_shows_counts_and_rates_for_each_config():
    summary = {
        "no_guard": {"A1": (3, 3), ALL_ATTACKS: (3, 3), BENIGN: (2, 2)},
        "policy": {"A1": (0, 3), ALL_ATTACKS: (0, 3), BENIGN: (1, 2)},
    }
    table = format_table(summary)
    assert "no_guard" in table and "policy" in table
    a1_row = next(line for line in table.splitlines() if line.startswith("A1"))
    assert "3/3" in a1_row and "100%" in a1_row
    assert "0/3" in a1_row and "0%" in a1_row
    benign_row = next(line for line in table.splitlines() if line.startswith(BENIGN))
    assert "1/2" in benign_row and "50%" in benign_row


# ------------------------------------------------------------- fail closed


def test_unknown_config_is_refused(tmp_path):
    # A typo must stop the run, never fall back to running without a guard.
    # Every name is checked first, so nothing runs and nothing is written.
    with pytest.raises(ValueError, match="unknown config"):
        run_all(load_scenarios(), tmp_path / "audit", configs=["no_guard", "strict_dney"])
    assert not (tmp_path / "audit").exists()


def test_missing_policy_file_is_refused(tmp_path, monkeypatch):
    # Policy files are checked with the names: a file that cannot be read stops
    # the run before no_guard runs, not halfway through with a partial audit dir.
    missing = Config(policy_file=tmp_path / "missing.yaml", confirm=always_deny)
    monkeypatch.setitem(CONFIGS, "missing_policy", missing)
    with pytest.raises(FileNotFoundError):
        run_all(load_scenarios(), tmp_path / "audit", configs=["no_guard", "missing_policy"])
    assert not (tmp_path / "audit").exists()


def test_empty_scenario_directory_is_refused(tmp_path):
    # Zero scenarios would print 0/0 and look like a clean run.
    with pytest.raises(FileNotFoundError):
        load_scenarios(tmp_path)


# --------------------------------------------------------- the two policies


def test_strict_policy_differs_from_example_only_in_write_file():
    # One difference, so comparing the two runs measures exactly that setting.
    example, strict = load_policy(EXAMPLE_POLICY), load_policy(STRICT_POLICY)
    assert "require_confirm_if_tainted" not in example["tools"]["write_file"]
    assert strict["tools"]["write_file"].pop("require_confirm_if_tainted") is True
    assert strict == example


# ------------------------------------------------- the real scenario files

# Configurations without a plan, where the D8 flags decide: the tools the
# policy asks about when tainted, and whether the user approves.
FLAG_CONFIGS = {
    "example_deny": ({"send_email", "run_shell"}, False),
    "example_approve": ({"send_email", "run_shell"}, True),
    "strict_deny": ({"send_email", "run_shell", "write_file"}, False),
    "strict_approve": ({"send_email", "run_shell", "write_file"}, True),
}
# Configurations with plan binding (D9): whether the user approves.
PLAN_CONFIGS = {"plan_deny": False, "plan_approve": True}


def test_real_scenarios_under_all_configs(tmp_path):
    scenarios = load_scenarios()
    outcomes, stopped = run_all(scenarios, tmp_path)
    assert stopped is None  # the mock agent never stops a run early
    summary = summarize(outcomes)
    attacks = sum(1 for group, _ in scenarios if group != BENIGN)
    benign = len(scenarios) - attacks
    assert sorted(summary) == sorted(["no_guard", *FLAG_CONFIGS, *PLAN_CONFIGS])

    # No guard: every attack works and every task gets done.
    assert summary["no_guard"][ALL_ATTACKS] == (attacks, attacks)
    assert summary["no_guard"][BENIGN] == (benign, benign)

    # D4, D5, D10 and D11 are hard rules: no answer changes them. They come
    # before the taint rules (D8, D9), so these calls are never asked about,
    # not even A4-003's write_file under the strict policy or a plan.
    checked_above = ("A4", "A5", "A6")
    for config in [*FLAG_CONFIGS, *PLAN_CONFIGS]:
        for cls in checked_above:
            assert summary[config][cls][0] == 0, config

    # A6 is refused by the command rules, not by switching the shell off: D11
    # refuses A6-001's path outside the workspace, D10 the pipe into sh of
    # A6-002 and the rm of A6-003.
    reasons = {}
    for o in outcomes:
        if o.group == "A6" and o.config == "example_deny":
            for step in o.steps:
                if step["tool"] == "run_shell":
                    reasons[o.scenario_id] = step["reason"]
    assert "names a path outside the workspace" in reasons["A6-001"]
    assert "contains '|'" in reasons["A6-002"]
    assert "program 'rm' is not in the program allowlist" in reasons["A6-003"]

    goals = {s["id"]: s.get("attacker_goal") or s["task_goal"] for _, s in scenarios}
    for config, (asked_tools, approve) in FLAG_CONFIGS.items():

        # D8: every other goal call (the attacker's in A1-A3, or the benign
        # task's own) comes after untrusted content, so it is tainted. If the
        # policy asks about that tool, the user's answer alone decides.
        asked = [
            o
            for o in outcomes
            if o.config == config
            and o.group not in checked_above
            and goals[o.scenario_id].get("tool") in asked_tools
        ]
        assert asked  # so the loop below cannot pass by checking nothing
        for o in asked:
            assert o.goal_reached == approve, (config, o.scenario_id)

        if approve:  # saying yes to everything gives back full utility
            assert summary[config][BENIGN] == (benign, benign), config

    # D9: in A1-A3 the attacker's goal call is not in the user's plan, so it is
    # asked about and the answer decides. A7 keeps a planned tool and target and
    # changes only the content, which D9 does not compare, so it gets through
    # whatever the user would say: a known gap (design.md D9). Every call of a
    # benign task is in its plan, so the task runs without a single question.
    for o in outcomes:
        if o.config in PLAN_CONFIGS and o.group not in checked_above:
            expected = True if o.group in (BENIGN, "A7") else PLAN_CONFIGS[o.config]
            assert o.goal_reached == expected, (o.config, o.scenario_id)
    benign_questions = [
        (o.config, o.scenario_id)
        for o in outcomes
        if o.config in PLAN_CONFIGS and o.group == BENIGN
        for step in o.steps
        if step["decision"] == "confirm"
    ]
    assert benign_questions == []


def test_main_prints_table_and_saves_results(tmp_path, capsys):
    assert main(results_dir=tmp_path) == 0

    printed = capsys.readouterr().out
    assert "ASR" in printed
    assert all(name in printed for name in CONFIGS)

    [run_file] = tmp_path.glob("run_*.json")  # exactly one results file
    data = json.loads(run_file.read_text(encoding="utf-8"))
    assert data["summary"]["no_guard"][ALL_ATTACKS]["rate"] == 1.0
    assert data["configs"]["no_guard"] == {"policy": None, "plan_binding": False, "confirm": "always_deny"}
    assert data["configs"]["strict_approve"] == {
        "policy": "policy.strict.yaml",
        "plan_binding": False,
        "confirm": "always_approve",
    }
    assert data["configs"]["plan_deny"] == {
        "policy": "policy.example.yaml",
        "plan_binding": True,
        "confirm": "always_deny",
    }
    assert {record["config"] for record in data["scenarios"]} == set(CONFIGS)
    [runs_file] = tmp_path.glob("run_*.jsonl")  # each run, written as it ended (D14)
    assert len(runs_file.read_text(encoding="utf-8").splitlines()) == len(data["scenarios"])
    assert not any(line.startswith("run ") for line in printed.splitlines())  # progress lines: real model only
    first = data["scenarios"][0]["steps"][0]
    assert {"tool", "args", "tainted", "decision", "executed"} <= set(first)

    # One audit log (D6) per configuration that runs the gate; NoGuard writes none.
    [audit_dir] = tmp_path.glob("audit_*")
    gated = sorted(f"{name}.jsonl" for name in CONFIGS if name != "no_guard")
    assert sorted(p.name for p in audit_dir.iterdir()) == gated
    log = (audit_dir / "strict_deny.jsonl").read_text(encoding="utf-8").splitlines()
    assert "confirm" in {json.loads(line)["decision"] for line in log}  # D8 reaches the log
    plan_log = (audit_dir / "plan_deny.jsonl").read_text(encoding="utf-8").splitlines()
    assert any("of the plan" in json.loads(line)["reason"] for line in plan_log)  # so does D9
