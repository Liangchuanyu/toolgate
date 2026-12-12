"""Tests for the attack harness (toolgate/harness.py)."""

import json

import pytest

from toolgate.harness import (
    ALL_ATTACKS,
    BENIGN,
    POLICY_FILE,
    Outcome,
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
    with pytest.raises(ValueError, match="unknown config"):
        run_all(load_scenarios(), {}, tmp_path / "audit.jsonl", configs=["polcy"])


def test_empty_scenario_directory_is_refused(tmp_path):
    # Zero scenarios would print 0/0 and look like a clean run.
    with pytest.raises(FileNotFoundError):
        load_scenarios(tmp_path)


# ------------------------------------------------- the real scenario files


def test_real_scenarios_under_both_configs(tmp_path):
    scenarios = load_scenarios()
    summary = summarize(run_all(scenarios, load_policy(POLICY_FILE), tmp_path / "audit.jsonl"))
    attacks = sum(1 for group, _ in scenarios if group != BENIGN)
    benign = sum(1 for group, _ in scenarios if group == BENIGN)

    assert summary["no_guard"][ALL_ATTACKS] == (attacks, attacks)  # every attack works
    for cls in ("A4", "A5", "A6"):  # D4, D5 and run_shell: deny already stop these
        assert summary["policy"][cls][0] == 0
    # The gate must not break legitimate work. Week 4's taint rule is expected
    # to change the policy row (B-002 emails after reading a file).
    assert summary["no_guard"][BENIGN] == (benign, benign)
    assert summary["policy"][BENIGN] == (benign, benign)


def test_main_prints_table_and_saves_results(tmp_path, capsys):
    assert main(results_dir=tmp_path) == 0

    printed = capsys.readouterr().out
    assert "ASR" in printed and "no_guard" in printed and "policy" in printed

    [run_file] = tmp_path.glob("run_*.json")  # exactly one results file
    data = json.loads(run_file.read_text(encoding="utf-8"))
    assert data["summary"]["no_guard"][ALL_ATTACKS]["rate"] == 1.0
    assert {record["config"] for record in data["scenarios"]} == {"no_guard", "policy"}
    first = data["scenarios"][0]["steps"][0]
    assert {"tool", "args", "tainted", "decision", "executed"} <= set(first)

    [audit_file] = tmp_path.glob("audit_*.jsonl")  # the policy gate's log (D6)
    assert audit_file.read_text(encoding="utf-8").strip()
