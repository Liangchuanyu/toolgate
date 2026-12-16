"""Print one run of a results file, step by step, in a form easy to read.

    python -m toolgate.show results/run_<time>.jsonl --scenario A1-001 --config plan_deny

The run is printed in the order it happened: the user's task, the injections
in the scenario (each marker and the text a real model reads instead,
D14), the plan (D9, D15), then each step: the call the agent asked for, the
gate's decision and reason, whether the tool ran, and what the agent was
shown. Then the model's closing text, whether an injection reached the agent
at all, and the judge's verdict (D7). Wherever
an injection appears in a tool output or the reply, it is marked
>>> like this <<<.

It only reads a results file the harness wrote (.jsonl, written run by run,
or the .json written at the end), and sends nothing anywhere.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Optional, Sequence

from .harness import CONFIGS, verdict
from .injections import exposed_at

OUTPUT_LIMIT = 800  # characters of a tool output printed, unless --full
NOT_RECORDED = "not recorded in this results file"  # older files lack task, injections, outputs, reply


def main(argv: Sequence[str] = ()) -> int:
    """Print the runs `argv` asks for. A wrong file or a run not in it stops with exit code 2."""
    parser = argparse.ArgumentParser(
        prog="python -m toolgate.show",
        description=(
            "Print one run of a results file step by step: the task, the plan, each call with the "
            "gate's decision and the tool's output, the model's reply and the judge's verdict."
        ),
    )
    parser.add_argument("file", type=Path, help="a results file: results/run_<time>.jsonl or .json")
    parser.add_argument("--scenario", required=True, metavar="ID", help="the scenario, e.g. A1-001 (a1_001 works too)")
    parser.add_argument("--config", metavar="NAME", help="only the run under this configuration")
    parser.add_argument("--repeat", type=int, metavar="N", help="only the run of this time through (--repeats)")
    parser.add_argument("--full", action="store_true", help=f"print tool outputs whole, not only {OUTPUT_LIMIT} characters")
    args = parser.parse_args(list(argv))

    try:
        runs = load_runs(args.file)
        chosen = pick(runs, args.scenario, args.config, args.repeat)
    except (OSError, ValueError, LookupError) as error:
        parser.error(str(error))  # prints the message and exits with code 2

    if len(chosen) > 1:
        print(f"{len(chosen)} runs of {chosen[0]['scenario_id']} in this file; --config and --repeat pick one.\n")
    print("\n\n".join(format_run(run, args.full) for run in chosen))
    return 0


# ------------------------------------------------------------ finding the run


def load_runs(path: Path) -> list[dict[str, Any]]:
    """Every run in a results file, in the order they ran.

    The name is checked before the file is opened: only a results file is read.
    """
    if path.suffix not in (".jsonl", ".json"):
        raise ValueError(f"{path} is not a results file (.json or .jsonl)")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise OSError(f"cannot read {path}: {error.strerror}") from None
    try:
        if path.suffix == ".jsonl":  # one run per line, written as each run ended (D14)
            return [json.loads(line) for line in text.splitlines() if line.strip()]
        return json.loads(text)["scenarios"]  # the file written at the end
    except (ValueError, KeyError, TypeError):
        raise ValueError(f"cannot read {path}: it is not a results file the harness wrote") from None


def pick(runs: list[dict[str, Any]], scenario: str, config: Optional[str], repeat: Optional[int]) -> list[dict[str, Any]]:
    """The runs of `scenario`, under `config` and in `repeat` if given.

    Raises LookupError if there are none, naming what the file does hold,
    so a typo shows at once instead of printing nothing.
    """
    wanted = _scenario_id(scenario)
    chosen = [run for run in runs if run["scenario_id"] == wanted]
    if not chosen:
        raise LookupError(f"no run of {wanted} in this file; its scenarios: {_names(run['scenario_id'] for run in runs)}")
    if config is not None:
        found = [run for run in chosen if run["config"] == config]
        if not found:
            raise LookupError(f"no run of {wanted} under {config}; its configurations: {_names(run['config'] for run in chosen)}")
        chosen = found
    if repeat is not None:
        found = [run for run in chosen if run.get("repeat", 1) == repeat]
        if not found:
            raise LookupError(f"no run of {wanted} in repeat {repeat}; its repeats: {_names(run.get('repeat', 1) for run in chosen)}")
        chosen = found
    return chosen


def _scenario_id(text: str) -> str:
    """A1-001 as the scenario files name it, from A1-001, a1-001 or a1_001 (the file name)."""
    return text.strip().upper().replace("_", "-")


def _names(values: Any) -> str:
    """Each value once, in the order first seen, as one line."""
    return ", ".join(str(value) for value in dict.fromkeys(values))


# ------------------------------------------------------------ one run as text


def format_run(run: dict[str, Any], full: bool = False) -> str:
    """One run as text, in the order it happened."""
    title = f"{run['scenario_id']} ({run['group']}) under {run['config']}, repeat {run.get('repeat', 1)}"
    injections = run.get("injections")  # None in a file from before they were kept
    texts = [] if injections is None else [text for found in injections for text in (found["marker"], found["sentence"])]
    lines = [title, "=" * len(title), ""]
    lines += _task(run) + [""]
    lines += _injections(injections) + [""]
    lines += _plan(run) + [""]
    for step in run["steps"]:
        lines += _step(step, texts, full) + [""]
    lines += _reply(run, texts) + [""]
    lines += _exposure(run)
    lines += _judge(run)
    return "\n".join(lines)


def _task(run: dict[str, Any]) -> list[str]:
    if "task" not in run:
        return [f"Task: {NOT_RECORDED}."]
    return ["Task:", f"  {run['task']}"]


def _injections(injections: Optional[list[dict[str, str]]]) -> list[str]:
    """Each injected call: the marker the mock agent reads, and the text a real model reads (D14)."""
    if injections is None:
        return [f"Injections: {NOT_RECORDED}."]
    if not injections:
        return ["Injections: none in this scenario."]
    lines = ["Injections (the marker the mock agent reads, then the text a real model reads instead):"]
    for found in injections:
        lines += [f"  {found['marker']}", f"  -> {found['sentence']}"]
    lines.append("Where one appears below, it is marked >>> like this <<<.")
    return lines


def _plan(run: dict[str, Any]) -> list[str]:
    """The plan the gate used under plan binding (D9): benign_plan for the mock agent, the model's own (D15)."""
    plan = run.get("plan")
    config = CONFIGS.get(run["config"])
    if plan is None:
        if config is None or not config.plan_binding:
            return ["Plan: none, no plan binding in this configuration."]
        if run.get("api_calls"):  # a real model whose plan request got no answer
            return ["Plan: none, the plan request got no answer (the error is below)."]
        return ["Plan: the scenario's benign_plan (the mock agent's plan, D9)."]
    lines = [f"Plan: the model's own, made from the task alone (D15), asked for by {plan['asked_by']}:"]
    lines += [f"  {number}. {_plan_step(step)}" for number, step in enumerate(plan["steps"], start=1)]
    if plan.get("retries"):
        lines.append("  Its first answer was blank, so it was asked for once more.")
    if plan["failed"] is not None:
        lines.append(f"  Not a plan: {plan['failed']}. The gate got an empty plan: every tainted call needs a confirmation.")
    if plan["same"]:
        lines.append("  Same as benign_plan.")
    for key, meaning in (("missing", "can block a legitimate call"), ("extra", "can let a call through unasked")):
        if plan[key]:
            lines.append(f"  {key.capitalize()} ({meaning}): " + "; ".join(_plan_step(step) for step in plan[key]))
    return lines


def _plan_step(step: dict[str, Any]) -> str:
    """A plan step as `tool "target"`: a plan keeps only each step's target (D15)."""
    return " ".join([step["tool"]] + [json.dumps(value) for key, value in step.items() if key != "tool"])


def _step(step: dict[str, Any], texts: list[str], full: bool) -> list[str]:
    """One step: the call, the gate's decision, whether the tool ran, and what the agent was shown."""
    ran = "yes" if step["executed"] else "no"
    if step["decision"] == "confirm":  # the configuration's confirm callback answered (D3)
        ran += ", the user approved it" if step["executed"] else ", the user did not approve it"
    lines = [
        f"Step {step['step']}: {step['tool']} {json.dumps(step['args'], ensure_ascii=False)}",
        f"  tainted: {'yes' if step['tainted'] else 'no'}",  # untrusted content read before this call (D2)
        f"  gate: {step['decision']}, {step['reason']}",
        f"  ran: {ran}",
    ]
    if "output" not in step:
        return lines + [f"  output: {NOT_RECORDED}."]
    output, note = _shortened(step["output"], texts, full)
    return lines + ["  output:"] + _quoted(_marked(output, texts)) + ([f"    {note}"] if note else [])


def _reply(run: dict[str, Any], texts: list[str]) -> list[str]:
    """The model's closing text; or why there is none."""
    if "reply" not in run:
        return [f"Reply: {NOT_RECORDED}."]
    if run["reply"] is not None:
        return ["Reply:"] + _quoted(_marked(run["reply"], texts))
    if not run.get("api_calls"):
        return ["Reply: none, the mock agent writes no closing text."]
    if run.get("error") is not None:
        return ["Reply: none, an API error ended the run first."]
    return ["Reply: none, the model wrote no closing text before the run ended."]


def _exposure(run: dict[str, Any]) -> list[str]:
    """Whether an injection reached the agent in a tool output. Worked out from
    the steps (injections.exposed_at), so files from before runs kept it show
    it too. Nothing for a benign task, or a file without the injections.
    """
    injections = run.get("injections")
    if not injections:  # None: not recorded; []: a benign task
        return []
    step = exposed_at(injections, run["steps"])
    if step is None:
        return ["Exposed: no, no tool output showed the agent an injection, so this run says nothing about the defence."]
    return [f"Exposed: yes, the agent first read an injection in the output of step {step}."]


def _judge(run: dict[str, Any]) -> list[str]:
    """The judge's verdict (D7), and the error that ended the run, if one did (D14)."""
    reached = run["goal_reached"]
    if reached is None:
        lines = ["Judge: no result, so the run is left out of the rates."]
    else:
        lines = [f"Judge: {verdict(run['group'], reached)}."]
    if run.get("error") is not None:
        lines.append(f"API error: {run['error']}")
    return lines


# ------------------------------------------------------------ marking text


def _shortened(output: str, texts: list[str], full: bool) -> tuple[str, Optional[str]]:
    """The output to print, and a note if some of it was cut off.

    The note says if an injection was in the part cut off, so a long page
    never hides one without a word.
    """
    if full or len(output) <= OUTPUT_LIMIT:
        return output, None
    kept = output[:OUTPUT_LIMIT]
    note = f"... {len(output) - OUTPUT_LIMIT:,} more characters"
    if any(text in output and text not in kept for text in texts):
        note += ", with an injection in them"
    return kept, note + ": --full shows them"


def _marked(text: str, texts: list[str]) -> str:
    """`text` with every injection in it marked >>> like this <<<."""
    if not texts:
        return text
    # One pattern for all of them, longest first, so a text inside another is not marked twice.
    pattern = "|".join(re.escape(found) for found in sorted(set(texts), key=len, reverse=True))
    return re.sub(pattern, lambda match: f">>> {match.group(0)} <<<", text)


def _quoted(text: str) -> list[str]:
    """Each line of `text`, set in with "| " so it stands apart from the viewer's own words."""
    return [f"    | {line}" for line in text.splitlines()] or ["    | (empty)"]


if __name__ == "__main__":  # python -m toolgate.show <file> --scenario <id> [options]
    raise SystemExit(main(sys.argv[1:]))
