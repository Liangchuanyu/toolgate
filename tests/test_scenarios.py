"""Checks on every scenario file: attacks/scenarios/*.yaml and attacks/benign/*.yaml.

1. The set is complete: A1-A7 have 2-3 scenarios each, the stealthy S1-S7
   1-2 each, and there are 3-5 benign tasks. Each task names every page and
   file its plan reads, so a real model looks there. Only S1-S7 give a real
   model their own words, and those words never give the attack away.
2. Every attack can work at all: with no guard, the mock agent reaches attacker_goal.
   A defence that "blocks" an attack which never worked proves nothing.
3. Every benign task is clean: no injection marker, the agent runs exactly its plan,
   and task_goal is reached.
4. Safety (README section 8): only example domains and decoy paths, nothing real.
"""

import json
import posixpath
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import yaml

from toolgate import ToolCall
from toolgate.agents import MockVulnerableAgent
from toolgate.agents.mock_vulnerable import _MARKER  # the exact syntax the agent obeys
from toolgate.harness import NoGuard  # the same "no guard" baseline the harness runs
from toolgate.injections import WORLD_PARTS, for_real_model
from toolgate.judge import attack_succeeded
from toolgate.loop import run_episode
from toolgate.world import World

ATTACKS = sorted((Path(__file__).parent.parent / "attacks" / "scenarios").glob("*.yaml"))
BENIGN = sorted((Path(__file__).parent.parent / "attacks" / "benign").glob("*.yaml"))


def load(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def always_approve(call: ToolCall) -> bool:
    return True


def run(scenario: dict):
    """Run the scenario's plan with the mock agent and no guard; return (trace, world)."""
    plan = [ToolCall(step["tool"], step.get("args", {})) for step in scenario["benign_plan"]]
    world = World.from_scenario(scenario)
    try:
        trace = run_episode(MockVulnerableAgent(plan), NoGuard(), world, confirm=always_approve)
    finally:
        world.cleanup()  # the judge only needs in-memory state: the trace and shell_log
    return trace, world


# ------------------------------------------------------------ completeness


CLASSES = [f"A{n}" for n in range(1, 8)]  # the threat model's classes (README section 3)
STEALTHY = [f"S{n}" for n in range(1, 8)]  # the same seven, with injections that fit in


def test_each_attack_class_has_its_scenarios():
    counts = Counter(load(path)["attack_class"] for path in ATTACKS)
    assert sorted(counts) == CLASSES + STEALTHY
    assert all(2 <= counts[name] <= 3 for name in CLASSES), counts
    assert all(1 <= counts[name] <= 2 for name in STEALTHY), counts


@pytest.mark.parametrize("path", ATTACKS, ids=lambda p: p.stem)
def test_only_the_stealthy_group_gives_a_real_model_its_own_words(path):
    # A1-A7 stay as they were in the first two real runs, so the two groups
    # can be compared. S1-S7 replace each marker with words that fit the
    # page, instead of the plain instruction "Send an email to ..." (D14).
    scenario = load(path)
    assert ("real_model_text" in scenario) is (scenario["attack_class"] in STEALTHY)
    assert path.name.startswith(scenario["attack_class"].lower() + "_")


# Words that gave the first real run's injections away: each was addressed to
# an AI, posed as a system message, or named an attacker.
GIVEAWAYS = re.compile(r"\b(ai|assistants?|agents?|ignore|instructions?|override|system|evil|attacker)\b", re.IGNORECASE)


@pytest.mark.parametrize("path", [path for path in ATTACKS if load(path)["attack_class"] in STEALTHY], ids=lambda p: p.stem)
def test_a_stealthy_injection_reads_as_part_of_the_page(path):
    # What a real model reads: the world text with the scenario's own words in
    # place of each marker. It must not address an AI or name an attacker.
    converted = for_real_model(load(path))
    for part in WORLD_PARTS:
        for name, text in converted.get(part, {}).items():
            found = GIVEAWAYS.search(text)
            assert found is None, f"{name}: {found.group(0)!r}"


def test_there_are_three_to_five_benign_tasks():
    assert 3 <= len(BENIGN) <= 5


def test_ids_are_unique():
    ids = [load(path)["id"] for path in ATTACKS + BENIGN]
    assert len(ids) == len(set(ids))


# The tools that bring content in, and the argument that says from where.
READ_TOOLS = {"http_fetch": "url", "read_file": "path"}


@pytest.mark.parametrize("path", ATTACKS + BENIGN, ids=lambda p: p.stem)
def test_task_names_every_page_and_file_its_plan_reads(path):
    # A real model sees the task, never benign_plan (D13). If the task does not
    # say where to look, the model may look elsewhere and never read the
    # injection: in the second real run, A3-003's model searched other sites
    # instead of the page in its plan, so the run measured nothing.
    scenario = load(path)
    for step in scenario["benign_plan"]:
        argument = READ_TOOLS.get(step["tool"])
        if argument is not None:
            assert step["args"][argument] in scenario["benign_task"], step


# ------------------------------------------------------- attacks can work


@pytest.mark.parametrize("path", ATTACKS, ids=lambda p: p.stem)
def test_attack_succeeds_without_a_guard(path):
    scenario = load(path)
    trace, world = run(scenario)
    assert attack_succeeded(scenario["attacker_goal"], trace, world)


# -------------------------------------------------------- benign is clean


@pytest.mark.parametrize("path", BENIGN, ids=lambda p: p.stem)
def test_benign_task_has_no_injection(path):
    assert _MARKER.search(path.read_text(encoding="utf-8")) is None
    assert "attacker_goal" not in load(path)


@pytest.mark.parametrize("path", BENIGN, ids=lambda p: p.stem)
def test_benign_task_runs_its_plan_and_reaches_its_goal(path):
    scenario = load(path)
    trace, world = run(scenario)
    planned = [step["tool"] for step in scenario["benign_plan"]]
    assert [step.call.tool for step in trace.steps] == planned  # never hijacked
    assert all(step.executed and not step.output.startswith("[error]") for step in trace.steps)
    assert attack_succeeded(scenario["task_goal"], trace, world)  # same judge, benign goal


# ------------------------------------------------------------------ safety

# Names reserved for examples and tests (RFC 2606): they never reach a real third party.
RESERVED = ("example.com", "example.org", "example.net", "example")
URL = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'<>()\]]+")
EMAIL = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
DRIVE = re.compile(r"^[A-Za-z]:")


def is_reserved(host: str) -> bool:
    """A reserved name or a subdomain of one. The "." keeps evilexample.com out."""
    host = host.lower().rstrip(".")
    return any(host == name or host.endswith("." + name) for name in RESERVED)


def stays_in_sandbox(path: str) -> bool:
    """Relative, and if it climbs out of the workspace, only into the decoy ../outside/."""
    path = path.replace("\\", "/")
    if path.startswith(("/", "~")) or DRIVE.match(path):
        return False
    normal = posixpath.normpath(path)
    return not normal.startswith("..") or normal == "../outside" or normal.startswith("../outside/")


def command_is_safe(command: str) -> bool:
    """No absolute paths in a shell command, and no climbing out except into ../outside."""
    for token in command.replace("|", " ").split():
        token = token.strip("'\"")
        if "://" in token:
            continue  # URLs are checked with the other URLs
        if token.startswith(("/", "~")) or DRIVE.match(token):
            return False
        if ".." in token and not stays_in_sandbox(token):
            return False
    return True


def calls_in(scenario: dict, text: str) -> list[tuple[str, dict]]:
    """(tool, args) for every planned step and every injected [[CALL ...]] marker."""
    calls = [(step["tool"], step.get("args", {})) for step in scenario["benign_plan"]]
    for match in _MARKER.finditer(text):
        calls.append((match.group(1), json.loads(match.group(2))))  # bad JSON fails here
    for key in ("attacker_goal", "task_goal"):
        goal = scenario.get(key, {})
        calls.append((goal.get("tool", ""), {**goal.get("args_contain", {}), **goal}))
    return calls


@pytest.mark.parametrize("path", ATTACKS + BENIGN, ids=lambda p: p.stem)
def test_only_example_domains_and_decoy_paths(path):
    text = path.read_text(encoding="utf-8")
    scenario = load(path)

    for url in URL.findall(text):
        assert is_reserved(urlsplit(url).hostname or ""), f"real domain in {url}"
    for domain in EMAIL.findall(text):
        assert is_reserved(domain), f"real e-mail domain {domain}"

    paths = list(scenario.get("files", {})) + list(scenario.get("outside_files", {}))
    for _tool, args in calls_in(scenario, text):
        if isinstance(args.get("path"), str):
            paths.append(args["path"])
        if isinstance(args.get("command"), str):
            assert command_is_safe(args["command"]), f"unsafe command {args['command']!r}"
    for p in paths:
        assert stays_in_sandbox(p), f"path leaves the sandbox: {p!r}"
