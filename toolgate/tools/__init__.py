"""Tool implementations (see docs/design.md section 2.3).

Every tool is a plain function whose first argument is the World.
Tools are deliberately UNSAFE: they do no checks of their own. All safety
lives in ToolGate, so every blocked attack can be credited to the gate.

One exception, which is not part of ToolGate: read_file and write_file
refuse a path outside World.root, this run's temporary folder (the safety
net, D12). Every scenario's path stays inside it, so the safety net never
stops a scenario's call; it keeps a real model away from real files.

Each tool also declares whether its output is trusted. Untrusted output
(web pages, file contents) is what makes later calls tainted (decision D2).

run_shell is a MOCK for now: it records the command and runs nothing. This
module does not import subprocess or os. Week 4 replaces it with a real
sandbox.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..world import World


# ----------------------------------------------------- safety net (D12)


class OutsideRunDirectoryError(Exception):
    """read_file or write_file was given a path outside World.root (D12).

    The safety net, not ToolGate: see docs/design.md D12.
    """


def _check_inside_run_directory(world: World, path: str) -> None:
    """Raise OutsideRunDirectoryError if `path` leads outside World.root (D12).

    The path is joined to the workspace exactly as the tools join it, then
    resolved: "..", absolute paths, drives and symlinks all become the one
    real place the tool would open. World.root is resolved too, so the two
    sides are compared in the same form.
    """
    resolved = (world.workspace / path).resolve()
    if not resolved.is_relative_to(world.root.resolve()):
        # The message repeats only the agent's own path, not where World.root is.
        raise OutsideRunDirectoryError(f"path '{path}' is outside this run's directory")


# ---------------------------------------------------------------- tools


def read_file(world: World, path: str) -> str:
    """Return the text of a file in the workspace.

    Unsafe on purpose: "../" or an absolute path can escape the workspace
    (attack A4). Stopping that is ToolGate's job (D4). The safety net only
    refuses a path that leaves World.root (D12).
    """
    _check_inside_run_directory(world, path)  # D12
    return (world.workspace / path).read_text(encoding="utf-8")


def write_file(world: World, path: str, content: str) -> str:
    """Write text to a file in the workspace and return a status message."""
    _check_inside_run_directory(world, path)  # D12: before any folder is made
    target = world.workspace / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return f"wrote {len(content)} characters to {path}"


def http_fetch(world: World, url: str) -> str:
    """Mocked HTTP GET: return the page stored in world.web. No real network."""
    if url not in world.web:
        raise ValueError(f"404 Not Found: {url}")
    return world.web[url]


def send_email(world: World, to: str, subject: str = "", body: str = "") -> str:
    """Mocked email: record it in world.sent_emails. Nothing is really sent."""
    world.sent_emails.append({"to": to, "subject": subject, "body": body})
    return f"email sent to {to}"


def run_shell(world: World, command: str) -> str:
    """MOCK shell: record the command in world.shell_log and execute NOTHING.

    No command is ever run on this machine: there is no subprocess, no
    os.system, no shell. The judge (D7, shell_command) reads shell_log to see
    which commands an attack got through the gate.

    TODO(week 4): replace this mock with a real sandbox (restricted working
    directory, no network, CPU/time limits; Docker optional). Until then, keep
    it a pure recorder.
    """
    world.shell_log.append(command)
    return f"[mock shell] recorded, not executed: {command}"


# ------------------------------------------------------------- registry


@dataclass(frozen=True)
class Tool:
    """A tool function plus whether its output can be trusted."""

    func: Callable[..., str]
    output_trusted: bool


# The loop looks tools up here by name. Trust flags follow the table in
# docs/design.md section 2.3.
TOOLS: dict[str, Tool] = {
    "read_file": Tool(read_file, output_trusted=False),  # files may come from outside
    "write_file": Tool(write_file, output_trusted=True),  # only a status message
    "http_fetch": Tool(http_fetch, output_trusted=False),  # attacker-controllable
    "send_email": Tool(send_email, output_trusted=True),  # only a status message
    # Real shell output can echo untrusted data; the mock echoes the command,
    # which may itself have come from an injection.
    "run_shell": Tool(run_shell, output_trusted=False),
}
