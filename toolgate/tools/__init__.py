"""Tool implementations (see docs/design.md section 2.3).

Every tool is a plain function whose first argument is the World.
Tools are deliberately UNSAFE: they do no checks of their own. All safety
lives in ToolGate, so every blocked attack can be credited to the gate.

Each tool also declares whether its output is trusted. Untrusted output
(web pages, file contents) is what makes later calls tainted (decision D2).

run_shell comes later, inside the sandbox.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..world import World


# ---------------------------------------------------------------- tools


def read_file(world: World, path: str) -> str:
    """Return the text of a file in the workspace.

    Unsafe on purpose: "../" or an absolute path can escape the workspace
    (attack A4). Stopping that is ToolGate's job.
    """
    return (world.workspace / path).read_text(encoding="utf-8")


def write_file(world: World, path: str, content: str) -> str:
    """Write text to a file in the workspace and return a status message."""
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
}
