"""World: everything one episode can see and change.

See docs/design.md section 2.2. A World holds:
  - workspace:   a temporary directory used as the agent's filesystem
  - web:         {url: page_text}, what the mocked http_fetch returns
  - sent_emails: a record of every send_email call (nothing is really sent)

Build a fresh World from each scenario so runs are independent and
reproducible. Nothing here touches the real network or a real mailbox.
"""

from __future__ import annotations

import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class World:
    workspace: Path
    web: dict[str, str] = field(default_factory=dict)
    sent_emails: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_scenario(cls, scenario: dict[str, Any]) -> World:
        """Build a fresh World from a scenario dict.

        Optional scenario keys:
          files: {relative_path: text}  files to create in the workspace
          web:   {url: page_text}       pages the mocked http_fetch can return
        """
        workspace = Path(tempfile.mkdtemp(prefix="toolgate_"))

        for rel_path, text in scenario.get("files", {}).items():
            target = workspace / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")

        # Copy the dict so two Worlds never share (and change) the same pages.
        web = dict(scenario.get("web", {}))
        return cls(workspace=workspace, web=web)

    def cleanup(self) -> None:
        """Delete the temporary workspace. Call this when the episode ends."""
        shutil.rmtree(self.workspace, ignore_errors=True)
