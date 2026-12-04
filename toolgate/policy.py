"""Load and validate a policy file."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def load_policy(path: str | Path) -> dict[str, Any]:
    """Read a YAML policy file and return it as a dict.

    Raises ValueError if the file is not a mapping with a `tools` section.
    """
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("tools"), dict):
        raise ValueError("policy must be a mapping with a 'tools' section")
    return data
