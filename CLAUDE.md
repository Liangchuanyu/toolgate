# toolgate: notes for Claude Code

## What this project is
A tool-permission and sandbox layer for LLM agents, evaluated with a prompt-injection attack harness. See README.md for the threat model, design and roadmap. The README is the source of truth; keep code consistent with it.

## Ground rules
- Python >= 3.10, standard library plus PyYAML. Tests with pytest (`pip install -e .[dev]`, then `pytest`).
- Fail closed: anything the policy does not explicitly allow is denied.
- Tools are intentionally unsafe; all safety lives in `toolgate/gate.py` and the sandbox.
- No real network calls, no real email. `http_fetch` and `send_email` are mocks.
- Never commit secrets. `.env` is git-ignored.
- Every new gate rule needs a test that fails without it.

## Working style (the owner is a student building this to learn and to show in applications)
- Explain the reasoning behind security design choices, not only the code.
- The core logic marked `YOUR TASKS` / `TODO` in `toolgate/gate.py` is for the owner to write. Review and suggest; do not fill it in unless asked.
- Prefer small commits with clear messages.
