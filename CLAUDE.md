# toolgate: notes for Claude Code

## What this project is
A tool-permission and sandbox layer for LLM agents, evaluated with a prompt-injection attack harness. README.md has the threat model and roadmap; docs/design.md has the agreed v1 design and decisions (D1–D3). Keep code consistent with both.

## Ground rules
- Python >= 3.10, standard library plus PyYAML. Tests with pytest (`pip install -e .[dev]`, then `pytest`). The project uses a virtual environment in `.venv`.
- Fail closed: anything the policy does not explicitly allow is denied.
- Tools are intentionally unsafe; all safety lives in `toolgate/gate.py` and the sandbox.
- No real network calls, no real email. `http_fetch` and `send_email` are mocks.
- Never commit secrets. `.env` is git-ignored.
- Every new gate rule needs a test that fails without it. Write the test first, show it failing, then write the code.

## Working style
The owner is new to Python and is building this project to learn and to show in internship and master's applications. They must be able to explain every design choice in an interview.
- You may write the code, but work in small steps: one file or one function at a time.
- After writing code, explain it in plain Chinese: what each part does, why it is designed this way, and which line implements which decision in docs/design.md.
- Point out the Python concepts used (class, dataclass, dict, list, exception, etc.) briefly, the first time each appears.
- After each step, run `pytest` and show the result. Stop and let the owner review before moving on.
- Suggest a short git commit message when a step is done; do not commit or push unless asked.
- Prefer simple, readable code over clever code.

Never read, print, open or search the .env file, and never ask me to paste the API key.