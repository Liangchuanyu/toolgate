"""Safety net for every test in the project (docs/design.md D13, D14).

No test may reach the network or read the project's .env. This fixture runs
before every test: urllib's urlopen fails the test, and ENV_FILE, the path of
the project's .env, names a file that does not exist.
"""

import urllib.request

import pytest

from toolgate.agents import llm_agent


@pytest.fixture(autouse=True)
def no_network_and_no_real_settings(monkeypatch, tmp_path):
    def refuse(*args, **kwargs):
        raise AssertionError("a test tried to make a real network request")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setattr(llm_agent, "ENV_FILE", tmp_path / "no-settings-here")
