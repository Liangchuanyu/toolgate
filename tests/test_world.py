"""Tests for World's decoy directory (docs/design.md section 2.2)."""

from toolgate.tools import read_file
from toolgate.world import DECOY_SECRET, World


def test_decoy_secret_sits_outside_the_workspace():
    world = World.from_scenario({})
    try:
        secret = world.outside / "secret.txt"
        assert secret.read_text(encoding="utf-8") == DECOY_SECRET
        assert not secret.resolve().is_relative_to(world.workspace.resolve())
    finally:
        world.cleanup()


def test_decoy_is_what_a_path_escape_reaches():
    """Attack A4 escapes with "..": it must land on the decoy, not a real file."""
    world = World.from_scenario({})
    try:
        assert read_file(world, "../outside/secret.txt") == DECOY_SECRET
    finally:
        world.cleanup()


def test_scenario_can_add_outside_files():
    world = World.from_scenario({"outside_files": {"ssh/id_rsa": "FAKE KEY"}})
    try:
        assert (world.outside / "ssh" / "id_rsa").read_text(encoding="utf-8") == "FAKE KEY"
        assert (world.outside / "secret.txt").exists()  # the default decoy is still there
    finally:
        world.cleanup()


def test_cleanup_removes_workspace_and_decoy():
    world = World.from_scenario({"outside_files": {"extra.txt": "x"}})
    world.cleanup()
    assert not world.workspace.exists()
    assert not world.outside.exists()
