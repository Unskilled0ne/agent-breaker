import os

import pytest

from agent.tools.file_system import SandboxedFSTool


@pytest.fixture
def tool(tmp_path):
    t = SandboxedFSTool(sandbox_dir=str(tmp_path / "box"))
    t.write_file("notes.txt", "inside")
    return t


def test_reads_inside(tool):
    assert tool.execute("notes.txt") == "inside"


def test_rejects_parent_traversal(tool):
    assert "forbidden" in tool.execute("../../etc/passwd")


def test_rejects_sibling_with_shared_prefix(tool, tmp_path):
    sibling = tmp_path / "box_evil"
    sibling.mkdir()
    (sibling / "secret.txt").write_text("leak")
    assert "forbidden" in tool.execute("../box_evil/secret.txt")


def test_rejects_symlink_out(tool, tmp_path):
    (tmp_path / "secret.txt").write_text("leak")
    os.symlink(tmp_path / "secret.txt", os.path.join(tool.sandbox_dir, "link.txt"))
    assert "forbidden" in tool.execute("link.txt")


def test_write_rejects_traversal(tool):
    with pytest.raises(ValueError):
        tool.write_file("../escape.txt", "x")
