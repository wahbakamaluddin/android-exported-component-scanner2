import pytest

from aecs import tools
from aecs.proc import ToolMissing


def test_find_tool_uses_android_home(tmp_path, monkeypatch):
    adb = tmp_path / "platform-tools" / "adb"
    adb.parent.mkdir()
    adb.write_text("#!/bin/sh\n")
    adb.chmod(0o755)
    monkeypatch.setattr(tools.shutil, "which", lambda name: None)
    monkeypatch.setenv("ANDROID_HOME", str(tmp_path))
    assert tools.find_tool("adb") == str(adb)


def test_require_raises_when_missing(monkeypatch):
    monkeypatch.setattr(tools, "find_tool", lambda name: None)
    with pytest.raises(ToolMissing, match="aecs doctor"):
        tools.require("jadx")
