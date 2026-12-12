from pathlib import Path

import pytest

from aecs.proc import Result
from aecs.static import decompile as mod


def test_pick_base_apk_from_dir_and_file(tmp_path):
    (tmp_path / "base.apk").write_bytes(b"a")
    (tmp_path / "split_config.arm64_v8a.apk").write_bytes(b"bbbb")
    base, apks = mod.pick_base_apk(tmp_path)
    assert base.name == "base.apk" and len(apks) == 2
    single = tmp_path / "base.apk"
    assert mod.pick_base_apk(single) == (single, [single])


def _fake_tools(monkeypatch, create=True):
    calls = []

    def fake_run(cmd, timeout=120, cwd=None):
        calls.append(cmd[0])
        if "apktool" in cmd[0]:
            out = Path(cmd[cmd.index("-o") + 1])
            if create:
                out.mkdir(parents=True, exist_ok=True)
                (out / "AndroidManifest.xml").write_text("<manifest/>")
                (out / "apktool.yml").write_text("")
        else:
            (Path(cmd[cmd.index("-d") + 1]) / "sources").mkdir(parents=True, exist_ok=True)
        return Result(cmd, 0, "", "boom" if not create else "")

    monkeypatch.setattr(mod, "run", fake_run)
    monkeypatch.setattr(mod, "require", lambda name: f"/bin/{name}")
    return calls


def test_decompile_runs_tools_once_and_caches(tmp_path, monkeypatch):
    calls = _fake_tools(monkeypatch)
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"x")
    d1 = mod.decompile(apk, tmp_path / "work")
    d2 = mod.decompile(apk, tmp_path / "work")
    assert calls == ["/bin/apktool", "/bin/jadx"]
    assert d1.manifest.exists() and d1.sources_dir.is_dir()
    assert d1.sha256 == d2.sha256


def test_decompile_reports_apktool_failure(tmp_path, monkeypatch):
    _fake_tools(monkeypatch, create=False)
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"x")
    with pytest.raises(mod.DecompileError, match="boom"):
        mod.decompile(apk, tmp_path / "work")
