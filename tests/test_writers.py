import json

from aecs.report.models import ComponentType, Finding, Status
from aecs.report.writers import sort_findings, write_json, write_markdown

META = {"package": "com.t", "sha256": "ab" * 32, "scanned_at": "2026-12-12T10:00:00", "exploit": True}


def _f(fid, status, **kw):
    return Finding(id=fid, component="com.t.A", component_type=ComponentType.ACTIVITY,
                   check="direct-launch", status=status, effective_permission=None,
                   protection_level="none", **kw)


def test_sort_puts_confirmed_first():
    fs = [_f("1", Status.ERROR), _f("2", Status.CANDIDATE), _f("3", Status.CONFIRMED)]
    assert [f.id for f in sort_findings(fs)] == ["3", "2", "1"]


def test_json_and_markdown(tmp_path):
    fs = [_f("001-direct-launch", Status.CONFIRMED, delivered_as="shell (uid 2000)",
             replay=["adb shell 'am start -W -n com.t/com.t.A'"],
             evidence=["evidence/001/screen.png"], notes=["reachable"])]
    write_json(fs, tmp_path / "findings.json", META)
    data = json.loads((tmp_path / "findings.json").read_text())
    assert data["package"] == "com.t" and data["findings"][0]["status"] == "confirmed"
    write_markdown(fs, tmp_path / "findings.md", META)
    md = (tmp_path / "findings.md").read_text()
    assert "## 001-direct-launch [confirmed] direct-launch: com.t.A" in md
    assert "```sh\nadb shell 'am start -W -n com.t/com.t.A'\n```" in md
    assert "re-verify from an unprivileged app" in md
    assert "[evidence/001/screen.png](evidence/001/screen.png)" in md
    assert "confirmed: 1" in md
