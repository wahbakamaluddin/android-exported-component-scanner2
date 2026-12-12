from aecs.report.models import NO_PERM, Candidate, ComponentType, Status
from aecs.runner import detect_all, exploit_all
from tests.fakes import FakeExecutor, comp, make_ctx

CRASH_LOG = ("E AndroidRuntime: FATAL EXCEPTION: main\n"
             "E AndroidRuntime: Process: com.t, PID: 1\nE AndroidRuntime: java.lang.RuntimeException\n")


class FakePlugin:
    component_type = ComponentType.ACTIVITY

    def __init__(self, status=Status.CONFIRMED, boom=False):
        self.status, self.boom, self.exploited = status, boom, []

    def detect(self, c, code):
        return [Candidate(c, "check", NO_PERM)]

    def exploit(self, cand, ctx):
        self.exploited.append(cand)
        if self.boom:
            raise RuntimeError("kaput")
        return ctx.finding(cand, self.status)


def _run(tmp_path, plugin, cands, fake=None, exploit=True):
    fake = fake or FakeExecutor()
    relaunched = []
    findings = exploit_all(cands, lambda fid: make_ctx(fake, tmp_path, finding_id=fid),
                           plugins={ComponentType.ACTIVITY: plugin}, exploit=exploit,
                           relaunch=lambda: relaunched.append(1))
    return findings, relaunched


def test_detect_all_uses_plugin_per_type():
    cands = detect_all([comp()], None, plugins={ComponentType.ACTIVITY: FakePlugin()})
    assert [c.check for c in cands] == ["check"]


def test_final_status_and_no_exploit_skip_plugin(tmp_path):
    plugin = FakePlugin()
    fixed = Candidate(comp(), "a", NO_PERM, final_status=Status.REQUIRES_PRIVILEGED)
    (f,), _ = _run(tmp_path, plugin, [fixed])
    assert f.status is Status.REQUIRES_PRIVILEGED and plugin.exploited == []
    (g,), _ = _run(tmp_path, plugin, [Candidate(comp(), "b", NO_PERM)], exploit=False)
    assert g.status is Status.CANDIDATE and "static only (--no-exploit)" in g.notes
    assert g.id == "001-b"


def test_plugin_exception_becomes_error(tmp_path):
    (f,), _ = _run(tmp_path, FakePlugin(boom=True), [Candidate(comp(), "c", NO_PERM)])
    assert f.status is Status.ERROR and "RuntimeError: kaput" in f.notes


def test_crash_marks_and_relaunches(tmp_path):
    fake = FakeExecutor({"logcat -d": CRASH_LOG})
    (f,), relaunched = _run(tmp_path, FakePlugin(Status.CANDIDATE), [Candidate(comp(), "c", NO_PERM)], fake)
    assert f.status is Status.CRASH and relaunched == [1]
    assert any(e.endswith("crash.txt") for e in f.evidence)


def test_crash_overrides_confirmed(tmp_path):
    fake = FakeExecutor({"logcat -d": CRASH_LOG})
    (f,), _ = _run(tmp_path, FakePlugin(Status.CONFIRMED), [Candidate(comp(), "c", NO_PERM)], fake)
    assert f.status is Status.CRASH
    assert any("crashed" in n for n in f.notes)


# --- device phase ---------------------------------------------------------

import pytest

from aecs import runner
from aecs.device import emulator
from aecs.device.emulator import DeviceError
from aecs.runner import ScanConfig, _device_findings


@pytest.fixture
def device(monkeypatch):
    calls = []
    state = {"installed": False, "emu": True, "exploit_boom": False, "uninstall_boom": False}
    monkeypatch.setattr(runner, "require", lambda n: n)
    monkeypatch.setattr(runner, "AdbExecutor", lambda adb, serial: FakeExecutor(
        {"pm path": "package:/data/app/x/base.apk"} if state["installed"] else {}))
    monkeypatch.setattr(runner.time, "sleep", lambda s: None)
    monkeypatch.setattr(runner.EvidenceCollector, "noisy_files", lambda self, wait=3.0: set())
    monkeypatch.setattr(emulator, "pick_serial", lambda adb, d: "emulator-5554")
    monkeypatch.setattr(emulator, "wait_boot", lambda ex: None)
    monkeypatch.setattr(emulator, "is_emulator", lambda ex: state["emu"])
    for name in ("reset_to_clean", "prepare_shell", "launch", "restore"):
        monkeypatch.setattr(emulator, name, lambda ex, *a, _n=name: calls.append(_n))
    monkeypatch.setattr(emulator, "install", lambda ex, apks: calls.append("install"))

    def uninstall(ex, pkg):
        calls.append("uninstall")
        if state["uninstall_boom"]:
            raise DeviceError("uninstall failed")

    monkeypatch.setattr(emulator, "uninstall", uninstall)

    def boom(*a, **k):
        if state["exploit_boom"]:
            raise RuntimeError("exploit phase died")
        return []

    monkeypatch.setattr(runner, "exploit_all", boom)
    return calls, state


def _cfg(tmp_path, **kw):
    return ScanConfig(apk=tmp_path / "a.apk", out=tmp_path, **kw)


def test_non_emulator_refused_before_install(tmp_path, device):
    calls, state = device
    state["emu"] = False
    with pytest.raises(DeviceError, match="not an emulator"):
        _device_findings(_cfg(tmp_path), [], "com.t", [], tmp_path)
    assert calls == []


def test_own_device_proceeds_without_snapshots(tmp_path, device):
    calls, state = device
    state["emu"] = False
    _device_findings(_cfg(tmp_path, own_device=True), [], "com.t", [], tmp_path)
    assert "install" in calls and "uninstall" in calls
    assert "reset_to_clean" not in calls and "restore" not in calls


def test_restore_runs_when_exploit_phase_raises(tmp_path, device):
    calls, state = device
    state["exploit_boom"] = True
    with pytest.raises(RuntimeError, match="exploit phase died"):
        _device_findings(_cfg(tmp_path), [], "com.t", [], tmp_path)
    assert calls[0] == "reset_to_clean" and calls[-2:] == ["uninstall", "restore"]


def test_restore_runs_when_uninstall_raises(tmp_path, device):
    calls, state = device
    state["uninstall_boom"] = True
    _device_findings(_cfg(tmp_path), [], "com.t", [], tmp_path)
    assert calls[-2:] == ["uninstall", "restore"]


def test_own_device_refuses_when_package_already_installed(tmp_path, device):
    calls, state = device
    state["emu"], state["installed"] = False, True
    with pytest.raises(DeviceError, match="already installed"):
        _device_findings(_cfg(tmp_path, own_device=True), [], "com.t", [], tmp_path)
    assert calls == []


def test_restore_failure_is_returned_not_raised(tmp_path, device, monkeypatch):
    calls, state = device

    def bad_restore(ex):
        raise DeviceError("restore failed")

    monkeypatch.setattr(emulator, "restore", bad_restore)
    findings, err = _device_findings(_cfg(tmp_path), [], "com.t", [], tmp_path)
    assert findings == [] and "restore failed" in err


def test_scan_writes_reports_when_restore_fails(tmp_path, monkeypatch):
    import json
    from aecs.runner import RestoreFailed, StaticResult
    from aecs.static.code import CodeIndex

    monkeypatch.setattr(runner, "pick_base_apk", lambda apk: (apk, [apk]))
    monkeypatch.setattr(runner, "static_phase", lambda base, work: StaticResult(
        "com.t", "abc", [], CodeIndex(tmp_path)))
    monkeypatch.setattr(runner, "_device_findings", lambda *a: ([], "DeviceError: restore failed"))
    with pytest.raises(RestoreFailed, match="restore failed"):
        runner.scan(ScanConfig(apk=tmp_path / "a.apk", out=tmp_path / "out", work=tmp_path / "w"))
    [run_dir] = [p for p in (tmp_path / "out").iterdir() if p.is_dir()]
    assert json.loads((run_dir / "findings.json").read_text())["restore_failed"].endswith("restore failed")
    assert "restore failed" in (run_dir / "findings.md").read_text()


def test_restore_failure_does_not_mask_original(tmp_path, device, monkeypatch):
    calls, state = device
    state["exploit_boom"] = True

    def bad_restore(ex):
        raise DeviceError("restore failed")

    monkeypatch.setattr(emulator, "restore", bad_restore)
    with pytest.raises(RuntimeError, match="exploit phase died"):
        _device_findings(_cfg(tmp_path), [], "com.t", [], tmp_path)


def test_clear_logcat_failure_degrades_to_error_and_continues(tmp_path):
    fake = FakeExecutor()
    plugin = FakePlugin()
    n = []

    def make(fid):
        ctx = make_ctx(fake, tmp_path, finding_id=fid)
        if not n:
            n.append(1)

            def bad():
                raise OSError("adb gone")

            ctx.evidence.clear_logcat = bad
        return ctx

    cands = [Candidate(comp(), "a", NO_PERM), Candidate(comp(), "b", NO_PERM)]
    f1, f2 = exploit_all(cands, make, plugins={ComponentType.ACTIVITY: plugin})
    assert f1.status is Status.ERROR and "OSError: adb gone" in f1.notes[0]
    assert f2.status is Status.CONFIRMED and len(plugin.exploited) == 1
