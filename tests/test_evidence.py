from aecs.device.evidence import (
    EvidenceCollector, app_log, diff_snapshots, is_denied, normalize_component,
)
from tests.fakes import FakeExecutor

MD5_A = "d41d8cd98f00b204e9800998ecf8427e"
MD5_B = "0cc175b9c0f1b6a831c399e269772661"


def _ev(rules):
    return EvidenceCollector(FakeExecutor(rules), "com.t", sleep=lambda s: None)


def test_resumed_activity_old_and_new_formats():
    for out in ["  mResumedActivity: ActivityRecord{4c2 u0 com.t/.Hidden t12}",
                "    topResumedActivity=ActivityRecord{4c2 u0 com.t/.Hidden t12}"]:
        assert _ev({"dumpsys activity activities": out}).resumed_activity() == "com.t/com.t.Hidden"
    assert _ev({}).resumed_activity() is None


def test_data_snapshot_parses_md5sum_as_root():
    out = (f"{MD5_A}  /data/data/com.t/shared_prefs/a.xml\n"
           f"{MD5_B}  /data/data/com.t/files/x\n")
    fake = FakeExecutor({"root: find /data/data/com.t": out})
    snap = EvidenceCollector(fake, "com.t").data_snapshot()
    assert snap == {"shared_prefs/a.xml": MD5_A, "files/x": MD5_B}


def test_noisy_files_compares_two_snapshots():
    ev = _ev({"root: find": [f"{MD5_A}  /data/data/com.t/files/log", f"{MD5_B}  /data/data/com.t/files/log"]})
    assert ev.noisy_files() == {"files/log"}


def test_diff_snapshots_ignores_noisy():
    before = {"a": "1", "b": "1", "n": "1"}
    after = {"a": "2", "c": "1", "n": "2"}
    assert diff_snapshots(before, after, {"n"}) == {"a": "changed", "b": "removed", "c": "added"}


def test_crash_only_for_target_package():
    log = ("E AndroidRuntime: FATAL EXCEPTION: main\n"
           "E AndroidRuntime: Process: com.t, PID: 123\n"
           "E AndroidRuntime: java.lang.NullPointerException\n")
    ev = _ev({})
    assert "NullPointerException" in ev.crash(log)
    assert ev.crash(log.replace("com.t,", "com.other,")) is None


def test_helpers():
    assert normalize_component("com.t/.A") == "com.t/com.t.A"
    assert normalize_component("com.t/com.x.A") == "com.t/com.x.A"
    assert is_denied("java.lang.SecurityException: Permission Denial: starting Intent")
    assert is_denied("Error: Requires permission com.t.X")
    assert not is_denied("Status: ok")


def test_app_log_drops_system_delivery_lines_keeps_app_lines():
    log = (
        "12-12 10:00:00.000  1000  1100 I ActivityTaskManager: START u0 {dat=https://c.example/x cmp=com.t/.A}\n"
        "12-12 10:00:00.100  1000  1100 I ActivityManager: Displayed com.t/.A\n"
        "12-12 10:00:01.000  4242  4242 D WebViewActivity: loading https://c.example/x\n")
    out = app_log(log)
    assert "ActivityTaskManager" not in out and "ActivityManager" not in out
    assert "D WebViewActivity: loading https://c.example/x" in out


def test_data_snapshot_raises_when_command_fails():
    import pytest
    from aecs.device.emulator import DeviceError
    from aecs.proc import Result

    fake = FakeExecutor()
    fake.root_shell = lambda args, timeout=60: Result(["root"], 1, "", "su: not found")
    with pytest.raises(DeviceError, match="could not snapshot"):
        EvidenceCollector(fake, "com.t").data_snapshot()


def test_diff_ignores_webview_and_sqlite_sidecars_always():
    before = {}
    after = {p: "1" for p in ("app_webview/x", "a-wal", "a-shm", "a-journal",
                              "shared_prefs/WebViewChromiumPrefs.xml")}
    after["shared_prefs/real.xml"] = "1"
    assert diff_snapshots(before, after) == {"shared_prefs/real.xml": "added"}
