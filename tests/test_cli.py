from typer.testing import CliRunner

from aecs import cli, runner
from aecs.doctor import Check, run_checks

cli_runner = CliRunner()


def test_doctor_static_only_needs_three_tools(tmp_path):
    checks = run_checks(True, find=lambda n: f"/bin/{n}", avd_root=tmp_path)
    assert [c.name for c in checks] == ["apktool", "jadx", "java"]
    assert all(c.ok for c in checks)


def test_doctor_flags_play_store_only_avd(tmp_path):
    avd = tmp_path / "pixel.avd"
    avd.mkdir()
    (avd / "config.ini").write_text("image.sysdir.1=system-images/android-34/google_apis_playstore/arm64-v8a/\n")
    checks = {c.name: c for c in run_checks(False, find=lambda n: None, avd_root=tmp_path)}
    assert not checks["adb"].ok and "sdkmanager" in checks["adb"].detail
    assert not checks["avd"].ok and "Google Play" in checks["avd"].detail


def test_doctor_accepts_google_apis_avd(tmp_path):
    avd = tmp_path / "aecs.avd"
    avd.mkdir()
    (avd / "config.ini").write_text("image.sysdir.1=system-images/android-34/google_apis/arm64-v8a/\n")
    checks = {c.name: c for c in run_checks(False, find=lambda n: f"/bin/{n}", avd_root=tmp_path)}
    assert checks["avd"].ok and checks["avd"].detail == "aecs"


def test_doctor_command_exit_code(monkeypatch):
    monkeypatch.setattr(cli, "run_checks", lambda no_exploit: [Check("adb", False, "missing")])
    result = cli_runner.invoke(cli.app, ["doctor"])
    assert result.exit_code == 1 and "[missing] adb" in result.output


def test_scan_builds_config(tmp_path, monkeypatch):
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"x")
    seen = []
    monkeypatch.setattr(runner, "scan", lambda cfg: seen.append(cfg) or tmp_path / "run")
    result = cli_runner.invoke(cli.app, ["scan", str(apk), "--no-exploit", "--out", str(tmp_path / "o")])
    assert result.exit_code == 0, result.output
    assert not seen[0].exploit and seen[0].out == tmp_path / "o"
    assert "results:" in result.output


def test_scan_reports_known_errors(tmp_path, monkeypatch):
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"x")

    def boom(cfg):
        raise runner.DeviceError("no running emulator; start one or pass --avd NAME")

    monkeypatch.setattr(runner, "scan", boom)
    result = cli_runner.invoke(cli.app, ["scan", str(apk)])
    assert result.exit_code == 2 and "no running emulator" in result.output


def test_unexpected_error_is_one_line_exit_2(tmp_path, monkeypatch):
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"x")

    def boom(cfg):
        raise RuntimeError("oops\nsecond line")

    monkeypatch.setattr(runner, "scan", boom)
    result = cli_runner.invoke(cli.app, ["scan", str(apk)])
    assert result.exit_code == 2 and "(see run.log)" in result.output
    assert "second line" not in result.output and "Traceback" not in result.output
