from pathlib import Path

import pytest

from aecs.device import emulator as mod
from aecs.proc import Result
from tests.fakes import FakeExecutor

NOSLEEP = {"sleep": lambda s: None}


def _devices(monkeypatch, out):
    monkeypatch.setattr(mod, "run", lambda cmd, timeout=120: Result(cmd, 0, out, ""))


def test_list_and_pick(monkeypatch):
    _devices(monkeypatch, "List of devices attached\nemulator-5554\tdevice\nABC\tdevice\nX\toffline\n")
    assert mod.list_devices("adb") == ["emulator-5554", "ABC"]
    assert mod.pick_serial("adb", None) == "emulator-5554"
    assert mod.pick_serial("adb", "ABC") == "ABC"
    with pytest.raises(mod.DeviceError):
        mod.pick_serial("adb", "nope")


def test_pick_requires_one_emulator(monkeypatch):
    _devices(monkeypatch, "List of devices attached\n")
    with pytest.raises(mod.DeviceError, match="--avd"):
        mod.pick_serial("adb", None)
    _devices(monkeypatch, "List of devices attached\nemulator-5554\tdevice\nemulator-5556\tdevice\n")
    with pytest.raises(mod.DeviceError, match="--device"):
        mod.pick_serial("adb", None)


def test_is_emulator_checks_both_props():
    assert mod.is_emulator(FakeExecutor({"getprop ro.kernel.qemu": "1"}))
    assert mod.is_emulator(FakeExecutor({"getprop ro.boot.qemu": "1\n"}))
    assert not mod.is_emulator(FakeExecutor())


def test_wait_boot_times_out():
    with pytest.raises(mod.DeviceError):
        mod.wait_boot(FakeExecutor(), timeout=4, **NOSLEEP)
    mod.wait_boot(FakeExecutor({"getprop sys.boot_completed": "1"}), **NOSLEEP)


def test_prepare_shell_unroots_and_checks_su():
    fake = FakeExecutor({"shell: id -u": ["0", "2000"], "root: id -u": "0",
                         "getprop sys.boot_completed": "1"})
    mod.prepare_shell(fake, **NOSLEEP)
    assert "adb: unroot" in fake.calls


def test_prepare_shell_without_su_fails():
    fake = FakeExecutor({"shell: id -u": "2000", "root: id -u": "su: not found"})
    with pytest.raises(mod.DeviceError, match="Google APIs"):
        mod.prepare_shell(fake, **NOSLEEP)


def test_reset_saves_then_loads():
    fake = FakeExecutor({"snapshot save": "OK", "getprop sys.boot_completed": "1"})
    mod.reset_to_clean(fake, **NOSLEEP)
    assert "adb: emu avd snapshot save aecs-clean" in fake.calls
    fake = FakeExecutor({"snapshot list": "ID TAG\naecs-clean\nOK", "snapshot load": "OK",
                         "getprop sys.boot_completed": "1"})
    mod.reset_to_clean(fake, **NOSLEEP)
    assert "adb: emu avd snapshot load aecs-clean" in fake.calls


def test_reset_save_failure_raises():
    with pytest.raises(mod.DeviceError, match="save failed"):
        mod.reset_to_clean(FakeExecutor({"snapshot save": "KO: no space"}), **NOSLEEP)


def test_reset_load_failure_raises():
    fake = FakeExecutor({"snapshot list": "aecs-clean\nOK", "snapshot load": "KO: bad",
                         "getprop sys.boot_completed": "1"})
    with pytest.raises(mod.DeviceError, match="load failed"):
        mod.reset_to_clean(fake, **NOSLEEP)


def test_similar_snapshot_name_triggers_save():
    fake = FakeExecutor({"snapshot list": "ID TAG\naecs-clean-old\nOK", "snapshot save": "OK"})
    mod.reset_to_clean(fake, **NOSLEEP)
    assert "adb: emu avd snapshot save aecs-clean" in fake.calls
    assert not any("snapshot load" in c for c in fake.calls)


def test_install_single_split_and_failure():
    fake = FakeExecutor({"install": "Success"})
    mod.install(fake, [Path("a.apk")])
    mod.install(fake, [Path("base.apk"), Path("split.apk")])
    assert fake.calls[0].startswith("adb: install -r -t")
    assert fake.calls[1].startswith("adb: install-multiple -r -t")
    with pytest.raises(mod.DeviceError, match="NO_MATCHING_ABIS"):
        mod.install(FakeExecutor({"install": "Failure [INSTALL_FAILED_NO_MATCHING_ABIS]"}), [Path("a.apk")])
