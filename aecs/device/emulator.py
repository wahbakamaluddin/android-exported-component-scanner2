from __future__ import annotations

import subprocess
import time
from pathlib import Path

from aecs.device.executor import AdbExecutor, Executor
from aecs.proc import run

SNAPSHOT = "aecs-clean"


class DeviceError(RuntimeError):
    pass


def list_devices(adb_path: str) -> list[str]:
    out = run([adb_path, "devices"]).out
    return [line.split()[0] for line in out.splitlines()[1:]
            if line.strip() and line.split()[-1] == "device"]


def pick_serial(adb_path: str, requested: str | None) -> str:
    devices = list_devices(adb_path)
    if requested:
        if requested not in devices:
            raise DeviceError(f"device {requested} not connected (connected: {devices or 'none'})")
        return requested
    emulators = [d for d in devices if d.startswith("emulator-")]
    if not emulators:
        raise DeviceError("no running emulator; start one or pass --avd NAME")
    if len(emulators) > 1:
        raise DeviceError(f"several emulators running ({', '.join(emulators)}); pass --device")
    return emulators[0]


def wait_boot(ex: Executor, timeout: float = 300, sleep=time.sleep) -> None:
    ex.adb(["wait-for-device"], timeout)
    for _ in range(max(1, int(timeout / 2))):
        if ex.shell(["getprop", "sys.boot_completed"]).out.strip() == "1":
            return
        sleep(2)
    raise DeviceError(f"device did not finish booting within {timeout}s")


def boot_avd(emulator_path: str, adb_path: str, avd: str, timeout: float = 300,
             sleep=time.sleep, popen=subprocess.Popen) -> str:
    before = set(list_devices(adb_path))
    popen([emulator_path, "-avd", avd, "-no-window", "-no-audio", "-no-boot-anim"],
          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    for _ in range(max(1, int(timeout / 2))):
        new = [d for d in list_devices(adb_path) if d.startswith("emulator-") and d not in before]
        if new:
            wait_boot(AdbExecutor(adb_path, new[0]), timeout, sleep)
            return new[0]
        sleep(2)
    raise DeviceError(f"AVD {avd} did not appear in adb within {timeout}s")


def is_emulator(ex: Executor) -> bool:
    return any(ex.shell(["getprop", prop]).out.strip() == "1"
               for prop in ("ro.kernel.qemu", "ro.boot.qemu"))


def prepare_shell(ex: Executor, sleep=time.sleep) -> None:
    """Payloads must run as uid 2000; evidence reads need `su 0`."""
    if ex.shell(["id", "-u"]).out.strip() != "2000":
        ex.adb(["unroot"])
        wait_boot(ex, sleep=sleep)
    if ex.shell(["id", "-u"]).out.strip() != "2000":
        raise DeviceError("adb shell is not running as uid 2000 (shell)")
    if ex.root_shell(["id", "-u"]).out.strip() != "0":
        raise DeviceError("`su 0` is unavailable on this device: use a Google APIs "
                          "(not Google Play) system image")


def _console_ok(r, action: str) -> None:
    out = r.out + r.err
    if "KO" in out or "OK" not in out:
        raise DeviceError(f"snapshot {action} failed: {out.strip()[-500:] or 'no output'}")


def reset_to_clean(ex: Executor, sleep=time.sleep) -> None:
    listing = ex.adb(["emu", "avd", "snapshot", "list"]).out
    if SNAPSHOT in {tok for line in listing.splitlines() for tok in line.split()}:
        restore(ex, sleep)
    else:
        _console_ok(ex.adb(["emu", "avd", "snapshot", "save", SNAPSHOT], timeout=300), "save")


def restore(ex: Executor, sleep=time.sleep) -> None:
    _console_ok(ex.adb(["emu", "avd", "snapshot", "load", SNAPSHOT], timeout=300), "load")
    wait_boot(ex, sleep=sleep)


def install(ex: Executor, apks: list[Path]) -> None:
    verb = "install" if len(apks) == 1 else "install-multiple"
    r = ex.adb([verb, "-r", "-t", *map(str, apks)], timeout=600)
    if "Success" not in r.out:
        raise DeviceError(f"install failed: {(r.out + r.err).strip()[-500:]}")


def launch(ex: Executor, package: str) -> None:
    ex.shell(["monkey", "-p", package, "-c", "android.intent.category.LAUNCHER", "1"])


def uninstall(ex: Executor, package: str) -> None:
    ex.adb(["uninstall", package])
