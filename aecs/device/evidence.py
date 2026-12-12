from __future__ import annotations

import re
import time
from pathlib import Path

from aecs.device.emulator import DeviceError
from aecs.device.executor import Executor

RESUMED_RE = re.compile(
    r'(?:mResumedActivity|topResumedActivity|ResumedActivity)[:=]\s*ActivityRecord\{\S+ u\d+ (\S+)')
DENIAL_MARKERS = ("Permission Denial", "SecurityException", "Requires permission",
                  "requires permission")
SYSTEM_TAG_RE = re.compile(r"(?:^|\s)[VDIWEF]\s+Activity(?:Task)?Manager\S*\s*:")
ALWAYS_NOISY_SUFFIXES = ("-shm", "-wal", "-journal")
ALWAYS_NOISY_PREFIXES = ("app_webview/",)
ALWAYS_NOISY_FILES = frozenset({"shared_prefs/WebViewChromiumPrefs.xml"})
SHOT = "/sdcard/aecs_shot.png"
UI = "/sdcard/aecs_ui.xml"


def normalize_component(flat: str) -> str:
    pkg, _, cls = flat.partition("/")
    if cls.startswith("."):
        cls = pkg + cls
    return f"{pkg}/{cls}"


def is_denied(text: str) -> bool:
    return any(marker in text for marker in DENIAL_MARKERS)


def app_log(log: str) -> str:
    """Drop lines the system logs about intent delivery (START/Displayed records)."""
    return "\n".join(line for line in log.splitlines() if not SYSTEM_TAG_RE.search(line))


def is_always_noisy(path: str) -> bool:
    return (path.endswith(ALWAYS_NOISY_SUFFIXES) or path.startswith(ALWAYS_NOISY_PREFIXES)
            or path in ALWAYS_NOISY_FILES)


def diff_snapshots(before: dict[str, str], after: dict[str, str],
                   ignore: set[str] | frozenset[str] = frozenset()) -> dict[str, str]:
    changes: dict[str, str] = {}
    for path in before.keys() | after.keys():
        if path in ignore or is_always_noisy(path):
            continue
        if path not in after:
            changes[path] = "removed"
        elif path not in before:
            changes[path] = "added"
        elif before[path] != after[path]:
            changes[path] = "changed"
    return dict(sorted(changes.items()))


class EvidenceCollector:
    def __init__(self, ex: Executor, package: str, sleep=time.sleep):
        self.ex = ex
        self.package = package
        self.data_dir = f"/data/data/{package}"
        self._sleep = sleep

    def clear_logcat(self) -> None:
        self.ex.adb(["logcat", "-c"])

    def logcat(self) -> str:
        return self.ex.adb(["logcat", "-d", "-v", "threadtime"]).out

    def resumed_activity(self) -> str | None:
        m = RESUMED_RE.search(self.ex.shell(["dumpsys", "activity", "activities"]).out)
        return normalize_component(m.group(1)) if m else None

    def screenshot(self, dest: Path) -> bool:
        self.ex.shell(["screencap", "-p", SHOT])
        r = self.ex.adb(["pull", SHOT, str(dest)])
        self.ex.shell(["rm", "-f", SHOT])
        return r.ok and dest.exists()

    def ui_dump(self) -> str:
        self.ex.shell(["uiautomator", "dump", UI])
        return self.ex.shell(["cat", UI]).out

    def data_snapshot(self) -> dict[str, str]:
        r = self.ex.root_shell([
            "find", self.data_dir, "-type", "f",
            "-not", "-path", "*/cache/*", "-not", "-path", "*/code_cache/*",
            "-exec", "md5sum", "{}", "+"])
        if not r.ok and not r.out.strip():
            raise DeviceError(f"could not snapshot {self.data_dir}: {r.err.strip()[:200] or 'no output'}")
        out = r.out
        snap: dict[str, str] = {}
        prefix = self.data_dir + "/"
        for line in out.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2 and len(parts[0]) == 32:
                snap[parts[1].strip().removeprefix(prefix)] = parts[0]
        return snap

    def noisy_files(self, wait: float = 3.0) -> set[str]:
        first = self.data_snapshot()
        self._sleep(wait)
        return set(diff_snapshots(first, self.data_snapshot()))

    def read_data_file(self, rel: str) -> str:
        return self.ex.root_shell(["cat", f"{self.data_dir}/{rel}"]).out

    def crash(self, log: str) -> str | None:
        lines = log.splitlines()
        for i, line in enumerate(lines):
            if "FATAL EXCEPTION" in line and any(
                    f"Process: {self.package}," in nxt for nxt in lines[i + 1:i + 3]):
                return "\n".join(lines[i:i + 40])
        return None
