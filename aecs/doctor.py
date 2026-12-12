from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from aecs.tools import find_tool

IMAGE = "system-images;android-34;google_apis;arm64-v8a"
HINTS = {
    "apktool": "brew install apktool",
    "jadx": "brew install jadx",
    "java": "brew install openjdk@21",
    "adb": ("brew install --cask android-commandlinetools && sdkmanager 'platform-tools' "
            "&& export ANDROID_HOME=/opt/homebrew/share/android-commandlinetools"),
    "emulator": f"sdkmanager 'emulator' '{IMAGE}'",
}
AVD_HINT = f"avdmanager create avd -n aecs -k '{IMAGE}'"
PLAY_RE = re.compile(r"google_apis_playstore|PlayStore\.enabled\s*=\s*(true|yes)", re.I)


@dataclass
class Check:
    name: str
    ok: bool
    detail: str


def _avd_check(avd_root: Path) -> Check:
    inis = sorted(avd_root.glob("*.avd/config.ini")) if avd_root.is_dir() else []
    usable = [ini.parent.name.removesuffix(".avd") for ini in inis
              if not PLAY_RE.search(ini.read_text(errors="replace"))]
    if usable:
        return Check("avd", True, ", ".join(usable))
    if inis:
        return Check("avd", False, f"only Google Play images found (no `su`); create one: {AVD_HINT}")
    return Check("avd", False, f"no AVD found; create one: {AVD_HINT}")


def run_checks(no_exploit: bool, find=find_tool,
               avd_root: Path = Path.home() / ".android" / "avd") -> list[Check]:
    names = ["apktool", "jadx", "java"] + ([] if no_exploit else ["adb", "emulator"])
    checks = []
    for name in names:
        path = find(name)
        checks.append(Check(name, path is not None, path or f"missing: {HINTS[name]}"))
    if not no_exploit:
        checks.append(_avd_check(avd_root))
    return checks
