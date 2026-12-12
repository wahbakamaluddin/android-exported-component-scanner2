from __future__ import annotations

import os
import shutil
from pathlib import Path

from aecs.proc import ToolMissing

SDK_SUBDIRS = {"adb": "platform-tools", "emulator": "emulator"}


def sdk_dirs() -> list[Path]:
    dirs = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")]
    candidates = [Path(d) for d in dirs if d]
    candidates += [Path.home() / "Library/Android/sdk", Path.home() / "Android/Sdk",
                   Path("/opt/homebrew/share/android-commandlinetools")]
    return candidates


def find_tool(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    sub = SDK_SUBDIRS.get(name)
    if sub:
        for d in sdk_dirs():
            cand = d / sub / name
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
    return None


def require(name: str) -> str:
    path = find_tool(name)
    if path is None:
        raise ToolMissing(f"{name} not found; run `aecs doctor` for install steps")
    return path
