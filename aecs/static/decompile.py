from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from aecs.proc import ProcTimeout, run
from aecs.tools import require


class DecompileError(RuntimeError):
    pass


@dataclass
class Decompiled:
    sha256: str
    apktool_dir: Path
    sources_dir: Path | None
    manifest: Path
    apktool_yml: Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def pick_base_apk(path: Path) -> tuple[Path, list[Path]]:
    """Return (APK to decompile, all APKs to install)."""
    if path.is_dir():
        apks = sorted(path.glob("*.apk"))
        if not apks:
            raise ValueError(f"no .apk files in {path}")
        base = next((a for a in apks if a.name == "base.apk"),
                    max(apks, key=lambda a: a.stat().st_size))
        return base, apks
    return path, [path]


def decompile(apk: Path, work: Path) -> Decompiled:
    digest = sha256_file(apk)
    out = work / digest[:16]
    apktool_dir, jadx_dir = out / "apktool", out / "jadx"
    if not (apktool_dir / ".done").exists():
        r = run([require("apktool"), "d", "-f", "-s", "-o", str(apktool_dir), str(apk)], timeout=600)
        if not (apktool_dir / "AndroidManifest.xml").exists():
            raise DecompileError(f"apktool failed: {(r.err or r.out)[-2000:]}")
        (apktool_dir / ".done").touch()
    if not (jadx_dir / ".done").exists():
        try:
            # jadx exits non-zero when some classes fail; partial output is still usable.
            run([require("jadx"), "--no-res", "--show-bad-code", "-d", str(jadx_dir), str(apk)],
                timeout=1800)
            jadx_dir.mkdir(parents=True, exist_ok=True)
            (jadx_dir / ".done").touch()
        except ProcTimeout:
            pass  # keep whatever was written; missing classes become "code unavailable"
    sources = jadx_dir / "sources"
    return Decompiled(digest, apktool_dir, sources if sources.is_dir() else None,
                      apktool_dir / "AndroidManifest.xml", apktool_dir / "apktool.yml")
