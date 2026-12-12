from __future__ import annotations

import json
import re
from functools import cache
from importlib import resources

from aecs.report.models import NO_PERM, Component, PathPermission, PermInfo, PermLevel

_PRIVILEGED_NAMES = {"signature", "signatureorsystem", "internal", "privileged", "system"}
_HEX_BASE = {0: PermLevel.NORMAL, 1: PermLevel.DANGEROUS, 2: PermLevel.PRIVILEGED,
             3: PermLevel.PRIVILEGED, 4: PermLevel.PRIVILEGED}
_FRAMEWORK_PREFIXES = ("android.permission.", "android.", "com.android.")
_RANK = {PermLevel.NONE: 0, PermLevel.NORMAL: 1, PermLevel.UNDEFINED: 2,
         PermLevel.DANGEROUS: 3, PermLevel.PRIVILEGED: 4}


@cache
def _framework() -> dict[str, str]:
    text = resources.files("aecs.static").joinpath("framework_permissions.json").read_text()
    return json.loads(text)


def level_from_protection(pl: str) -> PermLevel:
    pl = (pl or "").strip()
    if pl.lower().startswith("0x"):
        try:
            return _HEX_BASE.get(int(pl, 16) & 0xF, PermLevel.NORMAL)
        except ValueError:
            return PermLevel.PRIVILEGED
    parts = {p.strip().lower() for p in re.split(r"[|,]", pl) if p.strip()}
    if parts & _PRIVILEGED_NAMES:
        return PermLevel.PRIVILEGED
    if "dangerous" in parts:
        return PermLevel.DANGEROUS
    return PermLevel.NORMAL


def resolve(name: str | None, declared: dict[str, str]) -> PermInfo:
    if not name:
        return NO_PERM
    if name in declared:
        return PermInfo(name, level_from_protection(declared[name]))
    framework = _framework()
    if name in framework:
        return PermInfo(name, level_from_protection(framework[name]))
    if name.startswith(_FRAMEWORK_PREFIXES):
        return PermInfo(name, PermLevel.PRIVILEGED, assumed=True)
    return PermInfo(name, PermLevel.UNDEFINED)


def annotate(components: list[Component], declared: dict[str, str]) -> None:
    for c in components:
        c.perm = resolve(c.permission, declared)
        c.read_perm = resolve(c.read_permission or c.permission, declared)
        c.write_perm = resolve(c.write_permission or c.permission, declared)
        for pp in c.path_permissions:
            pp.read = resolve(pp.read_permission or pp.permission, declared)
            pp.write = resolve(pp.write_permission or pp.permission, declared)


def _pattern_to_regex(pattern: str) -> str:
    out, i = [], 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        out.append(ch if ch in ".*" else re.escape(ch))
        i += 1
    return "".join(out)


def _matches(pp: PathPermission, path: str) -> bool:
    if pp.path is not None:
        return path == pp.path
    if pp.path_prefix is not None:
        return path.startswith(pp.path_prefix)
    if pp.path_pattern is not None:
        try:
            return re.fullmatch(_pattern_to_regex(pp.path_pattern), path) is not None
        except re.error:
            return True
    return False


def for_path(comp: Component, path: str, mode: str) -> PermInfo:
    """Permission an unprivileged caller must hold to `mode` ('read'/'write') this provider path.

    Android grants access if the caller holds the provider permission OR a matching
    path-permission; a matching path-permission also removes default access when the
    provider itself has none. So the effective requirement is the weakest of them.
    """
    full = "/" + path.lstrip("/")
    base = comp.read_perm if mode == "read" else comp.write_perm
    matched = [pp.read if mode == "read" else pp.write
               for pp in comp.path_permissions if _matches(pp, full)]
    matched = [m for m in matched if m.level is not PermLevel.NONE]
    if not matched:
        return base
    options = matched + ([base] if base.level is not PermLevel.NONE else [])
    return min(options, key=lambda info: _RANK[info.level])
