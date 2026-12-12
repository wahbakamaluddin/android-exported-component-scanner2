from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from aecs.report.models import Component, ComponentType, IntentFilter, PathPermission

A = "{http://schemas.android.com/apk/res/android}"
TAGS = {
    "activity": ComponentType.ACTIVITY,
    "activity-alias": ComponentType.ACTIVITY,
    "service": ComponentType.SERVICE,
    "receiver": ComponentType.RECEIVER,
    "provider": ComponentType.PROVIDER,
}
LAUNCHER_CATEGORIES = {"android.intent.category.LAUNCHER",
                       "android.intent.category.LEANBACK_LAUNCHER"}


@dataclass
class Manifest:
    package: str
    target_sdk: int
    components: list[Component]
    declared_permissions: dict[str, str]


def read_target_sdk(apktool_yml: Path) -> int:
    text = apktool_yml.read_text(errors="replace") if apktool_yml.exists() else ""
    for key in ("targetSdkVersion", "minSdkVersion"):
        m = re.search(rf"{key}:\s*'?(\d+)", text)
        if m:
            return int(m.group(1))
    return 1


def _bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() == "true"


def _qualify(name: str, package: str) -> str:
    if name.startswith("."):
        return package + name
    if "." not in name:
        return f"{package}.{name}"
    return name


def _filter(el: ET.Element) -> IntentFilter:
    return IntentFilter(
        actions=[a.get(A + "name") for a in el.findall("action") if a.get(A + "name")],
        categories=[c.get(A + "name") for c in el.findall("category") if c.get(A + "name")],
        schemes=[d.get(A + "scheme") for d in el.findall("data") if d.get(A + "scheme")],
    )


def _path_permission(el: ET.Element) -> PathPermission:
    return PathPermission(
        path=el.get(A + "path"),
        path_prefix=el.get(A + "pathPrefix"),
        path_pattern=el.get(A + "pathPattern"),
        permission=el.get(A + "permission"),
        read_permission=el.get(A + "readPermission"),
        write_permission=el.get(A + "writePermission"),
    )


def parse_manifest(manifest_path: Path, target_sdk: int) -> Manifest:
    root = ET.parse(manifest_path).getroot()
    package = root.get("package", "")
    declared = {p.get(A + "name"): p.get(A + "protectionLevel", "normal")
                for p in root.findall("permission") if p.get(A + "name")}
    app = root.find("application")
    components: list[Component] = []
    if app is not None:
        app_perm = app.get(A + "permission")
        for el in app:
            ctype = TAGS.get(el.tag)
            if ctype is None or not el.get(A + "name"):
                continue
            name = _qualify(el.get(A + "name"), package)
            if el.tag == "activity-alias" and el.get(A + "targetActivity"):
                cls = _qualify(el.get(A + "targetActivity"), package)
            else:
                cls = name
            filters = [_filter(f) for f in el.findall("intent-filter")]
            default_exported = target_sdk <= 16 if ctype is ComponentType.PROVIDER else bool(filters)
            components.append(Component(
                type=ctype,
                name=name,
                cls=cls,
                package=package,
                exported=_bool(el.get(A + "exported"), default_exported),
                enabled=_bool(el.get(A + "enabled"), True),
                permission=el.get(A + "permission") or app_perm,
                read_permission=el.get(A + "readPermission"),
                write_permission=el.get(A + "writePermission"),
                authorities=[a for a in (el.get(A + "authorities") or "").split(";") if a],
                grant_uri_permissions=_bool(el.get(A + "grantUriPermissions"), False),
                path_permissions=[_path_permission(p) for p in el.findall("path-permission")],
                intent_filters=filters,
                is_launcher=ctype is ComponentType.ACTIVITY and any(
                    "android.intent.action.MAIN" in f.actions and LAUNCHER_CATEGORIES & set(f.categories)
                    for f in filters),
            ))
    return Manifest(package, target_sdk, components, declared)
