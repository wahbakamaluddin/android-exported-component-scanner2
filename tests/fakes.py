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


def make_ctx(fake, tmp_path: Path, finding_id: str = "001", package: str = "com.t",
             noisy: set[str] | None = None, **opts):
    from aecs.device.evidence import EvidenceCollector
    from aecs.plugins.base import ExploitContext, Options

    return ExploitContext(
        finding_id=finding_id, executor=fake,
        evidence=EvidenceCollector(fake, package, sleep=lambda s: None),
        package=package, run_dir=tmp_path, options=Options(**opts),
        noisy=noisy or set(), sleep=lambda s: None)
