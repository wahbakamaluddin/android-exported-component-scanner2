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
