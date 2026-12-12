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
