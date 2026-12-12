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


def test_bad_hex_protection_level_is_privileged():
    assert level_from_protection("0xZZ") is PermLevel.PRIVILEGED


def test_odd_path_pattern_matches_conservatively():
    from aecs.report.models import Component, ComponentType, PathPermission, PermInfo
    weak = PermInfo("w", PermLevel.NORMAL)
    pp = PathPermission(path_pattern="*foo", read=weak, write=weak)
    c = Component(type=ComponentType.PROVIDER, name="P", cls="P", package="p", exported=True,
                  read_perm=PermInfo("s", PermLevel.PRIVILEGED), path_permissions=[pp])
    assert for_path(c, "anything", "read") == weak
