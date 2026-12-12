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
