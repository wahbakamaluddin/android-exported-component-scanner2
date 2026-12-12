from aecs.plugins import activity as mod
from aecs.plugins.activity import ActivityPlugin
from aecs.plugins.base import SHELL_UID, gate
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


def test_gate_dangerous_permission_is_candidate_not_attempted():
    perm = PermInfo("android.permission.READ_CONTACTS", PermLevel.DANGEROUS)
    status, notes = gate(comp(perm=perm), perm)
    assert status is Status.CANDIDATE
    assert any("dangerous" in n for n in notes)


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


def test_webview_canary_only_in_system_start_line_is_not_confirmed(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "probe_id", lambda: "abc")
    fake = FakeExecutor({"logcat -d": "12-12 10:00:00.000  1000  1100 I ActivityTaskManager: "
                                      "START u0 {dat=https://example.com/aecs-abc cmp=com.t/.A}"})
    cand = Candidate(comp(), "webview-url-injection", NO_PERM, params={"extras": {"url": "String"}})
    f = ActivityPlugin().exploit(cand, make_ctx(fake, tmp_path))
    assert f.status is Status.CANDIDATE
