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
BASE = f"{MD5}  /data/data/com.t/files/base"
CHANGED = [BASE, BASE, BASE + f"\n{MD5}  /data/data/com.t/shared_prefs/state.xml"]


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


def test_receiver_probe_echoed_by_system_log_is_not_confirmed(tmp_path, monkeypatch):
    monkeypatch.setattr(rmod, "probe_id", lambda: "abc")
    fake = FakeExecutor({"logcat -d": "I ActivityManager: Broadcasting Intent { --es value PROBE_abc_0 }"})
    cand = Candidate(_rcv(), "receiver-state-change", NO_PERM,
                     params={"actions": [], "extras": {"value": "String"}})
    f = ReceiverPlugin().exploit(cand, make_ctx(fake, tmp_path))
    assert f.status is Status.CANDIDATE


def test_receiver_notes_unsupported_extras(tmp_path):
    cand = Candidate(_rcv(), "receiver-state-change", NO_PERM,
                     params={"actions": [], "extras": {"blob": "Parcelable"}})
    f = ReceiverPlugin().exploit(cand, make_ctx(FakeExecutor(), tmp_path))
    assert "cannot set via am: blob (Parcelable)" in f.notes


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


class _FailingFind(FakeExecutor):
    def __init__(self, ok_calls):
        super().__init__({"root: find": f"{MD5}  /data/data/com.t/files/base"})
        self.ok_calls, self.n = ok_calls, 0

    def root_shell(self, args, timeout=60):
        self.n += 1
        if self.n > self.ok_calls:
            r = super().root_shell(args, timeout)
            return type(r)(r.cmd, 1, "", "su: failed")
        return super().root_shell(args, timeout)


def _noop_cand():
    return Candidate(_rcv(), "receiver-state-change", NO_PERM, params={"actions": [], "extras": {}})


def test_failed_after_snapshot_is_error_not_confirmed(tmp_path):
    f = ReceiverPlugin().exploit(_noop_cand(), make_ctx(_FailingFind(2), tmp_path))
    assert f.status is Status.ERROR


def test_failed_before_snapshot_is_error_not_confirmed(tmp_path):
    f = ReceiverPlugin().exploit(_noop_cand(), make_ctx(_FailingFind(0), tmp_path))
    assert f.status is Status.ERROR


def test_empty_after_snapshot_is_error(tmp_path):
    fake = FakeExecutor({"root: find": [BASE, BASE, ""]})
    f = ReceiverPlugin().exploit(_noop_cand(), make_ctx(fake, tmp_path))
    assert f.status is Status.ERROR and any("empty" in n for n in f.notes)


def test_file_changing_between_two_pre_send_snapshots_is_ignored(tmp_path):
    fake = FakeExecutor({"root: find": [
        f"{MD5}  /data/data/com.t/files/base\n{MD5}  /data/data/com.t/files/late",
        f"{MD5}  /data/data/com.t/files/base\n{MD5[::-1]}  /data/data/com.t/files/late",
        f"{MD5}  /data/data/com.t/files/base\n{MD5}  /data/data/com.t/files/late"]})
    f = ReceiverPlugin().exploit(_noop_cand(), make_ctx(fake, tmp_path))
    assert f.status is Status.CANDIDATE


def test_webview_and_sqlite_sidecars_never_confirm(tmp_path):
    base = f"{MD5}  /data/data/com.t/files/base"
    noise = "\n".join(f"{MD5}  /data/data/com.t/{p}" for p in (
        "app_webview/Default/Cookies", "files/db-wal", "databases/x-shm", "databases/x-journal",
        "shared_prefs/WebViewChromiumPrefs.xml"))
    fake = FakeExecutor({"root: find": [base, base, base + "\n" + noise]})
    f = ReceiverPlugin().exploit(_noop_cand(), make_ctx(fake, tmp_path))
    assert f.status is Status.CANDIDATE
