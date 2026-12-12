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
