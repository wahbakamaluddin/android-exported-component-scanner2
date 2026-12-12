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
    saved = (tmp_path / f.evidence[0]).read_text()
    assert "android_metadata" in saved and "notes" not in saved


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


def _write_fake(find, recheck):
    fake = FakeExecutor({"content query --uri content://com.t.a": "Row: 0 _id=1, title=a"})
    fake.on("deliver: content query --uri content://com.t.a --where", find, recheck)
    return fake


def test_write_marker_inserted_found_and_deleted(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "probe_id", lambda: "abc")
    fake = _write_fake("Row: 0 _id=9, title=aecs-abc", "No result found.")
    f = ProviderPlugin().exploit(_cand("provider-write"), make_ctx(fake, tmp_path, allow_writes=True))
    assert f.status is Status.CONFIRMED
    assert any("inserted and removed" in n for n in f.notes)
    sent = fake.delivered()
    assert any("--bind title:s:aecs-abc" in s for s in sent)
    assert sent[-2].startswith("content delete --uri content://com.t.a --where")
    assert sent[-1].startswith("content query")


def test_write_no_returned_uri_and_no_marker_row_means_no_delete(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "probe_id", lambda: "abc")
    fake = _write_fake("No result found.", "No result found.")
    f = ProviderPlugin().exploit(_cand("provider-write"), make_ctx(fake, tmp_path, allow_writes=True))
    assert f.status is Status.CANDIDATE
    assert not any(s.startswith("content delete") for s in fake.delivered())


def test_write_ignoring_selection_without_marker_is_not_confirmed(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "probe_id", lambda: "abc")
    fake = _write_fake("Row: 0 _id=1, title=a", "Row: 0 _id=1, title=a")
    f = ProviderPlugin().exploit(_cand("provider-write"), make_ctx(fake, tmp_path, allow_writes=True))
    assert f.status is Status.CANDIDATE
    assert not any(s.startswith("content delete") for s in fake.delivered())


def test_write_delete_runs_when_insert_returned_uri_but_find_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "probe_id", lambda: "abc")
    fake = _write_fake("No result found.", "No result found.")
    fake.on("content insert", "Result: content://com.t.a/items/9")
    f = ProviderPlugin().exploit(_cand("provider-write"), make_ctx(fake, tmp_path, allow_writes=True))
    assert f.status is Status.CANDIDATE
    assert any(s.startswith("content delete") for s in fake.delivered())


def test_write_delete_runs_when_find_raises(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "probe_id", lambda: "abc")
    fake = _write_fake("", "")
    ctx = make_ctx(fake, tmp_path, allow_writes=True)
    real = ctx.deliver

    def deliver(args):
        if args[:2] == ["content", "query"] and "--where" in args:
            raise RuntimeError("adb died")
        return real(args)

    ctx.deliver = deliver
    try:
        ProviderPlugin().exploit(_cand("provider-write"), ctx)
    except RuntimeError:
        pass
    assert any(s.startswith("content delete") for s in fake.delivered())


def test_write_remaining_marker_gets_manual_delete_note(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "probe_id", lambda: "abc")
    row = "Row: 0 _id=9, title=aecs-abc"
    fake = _write_fake(row, row)
    f = ProviderPlugin().exploit(_cand("provider-write"), make_ctx(fake, tmp_path, allow_writes=True))
    assert f.status is Status.CONFIRMED
    assert any("marker row may remain: delete it manually with: adb shell" in n for n in f.notes)
    assert not any("inserted and removed" in n for n in f.notes)


def test_sqli_boolean_false_query_error_is_not_confirmed(tmp_path):
    fake = FakeExecutor({"> 0": "Row: 0 _id=1", "< 0": "java.lang.IllegalArgumentException: bad"})
    f = ProviderPlugin().exploit(_cand("provider-sqli"), make_ctx(fake, tmp_path))
    assert f.status is Status.CANDIDATE


def test_sqli_boolean_false_query_empty_output_is_not_confirmed(tmp_path):
    fake = FakeExecutor({"> 0": "Row: 0 _id=1", "< 0": ""})
    f = ProviderPlugin().exploit(_cand("provider-sqli"), make_ctx(fake, tmp_path))
    assert f.status is Status.CANDIDATE


def test_sqli_boolean_denied_false_query_is_not_confirmed(tmp_path):
    fake = FakeExecutor({"> 0": "Row: 0 _id=1", "< 0": "No result found.\nSecurityException: Permission Denial"})
    f = ProviderPlugin().exploit(_cand("provider-sqli"), make_ctx(fake, tmp_path))
    assert f.status is Status.CANDIDATE


def test_sqli_boolean_saves_counts_and_shapes(tmp_path):
    fake = FakeExecutor({"> 0": "Row: 0 _id=1, title=secret", "< 0": "No result found."})
    f = ProviderPlugin().exploit(_cand("provider-sqli"), make_ctx(fake, tmp_path))
    saved = json.loads((tmp_path / f.evidence[0]).read_text())
    assert f.evidence[0].endswith("sqli-boolean.json")
    assert saved["true_query"]["row_count"] == 1 and saved["false_query"]["row_count"] == 0
    assert "secret" not in json.dumps(saved)
