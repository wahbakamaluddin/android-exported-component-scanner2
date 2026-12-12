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
