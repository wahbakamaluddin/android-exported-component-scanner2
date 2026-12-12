from __future__ import annotations

import re
from pathlib import Path

EXTRA_RE = re.compile(
    r'\bget(String|Int|Boolean|Long|Float|Double|Parcelable|Serializable|Bundle'
    r'|StringArray|StringArrayList)Extra\(\s*"([^"]+)"')
ADDURI_RE = re.compile(r'\.addURI\(\s*([^,]+?)\s*,\s*"([^"]*)"')
CONTENT_URI_RE = re.compile(r'"content://([^/"]+)/([^"]*)"')
STUB_RE = re.compile(r'\b(\w+)\.Stub\b')
SINKS: dict[str, re.Pattern] = {
    "webview_load": re.compile(r'\.(loadUrl|loadData|loadDataWithBaseURL)\('),
    "raw_query": re.compile(r'\.(rawQuery|execSQL)\('),
    "query_builder": re.compile(r'\bSQLiteQueryBuilder\b'),
    "strict_builder": re.compile(r'\.setStrict\(\s*true\s*\)'),
    "open_file": re.compile(r'\bParcelFileDescriptor\s+open(Asset)?File\('),
    "uri_path": re.compile(r'\.(getLastPathSegment|getPath|getPathSegments)\(\)'),
    "new_file": re.compile(r'\bnew File\('),
    "intent_from_extra": re.compile(
        r'\(Intent\)\s*[\w.()]*getParcelableExtra\(|getParcelableExtra\([^)]*Intent\.class'),
    "starts_intent": re.compile(
        r'\b(startActivity|startActivityForResult|sendBroadcast|setResult|startService)\('),
    "get_data": re.compile(r'\bgetData\(\)|\bgetDataString\(\)'),
    "on_start_command": re.compile(r'\bonStartCommand\(|\bonHandleIntent\('),
    "on_bind": re.compile(r'\bIBinder\s+onBind\('),
    "on_bind_null": re.compile(r'IBinder\s+onBind\([^)]*\)\s*\{\s*return\s+null;\s*\}'),
}


def _concrete(path: str) -> str:
    segments = path.strip("/").split("/")
    return "/".join("1" if s == "#" else "aecs" if s == "*" else s for s in segments)


class CodeIndex:
    def __init__(self, sources_dir: Path | None):
        self.root = sources_dir
        self._sources: dict[str, str | None] = {}
        self._all: list[tuple[Path, str]] | None = None

    def _file(self, cls: str) -> Path:
        outer = cls.split("$")[0]
        return self.root / (outer.replace(".", "/") + ".java")

    def has_class(self, cls: str) -> bool:
        return self.root is not None and self._file(cls).is_file()

    def source(self, cls: str) -> str | None:
        if cls not in self._sources:
            self._sources[cls] = (self._file(cls).read_text(errors="replace")
                                  if self.has_class(cls) else None)
        return self._sources[cls]

    def extras(self, cls: str) -> dict[str, str]:
        src = self.source(cls) or ""
        return {key: typ for typ, key in EXTRA_RE.findall(src)}

    def sinks(self, cls: str) -> set[str]:
        src = self.source(cls) or ""
        return {name for name, rx in SINKS.items() if rx.search(src)}

    def stub_names(self, cls: str) -> list[str]:
        return sorted(set(STUB_RE.findall(self.source(cls) or "")))

    def _all_sources(self) -> list[tuple[Path, str]]:
        if self._all is None:
            self._all = [] if self.root is None else [
                (p, p.read_text(errors="replace")) for p in sorted(self.root.rglob("*.java"))]
        return self._all

    def provider_paths(self, cls: str, authorities: list[str]) -> list[str]:
        if self.root is None:
            return []
        own = self._file(cls)
        found: set[str] = set()
        for path, text in self._all_sources():
            for auth_expr, uri_path in ADDURI_RE.findall(text):
                if auth_expr.startswith('"'):
                    if auth_expr.strip('"') in authorities:
                        found.add(uri_path)
                elif path == own:
                    found.add(uri_path)
            for auth, uri_path in CONTENT_URI_RE.findall(text):
                if auth in authorities:
                    found.add(uri_path)
        return sorted({_concrete(p) for p in found} - {""})
