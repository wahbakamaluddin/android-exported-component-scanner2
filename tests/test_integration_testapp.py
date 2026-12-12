import json
import subprocess
from pathlib import Path

import pytest

from aecs.runner import ScanConfig, scan
from aecs.tools import find_tool

pytestmark = pytest.mark.device
TESTAPP = Path(__file__).resolve().parent.parent / "testapp"
APK = TESTAPP / "app/build/outputs/apk/debug/app-debug.apk"

EXPECTED = {
    ("HiddenActivity", "direct-launch"): "candidate",
    ("ProtectedActivity", "direct-launch"): "requires-privileged",
    ("EchoActivity", "extra-input-reflected"): "confirmed",
    ("WebActivity", "webview-url-injection"): "confirmed",
    ("RedirectActivity", "intent-redirection"): "candidate",
    ("NotesProvider", "provider-read"): "confirmed",
    ("NotesProvider", "provider-sqli"): "confirmed",
    ("NotesProvider", "provider-write"): "confirmed",
    ("SecureProvider", "provider-read"): "requires-privileged",
    ("FilesProvider", "provider-path-traversal"): "confirmed",
    ("WriteReceiver", "receiver-state-change"): "confirmed",
    ("NoopReceiver", "receiver-state-change"): "candidate",
    ("ProtectedReceiver", "receiver-state-change"): "requires-privileged",
    ("SyncService", "service-start"): "confirmed",
    ("BoundService", "service-bind"): "candidate",
}


def test_scan_testapp(tmp_path):
    if find_tool("adb") is None:
        pytest.skip("adb not installed")
    subprocess.run(["./gradlew", "-q", "assembleDebug"], cwd=TESTAPP, check=True)
    run_dir = scan(ScanConfig(apk=APK, out=tmp_path / "out", work=tmp_path / "work", allow_writes=True))
    findings = json.loads((run_dir / "findings.json").read_text())["findings"]
    got = {(f["component"].rsplit(".", 1)[-1], f["check"]): f for f in findings}
    mismatches = {k: (want, got.get(k, {}).get("status")) for k, want in EXPECTED.items()
                  if got.get(k, {}).get("status") != want}
    assert not mismatches, mismatches
    expected_confirmed = {k for k, v in EXPECTED.items() if v == "confirmed"}
    extra_ok = {("WebActivity", "extra-input-reflected")}
    confirmed = {k for k, f in got.items() if f["status"] == "confirmed"}
    assert confirmed - extra_ok == expected_confirmed, (confirmed - extra_ok) ^ expected_confirmed
    assert any("reachable" in n for n in got[("HiddenActivity", "direct-launch")]["notes"])
