from aecs.report.models import ComponentType
from aecs.static.manifest import parse_manifest, read_target_sdk

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.t">
  <permission android:name="com.t.INTERNAL" android:protectionLevel="signature"/>
  <application android:label="t">
    <activity android:name=".Main" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <activity android:name="com.t.Hidden" android:exported="true"/>
    <activity android:name=".Implicit">
      <intent-filter><action android:name="com.t.OPEN"/></intent-filter>
    </activity>
    <activity android:name=".Internal"/>
    <activity-alias android:name=".Alias" android:targetActivity=".Hidden" android:exported="true"/>
    <provider android:name=".Prov" android:authorities="com.t.a;com.t.b"
              android:readPermission="com.t.INTERNAL" android:grantUriPermissions="true">
      <path-permission android:pathPrefix="/public" android:readPermission="com.t.PUBLIC"/>
    </provider>
    <receiver android:name=".Rcv" android:exported="true" android:permission="com.t.INTERNAL"/>
    <service android:name=".Svc" android:exported="true" android:enabled="false"/>
  </application>
</manifest>
"""


def _parse(tmp_path, text=MANIFEST, target=33):
    p = tmp_path / "AndroidManifest.xml"
    p.write_text(text)
    m = parse_manifest(p, target)
    return m, {c.name: c for c in m.components}


def test_components_and_export_rules(tmp_path):
    m, by = _parse(tmp_path)
    assert m.package == "com.t"
    assert m.declared_permissions == {"com.t.INTERNAL": "signature"}
    assert by["com.t.Main"].is_launcher
    assert by["com.t.Hidden"].exported and not by["com.t.Hidden"].is_launcher
    assert by["com.t.Implicit"].exported            # intent-filter, no attribute
    assert not by["com.t.Internal"].exported
    assert by["com.t.Alias"].cls == "com.t.Hidden"
    assert by["com.t.Alias"].type is ComponentType.ACTIVITY
    assert by["com.t.Rcv"].permission == "com.t.INTERNAL"
    assert not by["com.t.Svc"].enabled


def test_provider_fields_and_default_export(tmp_path):
    _, by = _parse(tmp_path, target=33)
    prov = by["com.t.Prov"]
    assert not prov.exported
    assert prov.authorities == ["com.t.a", "com.t.b"]
    assert prov.read_permission == "com.t.INTERNAL"
    assert prov.grant_uri_permissions
    assert prov.path_permissions[0].path_prefix == "/public"
    assert prov.path_permissions[0].read_permission == "com.t.PUBLIC"
    _, by16 = _parse(tmp_path, target=16)
    assert by16["com.t.Prov"].exported


def test_application_permission_is_inherited(tmp_path):
    text = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.t">
      <application android:permission="com.t.APP">
        <activity android:name=".A" android:exported="true"/>
        <activity android:name=".B" android:exported="true" android:permission="com.t.OWN"/>
      </application></manifest>"""
    _, by = _parse(tmp_path, text)
    assert by["com.t.A"].permission == "com.t.APP"
    assert by["com.t.B"].permission == "com.t.OWN"


def test_read_target_sdk(tmp_path):
    y = tmp_path / "apktool.yml"
    y.write_text("sdkInfo:\n  minSdkVersion: '21'\n  targetSdkVersion: '33'\n")
    assert read_target_sdk(y) == 33
    y.write_text("sdkInfo:\n  minSdkVersion: 21\n")
    assert read_target_sdk(y) == 21
    y.write_text("")
    assert read_target_sdk(y) == 1
