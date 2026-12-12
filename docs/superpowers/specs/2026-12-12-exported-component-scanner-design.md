# Exported Component Scanner (aecs) — Design

Date: 2026-12-12
Status: approved in brainstorming, pending spec review

## Goal

A CLI that takes an Android APK, finds its exported components, flags the ones
that look vulnerable, and tries to exploit them on an Android emulator. It
produces evidence and replayable adb commands for every finding.

Primary use: bug bounty testing of apps the user is authorized to test.
The output is lab notes for writing a report; it is not the report itself.

## Decisions

| Decision | Choice | Consequence |
|---|---|---|
| Scope of "exploit" | Static analysis + run on device | Needs a device layer and evidence capture |
| Component types in v1 | Activities, content providers, broadcast receivers, services | One plugin per type |
| Device | Android emulator (AVD), Google APIs image (rootable) | Snapshot reset between runs; root used only for evidence (state diffs, file pulls) via `su 0`; adbd stays uid 2000 |
| Intent delivery | adb shell only (`am`, `content`, `cmd`) | See "Known limitations of adb-only delivery" |
| Language / tooling | Python 3.12, uv, typer CLI; apktool + jadx for decompilation | No Gradle in the scan path |

## Known limitations of adb-only delivery

1. **Shell UID privilege.** adb shell runs as uid 2000 (`shell`), which holds
   permissions a third-party app does not. Mitigation:
   - Before exploitation, resolve each component's effective permission and its
     `protectionLevel`. A component guarded by a `signature` or
     `signatureOrSystem` permission gets `requires-privileged` and is never
     reported as `confirmed`, even if the adb command succeeds.
   - Every `confirmed` finding carries `delivered_as: "shell (uid 2000)"`. The
     hunter must re-verify from an unprivileged app before submitting.
   - adbd must not run as root: commands sent as uid 0 skip permission checks
     and would make every component look exploitable. Root is used only
     through `su 0`, and only to read evidence.
2. **No nested Intents or Parcelables.** `am` cannot build them. Intent
   redirection is detection-only (`candidate`) in v1.
3. **No binding to third-party services.** Bound-only services
   (AIDL/Messenger) are detection-only (`candidate`). Started services are
   exploited with `am start-service` / `am start-foreground-service`.

All command delivery goes through one `Executor` interface (see Architecture),
so a zero-permission helper APK executor can be added later without changing
plugins. Building that executor is out of scope for v1.

## Architecture

```
aecs/
  cli.py              aecs scan <apk|apk-dir> [--device SERIAL] [--no-exploit]
                           [--allow-writes] [--canary-url URL] [--out DIR]
                           [--i-own-this-device]
                      aecs doctor
  static/
    decompile.py      apktool d + jadx -d; output cached by APK sha256
    manifest.py       AndroidManifest.xml -> Component models
    permissions.py    effective permission + protectionLevel resolution
    code.py           CodeIndex over jadx sources: extras read, sinks reached,
                      UriMatcher paths, string constants
  plugins/
    base.py           Plugin protocol: detect(component, code) -> [Candidate]
                                        exploit(candidate, ctx) -> Finding
    activity.py
    provider.py
    receiver.py
    service.py
  device/
    executor.py       Executor protocol; AdbExecutor
    emulator.py       boot AVD, snapshot load, install (incl. install-multiple),
                      launch, uninstall, emulator check (ro.kernel.qemu)
    evidence.py       logcat slices (cleared before each check), screencap, uiautomator dump,
                      dumpsys activity activities, app data-dir snapshots and diffs
  report/
    models.py         Component, Candidate, Finding, Evidence
    writers.py        findings.json, findings.md
  runner.py           orchestrates the pipeline
  proc.py             run(): the single subprocess wrapper
```

### Unit boundaries

- Plugins never call subprocess. They receive `Component`, `CodeIndex`, and an
  `ExploitContext` that holds an `Executor`, an `EvidenceCollector`, and options.
  This lets them be tested with `FakeExecutor`.
- `proc.run()` is the only place a subprocess is spawned. It applies a timeout
  and appends command, exit code, stdout/stderr (truncated) to `run.log`.
- `static/` has no device dependency. `--no-exploit` runs it alone.

### Data flow

1. Decompile (or load from cache) → `manifest.py` builds `Component`s →
   `permissions.py` attaches effective permission and protection level →
   `code.py` builds the `CodeIndex`.
2. Each plugin's `detect()` produces `Candidate`s.
3. Unless `--no-exploit`: verify the device is an emulator (or
   `--i-own-this-device`), load the clean snapshot, check that adb shell runs as uid 2000 and `su 0` works, install
   the APK, launch it once to initialize its data dir.
4. For each candidate, the plugin's `exploit()` runs with evidence capture.
   Pacing: at least 1 s between commands.
5. Uninstall, reload the clean snapshot, write the report.

## Static analysis rules

**Exported resolution**
- An explicit `android:exported` wins.
- If it is absent: activities, services and receivers count as exported when
  they have an `<intent-filter>`. This applies only to targetSdk < 31, because
  from API 31 the build fails without the attribute.
- Providers count as exported by default when targetSdk ≤ 16.
- Disabled components (`android:enabled="false"`) are reported but not exploited.

**Effective permission**
- The component's `android:permission` applies. If it is absent, the
  `<application android:permission>` applies.
- Providers also use `readPermission`, `writePermission` and each
  `<path-permission>`.
- `protectionLevel` is resolved from the APK's own `<permission>` declarations
  first, then from a bundled table of framework permissions.
- A permission declared nowhere (undefined custom permission) is flagged
  `candidate` with the note "permission not defined; another app may be
  able to define it". It is not marked exploitable.

**Code index** (grep-level, over jadx Java output)
- Extras read per class: `get{String,Int,Boolean,Long,Parcelable,Serializable}Extra("k")`
  and `getQueryParameter("k")`.
- Sinks per class: `loadUrl`, `loadData*`, `rawQuery`, `execSQL`,
  `SQLiteQueryBuilder` without `setStrict(true)`, `openFile`/`openAssetFile`
  overrides, `startActivity`/`setResult`/`sendBroadcast` called with an Intent
  obtained from an extra.
- Provider paths: arguments of `UriMatcher.addURI(authority, path, code)`.
- If a component's class failed to decompile, code-based checks on it become
  `candidate` with the note "code unavailable". They are not skipped.

## Plugin checks

A `confirmed` status requires the observable effect listed. A command running
without error is never enough.

### Activities

| Check | Detect | Exploit | Confirmed when |
|---|---|---|---|
| Direct launch | Exported, no effective permission, not the launcher activity | `am start -W -n pkg/cls` | `dumpsys activity activities` reports it as the resumed activity. Screenshot attached. The status stays `candidate` (note: "reachable; sensitivity needs human judgment") because the tool cannot judge whether a screen is sensitive. |
| Extras-driven behavior | Extras read in class | Relaunch with each extra set to `PROBE_<uuid>` (type matched) | Probe appears in pid-filtered logcat or in `uiautomator dump` |
| WebView URL injection | Extra or `getData()` in a class that calls `loadUrl`/`loadData*` | `am start` with the URL extra or `-d` set to `--canary-url` (default `https://example.com/aecs-<uuid>`) | Canary URL appears in WebView/chromium logcat lines, or in the uiautomator dump. With a hunter-owned canary host, the hunter checks the host's hit log; the tool records the URL to look for. |
| Intent redirection | Intent from extra reaches `startActivity`/`setResult`/`sendBroadcast` | none | Always `candidate` (adb limitation) |

### Content providers

| Check | Detect | Exploit | Confirmed when |
|---|---|---|---|
| Unprotected read | Exported, read not protected by a non-normal permission | `content query --uri content://<auth>/<path>` for each mined path plus root | Rows returned. Evidence keeps column names, row count, and at most 3 rows with values redacted to type/length |
| SQL injection | `selection`/`sortOrder`/projection reaches `rawQuery` or a non-strict `SQLiteQueryBuilder` | `--projection "name FROM sqlite_master--"`; boolean pair `--where "(SELECT count(*) FROM sqlite_master) > 0"` / `< 0` | Known `sqlite_master` table names returned (`android_metadata`, `sqlite_sequence`, `room_master_table`), or the true condition returns rows while the false one returns none. SQL errors alone → `candidate` |
| Path traversal | `openFile`/`openAssetFile` builds a `File` from `getPath()`/`getLastPathSegment()` | `content read --uri content://<auth>/..%2F..%2Fshared_prefs/<file>`, with a file name taken from the app's data-dir listing | Returned bytes match the same file pulled as root |
| Unprotected write | Exported, write not protected | Only with `--allow-writes`: insert one row with marker `aecs-<uuid>` into a string column, query it, delete it | Marker returned by the follow-up query |

### Broadcast receivers

| Check | Detect | Exploit | Confirmed when |
|---|---|---|---|
| Unprotected receiver | Exported, no effective permission | `am broadcast -n pkg/cls -a <each filter action>` with mined extras set to probe values | App data-dir diff (shared_prefs, databases, files) before vs after, or probe in logcat. Delivery alone → `candidate` |

### Services

| Check | Detect | Exploit | Confirmed when |
|---|---|---|---|
| Started service | Exported, no effective permission, has `onStartCommand`/`onHandleIntent` | `am start-service` (falls back to `start-foreground-service`) with mined extras | Same as receivers: data-dir diff or probe in logcat |
| Bound-only service | `onBind` returns non-null and there is no start path | none | `candidate`, with the binder/AIDL class name (adb limitation) |

## Finding statuses

| Status | Meaning |
|---|---|
| `confirmed` | Exploited on device with the evidence the check requires |
| `candidate` | Static signal only, or an adb limitation, or human judgment needed |
| `blocked` | Exploit attempted; the system denied it (SecurityException / Permission Denial) |
| `requires-privileged` | Protected by a signature/system permission; not attempted as an exploit |
| `crash` | The target crashed (FATAL EXCEPTION for its pid). Logged with the stack trace; not counted as confirmed impact |
| `error` | The check itself failed (timeout, tool error). Reason recorded |

## Safety guards

- Exploitation refuses to run unless `getprop ro.kernel.qemu` or `ro.boot.qemu` is `1`, or
  `--i-own-this-device` is passed.
- Fixed payload sets per check, with no fuzzing loops and at least 1 s between
  commands.
- Writes are off unless `--allow-writes` is passed. Any writes made are
  reverted, and the snapshot reset follows.
- Provider evidence is redacted (at most 3 rows, values replaced by
  type/length).
- The clean snapshot is reloaded before and after every scan.

## Error handling

- All external calls go through `proc.run()` with a timeout, logged to `run.log`.
- These stop the scan with an actionable message: missing tool (points to
  `aecs doctor`), emulator not booting, `su 0` unavailable (a Play Store
  image was used), APK install failure (reports ABI/split cause).
- A plugin exception or timeout becomes `error` on that check, and the scan
  continues.
- If the target crashes, the check is marked `crash`, the app is relaunched,
  and the scan continues.
- If jadx partly fails, the scan continues and the affected checks become
  `candidate` ("code unavailable").

## Output

`<out>/<package>-<YYYYmmdd-HHMMSS>/`

- `findings.json`: list of findings: `id`, `component`, `component_type`,
  `check`, `status`, `delivered_as`, `effective_permission`,
  `protection_level`, `replay` (exact adb commands), `evidence` (relative
  paths), `notes`.
- `findings.md`: one section per finding in status order (confirmed first),
  with the same fields and the replay commands in a code block. It holds no
  severity, CVSS or impact prose: those are written by the hunter from
  confirmed evidence.
- `evidence/<finding-id>/`: screenshots, logcat slices, uiautomator dumps,
  data-dir diffs, redacted provider output.
- `run.log`: every command executed.

## `aecs doctor`

Checks for and explains how to install: `adb` (platform-tools), `emulator`,
an AVD using a Google APIs system image, `apktool`, `jadx`, Java. It exits
non-zero if anything needed for the requested mode is missing. `--no-exploit`
needs only apktool, jadx and Java.

## Testing

- **Unit (default `pytest`):** manifest parsing (explicit and implicit
  `exported` per targetSdk), permission resolution, CodeIndex extraction on
  fixture Java files, parsers for `content query` / `dumpsys activity top` /
  logcat output, and each plugin's `detect()` and `exploit()` against
  `FakeExecutor` with canned outputs, covering each status path.
- **Integration (`pytest -m device`):** `testapp/` is a deliberately
  vulnerable Java app with one vulnerable and one properly protected
  component per check. The test builds it, scans it on the AVD and asserts
  exact statuses per component. Gradle is needed only for this test.

## Out of scope for v1

- A helper APK executor (unprivileged delivery, nested intents, binding)
- Deep links / App Links analysis beyond what intent-filters show
- Dynamic instrumentation (Frida)
- Physical device management
- Report drafting, severity or CVSS
