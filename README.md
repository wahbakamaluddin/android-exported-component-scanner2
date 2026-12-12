# android-exported-component-scanner2

`aecs` decompiles an Android APK, lists its exported components, flags the ones
that look vulnerable, and tries to exploit them on an Android emulator through
adb. Each finding comes with evidence and the exact adb commands to replay it.

Use it only on apps you are authorized to test.

## Setup

```sh
uv sync
uv run aecs doctor          # lists anything missing, with install commands
```

Exploitation needs the Android SDK platform-tools, the emulator, and an AVD
built from a **Google APIs** system image (not Google Play: it has no `su`).

## Usage

```sh
uv run aecs scan app.apk --no-exploit        # static analysis only
uv run aecs scan app.apk                     # uses the one running emulator
uv run aecs scan app.apk --avd aecs          # boots the AVD if nothing is running
uv run aecs scan splits_dir/ --allow-writes --canary-url https://your-canary.example/
```

Results land in `results/<package>-<timestamp>/`: `findings.md`,
`findings.json`, `evidence/`, and `run.log`.

Exploitation runs only on an emulator unless you pass `--i-own-this-device`.
Own-device mode has no snapshot reset: the scan refuses to run when the target
package is already installed (it would replace the app and the final uninstall
would delete its data), and it uninstalls the app afterward.
If the emulator snapshot cannot be saved or loaded, the scan aborts with an
error.

## Statuses

| Status | Meaning |
|---|---|
| `confirmed` | Exploited on the device, with evidence |
| `candidate` | Static signal only, an adb limitation, needs human judgment, or the component is guarded by a dangerous-level permission (not attempted) |
| `blocked` | The system denied the attempt |
| `requires-privileged` | Protected by a signature/system permission |
| `crash` | The app crashed during the check (never reported as `confirmed`) |
| `error` | The check itself failed |

For findings that were not attempted, `findings.md` prints
"Replay: none (nothing was sent to the device for this check)".

Payloads are sent as the adb shell user (uid 2000), which holds permissions a
normal app does not. Re-verify every `confirmed` finding from an unprivileged
app before reporting it.

## Tests

```sh
uv run pytest                 # unit tests
uv run pytest -m device       # builds testapp/ and scans it on a running emulator
```
