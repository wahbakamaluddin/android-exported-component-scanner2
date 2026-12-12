from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from aecs.device import emulator
from aecs.device.emulator import DeviceError
from aecs.device.evidence import EvidenceCollector
from aecs.device.executor import AdbExecutor
from aecs.plugins.activity import ActivityPlugin
from aecs.plugins.base import ExploitContext, Options, Plugin
from aecs.plugins.provider import ProviderPlugin
from aecs.plugins.receiver import ReceiverPlugin
from aecs.plugins.service import ServicePlugin
from aecs.proc import _log as proc_log, set_log
from aecs.report.models import Candidate, Component, ComponentType, Finding, Status
from aecs.report.writers import write_json, write_markdown
from aecs.static.code import CodeIndex
from aecs.static.decompile import decompile, pick_base_apk
from aecs.static.manifest import parse_manifest, read_target_sdk
from aecs.static.permissions import annotate
from aecs.tools import require

PLUGINS: dict[ComponentType, Plugin] = {
    ComponentType.ACTIVITY: ActivityPlugin(),
    ComponentType.PROVIDER: ProviderPlugin(),
    ComponentType.RECEIVER: ReceiverPlugin(),
    ComponentType.SERVICE: ServicePlugin(),
}
APP_SETTLE_SECONDS = 5


class RestoreFailed(DeviceError):
    pass


@dataclass
class ScanConfig:
    apk: Path
    out: Path
    work: Path = Path(".aecs-cache")
    device: str | None = None
    avd: str | None = None
    exploit: bool = True
    allow_writes: bool = False
    canary_url: str | None = None
    own_device: bool = False


@dataclass
class StaticResult:
    package: str
    sha256: str
    components: list[Component]
    code: CodeIndex


def static_phase(base_apk: Path, work: Path) -> StaticResult:
    d = decompile(base_apk, work)
    m = parse_manifest(d.manifest, read_target_sdk(d.apktool_yml))
    annotate(m.components, m.declared_permissions)
    return StaticResult(m.package, d.sha256, [c for c in m.components if c.exported],
                        CodeIndex(d.sources_dir))


def detect_all(components: list[Component], code: CodeIndex,
               plugins: dict[ComponentType, Plugin] = PLUGINS) -> list[Candidate]:
    out: list[Candidate] = []
    for c in components:
        out += plugins[c.type].detect(c, code)
    return out


def exploit_all(cands: list[Candidate], make_ctx: Callable[[str], ExploitContext] | None,
                plugins: dict[ComponentType, Plugin] = PLUGINS, exploit: bool = True,
                relaunch: Callable[[], None] = lambda: None) -> list[Finding]:
    findings: list[Finding] = []
    for i, cand in enumerate(cands, 1):
        fid = f"{i:03d}-{cand.check}"
        if cand.final_status is not None or not exploit or make_ctx is None:
            notes = [] if cand.final_status is not None else ["static only (--no-exploit)"]
            findings.append(Finding.from_candidate(fid, cand, cand.final_status or Status.CANDIDATE, notes=notes))
            continue
        try:
            ctx = make_ctx(fid)
            ctx.evidence.clear_logcat()
            try:
                finding = plugins[cand.component.type].exploit(cand, ctx)
            except Exception as e:  # one broken check must not stop the scan
                finding = ctx.finding(cand, Status.ERROR, [f"{type(e).__name__}: {e}"])
            crash = ctx.evidence.crash(ctx.evidence.logcat())
            if crash:
                rel = ctx.save("crash.txt", crash)
                finding.status = Status.CRASH
                finding.notes.append("target crashed during this check; see crash.txt")
                if rel not in finding.evidence:
                    finding.evidence.append(rel)
                relaunch()
        except Exception as e:
            finding = Finding.from_candidate(fid, cand, Status.ERROR, notes=[f"{type(e).__name__}: {e}"])
        findings.append(finding)
    return findings


def _device_findings(cfg: ScanConfig, cands: list[Candidate], package: str,
                     apks: list[Path], run_dir: Path) -> tuple[list[Finding], str | None]:
    adb = require("adb")
    if cfg.avd and not cfg.device and not [d for d in emulator.list_devices(adb) if d.startswith("emulator-")]:
        serial = emulator.boot_avd(require("emulator"), adb, cfg.avd)
    else:
        serial = emulator.pick_serial(adb, cfg.device)
    ex = AdbExecutor(adb, serial)
    emulator.wait_boot(ex)
    is_emu = emulator.is_emulator(ex)
    if not is_emu and not cfg.own_device:
        raise DeviceError("refusing to exploit on a device that is not an emulator; "
                          "pass --i-own-this-device if you own it")
    if not is_emu and ex.shell(["pm", "path", package]).out.strip().startswith("package:"):
        raise DeviceError(f"{package} is already installed on this device; refusing to replace it, "
                          "because without an emulator snapshot its data could not be restored")
    restore_error: str | None = None
    findings: list[Finding] = []
    try:
        if is_emu:
            emulator.reset_to_clean(ex)
        emulator.prepare_shell(ex)
        emulator.install(ex, apks)
        emulator.launch(ex, package)
        time.sleep(APP_SETTLE_SECONDS)
        evidence = EvidenceCollector(ex, package)
        noisy = evidence.noisy_files()
        options = Options(allow_writes=cfg.allow_writes, canary_url=cfg.canary_url)
        findings = exploit_all(
            cands,
            lambda fid: ExploitContext(finding_id=fid, executor=ex, evidence=evidence, package=package,
                                       run_dir=run_dir, options=options, noisy=noisy),
            relaunch=lambda: emulator.launch(ex, package))
    finally:
        try:
            emulator.uninstall(ex, package)
        except Exception as e:
            proc_log(f"cleanup: uninstall failed: {type(e).__name__}: {e}\n")
        if is_emu:
            try:
                emulator.restore(ex)
            except Exception as e:
                restore_error = f"{type(e).__name__}: {e}"
                proc_log(f"cleanup: snapshot restore failed: {restore_error}\n")
    return findings, restore_error


def scan(cfg: ScanConfig) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    cfg.out.mkdir(parents=True, exist_ok=True)
    pending_log = cfg.out / f".run-{stamp}.log"
    set_log(pending_log)
    run_dir: Path | None = None
    try:
        base, apks = pick_base_apk(cfg.apk)
        st = static_phase(base, cfg.work)
        run_dir = cfg.out / f"{st.package}-{stamp}"
        run_dir.mkdir(parents=True)
        cands = detect_all(st.components, st.code)
        restore_error = None
        if cfg.exploit:
            findings, restore_error = _device_findings(cfg, cands, st.package, apks, run_dir)
        else:
            findings = exploit_all(cands, None, exploit=False)
        meta = {"package": st.package, "sha256": st.sha256,
                "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%S"), "exploit": cfg.exploit}
        if restore_error:
            meta["restore_failed"] = restore_error
        write_json(findings, run_dir / "findings.json", meta)
        write_markdown(findings, run_dir / "findings.md", meta)
        if restore_error:
            raise RestoreFailed(f"emulator snapshot restore failed ({restore_error}); the emulator "
                                f"may be dirty; reports were written to {run_dir}")
        return run_dir
    finally:
        set_log(None)
        if pending_log.exists():
            pending_log.rename((run_dir or cfg.out) / ("run.log" if run_dir else f"failed-{stamp}.log"))
