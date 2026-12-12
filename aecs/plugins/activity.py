from __future__ import annotations

from aecs.device.evidence import app_log, is_denied
from aecs.plugins.base import ExploitContext, extra_args, gate, probe_id
from aecs.proc import Result
from aecs.report.models import Candidate, Component, ComponentType, Finding, Status
from aecs.static.code import CodeIndex


def canary_url(base: str | None, pid: str) -> str:
    if not base:
        return f"https://example.com/aecs-{pid}"
    return f"{base}{'&' if '?' in base else '?'}aecs={pid}"


class ActivityPlugin:
    component_type = ComponentType.ACTIVITY

    def detect(self, comp: Component, code: CodeIndex) -> list[Candidate]:
        status, notes = gate(comp, comp.perm)

        def cand(check: str, **params) -> Candidate:
            return Candidate(comp, check, comp.perm, params=params, notes=list(notes), final_status=status)

        out: list[Candidate] = []
        if not comp.is_launcher:
            out.append(cand("direct-launch"))
        if not code.has_class(comp.cls):
            c = cand("code-checks")
            c.final_status = c.final_status or Status.CANDIDATE
            c.notes.append("code unavailable: jadx did not produce this class; "
                           "extras, WebView and redirection checks skipped")
            out.append(c)
            return out
        extras = code.extras(comp.cls)
        sinks = code.sinks(comp.cls)
        if extras:
            out.append(cand("extra-input-reflected", extras=extras))
        if "webview_load" in sinks and ("String" in extras.values() or "get_data" in sinks):
            out.append(cand("webview-url-injection", extras=extras))
        if "intent_from_extra" in sinks and "starts_intent" in sinks:
            c = cand("intent-redirection")
            c.final_status = c.final_status or Status.CANDIDATE
            c.notes.append("adb cannot place an Intent inside an extra; verify with a helper app")
            out.append(c)
        return out

    def exploit(self, cand: Candidate, ctx: ExploitContext) -> Finding:
        handlers = {
            "direct-launch": self._direct,
            "extra-input-reflected": self._extras,
            "webview-url-injection": self._webview,
        }
        return handlers[cand.check](cand, ctx)

    def _start(self, cand: Candidate, ctx: ExploitContext, extra: list[str]) -> Result:
        return ctx.deliver(["am", "start", "-W", "-n", cand.component.flat, *extra])

    def _start_failed(self, cand: Candidate, ctx: ExploitContext, r: Result) -> Finding | None:
        text = r.out + r.err
        if is_denied(text):
            ctx.save("am.txt", text)
            return ctx.finding(cand, Status.BLOCKED, ["activity start denied by the system"])
        if "Error" in text and "Status: ok" not in text:
            ctx.save("am.txt", text)
            return ctx.finding(cand, Status.ERROR, [f"am start failed: {text.strip()[:200]}"])
        return None

    def _direct(self, cand: Candidate, ctx: ExploitContext) -> Finding:
        r = self._start(cand, ctx, [])
        if failed := self._start_failed(cand, ctx, r):
            return failed
        ctx.wait(2)
        resumed = ctx.evidence.resumed_activity()
        ctx.screenshot()
        c = cand.component
        if resumed in {f"{c.package}/{c.name}", f"{c.package}/{c.cls}"}:
            return ctx.finding(cand, Status.CANDIDATE, [
                f"reachable: {resumed} resumed on device; whether this screen is sensitive "
                f"needs human judgment"])
        return ctx.finding(cand, Status.CANDIDATE, [
            f"started but not in foreground (resumed: {resumed or 'unknown'})"])

    def _extras(self, cand: Candidate, ctx: ExploitContext) -> Finding:
        pid = probe_id()
        probes: dict[str, str] = {}

        def value(key: str) -> str:
            probes[key] = f"PROBE_{pid}_{len(probes)}"
            return probes[key]

        args, unsupported = extra_args(cand.params["extras"], value)
        notes = [f"cannot set via am: {', '.join(unsupported)}"] if unsupported else []
        if not args:
            return ctx.finding(cand, Status.CANDIDATE, [*notes, "no extras settable via am"])
        r = self._start(cand, ctx, args)
        if failed := self._start_failed(cand, ctx, r):
            return failed
        ctx.wait(2)
        log, ui = app_log(ctx.evidence.logcat()), ctx.evidence.ui_dump()
        hits = []
        for key, probe in probes.items():
            where = [name for name, text in (("logcat", log), ("ui", ui)) if probe in text]
            if where:
                hits.append(f"extra '{key}' reflected in {'/'.join(where)}")
        if hits:
            ctx.save("logcat.txt", log)
            ctx.save("ui.xml", ui)
            ctx.screenshot()
            return ctx.finding(cand, Status.CONFIRMED, [*notes, *hits])
        return ctx.finding(cand, Status.CANDIDATE, [*notes, "probe values not observed in logcat or UI"])

    def _webview(self, cand: Candidate, ctx: ExploitContext) -> Finding:
        url = canary_url(ctx.options.canary_url, probe_id())
        strings = {k: t for k, t in cand.params["extras"].items() if t == "String"}
        args, _ = extra_args(strings, lambda key: url)
        r = self._start(cand, ctx, ["-d", url, *args])
        if failed := self._start_failed(cand, ctx, r):
            return failed
        ctx.wait(3)
        log, ui = app_log(ctx.evidence.logcat()), ctx.evidence.ui_dump()
        ctx.screenshot()
        where = [name for name, text in (("logcat", log), ("ui", ui)) if url in text]
        if where:
            ctx.save("logcat.txt", log)
            return ctx.finding(cand, Status.CONFIRMED, [f"canary URL {url} observed in {'/'.join(where)}"])
        return ctx.finding(cand, Status.CANDIDATE, [
            f"canary URL not observed on device; check your canary host log for {url}"])
