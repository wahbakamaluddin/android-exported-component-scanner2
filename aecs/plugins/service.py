from __future__ import annotations

from aecs.plugins.base import ExploitContext, filter_actions, gate, probe_extras, probe_id, state_change
from aecs.report.models import Candidate, Component, ComponentType, Finding, Status
from aecs.static.code import CodeIndex

BACKGROUND_MARKERS = ("background", "Not allowed to start service")


class ServicePlugin:
    component_type = ComponentType.SERVICE

    def detect(self, comp: Component, code: CodeIndex) -> list[Candidate]:
        status, notes = gate(comp, comp.perm)
        if not code.has_class(comp.cls):
            return [Candidate(comp, "service-start", comp.perm,
                              notes=[*notes, "code unavailable: cannot tell started from bound"],
                              final_status=status or Status.CANDIDATE)]
        sinks = code.sinks(comp.cls)
        out: list[Candidate] = []
        if "on_start_command" in sinks:
            out.append(Candidate(comp, "service-start", comp.perm,
                                 params={"actions": filter_actions(comp), "extras": code.extras(comp.cls)},
                                 notes=list(notes), final_status=status))
        if "on_bind" in sinks and "on_bind_null" not in sinks:
            stubs = code.stub_names(comp.cls)
            note = "bound service: adb cannot bind to it; verify with a helper app"
            if stubs:
                note += f" (interfaces: {', '.join(stubs)})"
            out.append(Candidate(comp, "service-bind", comp.perm, notes=[*notes, note],
                                 final_status=status or Status.CANDIDATE))
        return out

    def exploit(self, cand: Candidate, ctx: ExploitContext) -> Finding:
        extra, probes, notes = probe_extras(cand.params["extras"], probe_id())

        def cmd(verb: str, action: str | None) -> list[str]:
            return ["am", verb, "-n", cand.component.flat,
                    *(["-a", action] if action else []), *extra]

        def send() -> list[str]:
            outputs = []
            for action in cand.params["actions"] or [None]:
                r = ctx.deliver(cmd("start-service", action))
                text = r.out + r.err
                if any(m in text for m in BACKGROUND_MARKERS):
                    r = ctx.deliver(cmd("start-foreground-service", action))
                    text = r.out + r.err
                outputs.append(text)
            return outputs

        finding = state_change(cand, ctx, send, list(probes.values()))
        finding.notes.extend(notes)
        return finding
