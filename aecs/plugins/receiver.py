from __future__ import annotations

from aecs.plugins.base import ExploitContext, filter_actions, gate, probe_extras, probe_id, state_change
from aecs.report.models import Candidate, Component, ComponentType, Finding
from aecs.static.code import CodeIndex


class ReceiverPlugin:
    component_type = ComponentType.RECEIVER

    def detect(self, comp: Component, code: CodeIndex) -> list[Candidate]:
        status, notes = gate(comp, comp.perm)
        if code.has_class(comp.cls):
            extras = code.extras(comp.cls)
        else:
            extras = {}
            notes = [*notes, "code unavailable: extras unknown"]
        return [Candidate(comp, "receiver-state-change", comp.perm,
                          params={"actions": filter_actions(comp), "extras": extras},
                          notes=notes, final_status=status)]

    def exploit(self, cand: Candidate, ctx: ExploitContext) -> Finding:
        extra, probes, notes = probe_extras(cand.params["extras"], probe_id())

        def send() -> list[str]:
            outputs = []
            for action in cand.params["actions"] or [None]:
                cmd = ["am", "broadcast", "-n", cand.component.flat,
                       *(["-a", action] if action else []), *extra]
                r = ctx.deliver(cmd)
                outputs.append(r.out + r.err)
            return outputs

        finding = state_change(cand, ctx, send, list(probes.values()))
        finding.notes.extend(notes)
        return finding
