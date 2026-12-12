from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from aecs.report.models import Finding, Status

ORDER = [Status.CONFIRMED, Status.CANDIDATE, Status.CRASH, Status.BLOCKED,
         Status.REQUIRES_PRIVILEGED, Status.ERROR]


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (ORDER.index(f.status), f.component, f.check))


def write_json(findings: list[Finding], path: Path, meta: dict) -> None:
    payload = {**meta, "findings": [f.to_dict() for f in sort_findings(findings)]}
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def write_markdown(findings: list[Finding], path: Path, meta: dict) -> None:
    counts = Counter(f.status for f in findings)
    lines = [
        f"# aecs findings: {meta['package']}",
        "",
        f"APK sha256: `{meta['sha256']}`  ",
        f"Scanned: {meta['scanned_at']}  ",
        f"Exploitation: {'on' if meta['exploit'] else 'off (--no-exploit)'}",
        *([f"Warning: emulator snapshot restore failed: {meta['restore_failed']}  "]
          if meta.get("restore_failed") else []),
        "",
        "Counts: " + ", ".join(f"{s.value}: {counts[s]}" for s in ORDER if counts[s]),
        "",
    ]
    for f in sort_findings(findings):
        lines += [
            f"## {f.id} [{f.status.value}] {f.check}: {f.component}",
            "",
            f"- Type: {f.component_type.value}",
            f"- Effective permission: {f.effective_permission or 'none'} ({f.protection_level})",
        ]
        if f.delivered_as:
            lines.append(f"- Delivered as: {f.delivered_as}; re-verify from an unprivileged app before reporting")
        elif f.replay:
            lines.append("- Delivered as: unknown")
        if not f.replay:
            lines.append("- Replay: none (nothing was sent to the device for this check)")
        lines += [f"- {note}" for note in f.notes]
        if f.evidence:
            lines.append("- Evidence: " + ", ".join(f"[{e}]({e})" for e in f.evidence))
        if f.replay:
            lines += ["", "```sh", *f.replay, "```"]
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
