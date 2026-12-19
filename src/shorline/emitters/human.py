from __future__ import annotations

from shorline.models import ScanResult

GROUPS = [
    ("HNDL exposure", {"Q2", "Q3"}),
    ("Forgery-later exposure", {"Q5", "Q6", "Q7", "Q8"}),
    ("Agility", set()),
    ("Mitigated", {"Q4"}),
    ("Inventory", {"Q0", "Q1", "Q9", "Q10"}),
]


def render_human(result: ScanResult) -> str:
    lines = [
        f"shorline {result.versions.get('tool', 'unknown')}",
        f"scan root: {result.scan_root}",
        "",
    ]
    emitted = set()
    for title, classes in GROUPS:
        if title == "Agility":
            group = [finding for finding in result.findings if finding.agility]
        else:
            group = [finding for finding in result.findings if finding.class_name in classes]
        if not group:
            continue
        lines.append(title)
        for finding in sorted(group, key=lambda item: item.sort_key()):
            emitted.add(id(finding))
            location = finding.locations[0] if finding.locations else None
            where = "<no location>"
            if location:
                where = f"{location.path}:{location.line}" if location.line is not None else location.path
            lines.append(f"  [{finding.class_name}] {finding.severity:<6} {finding.note}")
            lines.append(f"    {where}  confidence: {finding.confidence}  evidence: {'+'.join(sorted({item.source for item in finding.evidence}))}")
            for agility in finding.agility:
                lines.append(f"    [{agility}] agility finding")
        lines.append("")
    summary = result.summary()
    lines.append(
        "Summary: "
        f"{summary['high']} high, {summary['medium']} medium, {summary['low']} low, "
        f"{summary['agility']} agility, {summary['mitigated']} mitigated, {summary['gating']} gating"
    )
    lines.append(
        "This is a static scan: it reports what source and configuration allow, not what a peer negotiates at runtime. "
        "Confirm transport behavior with a live handshake capture where that matters."
    )
    for exclusion in result.exclusions:
        lines.append(f"excluded by policy until {exclusion['expires']}: {', '.join(exclusion['paths'])} ({exclusion['reason']})")
    if result.excluded_errors:
        lines.append(f"{len(result.excluded_errors)} Semgrep errors tolerated in excluded paths")
    lines.append(f"registry {result.versions.get('registry', 'unknown')}, catalog {result.versions.get('catalog', 'unknown')}, context: {'declared' if result.context_declared else 'undeclared'}")
    return "\n".join(lines) + "\n"
