"""
Ticket-ready Markdown report generator (``--markdown PATH`` / ``--summary``).

Produces a concise, copy-paste-ready Markdown summary suitable for Jira,
ServiceNow, Slack, or GitHub issues.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional


def build_markdown_report(
    findings: List[Any],
    root_causes: List[Any],
    sysinfo: Any,
    *,
    hours: float = 24,
    power_model: Optional[Dict[str, Any]] = None,
    suppressed: Optional[List[Dict[str, Any]]] = None,
    redacted: bool = False,
    product_title: str = "Sift Diagnostic Summary",
) -> str:
    """Build a concise, ticket-ready Markdown diagnostic report."""
    lines: List[str] = []
    lines.append(f"# {product_title}")
    lines.append("")

    # Metadata strip
    host = getattr(sysinfo, "hostname", "unknown") if sysinfo else "unknown"
    os_name = getattr(sysinfo, "os_name", "unknown") if sysinfo else "unknown"
    crit = sum(1 for f in findings if getattr(f, "severity", "") == "CRITICAL")
    high = sum(1 for f in findings if getattr(f, "severity", "") == "HIGH")
    med = sum(1 for f in findings if getattr(f, "severity", "") == "MEDIUM")
    low = sum(1 for f in findings if getattr(f, "severity", "") in ("LOW", "INFO"))

    meta_bits = [
        f"**Host:** `{host}`",
        f"**OS:** `{os_name}`",
        f"**Window:** `{hours}h`",
        f"**Findings:** `{len(findings)}` ({crit} CRITICAL, {high} HIGH, {med} MEDIUM, {low} LOW/INFO)",
    ]
    if redacted:
        meta_bits.append("**Privacy:** `PII redacted`")
    lines.append(" | ".join(meta_bits))
    lines.append("")

    # Clock & power state note
    if power_model and isinstance(power_model, dict):
        clk = (power_model.get("clock") or {}).get("client_log_clock")
        pwr = power_model.get("power") or {}
        sleep_cnt = sum(1 for f in findings if getattr(f, "sleep_time", False))
        if clk:
            lines.append(
                f"> **Clock & Power:** Client log clock calibrated as `{clk}`; "
                f"{pwr.get('suspends', 0)} suspend interval(s), "
                f"{pwr.get('wake_windows', 0)} dark-wake window(s), "
                f"{sleep_cnt} finding(s) isolated as sleep-cycle artifacts."
            )
            lines.append("")

    # Root causes section
    lines.append("## Root Causes & Investigations")
    lines.append("")
    if root_causes:
        for rc in root_causes:
            caused = getattr(rc, "caused_findings", None) or []
            caused_str = f" → explains {', '.join(f'`{c}`' for c in caused)}" if caused else ""
            snap = " _(Snapshot / Untimed)_" if getattr(rc, "snapshot_only", False) else ""
            lines.append(f"### [{rc.severity}] `{rc.id}` — {rc.name}{snap}")
            lines.append(f"- **Hits:** {rc.hit_count}{caused_str}")
            desc = (getattr(rc, "description", "") or "").strip().splitlines()[0] if getattr(rc, "description", "") else ""
            if desc:
                lines.append(f"- **Summary:** {desc}")
            sample = (getattr(rc, "matched_lines", None) or [])[:3]
            if sample:
                lines.append("- **Top Evidence:**")
                for src, ln in sample:
                    lines.append(f"  - `{os.path.basename(src)}`: `{ln[:180]}`")
            fixes = (getattr(rc, "fixes", None) or [])[:3]
            if fixes:
                lines.append("- **Recommended Fixes:**")
                for fx in fixes:
                    lines.append(f"  - {fx}")
            lines.append("")
    else:
        lines.append("_No active root-cause findings identified._")
        lines.append("")

    # All findings summary table
    if findings:
        lines.append("## All Findings")
        lines.append("")
        lines.append("| ID | Severity | Role | Hits | Name |")
        lines.append("| :--- | :--- | :--- | ---: | :--- |")
        for f in findings:
            if getattr(f, "sleep_time", False):
                role = "Sleep-cycle"
            elif getattr(f, "is_root_cause", False):
                role = "Root Cause"
            elif getattr(f, "is_secondary", False):
                role = "Secondary"
            else:
                role = "Finding"
            if getattr(f, "snapshot_only", False):
                role += " (Snapshot)"
            lines.append(f"| `{f.id}` | {f.severity} | {role} | {f.hit_count} | {f.name} |")
        lines.append("")

    # Suppressed baseline findings
    if suppressed:
        lines.append(f"## Suppressed Findings ({len(suppressed)})")
        lines.append("")
        for s in suppressed:
            exp = f" (expires {s['expires']})" if s.get("expires") else ""
            lines.append(f"- `{s['id']}` ({s['severity']}, {s['hit_count']} hits): {s['reason']}{exp}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
