"""SVG and diagram generation for Sift reports.

Provides SVG builders for cause-effect diagrams, network flow diagrams,
global event timelines, and interactive timeline visualizations.
"""
from __future__ import annotations

import datetime
import json
from typing import List, Optional, Set, Tuple, Dict

from .findings import Finding
from .utils import _escape
from .product_config import (
    network_flow_hops as _cfg_nf_hops,
    network_flow_category_failure_hop as _cfg_nf_cat_fail,
    network_flow_issue_failure_hop as _cfg_nf_issue_fail,
    connectivity_impact_disconnect_ids as _cfg_disconnect_ids,
    connectivity_impact_degrade_ids as _cfg_degrade_ids,
)


def _build_cause_effect_diagram_svg(
    finding: Finding,
    all_findings: List[Finding],
    cause_effect_pairs: List[Tuple[str, str]],
    root_cause_ids: Set[str],
    secondary_ids: Set[str],
) -> str:
    """Build an inline SVG flow diagram showing cause → effect → result for a finding.

    The diagram shows:
    - Upstream causes (what caused this finding)
    - This finding itself (highlighted)
    - Downstream effects (what this finding causes)
    - Recommended fix (top fix action)
    """
    # Severity colors
    SEV_CRITICAL = "CRITICAL"
    SEV_HIGH = "HIGH"
    SEV_MEDIUM = "MEDIUM"
    SEV_LOW = "LOW"

    finding_ids = {f.id for f in all_findings}
    finding_map = {f.id: f for f in all_findings}

    # Find upstream causes (things that cause this finding)
    upstream = []
    for cause_id, effect_id in cause_effect_pairs:
        if effect_id == finding.id and cause_id in finding_ids:
            upstream.append(finding_map[cause_id])

    # Find downstream effects (things this finding causes)
    downstream = []
    for cause_id, effect_id in cause_effect_pairs:
        if cause_id == finding.id and effect_id in finding_ids:
            downstream.append(finding_map[effect_id])

    # Severity colors
    sev_fill = {
        SEV_CRITICAL: "#dc2626", SEV_HIGH: "#ea580c",
        SEV_MEDIUM: "#ca8a04", SEV_LOW: "#2563eb",
    }
    sev_text = {
        SEV_CRITICAL: "#fff", SEV_HIGH: "#fff",
        SEV_MEDIUM: "#fff", SEV_LOW: "#fff",
    }

    # Layout constants
    box_w, box_h = 220, 58
    arrow_len = 40
    pad_x, pad_y = 16, 12
    fix_box_w, fix_box_h = 260, 46
    result_h = 40

    # Calculate columns: [upstream] → [this] → [downstream]
    # below downstream: result box; below this: fix box
    cols = []
    if upstream:
        cols.append(("cause", upstream))
    cols.append(("self", [finding]))
    if downstream:
        cols.append(("effect", downstream))

    # Calculate total width and height
    col_widths = []
    col_heights = []
    for ctype, items in cols:
        w = box_w
        h = len(items) * (box_h + pad_y) - pad_y
        col_widths.append(w)
        col_heights.append(h)

    total_w = sum(col_widths) + (len(cols) - 1) * arrow_len + 2 * pad_x
    max_col_h = max(col_heights)
    # Add space for fix box below
    total_h = max_col_h + 2 * pad_y + result_h + 10 + fix_box_h + 10

    def _svg_escape(s: str) -> str:
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")

    def _truncate(s: str, maxlen: int = 28) -> str:
        return s[:maxlen - 1] + "\u2026" if len(s) > maxlen else s

    svg_parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total_w} {total_h}" '
        f'width="{total_w}" height="{total_h}" '
        f'style="max-width:100%;height:auto;font-family:-apple-system,BlinkMacSystemFont,sans-serif;font-size:11px;">',
        '<defs>',
        '  <marker id="arrowhead" markerWidth="8" markerHeight="6" refX="8" refY="3" orient="auto">',
        '    <polygon points="0 0, 8 3, 0 6" fill="#475569"/>',
        '  </marker>',
        '</defs>',
    ]

    x_cursor = pad_x
    col_centers: List[List[Tuple[float, float]]] = []  # center points of each box

    for col_idx, (ctype, items) in enumerate(cols):
        centers = []
        col_h = len(items) * (box_h + pad_y) - pad_y
        y_start = pad_y + (max_col_h - col_h) / 2

        for item_idx, f in enumerate(items):
            bx = x_cursor
            by = y_start + item_idx * (box_h + pad_y)
            cx = bx + box_w / 2
            cy = by + box_h / 2
            centers.append((cx, cy))

            fill = sev_fill.get(f.severity, "#64748b")
            text_c = sev_text.get(f.severity, "#fff")
            stroke = "#1e293b" if ctype == "self" else "#94a3b8"
            stroke_w = 2.5 if ctype == "self" else 1.5
            rx = 8

            # Outer glow for the main finding
            if ctype == "self":
                svg_parts.append(
                    f'<rect x="{bx-2}" y="{by-2}" width="{box_w+4}" height="{box_h+4}" '
                    f'rx="{rx+2}" fill="none" stroke="{fill}" stroke-width="1" opacity="0.4"/>'
                )

            svg_parts.append(
                f'<rect x="{bx}" y="{by}" width="{box_w}" height="{box_h}" '
                f'rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{stroke_w}"/>'
            )

            # Label: role
            role_label = "ROOT CAUSE" if f.id in root_cause_ids else ("SECONDARY" if f.id in secondary_ids else "")
            if ctype == "cause":
                role_label = "CAUSE"
            elif ctype == "effect":
                role_label = "EFFECT"
            elif ctype == "self":
                role_label = "ROOT CAUSE" if f.id in root_cause_ids else "THIS ISSUE"

            svg_parts.append(
                f'<text x="{bx + 8}" y="{by + 15}" fill="{text_c}" '
                f'font-size="9" font-weight="700" opacity="0.85">{_svg_escape(role_label)}</text>'
            )
            # ID + name
            svg_parts.append(
                f'<text x="{bx + 8}" y="{by + 30}" fill="{text_c}" '
                f'font-size="11" font-weight="700">{_svg_escape(f.id)}</text>'
            )
            svg_parts.append(
                f'<text x="{bx + 8}" y="{by + 44}" fill="{text_c}" '
                f'font-size="10" opacity="0.9">{_svg_escape(_truncate(f.name, 32))}</text>'
            )

        col_centers.append(centers)
        x_cursor += box_w + arrow_len

    # Draw arrows between columns
    for col_idx in range(len(cols) - 1):
        left_centers = col_centers[col_idx]
        right_centers = col_centers[col_idx + 1]
        for lx, ly in left_centers:
            for rx, ry in right_centers:
                x1 = lx + box_w / 2
                x2 = rx - box_w / 2
                svg_parts.append(
                    f'<line x1="{x1}" y1="{ly}" x2="{x2}" y2="{ry}" '
                    f'stroke="#475569" stroke-width="1.5" marker-end="url(#arrowhead)"/>'
                )

    # Result box below the main finding: what happens because of this issue
    self_col_idx = next(i for i, (t, _) in enumerate(cols) if t == "self")
    self_cx, self_cy = col_centers[self_col_idx][0]
    result_text = _truncate(finding.description, 42)

    res_x = self_cx - fix_box_w / 2
    res_y = max_col_h + pad_y + 8
    # Arrow down from finding to result
    svg_parts.append(
        f'<line x1="{self_cx}" y1="{self_cy + box_h/2}" x2="{self_cx}" y2="{res_y}" '
        f'stroke="#475569" stroke-width="1.5" marker-end="url(#arrowhead)"/>'
    )
    svg_parts.append(
        f'<rect x="{res_x}" y="{res_y}" width="{fix_box_w}" height="{result_h}" '
        f'rx="6" fill="#fef3c7" stroke="#d97706" stroke-width="1.2"/>'
    )
    svg_parts.append(
        f'<text x="{res_x + 8}" y="{res_y + 14}" fill="#92400e" '
        f'font-size="9" font-weight="700">RESULT</text>'
    )
    svg_parts.append(
        f'<text x="{res_x + 8}" y="{res_y + 28}" fill="#78350f" '
        f'font-size="10">{_svg_escape(result_text)}</text>'
    )

    # Fix box below result
    fix_y = res_y + result_h + 10
    top_fix = finding.fixes[0] if finding.fixes else "No fix available"
    fix_text = _truncate(top_fix, 42)
    svg_parts.append(
        f'<line x1="{self_cx}" y1="{res_y + result_h}" x2="{self_cx}" y2="{fix_y}" '
        f'stroke="#059669" stroke-width="1.5" marker-end="url(#arrowhead)"/>'
    )
    svg_parts.append(
        f'<rect x="{res_x}" y="{fix_y}" width="{fix_box_w}" height="{fix_box_h}" '
        f'rx="6" fill="#d1fae5" stroke="#059669" stroke-width="1.2"/>'
    )
    svg_parts.append(
        f'<text x="{res_x + 8}" y="{fix_y + 14}" fill="#065f46" '
        f'font-size="9" font-weight="700">RECOMMENDED FIX</text>'
    )
    svg_parts.append(
        f'<text x="{res_x + 8}" y="{fix_y + 28}" fill="#064e3b" '
        f'font-size="10">{_svg_escape(fix_text)}</text>'
    )
    if len(finding.fixes) > 1:
        fix2 = _truncate(finding.fixes[1], 42)
        svg_parts.append(
            f'<text x="{res_x + 8}" y="{fix_y + 40}" fill="#064e3b" '
            f'font-size="9" opacity="0.8">{_svg_escape(fix2)}</text>'
        )

    svg_parts.append("</svg>")
    return "\n".join(svg_parts)


def _build_network_flow_diagram_svg(finding: Finding) -> Optional[str]:
    """Build a simple endpoint-to-cloud network flow diagram for network-relevant findings."""
    import re

    def esc(s: str) -> str:
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")

    # Extract concrete flow evidence from matched lines (works best with decoded pcap lines).
    domain_re = re.compile(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[A-Za-z]{2,}\b"
    )
    ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    ip_port_re = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})\b")
    port_re = re.compile(r"\b(?:port|dstport|srcport|dport|sport)\s*[:=]?\s*(\d{1,5})\b", re.IGNORECASE)
    proto_keywords = ("dtls", "tls", "tcp", "udp", "dns", "http", "https", "quic", "icmp")

    domain_counts: Dict[str, int] = {}
    ip_counts: Dict[str, int] = {}
    ip_port_counts: Dict[str, int] = {}
    port_counts: Dict[str, int] = {}
    proto_counts: Dict[str, int] = {}

    for _src, line in finding.matched_lines:
        ll = line.lower()
        for p in proto_keywords:
            if re.search(rf"\b{re.escape(p)}\b", ll):
                proto_counts[p.upper()] = proto_counts.get(p.upper(), 0) + 1

        for m in domain_re.finditer(line):
            d = m.group(0).lower()
            if d.endswith((".local", ".lan")) and finding.category not in {"DNS", "Network"}:
                continue
            domain_counts[d] = domain_counts.get(d, 0) + 1

        for m in ip_re.finditer(line):
            ip = m.group(0)
            ip_counts[ip] = ip_counts.get(ip, 0) + 1

        for m in ip_port_re.finditer(line):
            ip_port = f"{m.group(1)}:{m.group(2)}"
            ip_port_counts[ip_port] = ip_port_counts.get(ip_port, 0) + 1
            port_counts[m.group(2)] = port_counts.get(m.group(2), 0) + 1

        for m in port_re.finditer(line):
            port = m.group(1)
            port_counts[port] = port_counts.get(port, 0) + 1

    top_domains = sorted(domain_counts.items(), key=lambda x: -x[1])[:3]
    def _priority_score(value: str) -> int:
        if finding.id != "STORM-001":
            return 0
        if value == "0.0.0.0:443":
            return 3
        if value.startswith("0.0.0.0:"):
            return 2
        if value == "0.0.0.0":
            return 1
        return 0

    top_ips = sorted(ip_counts.items(), key=lambda x: (-_priority_score(x[0]), -x[1], x[0]))[:3]
    top_ip_ports = sorted(ip_port_counts.items(), key=lambda x: (-_priority_score(x[0]), -x[1], x[0]))[:3]
    top_ports = sorted(port_counts.items(), key=lambda x: -x[1])[:4]
    top_protos = sorted(proto_counts.items(), key=lambda x: -x[1])[:4]

    # Hop labels + failure-hop mapping come from product.yaml (`network_flow:`)
    hops = _cfg_nf_hops()
    _cat_fail_map = _cfg_nf_cat_fail()
    _issue_fail_map = _cfg_nf_issue_fail()
    issue = finding.id
    cat = finding.category
    # Issue-specific mapping wins over category mapping
    if issue in _issue_fail_map:
        failure_idx = _issue_fail_map[issue]
    elif cat in _cat_fail_map:
        failure_idx = _cat_fail_map[cat]
    else:
        failure_idx = 1  # sensible default: local network hop
    # Clamp to valid hop range
    if failure_idx < 0:
        failure_idx = 0
    if failure_idx >= len(hops):
        failure_idx = len(hops) - 1

    width, height = 980, 255
    box_w, box_h = 165, 44
    y = 26
    gap = 22
    start_x = 20

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
        f'style="max-width:100%;height:auto;font-family:-apple-system,BlinkMacSystemFont,sans-serif;font-size:11px;">',
        '<defs>',
        '  <marker id="nf-arrow" markerWidth="8" markerHeight="6" refX="8" refY="3" orient="auto">',
        '    <polygon points="0 0, 8 3, 0 6" fill="#64748b"/>',
        '  </marker>',
        '</defs>',
    ]

    # Draw nodes + arrows
    for i, hop in enumerate(hops):
        x = start_x + i * (box_w + gap)
        is_fail = i == failure_idx
        fill = "#fee2e2" if is_fail else "#e2e8f0"
        stroke = "#dc2626" if is_fail else "#64748b"
        label = f"{hop} (issue hotspot)" if is_fail else hop
        parts.append(
            f'<rect x="{x}" y="{y}" width="{box_w}" height="{box_h}" rx="8" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="1.6"/>'
        )
        parts.append(
            f'<text x="{x + 10}" y="{y + 26}" fill="#0f172a" font-size="11" font-weight="600">{esc(label)}</text>'
        )
        if i < len(hops) - 1:
            x1 = x + box_w
            x2 = x + box_w + gap - 6
            line_color = "#dc2626" if i == failure_idx - 1 else "#64748b"
            dash = ' stroke-dasharray="4 3"' if i >= failure_idx else ""
            edge_label = ""
            if i == 1 and top_domains:
                edge_label = f"domains: {top_domains[0][0]}"
            elif i == 2 and (top_ports or top_protos):
                proto_label = top_protos[0][0] if top_protos else "flow"
                port_label = top_ports[0][0] if top_ports else "?"
                edge_label = f"{proto_label}/{port_label}"
            parts.append(
                f'<line x1="{x1}" y1="{y + box_h/2}" x2="{x2}" y2="{y + box_h/2}" '
                f'stroke="{line_color}" stroke-width="1.6" marker-end="url(#nf-arrow)"{dash}/>'
            )
            if edge_label:
                tx = (x1 + x2) / 2 - 20
                ty = y + box_h / 2 - 8
                parts.append(
                    f'<text x="{tx}" y="{ty}" fill="#475569" font-size="9">{esc(edge_label)}</text>'
                )

    observed = min(finding.hit_count, 999999)
    parts.append(
        f'<text x="{start_x}" y="{height - 130}" fill="#334155" font-size="11">'
        f'Observed evidence: {observed:,} matching log line(s) for {esc(finding.id)} ({esc(finding.name)})'
        f'</text>'
    )
    # Evidence panel
    panel_x, panel_y, panel_w, panel_h = start_x, height - 118, width - 2 * start_x, 88
    parts.append(
        f'<rect x="{panel_x}" y="{panel_y}" width="{panel_w}" height="{panel_h}" rx="7" '
        f'fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.2"/>'
    )
    parts.append(
        f'<text x="{panel_x + 10}" y="{panel_y + 16}" fill="#0f172a" font-size="10" font-weight="700">'
        f'Flow Evidence (from matched logs / pcap-decoded lines when available)</text>'
    )
    domains_txt = ", ".join(f"{d} ({c})" for d, c in top_domains) if top_domains else "none"
    ips_txt = ", ".join(f"{ip} ({c})" for ip, c in top_ips) if top_ips else "none"
    ip_ports_txt = ", ".join(f"{ip_port} ({c})" for ip_port, c in top_ip_ports) if top_ip_ports else "none"
    ports_txt = ", ".join(f"{p} ({c})" for p, c in top_ports) if top_ports else "none"
    protos_txt = ", ".join(f"{p} ({c})" for p, c in top_protos) if top_protos else "none"
    parts.append(f'<text x="{panel_x + 10}" y="{panel_y + 34}" fill="#334155" font-size="10">Top domains: {esc(domains_txt)}</text>')
    parts.append(f'<text x="{panel_x + 10}" y="{panel_y + 50}" fill="#334155" font-size="10">Top dst IPs: {esc(ips_txt)}</text>')
    parts.append(f'<text x="{panel_x + 10}" y="{panel_y + 66}" fill="#334155" font-size="10">Top IP:ports: {esc(ip_ports_txt)}</text>')
    parts.append(f'<text x="{panel_x + 10}" y="{panel_y + 82}" fill="#334155" font-size="10">Protocols/ports: {esc(protos_txt)} | {esc(ports_txt)}</text>')
    parts.append(
        f'<text x="{start_x}" y="{height - 10}" fill="#64748b" font-size="10">'
        f'Solid arrows = observed path stage; dashed arrows = inferred downstream impact'
        f'</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts)


def _build_global_timeline_svg(findings: List[Finding]) -> str:
    """Build a global chronological timeline SVG showing all findings on a shared time axis.

    Returns an HTML section with the inline SVG, or empty string if no timestamped findings.
    """
    # Collect (finding_id, severity, first_seen, last_seen) for each finding with timestamps
    entries = []
    for f in findings:
        if f.timeline.first_seen and f.timeline.last_seen:
            entries.append({
                "id": f.id,
                "name": f.name,
                "severity": f.severity,
                "first": f.timeline.first_seen,
                "last": f.timeline.last_seen,
                "hits": f.hit_count,
            })

    if not entries:
        return ""

    # Sort by first_seen
    entries.sort(key=lambda e: e["first"])

    # Determine time range
    global_start = min(e["first"] for e in entries)
    global_end = max(e["last"] for e in entries)
    total_seconds = max(1, (global_end - global_start).total_seconds())

    # SVG dimensions
    margin_left = 120
    margin_right = 30
    row_height = 28
    row_gap = 4
    header_height = 40
    svg_width = 900
    timeline_width = svg_width - margin_left - margin_right
    svg_height = header_height + (row_height + row_gap) * len(entries) + 30

    sev_colors = {
        "CRITICAL": "#e74c3c",
        "HIGH": "#f39c12",
        "MEDIUM": "#3498db",
        "LOW": "#95a5a6",
    }

    # Build SVG elements
    elements = []
    # Background
    elements.append(f'<rect width="{svg_width}" height="{svg_height}" fill="#f8fafc" rx="6"/>')

    # Time axis
    axis_y = header_height - 5
    elements.append(
        f'<line x1="{margin_left}" y1="{axis_y}" x2="{svg_width - margin_right}" '
        f'y2="{axis_y}" stroke="#cbd5e1" stroke-width="1"/>'
    )

    # Time labels (up to 6 ticks)
    num_ticks = min(6, max(2, int(total_seconds / 3600)))
    for i in range(num_ticks + 1):
        frac = i / num_ticks
        x = margin_left + frac * timeline_width
        tick_time = global_start + datetime.timedelta(seconds=frac * total_seconds)
        label = tick_time.strftime("%H:%M")
        if i == 0 or i == num_ticks:
            label = tick_time.strftime("%m/%d %H:%M")
        elements.append(
            f'<line x1="{x:.0f}" y1="{axis_y - 3}" x2="{x:.0f}" y2="{axis_y + 3}" '
            f'stroke="#94a3b8" stroke-width="1"/>'
        )
        elements.append(
            f'<text x="{x:.0f}" y="{axis_y - 8}" text-anchor="middle" '
            f'font-size="9" fill="#64748b">{label}</text>'
        )

    # Finding bars
    for idx, entry in enumerate(entries):
        y = header_height + idx * (row_height + row_gap) + 8
        color = sev_colors.get(entry["severity"], "#95a5a6")

        # Label (issue ID)
        elements.append(
            f'<text x="{margin_left - 8}" y="{y + row_height // 2 + 4}" '
            f'text-anchor="end" font-size="10" font-weight="600" fill="#334155">'
            f'{_escape(entry["id"])}</text>'
        )

        # Bar position
        start_frac = max(0, (entry["first"] - global_start).total_seconds() / total_seconds)
        end_frac = min(1, (entry["last"] - global_start).total_seconds() / total_seconds)
        bar_x = margin_left + start_frac * timeline_width
        bar_w = max(4, (end_frac - start_frac) * timeline_width)  # min width for visibility

        elements.append(
            f'<rect x="{bar_x:.1f}" y="{y}" width="{bar_w:.1f}" height="{row_height - 4}" '
            f'fill="{color}" rx="3" opacity="0.85">'
            f'<title>{_escape(entry["id"])}: {_escape(entry["name"])} '
            f'({entry["hits"]} hits, {entry["severity"]})\n'
            f'{entry["first"].strftime("%m/%d %H:%M:%S")} - '
            f'{entry["last"].strftime("%m/%d %H:%M:%S")}</title></rect>'
        )

        # Hit count label on the bar if wide enough
        if bar_w > 40:
            elements.append(
                f'<text x="{bar_x + bar_w / 2:.1f}" y="{y + row_height // 2 + 2}" '
                f'text-anchor="middle" font-size="9" fill="white" font-weight="600">'
                f'{entry["hits"]}</text>'
            )

    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {svg_width} {svg_height}" '
        f'width="{svg_width}" height="{svg_height}" style="max-width:100%;height:auto;">'
        + "\n".join(elements)
        + '</svg>'
    )

    return f"""
    <div class="section">
      <h2>📅 Global Event Timeline</h2>
      <p style="font-size:0.85rem;color:#64748b;margin-bottom:0.8rem;">
        Chronological view of all detected issues. Bar length = active duration. Hover for details.
      </p>
      <div class="diagram-container" style="overflow-x:auto;">
        {svg}
      </div>
    </div>
    """


def _build_interactive_timeline(findings: List[Finding], all_lines: List[Tuple] = None,
                                root_cause_ids=None, secondary_ids=None,
                                findings_detail_html=None) -> str:
    """Build an interactive Grafana-style timeline with a filterable detection list.

    The chart supports click/drag to narrow the visible detections below it.
    The detection list is also filterable by text (ID, name, category) and
    sortable by occurrence count.  Exports window.tlFilterByFinding(t1ms, t2ms)
    so the Findings section can drive the filter from its own accordion entries.
    findings_detail_html is accepted but intentionally ignored — the full
    accordion is rendered separately below this section in the template.
    """
    root_cause_ids = root_cause_ids or set()
    secondary_ids = secondary_ids or set()

    entries = []
    for f in findings:
        if f.timeline.first_seen and f.timeline.last_seen:
            sample_lines = [
                line[:300] for src, line in (f.matched_lines or [])[:100]
                if isinstance(line, str)
            ]
            entries.append({
                "id": f.id,
                "name": f.name,
                "severity": f.severity,
                "category": f.category,
                "first": f.timeline.first_seen.isoformat(),
                "last": f.timeline.last_seen.isoformat(),
                "hits": f.hit_count,
                "description": f.description[:200] if f.description else "",
                "fixes": [fix[:150] for fix in (f.fixes or [])[:3]],
                "lines": sample_lines,
            })

    if not entries:
        return ""

    # Per-event timestamps for the density chart
    all_timestamps = []
    for f in findings:
        if not f.timeline.first_seen:
            continue
        for src, line in f.matched_lines[:200]:
            from .timeline import _extract_timestamp
            ts = _extract_timestamp(line) if isinstance(line, str) else None
            if ts:
                all_timestamps.append({"ts": ts.isoformat(), "sev": f.severity, "id": f.id})

    entries_json = json.dumps(entries, default=str).replace("</", "<\\/").replace("<!--", "<\\!--")
    timestamps_json = json.dumps(all_timestamps[:5000], default=str).replace("</", "<\\/").replace("<!--", "<\\!--")

    # ── Build compact findings rows (HTML, server-side) ──────────────────────
    sev_colors_py = {
        "CRITICAL": "#ef4444", "HIGH": "#f97316",
        "MEDIUM": "#3b82f6", "LOW": "#94a3b8", "INFO": "#64748b",
    }
    compact_rows = []
    for f in sorted(findings, key=lambda x: (
        {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}.get(x.severity, 9),
        -x.hit_count,
    )):
        if not (f.timeline.first_seen and f.timeline.last_seen):
            continue
        color = sev_colors_py.get(f.severity, "#94a3b8")
        root_mark = " ★" if f.id in root_cause_ids else ""
        sec_mark = " ↳" if f.id in secondary_ids else ""
        fs = f.timeline.first_seen
        ls = f.timeline.last_seen
        first_str = fs.strftime("%m/%d %H:%M")
        last_str = ls.strftime("%H:%M") if ls.date() == fs.date() else ls.strftime("%m/%d %H:%M")
        search_text = f"{f.id} {f.name} {f.category} {f.severity} {(f.description or '')[:120]}".lower()
        compact_rows.append(
            f'<div class="tl-finding"'
            f' data-id="{_escape(f.id)}"'
            f' data-first="{fs.isoformat()}"'
            f' data-last="{ls.isoformat()}"'
            f' data-hits="{f.hit_count}"'
            f' data-searchtext="{_escape(search_text)}"'
            f' style="display:flex;align-items:center;gap:10px;padding:7px 12px;border-bottom:1px solid #1e293b;cursor:default;color:#e2e8f0;">'
            f'<span style="color:{color};font-size:10px;font-weight:700;min-width:56px;flex-shrink:0;">{f.severity}</span>'
            f'<strong style="color:{color};min-width:72px;flex-shrink:0;font-size:12px;">{_escape(f.id)}{root_mark}{sec_mark}</strong>'
            f'<span style="flex:1;font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="{_escape(f.name)}">{_escape(f.name)}</span>'
            f'<span style="color:#94a3b8;font-size:11px;min-width:68px;text-align:right;flex-shrink:0;">{f.hit_count:,} hits</span>'
            f'<span style="color:#64748b;font-size:11px;min-width:118px;text-align:right;flex-shrink:0;font-family:monospace;">{first_str} – {last_str}</span>'
            f'</div>'
        )

    compact_rows_html = "\n".join(compact_rows)
    num_entries = len(compact_rows)

    # Connectivity-impact ID sets come from product.yaml (`connectivity_impact:`)
    _disconnect_ids_js = json.dumps(list(_cfg_disconnect_ids())).replace("</", "<\\/")
    _degrade_ids_js = json.dumps(list(_cfg_degrade_ids())).replace("</", "<\\/")

    return f"""
    <div class="section" id="interactive-timeline-section">
      <h2>📊 Interactive Event Timeline</h2>
      <p style="font-size:0.85rem;color:#64748b;margin-bottom:0.5rem;">
        Click or drag on the chart to filter detections by time range. Use the search bar to filter by ID, name, or category.
      </p>

      <!-- Density chart -->
      <div id="timeline-container" style="position:relative;background:#0f172a;border-radius:8px;padding:16px 16px 8px;margin-bottom:6px;">
        <canvas id="timeline-canvas" style="width:100%;height:200px;cursor:crosshair;"></canvas>
        <div id="timeline-tooltip" style="display:none;position:absolute;background:#1e293b;border:1px solid #334155;border-radius:6px;padding:8px 12px;color:#e2e8f0;font-size:12px;pointer-events:none;z-index:10;max-width:300px;"></div>
        <div id="timeline-selection" style="display:none;position:absolute;top:16px;height:200px;background:rgba(59,130,246,0.15);border-left:2px solid #3b82f6;border-right:2px solid #3b82f6;pointer-events:none;"></div>
      </div>

      <!-- Connection state chart -->
      <div id="state-container" style="background:#0f172a;border-radius:8px;padding:8px 16px 10px;margin-bottom:10px;">
        <div style="font-size:10px;color:#475569;font-weight:700;letter-spacing:0.06em;margin-bottom:4px;">CONNECTION STATE</div>
        <canvas id="state-canvas" style="width:100%;height:72px;"></canvas>
      </div>

      <!-- Legend -->
      <div style="display:flex;gap:16px;margin-bottom:12px;font-size:12px;color:#94a3b8;">
        <span><span style="display:inline-block;width:10px;height:10px;background:#ef4444;border-radius:50%;margin-right:4px;"></span>Critical</span>
        <span><span style="display:inline-block;width:10px;height:10px;background:#f97316;border-radius:50%;margin-right:4px;"></span>High</span>
        <span><span style="display:inline-block;width:10px;height:10px;background:#3b82f6;border-radius:50%;margin-right:4px;"></span>Medium</span>
        <span><span style="display:inline-block;width:10px;height:10px;background:#94a3b8;border-radius:50%;margin-right:4px;"></span>Low/Info</span>
      </div>

      <!-- Filter bar -->
      <div style="display:flex;align-items:center;gap:8px;margin-bottom:8px;flex-wrap:wrap;">
        <input id="tl-search" type="text" placeholder="Filter by ID, name, category, IP…"
               style="flex:1;min-width:200px;background:#1e293b;border:1px solid #334155;color:#e2e8f0;border-radius:6px;padding:6px 10px;font-size:12px;outline:none;">
        <button id="tl-sort-btn"
                style="background:#1e293b;border:1px solid #334155;color:#94a3b8;border-radius:6px;padding:6px 10px;font-size:12px;cursor:pointer;white-space:nowrap;">
          ↕ Sort by occurrences ▼
        </button>
        <button id="tl-clear-btn"
                style="background:#1e293b;border:1px solid #334155;color:#64748b;border-radius:6px;padding:6px 10px;font-size:12px;cursor:pointer;">
          ✕ Clear filter
        </button>
        <span id="tl-filter-label" style="color:#94a3b8;font-size:12px;"></span>
      </div>

      <!-- Compact detections list -->
      <div id="tl-findings-list"
           style="background:#0f172a;border-radius:8px;max-height:360px;overflow-y:auto;border:1px solid #1e293b;margin-bottom:8px;">
        <div style="display:flex;gap:0;padding:6px 12px;border-bottom:2px solid #334155;font-size:10px;color:#475569;font-weight:700;letter-spacing:0.05em;position:sticky;top:0;background:#0f172a;">
          <span style="min-width:56px;flex-shrink:0;">SEV</span>
          <span style="min-width:72px;flex-shrink:0;">ID</span>
          <span style="flex:1;">DETECTION</span>
          <span style="min-width:68px;text-align:right;flex-shrink:0;">OCCURRENCES</span>
          <span style="min-width:118px;text-align:right;flex-shrink:0;">TIME RANGE</span>
        </div>
        {compact_rows_html}
      </div>
      <div style="font-size:11px;color:#475569;margin-bottom:12px;text-align:right;">
        {num_entries} detections · ★ root cause · ↳ secondary
      </div>

      <!-- Selection detail panel -->
      <div id="timeline-detail" style="background:#1e293b;border-radius:8px;padding:16px;color:#e2e8f0;display:none;">
        <h3 style="color:#f8fafc;margin:0 0 8px 0;font-size:14px;" id="detail-title">Selected: --</h3>
        <div id="detail-findings"></div>
      </div>
    </div>

    <script>
    (function() {{
      const entries = {entries_json};
      const events = {timestamps_json};
      const sevColors = {{"CRITICAL":"#ef4444","HIGH":"#f97316","MEDIUM":"#3b82f6","LOW":"#94a3b8","INFO":"#64748b"}};

      events.forEach(e => {{ e._ts = new Date(e.ts); }});
      entries.forEach(e => {{ e._first = new Date(e.first); e._last = new Date(e.last); }});

      if (!events.length) return;

      // Fast lookup by ID
      const entriesByID = {{}};
      entries.forEach(e => {{ entriesByID[e.id] = e; }});

      const allTimes = events.map(e => e._ts.getTime());
      const tMin = Math.min(...allTimes);
      const tMax = Math.max(...allTimes);
      const tRange = Math.max(1, tMax - tMin);

      // ── Canvas setup ──────────────────────────────────────────────────────
      const canvas = document.getElementById('timeline-canvas');
      const ctx = canvas.getContext('2d');
      const dpr = window.devicePixelRatio || 1;
      const selDiv = document.getElementById('timeline-selection');
      const detailDiv = document.getElementById('timeline-detail');
      const detailTitle = document.getElementById('detail-title');
      const detailFindings = document.getElementById('detail-findings');

      function resizeCanvas() {{
        const rect = canvas.parentElement.getBoundingClientRect();
        canvas.width = rect.width * dpr;
        canvas.height = 200 * dpr;
        canvas.style.width = rect.width + 'px';
        canvas.style.height = '200px';
        ctx.scale(dpr, dpr);
      }}
      resizeCanvas();

      const W = () => canvas.width / dpr;
      const H = 200;
      const padL = 50, padR = 20, padT = 20, padB = 35;
      const chartW = () => W() - padL - padR;
      const chartH = H - padT - padB;

      const numBins = 200;
      const binWidth = tRange / numBins;
      const bins = Array.from({{length: numBins}}, () => ({{total:0,critical:0,high:0,medium:0,low:0,events:[]}}));

      events.forEach(e => {{
        const idx = Math.min(numBins - 1, Math.floor((e._ts.getTime() - tMin) / binWidth));
        bins[idx].total++;
        if (e.sev === 'CRITICAL') bins[idx].critical++;
        else if (e.sev === 'HIGH') bins[idx].high++;
        else if (e.sev === 'MEDIUM') bins[idx].medium++;
        else bins[idx].low++;
        if (bins[idx].events.length < 5) bins[idx].events.push(e);
      }});

      const maxCount = Math.max(1, ...bins.map(b => b.total));

      function draw() {{
        const w = W(), cw = chartW();
        ctx.clearRect(0, 0, w, H);
        ctx.fillStyle = '#0f172a'; ctx.fillRect(0, 0, w, H);

        ctx.strokeStyle = '#1e293b'; ctx.lineWidth = 1;
        for (let i = 0; i <= 4; i++) {{
          const y = padT + (chartH * i / 4);
          ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
          ctx.fillStyle = '#64748b'; ctx.font = '10px system-ui'; ctx.textAlign = 'right';
          ctx.fillText(Math.round(maxCount * (1 - i/4)), padL - 8, y + 4);
        }}

        ctx.fillStyle = '#64748b'; ctx.font = '10px system-ui'; ctx.textAlign = 'center';
        for (let i = 0; i <= 5; i++) {{
          const x = padL + (i / 5) * cw;
          const t = new Date(tMin + (i / 5) * tRange);
          ctx.fillText(t.toLocaleString('en-US', {{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',hour12:false}}), x, H - 8);
          ctx.strokeStyle = '#1e293b'; ctx.beginPath(); ctx.moveTo(x, padT); ctx.lineTo(x, H - padB); ctx.stroke();
        }}

        const bw = cw / numBins;
        const layers = [
          {{k:'critical',c:'rgba(239,68,68,0.7)'}},{{k:'high',c:'rgba(249,115,22,0.6)'}},
          {{k:'medium',c:'rgba(59,130,246,0.5)'}},{{k:'low',c:'rgba(148,163,184,0.4)'}}
        ];
        bins.forEach((bin, i) => {{
          const x = padL + i * bw;
          let yo = 0;
          layers.forEach(l => {{
            if (bin[l.k] > 0) {{
              const bh = (bin[l.k] / maxCount) * chartH;
              ctx.fillStyle = l.c;
              ctx.fillRect(x, padT + chartH - yo - bh, bw - 1, bh);
              yo += bh;
            }}
          }});
        }});

        ctx.strokeStyle = '#e2e8f0'; ctx.lineWidth = 1.5; ctx.beginPath();
        bins.forEach((bin, i) => {{
          const x = padL + (i + 0.5) * bw;
          const y = padT + chartH - (bin.total / maxCount) * chartH;
          i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
        }});
        ctx.stroke();

        ctx.save(); ctx.translate(12, padT + chartH / 2); ctx.rotate(-Math.PI / 2);
        ctx.fillStyle = '#94a3b8'; ctx.font = '11px system-ui'; ctx.textAlign = 'center';
        ctx.fillText('Events', 0, 0); ctx.restore();
      }}
      draw();

      // ── Connection state chart ────────────────────────────────────────────
      const stateCanvas = document.getElementById('state-canvas');
      if (stateCanvas) {{
        const sctx = stateCanvas.getContext('2d');
        function resizeState() {{
          const rect = stateCanvas.parentElement.getBoundingClientRect();
          stateCanvas.width = rect.width * dpr;
          stateCanvas.height = 72 * dpr;
          stateCanvas.style.width = rect.width + 'px';
          stateCanvas.style.height = '72px';
          sctx.scale(dpr, dpr);
        }}
        resizeState();

        // Classify each event by connection impact (from product.yaml connectivity_impact)
        const disconnIds = new Set({_disconnect_ids_js});
        const degradeIds = new Set({_degrade_ids_js});

        // Build state per bin: 0=disconnected, 0.4=degraded, 1=OK (null=no events)
        const stateBins = new Array(numBins).fill(null);
        events.forEach(e => {{
          const idx = Math.min(numBins - 1, Math.floor((e._ts.getTime() - tMin) / binWidth));
          let score;
          if (disconnIds.has(e.id))      score = 0.0;
          else if (degradeIds.has(e.id)) score = 0.35;
          else if (e.sev === 'CRITICAL') score = 0.1;
          else if (e.sev === 'HIGH')     score = 0.45;
          else                           score = 0.75;
          if (stateBins[idx] === null || score < stateBins[idx]) stateBins[idx] = score;
        }});

        function drawState() {{
          const sw = stateCanvas.width / dpr;
          const sh = 72;
          const spT = 6, spB = 18, sChartH = sh - spT - spB;
          const sCW = sw - padL - padR;
          sctx.clearRect(0, 0, sw, sh);
          sctx.fillStyle = '#0f172a'; sctx.fillRect(0, 0, sw, sh);

          // Guide lines + labels
          const guides = [{{label:'OK', score:1}}, {{label:'Degraded', score:0.5}}, {{label:'Down', score:0}}];
          guides.forEach(g => {{
            const y = spT + (1 - g.score) * sChartH;
            sctx.strokeStyle = '#1e293b'; sctx.lineWidth = 1;
            sctx.beginPath(); sctx.moveTo(padL, y); sctx.lineTo(sw - padR, y); sctx.stroke();
            sctx.fillStyle = '#475569'; sctx.font = '9px system-ui'; sctx.textAlign = 'right';
            sctx.fillText(g.label, padL - 4, y + 3);
          }});

          // X-axis time labels (4 ticks)
          sctx.fillStyle = '#475569'; sctx.font = '9px system-ui'; sctx.textAlign = 'center';
          for (let i = 0; i <= 4; i++) {{
            const x = padL + (i / 4) * sCW;
            const t = new Date(tMin + (i / 4) * tRange);
            sctx.fillText(t.toLocaleString('en-US', {{hour:'2-digit',minute:'2-digit',hour12:false}}), x, sh - 4);
          }}

          // Fill bars per bin
          const bw = sCW / numBins;
          stateBins.forEach((score, i) => {{
            if (score === null) return;
            const x = padL + i * bw;
            const y = spT + (1 - score) * sChartH;
            const h = spT + sChartH - y;
            const c = score < 0.2 ? 'rgba(239,68,68,0.75)'
                    : score < 0.5 ? 'rgba(249,115,22,0.7)'
                    :               'rgba(234,179,8,0.55)';
            sctx.fillStyle = c;
            sctx.fillRect(x, y, bw - 1, h);
          }});

          // State line
          sctx.strokeStyle = '#e2e8f0'; sctx.lineWidth = 1.5;
          let started = false; sctx.beginPath();
          stateBins.forEach((score, i) => {{
            if (score === null) {{ started = false; return; }}
            const x = padL + (i + 0.5) * bw;
            const y = spT + (1 - score) * sChartH;
            started ? sctx.lineTo(x, y) : (sctx.moveTo(x, y), started = true);
          }});
          sctx.stroke();
        }}
        drawState();
        window.addEventListener('resize', () => {{ resizeState(); drawState(); }});
      }}

      // ── Shared helper: render detail panel for one or more entries ────────
      function escHtml(s) {{
        return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
      }}

      function renderDetail(active, titleText) {{
        detailTitle.textContent = titleText;
        let html = '';
        active.sort((a, b) => {{
          const o = {{"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}};
          return (o[a.severity]||9) - (o[b.severity]||9);
        }});
        active.forEach(e => {{
          const c = sevColors[e.severity] || '#94a3b8';
          html += '<div style="border-left:3px solid ' + c + ';padding:10px 12px;margin:6px 0;background:#0f172a;border-radius:0 6px 6px 0;">';
          html += '<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:4px;">';
          html += '<strong style="color:' + c + ';font-size:13px;">' + escHtml(e.id) + '</strong>';
          html += '<span style="font-size:11px;color:#64748b;">' + e.severity + ' · ' + e.hits + ' hits · ' + escHtml(e.category) + '</span></div>';
          html += '<div style="font-size:13px;margin-top:4px;">' + escHtml(e.name) + '</div>';
          if (e.description) html += '<div style="font-size:11px;color:#94a3b8;margin-top:4px;">' + escHtml(e.description) + '</div>';
          if (e.fixes && e.fixes.length) {{
            html += '<div style="margin-top:6px;font-size:11px;">';
            e.fixes.forEach(fix => {{ html += '<div style="color:#6ee7b7;margin-top:2px;">→ ' + escHtml(fix) + '</div>'; }});
            html += '</div>';
          }}
          if (e.lines && e.lines.length) {{
            html += '<div style="margin-top:8px;">';
            html += '<div style="font-size:10px;color:#64748b;font-weight:700;letter-spacing:0.05em;margin-bottom:4px;">MATCHED LOG LINES (' + e.lines.length + ' of ' + e.hits + ')</div>';
            html += '<div style="max-height:400px;overflow-y:auto;background:#020617;border-radius:4px;border:1px solid #1e293b;padding:6px 8px;">';
            e.lines.forEach(line => {{
              html += '<div style="font-size:10px;font-family:\'SF Mono\',\'Fira Code\',monospace;color:#94a3b8;padding:2px 0;border-bottom:1px solid #0f172a;word-break:break-all;">' + escHtml(line) + '</div>';
            }});
            html += '</div></div>';
          }}
          html += '</div>';
        }});
        detailFindings.innerHTML = html;
        detailDiv.style.display = 'block';
      }}

      // ── Filter logic for compact list ─────────────────────────────────────
      const findingsListEl = document.getElementById('tl-findings-list');
      const allTlRows = findingsListEl ? Array.from(findingsListEl.querySelectorAll('.tl-finding')) : [];
      let currentT1 = null, currentT2 = null;
      let sortDesc = true;

      function applyFilters() {{
        const q = ((document.getElementById('tl-search') || {{}}).value || '').toLowerCase().trim();
        let shown = 0;
        allTlRows.forEach(function(el) {{
          let visible = true;
          if (currentT1 !== null && currentT2 !== null) {{
            const f = new Date(el.dataset.first).getTime();
            const l = new Date(el.dataset.last).getTime();
            if (!(f <= currentT2 && l >= currentT1)) visible = false;
          }}
          if (visible && q) {{
            if (!(el.dataset.searchtext || '').toLowerCase().includes(q)) visible = false;
          }}
          el.style.display = visible ? '' : 'none';
          if (visible) shown++;
        }});
        const label = document.getElementById('tl-filter-label');
        if (label) {{
          label.textContent = (currentT1 !== null || q)
            ? shown + ' of ' + allTlRows.length + ' shown' : '';
        }}
      }}

      // ── Exported globals ──────────────────────────────────────────────────
      window.tlFilterByFinding = function(t1ms, t2ms) {{
        currentT1 = t1ms; currentT2 = t2ms;
        applyFilters();
      }};

      window.tlClearFilter = function() {{
        currentT1 = null; currentT2 = null;
        const s = document.getElementById('tl-search');
        if (s) s.value = '';
        applyFilters();
        selDiv.style.display = 'none';
        detailDiv.style.display = 'none';
      }};

      // ── Filter bar events ─────────────────────────────────────────────────
      const searchEl = document.getElementById('tl-search');
      if (searchEl) searchEl.addEventListener('input', applyFilters);

      const sortBtn = document.getElementById('tl-sort-btn');
      if (sortBtn) sortBtn.addEventListener('click', function() {{
        allTlRows.sort((a, b) => {{
          const ha = parseInt(a.dataset.hits) || 0, hb = parseInt(b.dataset.hits) || 0;
          return sortDesc ? hb - ha : ha - hb;
        }});
        sortDesc = !sortDesc;
        allTlRows.forEach(r => findingsListEl.appendChild(r));
        sortBtn.textContent = '↕ Sort by occurrences ' + (sortDesc ? '▼' : '▲');
      }});

      const clearBtn = document.getElementById('tl-clear-btn');
      if (clearBtn) clearBtn.addEventListener('click', () => window.tlClearFilter());

      // ── Canvas hover tooltip ──────────────────────────────────────────────
      const tooltip = document.getElementById('timeline-tooltip');
      canvas.addEventListener('mousemove', function(e) {{
        const rect = canvas.getBoundingClientRect();
        const mx = e.clientX - rect.left;
        const binIdx = Math.floor((mx - padL) / (chartW() / numBins));
        if (binIdx < 0 || binIdx >= numBins) {{ tooltip.style.display = 'none'; return; }}
        const bin = bins[binIdx];
        const t = new Date(tMin + (binIdx + 0.5) * binWidth);
        let html = '<strong>' + t.toLocaleString('en-US', {{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}}) + '</strong><br>';
        html += 'Events: ' + bin.total;
        if (bin.critical) html += ' <span style="color:#ef4444">(' + bin.critical + ' crit)</span>';
        if (bin.high) html += ' <span style="color:#f97316">(' + bin.high + ' high)</span>';
        html += '<br>';
        bin.events.forEach(ev => {{
          const safeId = String(ev.id || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
          html += '<span style="color:' + (sevColors[ev.sev]||'#94a3b8') + '">' + safeId + '</span> ';
        }});
        tooltip.innerHTML = html;
        tooltip.style.display = 'block';
        tooltip.style.left = Math.min(mx + 10, rect.width - 200) + 'px';
        tooltip.style.top = (e.clientY - rect.top - 60) + 'px';
      }});
      canvas.addEventListener('mouseleave', () => {{ tooltip.style.display = 'none'; }});

      // ── Canvas click/drag: select time range ──────────────────────────────
      let selStart = null;

      canvas.addEventListener('mousedown', function(e) {{
        const rect = canvas.getBoundingClientRect();
        selStart = e.clientX - rect.left;
        selDiv.style.left = (selStart + 16) + 'px';
        selDiv.style.width = '0px';
        selDiv.style.display = 'block';
      }});

      canvas.addEventListener('mousemove', function(e) {{
        if (selStart === null) return;
        const rect = canvas.getBoundingClientRect();
        const mx = e.clientX - rect.left;
        selDiv.style.left = (Math.min(selStart, mx) + 16) + 'px';
        selDiv.style.width = Math.abs(mx - selStart) + 'px';
      }});

      canvas.addEventListener('mouseup', function(e) {{
        if (selStart === null) return;
        const rect = canvas.getBoundingClientRect();
        const mx = e.clientX - rect.left;
        const x1 = Math.min(selStart, mx), x2 = Math.max(selStart, mx);
        selStart = null;
        const cw = chartW();

        const tFrac1 = Math.max(0, (x1 - padL) / cw);
        const tFrac2 = Math.min(1, (x2 - padL) / cw);
        const t1 = tMin + tFrac1 * tRange, t2 = tMin + tFrac2 * tRange;
        const tStart = (x2 - x1 < 5) ? t1 - tRange * 0.02 : t1;
        const tEnd   = (x2 - x1 < 5) ? t1 + tRange * 0.02 : t2;

        // Filter compact list
        currentT1 = tStart; currentT2 = tEnd;
        applyFilters();

        // Show detail panel
        const active = entries.filter(e => e._first.getTime() <= tEnd && e._last.getTime() >= tStart);
        if (!active.length) {{ detailDiv.style.display = 'none'; return; }}

        const fmt = d => new Date(d).toLocaleString('en-US', {{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',hour12:false}});
        renderDetail(active, 'Selected: ' + fmt(tStart) + ' — ' + fmt(tEnd) + ' (' + active.length + ' detections)');
      }});

      // ── Click on compact row → show detail for that finding ───────────────
      allTlRows.forEach(function(row) {{
        row.style.cursor = 'pointer';
        row.addEventListener('mouseenter', function() {{ this.style.background = '#1e293b'; }});
        row.addEventListener('mouseleave', function() {{ this.style.background = ''; }});
        row.addEventListener('click', function() {{
          const entry = entriesByID[this.dataset.id];
          if (!entry) return;
          renderDetail([entry], entry.id + ' — ' + entry.name + ' (' + entry.hits + ' occurrences)');
          detailDiv.scrollIntoView({{behavior:'smooth', block:'nearest'}});
        }});
      }});

      window.addEventListener('resize', () => {{ resizeCanvas(); draw(); }});
    }})();
    </script>
    """
