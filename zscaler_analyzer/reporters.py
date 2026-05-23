"""
Report generators for the Log Analyzer.

Includes HTML, plain-text, and JSON report generators, along with
helper utilities for OS inference, fix adaptation, SVG diagrams,
timeline visualization, and source coverage analysis.
"""
from __future__ import annotations

import os
import re
import json
import datetime
import collections
from typing import Dict, List, Optional, Set, Tuple, TYPE_CHECKING

from .constants import (
    VERSION, SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SEV_LOW, SEV_INFO,
    SEVERITY_ORDER, BROAD_CATEGORY_MAP, BROAD_CATEGORY_ORDER,
    BROAD_CATEGORY_ICONS, BROAD_CATEGORY_DESCRIPTIONS,
)
from .product_config import (
    product_name as _cfg_product_name,
    product_full_name as _cfg_product_full_name,
    analyzer_name as _cfg_analyzer_name,
    report_title as _cfg_report_title,
    author as _cfg_author,
    source_coverage_buckets as _cfg_source_coverage,
    os_detection_markers as _cfg_os_markers,
)
from .utils import _log, _escape

from .findings import Finding
from .collectors import LogCollector, SystemInfo
from .analysis import Statistics, RootCauseCorrelator
from .loaders import DETECTIONS_VERSION

# Import SVG and diagram builders
from .reporters_svg import (
    _build_cause_effect_diagram_svg,
    _build_network_flow_diagram_svg,
    _build_global_timeline_svg,
    _build_interactive_timeline,
)

# Import trace analysis builder
from .reporters_trace import _build_trace_analysis_html

# Import traffic routing summary builder
from .reporters_bypass_intel import build_traffic_routing_html as _build_traffic_routing_html

try:
    from .template_renderer import render_html_report as render_report_template
    TEMPLATE_RENDERER_AVAILABLE = True
except ImportError:
    TEMPLATE_RENDERER_AVAILABLE = False


# ──────────────────────────────────────────────────────────────────────────────
#  REPORT GENERATOR — HTML
# ──────────────────────────────────────────────────────────────────────────────

SEV_COLORS: Dict[str, str] = {
    SEV_CRITICAL: "#dc2626",
    SEV_HIGH:     "#ea580c",
    SEV_MEDIUM:   "#d97706",
    SEV_LOW:      "#2563eb",
    SEV_INFO:     "#64748b",
}

SEV_BG: Dict[str, str] = {
    SEV_CRITICAL: "#fef2f2",
    SEV_HIGH:     "#fff7ed",
    SEV_MEDIUM:   "#fffbeb",
    SEV_LOW:      "#eff6ff",
    SEV_INFO:     "#f8fafc",
}

# Fine-grained category → icon map is now loaded from product.yaml at import
# time (fine_category_icons key). This dict is left in place as a cache so
# reporters can do O(1) lookups. If product.yaml changes, restart the process.
from .product_config import fine_category_icons as _cfg_fine_cat_icons
CAT_ICONS: Dict[str, str] = _cfg_fine_cat_icons() or {
    # Bare-minimum fallback if product.yaml lacks `fine_category_icons:`
    "Disconnect": "⚡", "Authentication": "🔐", "DNS": "🌐",
    "Network": "🔌", "Sleep/Wake": "💤", "ZPA": "🔒", "ZIA": "🛡️",
    "System": "⚙️", "Performance": "📊", "VPN": "🔐",
}


# _escape is imported from .utils


def _format_window(hours) -> str:
    """Format the analysis window for display. Picks the unit that makes the
    number readable: '30 seconds', '5 minutes', '48 hours', '7 days'. Used
    in the report header so sub-hour windows from the GUI don't render as
    e.g. '0.0083 hours'."""
    try:
        h = float(hours)
    except (TypeError, ValueError):
        return f"{hours} hours"
    if h <= 0:
        return f"{hours} hours"
    if h >= 48 and h % 24 == 0:
        days = int(h // 24)
        return f"{days} day{'s' if days != 1 else ''}"
    if h >= 1:
        n = int(h) if h == int(h) else round(h, 2)
        return f"{n} hour{'s' if n != 1 else ''}"
    minutes = h * 60
    if minutes >= 1:
        n = int(minutes) if minutes == int(minutes) else round(minutes, 2)
        return f"{n} minute{'s' if n != 1 else ''}"
    seconds = h * 3600
    n = int(seconds) if seconds == int(seconds) else round(seconds, 2)
    return f"{n} second{'s' if n != 1 else ''}"


# ──────────────────────────────────────────────────────────────────────────────
#  PLATFORM-AWARE FIX ADAPTATION
#  Detects the OS from log content and rewrites fixes so the relevant platform's
#  commands are shown first, with other platforms collapsed or de-emphasized.
# ──────────────────────────────────────────────────────────────────────────────

def _infer_os_from_lines(lines: List[Tuple[str, str]]) -> str:
    """Infer the source OS from log line content. Returns 'windows', 'macos', 'linux', or 'unknown'.

    Uses weighted scoring — some markers are highly specific (e.g., 'Platform: macOS')
    and get a big boost, while generic domain names are excluded to avoid false positives.
    """
    win_score = mac_score = linux_score = 0
    # Sample more lines — spread across the whole dataset for better accuracy
    total = len(lines)
    if total <= 5000:
        sample = lines
    else:
        # Take first 2000, last 1000, and 2000 from middle
        mid = total // 2
        sample = lines[:2000] + lines[mid-1000:mid+1000] + lines[-1000:]

    for _src, line in sample:
        ll = line.lower()

        # ── Strong macOS indicators (high weight) ──
        if any(w in ll for w in ('platform:      macos', 'platform: macos',
                                  'macintosh version', 'platform:        macos')):
            mac_score += 10
        if any(w in ll for w in ('com.apple.', 'darwin', ' macos ', 'sw_vers',
                                  'launchd', 'unified_log', 'log show', 'keychain',
                                  'systemextension', 'caffeinate', 'pmset',
                                  'mdsresponder', 'nefilter', '/applications/',
                                  'user-agent: macintosh', 'ztunnel/1.0',
                                  'os version:      macos', 'arm64e')):
            mac_score += 1

        # ── Strong Windows indicators (high weight) ──
        if any(w in ll for w in ('microsoft-windows-wlan', 'eventid=',
                                  'windows event', 'wlan-autoconfig',
                                  'get-winevent', 'powershell')):
            win_score += 10
        if any(w in ll for w in ('c:\\program files', 'c:\\programdata',
                                  'hklm\\', 'sc query', 'wevtutil',
                                  'windows 10', 'windows 11',
                                  'zsawdrv', 'npcap', 'wfp ',
                                  '\\appdata\\', '.dll ')):
            win_score += 1
        # Avoid false positives: don't count '.exe' (too common in URLs)
        # and don't count 'windows.net' (Azure domain)

        # ── Linux indicators ──
        if any(w in ll for w in ('journalctl', 'systemctl', 'kern.log',
                                  'networkmanager', 'systemd', 'dmesg',
                                  '/var/log/syslog', '/etc/resolv.conf')):
            linux_score += 1

    # Also check source file extensions for platform clues
    src_ext_mac = sum(1 for src, _ in sample if src.endswith(('.diag', '.snapshot', '.logarchive')))
    src_ext_win = sum(1 for src, _ in sample if src.endswith(('.evtx',)) or 'eventlog' in src.lower())
    mac_score += src_ext_mac * 5
    win_score += src_ext_win * 5

    if win_score > mac_score and win_score > linux_score and win_score >= 2:
        return "windows"
    if mac_score > win_score and mac_score > linux_score and mac_score >= 2:
        return "macos"
    if linux_score > win_score and linux_score > mac_score and linux_score >= 2:
        return "linux"
    return "unknown"


# Platform label patterns used to split multi-platform fix strings
_PLATFORM_LABELS = {
    "windows": ["windows", "win "],
    "macos":   ["macos", "mac "],
    "linux":   ["linux"],
}


def _adapt_fixes_for_os(fixes: List[str], detected_os: str) -> List[str]:
    """Rewrite fix strings so the detected platform's commands appear first.

    Handles two formats:
    1. Multi-platform fixes separated by ' / ' (e.g., 'macOS: X / Windows: Y / Linux: Z')
       → Extracts detected platform's portion first, shows others as secondary.
    2. Platform-prefixed fixes (e.g., 'Windows: Run netsh ...', 'macOS: System Settings ...')
       → Sorts so detected platform's fixes appear first; other platform fixes move to end.

    Generic (non-platform-specific) fixes are always included.
    """
    if detected_os == "unknown":
        return fixes

    # ── Strategy 1: Separate platform-prefixed fixes vs generic, then reorder ──
    primary_fixes: List[str] = []
    other_platform_fixes: List[str] = []
    generic_fixes: List[str] = []

    for fix in fixes:
        fix_lower = fix.lower().lstrip()

        # Check if this is a multi-platform fix with ' / ' separators (legacy format)
        if ' / ' in fix and any(
            lbl in fix_lower for labels in _PLATFORM_LABELS.values() for lbl in labels
        ):
            segments = [s.strip() for s in fix.split(' / ')]
            primary_segs = []
            other_segs = []
            generic_segs = []

            for seg in segments:
                seg_lower = seg.lower()
                is_platform_specific = False
                for plat, labels in _PLATFORM_LABELS.items():
                    if any(seg_lower.startswith(lbl) or seg_lower.startswith('`' + lbl) for lbl in labels):
                        is_platform_specific = True
                        if plat == detected_os:
                            primary_segs.append(seg)
                        else:
                            other_segs.append(seg)
                        break
                if not is_platform_specific:
                    generic_segs.append(seg)

            if primary_segs:
                result = ' / '.join(primary_segs + generic_segs)
                if other_segs:
                    result += f" (Other platforms: {' / '.join(other_segs)})"
                primary_fixes.append(result)
            else:
                # No platform-specific segment for the detected OS – keep this as a
                # generic multi-platform fix without duplicating segments.
                result = ' / '.join(generic_segs) if generic_segs else fix
                generic_fixes.append(result)
            continue

        # Check if the fix starts with a platform prefix like "Windows:" or "macOS:"
        matched_platform = None
        for plat, labels in _PLATFORM_LABELS.items():
            if any(fix_lower.startswith(lbl + ":") or fix_lower.startswith(lbl + " :") for lbl in labels):
                matched_platform = plat
                break

        if matched_platform is not None:
            if matched_platform == detected_os:
                primary_fixes.append(fix)
            else:
                other_platform_fixes.append(fix)
        else:
            generic_fixes.append(fix)

    # Return: detected platform fixes first, then generic, then other platforms
    result = primary_fixes + generic_fixes
    if other_platform_fixes:
        result.extend(other_platform_fixes)
    return result


def _summarize_source_coverage(collector: LogCollector) -> Dict[str, object]:
    """Build a compact source-coverage summary for report transparency."""
    buckets: Dict[str, int] = collections.Counter()

    # Load product-specific source coverage buckets from config
    coverage_cfg = _cfg_source_coverage()
    product_label = _cfg_product_name()

    for fp in collector.log_files:
        b = os.path.basename(fp).lower()
        ext = os.path.splitext(b)[1]
        # Match against product-configured buckets
        for bucket_def in coverage_cfg:
            bucket_name = bucket_def.get("bucket", "other")
            for pat in bucket_def.get("patterns", []):
                if pat.lower() in b:
                    buckets[bucket_name] += 1
                    break
        # Always classify by extension (product-agnostic)
        if ext in (".evtx",) or (ext == ".csv" and "event" in b):
            buckets["windows_event_exports"] += 1
        if ext == ".logarchive" or "unified_log" in b or "log_show" in b:
            buckets["macos_unified_exports"] += 1
        if b.startswith(("syslog", "messages", "kern.log", "auth.log", "daemon.log", "networkmanager", "journal")):
            buckets["linux_syslog_exports"] += 1
        if ext in (".pcap", ".pcapng", ".cap", ".etl"):
            buckets["packet_captures"] += 1
        if ext in (".diag", ".snapshot"):
            buckets["diagnostic_artifacts"] += 1
        if ext in (".db", ".sqlite", ".sqlite3"):
            buckets["sqlite_artifacts"] += 1

    has_system_logs = (
        len(collector.unified_lines) > 0
        or buckets["windows_event_exports"] > 0
        or buckets["macos_unified_exports"] > 0
        or buckets["linux_syslog_exports"] > 0
    )
    missing: List[str] = []
    if buckets.get("product_logs", 0) == 0:
        missing.append(f"{product_label} client/tunnel logs")
    if not has_system_logs:
        missing.append("OS system logs (unified/event/syslog)")
    if buckets["packet_captures"] == 0:
        missing.append("Packet captures (optional, for deep network proof)")

    return {
        "bucket_counts": dict(buckets),
        "has_system_logs": has_system_logs,
        "missing_recommended_sources": missing,
        "total_files": len(collector.log_files),
        "unified_lines": len(collector.unified_lines),
    }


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


def _build_interactive_timeline(
    findings: List[Finding],
    root_cause_ids=None,
    secondary_ids=None,
    findings_detail_html: str = "",
    all_lines: List[Tuple] = None,
) -> str:
    """Build the combined interactive timeline chart + embedded expandable findings list.

    The returned section contains:
    1. A stacked-bar density chart (brushable for time filtering)
    2. A filterable list of all findings — each row expands to show
       matched log lines with source file labels for identifiability.
    3. The full rich findings accordion (findings_detail_html) embedded at the bottom.
    """
    if root_cause_ids is None:
        root_cause_ids = set()
    if secondary_ids is None:
        secondary_ids = set()

    _SEV_CSS = {
        "CRITICAL": "#ef4444", "HIGH": "#f97316",
        "MEDIUM": "#3b82f6", "LOW": "#94a3b8", "INFO": "#64748b",
    }
    _SEV_ORD = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

    # Severity summary pills
    sev_counts = collections.Counter(f.severity for f in findings)
    sev_summary = "".join(
        f'<span class="sev-badge sev-{sev.lower()}">{sev}: {sev_counts[sev]}</span>'
        for sev in [SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SEV_LOW, SEV_INFO]
        if sev_counts.get(sev)
    )

    if not findings:
        return (
            '<div class="section" id="interactive-timeline-section">'
            '<h2>📊 Event Timeline &amp; Findings</h2>'
            '<div class="no-findings">✅ No issues detected in the analyzed logs.</div>'
            '</div>'
        )

    staleness_html = _build_staleness_summary_html(findings)

    # Sort: severity first, then chronologically
    sorted_findings = sorted(
        findings,
        key=lambda f: (_SEV_ORD.get(f.severity, 9), f.timeline.first_seen or datetime.datetime.max),
    )

    # ── Chart data ────────────────────────────────────────────────────────────
    chart_entries = []
    for f in sorted_findings:
        if f.timeline.first_seen and f.timeline.last_seen:
            chart_entries.append({
                "id": f.id,
                "severity": f.severity,
                "first": f.timeline.first_seen.isoformat(),
                "last": f.timeline.last_seen.isoformat(),
                "hits": f.hit_count,
            })

    from .timeline import _extract_timestamp
    all_timestamps: list = []
    for f in sorted_findings:
        if not f.timeline.first_seen:
            continue
        extracted = []
        for src, line in f.matched_lines[:200]:
            ts = _extract_timestamp(line) if isinstance(line, str) else None
            if ts:
                extracted.append({"ts": ts.isoformat(), "sev": f.severity, "id": f.id})
        if extracted:
            all_timestamps.extend(extracted)
        else:
            # Synthesise evenly-spaced points so the chart always reflects real hit count
            span = (f.timeline.last_seen - f.timeline.first_seen).total_seconds()
            n = min(f.hit_count, 50)
            if n > 0:
                step = max(span / n, 1)
                for i in range(n):
                    synthetic_ts = f.timeline.first_seen + datetime.timedelta(seconds=i * step)
                    all_timestamps.append({
                        "ts": synthetic_ts.isoformat(),
                        "sev": f.severity,
                        "id": f.id,
                        "synthetic": True,
                    })

    has_chart = bool(chart_entries)
    entries_json = json.dumps(chart_entries, default=str)
    timestamps_json = json.dumps(all_timestamps[:5000], default=str)
    n_findings = len(findings)

    # ── Compact expandable findings list ──────────────────────────────────────
    finding_rows: List[str] = []
    for f in sorted_findings:
        sev_color = _SEV_CSS.get(f.severity, "#94a3b8")

        badges: List[str] = []
        if f.id in root_cause_ids:
            badges.append('<span class="root-badge">ROOT CAUSE</span>')
        elif f.id in secondary_ids:
            badges.append('<span class="sec-badge">SECONDARY</span>')
        if f.timeline.staleness_status == "STALE":
            badges.append('<span class="stale-badge">⏰ STALE</span>')
        elif f.timeline.staleness_status == "POSSIBLY_RESOLVED":
            badges.append('<span class="resolved-badge">🔄 POSSIBLY RESOLVED</span>')

        # Time range label
        time_label = ""
        if f.timeline.first_seen:
            fs = f.timeline.first_seen.strftime("%Y-%m-%d %H:%M")
            if f.timeline.last_seen and f.timeline.last_seen != f.timeline.first_seen:
                # Same day → show only time for last_seen
                if f.timeline.last_seen.date() == f.timeline.first_seen.date():
                    time_label = f"{fs} → {f.timeline.last_seen.strftime('%H:%M')}"
                else:
                    time_label = f"{fs} → {f.timeline.last_seen.strftime('%Y-%m-%d %H:%M')}"
            else:
                time_label = fs

        # Fixes list
        fixes_html = ""
        if f.fixes:
            items = "".join(f'<li>{_escape(fix)}</li>' for fix in f.fixes[:5])
            fixes_html = (
                '<div class="tl-fixes">'
                '<strong>Recommended Actions:</strong>'
                f'<ul>{items}</ul>'
                '</div>'
            )

        # Matched log lines with source labels
        log_lines_html = ""
        if f.matched_lines:
            shown = f.matched_lines[:30]
            total_hits = f.hit_count
            count_lbl = (
                f"showing {len(shown)} of {total_hits:,}"
                if total_hits > len(shown) else str(len(shown))
            )
            rows_html = ""
            for src, line in shown:
                src_name = _escape(os.path.basename(src) if src else "unknown")
                line_text = _escape(str(line)[:500])
                rows_html += (
                    f'<div class="tl-log-row">'
                    f'<span class="tl-log-src">{src_name}</span>'
                    f'<span class="tl-log-line">{line_text}</span>'
                    f'</div>'
                )
            log_lines_html = (
                f'<div class="tl-logs">'
                f'<div class="tl-logs-hdr">📄 Matched Log Lines ({count_lbl})</div>'
                f'<div class="tl-logs-body">{rows_html}</div>'
                f'</div>'
            )

        first_iso = f.timeline.first_seen.isoformat() if f.timeline.first_seen else ""
        last_iso = f.timeline.last_seen.isoformat() if f.timeline.last_seen else ""
        meta = f'{f.hit_count:,} hit{"s" if f.hit_count != 1 else ""}'
        if time_label:
            meta += f' · {_escape(time_label)}'

        finding_rows.append(
            f'<details class="tl-finding" data-id="{_escape(f.id)}" '
            f'data-first="{first_iso}" data-last="{last_iso}">'
            f'<summary class="tl-finding-summary">'
            f'<span class="tl-sev-pill" style="background:{sev_color}">{f.severity}</span>'
            f'<code class="tl-finding-id">{_escape(f.id)}</code>'
            f'<span class="tl-finding-name">{_escape(f.name)}</span>'
            f'<span class="tl-finding-meta">{meta}</span>'
            f'{"".join(badges)}'
            f'</summary>'
            f'<div class="tl-finding-body">'
            f'<p class="tl-finding-desc">{_escape(f.description or "")}</p>'
            f'{fixes_html}'
            f'{log_lines_html}'
            f'</div>'
            f'</details>'
        )

    findings_list_html = "\n".join(finding_rows)

    # ── Full detail accordion (rich per-finding content) ─────────────────────
    detail_section = ""
    if findings_detail_html:
        detail_section = (
            '<div id="tl-full-details" style="margin-top:2rem;border-top:2px solid #e2e8f0;padding-top:1.5rem;">'
            '<h3 style="margin-bottom:1rem;color:#1e293b;">🔍 Full Finding Details</h3>'
            + findings_detail_html +
            '</div>'
        )

    # ── Chart HTML block ──────────────────────────────────────────────────────
    chart_html = ""
    if has_chart:
        chart_html = f"""
      <p style="font-size:0.85rem;color:#64748b;margin-bottom:0.5rem;">
        Click/drag the chart to filter findings by time range.
      </p>
      <div id="timeline-container" style="position:relative;background:#0f172a;border-radius:8px;padding:16px;margin-bottom:12px;">
        <canvas id="timeline-canvas" style="width:100%;height:220px;cursor:crosshair;"></canvas>
        <div id="timeline-tooltip" style="display:none;position:absolute;background:#1e293b;border:1px solid #334155;border-radius:6px;padding:8px 12px;color:#e2e8f0;font-size:12px;pointer-events:none;z-index:10;max-width:300px;"></div>
        <div id="timeline-selection" style="display:none;position:absolute;top:16px;height:220px;background:rgba(59,130,246,0.15);border-left:2px solid #3b82f6;border-right:2px solid #3b82f6;pointer-events:none;"></div>
      </div>
      <div id="timeline-legend" style="display:flex;gap:16px;margin-bottom:8px;font-size:12px;color:#94a3b8;">
        <span><span style="display:inline-block;width:10px;height:10px;background:#ef4444;border-radius:50%;margin-right:4px;"></span>Critical</span>
        <span><span style="display:inline-block;width:10px;height:10px;background:#f97316;border-radius:50%;margin-right:4px;"></span>High</span>
        <span><span style="display:inline-block;width:10px;height:10px;background:#3b82f6;border-radius:50%;margin-right:4px;"></span>Medium</span>
        <span><span style="display:inline-block;width:10px;height:10px;background:#94a3b8;border-radius:50%;margin-right:4px;"></span>Low/Info</span>
      </div>"""

    # ── Chart JS ──────────────────────────────────────────────────────────────
    chart_js = ""
    if has_chart:
        chart_js = f"""
    <script>
    (function() {{
      const entries = {entries_json};
      const events = {timestamps_json};
      const sevColors = {{"CRITICAL":"#ef4444","HIGH":"#f97316","MEDIUM":"#3b82f6","LOW":"#94a3b8","INFO":"#64748b"}};

      events.forEach(e => e._ts = new Date(e.ts));
      entries.forEach(e => {{ e._first = new Date(e.first); e._last = new Date(e.last); }});

      if (!events.length) return;

      const allTimes = events.map(e => e._ts.getTime());
      const tMin = Math.min(...allTimes);
      const tMax = Math.max(...allTimes);
      const tRange = Math.max(1, tMax - tMin);

      const canvas = document.getElementById('timeline-canvas');
      const ctx = canvas.getContext('2d');
      const dpr = window.devicePixelRatio || 1;

      function resizeCanvas() {{
        const rect = canvas.parentElement.getBoundingClientRect();
        canvas.width = rect.width * dpr;
        canvas.height = 220 * dpr;
        canvas.style.width = rect.width + 'px';
        canvas.style.height = '220px';
        ctx.scale(dpr, dpr);
      }}
      resizeCanvas();

      const W = canvas.width / dpr;
      const H = 220;
      const padL = 50, padR = 20, padT = 20, padB = 40;
      const chartW = W - padL - padR;
      const chartH = H - padT - padB;

      const numBins = Math.min(Math.floor(chartW), 200);
      const binWidth = tRange / numBins;
      const bins = Array.from({{length: numBins}}, () => ({{total:0, critical:0, high:0, medium:0, low:0, events:[]}}));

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
        ctx.clearRect(0, 0, W, H);
        ctx.fillStyle = '#0f172a';
        ctx.fillRect(0, 0, W, H);

        ctx.strokeStyle = '#1e293b';
        ctx.lineWidth = 1;
        for (let i = 0; i <= 4; i++) {{
          const y = padT + (chartH * i / 4);
          ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(W - padR, y); ctx.stroke();
          const val = Math.round(maxCount * (1 - i / 4));
          ctx.fillStyle = '#64748b'; ctx.font = '10px system-ui';
          ctx.textAlign = 'right'; ctx.fillText(val, padL - 8, y + 4);
        }}

        ctx.fillStyle = '#64748b'; ctx.font = '10px system-ui'; ctx.textAlign = 'center';
        for (let i = 0; i <= 5; i++) {{
          const frac = i / 5;
          const x = padL + frac * chartW;
          const t = new Date(tMin + frac * tRange);
          const lbl = t.toLocaleString('en-US', {{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',hour12:false}});
          ctx.fillText(lbl, x, H - 8);
          ctx.strokeStyle = '#1e293b';
          ctx.beginPath(); ctx.moveTo(x, padT); ctx.lineTo(x, H - padB); ctx.stroke();
        }}

        const bw = chartW / numBins;
        const sevLayers = [
          {{key:'critical', color:'rgba(239,68,68,0.7)'}},
          {{key:'high',     color:'rgba(249,115,22,0.6)'}},
          {{key:'medium',   color:'rgba(59,130,246,0.5)'}},
          {{key:'low',      color:'rgba(148,163,184,0.4)'}},
        ];

        bins.forEach((bin, i) => {{
          const x = padL + i * bw;
          let yOffset = 0;
          sevLayers.forEach(layer => {{
            const count = bin[layer.key];
            if (count > 0) {{
              const barH = (count / maxCount) * chartH;
              ctx.fillStyle = layer.color;
              ctx.fillRect(x, padT + chartH - yOffset - barH, bw - 1, barH);
              yOffset += barH;
            }}
          }});
        }});

        ctx.strokeStyle = '#e2e8f0'; ctx.lineWidth = 1.5;
        ctx.beginPath();
        bins.forEach((bin, i) => {{
          const x = padL + (i + 0.5) * bw;
          const y = padT + chartH - (bin.total / maxCount) * chartH;
          if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        }});
        ctx.stroke();

        ctx.save();
        ctx.translate(12, padT + chartH / 2);
        ctx.rotate(-Math.PI / 2);
        ctx.fillStyle = '#94a3b8'; ctx.font = '11px system-ui'; ctx.textAlign = 'center';
        ctx.fillText('Events', 0, 0);
        ctx.restore();
      }}
      draw();

      // Hover tooltip
      const tooltip = document.getElementById('timeline-tooltip');
      canvas.addEventListener('mousemove', function(e) {{
        const rect = canvas.getBoundingClientRect();
        const mx = e.clientX - rect.left;
        const binIdx = Math.floor((mx - padL) / (chartW / numBins));
        if (binIdx < 0 || binIdx >= numBins) {{ tooltip.style.display = 'none'; return; }}
        const bin = bins[binIdx];
        const t = new Date(tMin + (binIdx + 0.5) * binWidth);
        const timeStr = t.toLocaleString('en-US', {{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}});
        let html = '<strong>' + timeStr + '</strong><br>Events: ' + bin.total;
        if (bin.critical) html += ' <span style="color:#ef4444">(' + bin.critical + ' crit)</span>';
        if (bin.high) html += ' <span style="color:#f97316">(' + bin.high + ' high)</span>';
        html += '<br>';
        bin.events.forEach(ev => {{ html += '<span style="color:' + (sevColors[ev.sev] || '#94a3b8') + '">' + ev.id + '</span> '; }});
        tooltip.innerHTML = html;
        tooltip.style.display = 'block';
        tooltip.style.left = Math.min(mx + 10, rect.width - 200) + 'px';
        tooltip.style.top = (e.clientY - rect.top - 60) + 'px';
      }});
      canvas.addEventListener('mouseleave', () => {{ tooltip.style.display = 'none'; }});

      // Filter findings list by time range
      const filterStatus = document.getElementById('tl-filter-status');
      const filterClear = document.getElementById('tl-filter-clear');

      function filterFindings(t1, t2) {{
        const rows = document.querySelectorAll('.tl-finding');
        let visible = 0;
        rows.forEach(row => {{
          const first = new Date(row.dataset.first).getTime();
          const last = new Date(row.dataset.last).getTime();
          const show = !t1 || (first <= t2 && last >= t1);
          row.style.display = show ? '' : 'none';
          if (show) visible++;
        }});
        if (t1) {{
          filterStatus.textContent = 'Showing ' + visible + ' of {n_findings} finding{"s" if n_findings != 1 else ""} in selected range';
          filterClear.style.display = '';
        }} else {{
          filterStatus.textContent = 'Showing all {n_findings} finding{"s" if n_findings != 1 else ""}';
          filterClear.style.display = 'none';
        }}
      }}

      window.tlClearFilter = function() {{
        filterFindings(null, null);
        selDiv.style.display = 'none';
      }};

      // Click/drag on chart to filter
      let selStart = null;
      const selDiv = document.getElementById('timeline-selection');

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
        const left = Math.min(selStart, mx);
        const width = Math.abs(mx - selStart);
        selDiv.style.left = (left + 16) + 'px';
        selDiv.style.width = width + 'px';
      }});

      canvas.addEventListener('mouseup', function(e) {{
        if (selStart === null) return;
        const rect = canvas.getBoundingClientRect();
        const mx = e.clientX - rect.left;
        const x1 = Math.min(selStart, mx);
        const x2 = Math.max(selStart, mx);
        selStart = null;

        const tFrac1 = Math.max(0, (x1 - padL) / chartW);
        const tFrac2 = Math.min(1, (x2 - padL) / chartW);
        const t1 = tMin + tFrac1 * tRange;
        const t2 = tMin + tFrac2 * tRange;
        // Single click → expand a small window around the click
        const tStart = (x2 - x1 < 5) ? t1 - tRange * 0.02 : t1;
        const tEnd   = (x2 - x1 < 5) ? t1 + tRange * 0.02 : t2;

        filterFindings(tStart, tEnd);
      }});

      window.addEventListener('resize', () => {{ resizeCanvas(); draw(); }});
    }})();
    </script>"""

    return f"""
    <div class="section" id="interactive-timeline-section">
      <h2>📊 Event Timeline &amp; Findings</h2>
      <div class="sev-summary">{sev_summary}</div>
      {staleness_html}
      {chart_html}
      <div id="tl-filter-bar">
        <span id="tl-filter-status">Showing all {n_findings} finding{"s" if n_findings != 1 else ""}</span>
        <button id="tl-filter-clear" onclick="tlClearFilter()" style="display:none">✕ Clear filter</button>
      </div>
      <div id="tl-findings-list">
        {findings_list_html}
      </div>
      {detail_section}
    </div>
    {chart_js}
    """


def _build_staleness_summary_html(findings: List[Finding]) -> str:
    """Build a one-line HTML summary of stale/possibly-resolved findings, or empty string."""
    stale = [f for f in findings if f.timeline.staleness_status == "STALE"]
    resolved = [f for f in findings if f.timeline.staleness_status == "POSSIBLY_RESOLVED"]
    if not stale and not resolved:
        return ""
    parts = []
    if stale:
        ids = ", ".join(f.id for f in stale)
        parts.append(f'<span class="stale-badge">⏰ {len(stale)} STALE</span> ({ids})')
    if resolved:
        ids = ", ".join(f.id for f in resolved)
        parts.append(f'<span class="resolved-badge">🔄 {len(resolved)} POSSIBLY RESOLVED</span> ({ids})')
    return (
        '<div style="margin-bottom:0.75rem; font-size:0.9rem;">'
        '<strong>Temporal Status:</strong> ' + " &nbsp; ".join(parts) +
        ' <span style="color:#64748b; font-size:0.8rem;">'
        '— Findings absent from recent logs may already be resolved</span></div>'
    )


def generate_html_report(
    stats: Statistics,
    findings: List[Finding],
    root_causes: List[Finding],
    secondary_ids: Set[str],
    collector: LogCollector,
    hours: int,
    report_path: str,
    sysinfo: SystemInfo,
    detected_os: str = "unknown",
    trace_analyses: Optional[List] = None,
    deep_results: Optional[List] = None,
    enterprise_config=None,
) -> None:
    root_cause_ids = {r.id for r in root_causes}
    coverage = _summarize_source_coverage(collector)

    sev_summary = "".join(
        f'<span class="sev-badge sev-{sev.lower()}">'
        f'{sev}: {sum(1 for f in findings if f.severity == sev)}'
        f'</span>'
        for sev in [SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SEV_LOW]
        if any(f.severity == sev for f in findings)
    )

    # ── Group findings by broad category ─────────────────────────────────────
    grouped: Dict[str, List[Finding]] = {}
    for f in findings:
        bc = f.broad_category
        grouped.setdefault(bc, []).append(f)

    # Category overview cards
    cat_overview_html = ""
    for bc in BROAD_CATEGORY_ORDER:
        if bc not in grouped:
            continue
        group = grouped[bc]
        bc_icon = BROAD_CATEGORY_ICONS.get(bc, "•")
        bc_desc = BROAD_CATEGORY_DESCRIPTIONS.get(bc, "")
        sev_counts = collections.Counter(f.severity for f in group)
        sev_pills = " ".join(
            f'<span class="sev-badge sev-{s.lower()}">{sev_counts[s]}</span>'
            for s in [SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SEV_LOW]
            if sev_counts.get(s)
        )
        total_hits = sum(f.hit_count for f in group)
        cat_slug = bc.lower().replace(' ', '-').replace('(', '').replace(')', '').replace('&', 'and')
        cat_overview_html += f"""
        <a href="#cat-{_escape(cat_slug)}" class="cat-overview-card cat-overview-link">
          <div class="cat-overview-header">
            <span class="cat-icon">{bc_icon}</span>
            <span class="cat-name">{_escape(bc)}</span>
            <span class="cat-count">{len(group)} issue{'s' if len(group) != 1 else ''}</span>
            {sev_pills}
          </div>
          <div class="cat-overview-body">
            <p class="cat-desc">{_escape(bc_desc)}</p>
            <div class="cat-hits">{total_hits:,} total event matches</div>
          </div>
        </a>
        """

    # ── Render findings grouped by broad category ─────────────────────────
    findings_html = ""
    if cat_overview_html:
        findings_html += f"""
        <div class="cat-overview-section">
          <h2>Issue Categories Overview</h2>
          <div class="cat-overview-grid">{cat_overview_html}</div>
        </div>
        """

    for bc in BROAD_CATEGORY_ORDER:
        if bc not in grouped:
            continue
        group = grouped[bc]
        bc_icon = BROAD_CATEGORY_ICONS.get(bc, "•")
        bc_desc = BROAD_CATEGORY_DESCRIPTIONS.get(bc, "")
        group_sevs = collections.Counter(f.severity for f in group)
        group_sev_str = " ".join(
            f'<span class="sev-badge sev-{s.lower()}">{group_sevs[s]}</span>'
            for s in [SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SEV_LOW]
            if group_sevs.get(s)
        )

        findings_html += f"""
        <div class="broad-cat-group">
          <div class="broad-cat-header" id="cat-{_escape(bc.lower().replace(' ', '-').replace('(', '').replace(')', '').replace('&', 'and'))}">
            <span class="broad-cat-icon">{bc_icon}</span>
            <h2 class="broad-cat-title">{_escape(bc)}</h2>
            <span class="broad-cat-count">{len(group)} issue{'s' if len(group) != 1 else ''}</span>
            {group_sev_str}
          </div>
          <p class="broad-cat-desc">{_escape(bc_desc)}</p>
        """

        for f in group:
            root_badge = (
                '<span class="root-badge">ROOT CAUSE</span>'
                if f.id in root_cause_ids else ""
            )
            sec_badge = (
                '<span class="sec-badge">SECONDARY</span>'
                if f.id in secondary_ids else ""
            )
            icon = CAT_ICONS.get(f.category, "•")

            events_html = f.event_sections_html()
            timeline_html = f.timeline.summary_html()

            adapted_fixes = _adapt_fixes_for_os(f.fixes, detected_os)
            fixes_html = "".join(
                f'<li>{_escape(fix)}</li>'
                for fix in adapted_fixes
            )

            # Build cause/effect/result flow diagram
            diagram_svg = _build_cause_effect_diagram_svg(
                f, findings, RootCauseCorrelator.CAUSE_EFFECT_PAIRS,
                root_cause_ids, secondary_ids,
            )
            diagram_html = f"""
                <div class="diagram-section">
                  <strong>Cause → Effect → Result Flow</strong>
                  <div class="diagram-container">{diagram_svg}</div>
                </div>
            """
            network_flow_svg = _build_network_flow_diagram_svg(f)
            network_flow_html = ""
            if network_flow_svg:
                network_flow_html = f"""
                <div class="diagram-section">
                  <strong>Network Flow (Observed + Inferred)</strong>
                  <div class="diagram-container">{network_flow_svg}</div>
                </div>
                """

            # Domain summary for ZPA-004 and DNS-001; config summary for VPN-004; adapter cycling for WIN-005
            domain_html = f.domain_summary_html() if f.domain_counts else ""
            if f._vpn004_config:
                domain_html += f.vpn004_summary_html()
            if f._win005_config:
                domain_html += f.win005_summary_html()
            if f._zia003_config:
                domain_html += f.zia003_summary_html()
            if f._pac001_config:
                domain_html += f.pac001_summary_html()
            if f._storm001_config:
                domain_html += f.storm001_summary_html()
            if f._mdm001_config:
                domain_html += f.mdm001_summary_html()
            if f._net004_config:
                domain_html += f.net004_summary_html()
            if f._ncsi001_config:
                domain_html += f.ncsi001_summary_html()
            if f._csc009_config:
                domain_html += f.csc009_summary_html()
            # Generic evidence breakdown for all findings
            evidence_html = f.evidence_summary_html()

            # Staleness badge
            staleness_badge = ""
            if f.timeline.staleness_status == "STALE":
                staleness_badge = '<span class="stale-badge">⏰ STALE</span>'
            elif f.timeline.staleness_status == "POSSIBLY_RESOLVED":
                staleness_badge = '<span class="resolved-badge">🔄 POSSIBLY RESOLVED</span>'

            # "Show in timeline" button (jumps to timeline and filters by this finding's time range)
            tl_btn = ""
            if f.timeline.first_seen and f.timeline.last_seen:
                f_ms = int(f.timeline.first_seen.timestamp() * 1000)
                l_ms = int(f.timeline.last_seen.timestamp() * 1000)
                tl_btn = (
                    f'<button onclick="if(window.tlFilterByFinding){{'
                    f'window.tlFilterByFinding({f_ms},{l_ms});'
                    f'var el=document.getElementById(\'interactive-timeline-section\');'
                    f'if(el)el.scrollIntoView({{behavior:\'smooth\'}});}}" '
                    f'title="Show in timeline" '
                    f'style="background:none;border:1px solid #334155;color:#94a3b8;border-radius:4px;'
                    f'padding:2px 7px;font-size:11px;cursor:pointer;margin-left:4px;">📊 timeline</button>'
                )

            findings_html += f"""
            <div class="finding sev-bg-{f.severity.lower()}">
              <div class="finding-header">
                <span class="finding-icon">{icon}</span>
                <span class="finding-id">{f.id}</span>
                <span class="finding-name">{_escape(f.name)}</span>
                <span class="sev-badge sev-{f.severity.lower()}">{f.severity}</span>
                {root_badge}{sec_badge}{staleness_badge}
                <span class="hit-count">{f.hit_count} occurrence{'s' if f.hit_count != 1 else ''}</span>
                {tl_btn}
              </div>
              <div class="finding-body">
                <p class="desc">{_escape(f.description)}</p>
                {domain_html}
                {evidence_html}
                {diagram_html}
                {network_flow_html}
                <div class="timeline-section">
                  <strong>Timeline:</strong>
                  {timeline_html}
                </div>
                <div class="events-section">
                  <strong>Log Events ({f.hit_count} total):</strong>
                  {events_html}
                </div>
                {f.context_sequences_html()}
                <div class="fixes">
                  <strong>Recommended Fixes:</strong>
                  <ol>{fixes_html}</ol>
                </div>
              </div>
            </div>
            """

        findings_html += "</div><!-- end broad-cat-group -->"

    # Handle any findings in categories not mapped to a broad group
    unmapped = [f for f in findings if f.broad_category not in BROAD_CATEGORY_ORDER]
    if unmapped:
        findings_html += '<div class="broad-cat-group"><div class="broad-cat-header"><h2 class="broad-cat-title">Other</h2></div>'
        for f in unmapped:
            root_badge = '<span class="root-badge">ROOT CAUSE</span>' if f.id in root_cause_ids else ""
            sec_badge = '<span class="sec-badge">SECONDARY</span>' if f.id in secondary_ids else ""
            icon = CAT_ICONS.get(f.category, "•")
            events_html = f.event_sections_html()
            timeline_html = f.timeline.summary_html()
            adapted_fixes = _adapt_fixes_for_os(f.fixes, detected_os)
            fixes_html = "".join(f'<li>{_escape(fix)}</li>' for fix in adapted_fixes)
            diagram_svg = _build_cause_effect_diagram_svg(
                f, findings, RootCauseCorrelator.CAUSE_EFFECT_PAIRS,
                root_cause_ids, secondary_ids,
            )
            network_flow_svg = _build_network_flow_diagram_svg(f)
            network_flow_html = ""
            if network_flow_svg:
                network_flow_html = (
                    '<div class="diagram-section"><strong>Network Flow (Observed + Inferred)</strong>'
                    f'<div class="diagram-container">{network_flow_svg}</div>'
                    '</div>'
                )
            domain_html = f.domain_summary_html() if f.domain_counts else ""
            if f._vpn004_config:
                domain_html += f.vpn004_summary_html()
            if f._win005_config:
                domain_html += f.win005_summary_html()
            if f._zia003_config:
                domain_html += f.zia003_summary_html()
            if f._pac001_config:
                domain_html += f.pac001_summary_html()
            if f._storm001_config:
                domain_html += f.storm001_summary_html()
            if f._mdm001_config:
                domain_html += f.mdm001_summary_html()
            if f._net004_config:
                domain_html += f.net004_summary_html()
            if f._ncsi001_config:
                domain_html += f.ncsi001_summary_html()
            if f._csc009_config:
                domain_html += f.csc009_summary_html()
            evidence_html = f.evidence_summary_html()
            # Staleness badge (unmapped category)
            staleness_badge = ""
            if f.timeline.staleness_status == "STALE":
                staleness_badge = '<span class="stale-badge">⏰ STALE</span>'
            elif f.timeline.staleness_status == "POSSIBLY_RESOLVED":
                staleness_badge = '<span class="resolved-badge">🔄 POSSIBLY RESOLVED</span>'
            tl_btn = ""
            if f.timeline.first_seen and f.timeline.last_seen:
                f_ms = int(f.timeline.first_seen.timestamp() * 1000)
                l_ms = int(f.timeline.last_seen.timestamp() * 1000)
                tl_btn = (
                    f'<button onclick="if(window.tlFilterByFinding){{'
                    f'window.tlFilterByFinding({f_ms},{l_ms});'
                    f'var el=document.getElementById(\'interactive-timeline-section\');'
                    f'if(el)el.scrollIntoView({{behavior:\'smooth\'}});}}" '
                    f'title="Show in timeline" '
                    f'style="background:none;border:1px solid #334155;color:#94a3b8;border-radius:4px;'
                    f'padding:2px 7px;font-size:11px;cursor:pointer;margin-left:4px;">📊 timeline</button>'
                )
            findings_html += f"""
            <div class="finding sev-bg-{f.severity.lower()}">
              <div class="finding-header">
                <span class="finding-icon">{icon}</span>
                <span class="finding-id">{f.id}</span>
                <span class="finding-name">{_escape(f.name)}</span>
                <span class="sev-badge sev-{f.severity.lower()}">{f.severity}</span>
                {root_badge}{sec_badge}{staleness_badge}
                <span class="hit-count">{f.hit_count} occurrence{'s' if f.hit_count != 1 else ''}</span>
                {tl_btn}
              </div>
              <div class="finding-body">
                <p class="desc">{_escape(f.description)}</p>
                {domain_html}
                {evidence_html}
                <div class="diagram-section"><strong>Cause → Effect → Result Flow</strong>
                <div class="diagram-container">{diagram_svg}</div></div>
                {network_flow_html}
                <div class="timeline-section"><strong>Timeline:</strong>{timeline_html}</div>
                <div class="events-section"><strong>Log Events ({f.hit_count} total):</strong>{events_html}</div>
                {f.context_sequences_html()}
                <div class="fixes"><strong>Recommended Fixes:</strong><ol>{fixes_html}</ol></div>
              </div>
            </div>
            """
        findings_html += "</div>"

    errors_html = ""
    if collector.errors:
        errs = "".join(f"<li>{_escape(e)}</li>" for e in collector.errors)
        errors_html = (
            f'<div class="collection-errors">'
            f'<strong>⚠️ Collection Warnings:</strong><ul>{errs}</ul></div>'
        )

    log_files_html = "".join(
        f"<li><code>{_escape(lf)}</code></li>" for lf in collector.log_files
    ) or f"<li><em>No {_cfg_product_name()} log files found</em></li>"
    coverage_list_html = "".join(
        f"<li><strong>{_escape(k.replace('_', ' ').title())}:</strong> {v}</li>"
        for k, v in sorted(coverage["bucket_counts"].items())
        if v
    ) or "<li><em>No recognizable source buckets found</em></li>"
    missing_cov_html = "".join(
        f"<li>{_escape(x)}</li>" for x in coverage["missing_recommended_sources"]
    ) or "<li><em>None detected</em></li>"

    # ── Global Event Timeline SVG ──────────────────────────────────────────
    global_timeline_html = _build_global_timeline_svg(findings)

    # ── Interactive Timeline ───────────────────────────────────────────────
    interactive_timeline_html = _build_interactive_timeline(
        findings,
        root_cause_ids=root_cause_ids,
        secondary_ids=secondary_ids,
    )

    no_findings_html = ""
    if not findings:
        no_findings_html = (
            '<div class="no-findings">✅ No issues detected in the analyzed logs.</div>'
        )

    # ── Try to render using Jinja2 templates if available ───────────────────
    if TEMPLATE_RENDERER_AVAILABLE:
        try:
            template_context = {
                'stats': stats,
                'sysinfo': sysinfo,
                'hours': hours,
                'version': VERSION,
                'detections_version': DETECTIONS_VERSION,
                'analyzer_name': _cfg_analyzer_name(),
                'product_name': _cfg_product_name(),
                'product_full_name': _cfg_product_full_name(),
                'report_title': _cfg_report_title(),
                'author': _cfg_author(),
                'generated_at': sysinfo.generated_at,
                'log_files_count': len(collector.log_files),
                'found_log_dir': _escape(collector.found_log_dir or "No dir found"),
                'categories_count': len(stats.by_category),
                'categories_str': ', '.join(stats.by_category.keys()) or 'None',
                'sev_summary': sev_summary,
                'staleness_summary_html': _build_staleness_summary_html(findings),
                'no_findings_html': no_findings_html,
                'cat_overview_html': cat_overview_html if cat_overview_html else "",
                'findings_html': findings_html,
                'errors_html': errors_html,
                'coverage_list_html': coverage_list_html,
                'missing_cov_html': missing_cov_html,
                'log_files_html': log_files_html,
                'interactive_timeline_html': interactive_timeline_html,
                'global_timeline_html': global_timeline_html,
                'bypass_intel_html': _build_traffic_routing_html(collector),
                'trace_analysis_html': _build_trace_analysis_html(trace_analyses, deep_results),
            }
            html = render_report_template(template_context)
            if html:
                with open(report_path, "w", encoding="utf-8") as fh:
                    fh.write(html)
                return
        except Exception as e:
            # Log template rendering error but continue with f-string fallback
            _log(f"Template rendering failed: {e}, falling back to f-string approach")

    # ── Fallback: use original f-string approach ────────────────────────────
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{_cfg_report_title()} — {sysinfo.generated_at}</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
            background: #f1f5f9; color: #1e293b; line-height: 1.6; }}
    .header {{ background: linear-gradient(135deg, #0052cc 0%, #003d99 100%);
               color: white; padding: 2rem; }}
    .header h1 {{ font-size: 1.8rem; font-weight: 700; }}
    .header p  {{ opacity: 0.85; font-size: 0.9rem; margin-top: 0.3rem; }}
    .container {{ max-width: 1100px; margin: 0 auto; padding: 1.5rem; }}
    .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
                     gap: 1rem; margin: 1.5rem 0; }}
    .summary-card {{ background: white; border-radius: 10px; padding: 1.2rem;
                     box-shadow: 0 1px 4px rgba(0,0,0,.08); }}
    .summary-card .label {{ font-size: 0.75rem; color: #64748b; text-transform: uppercase;
                            font-weight: 600; letter-spacing: .05em; }}
    .summary-card .value {{ font-size: 2rem; font-weight: 700; color: #0052cc;
                            line-height: 1.2; margin-top: 0.2rem; }}
    .summary-card .sub {{ font-size: 0.8rem; color: #64748b; margin-top: 0.2rem; }}
    .section {{ background: white; border-radius: 10px; padding: 1.5rem;
               box-shadow: 0 1px 4px rgba(0,0,0,.08); margin-bottom: 1.5rem; }}
    .section h2 {{ font-size: 1.1rem; font-weight: 700; margin-bottom: 1rem;
                  border-bottom: 2px solid #e2e8f0; padding-bottom: 0.5rem; }}
    /* Broad category grouping */
    .cat-overview-section {{ margin-bottom: 2rem; }}
    .cat-overview-section h2 {{ font-size: 1.2rem; font-weight: 700; margin-bottom: 1rem;
                                color: #1e293b; }}
    .cat-overview-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
                          gap: 0.8rem; }}
    .cat-overview-card {{ background: white; border-radius: 8px; padding: 1rem;
                          border: 1px solid #e2e8f0; transition: box-shadow 0.2s, border-color 0.2s; }}
    a.cat-overview-link {{ text-decoration: none; color: inherit; display: block; }}
    a.cat-overview-link:hover {{ border-color: #0052cc; box-shadow: 0 2px 8px rgba(0,82,204,.15); }}
    .diagram-section {{ margin: 0.8rem 0; }}
    .diagram-container {{ padding: 0.5rem; background: #f8fafc; border-radius: 6px;
                          border: 1px solid #e2e8f0; overflow-x: auto; text-align: center; }}
    .domain-section {{ margin: 0.8rem 0; }}
    .domain-table-wrap {{ max-height: 400px; overflow-y: auto; border-radius: 6px;
                          border: 1px solid #e2e8f0; }}
    .domain-table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; }}
    .domain-table thead th {{ background: #f1f5f9; padding: 0.4rem 0.6rem; text-align: left;
                              font-weight: 600; color: #475569; position: sticky; top: 0; }}
    .domain-table tbody tr {{ border-bottom: 1px solid #f1f5f9; }}
    .domain-table tbody tr:hover {{ background: #f8fafc; }}
    .domain-name {{ padding: 0.3rem 0.6rem; font-family: "SF Mono","Fira Code",monospace;
                    font-size: 0.78rem; }}
    .domain-name code {{ background: none; padding: 0; }}
    .domain-count {{ padding: 0.3rem 0.6rem; text-align: right; font-weight: 600; color: #334155;
                     white-space: nowrap; }}
    .domain-bar-cell {{ padding: 0.3rem 0.6rem; width: 120px; }}
    .domain-bar {{ height: 12px; background: linear-gradient(90deg, #3b82f6, #60a5fa);
                   border-radius: 2px; min-width: 2px; }}
    .cat-overview-header {{ display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; }}
    .cat-icon {{ font-size: 1.2rem; }}
    .cat-name {{ font-weight: 700; color: #1e293b; font-size: 0.95rem; }}
    .cat-count {{ font-size: 0.8rem; color: #64748b; background: #f1f5f9; padding: 0.1rem 0.5rem;
                  border-radius: 10px; }}
    .cat-overview-body {{ margin-top: 0.5rem; }}
    .cat-desc {{ font-size: 0.82rem; color: #64748b; margin-bottom: 0.3rem; }}
    .cat-hits {{ font-size: 0.8rem; font-weight: 600; color: #475569; }}
    .broad-cat-group {{ margin-bottom: 2rem; }}
    .broad-cat-header {{ display: flex; align-items: center; gap: 0.6rem; flex-wrap: wrap;
                         padding: 0.8rem 1rem; background: #0052cc; border-radius: 8px 8px 0 0;
                         margin-bottom: 0; }}
    .broad-cat-icon {{ font-size: 1.4rem; }}
    .broad-cat-title {{ font-size: 1.1rem; font-weight: 700; color: white; margin: 0; }}
    .broad-cat-count {{ font-size: 0.8rem; color: rgba(255,255,255,.8); background: rgba(255,255,255,.15);
                        padding: 0.15rem 0.6rem; border-radius: 10px; }}
    .broad-cat-header .sev-badge {{ font-size: 0.65rem; }}
    .broad-cat-desc {{ font-size: 0.85rem; color: #475569; padding: 0.5rem 1rem;
                       background: #f8fafc; border: 1px solid #e2e8f0;
                       border-top: none; margin-bottom: 0.5rem; }}
    .finding {{ border: 1px solid #e2e8f0; border-radius: 8px; margin-bottom: 1rem;
               overflow: hidden; }}
    .sev-bg-critical {{ border-left: 4px solid {SEV_COLORS[SEV_CRITICAL]}; background: {SEV_BG[SEV_CRITICAL]}; }}
    .sev-bg-high     {{ border-left: 4px solid {SEV_COLORS[SEV_HIGH]};     background: {SEV_BG[SEV_HIGH]};     }}
    .sev-bg-medium   {{ border-left: 4px solid {SEV_COLORS[SEV_MEDIUM]};   background: {SEV_BG[SEV_MEDIUM]};   }}
    .sev-bg-low      {{ border-left: 4px solid {SEV_COLORS[SEV_LOW]};      background: {SEV_BG[SEV_LOW]};      }}
    .finding-header {{ display: flex; flex-wrap: wrap; align-items: center;
                       gap: 0.5rem; padding: 0.8rem 1rem; cursor: pointer; }}
    .finding-icon   {{ font-size: 1.1rem; }}
    .finding-id     {{ font-size: 0.75rem; font-family: monospace; background: #e2e8f0;
                      padding: 0.1rem 0.4rem; border-radius: 3px; }}
    .finding-name   {{ font-weight: 600; flex: 1; min-width: 200px; }}
    .finding-body   {{ padding: 0.8rem 1rem 1rem; border-top: 1px solid #e2e8f0;
                      background: rgba(255,255,255,.6); }}
    .desc  {{ margin-bottom: 0.8rem; color: #475569; }}
    .fixes {{ margin-top: 0.8rem; }}
    .fixes ol {{ margin-left: 1.2rem; margin-top: 0.4rem; }}
    .fixes li {{ margin-bottom: 0.3rem; font-size: 0.9rem; }}
    .log-samples {{ font-size: 0.8rem; margin: 0.5rem 0 0 1rem; }}
    .log-samples li {{ margin-bottom: 0.2rem; word-break: break-all; }}
    .events-section {{ margin: 0.8rem 0; }}
    .evt-section {{ margin: 0.4rem 0; }}
    .evt-section summary {{ font-size: 0.88rem; }}
    .evt-sublabel {{ font-weight: 400; color: #64748b; font-size: 0.82rem; }}
    .evt-lines {{ max-height: 400px; overflow-y: auto; margin: 0.3rem 0; padding: 0.3rem;
                  background: #1e293b; border-radius: 6px; }}
    .evt-line {{ display: flex; gap: 0.5rem; padding: 2px 6px; font-size: 0.78rem;
                 border-bottom: 1px solid #334155; align-items: baseline; }}
    .evt-line:hover {{ background: #334155; }}
    .evt-ts {{ color: #38bdf8; font-family: "SF Mono", "Fira Code", monospace;
               white-space: nowrap; flex-shrink: 0; font-size: 0.76rem; }}
    .evt-line code {{ background: none; color: #e2e8f0; padding: 0; font-size: 0.76rem;
                      word-break: break-all; flex: 1; }}
    .evt-src {{ color: #94a3b8; font-size: 0.7rem; white-space: nowrap; flex-shrink: 0; }}
    .evt-initial {{ border-left: 3px solid #22c55e; }}
    .evt-middle {{ border-left: 3px solid #eab308; }}
    .evt-peak {{ border-left: 3px solid #ef4444; }}
    .evt-final {{ border-left: 3px solid #8b5cf6; }}
    .evt-no_timestamp {{ border-left: 3px solid #6b7280; }}
    /* Context Sequence Styles */
    .ctx-section {{ margin-top: 1.2em; }}
    .ctx-heading {{ font-size: 0.95rem; margin-bottom: 0.5em; color: #1e293b; }}
    .ctx-count {{ color: #64748b; font-weight: normal; font-size: 0.85rem; }}
    .ctx-block {{ margin: 0.5em 0; border: 1px solid #334155; border-radius: 6px; overflow: hidden; }}
    .ctx-block summary {{ padding: 8px 12px; background: #1e293b; cursor: pointer; font-size: 0.85rem; color: #e2e8f0; }}
    .ctx-block summary:hover {{ background: #334155; }}
    .ctx-block summary strong {{ color: #38bdf8; }}
    .ctx-pre {{ margin: 0; padding: 10px 14px; font-size: 0.76rem; line-height: 1.6;
                overflow-x: auto; background: #0f172a; color: #cbd5e1; font-family: "SF Mono", "Fira Code", monospace; }}
    .ctx-pre span {{ display: block; white-space: pre; padding: 1px 0; }}
    .ctx-match {{ background: #14532d !important; color: #4ade80 !important; font-weight: bold;
                  border-left: 3px solid #22c55e; padding-left: 6px !important; }}
    .timeline-section {{ margin: 0.8rem 0; padding: 0.7rem; background: #f8fafc; border-radius: 6px; border-left: 3px solid #0052cc; }}
    .timeline-detail {{ font-size: 0.88rem; }}
    .timeline-row {{ margin: 0.2rem 0; }}
    .timeline-row strong {{ color: #334155; min-width: 90px; display: inline-block; }}
    .timeline-empty {{ color: #94a3b8; font-size: 0.85rem; }}
    .timeline-hist {{ border-collapse: collapse; margin: 0.5rem 0; font-size: 0.8rem; width: 100%; }}
    .timeline-hist td {{ padding: 1px 4px; }}
    .hist-hour {{ font-family: "SF Mono", "Fira Code", monospace; white-space: nowrap; color: #475569; }}
    .hist-bar {{ background: linear-gradient(90deg, #0052cc, #3b82f6); height: 14px; border-radius: 2px; min-width: 2px; }}
    .hist-count {{ font-weight: 600; color: #334155; text-align: right; white-space: nowrap; }}
    details summary {{ cursor: pointer; color: #0052cc; font-size: 0.85rem; margin: 0.4rem 0; }}
    code {{ font-family: "SF Mono", "Fira Code", monospace; font-size: 0.8rem;
            background: #f1f5f9; padding: 0.1rem 0.3rem; border-radius: 3px;
            word-break: break-all; }}
    .sev-badge {{ font-size: 0.7rem; font-weight: 700; padding: 0.15rem 0.5rem;
                 border-radius: 20px; color: white; white-space: nowrap; }}
    .sev-critical {{ background: {SEV_COLORS[SEV_CRITICAL]}; }}
    .sev-high     {{ background: {SEV_COLORS[SEV_HIGH]};     }}
    .sev-medium   {{ background: {SEV_COLORS[SEV_MEDIUM]};   }}
    .sev-low      {{ background: {SEV_COLORS[SEV_LOW]};      }}
    .sev-info     {{ background: {SEV_COLORS[SEV_INFO]};     }}
    .root-badge {{ font-size: 0.7rem; background: #7c3aed; color: white;
                  padding: 0.15rem 0.5rem; border-radius: 20px; }}
    .sec-badge  {{ font-size: 0.7rem; background: #64748b; color: white;
                  padding: 0.15rem 0.5rem; border-radius: 20px; }}
    .stale-badge {{ font-size: 0.7rem; background: #9ca3af; color: white;
                   padding: 0.15rem 0.5rem; border-radius: 20px; }}
    .resolved-badge {{ font-size: 0.7rem; background: #f59e0b; color: white;
                      padding: 0.15rem 0.5rem; border-radius: 20px; }}
    .staleness-banner {{ padding: 0.5rem 0.75rem; border-radius: 6px; margin-bottom: 0.5rem;
                        font-size: 0.85rem; }}
    .staleness-stale {{ background: #f3f4f6; border: 1px solid #d1d5db; color: #4b5563; }}
    .staleness-possibly-resolved {{ background: #fffbeb; border: 1px solid #fde68a; color: #92400e; }}
    .staleness-icon {{ font-size: 1rem; }}
    .hit-count  {{ font-size: 0.75rem; color: #64748b; margin-left: auto; }}
    .sev-summary {{ display: flex; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 1rem; }}
    .collection-errors {{ background: #fff7ed; border: 1px solid #fed7aa;
                         border-radius: 6px; padding: 0.8rem; margin-bottom: 1rem;
                         font-size: 0.85rem; }}
    .collection-errors ul {{ margin-left: 1.2rem; }}
    .log-file-list {{ font-size: 0.85rem; margin-left: 1rem; }}
    .no-findings {{ text-align: center; padding: 2rem; color: #059669;
                   font-size: 1.1rem; font-weight: 600; }}
    /* Timeline-embedded findings list */
    #tl-filter-bar {{ display: flex; align-items: center; gap: 12px; margin: 8px 0 10px;
                      font-size: 0.85rem; color: #64748b; }}
    #tl-filter-clear {{ padding: 2px 10px; border: 1px solid #cbd5e1; border-radius: 4px;
                        background: #f8fafc; cursor: pointer; font-size: 0.8rem; color: #475569; }}
    #tl-filter-clear:hover {{ background: #e2e8f0; }}
    .tl-finding {{ border: 1px solid #e2e8f0; border-radius: 8px; margin-bottom: 6px;
                   overflow: hidden; transition: box-shadow 0.15s; }}
    .tl-finding[open] {{ box-shadow: 0 2px 8px rgba(0,0,0,0.08); }}
    .tl-finding-summary {{ display: flex; align-items: center; flex-wrap: wrap; gap: 6px;
                           padding: 10px 14px; cursor: pointer; background: #f8fafc;
                           list-style: none; user-select: none; }}
    .tl-finding-summary:hover {{ background: #f1f5f9; }}
    .tl-finding-summary::-webkit-details-marker {{ display: none; }}
    .tl-finding-summary::before {{ content: "▶"; font-size: 0.65rem; color: #94a3b8;
                                   transition: transform 0.15s; flex-shrink: 0; }}
    .tl-finding[open] > .tl-finding-summary::before {{ transform: rotate(90deg); }}
    .tl-sev-pill {{ font-size: 0.68rem; font-weight: 700; padding: 2px 8px; border-radius: 12px;
                    color: white; white-space: nowrap; flex-shrink: 0; }}
    .tl-finding-id {{ font-family: "SF Mono","Fira Code",monospace; font-size: 0.82rem;
                      font-weight: 700; color: #1e293b; flex-shrink: 0; }}
    .tl-finding-name {{ font-size: 0.9rem; color: #1e293b; flex: 1; min-width: 0;
                        white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
    .tl-finding-meta {{ font-size: 0.75rem; color: #64748b; white-space: nowrap; margin-left: auto; }}
    .tl-finding-body {{ padding: 12px 16px; background: white; border-top: 1px solid #e2e8f0; }}
    .tl-finding-desc {{ font-size: 0.87rem; color: #334155; margin: 0 0 10px; }}
    .tl-fixes {{ font-size: 0.85rem; margin-bottom: 10px; }}
    .tl-fixes ul {{ margin: 4px 0 0 1.2rem; padding: 0; }}
    .tl-fixes li {{ color: #047857; margin-bottom: 2px; }}
    .tl-logs {{ margin-top: 10px; border: 1px solid #e2e8f0; border-radius: 6px; overflow: hidden; }}
    .tl-logs-hdr {{ padding: 6px 12px; background: #f1f5f9; font-size: 0.78rem; font-weight: 600;
                    color: #475569; border-bottom: 1px solid #e2e8f0; }}
    .tl-logs-body {{ background: #0f172a; max-height: 360px; overflow-y: auto; padding: 8px 0; }}
    .tl-log-row {{ display: flex; gap: 0; padding: 2px 0; font-size: 0.75rem; font-family: "SF Mono","Fira Code",monospace; }}
    .tl-log-row:hover {{ background: rgba(255,255,255,0.05); }}
    .tl-log-src {{ flex-shrink: 0; width: 160px; padding: 0 8px; color: #38bdf8;
                   overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
    .tl-log-line {{ flex: 1; padding: 0 8px; color: #e2e8f0; word-break: break-all;
                    white-space: pre-wrap; }}
    .meta-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 0.5rem;
                 font-size: 0.85rem; }}
    .meta-row  {{ display: flex; gap: 0.5rem; }}
    .meta-key  {{ color: #64748b; min-width: 140px; }}
    .footer    {{ text-align: center; color: #94a3b8; font-size: 0.8rem;
                 padding: 1.5rem; }}
    .profile-badge {{ font-size: 0.72rem; padding: 1px 6px; border-radius: 3px; font-weight: 600; }}
    .action-tunnel {{ background: #dbeafe; color: #1e40af; }}
    .action-enforce {{ background: #fef3c7; color: #92400e; }}
    .action-none {{ background: #f3f4f6; color: #6b7280; }}
    .profile-timeline {{ display: flex; flex-wrap: wrap; align-items: center; gap: 2px; margin-top: 0.5rem;
                         font-size: 0.82rem; }}
    .profile-tl-node {{ display: inline-flex; flex-direction: column; align-items: center; background: white;
                        border: 1px solid #e2e8f0; border-radius: 6px; padding: 4px 10px; }}
    .profile-tl-ts {{ font-size: 0.68rem; color: #94a3b8; }}
    .chain-detail {{ margin-bottom: 0.5rem; border: 1px solid #e2e8f0; border-radius: 6px; overflow: hidden; }}
    .chain-detail summary {{ padding: 8px 12px; background: #fafafa; cursor: pointer; font-size: 0.88rem;
                             display: flex; align-items: center; gap: 0.5rem; }}
    .chain-detail summary:hover {{ background: #f1f5f9; }}
    .chain-steps {{ padding: 8px 12px; background: #0f172a; }}
    .chain-step {{ display: flex; align-items: flex-start; gap: 8px; padding: 4px 0; }}
    .chain-connector {{ color: #64748b; font-family: monospace; font-size: 0.85rem; flex-shrink: 0; }}
    .chain-step-num {{ background: #3b82f6; color: white; font-size: 0.68rem; font-weight: 700;
                       width: 18px; height: 18px; border-radius: 50%; display: flex; align-items: center;
                       justify-content: center; flex-shrink: 0; }}
    .chain-step-body {{ flex: 1; }}
    .chain-event {{ color: #e2e8f0; font-size: 0.84rem; font-weight: 600; }}
    .chain-ts {{ color: #38bdf8; font-size: 0.72rem; font-family: "SF Mono","Fira Code",monospace; }}
    .chain-line {{ display: block; color: #94a3b8; font-size: 0.72rem; margin-top: 2px; word-break: break-all; background: none; }}
    @media (max-width: 600px) {{
      .finding-header {{ flex-direction: column; align-items: flex-start; }}
      .meta-grid {{ grid-template-columns: 1fr; }}
    }}
  </style>
</head>
<body>
  <div class="header">
    <h1>🔍 {_cfg_report_title()}</h1>
    <p>Generated: {sysinfo.generated_at} &nbsp;|&nbsp; Analysis window: last {_format_window(hours)} &nbsp;|&nbsp; v{VERSION} &nbsp;|&nbsp; detections v{DETECTIONS_VERSION}</p>
  </div>
  <div class="container">

    <div class="summary-grid">
      <div class="summary-card">
        <div class="label">Total Findings</div>
        <div class="value">{stats.total_findings}</div>
        <div class="sub">{stats.critical_count} critical · {stats.high_count} high · {stats.medium_count} medium · {stats.low_count} low</div>
      </div>
      <div class="summary-card">
        <div class="label">Total Events Matched</div>
        <div class="value">{stats.total_events:,}</div>
        <div class="sub">across {stats.total_log_lines:,} log lines ({stats.total_file_lines:,} file + {stats.total_syslog_lines:,} syslog)</div>
      </div>
      <div class="summary-card">
        <div class="label">Log Files Found</div>
        <div class="value">{len(collector.log_files)}</div>
        <div class="sub">{_escape(collector.found_log_dir or "No dir found")}</div>
      </div>
      <div class="summary-card">
        <div class="label">Categories Affected</div>
        <div class="value">{len(stats.by_category)}</div>
        <div class="sub">{', '.join(stats.by_category.keys()) or 'None'}</div>
      </div>
    </div>

    <div class="section">
      <h2>📋 System Information</h2>
      <div class="meta-grid">
        <div class="meta-row"><span class="meta-key">Hostname:</span>        <code>{_escape(sysinfo.hostname)}</code></div>
        <div class="meta-row"><span class="meta-key">OS Version:</span>     <code>{_escape(sysinfo.os_name)} {_escape(sysinfo.os_version)}</code></div>
        <div class="meta-row"><span class="meta-key">{_cfg_product_name()} Version:</span> <code>{_escape(sysinfo.zscaler_ver)}</code></div>
        <div class="meta-row"><span class="meta-key">Analysis Time:</span>   <code>{sysinfo.generated_at}</code></div>
        <div class="meta-row"><span class="meta-key">Analysis Window:</span> <code>Last {_format_window(hours)}</code></div>
        <div class="meta-row"><span class="meta-key">Log Directory:</span>   <code>{_escape(collector.found_log_dir or 'Not found')}</code></div>
        <div class="meta-row"><span class="meta-key">Detections Version:</span> <code>v{DETECTIONS_VERSION}</code></div>
      </div>
    </div>

    {errors_html}

    <div class="section">
      <h2>🗂️ Log Files Analyzed</h2>
      <p><strong>Source Coverage:</strong></p>
      <ul class="log-file-list">{coverage_list_html}</ul>
      <p><strong>Potential Blind Spots (missing sources):</strong></p>
      <ul class="log-file-list">{missing_cov_html}</ul>
      <ul class="log-file-list">{log_files_html}</ul>
    </div>

    <div class="section">
      <h2>🚨 Findings</h2>
      {sev_summary}
      {no_findings_html}
      {findings_html}
    </div>

    {interactive_timeline_html}

    {global_timeline_html}

    {_build_traffic_routing_html(collector)}

    {_build_trace_analysis_html(trace_analyses, deep_results)}

  </div>
  <div class="footer">
    {_cfg_product_name()} {_cfg_report_title().split()[-1] if _cfg_report_title() else 'Analyzer'} v{VERSION} &nbsp;•&nbsp; {_cfg_author()} &nbsp;•&nbsp; {sysinfo.generated_at}
  </div>
</body>
</html>"""

    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write(html)


def generate_text_report(
    stats: Statistics,
    findings: List[Finding],
    root_causes: List[Finding],
    secondary_ids: Set[str],
    collector: LogCollector,
    hours: int,
    report_path: str,
    sysinfo: SystemInfo,
    detected_os: str = "unknown",
) -> None:
    root_cause_ids = {r.id for r in root_causes}
    coverage = _summarize_source_coverage(collector)
    lines: List[str] = []
    lines.append("=" * 80)
    lines.append(f"  {_cfg_report_title().upper()}  |  v{VERSION}  |  detections v{DETECTIONS_VERSION}")
    lines.append(f"  Generated: {sysinfo.generated_at}  |  Window: last {_format_window(hours)}")
    lines.append("=" * 80)
    lines.append("")
    lines.append(f"  Hostname:           {sysinfo.hostname}")
    lines.append(f"  OS Version:         {sysinfo.os_name} {sysinfo.os_version}")
    lines.append(f"  {_cfg_product_name()} Version:  {sysinfo.zscaler_ver}")
    lines.append(f"  Log Directory:      {collector.found_log_dir or 'Not found'}")
    lines.append(f"  Detections Version: v{DETECTIONS_VERSION}")
    lines.append(
        f"  Log Lines:       {stats.total_log_lines:,} "
        f"({stats.total_file_lines:,} file + {stats.total_syslog_lines:,} syslog)"
    )
    lines.append(f"  Total Findings:  {stats.total_findings}")
    lines.append("  Source Coverage:")
    if coverage["bucket_counts"]:
        for k, v in sorted(coverage["bucket_counts"].items()):
            if v:
                lines.append(f"    - {k.replace('_', ' ')}: {v}")
    else:
        lines.append("    - none detected")
    lines.append("  Potential Blind Spots:")
    if coverage["missing_recommended_sources"]:
        for item in coverage["missing_recommended_sources"]:
            lines.append(f"    - {item}")
    else:
        lines.append("    - none")
    lines.append("")

    if not findings:
        lines.append("  ✅ No issues detected in the analyzed logs.")
        lines.append("")
    else:
        # Group findings by broad category
        grouped_text: Dict[str, List[Finding]] = {}
        for f in findings:
            grouped_text.setdefault(f.broad_category, []).append(f)

        # Category overview
        lines.append("═" * 80)
        lines.append("  ISSUE CATEGORIES OVERVIEW")
        lines.append("═" * 80)
        for bc in BROAD_CATEGORY_ORDER:
            if bc not in grouped_text:
                continue
            group = grouped_text[bc]
            bc_icon = BROAD_CATEGORY_ICONS.get(bc, "•")
            sev_counts = collections.Counter(f.severity for f in group)
            sev_str = ", ".join(f"{sev_counts[s]} {s}" for s in [SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SEV_LOW] if sev_counts.get(s))
            total_hits = sum(f.hit_count for f in group)
            lines.append(f"  {bc_icon} {bc}")
            lines.append(f"     {len(group)} issue(s)  |  {sev_str}  |  {total_hits:,} total events")
            bc_desc = BROAD_CATEGORY_DESCRIPTIONS.get(bc, "")
            if bc_desc:
                lines.append(f"     {bc_desc}")
            lines.append("")
        # Handle unmapped
        unmapped_text = [f for f in findings if f.broad_category not in BROAD_CATEGORY_ORDER]
        if unmapped_text:
            lines.append(f"  • Other: {len(unmapped_text)} issue(s)")
            lines.append("")

        # Detailed findings grouped by broad category
        for bc in BROAD_CATEGORY_ORDER:
            if bc not in grouped_text:
                continue
            group = grouped_text[bc]
            bc_icon = BROAD_CATEGORY_ICONS.get(bc, "•")
            lines.append("═" * 80)
            lines.append(f"  {bc_icon}  {bc.upper()}  ({len(group)} issue{'s' if len(group) != 1 else ''})")
            lines.append("═" * 80)

            for f in group:
                is_root = f.id in root_cause_ids
                is_sec  = f.id in secondary_ids
                tag = " [ROOT CAUSE]" if is_root else (" [SECONDARY]" if is_sec else "")
                staleness_tag = ""
                if f.timeline.staleness_status == "STALE":
                    staleness_tag = " [⏰ STALE]"
                elif f.timeline.staleness_status == "POSSIBLY_RESOLVED":
                    staleness_tag = " [🔄 POSSIBLY RESOLVED]"
                lines.append("─" * 80)
                lines.append(f"  [{f.severity:8}] {f.id}  {f.name}{tag}{staleness_tag}")
                lines.append(f"  Category: {f.category} → {f.broad_category}  |  Occurrences: {f.hit_count}")
                lines.append(f"  {f.description}")
                lines.append("")
                # Domain summary for ZPA-004 and DNS-001
                if f.domain_counts:
                    lines.append(f.domain_summary_text())
                    lines.append("")
                # VPN-004 IPv6 evidence chain
                if f._vpn004_config:
                    lines.append(f.vpn004_summary_text())
                    lines.append("")
                # WIN-005 adapter cycling evidence
                if f._win005_config:
                    lines.append(f.win005_summary_text())
                    lines.append("")
                # ZIA-003 state machine timeline
                if f._zia003_config:
                    lines.append(f.zia003_summary_text())
                    lines.append("")
                # PAC-001 PAC file analysis
                if f._pac001_config:
                    lines.append(f.pac001_summary_text())
                    lines.append("")
                # STORM-001 connection storm metrics
                if f._storm001_config:
                    lines.append(f.storm001_summary_text())
                    lines.append("")
                # MDM-001 Intune WiFi CSP conflict details
                if f._mdm001_config:
                    lines.append(f.mdm001_summary_text())
                    lines.append("")
                # NET-004 NetworkProfile re-identification details
                if f._net004_config:
                    lines.append(f.net004_summary_text())
                    lines.append("")
                # NCSI-001 connectivity oscillation details
                if f._ncsi001_config:
                    lines.append(f.ncsi001_summary_text())
                    lines.append("")
                # CSC-009 Cisco reconnect-loop cadence
                if f._csc009_config:
                    lines.append(f.csc009_summary_text())
                    lines.append("")
                # Generic evidence breakdown
                ev_text = f.evidence_summary_text()
                if ev_text:
                    lines.append(ev_text)
                    lines.append("")
                # Timeline
                lines.append("  Timeline:")
                lines.append(f.timeline.summary_text())
                lines.append("")
                lines.append(f"  Log Events ({f.hit_count} total):")
                lines.append(f.event_sections_text())
                ctx_text = f.context_sequences_text()
                if ctx_text:
                    lines.append("")
                    lines.append(ctx_text)
                lines.append("")
                lines.append("  Recommended Fixes:")
                adapted_fixes = _adapt_fixes_for_os(f.fixes, detected_os)
                for i, fix in enumerate(adapted_fixes, 1):
                    lines.append(f"    {i}. {fix}")
                lines.append("")

    lines.append("=" * 80)
    if collector.errors:
        lines.append("  COLLECTION WARNINGS:")
        for e in collector.errors:
            lines.append(f"  ! {e}")
        lines.append("")

    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


# ──────────────────────────────────────────────────────────────────────────────
#  REPORT GENERATOR — JSON
# ──────────────────────────────────────────────────────────────────────────────

def generate_json_report(
    stats: Statistics,
    findings: List[Finding],
    root_causes: List[Finding],
    secondary_ids: Set[str],
    collector: LogCollector,
    hours: int,
    report_path: str,
    sysinfo: SystemInfo,
) -> None:
    root_cause_ids = {r.id for r in root_causes}
    coverage = _summarize_source_coverage(collector)
    payload = {
        "meta": {
            "version":        VERSION,
            "generated_at":   sysinfo.generated_at,
            "hostname":       sysinfo.hostname,
            "os_version":     f"{sysinfo.os_name} {sysinfo.os_version}",
            "zscaler_version": sysinfo.zscaler_ver,
            "hours_analyzed": hours,
            "log_directory":  collector.found_log_dir,
            "log_files":      collector.log_files,
            "source_coverage": coverage,
        },
        "stats": {
            "total_findings":    stats.total_findings,
            "critical":          stats.critical_count,
            "high":              stats.high_count,
            "total_log_lines":   stats.total_log_lines,
            "file_lines":        stats.total_file_lines,
            "syslog_lines":      stats.total_syslog_lines,
        },
        "findings": [
            {
                **f.to_dict(),
                "is_root_cause": f.id in root_cause_ids,
                "is_secondary":  f.id in secondary_ids,
            }
            for f in findings
        ],
        "collection_warnings": collector.errors,
    }
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)

