"""
Multi-bundle trend analysis: ingest N bundles from one device collected over
time, render time-ordered charts of finding counts and severity.

Reuses `compare.analyze_bundle()` to crunch each bundle, then groups results
by bundle order (mtime-based by default) and emits a self-contained HTML
report with inline SVG charts — no external chart library.

CLI: `--trend BUNDLE [BUNDLE ...] [--trend-output PATH]`
"""

from __future__ import annotations

import datetime
import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional

from .compare import analyze_bundle, BundleResult


_SEV_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#3b82f6",
    "LOW": "#94a3b8",
    "INFO": "#64748b",
}
_SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


@dataclass
class TrendPoint:
    label: str
    timestamp: datetime.datetime
    severity_counts: Dict[str, int]
    finding_ids: set
    bundle: BundleResult


def _bundle_timestamp(b: BundleResult) -> datetime.datetime:
    """Order bundles by their actual parsed log timestamp (newest event in
    the bundle's findings), falling back to filesystem mtime only when no
    parsed timestamps are available."""
    best: Optional[datetime.datetime] = None
    for f in getattr(b, "findings", None) or []:
        tl = getattr(f, "timeline", None)
        cand = getattr(tl, "last_seen", None) or getattr(tl, "first_seen", None)
        if isinstance(cand, datetime.datetime):
            if best is None or cand > best:
                best = cand
    if best is not None:
        return best
    try:
        return datetime.datetime.fromtimestamp(os.path.getmtime(b.source_path))
    except OSError:
        return datetime.datetime.now()


def _esc(s) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


# ── Stacked bar chart (severity by bundle) ──────────────────────────────────

def _render_stacked_bars(points: List[TrendPoint], width: int = 800, height: int = 220) -> str:
    if not points:
        return ""
    pad_l, pad_r, pad_t, pad_b = 50, 16, 16, 60
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b
    n = len(points)
    bar_w = max(8, plot_w / n - 8)
    max_total = max(sum(p.severity_counts.values()) for p in points) or 1
    parts = [
        f'<svg width="{width}" height="{height}" '
        f'style="background:#0f172a;border-radius:8px;font-family:system-ui;">'
    ]
    # Y-axis grid lines
    for frac in (0, 0.25, 0.5, 0.75, 1.0):
        y = pad_t + plot_h * (1 - frac)
        val = int(max_total * frac)
        parts.append(f'<line x1="{pad_l}" y1="{y}" x2="{pad_l + plot_w}" y2="{y}" '
                     f'stroke="#1e293b" stroke-width="1"/>')
        parts.append(f'<text x="{pad_l - 6}" y="{y + 4}" text-anchor="end" '
                     f'font-size="10" fill="#64748b">{val}</text>')

    for i, p in enumerate(points):
        x = pad_l + i * (plot_w / n) + (plot_w / n - bar_w) / 2
        cum = 0
        for sev in _SEV_ORDER:
            c = p.severity_counts.get(sev, 0)
            if c <= 0:
                continue
            h = (c / max_total) * plot_h
            y = pad_t + plot_h - cum - h
            parts.append(
                f'<rect x="{x}" y="{y}" width="{bar_w}" height="{h}" '
                f'fill="{_SEV_COLORS[sev]}"><title>{c} {sev}</title></rect>'
            )
            cum += h
        # X label
        lbl = p.label[:18]
        parts.append(
            f'<text x="{x + bar_w/2}" y="{height - pad_b + 14}" '
            f'text-anchor="middle" font-size="10" fill="#94a3b8" '
            f'transform="rotate(-30 {x + bar_w/2} {height - pad_b + 14})">'
            f'{_esc(lbl)}</text>'
        )

    # Legend
    legend_y = height - 12
    lx = pad_l
    for sev in _SEV_ORDER:
        if any(p.severity_counts.get(sev) for p in points):
            parts.append(
                f'<rect x="{lx}" y="{legend_y - 9}" width="10" height="10" '
                f'fill="{_SEV_COLORS[sev]}"/>'
                f'<text x="{lx + 14}" y="{legend_y}" font-size="10" '
                f'fill="#cbd5e1">{sev}</text>'
            )
            lx += 80

    parts.append("</svg>")
    return "".join(parts)


# ── Per-finding line trend ──────────────────────────────────────────────────

def _render_finding_trend_table(points: List[TrendPoint], top_n: int = 20) -> str:
    """Show presence/absence + severity of top N findings across bundles."""
    # Score each ID by total occurrences across bundles, weighted by severity.
    weights = {"CRITICAL": 5, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0.5}
    score: Dict[str, float] = {}
    name_for: Dict[str, str] = {}
    for p in points:
        for f in p.bundle.findings:
            score[f.id] = score.get(f.id, 0) + weights.get(f.severity, 1)
            name_for[f.id] = f.name
    top_ids = sorted(score, key=lambda k: -score[k])[:top_n]
    if not top_ids:
        return ""

    # Build a sev-per-bundle map for each id
    per_bundle: Dict[str, List[Optional[str]]] = {fid: [] for fid in top_ids}
    for p in points:
        seen = {f.id: f.severity for f in p.bundle.findings}
        for fid in top_ids:
            per_bundle[fid].append(seen.get(fid))

    headers = "".join(
        f'<th style="padding:6px 8px;font-size:11px;color:#cbd5e1;'
        f'border-bottom:1px solid #334155;">{_esc(p.label[:12])}</th>'
        for p in points
    )
    rows = []
    for fid in top_ids:
        cells = []
        for sev in per_bundle[fid]:
            if sev:
                color = _SEV_COLORS.get(sev, "#94a3b8")
                cells.append(
                    f'<td style="padding:4px 8px;border-bottom:1px solid #1e293b;text-align:center;">'
                    f'<span title="{sev}" style="display:inline-block;width:14px;height:14px;'
                    f'border-radius:3px;background:{color};"></span></td>'
                )
            else:
                cells.append(
                    '<td style="padding:4px 8px;border-bottom:1px solid #1e293b;text-align:center;color:#334155;">·</td>'
                )
        rows.append(
            f'<tr><td style="padding:4px 8px;border-bottom:1px solid #1e293b;'
            f'color:#e2e8f0;white-space:nowrap;"><strong>{_esc(fid)}</strong> '
            f'<span style="color:#94a3b8;font-size:11px;">{_esc(name_for.get(fid, ""))}</span>'
            f'</td>{"".join(cells)}</tr>'
        )

    return (
        '<table style="width:100%;border-collapse:collapse;font-family:system-ui;">'
        f'<thead><tr><th style="padding:6px 8px;text-align:left;color:#cbd5e1;font-size:11px;'
        'border-bottom:1px solid #334155;">Finding</th>'
        + headers + '</tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table>'
    )


# ── Top-level ───────────────────────────────────────────────────────────────

def write_trend_report(
    bundle_paths: List[str],
    output_path: str,
    *,
    hours: float = 24,
    log: Optional[Callable[[str], None]] = None,
    title: str = "Multi-bundle Trend",
    redact: bool = False,
) -> None:
    log = log or (lambda m: None)
    if len(bundle_paths) < 2:
        raise ValueError("Trend analysis requires at least 2 bundles")

    work = tempfile.mkdtemp(prefix="zsa_trend_")
    try:
        results: List[BundleResult] = []
        for i, bp in enumerate(bundle_paths, start=1):
            log(f"[{i}/{len(bundle_paths)}] analyzing {bp}")
            results.append(analyze_bundle(bp, work, hours=hours, log=log, redact=redact))

        points: List[TrendPoint] = []
        for r in results:
            sev_counts: Dict[str, int] = {}
            for f in r.findings:
                sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
            points.append(TrendPoint(
                label=r.label, timestamp=_bundle_timestamp(r),
                severity_counts=sev_counts, finding_ids=r.finding_ids,
                bundle=r,
            ))
        # Sort chronologically.
        points.sort(key=lambda p: p.timestamp)

        bars_svg = _render_stacked_bars(points)
        table_html = _render_finding_trend_table(points)

        generated = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        first = points[0].timestamp.strftime("%Y-%m-%d %H:%M") if points else ""
        last = points[-1].timestamp.strftime("%Y-%m-%d %H:%M") if points else ""
        html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{_esc(title)}</title>
<style>
  body {{ background:#0f172a; color:#e2e8f0; font-family:system-ui,sans-serif; margin:0; padding:24px; }}
  h1 {{ margin:0 0 4px 0; font-size:22px; }}
  h2 {{ font-size:16px; color:#cbd5e1; margin:20px 0 10px; }}
  .meta {{ color:#64748b; font-size:12px; margin-bottom:16px; }}
  table tr:hover td {{ background:#1e293b; }}
</style></head><body>
<h1>{_esc(title)}</h1>
<div class="meta">Generated {generated} · {len(points)} bundle(s) · range {first} → {last}</div>
<h2>Severity over time</h2>
{bars_svg}
<h2>Finding presence by bundle</h2>
<p style="font-size:12px;color:#64748b;">Top {min(20, len(points))} findings ranked by severity-weighted occurrence. Each cell shows the severity in that bundle (· = absent).</p>
{table_html}
</body></html>
"""
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(html)
        log(f"✓ Trend report written: {output_path}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
