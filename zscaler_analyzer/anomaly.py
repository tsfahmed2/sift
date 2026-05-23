"""
Temporal anomaly detection over a single finding's hit timestamps.

Two simple, deterministic detectors (no ML, no scipy dep):

  • Rate spike — bin events into uniform windows and flag any bin whose count
    is `spike_z` standard deviations above the mean (and at least `spike_min`
    events). Reports the spike interval, count, and z-score.

  • Periodic pattern — compute inter-arrival deltas, then check if a sizeable
    cluster of deltas falls within a tight band around a candidate period
    (e.g. ~3600s ± 5%). Reports the period and how many events match.

Both work on the timestamps already collected by IssueTimeline. Output is a
list of `Anomaly` records suitable for embedding in HTML reports.
"""

from __future__ import annotations

import datetime
import math
import statistics
from collections import Counter
from dataclasses import dataclass
from typing import List, Optional, Sequence

from .findings import Finding


@dataclass
class Anomaly:
    finding_id: str
    kind: str                 # 'spike' | 'periodic'
    description: str
    score: float              # z-score for spikes; tightness ratio for periodic
    window_start: Optional[datetime.datetime] = None
    window_end: Optional[datetime.datetime] = None
    count: int = 0


# ── Rate spike detection ────────────────────────────────────────────────────

def _spike_anomalies(
    fid: str,
    timestamps: Sequence[datetime.datetime],
    bin_seconds: int,
    spike_z: float,
    spike_min: int,
) -> List[Anomaly]:
    if len(timestamps) < spike_min * 2:
        return []
    t_min = timestamps[0]
    t_max = timestamps[-1]
    span = (t_max - t_min).total_seconds()
    if span < bin_seconds * 4:
        return []  # not enough range to compare
    nbins = max(4, int(span // bin_seconds) + 1)
    counts = [0] * nbins
    for ts in timestamps:
        idx = int((ts - t_min).total_seconds() // bin_seconds)
        if 0 <= idx < nbins:
            counts[idx] += 1
    mean = statistics.fmean(counts)
    stdev = statistics.pstdev(counts) or 1.0
    out: List[Anomaly] = []
    for i, c in enumerate(counts):
        if c < spike_min:
            continue
        z = (c - mean) / stdev
        if z >= spike_z:
            ws = t_min + datetime.timedelta(seconds=i * bin_seconds)
            we = ws + datetime.timedelta(seconds=bin_seconds)
            out.append(Anomaly(
                finding_id=fid, kind="spike",
                description=f"{c} events in {bin_seconds}s window "
                            f"(baseline {mean:.1f}, z={z:.1f})",
                score=z, window_start=ws, window_end=we, count=c,
            ))
    # Cap to top 5 spikes per finding to avoid noise.
    out.sort(key=lambda a: -a.score)
    return out[:5]


# ── Periodic pattern detection ──────────────────────────────────────────────

def _round_period(seconds: float) -> int:
    """Snap a candidate period to the nearest 'human' bucket (1s..1d)."""
    candidates = [
        1, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800,
        3600, 7200, 10800, 14400, 21600, 43200, 86400,
    ]
    return min(candidates, key=lambda c: abs(c - seconds))


def _periodic_anomalies(
    fid: str,
    timestamps: Sequence[datetime.datetime],
    min_count: int,
    tolerance: float,
) -> List[Anomaly]:
    if len(timestamps) < min_count:
        return []
    deltas = [
        (b - a).total_seconds()
        for a, b in zip(timestamps, timestamps[1:])
        if (b - a).total_seconds() > 0
    ]
    if len(deltas) < min_count - 1:
        return []
    # Snap each delta to a human period bucket and pick the most common.
    snapped = [_round_period(d) for d in deltas]
    common = Counter(snapped).most_common(1)
    if not common:
        return []
    period, freq = common[0]
    if freq < min_count - 1:
        return []
    # Tightness: fraction of deltas falling within ±tolerance of `period`.
    band_lo = period * (1 - tolerance)
    band_hi = period * (1 + tolerance)
    in_band = sum(1 for d in deltas if band_lo <= d <= band_hi)
    tightness = in_band / max(1, len(deltas))
    if tightness < 0.4:
        return []
    return [Anomaly(
        finding_id=fid, kind="periodic",
        description=f"recurring every ~{_format_period(period)} "
                    f"({in_band}/{len(deltas)} intervals match, "
                    f"tightness={tightness:.0%})",
        score=tightness,
        window_start=timestamps[0], window_end=timestamps[-1],
        count=in_band + 1,
    )]


def _format_period(seconds: int) -> str:
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    if seconds < 86400:
        h = seconds // 3600
        return f"{h}h"
    return f"{seconds // 86400}d"


# ── Top-level: scan all findings ────────────────────────────────────────────

def detect_anomalies(
    findings: Sequence[Finding],
    bin_seconds: int = 300,         # 5-minute bins
    spike_z: float = 3.0,
    spike_min: int = 5,
    periodic_min_count: int = 4,
    periodic_tolerance: float = 0.10,
) -> List[Anomaly]:
    out: List[Anomaly] = []
    for f in findings:
        ts = list(getattr(f.timeline, "timestamps", []) or [])
        if len(ts) < 4:
            continue
        out.extend(_spike_anomalies(f.id, ts, bin_seconds, spike_z, spike_min))
        out.extend(_periodic_anomalies(f.id, ts, periodic_min_count, periodic_tolerance))
    out.sort(key=lambda a: (a.kind, -a.score))
    return out


# ── HTML rendering ──────────────────────────────────────────────────────────

def render_anomaly_html(anomalies: List[Anomaly]) -> str:
    if not anomalies:
        return ""

    def _esc(s):
        return (str(s).replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;"))

    rows = []
    for a in anomalies:
        kind_color = "#f97316" if a.kind == "spike" else "#3b82f6"
        win = ""
        if a.window_start and a.window_end:
            win = (
                f' <span style="color:#94a3b8;font-size:11px;">'
                f'{a.window_start.strftime("%Y-%m-%d %H:%M:%S")} → '
                f'{a.window_end.strftime("%H:%M:%S")}</span>'
            )
        rows.append(
            f'<div style="border-left:3px solid {kind_color};padding:8px 12px;'
            f'margin:6px 0;background:#0f172a;border-radius:0 6px 6px 0;">'
            f'<div><strong style="color:{kind_color};">{a.kind.upper()}</strong> '
            f'<strong style="color:#e2e8f0;">{_esc(a.finding_id)}</strong>'
            + win + '</div>'
            f'<div style="font-size:12px;color:#cbd5e1;margin-top:3px;">'
            f'{_esc(a.description)}</div></div>'
        )
    return (
        '<div class="section" id="anomaly-section">'
        f'<h2>📈 Temporal Anomalies ({len(anomalies)})</h2>'
        '<p style="font-size:0.85rem;color:#64748b;margin-bottom:0.5rem;">'
        'Rate spikes (events per window above baseline) and periodic patterns '
        '(repeating intervals) detected in finding timestamps.'
        '</p>'
        + "".join(rows) + "</div>"
    )
