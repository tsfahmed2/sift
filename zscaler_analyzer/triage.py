"""
Triage scoring: rank findings by "fix this first" priority.

Combines severity, hit count, recency, root-cause status, and downstream
cause→effect chain depth into a single score. Each scored finding includes
the list of reasons that contributed to its score, so reports can explain
*why* something is #1.

No ML, no time estimation — purely rule-weighted.
"""

from __future__ import annotations

import datetime
import math
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Set, Tuple

from .findings import Finding


# Severity weights — chosen so a CRITICAL beats any combination of boosts on a
# MEDIUM (max boost +90 vs min penalty -20), and HIGH beats any combination on a LOW.
_SEVERITY_WEIGHT = {
    "CRITICAL": 200,
    "HIGH": 130,
    "MEDIUM": 60,
    "LOW": 15,
    "INFO": 2,
}

# Recency (last_seen) thresholds.
_RECENT_HOURS = 24
_RECENCY_BOOST = 15
_STALE_PENALTY = -20
_SLEEP_PENALTY = -25

# Root cause and downstream chain.
_ROOT_CAUSE_BOOST = 25
_PER_DOWNSTREAM_BOOST = 5
_MAX_DOWNSTREAM_BOOST = 30  # cap so a hub finding doesn't dwarf severity


@dataclass
class TriageEntry:
    """One scored finding with the reasons that produced its score."""
    finding: Finding
    score: int
    reasons: List[str] = field(default_factory=list)

    @property
    def id(self) -> str:
        return self.finding.id

    def to_dict(self) -> Dict:
        f = self.finding
        return {
            "rank": 0,  # filled in by caller
            "id": f.id,
            "name": f.name,
            "severity": f.severity,
            "category": f.category,
            "score": self.score,
            "reasons": list(self.reasons),
            "hit_count": f.hit_count,
            "first_seen": f.timeline.first_seen.isoformat() if f.timeline.first_seen else None,
            "last_seen": f.timeline.last_seen.isoformat() if f.timeline.last_seen else None,
            "staleness": f.timeline.staleness_status,
        }


def _hit_boost(hit_count: int) -> Tuple[int, str]:
    """Diminishing-returns boost from raw hit count.

    1 hit → 0, 10 hits → 8, 100 hits → 16, 1000 hits → 20 (capped).
    """
    if hit_count <= 1:
        return 0, ""
    boost = min(20, int(math.log10(hit_count) * 8))
    if boost <= 0:
        return 0, ""
    return boost, f"+{boost} hit volume ({hit_count} hits)"


def _recency_boost(finding: Finding, now: datetime.datetime) -> Tuple[int, str]:
    tl = finding.timeline
    status = tl.staleness_status
    if status == "STALE":
        return _STALE_PENALTY, f"{_STALE_PENALTY} stale (not seen recently)"
    if status == "POSSIBLY_RESOLVED":
        return _STALE_PENALTY // 2, f"{_STALE_PENALTY // 2} possibly resolved"
    if not tl.last_seen:
        return 0, ""
    age_hours = (now - tl.last_seen).total_seconds() / 3600.0
    if age_hours <= _RECENT_HOURS:
        return _RECENCY_BOOST, f"+{_RECENCY_BOOST} active in last {_RECENT_HOURS}h"
    return 0, ""


def _downstream_count(
    finding_id: str,
    cause_effect_pairs: Iterable[Tuple[str, str]],
    present_ids: Set[str],
) -> int:
    """How many effect findings (that are also present) does this cause have?"""
    return sum(
        1 for cause, effect in cause_effect_pairs
        if cause == finding_id and effect in present_ids
    )


def score_findings(
    findings: List[Finding],
    root_causes: List[Finding],
    cause_effect_pairs: Iterable[Tuple[str, str]],
    now: datetime.datetime | None = None,
) -> List[TriageEntry]:
    """Score and sort findings by triage priority (highest score first).

    `cause_effect_pairs` is the same list used by `RootCauseCorrelator`
    (List[Tuple[cause_id, effect_id]]).
    """
    if now is None:
        latest = max(
            (
                f.timeline.last_seen
                for f in findings
                if getattr(f, "timeline", None) and getattr(f.timeline, "last_seen", None)
            ),
            default=None,
        )
        wall_now = datetime.datetime.now()
        if latest is not None and (wall_now - latest).total_seconds() > _RECENT_HOURS * 3600:
            now = latest
        else:
            now = wall_now
    root_cause_ids = {r.id for r in root_causes}
    present_ids = {f.id for f in findings}
    pairs_list = list(cause_effect_pairs)

    entries: List[TriageEntry] = []
    for f in findings:
        reasons: List[str] = []
        score = 0

        sev_w = _SEVERITY_WEIGHT.get(f.severity, 5)
        score += sev_w
        reasons.append(f"+{sev_w} severity ({f.severity})")

        hb, hb_reason = _hit_boost(f.hit_count)
        if hb_reason:
            score += hb
            reasons.append(hb_reason)

        rb, rb_reason = _recency_boost(f, now)
        if rb_reason:
            score += rb
            reasons.append(rb_reason)

        if f.id in root_cause_ids:
            score += _ROOT_CAUSE_BOOST
            reasons.append(f"+{_ROOT_CAUSE_BOOST} identified root cause")

        downstream = _downstream_count(f.id, pairs_list, present_ids)
        if downstream:
            chain_boost = min(_MAX_DOWNSTREAM_BOOST, downstream * _PER_DOWNSTREAM_BOOST)
            score += chain_boost
            reasons.append(f"+{chain_boost} {downstream} downstream effect(s)")

        if getattr(f, "sleep_time", False):
            score += _SLEEP_PENALTY
            reasons.append(f"{_SLEEP_PENALTY} logged while device was suspended (sleep-cycle)")

        entries.append(TriageEntry(finding=f, score=score, reasons=reasons))

    entries.sort(key=lambda e: (-e.score, e.finding.id))
    return entries


def render_triage_html(entries: List[TriageEntry], top_n: int = 25) -> str:
    """Render a self-contained HTML section for the report."""
    if not entries:
        return ""

    sev_colors = {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#3b82f6",
        "LOW": "#94a3b8",
        "INFO": "#64748b",
    }

    rows = []
    for rank, e in enumerate(entries[:top_n], start=1):
        f = e.finding
        color = sev_colors.get(f.severity, "#94a3b8")
        reasons_html = "".join(
            f'<li style="margin:1px 0;">{_html_escape(r)}</li>' for r in e.reasons
        )
        rows.append(
            f'<div style="border-left:3px solid {color};padding:10px 14px;margin:8px 0;'
            f'background:#0f172a;border-radius:0 6px 6px 0;">'
            f'<div style="display:flex;justify-content:space-between;align-items:center;gap:12px;">'
            f'<div><strong style="color:{color};font-size:15px;">#{rank} · {_html_escape(f.id)}</strong>'
            f'<span style="color:#e2e8f0;margin-left:8px;">{_html_escape(f.name)}</span></div>'
            f'<div style="font-size:11px;color:#64748b;white-space:nowrap;">'
            f'score <strong style="color:#e2e8f0;">{e.score}</strong> · '
            f'{_html_escape(f.severity)} · {f.hit_count} hits</div></div>'
            f'<details style="margin-top:6px;font-size:11px;color:#94a3b8;">'
            f'<summary style="cursor:pointer;">why this rank</summary>'
            f'<ul style="margin:4px 0 0 16px;padding:0;">{reasons_html}</ul>'
            f'</details></div>'
        )

    shown = min(top_n, len(entries))
    total = len(entries)
    suffix = f" (top {shown} of {total})" if total > shown else ""
    return (
        '<div class="section" id="triage-section">'
        f'<h2>🎯 Fix Order — Triage Priority{suffix}</h2>'
        '<p style="font-size:0.85rem;color:#64748b;margin-bottom:0.5rem;">'
        'Findings ranked by combined severity, recency, hit volume, root-cause '
        'status, and downstream impact. Click "why this rank" for the breakdown.'
        '</p>'
        + "".join(rows)
        + "</div>"
    )


def _html_escape(s: str) -> str:
    return (
        str(s)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )
