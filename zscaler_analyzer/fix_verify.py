"""
Before/after-fix verification diff.

Take two bundles from the same device — one captured BEFORE applying a fix,
one captured AFTER — and produce a sidecar HTML report that explicitly
classifies each finding into one of:

  • RESOLVED   — fired in `before`, gone in `after` (fix worked)
  • PERSISTENT — still firing in `after`, possibly with reduced hit count
                 (fix partial or unrelated)
  • REGRESSED  — fires in `after` but was absent from `before` (the fix
                 introduced something new)
  • UNCHANGED  — same hit count in both (fix had no effect on this finding)

Hit-count deltas are surfaced per-finding so partial improvements
(e.g. reconnect storms going from 200 hits → 3 hits) are visible. Reuses
``compare.analyze_bundle`` so each bundle goes through the standard
collector → detector pipeline with the same time-window semantics as the
single-bundle flow.

CLI: ``--fix-verify BEFORE_BUNDLE AFTER_BUNDLE [--output PATH]``
"""

from __future__ import annotations

import datetime
import os
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

from .compare import analyze_bundle, BundleResult


# ── Classification ──────────────────────────────────────────────────────────

@dataclass
class FixVerifyEntry:
    """One finding's before/after picture."""
    finding_id: str
    name: str
    severity: str
    category: str
    before_hits: int
    after_hits: int

    @property
    def kind(self) -> str:
        if self.before_hits and not self.after_hits:
            return "resolved"
        if self.after_hits and not self.before_hits:
            return "regressed"
        if self.before_hits and self.after_hits:
            if self.after_hits < self.before_hits:
                return "improved"          # persistent but reduced
            if self.after_hits > self.before_hits:
                return "worsened"          # persistent and increased
            return "unchanged"             # persistent, same count
        return "neither"                   # absent from both (shouldn't list)

    @property
    def delta(self) -> int:
        return self.after_hits - self.before_hits


@dataclass
class FixVerifyReport:
    before: BundleResult
    after: BundleResult
    entries: List[FixVerifyEntry] = field(default_factory=list)

    def filter(self, kind: str) -> List[FixVerifyEntry]:
        return [e for e in self.entries if e.kind == kind]


def build_fix_verify_report(
    before: BundleResult,
    after: BundleResult,
) -> FixVerifyReport:
    """Pair findings from `before` and `after` by ID and classify each."""
    by_id_before: Dict[str, "Finding"] = {f.id: f for f in before.findings}
    by_id_after:  Dict[str, "Finding"] = {f.id: f for f in after.findings}
    all_ids = set(by_id_before) | set(by_id_after)

    entries: List[FixVerifyEntry] = []
    for fid in sorted(all_ids):
        b = by_id_before.get(fid)
        a = by_id_after.get(fid)
        # Pull display data from whichever side has it.
        ref = b or a
        entries.append(FixVerifyEntry(
            finding_id=fid,
            name=getattr(ref, "name", fid),
            severity=getattr(ref, "severity", "INFO"),
            category=getattr(ref, "category", ""),
            before_hits=(b.hit_count if b else 0),
            after_hits=(a.hit_count if a else 0),
        ))

    # Sort: resolved first (good news), then regressed (urgent), then
    # worsened, persistent, improved, unchanged.
    _ORDER = {"resolved": 0, "regressed": 1, "worsened": 2,
              "improved": 3, "unchanged": 4, "neither": 5}
    entries.sort(key=lambda e: (_ORDER.get(e.kind, 9), e.finding_id))
    return FixVerifyReport(before=before, after=after, entries=entries)


# ── HTML rendering ──────────────────────────────────────────────────────────

_KIND_META = {
    "resolved":   ("✓ RESOLVED",   "#22c55e", "Gone in AFTER. Fix worked."),
    "improved":   ("↘ IMPROVED",   "#3b82f6", "Still present, hit count reduced."),
    "unchanged":  ("= UNCHANGED",  "#94a3b8", "Same hit count. Fix had no effect on this finding."),
    "worsened":   ("↗ WORSENED",   "#f97316", "Hit count increased. Investigate."),
    "regressed":  ("⚠ REGRESSED",  "#ef4444", "New in AFTER. Fix introduced something."),
}

_SEV_COLORS = {
    "CRITICAL": "#ef4444", "HIGH": "#f97316",
    "MEDIUM": "#3b82f6", "LOW": "#94a3b8", "INFO": "#64748b",
}


def _esc(s) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def render_fix_verify_html(report: FixVerifyReport,
                           title: str = "Fix Verification") -> str:
    """Self-contained HTML page summarizing the before/after diff."""
    counts = {kind: len(report.filter(kind)) for kind in _KIND_META}

    # Verdict banner — single line that says whether the fix landed.
    if report.before.error or report.after.error:
        verdict = ("ANALYSIS ERROR",
                   "One or both bundles failed to analyze — check the bundle error details below.",
                   "#ef4444")
    elif (
        counts["regressed"] == 0
        and counts["resolved"] >= 1
        and counts["worsened"] == 0
        and counts["improved"] == 0
        and counts["unchanged"] == 0
    ):
        verdict = ("FIX VERIFIED",
                   "All targeted findings resolved with no regressions.",
                   "#22c55e")
    elif counts["regressed"] >= 1:
        verdict = ("REGRESSION DETECTED",
                   f"{counts['regressed']} new finding(s) appeared in AFTER. "
                   f"The fix may have introduced a side effect.",
                   "#ef4444")
    elif counts["resolved"] >= 1 and counts["worsened"] == 0:
        verdict = ("PARTIAL FIX",
                   f"{counts['resolved']} finding(s) resolved but "
                   f"{counts['improved'] + counts['unchanged']} remain.",
                   "#3b82f6")
    elif counts["resolved"] == 0 and counts["worsened"] == 0:
        verdict = ("NO CHANGE",
                   "Findings before and after are identical. "
                   "Fix did not affect any tracked symptom — re-check that "
                   "the right bundles were captured.",
                   "#94a3b8")
    else:
        verdict = ("MIXED RESULTS",
                   f"{counts['resolved']} resolved, "
                   f"{counts['worsened']} got worse.",
                   "#f97316")

    # Group entries by kind for the body.
    sections: List[str] = []
    for kind in ("resolved", "improved", "unchanged", "worsened", "regressed"):
        rows = report.filter(kind)
        if not rows:
            continue
        label, color, blurb = _KIND_META[kind]
        body = []
        for e in rows:
            sev_c = _SEV_COLORS.get(e.severity, "#94a3b8")
            delta_str = f"{e.before_hits} → {e.after_hits}"
            if e.delta != 0:
                arrow = "+" if e.delta > 0 else ""
                delta_str += f"  ({arrow}{e.delta})"
            body.append(
                f'<tr>'
                f'<td style="padding:6px 10px;border-bottom:1px solid #1e293b;color:#e2e8f0;white-space:nowrap;">'
                f'<strong>{_esc(e.finding_id)}</strong></td>'
                f'<td style="padding:6px 10px;border-bottom:1px solid #1e293b;'
                f'color:{sev_c};font-weight:600;font-size:11px;">{_esc(e.severity)}</td>'
                f'<td style="padding:6px 10px;border-bottom:1px solid #1e293b;color:#cbd5e1;">'
                f'{_esc(e.name)}</td>'
                f'<td style="padding:6px 10px;border-bottom:1px solid #1e293b;'
                f'color:#94a3b8;font-family:ui-monospace,monospace;text-align:right;">'
                f'{_esc(delta_str)}</td>'
                f'</tr>'
            )
        sections.append(
            f'<h2 style="color:{color};margin:18px 0 6px;">{label} ({len(rows)})</h2>'
            f'<p style="font-size:12px;color:#94a3b8;margin:0 0 8px;">{_esc(blurb)}</p>'
            f'<table style="width:100%;border-collapse:collapse;font-size:13px;">'
            f'<thead><tr>'
            f'<th style="text-align:left;padding:6px 10px;border-bottom:1px solid #334155;color:#94a3b8;font-size:11px;">ID</th>'
            f'<th style="text-align:left;padding:6px 10px;border-bottom:1px solid #334155;color:#94a3b8;font-size:11px;">Sev</th>'
            f'<th style="text-align:left;padding:6px 10px;border-bottom:1px solid #334155;color:#94a3b8;font-size:11px;">Name</th>'
            f'<th style="text-align:right;padding:6px 10px;border-bottom:1px solid #334155;color:#94a3b8;font-size:11px;">Hits before → after</th>'
            f'</tr></thead><tbody>{"".join(body)}</tbody></table>'
        )

    if not sections:
        sections.append(
            '<p style="color:#94a3b8;padding:24px;text-align:center;">'
            'No findings detected in either bundle.</p>'
        )

    generated = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{_esc(title)}</title>
<style>
  body {{ background:#0f172a; color:#e2e8f0; font-family:system-ui,sans-serif; margin:0; padding:24px; }}
  h1 {{ margin:0 0 4px 0; font-size:22px; }}
  .meta {{ color:#64748b; font-size:12px; margin-bottom:12px; }}
  .verdict {{ background:{verdict[2]}; color:#0f172a; padding:14px 18px; border-radius:8px;
              font-weight:600; margin:0 0 18px; }}
  .verdict h2 {{ margin:0; font-size:18px; color:#0f172a; }}
  .verdict p  {{ margin:4px 0 0; font-weight:400; font-size:13px; color:#0f172a; }}
  .bundles {{ display:grid; grid-template-columns:1fr 1fr; gap:12px; margin-bottom:18px; }}
  .bcard {{ background:#1e293b; padding:10px 14px; border-radius:8px; }}
  .bcard .label {{ color:#94a3b8; font-size:11px; text-transform:uppercase; letter-spacing:0.05em; }}
  .bcard .name  {{ color:#e2e8f0; font-weight:600; margin-top:2px; }}
  .bcard .stats {{ color:#94a3b8; font-size:12px; margin-top:4px; }}
  table tr:hover td {{ background:#1e293b; }}
</style></head><body>
<h1>{_esc(title)}</h1>
<div class="meta">Generated {generated}</div>

<div class="verdict">
  <h2>{_esc(verdict[0])}</h2>
  <p>{_esc(verdict[1])}</p>
</div>

<div class="bundles">
  <div class="bcard"><div class="label">BEFORE</div>
    <div class="name">{_esc(report.before.label)}</div>
    <div class="stats">{len(report.before.findings)} finding(s)
      {'· ERROR: ' + _esc(report.before.error) if report.before.error else ''}</div>
  </div>
  <div class="bcard"><div class="label">AFTER</div>
    <div class="name">{_esc(report.after.label)}</div>
    <div class="stats">{len(report.after.findings)} finding(s)
      {'· ERROR: ' + _esc(report.after.error) if report.after.error else ''}</div>
  </div>
</div>

{"".join(sections)}
</body></html>
"""


# ── Top-level ────────────────────────────────────────────────────────────────

def write_fix_verify_report(
    before_path: str,
    after_path: str,
    output_path: str,
    hours: float = 24,
    log: Optional[Callable[[str], None]] = None,
    title: str = "Fix Verification",
    *,
    redact: bool = False,
) -> FixVerifyReport:
    """Analyze two bundles, build the diff report, write the HTML to disk."""
    log = log or (lambda m: None)
    work_root = tempfile.mkdtemp(prefix="zsa_fix_verify_")
    try:
        log(f"[1/2] analyzing BEFORE: {before_path}")
        before = analyze_bundle(before_path, work_root, hours=hours, log=log, redact=redact)
        log(f"[2/2] analyzing AFTER:  {after_path}")
        after  = analyze_bundle(after_path, work_root, hours=hours, log=log, redact=redact)
        report = build_fix_verify_report(before, after)
        html = render_fix_verify_html(report, title=title)
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(html)
        log(f"✓ Fix-verify report written: {output_path}")
        return report
    finally:
        shutil.rmtree(work_root, ignore_errors=True)
