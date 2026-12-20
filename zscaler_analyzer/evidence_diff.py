"""
Evidence diff — what specifically is different in the logs?

The finding-set diff says "CSC-009 fires on bundle A, not on B." That answers
*what's different*, not *why*. The 10× more useful question — "why does this
work for User A but not User B on what looks like the same setup?" — needs the
underlying log-line evidence, not just the verdicts.

This module pairs the matched_lines from each bundle's findings and surfaces
the lines that are unique to A or unique to B, grouped by source file and
detection. Deduplication is done after stripping timestamps and other
per-occurrence noise so "the same kind of line" lines up across bundles.

Two views:

  • By detection — for each finding ID present in either bundle, show the
    matched_lines unique to A vs unique to B. Useful when you have a
    suspicion ("CSC-009 fires on A but not B — show me the routing-error
    lines that A has").

  • By source file — for each log file present in both bundles, show the
    *normalized* lines unique to each side. Useful for the broader
    "what's actually happening differently" question without committing
    to a specific detection.

CLI: ``--evidence-diff BUNDLE_A BUNDLE_B [--output PATH]``
"""

from __future__ import annotations

import datetime
import os
import re
import shutil
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

from .compare import analyze_bundle, BundleResult


# ── Line normalization ──────────────────────────────────────────────────────
# Strips per-occurrence noise so "the same kind of line" matches across
# bundles and timestamps. Tuned for ZCC + Cisco DART log shapes.

_NORMALIZERS: List[Tuple[re.Pattern, str]] = [
    # ISO-ish timestamps (with or without subseconds + tz)
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\s*[(\[]?[-+]\d{4}[)\]]?)?"), "<TS>"),
    # M/D/YYYY HH:MM:SS AM/PM (Windows EVTX-CSV)
    (re.compile(r"\b\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}\s*[AP]M\b"), "<TS>"),
    # Syslog timestamp
    (re.compile(r"\b[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"), "<TS>"),
    # IPv4 addresses (keeps subnet shape but loses identity)
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "<IP>"),
    # IPv6
    (re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b"), "<IPv6>"),
    # Process IDs / thread IDs in brackets — [12345:67890]
    (re.compile(r"\[\d{2,7}:\d{2,7}\]"), "[<PID>:<TID>]"),
    # Connection IDs — ID=1234567890
    (re.compile(r"\bID=\d+"), "ID=<N>"),
    # Standalone large numbers (sequence counters, byte counts)
    (re.compile(r"\b\d{6,}\b"), "<N>"),
    # UUIDs
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<UUID>"),
    # SHA-1 / SHA-256 hashes
    (re.compile(r"\b[0-9a-fA-F]{40,64}\b"), "<HASH>"),
    # Squeeze whitespace
    (re.compile(r"\s+"), " "),
]


def _normalize(line: str) -> str:
    """Replace per-occurrence noise with placeholders so equivalent lines
    from different bundles compare equal."""
    s = line
    for pat, repl in _NORMALIZERS:
        s = pat.sub(repl, s)
    return s.strip()


# ── Diff data shapes ────────────────────────────────────────────────────────

@dataclass
class DetectionEvidenceDiff:
    """Per-detection: which normalized lines are unique to A vs B."""
    finding_id: str
    name: str
    severity: str
    a_only: List[str] = field(default_factory=list)
    b_only: List[str] = field(default_factory=list)
    common: int = 0           # count of normalized lines present in both
    a_hits: int = 0           # raw hit counts from each bundle's finding
    b_hits: int = 0


@dataclass
class SourceEvidenceDiff:
    """Per-source-file: which normalized lines exist in A only vs B only.

    Scoped to lines whose normalized form contains an interesting
    keyword (error / fail / disconnect / timeout / etc.) so we don't
    flood the report with routine log entries that happen to differ
    between bundles for benign reasons."""
    source: str          # basename of the log file
    a_only: List[str] = field(default_factory=list)
    b_only: List[str] = field(default_factory=list)


@dataclass
class EvidenceDiffReport:
    a: BundleResult
    b: BundleResult
    by_detection: List[DetectionEvidenceDiff] = field(default_factory=list)
    by_source: List[SourceEvidenceDiff] = field(default_factory=list)


# ── Build the diff ──────────────────────────────────────────────────────────

# Lines we care about in source-level diff. Skip routine "tunnel up", "OK",
# "INF" status spam — we want anomalies, not normal heartbeats.
_INTERESTING_KEYWORDS = re.compile(
    r"(?i)\b(?:error|fail|exception|timeout|denied|reject|reset|disconnect|"
    r"unreachable|unauth|forbidden|invalid|missing|stale|reason\s*code|"
    r"WAR|ERR|CRITICAL|abort|crash|panic|loop)\b"
)


def _detection_diff_one(fid: str, name: str, severity: str,
                        a_lines: List[Tuple[str, str]],
                        b_lines: List[Tuple[str, str]]
                        ) -> DetectionEvidenceDiff:
    a_norm = {_normalize(line) for src, line in a_lines}
    b_norm = {_normalize(line) for src, line in b_lines}
    a_norm.discard(""); b_norm.discard("")
    return DetectionEvidenceDiff(
        finding_id=fid, name=name, severity=severity,
        a_only=sorted(a_norm - b_norm)[:30],
        b_only=sorted(b_norm - a_norm)[:30],
        common=len(a_norm & b_norm),
        a_hits=len(a_lines),
        b_hits=len(b_lines),
    )


def _source_diffs(a_findings, b_findings) -> List[SourceEvidenceDiff]:
    """Aggregate matched_lines across all findings, group by source basename,
    diff normalized line sets."""
    by_a: Dict[str, Set[str]] = defaultdict(set)
    by_b: Dict[str, Set[str]] = defaultdict(set)

    for f in a_findings:
        for src, line in (getattr(f, "matched_lines", None) or []):
            base = os.path.basename(src) if src else "(unknown)"
            n = _normalize(line)
            if n and _INTERESTING_KEYWORDS.search(n):
                by_a[base].add(n)
    for f in b_findings:
        for src, line in (getattr(f, "matched_lines", None) or []):
            base = os.path.basename(src) if src else "(unknown)"
            n = _normalize(line)
            if n and _INTERESTING_KEYWORDS.search(n):
                by_b[base].add(n)

    out: List[SourceEvidenceDiff] = []
    for base in sorted(set(by_a) | set(by_b)):
        a_only = sorted(by_a[base] - by_b[base])[:20]
        b_only = sorted(by_b[base] - by_a[base])[:20]
        if a_only or b_only:
            out.append(SourceEvidenceDiff(source=base, a_only=a_only, b_only=b_only))
    return out


def build_evidence_diff(a: BundleResult, b: BundleResult) -> EvidenceDiffReport:
    by_id_a = {f.id: f for f in a.findings}
    by_id_b = {f.id: f for f in b.findings}
    all_ids = set(by_id_a) | set(by_id_b)

    by_det: List[DetectionEvidenceDiff] = []
    for fid in sorted(all_ids):
        fa = by_id_a.get(fid)
        fb = by_id_b.get(fid)
        ref = fa or fb
        a_lines = (getattr(fa, "matched_lines", None) or []) if fa else []
        b_lines = (getattr(fb, "matched_lines", None) or []) if fb else []
        d = _detection_diff_one(
            fid=fid,
            name=getattr(ref, "name", fid),
            severity=getattr(ref, "severity", "INFO"),
            a_lines=a_lines, b_lines=b_lines,
        )
        # Only include detections where evidence actually differs between
        # the two bundles. Findings with identical normalized line sets
        # would just be noise here.
        if d.a_only or d.b_only:
            by_det.append(d)

    by_src = _source_diffs(a.findings, b.findings)

    return EvidenceDiffReport(a=a, b=b, by_detection=by_det, by_source=by_src)


# ── HTML rendering ──────────────────────────────────────────────────────────

_SEV_COLORS = {
    "CRITICAL": "#ef4444", "HIGH": "#f97316",
    "MEDIUM": "#3b82f6", "LOW": "#94a3b8", "INFO": "#64748b",
}


def _esc(s) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def _render_line_block(label: str, color: str, lines: List[str]) -> str:
    if not lines:
        return (f'<div style="color:#475569;font-style:italic;font-size:11px;'
                f'padding:6px 10px;">{_esc(label)}: (no unique lines)</div>')
    rows = []
    for ln in lines[:20]:
        rows.append(
            f'<div style="font-family:ui-monospace,monospace;font-size:11px;'
            f'color:#cbd5e1;padding:3px 0;border-bottom:1px solid #1e293b;'
            f'word-break:break-all;">{_esc(ln[:300])}'
            + ('…' if len(ln) > 300 else '')
            + '</div>'
        )
    if len(lines) > 20:
        rows.append(f'<div style="color:#64748b;font-size:11px;padding:4px 0;">'
                    f'… +{len(lines)-20} more</div>')
    return (f'<div style="background:#0f172a;border-left:3px solid {color};'
            f'padding:8px 12px;margin:6px 0;">'
            f'<div style="color:{color};font-weight:600;font-size:12px;'
            f'margin-bottom:4px;">{_esc(label)} ({len(lines)})</div>'
            f'{"".join(rows)}</div>')


def render_evidence_diff_html(report: EvidenceDiffReport,
                              title: str = "Evidence Diff") -> str:
    a_lbl = _esc(report.a.label)
    b_lbl = _esc(report.b.label)

    # By-detection sections
    det_sections: List[str] = []
    for d in report.by_detection[:50]:  # cap at 50 to keep page sane
        sev_c = _SEV_COLORS.get(d.severity, "#94a3b8")
        det_sections.append(
            f'<div style="background:#1e293b;border-radius:8px;padding:14px 18px;margin:12px 0;">'
            f'<div style="display:flex;justify-content:space-between;align-items:baseline;">'
            f'<div><span style="color:{sev_c};font-weight:600;">{_esc(d.severity)}</span> '
            f'<strong style="color:#e2e8f0;">{_esc(d.finding_id)}</strong> '
            f'<span style="color:#94a3b8;">{_esc(d.name)}</span></div>'
            f'<div style="color:#64748b;font-size:11px;font-family:ui-monospace,monospace;">'
            f'A: {d.a_hits} hits · B: {d.b_hits} hits · {d.common} common normalized line(s)</div>'
            f'</div>'
            f'<div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:8px;">'
            f'<div>{_render_line_block(f"Lines unique to {a_lbl}", "#fbbf24", d.a_only)}</div>'
            f'<div>{_render_line_block(f"Lines unique to {b_lbl}", "#3b82f6", d.b_only)}</div>'
            f'</div></div>'
        )

    # By-source sections
    src_sections: List[str] = []
    for s in report.by_source[:30]:
        src_sections.append(
            f'<div style="background:#1e293b;border-radius:8px;padding:14px 18px;margin:12px 0;">'
            f'<div style="color:#e2e8f0;font-weight:600;font-family:ui-monospace,monospace;">{_esc(s.source)}</div>'
            f'<div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:8px;">'
            f'<div>{_render_line_block(f"Only in {a_lbl}", "#fbbf24", s.a_only)}</div>'
            f'<div>{_render_line_block(f"Only in {b_lbl}", "#3b82f6", s.b_only)}</div>'
            f'</div></div>'
        )

    if not det_sections and not src_sections:
        body = ('<p style="color:#94a3b8;padding:24px;text-align:center;">'
                'After timestamp/IP/PID normalization, the matched-line evidence '
                'in both bundles looks the same. Differences are likely temporal, '
                'not structural. Try the configuration diff or finding-set diff.</p>')
    else:
        body = (
            '<h2 style="color:#cbd5e1;font-size:16px;margin:20px 0 8px;">'
            f'Per-detection ({len(report.by_detection)})</h2>'
            f'{"".join(det_sections)}'
            '<h2 style="color:#cbd5e1;font-size:16px;margin:24px 0 8px;">'
            f'Per-source-file ({len(report.by_source)})</h2>'
            f'{"".join(src_sections)}'
        )

    generated = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{_esc(title)}</title>
<style>
  body {{ background:#0f172a; color:#e2e8f0; font-family:system-ui,sans-serif; margin:0; padding:24px; }}
  h1 {{ margin:0 0 4px 0; font-size:22px; }}
  .meta {{ color:#64748b; font-size:12px; margin-bottom:18px; }}
  .legend {{ background:#1e293b; padding:10px 14px; border-radius:8px; font-size:12px; color:#94a3b8; margin-bottom:14px; }}
  .legend strong.a {{ color:#fbbf24; }}
  .legend strong.b {{ color:#3b82f6; }}
</style></head><body>
<h1>{_esc(title)}</h1>
<div class="meta">Generated {generated} · A = {a_lbl} ({len(report.a.findings)} findings) · B = {b_lbl} ({len(report.b.findings)} findings)</div>
<div class="legend">
  Per-occurrence noise (timestamps, IPs, PIDs, connection IDs, big numbers, UUIDs, hashes) is normalized to placeholders so equivalent lines align across bundles.
  <strong class="a">Yellow</strong> = lines only in <strong>{a_lbl}</strong>;
  <strong class="b">blue</strong> = lines only in <strong>{b_lbl}</strong>.
  Per-source view is filtered to interesting keywords (error / fail / timeout / disconnect / etc.) to suppress routine status traffic.
</div>
{body}
</body></html>
"""


def write_evidence_diff_report(
    bundle_a: str, bundle_b: str, output_path: str,
    hours: float = 24,
    log: Optional[Callable[[str], None]] = None,
    title: str = "Evidence Diff",
    *,
    redact: bool = False,
) -> EvidenceDiffReport:
    log = log or (lambda m: None)
    work_root = tempfile.mkdtemp(prefix="zsa_evidence_diff_")
    try:
        log(f"[1/2] analyzing A: {bundle_a}")
        a = analyze_bundle(bundle_a, work_root, hours=hours, log=log, redact=redact)
        log(f"[2/2] analyzing B: {bundle_b}")
        b = analyze_bundle(bundle_b, work_root, hours=hours, log=log, redact=redact)
        report = build_evidence_diff(a, b)
        html = render_evidence_diff_html(report, title=title)
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(html)
        log(f"✓ Evidence-diff report written: {output_path}")
        return report
    finally:
        shutil.rmtree(work_root, ignore_errors=True)
