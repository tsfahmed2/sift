"""
Master event timeline — unified chronology across every parsed source.

The other timeline views in Sift each show a slice:
  • State timeline (SVG) — component up/down bars
  • Forensic event timeline — events from trace files (EVTX, CSV, DART, …)
  • Network state changes — WLAN / NetworkProfile / NETWORK_CHANGE_EVENT

What's missing is a single chronological narrative that interleaves:
  • Trace events from EVERY parsed file format
  • Finding-matched log lines (with the finding's id/severity as provider/level)
  • Connectivity-state changes from the SVG timeline

This module produces that view. The pitch is: *what was happening across all
sources at this moment in time?* — answerable by scrolling one table.

Sift is a log analyzer. Any log line that's interesting (matched by a
detection) and any trace event with a timestamp belongs in this timeline.
"""

from __future__ import annotations

import datetime
import re
import html as _html
from typing import Any, Dict, List, Optional, Tuple


# ─────────────────────────────────────────────────────────────────────────────
# Timestamp extraction helpers (mirror the engine's helpers, kept local so
# this module doesn't have a hard dependency on detection_dsl).
# ─────────────────────────────────────────────────────────────────────────────

_TS_PATTERNS = [
    (re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?)"),
     ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S")),
    (re.compile(r"(\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2})"),
     ("%m/%d/%Y %H:%M:%S",)),
]


def _extract_ts(text: str) -> Optional[datetime.datetime]:
    """Parse a timestamp from text, preserving sub-second precision on ISO lines
    and delegating all other formats to ``timeline._extract_timestamp``."""
    if not text:
        return None
    future_cutoff = (
        datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        + datetime.timedelta(hours=14)
    )
    for pat, fmts in _TS_PATTERNS:
        m = pat.search(text)
        if not m:
            continue
        s = m.group(1).replace("T", " ")
        for fmt in fmts:
            try:
                ts = datetime.datetime.strptime(s, fmt)
            except (ValueError, TypeError):
                continue
            if ts > future_cutoff:
                break  # bail this pattern; outer loop tries next
            return ts
    from .timeline import _extract_timestamp as _tl_extract_ts
    return _tl_extract_ts(text)


def _esc(s: Any) -> str:
    return _html.escape(str(s) if s is not None else "")


# ─────────────────────────────────────────────────────────────────────────────
# Row construction — turn each source into a uniform shape
# ─────────────────────────────────────────────────────────────────────────────

class _Row:
    """A single chronological row in the master timeline."""
    __slots__ = ("ts", "kind", "source", "provider", "level", "headline",
                 "category", "detail", "finding_id")

    def __init__(self, ts, kind, source, provider, level, headline,
                 category="", detail="", finding_id=""):
        self.ts = ts
        self.kind = kind         # "trace" | "finding" | "state"
        self.source = source     # short basename of the source file
        self.provider = provider # provider name OR finding ID
        self.level = level       # CRITICAL | ERROR | WARNING | INFO | VERBOSE
        self.headline = headline
        self.category = category
        self.detail = detail     # secondary text (full message etc.)
        self.finding_id = finding_id


def _short_source(path: str) -> str:
    return path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]


def _rows_from_trace_analyses(trace_analyses: List) -> List[_Row]:
    """Build rows from the parsed TraceEvent objects of every trace
    analysis. Excludes summary banners and events without timestamps."""
    out: List[_Row] = []
    for ta in trace_analyses or []:
        src = _short_source(getattr(ta, "file_path", "") or "")
        for ev in getattr(ta, "events", []) or []:
            ts = getattr(ev, "timestamp", None)
            if ts is None:
                continue
            # Skip summary / banner events that aren't real records
            evname = getattr(ev, "event_name", "")
            if evname in ("EVTX-Summary", "WinEvent-CSV-Summary",
                          "PSBlock-Snapshot"):
                continue
            level = getattr(ev, "level", None)
            level_str = level.name if hasattr(level, "name") else str(level)
            headline = (getattr(ev, "human_description", "") or
                        evname or
                        getattr(ev, "message", "")[:200])
            out.append(_Row(
                ts=ts, kind="trace", source=src,
                provider=getattr(ev, "provider", "") or "",
                level=level_str,
                headline=headline,
                category=getattr(ev, "category", "") or "",
                detail=(getattr(ev, "message", "") or "")[:500],
            ))
    return out


def _rows_from_findings(findings: List) -> List[_Row]:
    """Build rows from each finding's matched_lines. Each matched line
    becomes one row with the finding's id as provider and severity as
    level. Lines without a parseable timestamp are skipped (they can't
    be placed on a timeline).
    """
    out: List[_Row] = []
    for f in findings or []:
        fid = getattr(f, "id", "")
        fname = getattr(f, "name", "")
        fsev = (getattr(f, "severity", "") or "INFO").upper()
        fcat = getattr(f, "category", "")
        matched = getattr(f, "matched_lines", None) or []
        # Cap rows per finding so a 50k-hit finding doesn't dominate the
        # master timeline. The full set is still available in the
        # finding's evidence-window panel.
        MAX_PER_FINDING = 50
        if len(matched) > MAX_PER_FINDING:
            # Sample evenly across the time range
            step = max(1, len(matched) // MAX_PER_FINDING)
            matched = matched[::step][:MAX_PER_FINDING]
        for src, line in matched:
            ts = _extract_ts(line)
            if ts is None:
                continue
            out.append(_Row(
                ts=ts, kind="finding",
                source=_short_source(src),
                provider=fid,
                level=fsev,
                headline=fname,
                category=fcat,
                detail=line[:500],
                finding_id=fid,
            ))
    return out


def _rows_from_state_changes(connectivity_timeline) -> List[_Row]:
    """Build rows from the connectivity timeline's state changes (the
    same data the SVG timeline visualizes)."""
    out: List[_Row] = []
    if connectivity_timeline is None:
        return out
    changes = getattr(connectivity_timeline, "changes", None) or []
    for ch in changes:
        ts = getattr(ch, "timestamp", None)
        if ts is None:
            continue
        comp = getattr(ch, "component", "")
        from_state = getattr(ch, "from_state", "")
        to_state = getattr(ch, "to_state", "")
        # Severity heuristic: transitioning to a DOWN-ish state is WARNING
        bad = ("DOWN", "DISCONNECTED", "ERROR", "FAIL")
        if any(b in to_state.upper() for b in bad):
            level = "WARNING"
        else:
            level = "INFO"
        out.append(_Row(
            ts=ts, kind="state",
            source="(connectivity timeline)",
            provider=comp,
            level=level,
            headline=f"{from_state} → {to_state}",
            category="state-change",
            detail=getattr(ch, "raw_line", "")[:500],
        ))
    return out


# ─────────────────────────────────────────────────────────────────────────────
# Renderer
# ─────────────────────────────────────────────────────────────────────────────

_KIND_LABELS = {
    "trace":   ("Trace event",  "🔬"),
    "finding": ("Finding hit",  "⚠"),
    "state":   ("State change", "📡"),
}

_LEVEL_COLORS = {
    "CRITICAL": "#dc2626",
    "ERROR":    "#ea580c",
    "WARNING":  "#d97706",
    "INFO":     "#2563eb",
    "VERBOSE":  "#94a3b8",
    "HIGH":     "#ea580c",
    "MEDIUM":   "#2563eb",
    "LOW":      "#64748b",
}


def render_master_timeline(
        trace_analyses: List,
        findings: List,
        connectivity_timeline=None,
        max_rows: int = 2000,
        window_start=None,
        window_end=None) -> str:
    """Render a chronological master timeline interleaving every event
    type Sift knows about. Returns "" if there's nothing to show.

    `window_start` / `window_end` (datetime, optional): if set, drop any
    row whose timestamp falls outside [window_start, window_end]. This is
    how trace events (pcap/etl/evtx) get clipped to the user's chosen
    time filter — log-line rows are already pre-filtered upstream by the
    collector, but trace-derived events come from a separate pipeline.

    Smart capping: if total rows exceed `max_rows`, we keep ALL trace
    events with non-INFO severity and ALL state changes (those are
    typically rare and important), then sample INFO/VERBOSE proportionally
    to fit the budget. Same approach as the Forensic event timeline.
    """
    rows: List[_Row] = []
    rows.extend(_rows_from_trace_analyses(trace_analyses))
    rows.extend(_rows_from_findings(findings))
    rows.extend(_rows_from_state_changes(connectivity_timeline))

    if not rows:
        return ""

    # Time-window clip. Normalize aware datetimes to UTC before stripping tzinfo
    # so EVTX/ISO offsets aren't shifted by their local UTC offset.
    def _strip(dt):
        if dt is not None and dt.tzinfo is not None:
            return dt.astimezone(datetime.timezone.utc).replace(tzinfo=None)
        return dt
    ws = _strip(window_start)
    we = _strip(window_end)
    if ws is not None or we is not None:
        def _in_window(r) -> bool:
            t = r.ts
            if t is None:
                return True
            t = _strip(t)
            if ws is not None and t < ws:
                return False
            if we is not None and t > we:
                return False
            return True
        rows = [r for r in rows if _in_window(r)]
        if not rows:
            return ""

    # Normalize timestamps: convert aware datetimes to UTC naive so sorting
    # across mixed sources preserves true chronological order.
    for _r in rows:
        try:
            if _r.ts is not None and _r.ts.tzinfo is not None:
                _r.ts = _r.ts.astimezone(datetime.timezone.utc).replace(tzinfo=None)
        except Exception:
            pass
    rows.sort(key=lambda r: r.ts)

    truncated = False
    total = len(rows)
    if total > max_rows:
        truncated = True
        important = [r for r in rows if r.level in (
            "CRITICAL", "ERROR", "WARNING", "HIGH")]
        info_or_below = [r for r in rows if r.level not in (
            "CRITICAL", "ERROR", "WARNING", "HIGH")]
        budget = max(0, max_rows - len(important))
        if budget and info_or_below:
            step = max(1, len(info_or_below) // budget)
            sampled = info_or_below[::step][:budget]
        else:
            sampled = []
        rows = sorted(important + sampled, key=lambda r: r.ts)

    # ── Render ──
    parts: List[str] = []
    parts.append('<section class="mt-section">')
    parts.append('<div class="mt-head">')
    parts.append('<h2>🧭 Master event timeline</h2>')
    parts.append('<div class="mt-sub">')
    parts.append(
        f'Chronological merge of trace events, finding-matched log lines, '
        f'and component state changes. {total:,} total events; '
        f'{len(rows):,} shown'
        f'{" (truncated)" if truncated else ""}.'
    )
    parts.append('</div></div>')

    # Filter pills + search box (client-side)
    parts.append('<div class="mt-filter-bar">')
    parts.append('<input id="mt-search" type="search" placeholder="Filter — provider, headline, source, level…">')
    parts.append('<div class="mt-pills">')
    for kind, (label, icon) in _KIND_LABELS.items():
        parts.append(
            f'<button class="mt-pill mt-kind-{kind} active" '
            f'onclick="_mtTogglePill(this, \'{kind}\')">'
            f'{icon} {label}</button>'
        )
    parts.append('</div></div>')

    parts.append('<div class="mt-table-wrap">')
    parts.append('<table class="mt-tbl">')
    parts.append('<thead><tr>')
    parts.append('<th>Time</th><th>Kind</th><th>Source</th>'
                 '<th>Provider / ID</th><th>Level</th>'
                 '<th>Event</th></tr></thead>')
    parts.append('<tbody id="mt-tbody">')
    for r in rows:
        ts_str = r.ts.strftime("%Y-%m-%d %H:%M:%S")
        kind_label, kind_icon = _KIND_LABELS.get(r.kind, ("?", ""))
        level_color = _LEVEL_COLORS.get(r.level.upper(), "#64748b")
        parts.append(
            f'<tr class="mt-row mt-kind-{r.kind} mt-lvl-{r.level.lower()}" '
            f'data-kind="{r.kind}" data-level="{_esc(r.level)}">'
            f'<td class="mt-ts">{_esc(ts_str)}</td>'
            f'<td class="mt-kind">'
            f'<span class="mt-kind-pill mt-kind-pill-{r.kind}">'
            f'{kind_icon} {kind_label}</span></td>'
            f'<td class="mt-src">{_esc(r.source)}</td>'
            f'<td class="mt-prov">{_esc(r.provider)}'
            + (f' <a href="#finding-{_esc(r.finding_id)}" class="mt-finding-link">↗</a>'
               if r.finding_id else '')
            + f'</td>'
            f'<td class="mt-lvl"><span class="mt-lvl-pill" '
            f'style="background:{level_color}">{_esc(r.level)}</span></td>'
            f'<td class="mt-event">'
            f'<span class="mt-headline">{_esc(r.headline[:200])}</span>'
            + (f'<details class="mt-detail-details"><summary>raw</summary>'
               f'<pre class="mt-detail">{_esc(r.detail)}</pre></details>'
               if r.detail else '')
            + f'</td></tr>'
        )
    parts.append('</tbody></table>')
    parts.append('</div>')

    parts.append('</section>')
    parts.append(_MT_CSS_AND_JS)
    return "".join(parts)


_MT_CSS_AND_JS = """
<style>
.mt-section{margin:24px 0;border:1px solid #e2e8f0;border-radius:8px;
  background:#fff;overflow:hidden}
.mt-head{padding:14px 18px;background:#f8fafc;border-bottom:1px solid #e2e8f0}
.mt-head h2{margin:0;font-size:1.05rem;color:#0f172a}
.mt-sub{font-size:0.78rem;color:#64748b;margin-top:4px}
.mt-filter-bar{padding:10px 18px;background:#fafbfc;border-bottom:1px solid #e2e8f0;
  display:flex;gap:12px;align-items:center;flex-wrap:wrap}
.mt-filter-bar input{flex:1;min-width:240px;padding:6px 10px;
  border:1px solid #cbd5e1;border-radius:4px;font-size:0.82rem}
.mt-pills{display:flex;gap:4px}
.mt-pill{background:#fff;border:1px solid #cbd5e1;padding:3px 10px;
  font-size:0.72rem;border-radius:12px;cursor:pointer;color:#475569}
.mt-pill.active{background:#2563eb;color:#fff;border-color:#2563eb}
.mt-pill:hover:not(.active){background:#e2e8f0}
.mt-table-wrap{max-height:560px;overflow:auto}
.mt-tbl{width:100%;border-collapse:collapse;font-size:0.78rem}
.mt-tbl thead{position:sticky;top:0;background:#f1f5f9;z-index:5}
.mt-tbl th{text-align:left;padding:8px;color:#334155;font-weight:600;
  border-bottom:1px solid #cbd5e1}
.mt-tbl td{padding:6px 8px;border-bottom:1px solid #f1f5f9;
  color:#0f172a;vertical-align:top}
.mt-ts{font-family:ui-monospace,monospace;color:#475569;white-space:nowrap;font-size:0.74rem}
.mt-kind-pill{display:inline-block;padding:1px 8px;border-radius:8px;
  font-size:0.66rem;font-weight:600}
.mt-kind-pill-trace{background:#dbeafe;color:#1e40af}
.mt-kind-pill-finding{background:#fee2e2;color:#991b1b}
.mt-kind-pill-state{background:#e0e7ff;color:#3730a3}
.mt-src{font-family:ui-monospace,monospace;font-size:0.72rem;color:#64748b;
  max-width:200px;word-break:break-all}
.mt-prov{font-family:ui-monospace,monospace;font-size:0.74rem;color:#0f172a}
.mt-finding-link{color:#2563eb;text-decoration:none;font-size:0.78rem}
.mt-finding-link:hover{text-decoration:underline}
.mt-lvl-pill{display:inline-block;padding:1px 8px;border-radius:8px;
  font-size:0.66rem;font-weight:600;color:#fff}
.mt-headline{display:block;color:#0f172a}
.mt-detail-details{margin-top:2px;font-size:0.72rem;color:#64748b}
.mt-detail-details summary{cursor:pointer;display:inline-block}
.mt-detail{background:#f8fafc;padding:6px;border-radius:4px;margin:4px 0;
  white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,monospace;
  font-size:0.7rem}
.mt-row[data-hidden]{display:none}
</style>
<script>
function _mtTogglePill(btn, kind) {
  btn.classList.toggle("active");
  _mtApplyFilter();
}
function _mtApplyFilter() {
  var pills = document.querySelectorAll('.mt-pill');
  var activeKinds = new Set();
  pills.forEach(function(p) {
    if (p.classList.contains('active')) {
      var c = Array.from(p.classList).find(function(x){
        return x.startsWith('mt-kind-') && x !== 'mt-kind-pill';
      });
      if (c) activeKinds.add(c.replace('mt-kind-', ''));
    }
  });
  var q = (document.getElementById('mt-search') || {}).value || '';
  q = q.toLowerCase().trim();
  var rows = document.querySelectorAll('#mt-tbody .mt-row');
  rows.forEach(function(r) {
    var kindOk = activeKinds.has(r.dataset.kind);
    var textOk = !q || r.textContent.toLowerCase().indexOf(q) !== -1;
    if (kindOk && textOk) r.removeAttribute('data-hidden');
    else r.setAttribute('data-hidden', '1');
  });
}
document.addEventListener('DOMContentLoaded', function() {
  var s = document.getElementById('mt-search');
  if (s) s.addEventListener('input', _mtApplyFilter);
});
</script>
"""
