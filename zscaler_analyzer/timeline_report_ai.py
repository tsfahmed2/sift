"""
AI-augmented narrative report for the Log Analyzer.

Companion to timeline_report.py — same inputs (findings + correlator) but
enriches the narrative with a Claude-generated executive summary,
chapter-level insights, and root-cause recommendations.

Requires:
    ANTHROPIC_API_KEY environment variable
    pip install anthropic   (or curl fallback)

Use this ONLY when you want to compare local-only narrative output against
AI-augmented output. The non-AI version is the default for confidential data.

Integration (cli.py)
--------------------
    from .timeline_report_ai import render_narrative_html_ai

    if args.timeline_ai:
        narr = build_narrative(findings, correlator)   # same builder
        with open(ai_path, "w") as fh:
            fh.write(render_narrative_html_ai(narr, sysinfo=sysinfo))

CLI flag wiring is shown at the bottom of this file.
"""

from __future__ import annotations

import os
import json
import urllib.request
import urllib.error
import html as _html_mod
from typing import Any, Dict, List, Optional

from .timeline_report import (
    Narrative, NarrativeChapter, _e, _fmt_ts, _SEV_HEX, _SEV_BG,
    _CHAPTER_ICON, _CHAPTER_LABEL,
    CHAPTER_ONSET, CHAPTER_BURST, CHAPTER_CASCADE, CHAPTER_RESOLUTION,
    _fmt_duration, _chapter_link_phrase,
)
from .constants import SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SEV_LOW, SEV_INFO
from .utils import _log
import collections


# =============================================================================
#  Claude API client (stdlib-only — no `anthropic` package required)
# =============================================================================

ANTHROPIC_API_URL = "https://api.anthropic.com/v1/messages"
DEFAULT_MODEL     = "claude-sonnet-4-20250514"
DEFAULT_TIMEOUT   = 60


def _call_claude(
    system_prompt: str,
    user_prompt: str,
    model: str = DEFAULT_MODEL,
    max_tokens: int = 2000,
    timeout: int = DEFAULT_TIMEOUT,
) -> Optional[str]:
    """Call Claude API using stdlib urllib. Returns response text or None on failure."""
    api_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if not api_key:
        _log("  ⚠  ANTHROPIC_API_KEY not set — skipping AI enrichment")
        return None

    payload = json.dumps({
        "model":      model,
        "max_tokens": max_tokens,
        "system":     system_prompt,
        "messages":   [{"role": "user", "content": user_prompt}],
    }).encode("utf-8")

    req = urllib.request.Request(
        ANTHROPIC_API_URL,
        data=payload,
        headers={
            "content-type":      "application/json",
            "x-api-key":         api_key,
            "anthropic-version": "2023-06-01",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        blocks = data.get("content", [])
        text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
        return text.strip() or None
    except urllib.error.HTTPError as e:
        try:
            err = json.loads(e.read().decode("utf-8"))
            msg = err.get("error", {}).get("message", str(e))
        except Exception:
            msg = str(e)
        _log(f"  ⚠  Claude API HTTP {e.code}: {msg}")
        return None
    except urllib.error.URLError as e:
        _log(f"  ⚠  Claude API network error: {e.reason}")
        return None
    except Exception as e:
        _log(f"  ⚠  Claude API error: {e}")
        return None


# =============================================================================
#  Summarization prompts
# =============================================================================

_EXEC_SYSTEM = (
    "You are a senior security engineer reviewing aggregated log analysis output. "
    "Your job is to produce a concise executive summary that explains WHAT HAPPENED "
    "in plain language — not to list findings verbatim. Lead with impact, then "
    "cause, then remediation. Do not invent facts; only describe what the input "
    "contains. If the input is sparse or inconclusive, say so explicitly. "
    "Respond ONLY with a JSON object matching this schema — no markdown fences, "
    "no preamble:\n"
    "{\n"
    '  "headline": "One-sentence summary, under 25 words.",\n'
    '  "narrative": "2-4 sentence paragraph explaining the incident in plain English.",\n'
    '  "impact_level": "low" | "medium" | "high" | "critical",\n'
    '  "key_findings": ["short finding 1", "short finding 2", ...],\n'
    '  "recommendations": ["actionable rec 1", "actionable rec 2", ...]\n'
    "}"
)


def _build_exec_prompt(narr: Narrative) -> str:
    """Build a compact summary of the narrative for Claude to analyze."""
    parts: List[str] = []
    parts.append(f"# Incident Analysis Input")
    parts.append(f"Duration: {narr.duration_hours:.1f}h")
    parts.append(f"Window: {_fmt_ts(narr.first_ts)} to {_fmt_ts(narr.last_ts)}")
    parts.append(f"Total findings: {narr.total_findings}")
    parts.append(f"Total narrative moments: {len(narr.chapters)}")
    parts.append("")
    parts.append("## Severity distribution")
    for sev in (SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SEV_LOW, SEV_INFO):
        c = narr.severity_counts.get(sev, 0)
        if c:
            parts.append(f"- {sev}: {c}")

    if narr.root_causes:
        parts.append("")
        parts.append("## Identified root causes (from temporal correlation)")
        for rc in narr.root_causes[:10]:
            parts.append(f"- [{rc.severity}] {rc.id}: {rc.name}")

    # Chapters: onsets first (most informative), then bursts, capped for token economy
    onsets   = [c for c in narr.chapters if c.chapter_type == CHAPTER_ONSET]
    bursts   = [c for c in narr.chapters if c.chapter_type == CHAPTER_BURST]
    cascades = [c for c in narr.chapters if c.chapter_type == CHAPTER_CASCADE]

    if onsets:
        parts.append("")
        parts.append("## Findings (onset, chronological)")
        for ch in onsets[:30]:
            ts = _fmt_ts(ch.timestamp) or "no timestamp"
            parts.append(
                f"- [{ts}] [{ch.severity}] {ch.finding_id}: {ch.finding_name} "
                f"({ch.event_count:,} events)"
            )

    if cascades:
        parts.append("")
        parts.append("## Detected cause->effect cascades")
        for ch in cascades[:15]:
            ts = _fmt_ts(ch.timestamp) or "?"
            parts.append(
                f"- [{ts}] {ch.related_finding_id} -> {ch.finding_id} "
                f"(confidence: {ch.confidence})"
            )

    if bursts:
        parts.append("")
        parts.append("## Notable activity bursts")
        for ch in bursts[:10]:
            ts = _fmt_ts(ch.timestamp) or "?"
            parts.append(
                f"- [{ts}] {ch.finding_id}: {ch.event_count:,} events in "
                f"{_fmt_duration(ch.duration_sec)}"
            )

    # Sample evidence from top-severity onsets
    top_sev_onsets = [
        c for c in onsets
        if c.severity in (SEV_CRITICAL, SEV_HIGH) and c.evidence_lines
    ][:5]
    if top_sev_onsets:
        parts.append("")
        parts.append("## Sample log evidence (top-severity)")
        for ch in top_sev_onsets:
            parts.append(f"### {ch.finding_id} ({ch.severity})")
            for line in ch.evidence_lines[:2]:
                parts.append(f"  {line[:300]}")

    return "\n".join(parts)


def summarize_with_claude(narr: Narrative) -> Optional[Dict[str, Any]]:
    """Run Claude analysis over the narrative. Returns parsed dict or None."""
    if not narr.chapters:
        return None

    prompt = _build_exec_prompt(narr)
    _log(f"  Calling Claude API (model={DEFAULT_MODEL})...")
    raw = _call_claude(_EXEC_SYSTEM, prompt, max_tokens=2000)
    if not raw:
        return None

    # Claude should return pure JSON, but be tolerant of accidental fences
    cleaned = raw.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("```", 2)[1]
        if cleaned.startswith("json"):
            cleaned = cleaned[4:]
        cleaned = cleaned.rsplit("```", 1)[0].strip()

    try:
        result = json.loads(cleaned)
        # Light validation
        for required in ("headline", "narrative", "impact_level"):
            if required not in result:
                _log(f"  ⚠  Claude response missing field '{required}'")
                return None
        result.setdefault("key_findings",   [])
        result.setdefault("recommendations", [])
        _log(f"  ✓  Claude returned executive summary "
             f"(impact={result.get('impact_level')})")
        return result
    except json.JSONDecodeError as e:
        _log(f"  ⚠  Claude response was not valid JSON: {e}")
        _log(f"     First 200 chars: {cleaned[:200]}")
        return None


# =============================================================================
#  HTML renderer — AI-augmented narrative
# =============================================================================

_IMPACT_COLOR = {
    "critical": _SEV_HEX[SEV_CRITICAL],
    "high":     _SEV_HEX[SEV_HIGH],
    "medium":   _SEV_HEX[SEV_MEDIUM],
    "low":      _SEV_HEX[SEV_LOW],
}
_IMPACT_BG = {
    "critical": _SEV_BG[SEV_CRITICAL],
    "high":     _SEV_BG[SEV_HIGH],
    "medium":   _SEV_BG[SEV_MEDIUM],
    "low":      _SEV_BG[SEV_LOW],
}


def _render_ai_panel(ai: Optional[Dict[str, Any]]) -> str:
    """Render the AI-generated executive panel. Returns empty string if no AI."""
    if not ai:
        return (
            '<div class="ai-panel ai-panel-empty">'
            '<div class="ai-badge ai-badge-off">AI analysis unavailable</div>'
            '<p class="ai-empty-msg">'
            'Set ANTHROPIC_API_KEY and re-run to include a Claude-generated '
            'executive summary. The narrative below was built locally from '
            'rule-based correlation only.'
            '</p></div>'
        )

    esc     = _e
    impact  = ai.get("impact_level", "medium").lower()
    color   = _IMPACT_COLOR.get(impact, "#64748b")
    bg      = _IMPACT_BG.get(impact,    "#f8fafc")

    kf_html = ""
    if ai.get("key_findings"):
        items = "".join(f'<li>{esc(f)}</li>' for f in ai["key_findings"])
        kf_html = f'<div class="ai-col"><h4>Key findings</h4><ul>{items}</ul></div>'

    rec_html = ""
    if ai.get("recommendations"):
        items = "".join(f'<li>{esc(r)}</li>' for r in ai["recommendations"])
        rec_html = f'<div class="ai-col"><h4>Recommendations</h4><ul>{items}</ul></div>'

    return (
        f'<div class="ai-panel" style="--impact-col:{color};--impact-bg:{bg}">'
        f'<div class="ai-header">'
        f'<div class="ai-badge">AI executive summary</div>'
        f'<span class="ai-impact">Impact: {esc(impact.upper())}</span>'
        f'</div>'
        f'<h2 class="ai-headline">{esc(ai.get("headline", ""))}</h2>'
        f'<p class="ai-narrative">{esc(ai.get("narrative", ""))}</p>'
        f'<div class="ai-cols">{kf_html}{rec_html}</div>'
        f'<div class="ai-disclaimer">'
        f'Generated by Claude (claude-sonnet-4). Log data was sent to the '
        f'Anthropic API. Treat AI recommendations as hypotheses, not conclusions.'
        f'</div></div>'
    )


def render_narrative_html_ai(narr: Narrative, sysinfo=None) -> str:
    """
    Render the narrative with a Claude-generated executive panel at the top.
    Identical chapter layout to the non-AI narrative — only the exec panel
    differs.
    """
    esc = _e

    # Call Claude — returns None if no API key or error
    ai_result = summarize_with_claude(narr)
    ai_panel  = _render_ai_panel(ai_result)

    window_str = (f"{_fmt_ts(narr.first_ts)}  {_fmt_ts(narr.last_ts)}"
                  if narr.first_ts and narr.last_ts else "No timestamps detected")

    meta_html = ""
    if sysinfo is not None:
        meta_html = (
            f'<p class="meta">Host: <strong>{esc(getattr(sysinfo, "hostname", ""))}</strong>'
            f' | OS: <strong>{esc(getattr(sysinfo, "os_name", ""))} '
            f'{esc(getattr(sysinfo, "os_version", ""))}</strong>'
            f' | Generated: {esc(getattr(sysinfo, "generated_at", ""))}</p>'
        )

    # Root causes list (same as non-AI version)
    rc_html = ""
    if narr.root_causes:
        items = []
        for rc in narr.root_causes[:8]:
            items.append(
                f'<li><span class="sev-pill" style="background:{_SEV_BG[rc.severity]};'
                f'color:{_SEV_HEX[rc.severity]};border:1px solid {_SEV_HEX[rc.severity]}40">'
                f'{esc(rc.severity)}</span> <code>{esc(rc.id)}</code> - {esc(rc.name)}</li>'
            )
        rc_html = (
            '<div class="exec-section"><h3>Root causes (rule-based correlation)</h3>'
            f'<ol class="rc-list">{"".join(items)}</ol></div>'
        )

    sev_tags = "".join(
        f'<span class="sev-pill" style="background:{_SEV_BG[s]};color:{_SEV_HEX[s]};'
        f'border:1px solid {_SEV_HEX[s]}40">{s}: {narr.severity_counts.get(s, 0)}</span>'
        for s in (SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SEV_LOW, SEV_INFO)
        if narr.severity_counts.get(s, 0) > 0
    )

    type_counts = collections.Counter(c.chapter_type for c in narr.chapters)
    type_btns = "".join(
        f'<button class="type-btn active" data-type="{t}" onclick="toggleType(this)">'
        f'{_CHAPTER_ICON[t]} {_CHAPTER_LABEL[t]} '
        f'<span class="badge">{type_counts.get(t, 0)}</span></button>'
        for t in (CHAPTER_ONSET, CHAPTER_BURST, CHAPTER_CASCADE, CHAPTER_RESOLUTION)
        if type_counts.get(t, 0) > 0
    )

    # Chapter cards (identical to non-AI version)
    cards: List[str] = []
    prev_ch: Optional[NarrativeChapter] = None
    prev_day = ""
    for idx, ch in enumerate(narr.chapters):
        if ch.timestamp:
            day = ch.timestamp.strftime("%Y-%m-%d")
            if day != prev_day:
                prev_day = day
                cards.append(f'<div class="day-sep">{day}</div>')
        ts_str  = _fmt_ts(ch.timestamp) or "-"
        sev_col = _SEV_HEX.get(ch.severity, "#64748b")
        sev_bg  = _SEV_BG.get(ch.severity, "#f8fafc")
        icon    = _CHAPTER_ICON.get(ch.chapter_type, "o")
        link    = _chapter_link_phrase(ch, prev_ch)
        type_pill = (f'<span class="type-badge type-{ch.chapter_type}">'
                     f'{icon} {_CHAPTER_LABEL[ch.chapter_type]}</span>')
        extras = []
        if ch.event_count > 0:
            extras.append(f'<span class="extra-chip">{ch.event_count:,} events</span>')
        if ch.duration_sec > 0:
            extras.append(f'<span class="extra-chip">{_fmt_duration(ch.duration_sec)}</span>')
        if ch.related_finding_id:
            extras.append(f'<span class="extra-chip">from <code>{esc(ch.related_finding_id)}</code></span>')
        if ch.confidence:
            cc = f"conf-{ch.confidence.lower()}"
            extras.append(f'<span class="extra-chip {cc}">confidence: {esc(ch.confidence)}</span>')
        ev_html = ""
        if ch.evidence_lines:
            ev_items = "".join(
                f'<div class="ev-line"><code>{esc(line[:400])}</code></div>'
                for line in ch.evidence_lines
            )
            ev_html = (f'<details class="evidence"><summary>'
                       f'{len(ch.evidence_lines)} evidence line(s)</summary>'
                       f'<div class="ev-wrap">{ev_items}</div></details>')
        link_html = f'<div class="chapter-link">{esc(link)}</div>' if link else ''
        cards.append(
            f'<div class="chapter" data-type="{ch.chapter_type}" '
            f'data-sev="{ch.severity}" data-fid="{esc(ch.finding_id)}" '
            f'style="--sev-col:{sev_col};--sev-bg:{sev_bg}">'
            f'{link_html}<div class="chapter-head">'
            f'<div class="chapter-ts">{esc(ts_str)}</div>'
            f'<div class="chapter-marker">{icon}</div>'
            f'<div class="chapter-body">'
            f'<div class="chapter-meta">{type_pill} '
            f'<span class="sev-pill" style="background:{sev_bg};color:{sev_col};'
            f'border:1px solid {sev_col}40">{esc(ch.severity)}</span> '
            f'<code class="fid-code">{esc(ch.finding_id)}</code></div>'
            f'<div class="chapter-title">{esc(ch.title)}</div>'
            f'<div class="chapter-detail">{esc(ch.detail)}</div>'
            f'<div class="chapter-extras">{" ".join(extras)}</div>'
            f'{ev_html}</div></div></div>'
        )
        prev_ch = ch

    active_types_js = ",".join(
        f'"{t}"' for t in (CHAPTER_ONSET, CHAPTER_BURST, CHAPTER_CASCADE, CHAPTER_RESOLUTION)
        if type_counts.get(t, 0) > 0
    )
    all_fids = sorted({c.finding_id for c in narr.chapters if c.finding_id})
    fid_opts = '<option value="">All findings</option>' + "".join(
        f'<option value="{esc(fid)}">{esc(fid)}</option>' for fid in all_fids
    )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Incident Narrative - {esc(window_str)}</title>
<style>
*,*::before,*::after{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;font-size:14px;line-height:1.55;color:#1e293b;background:#f8fafc}}
.page{{max-width:1100px;margin:0 auto;padding:24px 20px}}
.header{{background:linear-gradient(135deg,#4c1d95 0%,#1e293b 100%);color:#f1f5f9;padding:24px 28px;border-radius:10px;margin-bottom:18px}}
.header h1{{font-size:1.55rem;font-weight:700;letter-spacing:-0.02em}}
.header .ai-tag{{display:inline-block;background:rgba(251,191,36,0.2);color:#fbbf24;border:1px solid rgba(251,191,36,0.4);padding:2px 10px;border-radius:12px;font-size:0.72rem;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;margin-left:10px;vertical-align:middle}}
.header .subtitle{{font-size:0.88rem;color:#c4b5fd;margin-top:6px}}
.meta{{font-size:0.82rem;color:#e9d5ff;margin-top:8px}}
.ai-panel{{background:#fff;border:2px solid var(--impact-col,#94a3b8);border-radius:12px;padding:20px 24px;margin-bottom:18px;box-shadow:0 4px 6px -1px rgba(76,29,149,0.1)}}
.ai-panel-empty{{border-color:#e2e8f0;border-style:dashed}}
.ai-header{{display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;flex-wrap:wrap;gap:8px}}
.ai-badge{{background:#4c1d95;color:#fff;padding:4px 12px;border-radius:12px;font-size:0.72rem;font-weight:700;letter-spacing:0.08em;text-transform:uppercase}}
.ai-badge-off{{background:#94a3b8}}
.ai-impact{{background:var(--impact-bg);color:var(--impact-col);padding:3px 12px;border-radius:12px;font-size:0.75rem;font-weight:700;letter-spacing:0.06em;border:1px solid var(--impact-col)}}
.ai-headline{{font-size:1.25rem;font-weight:700;color:#1e293b;margin-bottom:10px;letter-spacing:-0.01em;line-height:1.35}}
.ai-narrative{{font-size:0.95rem;color:#334155;line-height:1.65;margin-bottom:14px}}
.ai-cols{{display:grid;grid-template-columns:1fr 1fr;gap:22px;margin-top:8px}}
@media(max-width:720px){{.ai-cols{{grid-template-columns:1fr}}}}
.ai-col h4{{font-size:0.75rem;font-weight:700;color:#64748b;text-transform:uppercase;letter-spacing:0.08em;margin-bottom:6px}}
.ai-col ul{{list-style:none;padding:0}}
.ai-col li{{padding:6px 0 6px 18px;font-size:0.86rem;color:#334155;border-bottom:0.5px solid #f1f5f9;position:relative;line-height:1.55}}
.ai-col li::before{{content:'>';position:absolute;left:0;color:#8b5cf6;font-weight:700}}
.ai-col li:last-child{{border-bottom:none}}
.ai-disclaimer{{margin-top:14px;padding-top:12px;border-top:0.5px solid #e2e8f0;font-size:0.75rem;color:#94a3b8;font-style:italic}}
.ai-empty-msg{{font-size:0.88rem;color:#64748b;line-height:1.6;margin-top:8px}}
.exec{{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:18px 22px;margin-bottom:18px}}
.exec-grid{{display:grid;grid-template-columns:1fr 1fr;gap:22px;margin-top:6px}}
@media(max-width:720px){{.exec-grid{{grid-template-columns:1fr}}}}
.exec-section h3{{font-size:0.78rem;font-weight:700;text-transform:uppercase;letter-spacing:0.08em;color:#64748b;margin-bottom:8px}}
.rc-list{{list-style:none;counter-reset:rc}}
.rc-list li{{counter-increment:rc;padding:5px 0;font-size:0.88rem;border-bottom:0.5px solid #f1f5f9}}
.rc-list li:last-child{{border-bottom:none}}
.rc-list li::before{{content:counter(rc) ".";color:#94a3b8;margin-right:6px;font-weight:600}}
.pill-row{{display:flex;flex-wrap:wrap;gap:6px;margin-top:4px}}
.sev-pill,.extra-chip{{display:inline-block;padding:2px 10px;border-radius:12px;font-size:0.72rem;font-weight:600;letter-spacing:0.04em}}
.extra-chip{{background:#f1f5f9;color:#475569;font-weight:500;padding:2px 8px}}
.extra-chip.conf-high{{background:#dcfce7;color:#166534}}
.extra-chip.conf-medium{{background:#fef9c3;color:#854d0e}}
.extra-chip.conf-low{{background:#fee2e2;color:#991b1b}}
.extra-chip code{{background:transparent;font-size:0.72rem;color:inherit}}
.filters{{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:14px 18px;margin-bottom:20px;display:flex;flex-wrap:wrap;gap:8px;align-items:center;position:sticky;top:0;z-index:10}}
.filters-label{{font-size:0.78rem;font-weight:700;color:#64748b;margin-right:4px}}
.type-btn{{padding:5px 12px;border-radius:16px;border:1px solid #cbd5e1;background:#fff;color:#475569;cursor:pointer;font-size:0.78rem;font-weight:600}}
.type-btn.active{{background:#4c1d95;color:#fff;border-color:#4c1d95}}
.type-btn .badge{{background:rgba(255,255,255,0.25);border-radius:8px;padding:0 6px;font-size:0.7rem;margin-left:4px}}
.type-btn:not(.active) .badge{{background:#e2e8f0;color:#64748b}}
.filter-sel,.filter-search{{padding:6px 10px;border:1px solid #e2e8f0;border-radius:6px;font-size:0.82rem;color:#1e293b;background:#fff}}
.filter-search{{flex:1;min-width:200px}}
#ch-count{{font-size:0.78rem;color:#64748b;margin-left:auto;white-space:nowrap}}
.day-sep{{font-size:0.78rem;font-weight:700;text-transform:uppercase;letter-spacing:0.12em;color:#94a3b8;margin:28px 0 10px 48px;padding-bottom:6px;border-bottom:1px solid #e2e8f0}}
.day-sep:first-child{{margin-top:8px}}
.chapter{{position:relative;padding-left:48px;padding-bottom:22px}}
.chapter::before{{content:'';position:absolute;left:24px;top:0;bottom:-22px;width:2px;background:#e2e8f0}}
.chapter:last-child::before{{bottom:50%}}
.chapter-link{{margin-left:-24px;margin-bottom:6px;font-size:0.74rem;color:#94a3b8;font-style:italic;letter-spacing:0.02em}}
.chapter-head{{display:grid;grid-template-columns:110px 24px 1fr;gap:12px;align-items:flex-start}}
.chapter-ts{{font-size:0.74rem;color:#94a3b8;font-family:ui-monospace,monospace;padding-top:3px;white-space:nowrap;margin-left:-134px;text-align:right}}
.chapter-marker{{position:absolute;left:12px;width:26px;height:26px;border-radius:50%;background:var(--sev-bg);border:2px solid var(--sev-col);color:var(--sev-col);display:flex;align-items:center;justify-content:center;font-size:0.85rem;font-weight:700;z-index:2;margin-top:-1px}}
.chapter-body{{background:#fff;border:1px solid #e2e8f0;border-left:3px solid var(--sev-col);border-radius:8px;padding:14px 18px;grid-column:3}}
.chapter-meta{{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-bottom:6px}}
.type-badge{{font-size:0.7rem;font-weight:700;padding:2px 8px;border-radius:4px;letter-spacing:0.04em;text-transform:uppercase}}
.type-badge.type-onset{{background:#dbeafe;color:#1e3a8a}}
.type-badge.type-burst{{background:#fef3c7;color:#78350f}}
.type-badge.type-cascade{{background:#ede9fe;color:#5b21b6}}
.type-badge.type-resolution{{background:#dcfce7;color:#14532d}}
.fid-code{{font-family:"JetBrains Mono",ui-monospace,monospace;font-size:0.74rem;color:#475569;background:#f1f5f9;padding:1px 8px;border-radius:4px}}
.chapter-title{{font-size:1rem;font-weight:600;color:#1e293b;margin-bottom:4px;letter-spacing:-0.01em}}
.chapter-detail{{font-size:0.85rem;color:#475569;margin-bottom:8px}}
.chapter-extras{{display:flex;flex-wrap:wrap;gap:5px;margin-bottom:6px}}
.evidence{{margin-top:8px}}
.evidence summary{{font-size:0.76rem;color:#64748b;cursor:pointer;font-weight:600;list-style:none}}
.evidence summary::before{{content:'>';display:inline-block;margin-right:4px;transition:transform 0.15s}}
.evidence[open] summary::before{{transform:rotate(90deg)}}
.ev-wrap{{margin-top:6px;padding:8px 12px;background:#f8fafc;border-radius:6px;border:1px solid #e2e8f0}}
.ev-line{{padding:3px 0;border-bottom:0.5px dashed #e2e8f0}}
.ev-line:last-child{{border-bottom:none}}
.ev-line code{{font-family:"JetBrains Mono",ui-monospace,monospace;font-size:0.74rem;color:#334155;word-break:break-all;white-space:pre-wrap}}
.chapter.hidden{{display:none}}
.day-sep.hidden{{display:none}}
.footer{{text-align:center;margin-top:30px;padding:16px;font-size:0.75rem;color:#94a3b8}}
</style></head><body><div class="page">

<div class="header">
<h1>Incident Narrative<span class="ai-tag">AI</span></h1>
<div class="subtitle">{esc(window_str)}</div>
{meta_html}
</div>

{ai_panel}

<div class="exec"><div class="exec-grid">
<div class="exec-section">
<h3>Overview (rule-based)</h3>
<div style="font-size:0.88rem;line-height:1.7">
<strong>{narr.total_findings}</strong> distinct issue(s) detected over
<strong>{narr.duration_hours:.1f}h</strong>, producing
<strong>{len(narr.chapters)}</strong> narrative moment(s).</div>
<div class="pill-row" style="margin-top:10px">{sev_tags}</div>
</div>
{rc_html}
</div></div>

<div class="filters"><span class="filters-label">Filter:</span>{type_btns}
<select class="filter-sel" id="fid-sel" onchange="applyFilters()">{fid_opts}</select>
<input class="filter-search" id="search-box" placeholder="Search titles and details..." oninput="applyFilters()" type="search">
<span id="ch-count"></span></div>

{"".join(cards)}

<div class="footer">Generated by Log Analyzer - local rule-based narrative + optional Claude AI executive summary</div>

</div><script>
var activeTypes = new Set([{active_types_js}]);
function toggleType(btn){{var t=btn.dataset.type;if(activeTypes.has(t)){{activeTypes.delete(t);btn.classList.remove("active");}}else{{activeTypes.add(t);btn.classList.add("active");}}applyFilters();}}
function applyFilters(){{var ff=document.getElementById("fid-sel").value.toLowerCase();var q=document.getElementById("search-box").value.toLowerCase().trim();var chs=document.querySelectorAll(".chapter");var v=0;chs.forEach(function(c){{var t=c.dataset.type;var f=(c.dataset.fid||"").toLowerCase();var tx=c.textContent.toLowerCase();var show=activeTypes.has(t)&&(!ff||f.indexOf(ff)>=0)&&(!q||tx.indexOf(q)>=0);c.classList.toggle("hidden",!show);if(show)v++;}});var days=document.querySelectorAll(".day-sep");days.forEach(function(d){{var n=d.nextElementSibling;var any=false;while(n&&!n.classList.contains("day-sep")){{if(n.classList.contains("chapter")&&!n.classList.contains("hidden")){{any=true;break;}}n=n.nextElementSibling;}}d.classList.toggle("hidden",!any);}});document.getElementById("ch-count").textContent=v.toLocaleString()+" moments shown";}}
applyFilters();
</script></body></html>"""


# =============================================================================
#  CLI INTEGRATION — add this to cli.py alongside --timeline
# =============================================================================
#
# 1. Imports (top of cli.py):
#
#        from .timeline_report_ai import render_narrative_html_ai
#
# 2. Add argument in _build_parser() next to --timeline:
#
#        parser.add_argument(
#            "--timeline-ai", action="store_true",
#            help="Also generate an AI-augmented narrative (*_narrative_ai.html) "
#                 "using Claude for the executive summary. Requires ANTHROPIC_API_KEY. "
#                 "Log data IS sent to Anthropic's API.",
#        )
#
# 3. In main() after the --timeline block:
#
#        if args.timeline_ai:
#            _log(f"  Generating AI-augmented narrative report...")
#            if 'narr' not in dir():
#                narr = build_narrative(findings, correlator)
#            ai_path = re.sub(r"\.html$", "_narrative_ai.html", output_path,
#                             flags=re.IGNORECASE)
#            if ai_path == output_path:
#                ai_path = output_path + "_narrative_ai.html"
#            with open(ai_path, "w", encoding="utf-8") as fh:
#                fh.write(render_narrative_html_ai(narr, sysinfo=sysinfo))
#            _log(f"  ✓  AI narrative report saved: {ai_path}")
#
# 4. Build files — add to hidden imports:
#        zscaler_analyzer.timeline_report_ai
