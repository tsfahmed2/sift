"""
Self-contained interactive SVG Causal Root-Cause DAG & Report UX Toolbar.

100% ``file://``-compatible (no external JS/CSS/CDN dependencies).
Injects:
  1. A compact sticky UX bar (global search filter, severity filter pills,
     and one-click "Copy Markdown Summary" for Jira/Slack/GitHub tickets).
  2. An interactive SVG causal DAG visualizing Root Causes -> Secondary
     Symptoms (plus Unexplained / Sleep-Cycle nodes), with click-to-jump
     navigation to each finding card and zoom controls.
  3. Optional collapsed sections for Suppressed Baseline findings and
     PII-Redacted status badge.
"""
from __future__ import annotations

import html
import json
from typing import Any, Dict, List, Optional, Tuple


_SEV_FILL = {
    "CRITICAL": "#dc2626",
    "HIGH": "#ea580c",
    "MEDIUM": "#2563eb",
    "LOW": "#475569",
    "INFO": "#64748b",
}


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def render_causal_dag_svg(
    findings: List[Any],
    cause_effect_edges: Optional[List[Tuple[str, str]]] = None,
) -> str:
    """Render a layered, clickable SVG causal graph for the fired findings."""
    if not findings:
        return ""
    by_id = {f.id: f for f in findings}
    edges: List[Tuple[str, str]] = []
    seen_e = set()
    # Prefer edges recorded on Finding objects; also accept explicit edge list
    for f in findings:
        for child_id in getattr(f, "caused_findings", None) or []:
            if child_id in by_id and (f.id, child_id) not in seen_e:
                seen_e.add((f.id, child_id))
                edges.append((f.id, child_id))
    for c_id, e_id in cause_effect_edges or []:
        if c_id in by_id and e_id in by_id and (c_id, e_id) not in seen_e:
            seen_e.add((c_id, e_id))
            edges.append((c_id, e_id))

    # Assign horizontal layers:
    #   Col 0: Root causes (or sleep-time roots)
    #   Col 1: Secondary / intermediate symptoms
    #   Col 2: Leaf symptoms / standalone findings
    has_in = {e for _, e in edges}
    has_out = {c for c, _ in edges}

    cols: List[List[Any]] = [[], [], []]
    for f in findings:
        if getattr(f, "is_root_cause", False) or (f.id in has_out and f.id not in has_in):
            cols[0].append(f)
        elif f.id in has_in and f.id in has_out:
            cols[1].append(f)
        elif f.id in has_in:
            cols[2].append(f)
        else:
            cols[0].append(f)

    # Collapse empty middle column cleanly
    non_empty_cols = [c for c in cols if c]
    if not non_empty_cols:
        return ""

    node_w, node_h = 205, 50
    col_gap, row_gap = 75, 16
    pad_x, pad_y = 24, 24

    max_rows = max(len(c) for c in non_empty_cols)
    width = pad_x * 2 + len(non_empty_cols) * node_w + max(0, len(non_empty_cols) - 1) * col_gap
    height = max(130, pad_y * 2 + max_rows * node_h + max(0, max_rows - 1) * row_gap)

    pos: Dict[str, Tuple[int, int]] = {}
    for ci, col in enumerate(non_empty_cols):
        x = pad_x + ci * (node_w + col_gap)
        for ri, f in enumerate(col):
            y = pad_y + ri * (node_h + row_gap)
            pos[f.id] = (x, y)

    parts = [
        f'<svg id="sift-causal-dag-svg" viewBox="0 0 {width} {height}" '
        f'width="100%" style="max-width:{max(width, 720)}px;height:auto;background:#0f172a;'
        f'border-radius:10px;border:1px solid #334155;font-family:system-ui,-apple-system,sans-serif;">',
        '<defs>'
        '<marker id="sift-arrow" viewBox="0 0 10 10" refX="9" refY="5" '
        'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8"/>'
        '</marker>'
        '</defs>',
    ]

    # Draw curved cubic edges
    for c_id, e_id in edges:
        if c_id not in pos or e_id not in pos:
            continue
        x1, y1 = pos[c_id]
        x2, y2 = pos[e_id]
        sx, sy = x1 + node_w, y1 + node_h // 2
        tx, ty = x2, y2 + node_h // 2
        mx = (sx + tx) // 2
        parts.append(
            f'<path d="M {sx} {sy} C {mx} {sy}, {mx} {ty}, {tx} {ty}" '
            f'fill="none" stroke="#64748b" stroke-width="1.8" '
            f'marker-end="url(#sift-arrow)" opacity="0.85">'
            f'<title>{_esc(c_id)} causes {_esc(e_id)}</title></path>'
        )

    # Draw clickable nodes
    for f in findings:
        if f.id not in pos:
            continue
        x, y = pos[f.id]
        sev = getattr(f, "severity", "INFO")
        badge_fill = _SEV_FILL.get(sev, "#475569")
        is_sleep = bool(getattr(f, "sleep_time", False))
        is_rc = bool(getattr(f, "is_root_cause", False))
        stroke = "#fbbf24" if is_rc else ("#818cf8" if is_sleep else "#334155")
        stroke_w = "2.2" if is_rc else "1.2"
        dash = ' stroke-dasharray="5,3"' if is_sleep else ""
        role_tag = "SLEEP" if is_sleep else ("ROOT" if is_rc else ("SNAP" if getattr(f, "snapshot_only", False) else sev))
        short_name = (getattr(f, "name", "") or "")[:26]
        if len(getattr(f, "name", "") or "") > 26:
            short_name += "…"

        parts.append(
            f'<g class="sift-dag-node" data-fid="{_esc(f.id)}" style="cursor:pointer;" '
            f'onclick="window.__siftJumpToFinding && window.__siftJumpToFinding(this.getAttribute(\'data-fid\'))">'
            f'<rect x="{x}" y="{y}" width="{node_w}" height="{node_h}" rx="7" '
            f'fill="#1e293b" stroke="{stroke}" stroke-width="{stroke_w}"{dash}/>'
            f'<rect x="{x + 8}" y="{y + 8}" width="58" height="16" rx="3" fill="{badge_fill}"/>'
            f'<text x="{x + 37}" y="{y + 19}" text-anchor="middle" font-size="9.5" '
            f'font-weight="700" fill="#ffffff">{_esc(f.id)}</text>'
            f'<text x="{x + node_w - 8}" y="{y + 19}" text-anchor="end" font-size="9" '
            f'fill="#94a3b8">{_esc(role_tag)} · {getattr(f, "hit_count", 0)}</text>'
            f'<text x="{x + 8}" y="{y + 39}" font-size="10.5" fill="#e2e8f0">{_esc(short_name)}</text>'
            f'<title>{_esc(f.id)}: {_esc(getattr(f, "name", ""))} ({_esc(sev)}, {getattr(f, "hit_count", 0)} hits)</title>'
            f'</g>'
        )

    parts.append("</svg>")
    return "".join(parts)


def render_ux_overlay_html(
    findings: List[Any],
    markdown_summary: str,
    *,
    suppressed: Optional[List[Dict[str, Any]]] = None,
    redacted: bool = False,
    cause_effect_edges: Optional[List[Tuple[str, str]]] = None,
) -> str:
    """Build a self-contained HTML block containing the interactive UX toolbar,
    causal DAG, and optional suppressed-baseline panel."""
    dag_svg = render_causal_dag_svg(findings, cause_effect_edges=cause_effect_edges)
    # Safely embed Markdown inside a JSON script tag (escape </script> and <!--)
    md_json = json.dumps(markdown_summary).replace("</", "<\\/").replace("<!--", "<\\!--")

    suppressed_html = ""
    if suppressed:
        rows = "".join(
            f'<li><code>{_esc(s["id"])}</code> ({_esc(s["severity"])}, {s["hit_count"]} hits): '
            f'{_esc(s["reason"])}'
            + (f' <em>(expires {_esc(s["expires"])})</em>' if s.get("expires") else "")
            + "</li>"
            for s in suppressed
        )
        suppressed_html = (
            '<details style="margin-top:10px;background:#1e293b;border:1px solid #334155;'
            'border-radius:8px;padding:8px 12px;color:#cbd5e1;font-size:12.5px;">'
            f'<summary style="cursor:pointer;font-weight:600;">Suppressed Baseline Findings ({len(suppressed)})</summary>'
            f'<ul style="margin:8px 0 2px 18px;padding:0;">{rows}</ul>'
            '</details>'
        )

    redact_badge = (
        '<span style="background:#065f46;color:#d1fae5;padding:3px 8px;border-radius:999px;'
        'font-size:11px;font-weight:600;">PII Redacted</span>'
        if redacted else ""
    )

    dag_section = (
        '<details open style="margin-top:10px;">'
        '<summary style="cursor:pointer;font-weight:600;color:#e2e8f0;font-size:13px;margin-bottom:6px;">'
        'Interactive Causal Root-Cause Graph (click any node to jump to its finding)'
        '</summary>'
        f'<div style="overflow-x:auto;padding-top:4px;">{dag_svg}</div>'
        '</details>'
        if dag_svg else ""
    )

    return f"""
<section id="sift-ux-panel" style="max-width:1280px;margin:14px auto;padding:12px 16px;background:#0f172a;border:1px solid #334155;border-radius:10px;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;">
  <div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px;justify-content:space-between;">
    <div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px;">
      <input id="sift-global-search" type="search" placeholder="Filter findings by ID, keyword, or text..."
             style="padding:6px 10px;border-radius:6px;border:1px solid #475569;background:#1e293b;color:#f8fafc;min-width:260px;font-size:12.5px;"
             oninput="window.__siftApplyFilter && window.__siftApplyFilter()"/>
      <button type="button" class="sift-sev-btn" data-sev="ALL" onclick="window.__siftSetSev('ALL')" style="padding:5px 9px;border-radius:6px;border:1px solid #475569;background:#334155;color:#fff;cursor:pointer;font-size:11.5px;">All</button>
      <button type="button" class="sift-sev-btn" data-sev="CRITICAL" onclick="window.__siftSetSev('CRITICAL')" style="padding:5px 9px;border-radius:6px;border:1px solid #7f1d1d;background:#1e293b;color:#fca5a5;cursor:pointer;font-size:11.5px;">CRITICAL</button>
      <button type="button" class="sift-sev-btn" data-sev="HIGH" onclick="window.__siftSetSev('HIGH')" style="padding:5px 9px;border-radius:6px;border:1px solid #7c2d12;background:#1e293b;color:#fdba74;cursor:pointer;font-size:11.5px;">HIGH</button>
      <button type="button" class="sift-sev-btn" data-sev="MEDIUM" onclick="window.__siftSetSev('MEDIUM')" style="padding:5px 9px;border-radius:6px;border:1px solid #1e3a8a;background:#1e293b;color:#93c5fd;cursor:pointer;font-size:11.5px;">MEDIUM</button>
      <button type="button" class="sift-sev-btn" data-sev="LOW" onclick="window.__siftSetSev('LOW')" style="padding:5px 9px;border-radius:6px;border:1px solid #334155;background:#1e293b;color:#cbd5e1;cursor:pointer;font-size:11.5px;">LOW</button>
      <button type="button" class="sift-sev-btn" data-sev="INFO" onclick="window.__siftSetSev('INFO')" style="padding:5px 9px;border-radius:6px;border:1px solid #334155;background:#1e293b;color:#94a3b8;cursor:pointer;font-size:11.5px;">INFO</button>
      {redact_badge}
    </div>
    <div style="display:flex;align-items:center;gap:8px;">
      <button type="button" id="sift-copy-md-btn" onclick="window.__siftCopyMarkdown && window.__siftCopyMarkdown()"
              style="padding:6px 12px;border-radius:6px;border:1px solid #38bdf8;background:#0284c7;color:#ffffff;font-weight:600;cursor:pointer;font-size:12px;">
        Copy Markdown Summary
      </button>
    </div>
  </div>
  {dag_section}
  {suppressed_html}
</section>
<script type="application/json" id="sift-md-payload">{md_json}</script>
<script>
(function() {{
  var activeSev = 'ALL';
  window.__siftSetSev = function(sev) {{
    activeSev = sev;
    document.querySelectorAll('.sift-sev-btn').forEach(function(b) {{
      b.style.outline = (b.getAttribute('data-sev') === sev) ? '2px solid #38bdf8' : 'none';
    }});
    window.__siftApplyFilter();
  }};
  window.__siftApplyFilter = function() {{
    var q = (document.getElementById('sift-global-search').value || '').trim().toLowerCase();
    var cards = document.querySelectorAll('.finding-card, .issue-card, [data-finding-id], details.finding');
    cards.forEach(function(el) {{
      var txt = (el.textContent || '').toLowerCase();
      var okQ = !q || txt.indexOf(q) !== -1;
      var cardSev = (el.getAttribute('data-severity') || '').toUpperCase();
      if (!cardSev) {{
        var badge = el.querySelector('.sev-badge, .inv-sev, [class*="sev-"]');
        if (badge) cardSev = (badge.textContent || '').trim().toUpperCase();
      }}
      var okS = activeSev === 'ALL' || (cardSev ? cardSev === activeSev : txt.indexOf(activeSev.toLowerCase()) !== -1);
      el.style.display = (okQ && okS) ? '' : 'none';
    }});
  }};
  window.__siftJumpToFinding = function(fid) {{
    var target = document.getElementById('finding-' + fid) || document.getElementById(fid) || document.querySelector('[data-finding-id="' + fid + '"]');
    if (!target) {{
      var all = document.querySelectorAll('h2, h3, h4, summary, .finding-id, code');
      for (var i = 0; i < all.length; i++) {{
        if ((all[i].textContent || '').indexOf(fid) !== -1) {{ target = all[i]; break; }}
      }}
    }}
    if (target) {{
      var det = target.closest('details');
      if (det) det.open = true;
      target.scrollIntoView({{ behavior: 'smooth', block: 'center' }});
    }}
  }};
  window.__siftCopyMarkdown = function() {{
    var el = document.getElementById('sift-md-payload');
    var btn = document.getElementById('sift-copy-md-btn');
    if (!el) return;
    var md = JSON.parse(el.textContent);
    function done() {{
      if (btn) {{ var old = btn.textContent; btn.textContent = 'Copied!'; setTimeout(function() {{ btn.textContent = old; }}, 1800); }}
    }}
    if (navigator.clipboard && navigator.clipboard.writeText) {{
      navigator.clipboard.writeText(md).then(done, function() {{
        var ta = document.createElement('textarea'); ta.value = md; document.body.appendChild(ta); ta.select();
        try {{ document.execCommand('copy'); done(); }} catch (e) {{}}
        document.body.removeChild(ta);
      }});
    }} else {{
      var ta = document.createElement('textarea'); ta.value = md; document.body.appendChild(ta); ta.select();
      try {{ document.execCommand('copy'); done(); }} catch (e) {{}}
      document.body.removeChild(ta);
    }}
  }};
}})();
</script>
"""


def inject_ux_overlay(html_path: str, overlay_html: str) -> None:
    """Inject the UX panel cleanly right after ``<body>`` (or top of file)."""
    if not overlay_html:
        return
    with open(html_path, "r", encoding="utf-8", errors="replace") as fh:
        content = fh.read()
    idx = content.lower().find("<body")
    if idx != -1:
        end_tag = content.find(">", idx)
        if end_tag != -1:
            content = content[: end_tag + 1] + overlay_html + content[end_tag + 1 :]
            with open(html_path, "w", encoding="utf-8") as fh:
                fh.write(content)
            return
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(overlay_html + content)
