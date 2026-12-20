"""Trace analysis report generation.

Provides HTML generation for Chart.js-powered trace analysis dashboards
with signal quality timelines, event density heatmaps, and network health metrics.
"""
from __future__ import annotations

import os
import json
from typing import List, Optional, Dict

from .utils import _escape


def _safe_js_json(obj: object) -> str:
    """Serialize JSON safely for inline <script> interpolation (prevents </script> breakout)."""
    return json.dumps(obj, default=str).replace("</", "<\\/").replace("<!--", "<\\!--")


def _build_trace_analysis_html(
    trace_analyses: Optional[List] = None,
    deep_results: Optional[List] = None,
) -> str:
    """Build rich Chart.js-powered trace analysis dashboard.

    Inspired by pcap-did-what / Grafana-style network visualization dashboards.
    Produces interactive charts: signal timeline, event density heatmap,
    protocol breakdown doughnut, anomaly scatter, event bar charts, and
    a Gantt-style WiFi event timeline.
    """
    if not trace_analyses:
        return ""

    sections = []
    # Chart.js CDN (loaded once)
    sections.append(
        '<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>\n'
        '<script src="https://cdnjs.cloudflare.com/ajax/libs/chartjs-plugin-annotation/3.0.1/chartjs-plugin-annotation.min.js"></script>'
    )

    # Shared CSS for the trace dashboard
    sections.append("""
    <style>
      .trace-dashboard { margin-bottom: 2rem; }
      .trace-dash-header { background: linear-gradient(135deg, #1e1b4b 0%, #312e81 50%, #4338ca 100%);
        color: white; padding: 1.5rem; border-radius: 12px 12px 0 0; }
      .trace-dash-header h2 { margin: 0; font-size: 1.3rem; font-weight: 700; }
      .trace-dash-header .subtitle { opacity: 0.8; font-size: 0.85rem; margin-top: 4px; }
      .trace-meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
        gap: 10px; margin-top: 12px; }
      .trace-meta-item { background: rgba(255,255,255,0.12); border-radius: 6px; padding: 8px 12px; }
      .trace-meta-item .label { font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.05em; opacity: 0.7; }
      .trace-meta-item .val { font-size: 1.1rem; font-weight: 600; }
      .trace-dash-body { background: #f8fafc; border: 1px solid #e2e8f0; border-top: none;
        border-radius: 0 0 12px 12px; padding: 1.5rem; }
      .trace-stat-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
        gap: 12px; margin-bottom: 1.5rem; }
      .trace-stat-card { background: white; border-radius: 10px; padding: 16px;
        box-shadow: 0 1px 3px rgba(0,0,0,0.06); text-align: center; position: relative;
        border: 1px solid #e2e8f0; overflow: hidden; }
      .trace-stat-card::before { content: ''; position: absolute; top: 0; left: 0; right: 0;
        height: 3px; border-radius: 10px 10px 0 0; }
      .trace-stat-card.good::before { background: #22c55e; }
      .trace-stat-card.warn::before { background: #f59e0b; }
      .trace-stat-card.crit::before { background: #ef4444; }
      .trace-stat-card.info::before { background: #6366f1; }
      .trace-stat-card .big-num { font-size: 2.2rem; font-weight: 800; line-height: 1.1; }
      .trace-stat-card .stat-label { font-size: 0.75rem; color: #64748b; text-transform: uppercase;
        font-weight: 600; letter-spacing: 0.04em; margin-top: 4px; }
      .trace-stat-card .stat-sub { font-size: 0.78rem; color: #94a3b8; margin-top: 2px; }
      .trace-chart-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 16px; }
      .trace-chart-panel { background: white; border-radius: 10px; padding: 16px;
        box-shadow: 0 1px 3px rgba(0,0,0,0.06); border: 1px solid #e2e8f0; }
      .trace-chart-panel.full { grid-column: 1 / -1; }
      .trace-chart-panel h3 { font-size: 0.9rem; font-weight: 700; color: #334155;
        margin: 0 0 12px 0; padding-bottom: 8px; border-bottom: 1px solid #f1f5f9; }
      .trace-chart-wrap { position: relative; height: 220px; }
      .trace-chart-wrap.tall { height: 300px; }
      .trace-finding-strip { display: flex; flex-direction: column; gap: 6px; margin-bottom: 16px; }
      .trace-finding-pill { display: flex; align-items: center; gap: 8px; padding: 10px 14px;
        border-radius: 8px; font-size: 0.85rem; }
      .trace-finding-pill.critical { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; }
      .trace-finding-pill.warning  { background: #fffbeb; border: 1px solid #fde68a; color: #92400e; }
      .trace-finding-pill .pill-icon { font-size: 1.1rem; flex-shrink: 0; }
      .trace-timeline-bar { position: relative; background: #f1f5f9; border-radius: 6px;
        height: 32px; margin: 4px 0; overflow: hidden; }
      .trace-tl-segment { position: absolute; top: 0; height: 100%; border-radius: 4px;
        display: flex; align-items: center; padding: 0 6px; font-size: 0.7rem; color: white;
        font-weight: 600; overflow: hidden; white-space: nowrap; min-width: 2px; }
      .trace-event-dot { position: absolute; top: 50%; transform: translate(-50%, -50%);
        border-radius: 50%; border: 2px solid white; z-index: 2; cursor: pointer; }
      .trace-tl-legend { display: flex; gap: 14px; flex-wrap: wrap; margin: 8px 0; font-size: 0.78rem; }
      .trace-tl-legend span::before { content: ''; display: inline-block; width: 10px; height: 10px;
        border-radius: 3px; margin-right: 4px; vertical-align: middle; }
      .trace-reco-box { background: linear-gradient(135deg, #eff6ff 0%, #dbeafe 100%);
        border: 1px solid #bfdbfe; border-radius: 10px; padding: 16px; margin-top: 16px; }
      .trace-reco-box h4 { margin: 0 0 8px 0; color: #1e40af; font-size: 0.9rem; }
      .trace-reco-box ul { margin: 0; padding-left: 20px; }
      .trace-reco-box li { margin-bottom: 4px; font-size: 0.85rem; color: #1e3a5f; }
      @media (max-width: 768px) {
        .trace-chart-grid { grid-template-columns: 1fr; }
        .trace-meta-grid { grid-template-columns: 1fr 1fr; }
        .trace-stat-row { grid-template-columns: 1fr 1fr; }
      }
    </style>
    """)

    for idx, trace in enumerate(trace_analyses or []):
        deep = deep_results[idx] if deep_results and idx < len(deep_results) else None
        cid = f"t{idx}"

        fname = _escape(os.path.basename(trace.file_path))
        size_mb = trace.file_size / 1024 / 1024
        h = f"""
    <div class="trace-dashboard">
      <div class="trace-dash-header">
        <h2>📡 Trace Analysis — {fname}</h2>
        <div class="subtitle">Deep packet / event inspection • {_escape(trace.file_type.upper())} • {size_mb:.1f} MB</div>
        <div class="trace-meta-grid">
          <div class="trace-meta-item"><div class="label">Type</div><div class="val">{_escape(trace.file_type.upper())}</div></div>
          <div class="trace-meta-item"><div class="label">Duration</div><div class="val">{_escape(trace.duration_str)}</div></div>
          <div class="trace-meta-item"><div class="label">Events</div><div class="val">{len(trace.events):,}</div></div>
          <div class="trace-meta-item"><div class="label">Providers</div><div class="val">{len(trace.provider_counts)}</div></div>"""
        if trace.trace_start:
            h += f'<div class="trace-meta-item"><div class="label">Start</div><div class="val">{trace.trace_start.strftime("%H:%M:%S")}</div></div>'
        if trace.adapter_name:
            h += f'<div class="trace-meta-item"><div class="label">Adapter</div><div class="val" style="font-size:0.85rem;">{_escape(trace.adapter_name[:30])}</div></div>'
        if trace.ssids_seen:
            h += f'<div class="trace-meta-item"><div class="label">SSID(s)</div><div class="val">{_escape(", ".join(sorted(trace.ssids_seen)))}</div></div>'
        if trace.bssids_seen:
            h += f'<div class="trace-meta-item"><div class="label">APs Seen</div><div class="val">{len(trace.bssids_seen)}</div></div>'
        h += """
        </div>
      </div>
      <div class="trace-dash-body">"""

        if deep:
            h += '<div class="trace-stat-row">'
            score_defs = [
                ("WiFi Health", deep.wifi_health_score, "📶"),
                ("Network Health", deep.network_health_score, "🌐"),
                ("DNS Health", deep.dns_health_score, "🔍"),
            ]
            for label, score, icon in score_defs:
                if score < 0:
                    continue
                css_cls = "good" if score >= 70 else "warn" if score >= 50 else "crit"
                color = "#22c55e" if score >= 70 else "#f59e0b" if score >= 50 else "#ef4444"
                h += f"""
                <div class="trace-stat-card {css_cls}">
                  <div class="big-num" style="color:{color};">{score}</div>
                  <div class="stat-label">{icon} {label}</div>
                  <div class="stat-sub">{"Healthy" if score >= 70 else "Degraded" if score >= 50 else "Poor"}</div>
                </div>"""

            total_evts = sum(trace.provider_counts.values()) if trace.provider_counts else len(trace.events)
            h += f"""
                <div class="trace-stat-card info">
                  <div class="big-num" style="color:#6366f1;">{total_evts:,}</div>
                  <div class="stat-label">Total Events</div>
                  <div class="stat-sub">{len(trace.provider_counts)} providers</div>
                </div>"""
            if deep.wifi and deep.wifi.signal_samples:
                w = deep.wifi
                h += f"""
                <div class="trace-stat-card {"crit" if w.signal_min < 20 else "warn" if w.signal_min < 40 else "good"}">
                  <div class="big-num" style="color:{"#ef4444" if w.signal_min < 20 else "#f59e0b" if w.signal_min < 40 else "#22c55e"};">{w.signal_min}%</div>
                  <div class="stat-label">Min Signal</div>
                  <div class="stat-sub">avg {w.signal_avg}% / max {w.signal_max}%</div>
                </div>"""
            if trace.roaming_count > 0:
                h += f"""
                <div class="trace-stat-card warn">
                  <div class="big-num" style="color:#f59e0b;">{trace.roaming_count}</div>
                  <div class="stat-label">Roaming Events</div>
                  <div class="stat-sub">{len(trace.bssids_seen)} unique APs</div>
                </div>"""
            h += '</div>'

        if deep and (deep.critical_findings or deep.warnings):
            h += '<div class="trace-finding-strip">'
            for cf in deep.critical_findings:
                h += f'<div class="trace-finding-pill critical"><span class="pill-icon">✗</span>{_escape(cf)}</div>'
            for w in deep.warnings:
                h += f'<div class="trace-finding-pill warning"><span class="pill-icon">⚠</span>{_escape(w)}</div>'
            h += '</div>'

        h += '<div class="trace-chart-grid">'

        if deep and deep.wifi and deep.wifi.signal_samples:
            wifi = deep.wifi
            samples = wifi.signal_samples
            step = max(1, len(samples) // 200)
            chart_data = [(s.relative_sec, s.signal_pct) for i, s in enumerate(samples) if i % step == 0]
            labels_js = json.dumps([f"+{int(t)}s" for t, _ in chart_data])
            values_js = json.dumps([v for _, v in chart_data])

            annotations_js = "{"
            anno_idx = 0
            for drop_time, from_pct, to_pct in (wifi.signal_drops or []):
                annotations_js += f"""
                drop{anno_idx}: {{ type:'line', xMin:{drop_time}, xMax:{drop_time},
                  borderColor:'rgba(239,68,68,0.7)', borderWidth:2, borderDash:[4,4],
                  label:{{ display:true, content:'Drop: {from_pct}%→{to_pct}%', position:'start',
                    backgroundColor:'rgba(239,68,68,0.85)', color:'#fff', font:{{size:10}}, padding:3 }}
                }},"""
                anno_idx += 1
            for sec_time in (wifi.security_renegotiations or []):
                annotations_js += f"""
                sec{anno_idx}: {{ type:'line', xMin:{sec_time}, xMax:{sec_time},
                  borderColor:'rgba(168,85,247,0.6)', borderWidth:2, borderDash:[6,3],
                  label:{{ display:true, content:'WPA rekey', position:'end',
                    backgroundColor:'rgba(168,85,247,0.8)', color:'#fff', font:{{size:9}}, padding:2 }}
                }},"""
                anno_idx += 1
            annotations_js += "}"

            h += f"""
            <div class="trace-chart-panel">
              <h3>📶 Signal Quality Over Time</h3>
              <div class="trace-chart-wrap tall">
                <canvas id="{cid}_signal"></canvas>
              </div>
              <div style="display:flex;gap:16px;margin-top:8px;font-size:0.78rem;color:#64748b;">
                <span>Min: <b>{wifi.signal_min}%</b></span>
                <span>Max: <b>{wifi.signal_max}%</b></span>
                <span>Avg: <b>{wifi.signal_avg}%</b></span>
                <span>Trend: <b>{wifi.signal_trend}</b></span>
              </div>
            </div>
            <script>
            (function(){{
              if (typeof Chart === 'undefined') return;
              const ctx = document.getElementById('{cid}_signal').getContext('2d');
              const labels = {labels_js};
              const data = {values_js};
              new Chart(ctx, {{
                type: 'line',
                data: {{
                  labels: labels,
                  datasets: [{{
                    label: 'Signal %',
                    data: data,
                    borderColor: '#6366f1',
                    backgroundColor: function(context) {{
                      const chart = context.chart;
                      const {{ctx: c, chartArea}} = chart;
                      if (!chartArea) return 'rgba(99,102,241,0.1)';
                      const gradient = c.createLinearGradient(0, chartArea.bottom, 0, chartArea.top);
                      gradient.addColorStop(0, 'rgba(239,68,68,0.15)');
                      gradient.addColorStop(0.3, 'rgba(245,158,11,0.12)');
                      gradient.addColorStop(0.6, 'rgba(34,197,94,0.1)');
                      gradient.addColorStop(1, 'rgba(34,197,94,0.2)');
                      return gradient;
                    }},
                    fill: true,
                    tension: 0.3,
                    pointRadius: 0,
                    pointHitRadius: 8,
                    borderWidth: 2,
                    segment: {{
                      borderColor: function(ctx) {{
                        const v = ctx.p1.parsed.y;
                        return v < 20 ? '#ef4444' : v < 40 ? '#f59e0b' : '#6366f1';
                      }}
                    }}
                  }}]
                }},
                options: {{
                  responsive: true,
                  maintainAspectRatio: false,
                  interaction: {{ mode: 'index', intersect: false }},
                  plugins: {{
                    legend: {{ display: false }},
                    annotation: {{ annotations: {annotations_js} }},
                    tooltip: {{
                      backgroundColor: 'rgba(30,27,75,0.92)',
                      titleFont: {{ size: 11 }},
                      bodyFont: {{ size: 12 }},
                      callbacks: {{
                        label: function(ctx) {{ return 'Signal: ' + ctx.parsed.y + '%'; }}
                      }}
                    }}
                  }},
                  scales: {{
                    y: {{ min: 0, max: 100,
                      title: {{ display: true, text: 'Signal %', font: {{ size: 11 }} }},
                      grid: {{ color: 'rgba(0,0,0,0.04)' }},
                      ticks: {{ stepSize: 20, font: {{ size: 10 }} }}
                    }},
                    x: {{
                      title: {{ display: true, text: 'Time', font: {{ size: 11 }} }},
                      grid: {{ display: false }},
                      ticks: {{ maxTicksLimit: 12, font: {{ size: 10 }} }}
                    }}
                  }}
                }}
              }});
            }})();
            </script>"""
        else:
            h += '<div class="trace-chart-panel"><h3>📶 Signal Quality</h3><p style="color:#94a3b8;text-align:center;padding:40px 0;">No signal samples captured in this trace</p></div>'

        if trace.provider_counts:
            prov_names = list(trace.provider_counts.keys())
            prov_vals = list(trace.provider_counts.values())
            total_evts = sum(prov_vals)
            doughnut_colors = ["#6366f1", "#22c55e", "#f59e0b", "#ef4444", "#8b5cf6",
                               "#06b6d4", "#ec4899", "#14b8a6", "#f97316", "#64748b"]
            colors_js = json.dumps(doughnut_colors[:len(prov_names)])

            h += f"""
            <div class="trace-chart-panel">
              <h3>📊 Event Sources ({len(prov_names)} providers)</h3>
              <div class="trace-chart-wrap">
                <canvas id="{cid}_providers"></canvas>
              </div>
            </div>
            <script>
            (function(){{
              if (typeof Chart === 'undefined') return;
              const ctx = document.getElementById('{cid}_providers').getContext('2d');
              new Chart(ctx, {{
                type: 'doughnut',
                data: {{
                  labels: {_safe_js_json(prov_names)},
                  datasets: [{{
                    data: {_safe_js_json(prov_vals)},
                    backgroundColor: {colors_js},
                    borderWidth: 2,
                    borderColor: '#fff',
                    hoverBorderWidth: 3
                  }}]
                }},
                options: {{
                  responsive: true, maintainAspectRatio: false,
                  cutout: '55%',
                  plugins: {{
                    legend: {{ position: 'right', labels: {{ font: {{ size: 11 }}, padding: 10,
                      generateLabels: function(chart) {{
                        const data = chart.data;
                        return data.labels.map(function(label, i) {{
                          const val = data.datasets[0].data[i];
                          const pct = ({total_evts} > 0) ? ((val / {total_evts}) * 100).toFixed(1) : '0';
                          return {{
                            text: label + ' (' + pct + '%)',
                            fillStyle: data.datasets[0].backgroundColor[i],
                            strokeStyle: '#fff', lineWidth: 1, index: i
                          }};
                        }});
                      }}
                    }} }},
                    tooltip: {{
                      backgroundColor: 'rgba(30,27,75,0.92)',
                      callbacks: {{
                        label: function(ctx) {{
                          const pct = ({total_evts} > 0) ? ((ctx.raw / {total_evts}) * 100).toFixed(1) : '0';
                          return ctx.label + ': ' + ctx.raw.toLocaleString() + ' (' + pct + '%)';
                        }}
                      }}
                    }}
                  }}
                }}
              }});
            }})();
            </script>"""

        h += '</div>'

        h += '<div class="trace-chart-grid">'

        if trace.events and trace.duration_sec > 0:
            num_buckets = min(60, max(10, int(trace.duration_sec / 60)))
            bucket_width = trace.duration_sec / num_buckets
            provider_buckets: Dict[str, List[int]] = {}
            for ev in trace.events:
                b = min(int(ev.relative_sec / bucket_width), num_buckets - 1)
                prov = ev.provider
                if prov not in provider_buckets:
                    provider_buckets[prov] = [0] * num_buckets
                provider_buckets[prov][b] += 1

            bucket_labels = []
            for b in range(num_buckets):
                t = b * bucket_width
                if t < 3600:
                    bucket_labels.append(f"+{int(t/60)}m")
                else:
                    bucket_labels.append(f"+{t/3600:.1f}h")

            sorted_provs = sorted(provider_buckets.items(), key=lambda x: -sum(x[1]))
            density_colors = ["#6366f1", "#22c55e", "#f59e0b", "#ef4444", "#8b5cf6", "#64748b"]
            datasets_js = "["
            for pi, (pname, buckets) in enumerate(sorted_provs[:5]):
                c = density_colors[pi]
                datasets_js += f'{{label:{_safe_js_json(pname)},data:{_safe_js_json(buckets)},backgroundColor:"{c}",borderRadius:2}},'
            if len(sorted_provs) > 5:
                other = [0] * num_buckets
                for _, buckets in sorted_provs[5:]:
                    for b in range(num_buckets):
                        other[b] += buckets[b]
                datasets_js += f'{{label:"Other",data:{_safe_js_json(other)},backgroundColor:"#cbd5e1",borderRadius:2}},'
            datasets_js += "]"

            h += f"""
            <div class="trace-chart-panel">
              <h3>📈 Event Density Over Time</h3>
              <div class="trace-chart-wrap">
                <canvas id="{cid}_density"></canvas>
              </div>
            </div>
            <script>
            (function(){{
              if (typeof Chart === 'undefined') return;
              const ctx = document.getElementById('{cid}_density').getContext('2d');
              new Chart(ctx, {{
                type: 'bar',
                data: {{
                  labels: {_safe_js_json(bucket_labels)},
                  datasets: {datasets_js}
                }},
                options: {{
                  responsive: true, maintainAspectRatio: false,
                  plugins: {{
                    legend: {{ position: 'bottom', labels: {{ font: {{ size: 10 }}, padding: 8, boxWidth: 12 }} }},
                    tooltip: {{ mode: 'index', intersect: false,
                      backgroundColor: 'rgba(30,27,75,0.92)', titleFont: {{ size: 11 }}, bodyFont: {{ size: 11 }} }}
                  }},
                  scales: {{
                    x: {{ stacked: true, grid: {{ display: false }}, ticks: {{ font: {{ size: 9 }}, maxTicksLimit: 15 }} }},
                    y: {{ stacked: true, title: {{ display: true, text: 'Events', font: {{ size: 11 }} }},
                      grid: {{ color: 'rgba(0,0,0,0.04)' }}, ticks: {{ font: {{ size: 10 }} }} }}
                  }}
                }}
              }});
            }})();
            </script>"""

        if trace.event_counts:
            sorted_events = sorted(trace.event_counts.items(), key=lambda x: -x[1])[:15]
            evt_names = [e[0] for e in sorted_events]
            evt_counts = [e[1] for e in sorted_events]
            evt_colors = []
            for en in evt_names:
                if "roam" in en.lower():
                    evt_colors.append("#f59e0b")
                elif "disconnect" in en.lower() or "port_down" in en.lower() or "failed" in en.lower():
                    evt_colors.append("#ef4444")
                elif "security" in en.lower() or "auth" in en.lower() or "4way" in en.lower():
                    evt_colors.append("#8b5cf6")
                elif "scan" in en.lower():
                    evt_colors.append("#06b6d4")
                elif "signal" in en.lower() or "link_state" in en.lower():
                    evt_colors.append("#22c55e")
                elif "connect" in en.lower() or "port_up" in en.lower() or "association" in en.lower():
                    evt_colors.append("#10b981")
                else:
                    evt_colors.append("#6366f1")

            h += f"""
            <div class="trace-chart-panel">
              <h3>📋 Top Event Types</h3>
              <div class="trace-chart-wrap">
                <canvas id="{cid}_evtbar"></canvas>
              </div>
            </div>
            <script>
            (function(){{
              if (typeof Chart === 'undefined') return;
              const ctx = document.getElementById('{cid}_evtbar').getContext('2d');
              new Chart(ctx, {{
                type: 'bar',
                data: {{
                  labels: {_safe_js_json(evt_names)},
                  datasets: [{{
                    data: {_safe_js_json(evt_counts)},
                    backgroundColor: {_safe_js_json(evt_colors)},
                    borderRadius: 4,
                    borderSkipped: false,
                    barPercentage: 0.7
                  }}]
                }},
                options: {{
                  indexAxis: 'y',
                  responsive: true, maintainAspectRatio: false,
                  plugins: {{
                    legend: {{ display: false }},
                    tooltip: {{
                      backgroundColor: 'rgba(30,27,75,0.92)',
                      callbacks: {{
                        label: function(ctx) {{ return ctx.raw.toLocaleString() + ' events'; }}
                      }}
                    }}
                  }},
                  scales: {{
                    x: {{ grid: {{ color: 'rgba(0,0,0,0.04)' }}, ticks: {{ font: {{ size: 10 }} }} }},
                    y: {{ grid: {{ display: false }}, ticks: {{ font: {{ size: 10 }}, autoSkip: false }} }}
                  }}
                }}
              }});
            }})();
            </script>"""

        h += '</div>'

        # ── Flow anomaly summary ─────────────────────────────────────────────
        if deep and deep.flows:
            fl = deep.flows
            anomaly_rows = []
            for f in fl.failed_connections[:10]:
                label = f.tls_sni or f.dst_ip or "?"
                anomaly_rows.append(
                    f'<tr><td>Failed connection</td><td><code>{_escape(label)}</code></td>'
                    f'<td style="color:#ef4444;">RESET/TIMEOUT</td></tr>'
                )
            for f in fl.slow_dns_queries[:10]:
                anomaly_rows.append(
                    f'<tr><td>Slow DNS</td><td><code>{_escape(f.dns_query)}</code></td>'
                    f'<td style="color:#f59e0b;">{f.dns_response_time_ms:.0f} ms</td></tr>'
                )
            # Flag DoH/DoT flows
            for f in fl.flows:
                if getattr(f, 'is_doh', False):
                    anomaly_rows.append(
                        f'<tr><td>DNS-over-HTTPS (DoH)</td>'
                        f'<td><code>{_escape(f.tls_sni or f.dst_ip)}</code></td>'
                        f'<td style="color:#8b5cf6;">Port 443 — bypasses DNS monitoring</td></tr>'
                    )
                elif getattr(f, 'is_dot', False):
                    anomaly_rows.append(
                        f'<tr><td>DNS-over-TLS (DoT)</td>'
                        f'<td><code>{_escape(f.dst_ip)}</code></td>'
                        f'<td style="color:#8b5cf6;">Port 853 — bypasses DNS monitoring</td></tr>'
                    )
                if getattr(f, 'is_zombie', False):
                    anomaly_rows.append(
                        f'<tr><td>Zombie tunnel</td>'
                        f'<td><code>{_escape(f.tls_sni or f.dst_ip)}</code></td>'
                        f'<td style="color:#ef4444;">Connected but no traffic &gt;5 min</td></tr>'
                    )
            if anomaly_rows:
                h += f"""
        <div style="margin-top:1.5rem;">
          <h3 style="margin:0 0 10px;font-size:1rem;">⚠ Flow Anomalies</h3>
          <table style="width:100%;border-collapse:collapse;font-size:0.82rem;">
            <thead><tr style="background:#f1f5f9;">
              <th style="padding:6px 10px;text-align:left;border-bottom:1px solid #e2e8f0;">Type</th>
              <th style="padding:6px 10px;text-align:left;border-bottom:1px solid #e2e8f0;">Target</th>
              <th style="padding:6px 10px;text-align:left;border-bottom:1px solid #e2e8f0;">Detail</th>
            </tr></thead>
            <tbody>{"".join(anomaly_rows)}</tbody>
          </table>
        </div>"""

        # ── Decoded parameters (in-process, no CyberChef) ────────────────────
        # Tokens in the trace that look like Base64 / JWT / X.509 / hex /
        # URL-encoded / gzip are decoded locally by trace_decoders.py. The
        # decoded value is embedded inline below; expand "Show raw" to see the
        # original encoded token. Each row has a copy-to-clipboard button so
        # the decoded value is one click away for further investigation.
        if deep and deep.decodable_params:
            param_rows = []
            for idx, p in enumerate(deep.decodable_params[:50]):
                decoded_html = _escape(p.decoded_value or "") if p.decoded_value else "<em>(decode failed)</em>"
                note_html = f'<div class="decode-note">{_escape(p.decode_note)}</div>' if p.decode_note else ""
                param_rows.append(
                    f'<tr class="decode-row">'
                    f'<td><span class="decode-tag decode-tag-{_escape(p.encoding_type.replace(" ","-").lower())}">{_escape(p.encoding_type)}</span></td>'
                    f'<td class="decode-ctx">{_escape(p.context or "—")}</td>'
                    f'<td class="decode-raw"><details><summary><code>{_escape(p.name)}</code></summary>'
                    f'<pre class="decode-raw-full">{_escape(p.raw_value)}</pre></details></td>'
                    f'<td class="decode-value"><pre class="decode-value-pre" id="dv-{idx}">{decoded_html}</pre>{note_html}</td>'
                    f'<td><button class="decode-copy-btn" onclick="_siftCopy(\'dv-{idx}\',this)">Copy</button></td>'
                    f'</tr>'
                )
            total = len(deep.decodable_params)
            more_note = (f"<p class='decode-more-note'>Showing first 50 of {total:,} "
                         f"detected parameters.</p>" if total > 50 else "")
            h += f"""
        <div class="decodable-section">
          <h3>🔓 Decoded Parameters ({total:,}) <span class="decode-subtitle">— decoded in-process, no external service</span></h3>
          <p class="decode-lead">Encoded values spotted in the trace (Base64, JWT, X.509, hex, URL-encoded, gzip/zlib) decoded locally at analysis time. Expand the token column to see the original; click Copy to grab the decoded value.</p>
          <table class="decodable-table">
            <thead><tr>
              <th>Encoding</th>
              <th>Context</th>
              <th>Token</th>
              <th>Decoded</th>
              <th></th>
            </tr></thead>
            <tbody>{"".join(param_rows)}</tbody>
          </table>
          {more_note}
        </div>
        <style>
          .decodable-section{{margin-top:1.5rem}}
          .decodable-section h3{{margin:0 0 6px;font-size:1rem}}
          .decodable-section .decode-subtitle{{color:#94a3b8;font-size:0.75rem;font-weight:400}}
          .decodable-section .decode-lead{{color:#64748b;font-size:0.82rem;margin:0 0 10px}}
          .decodable-table{{width:100%;border-collapse:collapse;font-size:0.82rem}}
          .decodable-table thead tr{{background:#f1f5f9}}
          .decodable-table th{{padding:6px 10px;text-align:left;border-bottom:1px solid #e2e8f0;font-size:0.72rem;text-transform:uppercase;letter-spacing:0.06em;color:#64748b}}
          .decodable-table td{{padding:6px 10px;vertical-align:top;border-bottom:0.5px solid #f1f5f9}}
          .decodable-table .decode-tag{{background:#ede9fe;color:#6d28d9;padding:2px 6px;border-radius:4px;font-size:0.72rem;font-weight:500;text-transform:uppercase;letter-spacing:0.04em}}
          .decodable-table .decode-tag-jwt{{background:#fee2e2;color:#991b1b}}
          .decodable-table .decode-tag-x-509{{background:#d1fae5;color:#065f46}}
          .decodable-table .decode-tag-url-encoded{{background:#dbeafe;color:#1e40af}}
          .decodable-table .decode-tag-gzip,.decodable-table .decode-tag-zlib{{background:#fef3c7;color:#92400e}}
          .decodable-table .decode-ctx{{color:#475569;font-size:0.78rem}}
          .decodable-table .decode-raw details{{cursor:pointer}}
          .decodable-table .decode-raw summary{{list-style:none;outline:none}}
          .decodable-table .decode-raw summary::-webkit-details-marker{{display:none}}
          .decodable-table .decode-raw summary code{{font-size:0.74rem;word-break:break-all}}
          .decodable-table .decode-raw-full{{margin-top:4px;padding:6px 8px;background:#0f172a;color:#cbd5e1;border-radius:3px;font-size:0.7rem;word-break:break-all;white-space:pre-wrap;max-height:120px;overflow-y:auto;margin:0}}
          .decodable-table .decode-value-pre{{margin:0;padding:6px 8px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:3px;font-family:ui-monospace,monospace;font-size:0.72rem;white-space:pre-wrap;word-break:break-word;max-height:180px;overflow-y:auto;line-height:1.4}}
          .decodable-table .decode-note{{color:#94a3b8;font-size:0.7rem;font-style:italic;margin-top:2px}}
          .decodable-table .decode-copy-btn{{background:#e2e8f0;border:0;padding:3px 10px;font-size:0.72rem;border-radius:3px;cursor:pointer;color:#0f172a}}
          .decodable-table .decode-copy-btn:hover{{background:#cbd5e1}}
          .decodable-table .decode-copy-btn.copied{{background:#d1fae5;color:#065f46}}
          .decodable-section .decode-more-note{{color:#94a3b8;font-size:0.75rem;margin-top:6px}}
        </style>
        <script>
          function _siftCopy(id, btn){{
            var el = document.getElementById(id);
            if(!el) return;
            var text = el.innerText || el.textContent || "";
            if(navigator.clipboard && navigator.clipboard.writeText){{
              navigator.clipboard.writeText(text).then(function(){{
                btn.textContent = "Copied!";
                btn.classList.add("copied");
                setTimeout(function(){{
                  btn.textContent = "Copy";
                  btn.classList.remove("copied");
                }}, 1500);
              }});
            }} else {{
              // Fallback — older browsers
              var r = document.createRange(); r.selectNode(el);
              var s = window.getSelection(); s.removeAllRanges(); s.addRange(r);
              try {{ document.execCommand("copy"); btn.textContent = "Copied!"; }}
              catch(e){{ btn.textContent = "Copy failed"; }}
              s.removeAllRanges();
              setTimeout(function(){{ btn.textContent = "Copy"; }}, 1500);
            }}
          }}
        </script>"""

        # ── BSSID / AP transitions ───────────────────────────────────────────
        if trace.bssids_seen and len(trace.bssids_seen) > 1:
            bssid_list = "".join(
                f'<li style="font-family:monospace;font-size:0.82rem;">{_escape(b)}</li>'
                for b in sorted(trace.bssids_seen)
            )
            h += f"""
        <div style="margin-top:1.5rem;">
          <h3 style="margin:0 0 6px;font-size:1rem;">📡 Access Points Observed ({len(trace.bssids_seen)})</h3>
          <ul style="margin:0;padding-left:1.2rem;color:#475569;">{bssid_list}</ul>
        </div>"""

        # ── Forensic event timeline (Tier-2 rewrite) ────────────────────────
        # A chronological, human-readable table of every enriched event in
        # the trace. This is the "exhaustive + human-readable" view that
        # replaces the old raw-numeric event list.
        h += _build_event_timeline_html(trace)

        h += """
      </div>
    </div>"""
        sections.append(h)

    return "\n".join(sections)


# ──────────────────────────────────────────────────────────────────────────────
#  Forensic event timeline — chronological, filterable table of enriched events
# ──────────────────────────────────────────────────────────────────────────────

def _build_event_timeline_html(trace) -> str:
    """Render the chronological event table for a single trace.

    Each row: timestamp, category pill (icon+label), severity pill, provider,
    human-readable headline, structured fields as a collapsible details.
    Events are capped for display; the full set is exported via the download
    button.
    """
    events = getattr(trace, "events", None) or []
    if not events:
        return ""

    # Load category metadata for icon/color lookup
    try:
        from .trace_enrichment import get_category
    except Exception:
        get_category = lambda k: {"icon": "•", "color": "#94a3b8", "label": k or "Other"}

    # Cap rows to a reasonable number for browser performance; summary stats
    # reflect the full set.
    MAX_ROWS = 3000
    # Sort chronologically by relative_sec (always a float) to sidestep mixed
    # tz-aware/naive datetime comparisons. Events with no timestamp fall to
    # the end via a big sentinel.
    events_sorted = sorted(
        events,
        key=lambda e: (e.relative_sec if e.relative_sec is not None else 1e12),
    )
    # If truncating, preserve ALL non-INFO events (CRITICAL/ERROR/WARNING are
    # the whole reason to look at a trace) and sample INFO to fill the budget.
    truncated = len(events_sorted) > MAX_ROWS
    if truncated:
        important = [e for e in events_sorted if e.level_str in
                     ("CRITICAL", "ERROR", "WARNING")]
        info = [e for e in events_sorted if e.level_str not in
                ("CRITICAL", "ERROR", "WARNING")]
        budget = max(0, MAX_ROWS - len(important))
        if budget and info:
            step = max(1, len(info) // budget)
            sampled_info = info[::step][:budget]
        else:
            sampled_info = []
        display = sorted(
            important + sampled_info,
            key=lambda e: (e.relative_sec if e.relative_sec is not None else 1e12),
        )
    else:
        display = events_sorted

    # Unique categories, severities, providers — for filter pills
    cats_in_use = sorted({(e.category or "generic") for e in events})
    sevs_in_use = sorted({e.level_str for e in events},
                         key=lambda s: {"CRITICAL":0,"ERROR":1,"WARNING":2,"INFO":3,"VERBOSE":4}.get(s, 9))
    provs_in_use = sorted({e.provider for e in events})

    cat_btns = "".join(
        f'<button class="te-cat-btn active" data-cat="{_escape(c)}" '
        f'style="--cat-col:{get_category(c).get("color","#94a3b8")}">'
        f'{get_category(c).get("icon","•")} {_escape(get_category(c).get("label", c))}</button>'
        for c in cats_in_use
    )
    sev_btns = "".join(
        f'<button class="te-sev-btn te-sev-{s.lower()} active" data-sev="{s}">{s}</button>'
        for s in sevs_in_use
    )
    prov_btns = "".join(
        f'<button class="te-prov-btn active" data-prov="{_escape(p)}">{_escape(p)}</button>'
        for p in provs_in_use
    )

    # Build table rows
    rows = []
    for idx, ev in enumerate(display):
        cat = ev.category or "generic"
        cat_meta = get_category(cat)
        ts_disp = (ev.timestamp.strftime("%H:%M:%S") if ev.timestamp
                   else f"+{ev.relative_sec:.1f}s")
        headline = _escape(ev.headline)
        # Structured fields as a compact key=value list
        fields_html = ""
        if ev.fields:
            parts = []
            for k, v in list(ev.fields.items())[:12]:
                if v is None or v == "" or v == "?":
                    continue
                parts.append(f'<span class="te-field"><b>{_escape(str(k))}</b>={_escape(str(v)[:100])}</span>')
            if parts:
                fields_html = f'<div class="te-fields">{"".join(parts)}</div>'
        # Raw message as a click-to-expand details
        raw_html = ""
        if ev.message and ev.message != ev.headline:
            raw_html = (
                f'<details class="te-raw-details"><summary>raw</summary>'
                f'<pre class="te-raw">{_escape(ev.message[:1200])}</pre></details>'
            )
        rows.append(
            f'<tr class="te-row te-cat-{_escape(cat)}" '
            f'data-cat="{_escape(cat)}" data-sev="{ev.level_str}" '
            f'data-prov="{_escape(ev.provider)}">'
            f'<td class="te-ts">{_escape(ts_disp)}</td>'
            f'<td class="te-cat-cell"><span class="te-cat-pill" '
            f'style="background:{cat_meta.get("color","#94a3b8")}22;'
            f'color:{cat_meta.get("color","#94a3b8")}">'
            f'{cat_meta.get("icon","•")} {_escape(cat_meta.get("label", cat))}</span></td>'
            f'<td class="te-sev-cell"><span class="te-sev-pill te-sev-{ev.level_str.lower()}">'
            f'{ev.level_str}</span></td>'
            f'<td class="te-prov">{_escape(ev.provider)}</td>'
            f'<td class="te-headline">{headline}{fields_html}{raw_html}</td>'
            f'</tr>'
        )

    truncated_note = (
        f'<p class="te-trunc-note">Showing first {MAX_ROWS:,} of '
        f'{len(events_sorted):,} events. Use filters above to narrow.</p>'
        if truncated else ""
    )

    return f"""
    <div style="margin-top:1.5rem;" class="trace-event-timeline">
      <h3 style="margin:0 0 6px;font-size:1rem;">🧭 Forensic event timeline
        <span style="color:#94a3b8;font-size:0.75rem;font-weight:400">
          — {len(events_sorted):,} events from {len(provs_in_use)} provider(s),
          enriched via trace_events.yaml
        </span>
      </h3>
      <div class="te-filters">
        <div class="te-filter-group">
          <span class="te-filter-label">Category:</span>{cat_btns}
        </div>
        <div class="te-filter-group">
          <span class="te-filter-label">Severity:</span>{sev_btns}
        </div>
        <div class="te-filter-group">
          <span class="te-filter-label">Provider:</span>{prov_btns}
        </div>
        <div class="te-filter-group">
          <input class="te-search" placeholder="Search headline / field / raw message..." type="search">
        </div>
      </div>
      <div class="te-table-wrap">
        <table class="te-table">
          <thead><tr>
            <th style="width:70px">Time</th>
            <th style="width:180px">Category</th>
            <th style="width:80px">Severity</th>
            <th style="width:150px">Provider</th>
            <th>Event</th>
          </tr></thead>
          <tbody>{"".join(rows)}</tbody>
        </table>
      </div>
      {truncated_note}
    </div>
    <style>
      .trace-event-timeline .te-filters{{display:flex;flex-direction:column;gap:6px;margin:8px 0;padding:10px 12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:4px}}
      .te-filter-group{{display:flex;flex-wrap:wrap;gap:4px;align-items:center}}
      .te-filter-label{{font-size:0.72rem;color:#64748b;text-transform:uppercase;letter-spacing:0.06em;min-width:68px;font-weight:600}}
      .te-cat-btn,.te-sev-btn,.te-prov-btn{{background:#fff;border:1px solid #cbd5e1;padding:3px 9px;font-size:0.72rem;border-radius:12px;cursor:pointer;color:#475569;line-height:1.4}}
      .te-cat-btn:not(.active),.te-sev-btn:not(.active),.te-prov-btn:not(.active){{opacity:0.45}}
      .te-cat-btn.active{{border-color:var(--cat-col);color:var(--cat-col)}}
      .te-sev-btn.active.te-sev-critical{{background:#fee2e2;color:#991b1b;border-color:#fca5a5}}
      .te-sev-btn.active.te-sev-error{{background:#fee2e2;color:#991b1b;border-color:#fca5a5}}
      .te-sev-btn.active.te-sev-warning{{background:#ffedd5;color:#9a3412;border-color:#fdba74}}
      .te-sev-btn.active.te-sev-info{{background:#e0e7ff;color:#3730a3;border-color:#a5b4fc}}
      .te-sev-btn.active.te-sev-verbose{{background:#e2e8f0;color:#334155;border-color:#cbd5e1}}
      .te-prov-btn.active{{background:#1e293b;color:#fff;border-color:#1e293b}}
      .te-search{{flex:1;padding:4px 10px;border:1px solid #cbd5e1;border-radius:4px;font-size:0.78rem;min-width:180px}}
      .te-table-wrap{{overflow-x:auto;max-height:600px;overflow-y:auto;border:1px solid #e2e8f0;border-radius:4px}}
      .te-table{{width:100%;border-collapse:collapse;font-size:0.8rem}}
      .te-table thead{{position:sticky;top:0;background:#f1f5f9;z-index:1}}
      .te-table th{{padding:6px 10px;text-align:left;font-size:0.7rem;text-transform:uppercase;letter-spacing:0.05em;color:#64748b;border-bottom:1px solid #e2e8f0}}
      .te-table td{{padding:5px 10px;border-bottom:0.5px solid #f1f5f9;vertical-align:top}}
      .te-row.hidden{{display:none}}
      .te-row.matched{{background:#fef9c3}}
      .te-ts{{white-space:nowrap;font-family:ui-monospace,monospace;font-size:0.74rem;color:#64748b}}
      .te-cat-pill{{padding:2px 8px;border-radius:3px;font-size:0.7rem;font-weight:500;white-space:nowrap}}
      .te-sev-pill{{padding:1px 7px;border-radius:3px;font-size:0.66rem;font-weight:700;letter-spacing:0.04em;white-space:nowrap}}
      .te-sev-pill.te-sev-critical,.te-sev-pill.te-sev-error{{background:#fee2e2;color:#991b1b}}
      .te-sev-pill.te-sev-warning{{background:#ffedd5;color:#9a3412}}
      .te-sev-pill.te-sev-info{{background:#e0e7ff;color:#3730a3}}
      .te-sev-pill.te-sev-verbose{{background:#f1f5f9;color:#475569}}
      .te-prov{{font-size:0.74rem;color:#475569;font-family:ui-monospace,monospace}}
      .te-headline{{color:#0f172a;font-size:0.82rem;line-height:1.45}}
      .te-fields{{margin-top:3px;display:flex;flex-wrap:wrap;gap:4px 10px;font-size:0.7rem;color:#64748b}}
      .te-field{{background:#f8fafc;padding:1px 6px;border-radius:2px;font-family:ui-monospace,monospace}}
      .te-field b{{color:#94a3b8;font-weight:normal}}
      .te-raw-details{{margin-top:4px;font-size:0.72rem}}
      .te-raw-details summary{{cursor:pointer;color:#64748b;font-size:0.7rem}}
      .te-raw{{margin:3px 0 0;padding:5px 8px;background:#0f172a;color:#cbd5e1;border-radius:3px;font-family:ui-monospace,monospace;font-size:0.7rem;white-space:pre-wrap;max-height:180px;overflow-y:auto}}
      .te-trunc-note{{margin-top:6px;color:#94a3b8;font-size:0.72rem}}
    </style>
    <script>
      (function() {{
        var tlContainer = document.currentScript.closest('.trace-event-timeline') ||
                          document.querySelector('.trace-event-timeline:last-of-type');
        if (!tlContainer) return;
        var activeCats = new Set(Array.from(tlContainer.querySelectorAll('.te-cat-btn.active')).map(b=>b.dataset.cat));
        var activeSevs = new Set(Array.from(tlContainer.querySelectorAll('.te-sev-btn.active')).map(b=>b.dataset.sev));
        var activeProvs = new Set(Array.from(tlContainer.querySelectorAll('.te-prov-btn.active')).map(b=>b.dataset.prov));
        function apply() {{
          var q = (tlContainer.querySelector('.te-search')||{{value:''}}).value.toLowerCase().trim();
          tlContainer.querySelectorAll('.te-row').forEach(function(r){{
            var ok = activeCats.has(r.dataset.cat) && activeSevs.has(r.dataset.sev) && activeProvs.has(r.dataset.prov);
            if (ok && q) ok = r.textContent.toLowerCase().indexOf(q) >= 0;
            r.classList.toggle('hidden', !ok);
          }});
        }}
        tlContainer.querySelectorAll('.te-cat-btn').forEach(function(btn){{
          btn.addEventListener('click', function(){{
            var k = btn.dataset.cat;
            if (activeCats.has(k)) {{ activeCats.delete(k); btn.classList.remove('active'); }}
            else {{ activeCats.add(k); btn.classList.add('active'); }}
            apply();
          }});
        }});
        tlContainer.querySelectorAll('.te-sev-btn').forEach(function(btn){{
          btn.addEventListener('click', function(){{
            var k = btn.dataset.sev;
            if (activeSevs.has(k)) {{ activeSevs.delete(k); btn.classList.remove('active'); }}
            else {{ activeSevs.add(k); btn.classList.add('active'); }}
            apply();
          }});
        }});
        tlContainer.querySelectorAll('.te-prov-btn').forEach(function(btn){{
          btn.addEventListener('click', function(){{
            var k = btn.dataset.prov;
            if (activeProvs.has(k)) {{ activeProvs.delete(k); btn.classList.remove('active'); }}
            else {{ activeProvs.add(k); btn.classList.add('active'); }}
            apply();
          }});
        }});
        var s = tlContainer.querySelector('.te-search');
        if (s) s.addEventListener('input', apply);
      }})();
    </script>"""
