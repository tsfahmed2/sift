"""
Network State Snapshot — holistic view of the device's network configuration
at the time of capture.

Aggregates evidence from every parsed source that describes networking:
  • PowerShell `Name : Value` snapshots
      (Get-NetRoute, Get-NetIPAddress, Get-NetIPConfiguration,
       Get-NetConnectionProfile, Get-NetAdapter, Get-WlanProfile,
       Get-DnsClientServerAddress, Test-NetConnection, Resolve-DnsName)
  • EVTX-CSV exports
      (wlan_autoconfig.csv, wfp_blocks.csv, network_profile.csv)
  • ZScaler service logs
      (NETWORK_CHANGE_EVENT, AnyConnect adapter status, network_health)
  • Cisco AnyConnect DART text exports
      (network_health, route_change events)

Renders a single section near the top of the Sift report that answers the
question "what does this device's networking look like right now?" — and
flags state-changes during the capture window.
"""

from __future__ import annotations

import re
import datetime
import html as _html
from typing import Any, Dict, List, Optional, Tuple

from .utils import _log


# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────

def _esc(s: Any) -> str:
    return _html.escape(str(s) if s is not None else "")


def _short_src(s: str) -> str:
    return s.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]


# Map "kind" emitted by parse_psblock_text to a human label + icon
_KIND_LABELS = {
    "Get-NetRoute":                          ("Routing table",       "🛣"),
    "Get-NetIPAddress":                      ("IP addresses",         "🔢"),
    "Get-NetIPConfiguration":                ("IP configuration",     "🌐"),
    "Get-DnsClientServerAddress":            ("DNS resolvers",        "🔎"),
    "Get-NetConnectionProfile":              ("Network profiles",     "📡"),
    "Get-NetAdapter":                        ("Network adapters",     "🔌"),
    "Get-NetAdapterStatistics":              ("Adapter statistics",   "📊"),
    "Get-WlanProfile":                       ("Wi-Fi profiles",       "📶"),
    "Test-NetConnection / Get-NetTCPConnection": ("TCP probes",       "🎯"),
    "Resolve-DnsName":                       ("DNS lookups",          "🔍"),
    "PowerShell snapshot":                   ("PowerShell snapshot",  "📋"),
}


# ──────────────────────────────────────────────────────────────────────────────
# Data extraction — pull every network-state record we know about
# ──────────────────────────────────────────────────────────────────────────────

def collect_network_state(trace_analyses: List[Any]) -> Dict[str, Any]:
    """Walk the trace analyses and aggregate everything we know about the
    device's network state.

    Returns a dict with:
      snapshots: List of {kind, src, records, key_counts}
      wfp_blocks: List of {ts, src_addr, dst_addr, src_port, dst_port,
                            app, profile}
      wlan_events: List of {ts, event_id, level, message}
      profile_events: List of {ts, message}
      timeline: chronological merge of state-change events
    """
    state: Dict[str, Any] = {
        "snapshots": [],
        "wfp_blocks": [],
        "wlan_events": [],
        "profile_events": [],
        "csc_network_events": [],   # AnyConnect adapter events
        "zsa_network_events": [],   # ZScaler NETWORK_CHANGE_EVENT
        "timeline": [],             # merged state-change timeline
    }

    for ta in trace_analyses or []:
        ftype = getattr(ta, "file_type", "") or ""
        src = getattr(ta, "file_path", "") or ""
        events = getattr(ta, "events", []) or []

        # PSBlock snapshots → grab the parsed records from the summary event
        if ftype == "psblock_snapshot" and events:
            summary = events[0]
            f = getattr(summary, "fields", {}) or {}
            kind = f.get("kind") or "PowerShell snapshot"
            recs = f.get("records_sample") or []
            state["snapshots"].append({
                "src": src,
                "kind": kind,
                "records": recs,
                "key_counts": f.get("key_counts") or {},
                "record_count": f.get("record_count") or len(recs),
            })

        # EVTX-CSV exports → extract per-event details
        if ftype == "winevent_csv":
            for ev in events:
                prov = ev.provider
                eid = ev.event_id
                ts = ev.timestamp
                msg = ev.message
                if prov == "Microsoft-Windows-Security-Auditing" and \
                        eid in (5152, 5157):
                    parsed = _parse_wfp_block_message(msg)
                    parsed["ts"] = ts
                    parsed["src"] = src
                    parsed["event_id"] = eid
                    state["wfp_blocks"].append(parsed)
                elif prov == "Microsoft-Windows-WLAN-AutoConfig":
                    state["wlan_events"].append({
                        "ts": ts, "event_id": eid,
                        "level": ev.level.name if hasattr(ev.level, "name")
                                 else str(ev.level),
                        "message": (msg or "")[:200],
                        "src": src,
                    })
                    state["timeline"].append({
                        "ts": ts, "kind": "wlan",
                        "label": _wlan_label(eid, msg),
                        "level": ev.level.name if hasattr(ev.level, "name")
                                 else str(ev.level),
                        "src": src,
                    })
                elif prov == "Microsoft-Windows-NetworkProfile":
                    state["profile_events"].append({
                        "ts": ts, "event_id": eid,
                        "message": (msg or "")[:300],
                        "src": src,
                    })
                    state["timeline"].append({
                        "ts": ts, "kind": "profile",
                        "label": _profile_label(eid, msg),
                        "level": "INFO",
                        "src": src,
                    })

    state["wfp_blocks"].sort(key=lambda x: x.get("ts") or datetime.datetime.min)
    state["wlan_events"].sort(key=lambda x: x.get("ts") or datetime.datetime.min)
    state["profile_events"].sort(key=lambda x: x.get("ts") or datetime.datetime.min)
    state["timeline"].sort(key=lambda x: x.get("ts") or datetime.datetime.min)
    return state


def _parse_wfp_block_message(msg: str) -> Dict[str, str]:
    """Pull source/destination/port/app fields from a WFP 5152/5157 message."""
    out: Dict[str, str] = {}
    for key, regex in [
        ("app",       r"Application Name:\s+(\S+)"),
        ("direction", r"Direction:\s+(\S+)"),
        ("src_addr",  r"Source Address:\s+(\S+)"),
        ("dst_addr",  r"Destination Address:\s+(\S+)"),
        ("src_port",  r"Source Port:\s+(\S+)"),
        ("dst_port",  r"Destination Port:\s+(\S+)"),
        ("protocol",  r"Protocol:\s+(\S+)"),
        ("profile",   r"Current Profile:\s+(\S+)"),
        ("filter_id", r"Filter Run-Time ID:\s+(\S+)"),
    ]:
        m = re.search(regex, msg or "")
        if m:
            out[key] = m.group(1).rstrip(":")
    return out


_WLAN_EVENT_LABELS = {
    8000:  "Wireless connected",
    8001:  "Wireless disconnected",
    8002:  "Wireless connect failed",
    8003:  "Wireless profile changed",
    11000: "MSM connecting",
    11001: "MSM connect attempt",
    11002: "MSM connect success",
    11003: "MSM connect failed",
    11004: "MSM disconnected",
    11005: "Wireless security succeeded",
    11010: "Wireless security started",
    12011: "IHV connect failed",
}

def _wlan_label(eid: int, msg: str) -> str:
    base = _WLAN_EVENT_LABELS.get(eid, f"WLAN event {eid}")
    # Pull SSID if present
    m = re.search(r"Network SSID:\s+([^\s]+)", msg or "")
    if m:
        base += f" — {m.group(1)}"
    return base


def _profile_label(eid: int, msg: str) -> str:
    if eid == 4004:
        if "Network Connectivity Level Changed:\ttrue" in (msg or "") \
                or "Network Connectivity Level Changed: true" in (msg or ""):
            return "Network connectivity level changed"
        return "Network state change fired"
    if eid == 10000:
        return "Network connected"
    if eid == 10001:
        return "Network disconnected"
    return f"NetworkProfile event {eid}"


# ──────────────────────────────────────────────────────────────────────────────
# Renderer
# ──────────────────────────────────────────────────────────────────────────────

def render_html(state: Dict[str, Any]) -> str:
    """Render the Network State Snapshot section as standalone HTML.

    Returns "" if there's nothing meaningful to render.
    """
    if not state:
        return ""
    has_any = (state["snapshots"] or state["wfp_blocks"] or
               state["wlan_events"] or state["profile_events"])
    if not has_any:
        return ""

    parts: List[str] = []
    parts.append('<section class="net-state-section">')
    parts.append('<div class="net-state-head">')
    parts.append('<h2>🌐 Network state snapshot</h2>')
    parts.append('<div class="net-state-sub">'
                 'Holistic view aggregated from all networking '
                 'evidence in this capture — adapters, routes, IP, DNS, '
                 'profiles, WFP, WLAN, NetworkProfile.</div>')
    parts.append('</div>')

    # ── Per-interface aggregate cards ──
    iface_cards = _render_interface_cards(state["snapshots"])
    if iface_cards:
        parts.append('<div class="net-state-grid">')
        parts.append('<h3>Interfaces</h3>')
        parts.append('<div class="net-iface-grid">')
        parts.extend(iface_cards)
        parts.append('</div>')
        parts.append('</div>')

    # ── Routing table summary ──
    routing = _render_routing_summary(state["snapshots"])
    if routing:
        parts.append('<div class="net-state-grid">')
        parts.append('<h3>Default routes</h3>')
        parts.append(routing)
        parts.append('</div>')

    # ── Wi-Fi profiles ──
    wlan_profiles = _render_wlan_profiles(state["snapshots"])
    if wlan_profiles:
        parts.append('<div class="net-state-grid">')
        parts.append('<h3>Wi-Fi profiles</h3>')
        parts.append(wlan_profiles)
        parts.append('</div>')

    # ── State changes timeline (merged WLAN + NetworkProfile + ZScaler) ──
    timeline = _render_state_change_timeline(state)
    if timeline:
        parts.append('<div class="net-state-grid">')
        parts.append('<h3>State changes during capture</h3>')
        parts.append(timeline)
        parts.append('</div>')

    # ── WFP block summary ──
    wfp = _render_wfp_summary(state["wfp_blocks"])
    if wfp:
        parts.append('<div class="net-state-grid">')
        parts.append('<h3>Windows Filtering Platform — blocked flows</h3>')
        parts.append(wfp)
        parts.append('</div>')

    parts.append('</section>')
    parts.append(_NET_STATE_CSS)
    return "".join(parts)


def _render_interface_cards(snapshots: List[Dict]) -> List[str]:
    """Build per-interface cards by joining adapters / IPs / DNS / profiles
    on InterfaceAlias."""
    by_iface: Dict[str, Dict[str, Any]] = {}

    def _ensure(alias: str) -> Dict[str, Any]:
        if alias not in by_iface:
            by_iface[alias] = {
                "alias": alias,
                "ipv4": [],
                "ipv6": [],
                "gateway": "",
                "dns": [],
                "category": "",
                "profile_name": "",
                "status": "",
                "mac": "",
                "speed": "",
                "description": "",
            }
        return by_iface[alias]

    for snap in snapshots:
        kind = snap["kind"]
        for r in snap["records"]:
            alias = r.get("InterfaceAlias") or r.get("Name") or \
                    r.get("Interface") or ""
            alias = alias.strip()
            if not alias:
                continue
            d = _ensure(alias)
            if kind == "Get-NetIPAddress":
                fam = r.get("AddressFamily", "")
                ip = r.get("IPAddress", "")
                pfx = r.get("PrefixLength", "")
                if fam == "IPv4" and ip:
                    d["ipv4"].append(f"{ip}/{pfx}" if pfx else ip)
                elif fam == "IPv6" and ip:
                    d["ipv6"].append(f"{ip}/{pfx}" if pfx else ip)
            elif kind == "Get-NetIPConfiguration":
                if r.get("IPv4Address"):
                    d["ipv4"].append(r["IPv4Address"])
                if r.get("IPv6Address"):
                    d["ipv6"].append(r["IPv6Address"])
                d["gateway"] = r.get("IPv4DefaultGateway") or d["gateway"]
                if r.get("NetProfile.Name"):
                    d["profile_name"] = r["NetProfile.Name"]
            elif kind == "Get-DnsClientServerAddress":
                addrs = r.get("ServerAddresses", "")
                if addrs and addrs != "{}":
                    # PowerShell formats as {a, b}
                    cleaned = addrs.strip("{}").strip()
                    if cleaned:
                        d["dns"].append(f"({r.get('AddressFamily','')}) {cleaned}")
            elif kind == "Get-NetConnectionProfile":
                if r.get("NetworkCategory"):
                    d["category"] = r["NetworkCategory"]
                if r.get("Name") and not d["profile_name"]:
                    d["profile_name"] = r["Name"]
            elif kind == "Get-NetAdapter":
                if r.get("Status"):       d["status"] = r["Status"]
                if r.get("MacAddress"):   d["mac"] = r["MacAddress"]
                if r.get("LinkSpeed"):    d["speed"] = r["LinkSpeed"]
                if r.get("InterfaceDescription"):
                    d["description"] = r["InterfaceDescription"]

    if not by_iface:
        return []

    # Render: only show interfaces with status Up OR with at least one IP
    cards: List[str] = []
    def _sort_key(d):
        # Prefer Up adapters first, then by alias
        return (0 if d["status"] in ("Up", "Connected", "")
                else 1, d["alias"])
    for d in sorted(by_iface.values(), key=_sort_key):
        if not (d["ipv4"] or d["ipv6"] or d["status"] == "Up"):
            # Skip interfaces with no IP and no Up status (they're ghost
            # adapters — we surface them separately in the routing table
            # detection)
            continue
        cat_class = ""
        if d["category"] == "Public":
            cat_class = "cat-public"
        elif d["category"] == "Private":
            cat_class = "cat-private"
        elif d["category"] == "DomainAuthenticated":
            cat_class = "cat-domain"

        body_rows: List[Tuple[str, str, bool]] = []
        if d["description"]:
            body_rows.append(("Adapter", d["description"], False))
        if d["status"]:
            body_rows.append(("Status", d["status"], False))
        if d["mac"]:
            body_rows.append(("MAC",    d["mac"], False))
        if d["speed"]:
            body_rows.append(("Speed",  d["speed"], False))
        if d["profile_name"]:
            body_rows.append(("Profile", d["profile_name"], False))
        if d["category"]:
            cat_disp = (f'<span class="net-cat-pill {cat_class}">'
                        f'{_esc(d["category"])}</span>')
            body_rows.append(("Category", cat_disp, True))
        if d["ipv4"]:
            body_rows.append(("IPv4", ", ".join(d["ipv4"]), False))
        if d["ipv6"]:
            body_rows.append(("IPv6", ", ".join(d["ipv6"][:2]), False))
        if d["gateway"] and d["gateway"] != "0.0.0.0" and d["gateway"] != "::":
            body_rows.append(("Gateway", d["gateway"], False))
        if d["dns"]:
            body_rows.append(("DNS", "<br>".join(_esc(x) for x in d["dns"][:3]), True))

        rows_html = "".join(
            f'<tr><th>{_esc(k)}</th><td>{v if is_safe else _esc(v)}</td></tr>'
            for k, v, is_safe in body_rows
        )
        cards.append(
            f'<div class="net-iface-card">'
            f'<div class="net-iface-head">{_esc(d["alias"])}</div>'
            f'<table class="net-iface-tbl">{rows_html}</table>'
            f'</div>'
        )
    return cards


def _render_routing_summary(snapshots: List[Dict]) -> str:
    """Show ALL default routes (DestinationPrefix 0.0.0.0/0 or ::/0)
    sorted by interface metric — the lowest wins for outbound traffic."""
    routes: List[Dict] = []
    for snap in snapshots:
        if snap["kind"] != "Get-NetRoute":
            continue
        for r in snap["records"]:
            dp = r.get("DestinationPrefix", "")
            if dp not in ("0.0.0.0/0", "::/0"):
                continue
            routes.append(r)

    if not routes:
        return ""

    def _imetric(r):
        try:
            return int(r.get("InterfaceMetric", "9999"))
        except ValueError:
            return 9999

    routes.sort(key=_imetric)
    rows = []
    for i, r in enumerate(routes):
        is_winner = (i == 0)  # lowest metric wins
        winner_badge = (' <span class="net-route-winner">preferred</span>'
                        if is_winner else "")
        rows.append(
            f'<tr>'
            f'<td>{_esc(r.get("DestinationPrefix",""))}</td>'
            f'<td>{_esc(r.get("InterfaceAlias",""))}{winner_badge}</td>'
            f'<td>{_esc(r.get("NextHop",""))}</td>'
            f'<td>{_esc(r.get("InterfaceMetric",""))}</td>'
            f'<td>{_esc(r.get("RouteMetric",""))}</td>'
            f'</tr>'
        )
    return (
        '<table class="net-route-tbl">'
        '<thead><tr>'
        '<th>Destination</th><th>Interface</th><th>Next hop</th>'
        '<th>InterfaceMetric</th><th>RouteMetric</th>'
        '</tr></thead>'
        f'<tbody>{"".join(rows)}</tbody>'
        '</table>'
    )


def _render_wlan_profiles(snapshots: List[Dict]) -> str:
    """Show WLAN profiles with their last-connected dates."""
    profiles: List[Dict] = []
    for snap in snapshots:
        if snap["kind"] != "Get-WlanProfile":
            continue
        profiles.extend(snap["records"])
    if not profiles:
        return ""
    rows = []
    for p in profiles[:30]:
        name = p.get("ProfileName") or p.get("Description") or ""
        desc = p.get("Description") or ""
        last = p.get("DateLastConnected") or ""
        # Flag risky profiles
        risk = ""
        if re.search(r"iphone|android|hotspot|mobile|personal",
                     name.lower()):
            risk = ' <span class="net-wlan-risk">personal hotspot</span>'
        rows.append(
            f'<tr>'
            f'<td>{_esc(name)}{risk}</td>'
            f'<td>{_esc(desc) if desc != name else ""}</td>'
            f'<td class="net-wlan-last">{_esc(last)}</td>'
            f'</tr>'
        )
    return (
        '<table class="net-wlan-tbl">'
        '<thead><tr><th>Profile</th><th>Description</th>'
        '<th>Last connected</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody>'
        '</table>'
    )


def _render_state_change_timeline(state: Dict) -> str:
    """Merged chronology of state-changes — WLAN, NetworkProfile, ZScaler."""
    items: List[Dict] = list(state.get("timeline") or [])
    if not items:
        return ""

    # Group by minute to compress noise
    rows = []
    last_min: Optional[str] = None
    for it in items[:120]:
        ts = it.get("ts")
        if ts is None:
            continue
        ts_str = (ts.isoformat(sep=" ", timespec="seconds")
                  if hasattr(ts, "isoformat") else str(ts))
        kind = it.get("kind", "")
        label = it.get("label", "")
        level = it.get("level", "INFO")
        kind_pill = (f'<span class="net-tl-kind net-tl-{kind}">'
                     f'{_esc(kind)}</span>')
        rows.append(
            f'<tr class="net-tl-row net-tl-lvl-{level.lower()}">'
            f'<td class="net-tl-ts">{_esc(ts_str)}</td>'
            f'<td>{kind_pill}</td>'
            f'<td>{_esc(label)}</td>'
            f'</tr>'
        )

    extra = ""
    if len(items) > 120:
        extra = (f'<div class="net-tl-extra">'
                 f'+ {len(items) - 120} more state-change events '
                 f'(see Forensic event timeline)</div>')

    return (
        '<table class="net-tl-tbl">'
        '<thead><tr><th>Time</th><th>Kind</th><th>What changed</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody>'
        '</table>'
        f'{extra}'
    )


def _render_wfp_summary(blocks: List[Dict]) -> str:
    """Group WFP blocks by (app, dst_addr, dst_port, profile) and show counts."""
    if not blocks:
        return ""
    groups: Dict[Tuple, int] = {}
    samples: Dict[Tuple, Dict] = {}
    for b in blocks:
        key = (
            b.get("app", "")[-60:],  # last 60 chars of app path
            b.get("dst_addr", ""),
            b.get("dst_port", ""),
            b.get("profile", ""),
            b.get("direction", ""),
        )
        groups[key] = groups.get(key, 0) + 1
        if key not in samples:
            samples[key] = b

    sorted_groups = sorted(groups.items(), key=lambda x: -x[1])[:30]
    rows = []
    total = sum(groups.values())
    try:
        from .product_config import traffic_ip_prefixes
        prod_prefixes = tuple(traffic_ip_prefixes() or ())
    except Exception:
        prod_prefixes = ()
    for key, cnt in sorted_groups:
        b = samples[key]
        app = b.get("app", "").rsplit("\\", 1)[-1]
        # Highlight product-configured traffic IP prefixes (if configured in product.yaml)
        dst = b.get("dst_addr", "")
        dst_class = "net-wfp-zscaler" if (prod_prefixes and dst.startswith(prod_prefixes)) else ""
        rows.append(
            f'<tr class="{dst_class}">'
            f'<td class="net-wfp-app">{_esc(app)}</td>'
            f'<td>{_esc(b.get("direction",""))}</td>'
            f'<td>{_esc(dst)}</td>'
            f'<td>{_esc(b.get("dst_port",""))}</td>'
            f'<td>{_esc(b.get("profile",""))}</td>'
            f'<td class="net-wfp-cnt">{cnt}</td>'
            f'</tr>'
        )
    return (
        f'<div class="net-wfp-summary-line">'
        f'{total:,} WFP block events across {len(groups):,} '
        f'distinct (app, destination, profile) groups.</div>'
        '<table class="net-wfp-tbl">'
        '<thead><tr><th>Application</th><th>Direction</th>'
        '<th>Destination</th><th>Port</th><th>Profile</th><th>Count</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody>'
        '</table>'
    )


_NET_STATE_CSS = """
<style>
.net-state-section{margin:24px 0;padding:0;border:1px solid #e2e8f0;
  border-radius:8px;background:#fafbfc;overflow:hidden}
.net-state-head{padding:14px 18px;background:#ffffff;border-bottom:1px solid #e2e8f0}
.net-state-head h2{margin:0;font-size:1.05rem;color:#0f172a}
.net-state-sub{font-size:0.78rem;color:#64748b;margin-top:4px}
.net-state-grid{padding:14px 18px;border-bottom:1px solid #e2e8f0;background:#fff}
.net-state-grid:last-child{border-bottom:none}
.net-state-grid h3{margin:0 0 10px;font-size:0.9rem;color:#334155;
  text-transform:uppercase;letter-spacing:0.04em}
.net-iface-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:12px}
.net-iface-card{background:#f8fafc;border:1px solid #e2e8f0;
  border-radius:6px;padding:10px 12px;font-size:0.78rem}
.net-iface-head{font-weight:600;color:#0f172a;margin-bottom:6px;font-size:0.86rem}
.net-iface-tbl{width:100%;border-collapse:collapse}
.net-iface-tbl th{text-align:left;color:#64748b;font-weight:500;
  padding:2px 6px 2px 0;width:75px;vertical-align:top}
.net-iface-tbl td{color:#0f172a;padding:2px 0;word-break:break-word}
.net-cat-pill{display:inline-block;padding:1px 8px;border-radius:10px;
  font-size:0.7rem;font-weight:600}
.net-cat-pill.cat-public{background:#fee2e2;color:#991b1b}
.net-cat-pill.cat-private{background:#dcfce7;color:#166534}
.net-cat-pill.cat-domain{background:#dbeafe;color:#1e40af}

.net-route-tbl, .net-wlan-tbl, .net-tl-tbl, .net-wfp-tbl{
  width:100%;border-collapse:collapse;font-size:0.78rem}
.net-route-tbl th, .net-wlan-tbl th, .net-tl-tbl th, .net-wfp-tbl th{
  text-align:left;padding:6px 8px;background:#f1f5f9;color:#334155;
  font-weight:600;border-bottom:1px solid #cbd5e1}
.net-route-tbl td, .net-wlan-tbl td, .net-tl-tbl td, .net-wfp-tbl td{
  padding:5px 8px;border-bottom:1px solid #f1f5f9;color:#0f172a}
.net-route-winner{display:inline-block;padding:0 6px;border-radius:8px;
  background:#dcfce7;color:#166534;font-size:0.65rem;margin-left:4px}
.net-wlan-risk{display:inline-block;padding:0 6px;border-radius:8px;
  background:#fee2e2;color:#991b1b;font-size:0.65rem;margin-left:4px}
.net-wlan-last{color:#64748b;font-size:0.74rem}

.net-tl-row td{vertical-align:top}
.net-tl-ts{color:#64748b;white-space:nowrap;font-family:ui-monospace,monospace;
  font-size:0.72rem}
.net-tl-kind{display:inline-block;padding:1px 8px;border-radius:8px;
  font-size:0.66rem;font-weight:600}
.net-tl-wlan{background:#dbeafe;color:#1e40af}
.net-tl-profile{background:#fef3c7;color:#92400e}
.net-tl-csc{background:#e0e7ff;color:#3730a3}
.net-tl-zsa{background:#dcfce7;color:#166534}
.net-tl-lvl-error td, .net-tl-lvl-critical td{background:#fef2f2}
.net-tl-lvl-warning td{background:#fffbeb}
.net-tl-extra{padding:8px;color:#64748b;font-size:0.74rem;text-align:center}

.net-wfp-summary-line{margin-bottom:8px;color:#64748b;font-size:0.76rem}
.net-wfp-app{font-family:ui-monospace,monospace;font-size:0.72rem;
  word-break:break-all;max-width:320px}
.net-wfp-cnt{font-weight:600;text-align:right}
.net-wfp-zscaler td{background:#fef2f2}
.net-wfp-zscaler .net-wfp-cnt{color:#991b1b}
</style>
"""
