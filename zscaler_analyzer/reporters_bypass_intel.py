"""
Traffic Routing Summary — bypass and ZIA tunnel intelligence.

Scans ZSATunnel log lines for:

  OBSERVED (runtime decisions per-connection)
  • getTunnelRequestTypeJson requestType:0          → direct bypass
  • getTunnelRequestTypeJson requestType:1/2        → ZIA tunnel
  • Bypassing proxy for url=                        → bypass fallback
  • Domain: X is Tunnel2.0                          → DNS-level tunnel
  • Matched with VPN gateway bypasses               → VPN GW bypass

  CONFIGURED (policy snapshot at ZCC startup)
  • Network hostname csv: <comma-list>              → startup bypass list
  • Resolved exclude hostname: X --> Y              → bypass host → IP
  • isTunnel2Domain: X : Exclude                   → explicit Tunnel2 exclusion

Cross-references configured policy against observed runtime decisions
to surface POLICY GAPS: hosts that are configured to bypass ZIA but
are being observed going through the ZIA tunnel anyway.

Called from reporters.generate_html_report(); result injected into the
report.html template as {{ bypass_intel_html | safe }}.
"""

from __future__ import annotations

import collections
import html
import re
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse


# ── Bypass reason code → human label ─────────────────────────────────────────
_BYPASS_REASON: Dict[int, str] = {
    0:  "No bypass / unknown",
    1:  "IP range exclusion",
    2:  "Hostname exclusion list",
    3:  "PAC DIRECT",
    4:  "Trusted network",
    5:  "Gateway / allowlist",
    6:  "VPN gateway IP",
    7:  "Loopback / private address",
    8:  "ZIA disabled (fail-open)",
    10: "No reachable ZEN",
}

# ── Source filter ─────────────────────────────────────────────────────────────
_TUNNEL_LOG_RE = re.compile(r"ZSATunnel|ZscalerTunnel", re.IGNORECASE)

# ── Timestamp extraction ──────────────────────────────────────────────────────
_TS_RE = re.compile(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})')

# ── OBSERVED: runtime routing-decision patterns ───────────────────────────────
#
# ZCC has two log formats depending on version / verbosity:
#
# FORMAT A (ZCC 4.8+, structured KV):
#   getTunnelRequestTypeJson Host: zoom.us requestType: 0 bypassReason: 2 smeIp: ""
#
# FORMAT B (ZCC 4.7, human-readable decision line):
#   getTunnelRequestTypeJson: Sending T2 response for Tcp host: outlook.office365.com ip: 52.96.226.146
#   getTunnelRequestTypeJson: Sending bypass response for Tcp host: zoom.us ip: 170.114.52.2
#
# Both formats must be handled.

# Format A — structured KV (requestType + optional bypassReason/smeIp)
_TUNNEL_REQ_RE = re.compile(
    r"getTunnelRequestTypeJson.*?Host:\s*(\S+).*?requestType:\s*(\d+)",
    re.IGNORECASE,
)
_BYPASS_REASON_RE  = re.compile(r"bypassReason:\s*(\d+)",   re.IGNORECASE)
# Match IP address characters only after smeIp: — don't anchor to EOL (more fields follow)
_SME_IP_RE         = re.compile(r'smeIp:\s*["\']?([0-9a-fA-F.:]+)["\']?', re.IGNORECASE)

# Format B — human-readable decision line
#   group(1): decision type (T1, T2, bypass)
#   group(2): hostname
#   group(3): IP (optional, not always present)
_TUNNEL_SEND_RE = re.compile(
    r"getTunnelRequestTypeJson:\s*Sending\s+(T1|T2|bypass)\s+response"
    r".*?(?:Tcp|Udp|for)\s+host:\s*(\S+)(?:.*?\bip:\s*(\S+))?",
    re.IGNORECASE,
)

# Bypassing proxy for url=https://...
_BYPASSING_PROXY_RE = re.compile(r"Bypassing proxy for url=(\S+)", re.IGNORECASE)

# Domain: api.zoom.us is Tunnel2.0 [SME: 165.225.x.x]
# Also matches: DNS: Domain: X is Tunnel2.0  (DNS prefix present in some ZCC versions)
_DOMAIN_TUNNEL_RE = re.compile(
    r"Domain:\s*(\S+)\s+is\s+Tunnel2\.0(?:.*?SME:\s*(\S+))?",
    re.IGNORECASE,
)

# Matched with VPN gateway bypasses. Sending bypass response X host: zoom.us ip: 1.2.3.4
_VPN_GW_BYPASS_RE = re.compile(
    r"Matched with VPN gateway bypass(?:es)?.*?host:\s*(\S+)\s+ip:\s*(\S+)",
    re.IGNORECASE,
)

# ── CONFIGURED: policy snapshot patterns ─────────────────────────────────────
# Network hostname csv: zoom.us,*.zoom.us,zoomgov.com,...
_NETWORK_CSV_RE = re.compile(r"Network hostname csv:\s*(.+)$", re.IGNORECASE)

# Resolved exclude hostname: zoom.us --> 170.114.52.2  (post-DNS-resolve, has IP)
_RESOLVED_EXCLUDE_RE = re.compile(
    r"Resolved exclude hostname:\s*(\S+)\s*-->\s*(\S+)",
    re.IGNORECASE,
)
# Resolving exclude hostname: zoom.us  (pre-resolve, no IP yet — logged first)
_RESOLVING_EXCLUDE_RE = re.compile(
    r"Resolving exclude hostname:\s*(\S+)",
    re.IGNORECASE,
)

# isTunnel2Domain: zoom.us : Exclude
_ISTUNNEL2_EXCL_RE = re.compile(
    r"isTunnel2Domain:\s*(\S+)\s*:\s*Exclude",
    re.IGNORECASE,
)


# ── Data model ────────────────────────────────────────────────────────────────

class _RoutingStats:
    """Accumulates per-host routing signals from ZSATunnel log lines."""

    _MAX_EVENTS = 2000          # global cap on raw event rows in HTML
    _PER_HOST_EVENT_CAP = 10    # per-host cap so one chatty host can't eat
                                # all of _MAX_EVENTS and starve quieter hosts.
                                # Quieter hosts (e.g. login.microsoftonline.com
                                # with only 2 decisions in the log) would
                                # otherwise be present in the hostname tally
                                # but absent from the forensic events table —
                                # clicking the host would show no rows.

    def __init__(self) -> None:
        # ── OBSERVED runtime decisions ────────────────────────────────────────
        # bypassed[host]  = {count, reasons: Counter}
        self.bypassed:   Dict[str, Dict] = {}
        # tunneled[host]  = {count, smes: Counter}  — TCP/UDP connection decisions ONLY
        self.tunneled:   Dict[str, Dict] = {}
        # dns_tunneled[host] = count — DNS resolution routed through T2
        # Normal/expected: ZCC routes DNS through T2 for Zscaler resolver.
        # NOT the same as traffic being SSL-inspected. Excluded from Policy Gaps.
        self.dns_tunneled: Dict[str, int] = {}
        # vpn_gw[host]    = {count, ips: Counter}
        self.vpn_gw:     Dict[str, Dict] = {}

        # ── CONFIGURED policy snapshot ────────────────────────────────────────
        # configured[host] = {count: appearances in csv, ips: Counter of resolved IPs}
        self.configured: Dict[str, Dict] = {}
        # t2_excludes[host] = count of isTunnel2Domain: X : Exclude lines
        self.t2_excludes: Dict[str, int] = {}

        # ── Raw forensic events (capped) ──────────────────────────────────────
        # Each entry: {ts, source, host, decision, reason, line}
        self.events: List[Dict] = []
        # Tracks how many events we've already stored per host so we can
        # enforce _PER_HOST_EVENT_CAP without rescanning self.events.
        self._events_per_host: Dict[str, int] = {}

    # ── ingest helpers ────────────────────────────────────────────────────────

    def _record(self, ts: str, source: str, host: str, decision: str,
                reason: str, line: str) -> None:
        # Two-tier cap: drop events once the per-host quota is hit, even if
        # we're under the global cap. This keeps slots available for hosts
        # we haven't seen yet, so every host that shows up in the routing
        # tally also has at least its first few events in the table.
        if self._events_per_host.get(host, 0) >= self._PER_HOST_EVENT_CAP:
            return
        if len(self.events) >= self._MAX_EVENTS:
            return
        src_short = source.split("/")[-1].split("\\")[-1]  # basename only
        self.events.append({
            "ts":       ts,
            "source":   src_short,
            "host":     host,
            "decision": decision,
            "reason":   reason,
            "line":     line[:200],
        })
        self._events_per_host[host] = self._events_per_host.get(host, 0) + 1

    def _add_bypassed(self, host: str, reason_label: str,
                      ts: str = "", source: str = "", line: str = "") -> None:
        if not host:
            return
        e = self.bypassed.setdefault(host, {"count": 0, "reasons": collections.Counter()})
        e["count"] += 1
        e["reasons"][reason_label] += 1
        self._record(ts, source, host, "Bypass", reason_label, line)

    def _add_tunneled(self, host: str, sme: str,
                      ts: str = "", source: str = "", line: str = "") -> None:
        if not host:
            return
        e = self.tunneled.setdefault(host, {"count": 0, "smes": collections.Counter()})
        e["count"] += 1
        if sme:
            e["smes"][sme] += 1
        reason = f"ZIA SME {sme}" if sme else "ZIA tunnel"
        self._record(ts, source, host, "Tunnel→ZIA", reason, line)

    def _add_dns_tunneled(self, host: str,
                          ts: str = "", source: str = "", line: str = "") -> None:
        """DNS resolution routed through T2. Normal ZCC behavior — NOT traffic inspection.
        Kept separate from tunneled so Policy Gaps doesn't false-positive on DNS queries."""
        if not host:
            return
        self.dns_tunneled[host] = self.dns_tunneled.get(host, 0) + 1
        self._record(ts, source, host, "DNS→T2", "DNS resolution via T2 (normal)", line)

    def _add_vpn_gw(self, host: str, ip: str,
                    ts: str = "", source: str = "", line: str = "") -> None:
        if not host:
            return
        e = self.vpn_gw.setdefault(host, {"count": 0, "ips": collections.Counter()})
        e["count"] += 1
        if ip:
            e["ips"][ip] += 1
        self._record(ts, source, host, "Bypass→VPN-GW", f"VPN GW {ip}", line)

    def _add_configured(self, host: str, resolved_ip: str = "") -> None:
        if not host or len(host) < 2:
            return
        e = self.configured.setdefault(host, {"count": 0, "ips": collections.Counter()})
        e["count"] += 1
        if resolved_ip:
            e["ips"][resolved_ip] += 1

    # ── line parser ───────────────────────────────────────────────────────────

    def ingest_line(self, line: str, source: str = "") -> None:
        ts_m = _TS_RE.search(line)
        ts   = ts_m.group(1) if ts_m else ""

        # ── OBSERVED: getTunnelRequestTypeJson Format A (structured KV) ─────────
        m = _TUNNEL_REQ_RE.search(line)
        if m:
            host     = _extract_hostname(m.group(1))
            req_type = int(m.group(2))
            if req_type == 0:
                reason_m     = _BYPASS_REASON_RE.search(line)
                reason_code  = int(reason_m.group(1)) if reason_m else 0
                reason_label = _BYPASS_REASON.get(reason_code, f"code {reason_code}")
                self._add_bypassed(host, reason_label, ts, source, line)
            elif req_type in (1, 2):
                sme_m = _SME_IP_RE.search(line)
                sme   = (sme_m.group(1) if sme_m else "").strip('"\'').strip()
                if sme in ("", '""', "''"):
                    sme = ""
                self._add_tunneled(host, sme, ts, source, line)
            return  # don't double-count via fallback patterns

        # ── OBSERVED: getTunnelRequestTypeJson Format B (human-readable) ──────
        # "Sending T2 response for Tcp host: X ip: Y"  (ZCC 4.7.x style)
        mb = _TUNNEL_SEND_RE.search(line)
        if mb:
            decision = mb.group(1).upper()   # T1, T2, BYPASS
            host     = _extract_hostname(mb.group(2))
            if decision == "BYPASS":
                self._add_bypassed(host, "Direct (getTunnelRequest)", ts, source, line)
            else:
                # T1 and T2 both mean ZIA-tunneled; SME not in this line
                self._add_tunneled(host, "", ts, source, line)
            return

        # ── OBSERVED: Bypassing proxy fallback ────────────────────────────────
        m2 = _BYPASSING_PROXY_RE.search(line)
        if m2:
            self._add_bypassed(_extract_hostname(m2.group(1)), "Bypassing proxy",
                               ts, source, line)
            return

        # ── OBSERVED: Domain is Tunnel2.0 (DNS decision) ─────────────────────
        # This is a DNS routing decision — ZCC resolves the hostname via the T2
        # tunnel. This is NORMAL behavior and does NOT mean the traffic is being
        # SSL-inspected by ZIA. Must NOT feed into tunneled/Policy Gaps.
        m3 = _DOMAIN_TUNNEL_RE.search(line)
        if m3:
            self._add_dns_tunneled(_extract_hostname(m3.group(1)), ts, source, line)
            return

        # ── OBSERVED: VPN gateway bypass ──────────────────────────────────────
        m4 = _VPN_GW_BYPASS_RE.search(line)
        if m4:
            host = _extract_hostname(m4.group(1))
            ip   = m4.group(2).strip()
            self._add_vpn_gw(host, ip, ts, source, line)
            return

        # ── CONFIGURED: startup bypass list (CSV) ────────────────────────────
        m5 = _NETWORK_CSV_RE.search(line)
        if m5:
            for tok in m5.group(1).split(","):
                tok = tok.strip().strip('"\'')
                if tok:
                    self._add_configured(tok)
            return

        # ── CONFIGURED: resolved exclude hostname (post-DNS, with IP) ───────────
        m6 = _RESOLVED_EXCLUDE_RE.search(line)
        if m6:
            host = _extract_hostname(m6.group(1))
            ip   = m6.group(2).strip()
            self._add_configured(host, resolved_ip=ip)
            return

        # ── CONFIGURED: resolving exclude hostname (pre-DNS, no IP yet) ──────
        # This is logged first for every configured bypass entry on startup.
        # "Resolved" supersedes this if it appears later for the same host.
        m6b = _RESOLVING_EXCLUDE_RE.search(line)
        if m6b:
            host = _extract_hostname(m6b.group(1))
            self._add_configured(host)  # no IP yet; Resolved line will add it
            return

        # ── CONFIGURED: explicit Tunnel2 domain exclusion ────────────────────
        m7 = _ISTUNNEL2_EXCL_RE.search(line)
        if m7:
            host = _extract_hostname(m7.group(1))
            if host:
                self.t2_excludes[host] = self.t2_excludes.get(host, 0) + 1

    # ── cross-reference ───────────────────────────────────────────────────────

    def find_policy_gaps(self) -> Dict[str, Dict]:
        """
        Return hosts that are configured to bypass ZIA but were observed
        going through the ZIA tunnel anyway.

        Matching rules:
          • Exact host match (case-insensitive)
          • Wildcard: *.example.com covers sub.example.com and example.com
        """
        policy_hosts = set(self.configured) | set(self.t2_excludes)
        gaps: Dict[str, Dict] = {}
        for tunneled_host, data in self.tunneled.items():
            if _matches_any(tunneled_host, policy_hosts):
                matched_policy = [
                    p for p in policy_hosts
                    if _host_matches_pattern(tunneled_host, p)
                ]
                gaps[tunneled_host] = {
                    "tunnel_count": data["count"],
                    "smes":         data["smes"],
                    "policy_entries": matched_policy,
                }
        return gaps


# ── Hostname utilities ────────────────────────────────────────────────────────

def _extract_hostname(raw: str) -> str:
    s = raw.strip().rstrip("/.,;\"'")
    if s.startswith(("http://", "https://")):
        try:
            return (urlparse(s).hostname or "").lower()
        except Exception:
            pass
    if ":" in s and not s.startswith("["):
        s = s.split(":", 1)[0]
    return s.lower()


def _host_matches_pattern(host: str, pattern: str) -> bool:
    h = host.lower()
    p = pattern.lower()
    if p == h:
        return True
    if p.startswith("*."):
        suffix = p[2:]
        return h == suffix or h.endswith("." + suffix)
    return False


def _matches_any(host: str, patterns: Set[str]) -> bool:
    return any(_host_matches_pattern(host, p) for p in patterns)


# ── Scan ─────────────────────────────────────────────────────────────────────

def _collect_routing(collector) -> _RoutingStats:
    stats = _RoutingStats()
    for source, line in (getattr(collector, "lines", None) or []):
        if _TUNNEL_LOG_RE.search(source):
            stats.ingest_line(line, source=source)
    return stats


# ── HTML rendering helpers ────────────────────────────────────────────────────

def _esc(s: str) -> str:
    return html.escape(str(s))


def _top_n(d: Dict, key: str, n: int = 30) -> List[Tuple]:
    return sorted(d.items(), key=lambda kv: -kv[1][key])[:n]


def _reason_pills(reasons: collections.Counter) -> str:
    pills = ""
    for label, _ in reasons.most_common(2):
        pills += f'<span class="rt-pill rt-pill-bypass">{_esc(label)}</span>'
    if len(reasons) > 2:
        pills += f'<span class="rt-pill rt-pill-more">+{len(reasons)-2}</span>'
    return pills or '<span class="rt-pill rt-pill-more">—</span>'


def _sme_pills(smes: collections.Counter) -> str:
    if not smes:
        return '<span class="rt-pill rt-pill-more">—</span>'
    pills = ""
    for ip, _ in smes.most_common(2):
        pills += f'<span class="rt-pill rt-pill-sme">{_esc(ip)}</span>'
    if len(smes) > 2:
        pills += f'<span class="rt-pill rt-pill-more">+{len(smes)-2}</span>'
    return pills


def _ip_pills(ips: collections.Counter) -> str:
    if not ips:
        return '<span class="rt-pill rt-pill-more">—</span>'
    pills = ""
    for ip, _ in ips.most_common(2):
        pills += f'<span class="rt-pill rt-pill-sme">{_esc(ip)}</span>'
    if len(ips) > 2:
        pills += f'<span class="rt-pill rt-pill-more">+{len(ips)-2}</span>'
    return pills


# ── Table builders ────────────────────────────────────────────────────────────

def _host_link(host: str) -> str:
    """Host cell that, on click, switches to the Events tab and filters to this host."""
    return (f'<td class="rt-host rt-host-link" '
            f'data-host="{_esc(host)}" '
            f'onclick="rtDrillHost(this.dataset.host)" '
            f'title="Click to see events for {_esc(host)}">'
            f'<code>{_esc(host)}</code>'
            f'<span class="rt-drill-hint">↗ events</span></td>')


def _bypass_table(bypassed: Dict) -> str:
    if not bypassed:
        return '<p class="rt-empty">No direct-bypass traffic observed in ZSATunnel logs.</p>'
    rows = ""
    for host, d in _top_n(bypassed, "count"):
        rows += (f'<tr>{_host_link(host)}'
                 f'<td class="rt-count">{d["count"]:,}</td>'
                 f'<td>{_reason_pills(d["reasons"])}</td></tr>')
    total = len(bypassed)
    shown = min(30, total)
    note  = f" (top {shown} of {total})" if total > 30 else f" ({total} host{'s' if total!=1 else ''})"
    return (f'<p class="rt-subtitle">Routed <strong>direct</strong> — '
            f'not inspected by ZIA{note}. Click a host to see its log events.</p>'
            f'<table class="rt-table"><thead><tr>'
            f'<th>Hostname</th><th>Decisions</th><th>Reason</th>'
            f'</tr></thead><tbody>{rows}</tbody></table>')


def _tunnel_table(tunneled: Dict) -> str:
    if not tunneled:
        return '<p class="rt-empty">No ZIA-tunneled traffic observed in ZSATunnel logs.</p>'
    rows = ""
    for host, d in _top_n(tunneled, "count"):
        rows += (f'<tr>{_host_link(host)}'
                 f'<td class="rt-count">{d["count"]:,}</td>'
                 f'<td>{_sme_pills(d["smes"])}</td></tr>')
    total = len(tunneled)
    shown = min(30, total)
    note  = f" (top {shown} of {total})" if total > 30 else f" ({total} host{'s' if total!=1 else ''})"
    return (f'<p class="rt-subtitle">TCP/UDP connections routed through <strong>ZIA SME</strong> '
            f'for SSL inspection{note}. '
            f'<em>DNS-only entries are excluded — DNS via T2 is normal ZCC behavior and does not mean traffic is inspected.</em> '
            f'Click a host to see its log events.</p>'
            f'<table class="rt-table"><thead><tr>'
            f'<th>Hostname</th><th>Decisions</th><th>ZIA SME</th>'
            f'</tr></thead><tbody>{rows}</tbody></table>')


def _configured_table(configured: Dict, t2_excludes: Dict) -> str:
    if not configured and not t2_excludes:
        return ('<p class="rt-empty">No startup bypass list found in ZSATunnel logs. '
                'ZCC may not have logged <code>Network hostname csv:</code> within the '
                'capture window.</p>')

    parts: List[str] = []

    if configured:
        # Sort: wildcards first (show breadth), then alphabetically
        items = sorted(configured.items(),
                       key=lambda kv: (not kv[0].startswith("*"), kv[0].lower()))
        rows = ""
        for host, d in items[:100]:
            ip_cell = _ip_pills(d["ips"]) if d["ips"] else '<span class="rt-pill rt-pill-more">—</span>'
            rows += (f'<tr><td class="rt-host"><code>{_esc(host)}</code></td>'
                     f'<td class="rt-count">{d["count"]}</td>'
                     f'<td>{ip_cell}</td></tr>')
        total = len(configured)
        shown = min(100, total)
        note  = f" (top {shown} of {total})" if total > 100 else f" ({total} entr{'ies' if total!=1 else 'y'})"
        parts.append(
            f'<p class="rt-subtitle">Hostname entries from <code>Network hostname csv:</code> '
            f'and <code>Resolved exclude hostname:</code> — the ZCC configured bypass list{note}.</p>'
            f'<table class="rt-table"><thead><tr>'
            f'<th>Configured Bypass Entry</th><th>Appearances</th><th>Resolved IP</th>'
            f'</tr></thead><tbody>{rows}</tbody></table>'
        )

    if t2_excludes:
        rows = ""
        for host, count in sorted(t2_excludes.items(), key=lambda kv: kv[0].lower()):
            rows += (f'<tr><td class="rt-host"><code>{_esc(host)}</code></td>'
                     f'<td class="rt-count">{count}</td></tr>')
        parts.append(
            f'<p class="rt-subtitle" style="margin-top:14px"><code>isTunnel2Domain: X : Exclude</code> — '
            f'domains explicitly excluded from Tunnel 2.0 processing ({len(t2_excludes)}).</p>'
            f'<table class="rt-table"><thead><tr>'
            f'<th>Tunnel2 Excluded Host</th><th>Log occurrences</th>'
            f'</tr></thead><tbody>{rows}</tbody></table>'
        )

    return "\n".join(parts)


def _events_table(events: List[Dict]) -> str:
    """Forensic evidence table: every routing decision with ts, source, host, decision, reason, raw line."""
    if not events:
        return '<p class="rt-empty">No per-connection routing events captured.</p>'

    # Separate bypasses and tunnels for display priority
    bypasses = [e for e in events if "Bypass" in e["decision"]]
    tunneled = [e for e in events if "Tunnel" in e["decision"]]
    remaining = len(events) - len(bypasses) - len(tunneled)

    rows = ""
    for ev in events:
        dec = ev["decision"]
        if "Bypass" in dec:
            dec_cls = "rt-dec-bypass"
        elif "Tunnel" in dec:
            dec_cls = "rt-dec-tunnel"
        else:
            dec_cls = "rt-dec-vpn"
        line_short = ev["line"]
        # Strip timestamp prefix from displayed log line to save space
        line_short = re.sub(r'^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+\([^)]+\)\[\S+\]\s+\w+\s+', '', line_short)
        rows += (f'<tr>'
                 f'<td class="rt-ev-ts"><code>{_esc(ev["ts"])}</code></td>'
                 f'<td class="rt-ev-src" title="{_esc(ev["source"])}"><code>{_esc(ev["source"][:40])}</code></td>'
                 f'<td class="rt-ev-host"><code>{_esc(ev["host"])}</code></td>'
                 f'<td><span class="rt-dec-pill {dec_cls}">{_esc(dec)}</span></td>'
                 f'<td class="rt-ev-reason">{_esc(ev["reason"])}</td>'
                 f'<td class="rt-ev-line" title="{_esc(ev["line"])}"><code>{_esc(line_short[:140])}</code></td>'
                 f'</tr>')

    total = len(events)
    note = f"{len(bypasses)} bypass, {len(tunneled)} tunnel" + (f", {remaining} other" if remaining else "")
    cap_note = f" (first {_RoutingStats._MAX_EVENTS} of more)" if total == _RoutingStats._MAX_EVENTS else f" ({total} total)"
    return (
        f'<p class="rt-subtitle">{note}{cap_note}. '
        f'Each row is one routing decision logged by ZCC in ZSATunnel.</p>'
        f'<div class="rt-ev-filter">'
        f'<input class="rt-ev-search" type="text" placeholder="Filter by host, time, source, decision…" '
        f'oninput="rtEvFilter(this)">'
        f'</div>'
        f'<div class="rt-ev-wrap">'
        f'<table class="rt-table rt-ev-table" id="rt-ev-tbl">'
        f'<thead><tr>'
        f'<th>Time</th><th>Source file</th><th>Host</th>'
        f'<th>Decision</th><th>Reason</th><th>Log line</th>'
        f'</tr></thead>'
        f'<tbody>{rows}</tbody>'
        f'</table></div>'
    )


def _vpn_gw_table(vpn_gw: Dict) -> str:
    if not vpn_gw:
        return ""
    rows = ""
    for host, d in _top_n(vpn_gw, "count", 20):
        rows += (f'<tr><td class="rt-host"><code>{_esc(host)}</code></td>'
                 f'<td class="rt-count">{d["count"]:,}</td>'
                 f'<td>{_ip_pills(d["ips"])}</td></tr>')
    return (f'<p class="rt-subtitle" style="margin-top:14px">'
            f'VPN gateway bypass matches — traffic allowed through without ZIA inspection '
            f'because the destination IP matched a configured VPN gateway range ({len(vpn_gw)} host{"s" if len(vpn_gw)!=1 else ""}).</p>'
            f'<table class="rt-table"><thead><tr>'
            f'<th>Host</th><th>Bypass Events</th><th>Destination IP</th>'
            f'</tr></thead><tbody>{rows}</tbody></table>')


# Hosts with known explanations for why tunneling despite a bypass-adjacent policy entry
# is expected or low-severity. Shown as an inline note in the Policy Gaps table.
_GAP_ANNOTATIONS: Dict[str, str] = {
    "gateway.zscalerthree.net": (
        "ZCC control-plane endpoint — polls <code>/get_loc</code> every ~30 s to select "
        "a ZIA gateway. The <code>isTunnel2Domain: Exclude</code> entry is a DNS exclusion "
        "only; TCP connections on port 443 are still routed through T2. "
        "This is a potential circular dependency (ZCC gateway-selection traffic traverses "
        "the gateway it is trying to select), but ZCC has resilience for brief ZIA "
        "degradation. Consider adding a direct bypass exception in the forwarding profile."
    ),
}


def _zia_action_badge(action: Optional[str]) -> str:
    """Render a coloured badge for a ZIA URL filtering action."""
    if action is None:
        return '<span class="rt-pill rt-pill-more">no rule matched</span>'
    colours = {
        "ALLOW":    ("rt-pill-bypass", "ALLOW"),
        "BLOCK":    ("rt-pill-sme",    "BLOCK"),
        "CAUTION":  ("rt-pill-more",   "CAUTION"),
        "BYPASS":   ("rt-pill-bypass", "BYPASS"),
        "INSPECT":  ("rt-pill-sme",    "INSPECT"),
    }
    cls, label = colours.get(action.upper(), ("rt-pill-more", _esc(action)))
    return f'<span class="rt-pill {cls}">{label}</span>'


def _zia_ssl_badge(inspected: Optional[bool]) -> str:
    if inspected is None:
        return '<span class="rt-pill rt-pill-more">unknown</span>'
    if inspected:
        return '<span class="rt-pill rt-pill-sme">SSL inspected</span>'
    return '<span class="rt-pill rt-pill-bypass">SSL exempt</span>'


def _gaps_table(gaps: Dict, zia_policy=None) -> str:
    if not gaps:
        return ""
    has_zia = zia_policy is not None
    rows = ""
    for host, d in sorted(gaps.items(), key=lambda kv: -kv[1]["tunnel_count"]):
        policy_str = ", ".join(f"<code>{_esc(p)}</code>" for p in d["policy_entries"][:3])
        annotation = _GAP_ANNOTATIONS.get(host, "")
        note_cell = (f'<td class="rt-gap-note">{annotation}</td>'
                     if annotation else '<td class="rt-gap-note">—</td>')
        zia_cell = ""
        if has_zia:
            summary = zia_policy.summary_for(host)
            cats    = ", ".join(summary["categories"][:3]) or "uncategorised"
            action_badge = _zia_action_badge(summary["zia_action"])
            ssl_badge    = _zia_ssl_badge(summary["ssl_inspected"])
            zpa_seg      = summary["zpa_segment"]
            zpa_part     = (f' <span class="rt-pill rt-pill-more" title="ZPA app segment">'
                            f'ZPA: {_esc(zpa_seg)}</span>') if zpa_seg else ""
            zia_cell = (f'<td class="rt-zia-cell">'
                        f'{action_badge} {ssl_badge}{zpa_part}'
                        f'<div class="rt-zia-cats">{_esc(cats)}</div>'
                        f'</td>')
        rows += (f'<tr>'
                 f'{_host_link(host)}'
                 f'<td class="rt-count">{d["tunnel_count"]:,}</td>'
                 f'<td>{_sme_pills(d["smes"])}</td>'
                 f'<td>{policy_str}</td>'
                 f'{zia_cell}'
                 f'{note_cell}'
                 f'</tr>')
    zia_header = '<th>ZIA Live Policy</th>' if has_zia else ''
    return (f'<p class="rt-subtitle">These hosts appear in the ZCC configured bypass list '
            f'but were observed being routed through the ZIA tunnel '
            f'(<code>requestType: 2</code>). The bypass policy is not taking effect — '
            f'check forwarding profile, policy deployment, or app/IP mismatch. '
            f'<strong>Click a host to see the raw log events.</strong>'
            + (' Live ZIA policy fetched via API.' if has_zia else
               ' Run with <code>--zia-enrich</code> to add live ZIA policy data.') +
            f'</p>'
            f'<table class="rt-table"><thead><tr>'
            f'<th>Host (tunneled despite bypass policy)</th><th>Tunnel decisions</th>'
            f'<th>ZIA SME</th><th>Matching policy entry</th>'
            f'{zia_header}'
            f'<th>Notes</th>'
            f'</tr></thead><tbody>{rows}</tbody></table>')


# ── CSS (injected once) ───────────────────────────────────────────────────────

_SECTION_CSS = """<style>
.rt-section{margin:16px 0}
.rt-tabs{display:flex;gap:4px;margin-bottom:0;flex-wrap:wrap}
.rt-tab-btn{padding:6px 14px;border:1px solid #334155;border-bottom:none;
  background:#1e293b;color:#94a3b8;cursor:pointer;border-radius:4px 4px 0 0;
  font-size:13px;font-weight:500;transition:color .15s}
.rt-tab-btn.active{background:#0f172a;color:#38bdf8;border-color:#38bdf8}
.rt-tab-btn.rt-tab-warn.active{color:#f97316;border-color:#f97316}
.rt-tab-panel{display:none}
.rt-tab-panel.active{display:block}
.rt-panel-inner{background:#0f172a;border:1px solid #334155;
  border-radius:0 4px 4px 4px;padding:14px 16px}
.rt-subtitle{color:#94a3b8;font-size:13px;margin-bottom:10px}
.rt-empty{color:#64748b;font-size:13px;font-style:italic}
.rt-table{width:100%;border-collapse:collapse;font-size:13px}
.rt-table th{text-align:left;padding:6px 10px;background:#1e293b;
  color:#64748b;font-weight:600;border-bottom:1px solid #334155}
.rt-table td{padding:5px 10px;border-bottom:1px solid #1e293b;color:#e2e8f0}
.rt-table tr:hover td{background:#1e293b}
.rt-host code{color:#7dd3fc}
.rt-host-link{cursor:pointer;position:relative}
.rt-host-link:hover code{text-decoration:underline;color:#38bdf8}
.rt-drill-hint{display:none;font-size:10px;color:#38bdf8;margin-left:6px;opacity:0.7}
.rt-host-link:hover .rt-drill-hint{display:inline}
.rt-count{font-variant-numeric:tabular-nums;color:#94a3b8;white-space:nowrap}
.rt-gap-note{font-size:12px;color:#94a3b8;max-width:340px;line-height:1.5}
.rt-zia-cell{font-size:12px;min-width:180px}
.rt-zia-cats{font-size:11px;color:#64748b;margin-top:3px}
.rt-pill{display:inline-block;padding:1px 7px;border-radius:10px;
  font-size:11px;margin:1px 2px;white-space:nowrap}
.rt-pill-bypass{background:#422006;color:#fb923c;border:1px solid #78350f}
.rt-pill-sme{background:#0c2340;color:#38bdf8;border:1px solid #1e3a5f}
.rt-pill-more{background:#1e293b;color:#64748b;border:1px solid #334155}
.rt-counter-row{display:flex;gap:16px;margin-bottom:12px;flex-wrap:wrap}
.rt-counter{background:#1e293b;border:1px solid #334155;border-radius:6px;padding:8px 16px}
.rt-counter-label{font-size:11px;color:#64748b;text-transform:uppercase;letter-spacing:.05em}
.rt-counter-value{font-size:22px;font-weight:700;color:#e2e8f0}
.rt-counter-sub{font-size:11px;color:#94a3b8}
.rt-counter.rt-warn{border-color:#f97316}
.rt-counter.rt-warn .rt-counter-value{color:#f97316}
/* ── Events table ── */
.rt-dec-pill{display:inline-block;padding:2px 8px;border-radius:10px;font-size:11px;font-weight:600;white-space:nowrap}
.rt-dec-bypass{background:#f9731620;color:#f97316;border:1px solid #f9731640}
.rt-dec-tunnel{background:#3b82f620;color:#60a5fa;border:1px solid #3b82f640}
.rt-dec-vpn{background:#a855f720;color:#c084fc;border:1px solid #a855f740}
.rt-ev-wrap{max-height:520px;overflow-y:auto;border:1px solid #334155;border-radius:4px}
.rt-ev-table{width:100%;border-collapse:collapse;font-size:12px}
.rt-ev-table thead{position:sticky;top:0;background:#1e293b;z-index:1}
.rt-ev-table th{padding:6px 8px;text-align:left;color:#94a3b8;font-weight:600;font-size:11px;border-bottom:1px solid #334155}
.rt-ev-table td{padding:4px 8px;border-bottom:1px solid #1e293b;vertical-align:top}
.rt-ev-table tr:hover td{background:#1e293b}
.rt-ev-ts{white-space:nowrap;color:#94a3b8;font-size:11px}
.rt-ev-src{color:#64748b;font-size:11px;max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.rt-ev-host{color:#e2e8f0;max-width:200px;word-break:break-all}
.rt-ev-reason{color:#94a3b8;font-size:11px;max-width:150px}
.rt-ev-line{color:#64748b;font-size:10.5px;max-width:320px;word-break:break-all}
.rt-ev-filter{margin:8px 0}
.rt-ev-search{width:100%;padding:6px 10px;background:#1e293b;border:1px solid #334155;border-radius:4px;color:#e2e8f0;font-size:13px}
.rt-ev-search:focus{outline:none;border-color:#3b82f6}
</style>"""


# ── Section assembler ─────────────────────────────────────────────────────────

def _zia_policy_tab(zia_policy) -> str:
    """Render the full ZIA Policy tab content from a fetched ZIAPolicy object."""
    parts = []

    # URL filtering rules
    if zia_policy.url_rules:
        rows = ""
        for rule in zia_policy.url_rules:
            state  = rule.get("state", "")
            action = rule.get("action", "")
            name   = _esc(rule.get("name", ""))
            cats   = ", ".join(rule.get("urlCategories", [])[:5]) or "—"
            rows += (f'<tr>'
                     f'<td>{name}</td>'
                     f'<td>{_zia_action_badge(action)}</td>'
                     f'<td><code>{_esc(state)}</code></td>'
                     f'<td style="font-size:11px;color:#94a3b8">{_esc(cats)}</td>'
                     f'</tr>')
        parts.append(
            f'<h4 style="color:#e2e8f0;margin:12px 0 6px">URL Filtering Rules '
            f'({len(zia_policy.url_rules)})</h4>'
            f'<table class="rt-table"><thead><tr>'
            f'<th>Rule name</th><th>Action</th><th>State</th><th>Categories</th>'
            f'</tr></thead><tbody>{rows}</tbody></table>'
        )

    # SSL inspection exemptions
    if zia_policy.ssl_exemptions:
        rows = ""
        for entry in zia_policy.ssl_exemptions:
            val = entry if isinstance(entry, str) else entry.get("val", str(entry))
            rows += f'<tr><td><code>{_esc(val)}</code></td></tr>'
        parts.append(
            f'<h4 style="color:#e2e8f0;margin:16px 0 6px">SSL Inspection Exemptions '
            f'({len(zia_policy.ssl_exemptions)})</h4>'
            f'<table class="rt-table"><thead><tr><th>Exempted URL / pattern</th>'
            f'</tr></thead><tbody>{rows}</tbody></table>'
        )

    # ZPA app segments
    if zia_policy.zpa_segments:
        rows = ""
        for seg in zia_policy.zpa_segments:
            name    = _esc(seg.get("name", ""))
            domains = ", ".join(seg.get("domainNames", [])[:5]) or "—"
            enabled = "✓" if seg.get("enabled", True) else "—"
            rows += (f'<tr><td>{name}</td>'
                     f'<td style="font-size:11px">{_esc(domains)}</td>'
                     f'<td style="text-align:center">{enabled}</td></tr>')
        parts.append(
            f'<h4 style="color:#e2e8f0;margin:16px 0 6px">ZPA App Segments '
            f'({len(zia_policy.zpa_segments)})</h4>'
            f'<table class="rt-table"><thead><tr>'
            f'<th>Segment name</th><th>Domains</th><th>Enabled</th>'
            f'</tr></thead><tbody>{rows}</tbody></table>'
        )

    if not parts:
        return '<p class="rt-subtitle">No ZIA/ZPA policy data available.</p>'

    return ('<p class="rt-subtitle">Live policy fetched from ZIA/ZPA API at report '
            'generation time. URL rule categories and SSL exemptions reflect the '
            'current state of your ZIA tenant.</p>' + "".join(parts))


def _zpa_health_tab(zpa_health) -> str:
    """Render ZPA connector health — degraded connectors + access policy summary."""
    parts = []

    # ── Degraded connectors ────────────────────────────────────────────────────
    degraded = zpa_health.degraded_connectors()
    if degraded:
        rows = ""
        for c in degraded:
            name   = _esc(c.get("name", ""))
            status = c.get("controlChannelStatus", "UNKNOWN")
            group  = _esc(c.get("appConnectorGroup", {}).get("name", "—")
                          if isinstance(c.get("appConnectorGroup"), dict)
                          else "—")
            last   = c.get("lastUpgradeTime") or c.get("modifiedTime") or "—"
            rows += (f'<tr class="rt-warn-row">'
                     f'<td>{name}</td>'
                     f'<td><span class="rt-pill rt-pill-sme">{_esc(status)}</span></td>'
                     f'<td>{group}</td>'
                     f'<td style="font-size:11px;color:#94a3b8">{_esc(str(last))}</td>'
                     f'</tr>')
        parts.append(
            f'<h4 style="color:#f87171;margin:0 0 6px">⚠ Degraded Connectors '
            f'({len(degraded)})</h4>'
            f'<table class="rt-table"><thead><tr>'
            f'<th>Connector</th><th>Status</th><th>Group</th><th>Last seen</th>'
            f'</tr></thead><tbody>{rows}</tbody></table>'
        )
    else:
        parts.append(
            '<p style="color:#4ade80;margin:0 0 12px">✓ All connectors CONNECTED</p>'
        )

    # ── All connectors summary ─────────────────────────────────────────────────
    rows = ""
    for c in sorted(zpa_health.connectors,
                    key=lambda x: x.get("controlChannelStatus", "") != "CONNECTED"):
        name   = _esc(c.get("name", ""))
        status = c.get("controlChannelStatus", "UNKNOWN")
        cls    = "rt-pill-bypass" if status == "CONNECTED" else "rt-pill-sme"
        group  = _esc(c.get("appConnectorGroup", {}).get("name", "—")
                      if isinstance(c.get("appConnectorGroup"), dict) else "—")
        rows += (f'<tr>'
                 f'<td>{name}</td>'
                 f'<td><span class="rt-pill {cls}">{_esc(status)}</span></td>'
                 f'<td>{group}</td>'
                 f'</tr>')
    parts.append(
        f'<h4 style="color:#e2e8f0;margin:16px 0 6px">All Connectors '
        f'({len(zpa_health.connectors)})</h4>'
        f'<table class="rt-table"><thead><tr>'
        f'<th>Connector</th><th>Status</th><th>Group</th>'
        f'</tr></thead><tbody>{rows}</tbody></table>'
    )

    # ── Access policy rules ────────────────────────────────────────────────────
    if zpa_health.access_rules:
        rows = ""
        for rule in zpa_health.access_rules[:50]:
            name   = _esc(rule.get("name", ""))
            action = _esc(rule.get("action", ""))
            order  = rule.get("priority", rule.get("order", "—"))
            state  = rule.get("state", "ENABLED")
            cls    = "rt-pill-bypass" if action == "ALLOW" else "rt-pill-sme"
            rows += (f'<tr>'
                     f'<td>{order}</td>'
                     f'<td>{name}</td>'
                     f'<td><span class="rt-pill {cls}">{action}</span></td>'
                     f'<td><code style="font-size:11px">{_esc(state)}</code></td>'
                     f'</tr>')
        parts.append(
            f'<h4 style="color:#e2e8f0;margin:16px 0 6px">Access Policy Rules '
            f'({len(zpa_health.access_rules)} shown, first 50)</h4>'
            f'<table class="rt-table"><thead><tr>'
            f'<th>#</th><th>Rule name</th><th>Action</th><th>State</th>'
            f'</tr></thead><tbody>{rows}</tbody></table>'
        )

    return '<p class="rt-subtitle">Live ZPA connector health and access policy ' \
           'fetched at report generation time.</p>' + "".join(parts)


def _zdx_alerts_tab(zdx_correlation) -> str:
    """Render ZDX alert correlation — overlapping alerts + degraded app scores."""
    import datetime as _dt
    parts = []

    def _ts(t: Any) -> str:
        if not t:
            return "—"
        try:
            return _dt.datetime.utcfromtimestamp(int(t)).strftime("%Y-%m-%d %H:%M UTC")
        except Exception:
            return str(t)

    overlap = zdx_correlation.overlapping_alerts()
    if overlap:
        rows = ""
        for a in overlap:
            sev     = _esc(str(a.get("severity", "—")))
            atype   = _esc(str(a.get("alertType", a.get("type", "—"))))
            app     = _esc(str(a.get("appName",   a.get("app", {}).get("name", "—"))
                               if isinstance(a.get("app"), dict)
                               else a.get("appName", "—")))
            start   = _ts(a.get("startTime"))
            end     = _ts(a.get("endTime"))
            sev_cls = ("rt-pill-sme" if str(a.get("severity", "")).upper()
                       in ("CRITICAL", "HIGH") else "rt-pill-more")
            rows += (f'<tr>'
                     f'<td><span class="rt-pill {sev_cls}">{sev}</span></td>'
                     f'<td>{atype}</td>'
                     f'<td>{app}</td>'
                     f'<td style="font-size:11px">{start}</td>'
                     f'<td style="font-size:11px">{end}</td>'
                     f'</tr>')
        parts.append(
            f'<h4 style="color:#f87171;margin:0 0 6px">⚠ ZDX Alerts Overlapping '
            f'Analysis Window ({len(overlap)})</h4>'
            f'<p class="rt-subtitle">These alerts were active during the Sift '
            f'analysis window — they may correlate with detected findings above.</p>'
            f'<table class="rt-table"><thead><tr>'
            f'<th>Severity</th><th>Type</th><th>App</th>'
            f'<th>Started</th><th>Ended</th>'
            f'</tr></thead><tbody>{rows}</tbody></table>'
        )
    else:
        parts.append(
            '<p style="color:#4ade80;margin:0 0 12px">'
            '✓ No ZDX alerts during analysis window</p>'
        )

    # ── Degraded app scores ────────────────────────────────────────────────────
    degraded_apps = zdx_correlation.degraded_apps(threshold=60.0)
    if degraded_apps:
        rows = ""
        for app in degraded_apps:
            name  = _esc(str(app.get("name", app.get("appName", "—"))))
            score = app.get("score", "—")
            score_cls = "rt-pill-sme" if isinstance(score, (int, float)) and score < 40 \
                        else "rt-pill-more"
            rows += (f'<tr>'
                     f'<td>{name}</td>'
                     f'<td><span class="rt-pill {score_cls}">{score}</span> / 100</td>'
                     f'</tr>')
        parts.append(
            f'<h4 style="color:#e2e8f0;margin:16px 0 6px">Degraded App Scores '
            f'(below 60/100) ({len(degraded_apps)})</h4>'
            f'<table class="rt-table"><thead><tr>'
            f'<th>App</th><th>ZDX Score</th>'
            f'</tr></thead><tbody>{rows}</tbody></table>'
        )

    win_start = _ts(zdx_correlation.window_start)
    win_end   = _ts(zdx_correlation.window_end)
    return (f'<p class="rt-subtitle">ZDX data for window {win_start} → {win_end}. '
            f'Alerts and app scores fetched live from ZDX API.</p>') + "".join(parts)


def _build_section_html(routing: _RoutingStats, zia_policy=None) -> str:
    total_bypass  = sum(d["count"] for d in routing.bypassed.values())
    total_tunnel  = sum(d["count"] for d in routing.tunneled.values())
    total_cfg     = len(routing.configured) + len(routing.t2_excludes)
    gaps          = routing.find_policy_gaps()

    # Nothing to show
    if total_bypass == 0 and total_tunnel == 0 and total_cfg == 0:
        return ""

    # ── Tab definitions ───────────────────────────────────────────────────────
    tabs    = []
    panels  = []

    def _add_tab(tab_id: str, label: str, content: str,
                 warn: bool = False, default: bool = False) -> None:
        active_cls  = " active" if default else ""
        warn_cls    = " rt-tab-warn" if warn else ""
        tabs.append(
            f'<button class="rt-tab-btn{warn_cls}{active_cls}" '
            f'data-tab="{_esc(tab_id)}" '
            f'onclick="rtTab(this,this.dataset.tab)">{_esc(label)}</button>'
        )
        panels.append(
            f'<div id="{_esc(tab_id)}" class="rt-tab-panel{active_cls}">'
            f'<div class="rt-panel-inner">{content}</div></div>'
        )

    _add_tab("rt-bypass",
             f"↗ Bypass — Direct ({len(routing.bypassed)} hosts, {total_bypass:,})",
             _bypass_table(routing.bypassed),
             default=True)

    _add_tab("rt-tunnel",
             f"🔵 ZIA-Inspected — TCP/UDP ({len(routing.tunneled)} hosts, {total_tunnel:,})",
             _tunnel_table(routing.tunneled))

    configured_content = _configured_table(routing.configured, routing.t2_excludes)
    if routing.vpn_gw:
        configured_content += _vpn_gw_table(routing.vpn_gw)
    _add_tab("rt-policy",
             f"📋 Configured Policy ({total_cfg} entries)",
             configured_content)

    if gaps:
        _add_tab("rt-gaps",
                 f"⚠ Policy Gaps ({len(gaps)} hosts tunneled despite bypass policy)",
                 _gaps_table(gaps, zia_policy=zia_policy),
                 warn=True)

    if zia_policy is not None:
        url_count = len(zia_policy.url_rules)
        zpa_count = len(zia_policy.zpa_segments)
        _add_tab("rt-zia-policy",
                 f"🔗 ZIA Policy ({url_count} URL rules, {zpa_count} ZPA segments)",
                 _zia_policy_tab(zia_policy))

    if zia_policy is not None and zia_policy.zpa_health is not None:
        zpa_health = zia_policy.zpa_health
        degraded   = zpa_health.degraded_connectors()
        warn       = len(degraded) > 0
        _add_tab("rt-zpa-health",
                 f"{'⚠' if warn else '✓'} ZPA Connectors "
                 f"({len(zpa_health.connectors)} total"
                 f"{f', {len(degraded)} degraded' if degraded else ', all healthy'})",
                 _zpa_health_tab(zpa_health),
                 warn=warn)

    if zia_policy is not None and zia_policy.zdx_correlation is not None:
        zdx     = zia_policy.zdx_correlation
        overlap = zdx.overlapping_alerts()
        warn    = len(overlap) > 0
        _add_tab("rt-zdx-alerts",
                 f"{'🔴' if warn else '🟢'} ZDX Alerts "
                 f"({len(overlap)} in window)",
                 _zdx_alerts_tab(zdx),
                 warn=warn)

    _add_tab("rt-events",
             f"📋 Events ({len(routing.events):,} rows)",
             _events_table(routing.events))

    # ── Counter strip ─────────────────────────────────────────────────────────
    counters = (
        f'<div class="rt-counter-row">'
        f'<div class="rt-counter"><div class="rt-counter-label">Direct bypass</div>'
        f'<div class="rt-counter-value">{len(routing.bypassed):,}</div>'
        f'<div class="rt-counter-sub">{total_bypass:,} decisions</div></div>'

        f'<div class="rt-counter"><div class="rt-counter-label">ZIA-inspected</div>'
        f'<div class="rt-counter-value">{len(routing.tunneled):,}</div>'
        f'<div class="rt-counter-sub">{total_tunnel:,} TCP/UDP decisions</div></div>'

        f'<div class="rt-counter"><div class="rt-counter-label">DNS via T2</div>'
        f'<div class="rt-counter-value">{len(routing.dns_tunneled):,}</div>'
        f'<div class="rt-counter-sub">DNS only — not inspected</div></div>'

        f'<div class="rt-counter"><div class="rt-counter-label">Bypass policy entries</div>'
        f'<div class="rt-counter-value">{total_cfg:,}</div>'
        f'<div class="rt-counter-sub">configured at startup</div></div>'
    )
    if gaps:
        counters += (
            f'<div class="rt-counter rt-warn">'
            f'<div class="rt-counter-label">Policy gaps</div>'
            f'<div class="rt-counter-value">{len(gaps):,}</div>'
            f'<div class="rt-counter-sub">bypassed but tunneled</div></div>'
        )
    if zia_policy is not None and zia_policy.zpa_health is not None:
        degraded = zia_policy.zpa_health.degraded_connectors()
        total    = len(zia_policy.zpa_health.connectors)
        cls      = " rt-warn" if degraded else ""
        counters += (
            f'<div class="rt-counter{cls}">'
            f'<div class="rt-counter-label">ZPA connectors</div>'
            f'<div class="rt-counter-value">{total:,}</div>'
            f'<div class="rt-counter-sub">'
            f'{"⚠ " + str(len(degraded)) + " degraded" if degraded else "✓ all healthy"}'
            f'</div></div>'
        )
    if zia_policy is not None and zia_policy.zdx_correlation is not None:
        overlap = zia_policy.zdx_correlation.overlapping_alerts()
        cls     = " rt-warn" if overlap else ""
        counters += (
            f'<div class="rt-counter{cls}">'
            f'<div class="rt-counter-label">ZDX alerts</div>'
            f'<div class="rt-counter-value">{len(overlap):,}</div>'
            f'<div class="rt-counter-sub">in analysis window</div></div>'
        )
    counters += "</div>"

    return (
        f'{_SECTION_CSS}'
        f'<div class="section rt-section" id="traffic-routing-section">'
        f'<h2>🔀 Traffic Routing Summary</h2>'
        f'<p class="section-sub">Per-connection ZIA routing decisions vs. configured bypass '
        f'policy from ZSATunnel logs.</p>'
        f'{counters}'
        f'<div class="rt-tabs">{"".join(tabs)}</div>'
        f'{"".join(panels)}'
        f'</div>'
        f'<script>'
        f'function rtTab(btn,panelId){{'
        f'document.querySelectorAll(".rt-tab-btn").forEach(function(b){{b.classList.remove("active");}});'
        f'document.querySelectorAll(".rt-tab-panel").forEach(function(p){{p.classList.remove("active");}});'
        f'btn.classList.add("active");'
        f'var p=document.getElementById(panelId);if(p)p.classList.add("active");'
        f'}}'
        f'function rtEvFilter(inp){{'
        f'var q=inp.value.toLowerCase();'
        f'var rows=document.querySelectorAll("#rt-ev-tbl tbody tr");'
        f'rows.forEach(function(r){{r.style.display=(!q||r.textContent.toLowerCase().includes(q))?"":"none";}});'
        f'}}'
        f'function rtDrillHost(host){{'
        f'var evBtn=document.querySelector(".rt-tab-btn[data-tab=\'rt-events\']");'
        f'if(evBtn){{evBtn.click();}}'
        f'var inp=document.querySelector(".rt-ev-search");'
        f'if(inp){{inp.value=host;rtEvFilter(inp);}}'
        f'var sec=document.getElementById("traffic-routing-section");'
        f'if(sec){{sec.scrollIntoView({{behavior:"smooth",block:"start"}})}}'
        f'}}'
        f'</script>'
    )


# ── Public API ────────────────────────────────────────────────────────────────

def build_traffic_routing_html(collector, zia_policy=None) -> str:
    """
    Build the Traffic Routing Summary HTML section.

    Scans collector.lines for ZSATunnel sources, collecting both observed
    runtime routing decisions and configured policy signals, then renders
    a self-contained HTML block ready for report template injection.

    When zia_policy (a ZIAPolicy instance from zia_client.py) is provided,
    the Policy Gaps table gains a live 'ZIA Policy' column and a new
    'ZIA Policy' tab is added showing the full fetched ruleset.

    Returns "" when no routing data found (safe to inject unconditionally).
    """
    try:
        routing = _collect_routing(collector)
        return _build_section_html(routing, zia_policy=zia_policy)
    except Exception as _e:
        import sys as _sys, traceback as _tb
        print(f"WARNING: bypass intel section failed: {_e}", file=_sys.stderr)
        _tb.print_exc(file=_sys.stderr)
        return ""


# Backward-compatibility shim
def _build_bypass_intelligence_html(enterprise_config=None, bypass_sequences=None) -> str:
    return ""
