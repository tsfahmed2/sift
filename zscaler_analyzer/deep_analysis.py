"""
Deep network trace analysis engine — CapLoader-style flow reconstruction,
protocol analysis, and anomaly detection.

Provides:
  - TCP/UDP flow reconstruction with state tracking
  - DNS analysis (failed lookups, slow resolution, NXDOMAIN patterns)
  - TLS/SSL inspection (cipher suites, certificate issues, handshake failures)
  - HTTP/HTTPS parameter extraction with IN-PROCESS decoding
  - WiFi/WLAN behavioral analysis (roaming, signal trending, session stability)
  - VPN tunnel health analysis (keepalive gaps, MTU issues, fragmentation)
  - Anomaly detection (retransmissions, resets, zero-window, dup-ACKs)
  - Product-specific traffic pattern recognition (from product.yaml)

Parameter decoding: tokens found in trace events (Base64 / hex / JWT / X.509 /
URL-encoded / gzip / zlib) are decoded LOCALLY via trace_decoders.py and the
decoded values are embedded directly in the report. No external service
(CyberChef or otherwise) is involved — works offline, on any OS.
"""
from __future__ import annotations

import re
import os
import struct
import base64
import urllib.parse
import datetime
import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple, Set, Any
from collections import Counter, defaultdict

from .trace_parsers import (
    TraceAnalysis, TraceEvent, TraceEventLevel,
    SignalSample, TraceSession,
)


# ──────────────────────────────────────────────────────────────────────────────
#  IN-PROCESS PARAMETER DECODING (was CyberChef integration — now local)
#
#  The old implementation generated CyberChef URLs that the user had to click
#  to see decoded values. That broke in practice: URLs were long, sometimes
#  malformed by CyberChef's recipe parser, and the site requires internet
#  access. The replacement calls decoders in trace_decoders.py directly and
#  embeds the decoded values in the report — works offline, on any OS.
# ──────────────────────────────────────────────────────────────────────────────

from .trace_decoders import (
    DecodeResult, auto_decode as _auto_decode,
    scan_for_decodables as _scan_for_decodables,
)


@dataclass
class DecodableParameter:
    """A token found in trace data with its locally-computed decode."""
    context: str                # where it was found (e.g. "DNS query", "TLS SNI", "HTTP header")
    name: str                   # parameter name or label
    raw_value: str              # the raw token
    encoding_type: str          # "Base64" | "Hex" | "URL-encoded" | "JWT" | "X.509" | "gzip" | "zlib"
    decoded_value: str = ""     # full decoded value (JSON for structured, text for simple)
    decode_note: str = ""       # human-friendly note about how to read decoded_value
    fields: Dict[str, object] = field(default_factory=dict)  # structured fields (JWT, X.509)

    # Backward-compat aliases for older template code:
    @property
    def decoded_preview(self) -> str:
        """First 80 chars of decoded_value (legacy alias)."""
        return (self.decoded_value or "")[:80]

    @property
    def cyberchef_link(self) -> str:
        """Empty string — CyberChef is no longer used. Kept for template back-compat."""
        return ""


def detect_decodable_parameters(text: str, context: str = "") -> List[DecodableParameter]:
    """Scan text for decodable tokens and decode them in-process.

    Returns only successfully-decoded results — noise tokens are dropped.
    """
    out: List[DecodableParameter] = []
    for raw_token, result in _scan_for_decodables(text, context=context):
        out.append(DecodableParameter(
            context=context,
            name=raw_token[:30] + ("..." if len(raw_token) > 30 else ""),
            raw_value=raw_token,
            encoding_type=result.encoding,
            decoded_value=result.decoded,
            decode_note=result.note,
            fields=result.fields,
        ))
    return out


# ──────────────────────────────────────────────────────────────────────────────
#  TCP/UDP FLOW RECONSTRUCTION
# ──────────────────────────────────────────────────────────────────────────────

class TCPState(Enum):
    SYN_SENT = "SYN_SENT"
    SYN_RECEIVED = "SYN_RECEIVED"
    ESTABLISHED = "ESTABLISHED"
    FIN_WAIT = "FIN_WAIT"
    CLOSE_WAIT = "CLOSE_WAIT"
    CLOSED = "CLOSED"
    RESET = "RESET"
    TIMEOUT = "TIMEOUT"


@dataclass
class NetworkFlow:
    """A reconstructed network flow (TCP or UDP session)."""
    flow_id: str                # hash-based unique ID
    protocol: str               # "TCP" or "UDP"
    src_ip: str = ""
    src_port: int = 0
    dst_ip: str = ""
    dst_port: int = 0
    start_time: float = 0.0    # relative seconds
    end_time: float = 0.0
    state: str = "UNKNOWN"
    bytes_sent: int = 0
    bytes_recv: int = 0
    packets_sent: int = 0
    packets_recv: int = 0
    retransmissions: int = 0
    dup_acks: int = 0
    zero_windows: int = 0
    rst_count: int = 0
    # TLS info
    tls_sni: str = ""
    tls_version: str = ""
    tls_cipher: str = ""
    # DNS info (for UDP 53)
    dns_query: str = ""
    dns_rcode: str = ""
    dns_response_time_ms: float = 0
    # Application-layer
    service_name: str = ""      # detected service/application
    # Protocol classification flags
    is_doh: bool = False        # DNS-over-HTTPS (port 443 to known DoH resolver)
    is_dot: bool = False        # DNS-over-TLS (port 853)
    is_zombie: bool = False     # established but no traffic for >5 min
    # Anomalies
    anomalies: List[str] = field(default_factory=list)

    @property
    def duration_sec(self) -> float:
        return self.end_time - self.start_time

    @property
    def is_product_traffic(self) -> bool:
        """Check if this flow is to the product's infrastructure (from product.yaml)."""
        try:
            from .product_config import traffic_ip_prefixes, traffic_sni_patterns
            ip_prefixes = traffic_ip_prefixes()
            sni_pats = traffic_sni_patterns()
        except (ImportError, Exception):
            ip_prefixes = []
            sni_pats = []
        return any(p in self.dst_ip for p in ip_prefixes) or \
               any(s in (self.tls_sni or "") for s in sni_pats)

    @property
    def is_zscaler(self) -> bool:
        """Backward-compatible alias for is_product_traffic."""
        return self.is_product_traffic

    @property
    def total_bytes(self) -> int:
        return self.bytes_sent + self.bytes_recv


@dataclass
class FlowAnalysis:
    """Summary of all reconstructed flows."""
    flows: List[NetworkFlow] = field(default_factory=list)
    total_flows: int = 0
    tcp_flows: int = 0
    udp_flows: int = 0
    total_bytes: int = 0
    # Aggregated anomaly stats
    total_retransmissions: int = 0
    total_resets: int = 0
    total_dup_acks: int = 0
    total_zero_windows: int = 0
    # Product-specific traffic
    zscaler_flows: int = 0      # kept for backward compat
    zscaler_bytes: int = 0      # kept for backward compat
    product_flows: int = 0
    product_bytes: int = 0
    # Top talkers
    top_dst_ips: List[Tuple[str, int]] = field(default_factory=list)
    top_services: List[Tuple[str, int]] = field(default_factory=list)
    top_dns_domains: List[Tuple[str, int]] = field(default_factory=list)
    # Failed connections
    failed_connections: List[NetworkFlow] = field(default_factory=list)
    slow_dns_queries: List[NetworkFlow] = field(default_factory=list)


# ──────────────────────────────────────────────────────────────────────────────
#  WIFI / WLAN BEHAVIORAL ANALYSIS
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class WifiAnalysis:
    """Comprehensive WiFi behavioral analysis from trace data."""
    # Signal quality analysis
    signal_min: int = -1
    signal_max: int = -1
    signal_avg: int = -1
    signal_samples: List[SignalSample] = field(default_factory=list)
    signal_drops: List[Tuple[float, int, int]] = field(default_factory=list)  # (time, from%, to%)
    signal_trend: str = "stable"  # "stable", "degrading", "improving", "volatile"

    # Connection stability
    total_sessions: int = 0
    failed_sessions: int = 0
    avg_session_duration_sec: float = 0
    shortest_session_sec: float = 0
    longest_session_sec: float = 0

    # Roaming
    roaming_events: int = 0
    unique_bssids: int = 0
    bssid_transitions: List[Tuple[float, str, str]] = field(default_factory=list)

    # Security
    reauth_count: int = 0
    handshake_failures: int = 0
    security_renegotiations: List[float] = field(default_factory=list)

    # Driver behavior
    driver_crashes: int = 0
    scan_frequency_per_min: float = 0
    power_state_transitions: int = 0

    # Storm metrics (per-minute peaks across the trace)
    eap_restart_total: int = 0           # EapHost event 4001 (auth restart) total
    eap_restart_peak_per_min: int = 0    # max count of event 4001 in any one-minute window
    eap_restart_peak_minute: str = ""    # ISO timestamp of the peak minute (UTC if available)
    roam_decision_total: int = 0         # WLAN-AutoConfig event 20025 total
    roam_decision_peak_per_min: int = 0  # max count of event 20025 in any one-minute window
    roam_decision_peak_minute: str = ""

    # Anomalies & findings
    anomalies: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


@dataclass
class ProtocolBreakdown:
    """Protocol-level statistics."""
    name: str
    count: int
    bytes_total: int = 0
    percentage: float = 0.0
    anomaly_count: int = 0


# ──────────────────────────────────────────────────────────────────────────────
#  DEEP ANALYSIS ENGINE
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class DeepAnalysisResult:
    """Complete deep analysis result combining all sub-analyses."""
    # Source
    trace_file: str
    trace_type: str
    trace_duration_sec: float = 0.0

    # Sub-analyses
    wifi: Optional[WifiAnalysis] = None
    flows: Optional[FlowAnalysis] = None
    protocols: List[ProtocolBreakdown] = field(default_factory=list)
    decodable_params: List[DecodableParameter] = field(default_factory=list)

    # Overall health scores (0-100, 100 = healthy)
    network_health_score: int = -1
    wifi_health_score: int = -1
    dns_health_score: int = -1
    vpn_health_score: int = -1

    # Prioritized findings
    critical_findings: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    info_findings: List[str] = field(default_factory=list)

    # Timeline of significant events
    timeline: List[Tuple[float, str, str]] = field(default_factory=list)  # (sec, severity, description)


def run_deep_analysis(trace: TraceAnalysis) -> DeepAnalysisResult:
    """Run comprehensive deep analysis on a parsed trace.

    This is the main entry point that orchestrates all sub-analyses
    and produces the final DeepAnalysisResult.
    """
    result = DeepAnalysisResult(
        trace_file=os.path.basename(trace.file_path),
        trace_type=trace.file_type,
        trace_duration_sec=trace.duration_sec,
    )

    # ── WiFi analysis (ETL traces) ───────────────────────────────────────
    if trace.file_type == "etl":
        result.wifi = _analyze_wifi(trace)
        result.wifi_health_score = _compute_wifi_health(result.wifi)

    # ── Flow analysis (pcap/pcapng traces only — ETL does not populate flows) ──
    if trace.file_type in ("pcap", "pcapng"):
        result.flows = _analyze_flows(trace)
        result.network_health_score = _compute_network_health(result.flows, trace)
        result.dns_health_score = _compute_dns_health(result.flows)

    # ── Protocol breakdown ───────────────────────────────────────────────
    result.protocols = _build_protocol_breakdown(trace)

    # ── CyberChef parameter detection ────────────────────────────────────
    result.decodable_params = _scan_for_decodable_params(trace)

    # ── Build unified timeline ───────────────────────────────────────────
    result.timeline = _build_event_timeline(trace, result)

    # ── Generate prioritized findings ────────────────────────────────────
    _generate_findings(trace, result)

    return result


# ──────────────────────────────────────────────────────────────────────────────
#  WIFI ANALYSIS
# ──────────────────────────────────────────────────────────────────────────────

def _analyze_wifi(trace: TraceAnalysis) -> WifiAnalysis:
    """Deep WiFi behavioral analysis from ETL trace data."""
    wifi = WifiAnalysis()

    # ── Signal analysis ──────────────────────────────────────────────────
    if trace.signal_samples:
        wifi.signal_samples = trace.signal_samples
        signals = [s.signal_pct for s in trace.signal_samples]
        wifi.signal_min = min(signals)
        wifi.signal_max = max(signals)
        wifi.signal_avg = sum(signals) // len(signals)

        # Detect signal drops (>15% decrease between consecutive samples)
        for i in range(1, len(trace.signal_samples)):
            prev = trace.signal_samples[i - 1]
            curr = trace.signal_samples[i]
            drop = prev.signal_pct - curr.signal_pct
            if drop >= 15:
                wifi.signal_drops.append((
                    curr.relative_sec,
                    prev.signal_pct,
                    curr.signal_pct,
                ))

        # Determine signal trend
        if len(signals) >= 3:
            first_third = sum(signals[:len(signals)//3]) / (len(signals)//3)
            last_third = sum(signals[-len(signals)//3:]) / (len(signals)//3)
            if last_third < first_third - 10:
                wifi.signal_trend = "degrading"
            elif last_third > first_third + 10:
                wifi.signal_trend = "improving"
            elif wifi.signal_max - wifi.signal_min > 30:
                wifi.signal_trend = "volatile"
            else:
                wifi.signal_trend = "stable"

        # Generate anomalies
        if wifi.signal_min <= 10:
            wifi.anomalies.append(
                f"CRITICAL: Signal dropped to {wifi.signal_min}% — near-total loss of connectivity"
            )
        elif wifi.signal_min <= 25:
            wifi.anomalies.append(
                f"WARNING: Signal dropped to {wifi.signal_min}% — marginal connectivity"
            )

        if wifi.signal_trend == "degrading":
            wifi.anomalies.append("Signal quality is trending downward over the trace period")

        if wifi.signal_trend == "volatile":
            wifi.anomalies.append(
                f"Signal is highly volatile (range: {wifi.signal_min}%–{wifi.signal_max}%)"
            )

        if len(wifi.signal_drops) >= 3:
            wifi.anomalies.append(
                f"{len(wifi.signal_drops)} significant signal drops detected "
                f"(>15% decrease between samples)"
            )

    # ── Session analysis ─────────────────────────────────────────────────
    if trace.sessions:
        wifi.total_sessions = len(trace.sessions)
        wifi.failed_sessions = sum(1 for s in trace.sessions if s.status == "failed")
        durations = [s.duration_sec for s in trace.sessions if s.duration_sec > 0]
        if durations:
            wifi.avg_session_duration_sec = sum(durations) / len(durations)
            wifi.shortest_session_sec = min(durations)
            wifi.longest_session_sec = max(durations)

    # ── Roaming analysis ─────────────────────────────────────────────────
    wifi.roaming_events = trace.roaming_count
    wifi.unique_bssids = len(trace.bssids_seen)

    if trace.roaming_count > 0 and len(trace.bssids_seen) <= 1:
        wifi.anomalies.append(
            f"{trace.roaming_count} roaming decisions but only {len(trace.bssids_seen)} AP(s) visible — "
            f"driver is trying to roam but has nowhere to go"
        )

    if trace.roaming_count > 10:
        rate = trace.roaming_count / max(trace.duration_sec / 3600, 0.01)
        wifi.anomalies.append(
            f"Excessive roaming: {trace.roaming_count} decisions "
            f"({rate:.0f}/hour) — suggests unstable connection"
        )

    # ── Security analysis ────────────────────────────────────────────────
    wifi.reauth_count = trace.auth_count
    # Count security re-negotiation bursts (clusters of auth events)
    auth_events = [ev for ev in trace.events
                   if ev.provider == "WLAN-AutoConfig" and ev.event_id in (21010, 21015, 21055, 21057)]
    if auth_events:
        bursts = []
        current_burst_start = auth_events[0].relative_sec
        last_time = current_burst_start
        for ev in auth_events[1:]:
            if ev.relative_sec - last_time > 5:
                bursts.append(current_burst_start)
                current_burst_start = ev.relative_sec
            last_time = ev.relative_sec
        bursts.append(current_burst_start)
        wifi.security_renegotiations = bursts

        if len(bursts) >= 2 and trace.duration_sec > 0:
            interval = trace.duration_sec / len(bursts)
            if interval < 3600:
                wifi.anomalies.append(
                    f"{len(bursts)} WPA re-negotiations in {trace.duration_sec/60:.0f} min "
                    f"(every {interval/60:.0f} min) — driver losing key state"
                )

    # ── Scan analysis ────────────────────────────────────────────────────
    if trace.scan_count > 0 and trace.duration_sec > 0:
        wifi.scan_frequency_per_min = trace.scan_count / (trace.duration_sec / 60)
        if wifi.scan_frequency_per_min > 2:
            wifi.anomalies.append(
                f"High scan rate: {wifi.scan_frequency_per_min:.1f} scans/min — "
                f"adapter is actively searching for better networks"
            )

    # ── Notification-based analysis ──────────────────────────────────────
    port_down = trace.event_counts.get("msm_private_port_down", 0)
    port_up = trace.event_counts.get("msm_private_port_up", 0)
    if port_down > 0:
        wifi.anomalies.append(
            f"{port_down} port-down events detected — WiFi adapter was disconnected {port_down} times"
        )
    link_changes = trace.event_counts.get("msm_link_state_change", 0)
    if link_changes > 20:
        wifi.anomalies.append(
            f"{link_changes} link state changes — indicates frequent connectivity fluctuations"
        )
    sig_changes = trace.event_counts.get("msm_signal_quality_change", 0)
    if sig_changes > 50:
        wifi.anomalies.append(
            f"{sig_changes} signal quality change notifications — highly variable RF environment"
        )

    roaming_starts = trace.event_counts.get("msm_roaming_start", 0)
    roaming_ends = trace.event_counts.get("msm_roaming_end", 0)
    if roaming_starts > roaming_ends + 2:
        wifi.anomalies.append(
            f"{roaming_starts} roaming starts but only {roaming_ends} completions — "
            f"some roams are failing"
        )

    # ── Recommendations ──────────────────────────────────────────────────
    if wifi.signal_min <= 25 or wifi.signal_trend == "volatile":
        wifi.recommendations.append(
            "Move closer to the access point or add a repeater/mesh node for better coverage"
        )
    if wifi.signal_trend == "volatile":
        wifi.recommendations.append(
            "Check for RF interference (microwave ovens, Bluetooth devices, neighboring APs on same channel)"
        )
    if trace.roaming_count > 5 and len(trace.bssids_seen) <= 1:
        wifi.recommendations.append(
            "Deploy additional access points so the device has somewhere to roam to"
        )
    if len(wifi.security_renegotiations) >= 3:
        wifi.recommendations.append(
            "Update WiFi driver — frequent WPA re-negotiations suggest a driver/firmware bug"
        )
        wifi.recommendations.append(
            "Consider switching from WPA3-Personal to WPA2-Personal as a test — "
            "some drivers have WPA3/SAE bugs"
        )
    if port_down > 2:
        wifi.recommendations.append(
            "Disable WiFi power management: Device Manager → WiFi adapter → "
            "Power Management → uncheck 'Allow the computer to turn off this device'"
        )

    # ── EAP-restart / roam storm peak-per-minute analysis ──────────────────
    # An EAP-host event 4001 (auth restart) or WLAN-AutoConfig event 20025
    # (roam decision) firing >20× or >50× respectively in a single minute is
    # a driver-side reconnect storm, not normal RADIUS/roam behavior. Bin by
    # absolute timestamp where available; fall back to relative_sec otherwise.
    def _peak_per_min(events):
        if not events:
            return 0, ""
        from collections import Counter
        buckets = Counter()
        labels = {}
        for ev in events:
            if ev.timestamp is not None:
                key = ev.timestamp.strftime("%Y-%m-%d %H:%M UTC")
            else:
                # relative-only fallback: bucket by integer minute from trace start
                key = f"trace+{int(ev.relative_sec // 60)}min"
            buckets[key] += 1
            labels[key] = key
        if not buckets:
            return 0, ""
        top_key, top_count = max(buckets.items(), key=lambda kv: kv[1])
        return top_count, labels[top_key]

    eap_restart_evts = [
        ev for ev in trace.events
        if ev.provider == "EapHost" and ev.event_id == 4001
    ]
    roam_decision_evts = [
        ev for ev in trace.events
        if ev.provider == "WLAN-AutoConfig" and ev.event_id == 20025
    ]

    wifi.eap_restart_total = len(eap_restart_evts)
    wifi.eap_restart_peak_per_min, wifi.eap_restart_peak_minute = _peak_per_min(eap_restart_evts)
    wifi.roam_decision_total = len(roam_decision_evts)
    wifi.roam_decision_peak_per_min, wifi.roam_decision_peak_minute = _peak_per_min(roam_decision_evts)

    if wifi.eap_restart_peak_per_min > 20:
        wifi.anomalies.append(
            f"EAP-restart storm: {wifi.eap_restart_peak_per_min} EAP auth restarts "
            f"in one minute ({wifi.eap_restart_peak_minute}) — driver-side reconnect loop"
        )
    if wifi.roam_decision_peak_per_min > 50:
        wifi.anomalies.append(
            f"Roam-decision storm: {wifi.roam_decision_peak_per_min} roam decisions "
            f"in one minute ({wifi.roam_decision_peak_minute}) — Wi-Fi adapter thrashing"
        )

    return wifi


def _compute_wifi_health(wifi: WifiAnalysis) -> int:
    """Compute WiFi health score 0-100."""
    score = 100

    # Signal quality (include 0% total drop; -1 means no samples)
    if wifi.signal_min >= 0:
        if wifi.signal_min <= 10:
            score -= 40
        elif wifi.signal_min <= 25:
            score -= 25
        elif wifi.signal_min <= 40:
            score -= 10

    if wifi.signal_trend == "volatile":
        score -= 15
    elif wifi.signal_trend == "degrading":
        score -= 10

    # Disconnects
    if len(wifi.signal_drops) > 0:
        score -= min(len(wifi.signal_drops) * 5, 20)

    # Roaming
    if wifi.roaming_events > 10:
        score -= 10
    elif wifi.roaming_events > 5:
        score -= 5

    # Security renegotiations
    if len(wifi.security_renegotiations) > 3:
        score -= 15
    elif len(wifi.security_renegotiations) > 1:
        score -= 5

    # Failed sessions
    if wifi.failed_sessions > 0:
        score -= wifi.failed_sessions * 10

    return max(0, min(100, score))


# ──────────────────────────────────────────────────────────────────────────────
#  FLOW ANALYSIS (pcap/pcapng)
# ──────────────────────────────────────────────────────────────────────────────

def _analyze_flows(trace: TraceAnalysis) -> FlowAnalysis:
    """Analyze network flows from pcap trace data."""
    flows = FlowAnalysis()

    # Build flows from TCP connection data
    for conn in trace.tcp_connections:
        summary = conn.get("summary", "")
        flow = NetworkFlow(
            flow_id=hashlib.md5(summary.encode()).hexdigest()[:12],
            protocol="TCP",
            bytes_sent=conn.get("bytes", 0),
        )
        # Parse binary parser format: "src_ip->dst_ip"
        arrow_m = re.match(r"([\d.]+)->([\d.]+)", summary)
        if arrow_m:
            flow.src_ip = arrow_m.group(1)
            flow.dst_ip = arrow_m.group(2)
        else:
            # Parse tshark conversation summary format:
            # "10.0.0.1:443 <-> 10.0.0.2:54321  100 50000  200 60000  0.5"
            parts = re.split(r"\s+", summary)
            if len(parts) >= 2 and "<->" in summary:
                left = parts[0]
                right = parts[2] if len(parts) > 2 else ""
                m1 = re.match(r"([\d.]+):(\d+)", left)
                m2 = re.match(r"([\d.]+):(\d+)", right)
                if m1:
                    flow.src_ip = m1.group(1)
                    flow.src_port = int(m1.group(2))
                if m2:
                    flow.dst_ip = m2.group(1)
                    flow.dst_port = int(m2.group(2))

        flows.flows.append(flow)

    # Enrich with TLS SNI data
    sni_by_dst: Dict[str, str] = {}
    for hs in trace.tls_handshakes:
        dst = hs.get("dst", "")
        sni = hs.get("sni", "")
        if dst and sni:
            sni_by_dst[dst] = sni

    # Known DoH resolver SNI patterns (DNS-over-HTTPS on port 443)
    _DOH_SNIS = {
        "cloudflare-dns.com", "dns.cloudflare.com", "dns.google",
        "dns64.dns.google", "mozilla.cloudflare-dns.com",
        "doh.opendns.com", "doh.familyshield.opendns.com",
        "dns.quad9.net", "dns10.quad9.net", "dns.adguard.com",
        "doh.cleanbrowsing.org", "doh.dns.sb",
    }

    for flow in flows.flows:
        if flow.dst_ip in sni_by_dst:
            flow.tls_sni = sni_by_dst[flow.dst_ip]
        # Detect DNS-over-HTTPS (port 443 to a known resolver)
        if flow.dst_port == 443 and flow.tls_sni in _DOH_SNIS:
            flow.is_doh = True
            flow.anomalies.append(f"DoH: DNS query bypassing standard resolver via {flow.tls_sni}")
        # Detect DNS-over-TLS (port 853)
        if flow.dst_port == 853:
            flow.is_dot = True
            flow.anomalies.append(f"DoT: DNS-over-TLS to {flow.dst_ip} — may bypass DNS monitoring")
        # Detect zombie tunnels: long duration but no bytes transferred
        if (flow.duration_sec > 300 and flow.total_bytes == 0
                and flow.state not in ("RESET", "TIMEOUT")):
            flow.is_zombie = True
            flow.anomalies.append(
                f"Zombie tunnel: connected for {flow.duration_sec:.0f}s with no traffic"
            )
        # Identify well-known services
        flow.service_name = _identify_service(flow)

    # DNS analysis
    for dq in trace.dns_queries:
        flow = NetworkFlow(
            flow_id=hashlib.md5(f"dns-{dq.get('name','')}".encode()).hexdigest()[:12],
            protocol="UDP",
            dst_port=53,
            dns_query=dq.get("name", ""),
            dns_rcode=dq.get("rcode", ""),
            start_time=dq.get("time", 0),
        )
        if dq.get("rcode") and dq["rcode"] != "0":
            flow.anomalies.append(f"DNS RCODE={dq['rcode']}")
        flows.flows.append(flow)

    # Aggregate stats
    flows.total_flows = len(flows.flows)
    flows.tcp_flows = sum(1 for f in flows.flows if f.protocol == "TCP")
    flows.udp_flows = sum(1 for f in flows.flows if f.protocol == "UDP")
    flows.total_bytes = sum(f.total_bytes for f in flows.flows)
    flows.total_retransmissions = (
        sum(f.retransmissions for f in flows.flows)
        or trace.event_counts.get("TCP-Retransmission", 0)
    )
    flows.total_resets = (
        sum(f.rst_count for f in flows.flows)
        or trace.event_counts.get("TCP-RST", 0)
        or trace.event_counts.get("RST", 0)
    )
    flows.product_flows = sum(1 for f in flows.flows if f.is_product_traffic)
    flows.product_bytes = sum(f.total_bytes for f in flows.flows if f.is_product_traffic)
    flows.zscaler_flows = flows.product_flows   # backward compat
    flows.zscaler_bytes = flows.product_bytes   # backward compat

    # Top destinations
    dst_counter = Counter()
    for f in flows.flows:
        if f.dst_ip:
            dst_counter[f.dst_ip] += 1
    flows.top_dst_ips = dst_counter.most_common(10)

    # Top services
    svc_counter = Counter()
    for f in flows.flows:
        if f.service_name:
            svc_counter[f.service_name] += 1
    flows.top_services = svc_counter.most_common(10)

    # Top DNS domains
    dns_counter = Counter()
    for f in flows.flows:
        if f.dns_query:
            dns_counter[f.dns_query] += 1
    flows.top_dns_domains = dns_counter.most_common(20)

    # Failed connections and slow DNS
    flows.failed_connections = [f for f in flows.flows if f.state in ("RESET", "TIMEOUT")]
    if not flows.failed_connections and trace.events:
        syn_cnt = sum(1 for e in trace.events if e.event_name == "TCP-SYN")
        synack_cnt = sum(1 for e in trace.events if e.event_name == "TCP-SYN-ACK")
        if syn_cnt > 0 and synack_cnt == 0:
            flows.failed_connections = [
                NetworkFlow(flow_id="pcap-syn-fail", protocol="TCP", state="TIMEOUT")
            ]
    flows.slow_dns_queries = [f for f in flows.flows
                              if f.dns_query and f.dns_response_time_ms > 500]

    return flows


def _identify_service(flow: NetworkFlow) -> str:
    """Identify the service/application based on port and SNI."""
    from . import product_config as _pc

    sni = (flow.tls_sni or "").lower()

    # Product-specific traffic (config-driven)
    if flow.is_product_traffic:
        sni_map = _pc.traffic_sni_service_map()
        for keyword, label in sni_map.items():
            if keyword in sni:
                return label
        return _pc.traffic_default_service()

    # Well-known services
    if "microsoft" in sni or "office" in sni or "live.com" in sni:
        return "Microsoft-365"
    if "google" in sni:
        return "Google"
    if "amazonaws" in sni or "aws" in sni:
        return "AWS"
    if "azure" in sni:
        return "Azure"
    if "cisco" in sni or "webex" in sni:
        return "Cisco/WebEx"
    if "anyconnect" in sni:
        return "AnyConnect-VPN"

    # Port-based
    port = flow.dst_port
    if port == 443:
        return "HTTPS"
    if port == 80:
        return "HTTP"
    if port == 53:
        return "DNS"
    if port == 8443:
        return "HTTPS-Alt"
    if port == 22:
        return "SSH"
    if port == 3389:
        return "RDP"
    if port in (1194, 1195):
        return "OpenVPN"
    if port == 4500:
        return "IPsec-NAT-T"
    if port == 500:
        return "IKE"

    return f"port-{port}" if port else ""


def _compute_network_health(flows: FlowAnalysis, trace: "TraceAnalysis" = None) -> int:
    """Compute network health score 0-100."""
    score = 100
    if flows.total_resets > 10:
        score -= 20
    elif flows.total_resets > 3:
        score -= 10
    if flows.total_retransmissions > 50:
        score -= 20
    elif flows.total_retransmissions > 10:
        score -= 10
    if len(flows.failed_connections) > 5:
        score -= 15

    # Use pcap-level anomaly events if available
    if trace:
        rst_count = trace.event_counts.get("TCP-RST", 0) or sum(
            1 for e in trace.events if "RST" in e.event_name)
        total_pkts = trace.event_counts.get("total_packets", 0)
        if total_pkts > 0 and rst_count > total_pkts * 0.05:
            score -= 20  # >5% RST rate
        elif rst_count > 50:
            score -= 10

        # SYN failure rate
        syn_count = sum(1 for e in trace.events if e.event_name == "TCP-SYN")
        synack_count = sum(1 for e in trace.events if e.event_name == "TCP-SYN-ACK")
        if syn_count > 10 and synack_count < syn_count * 0.5:
            score -= 25  # >50% SYN failures

        # ICMP errors
        icmp_errors = sum(1 for e in trace.events
                         if "Unreachable" in e.message or "Time Exceeded" in e.message)
        if icmp_errors > 10:
            score -= 15

    return max(0, min(100, score))


def _compute_dns_health(flows: FlowAnalysis) -> int:
    """Compute DNS health score 0-100."""
    score = 100
    dns_flows = [f for f in flows.flows if f.dns_query]
    if not dns_flows:
        return -1  # no DNS data
    failed = sum(1 for f in dns_flows if f.dns_rcode and f.dns_rcode != "0")
    if failed > 0:
        failure_rate = failed / len(dns_flows) * 100
        if failure_rate > 20:
            score -= 40
        elif failure_rate > 5:
            score -= 20
        elif failure_rate > 1:
            score -= 10
    if len(flows.slow_dns_queries) > 5:
        score -= 15
    return max(0, min(100, score))


# ──────────────────────────────────────────────────────────────────────────────
#  PROTOCOL BREAKDOWN
# ──────────────────────────────────────────────────────────────────────────────

def _build_protocol_breakdown(trace: TraceAnalysis) -> List[ProtocolBreakdown]:
    """Build a protocol distribution from trace data."""
    protos = []

    if trace.file_type == "etl":
        # For ETL, "protocols" are event providers
        for prov, cnt in sorted(trace.provider_counts.items(), key=lambda x: -x[1]):
            protos.append(ProtocolBreakdown(name=prov, count=cnt))
    elif trace.file_type in ("pcap", "pcapng"):
        # For pcap, build from flows
        proto_counter = Counter()
        for ev in trace.events:
            proto_counter[ev.provider] += 1
        for prov, cnt in proto_counter.most_common():
            protos.append(ProtocolBreakdown(name=prov, count=cnt))

    # Calculate percentages
    total = sum(p.count for p in protos)
    if total > 0:
        for p in protos:
            p.percentage = (p.count / total) * 100

    return protos


# ──────────────────────────────────────────────────────────────────────────────
#  CYBERCHEF PARAMETER SCANNING
# ──────────────────────────────────────────────────────────────────────────────

def _scan_for_decodable_params(trace: TraceAnalysis) -> List[DecodableParameter]:
    """Scan all trace data for values that can be decoded via CyberChef."""
    params = []

    # Scan event messages
    for ev in trace.events:
        if ev.message:
            found = detect_decodable_parameters(ev.message, context=f"{ev.provider} {ev.event_name}")
            params.extend(found)

    # Scan DNS queries for encoded domains
    for dq in trace.dns_queries:
        name = dq.get("name", "")
        if name and any(c.isdigit() for c in name):
            # Check for encoded subdomains (common in DNS tunneling)
            parts = name.split(".")
            for part in parts:
                if len(part) > 20 and re.match(r"^[A-Za-z0-9+/=]+$", part):
                    dec = _auto_decode(part)
                    params.append(DecodableParameter(
                        context="DNS query (possible tunneling)",
                        name=name[:40],
                        raw_value=part,
                        encoding_type=dec.encoding if dec.ok else "Base64",
                        decoded_value=dec.decoded if dec.ok else "",
                        decode_note=dec.note if dec.ok else "",
                        fields=dec.fields if dec.ok else {},
                    ))

    # Scan TLS SNI for interesting patterns (only well-formed, unusually long names)
    _valid_sni = re.compile(r'^[A-Za-z0-9.\-_%]+$')
    for hs in trace.tls_handshakes:
        sni = hs.get("sni", "")
        if sni and len(sni) > 50 and _valid_sni.match(sni):
            dec = _auto_decode(sni)
            params.append(DecodableParameter(
                context="TLS handshake SNI",
                name=sni[:40],
                raw_value=sni,
                encoding_type=dec.encoding if dec.ok else "URL-encoded",
                decoded_value=dec.decoded if dec.ok else "",
                decode_note=dec.note if dec.ok else "",
                fields=dec.fields if dec.ok else {},
            ))

    # Scan SSID names from WiFi
    for ssid in trace.ssids_seen:
        found = detect_decodable_parameters(ssid, context="WiFi SSID")
        params.extend(found)

    return params


# ──────────────────────────────────────────────────────────────────────────────
#  TIMELINE BUILDER
# ──────────────────────────────────────────────────────────────────────────────

def _build_event_timeline(trace: TraceAnalysis, result: DeepAnalysisResult) -> List[Tuple[float, str, str]]:
    """Build a unified timeline of significant events."""
    timeline = []

    for ev in trace.events:
        severity = "INFO"
        desc = ""

        if ev.provider == "WLAN-AutoConfig":
            if ev.event_id == 11003:  # Connect-Failed
                severity = "CRITICAL"
                desc = f"WiFi connection FAILED: {ev.message}"
            elif ev.event_id == 11004:  # Disconnect
                severity = "HIGH"
                desc = f"WiFi DISCONNECTED: {ev.message}"
            elif ev.event_id == 11002:  # Connect-Success
                severity = "INFO"
                desc = f"WiFi connected: {ev.message}"
            elif ev.event_id == 20025:  # Roam-Decision
                severity = "WARNING"
                desc = f"Roaming decision triggered: {ev.message}"
            elif ev.event_id == 20014:  # Connection-State
                # Check for signal quality in message
                if "signal=" in ev.message:
                    m = re.search(r"signal=(\d+)%", ev.message)
                    if m:
                        sig = int(m.group(1))
                        if sig <= 10:
                            severity = "CRITICAL"
                            desc = f"Signal critically low: {sig}%"
                        elif sig <= 25:
                            severity = "WARNING"
                            desc = f"Signal marginal: {sig}%"
                        else:
                            continue  # skip normal signal reports
                    else:
                        continue
                else:
                    continue
            elif ev.event_id in (21010, 21015, 21055, 21057):
                severity = "INFO"
                desc = f"Security event: {ev.event_name}"
            elif ev.event_id == 14054:
                continue  # skip routine scans
            else:
                continue

        elif ev.provider in ("TCPIP", "DNS-Client", "NDIS"):
            if ev.level == TraceEventLevel.ERROR:
                severity = "HIGH"
                desc = f"{ev.provider} error: {ev.message}"
            elif ev.level == TraceEventLevel.WARNING:
                severity = "WARNING"
                desc = f"{ev.provider} warning: {ev.message}"
            else:
                continue

        else:
            if ev.level in (TraceEventLevel.CRITICAL, TraceEventLevel.ERROR):
                severity = "HIGH"
                desc = f"{ev.provider} {ev.event_name}: {ev.message}"
            else:
                continue

        if desc:
            timeline.append((ev.relative_sec, severity, desc))

    # Add signal drop events from WiFi analysis
    if result.wifi:
        for drop_time, from_pct, to_pct in result.wifi.signal_drops:
            timeline.append((
                drop_time,
                "WARNING" if to_pct > 10 else "CRITICAL",
                f"Signal drop: {from_pct}% → {to_pct}%",
            ))

    # Sort by time
    timeline.sort(key=lambda x: x[0])
    return timeline


# ──────────────────────────────────────────────────────────────────────────────
#  FINDINGS GENERATOR
# ──────────────────────────────────────────────────────────────────────────────

def _generate_findings(trace: TraceAnalysis, result: DeepAnalysisResult) -> None:
    """Generate prioritized findings from all analyses."""

    # WiFi findings (signal_min <= 10 is already emitted via w.anomalies)
    if result.wifi:
        w = result.wifi
        if w.failed_sessions > 0:
            result.critical_findings.append(
                f"{w.failed_sessions} WiFi connection attempt(s) failed"
            )
        for anomaly in w.anomalies:
            if anomaly.startswith("CRITICAL"):
                result.critical_findings.append(anomaly.replace("CRITICAL: ", ""))
            elif anomaly.startswith("WARNING"):
                result.warnings.append(anomaly.replace("WARNING: ", ""))
            else:
                result.warnings.append(anomaly)

    # Flow findings
    if result.flows:
        f = result.flows
        if f.total_resets > 10:
            result.warnings.append(
                f"{f.total_resets} TCP RST packets — connections being forcibly closed"
            )
        if f.total_retransmissions > 50:
            result.warnings.append(
                f"{f.total_retransmissions} TCP retransmissions — packet loss on the network"
            )
        if len(f.failed_connections) > 0:
            result.warnings.append(
                f"{len(f.failed_connections)} failed TCP connections"
            )
        if len(f.slow_dns_queries) > 0:
            result.warnings.append(
                f"{len(f.slow_dns_queries)} slow DNS queries (>500ms)"
            )

    # DoH / DoT / Zombie tunnel findings
    if result.flows:
        doh_flows = [f for f in result.flows.flows if f.is_doh]
        dot_flows = [f for f in result.flows.flows if f.is_dot]
        zombie_flows = [f for f in result.flows.flows if f.is_zombie]
        if doh_flows:
            resolvers = sorted({f.tls_sni for f in doh_flows})
            result.warnings.append(
                f"{len(doh_flows)} DNS-over-HTTPS flow(s) detected to: "
                f"{', '.join(resolvers[:3])} — bypasses DNS monitoring"
            )
        if dot_flows:
            result.warnings.append(
                f"{len(dot_flows)} DNS-over-TLS flow(s) on port 853 — "
                f"bypasses standard DNS resolution"
            )
        if zombie_flows:
            result.warnings.append(
                f"{len(zombie_flows)} zombie tunnel(s) — established connections "
                f"with no traffic for >5 min (possible stale state)"
            )

    # Decodable parameters findings
    if result.decodable_params:
        result.info_findings.append(
            f"{len(result.decodable_params)} encoded parameter(s) detected — "
            f"decoded locally in report"
        )

    # Health score findings
    if result.wifi_health_score >= 0 and result.wifi_health_score < 50:
        result.critical_findings.append(
            f"WiFi health score: {result.wifi_health_score}/100 — POOR"
        )
    elif result.wifi_health_score >= 0 and result.wifi_health_score < 70:
        result.warnings.append(
            f"WiFi health score: {result.wifi_health_score}/100 — FAIR"
        )

    if result.network_health_score >= 0 and result.network_health_score < 50:
        result.critical_findings.append(
            f"Network health score: {result.network_health_score}/100 — POOR"
        )

    if result.dns_health_score >= 0 and result.dns_health_score < 50:
        result.critical_findings.append(
            f"DNS health score: {result.dns_health_score}/100 — POOR"
        )


# ──────────────────────────────────────────────────────────────────────────────
#  TRACE → FINDING BRIDGE
# ──────────────────────────────────────────────────────────────────────────────

# Stable issue-definition IDs for trace-derived findings.
# Loaded via paths.resolve_detection_file("trace_detections.yaml") so user overrides
# and custom product directories work identically to regular detections.
_TRACE_ISSUE_DEFS: Dict[str, Dict] = {}
_TRACE_ISSUE_DEFS_SOURCE: str = ""


def _load_trace_issue_defs() -> Dict[str, Dict]:
    """Load trace detection definitions from YAML, refreshing if resolved path changed."""
    global _TRACE_ISSUE_DEFS, _TRACE_ISSUE_DEFS_SOURCE
    import yaml
    from .paths import resolve_detection_file

    yaml_path = resolve_detection_file("trace_detections.yaml")
    if _TRACE_ISSUE_DEFS and _TRACE_ISSUE_DEFS_SOURCE == yaml_path:
        return _TRACE_ISSUE_DEFS

    _TRACE_ISSUE_DEFS = {}
    _TRACE_ISSUE_DEFS_SOURCE = yaml_path
    if os.path.isfile(yaml_path):
        with open(yaml_path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        for entry in data.get("trace_detections", []):
            issue_id = entry["id"]
            _TRACE_ISSUE_DEFS[issue_id] = {
                "id": issue_id,
                "name": entry.get("name", issue_id),
                "severity": entry.get("severity", "MEDIUM"),
                "category": entry.get("category", "Network"),
                "description": entry.get("description", ""),
                "patterns": [],
                "fixes": entry.get("fixes", []),
            }
    else:
        import sys
        print(f"WARNING: trace_detections.yaml not found at {yaml_path}", file=sys.stderr)

    return _TRACE_ISSUE_DEFS


def trace_findings_to_findings(
    deep_results: List[DeepAnalysisResult],
    trace_analyses: Optional[List] = None,
) -> List:
    """Convert DeepAnalysisResult findings into Finding objects.

    This bridges the gap between trace analysis and the detection/correlation
    system so that trace anomalies participate in root-cause correlation.

    Returns a list of Finding objects with stable IDs (TRACE-*) that can be
    referenced in cause_effects.yaml.
    """
    from .findings import Finding

    bridge_findings: List[Finding] = []

    for idx, deep in enumerate(deep_results):
        trace_src = deep.trace_file  # e.g. "CaptureAdapters.pcapng"

        # ── WiFi findings (from ETL) ─────────────────────────────────────
        if deep.wifi:
            w = deep.wifi
            if 0 <= w.signal_min <= 10:
                _add_trace_finding(
                    bridge_findings, "TRACE-WIFI-SIGNAL", trace_src,
                    f"WiFi signal dropped to {w.signal_min}% during trace — "
                    f"near-total connectivity loss",
                )
            elif 10 < w.signal_min <= 30:
                _add_trace_finding(
                    bridge_findings, "TRACE-WIFI-SIGNAL", trace_src,
                    f"WiFi signal dropped to {w.signal_min}% — weak signal "
                    f"causing packet loss",
                    severity_override="HIGH",
                )
            if w.failed_sessions > 0:
                _add_trace_finding(
                    bridge_findings, "TRACE-WIFI-CONNECT-FAIL", trace_src,
                    f"{w.failed_sessions} WiFi connection attempt(s) failed",
                )
            if w.roaming_events > 3:
                _add_trace_finding(
                    bridge_findings, "TRACE-WIFI-ROAM", trace_src,
                    f"{w.roaming_events} WiFi roaming events in "
                    f"{deep.trace_duration_sec:.0f}s trace",
                )
            # WLAN-001 — EAP-restart / roam storm (driver-side reconnect loop)
            if w.eap_restart_peak_per_min > 20:
                _add_trace_finding(
                    bridge_findings, "WLAN-001", trace_src,
                    f"{w.eap_restart_peak_per_min} EAP-TLS authentication restarts "
                    f"in one minute ({w.eap_restart_peak_minute}); "
                    f"{w.eap_restart_total} total across trace — "
                    f"driver-side 802.1X reconnect storm",
                )
            elif w.roam_decision_peak_per_min > 50:
                # Only fire on roam storm if EAP storm didn't already fire
                # (the two usually correlate; avoid double-firing)
                _add_trace_finding(
                    bridge_findings, "WLAN-001", trace_src,
                    f"{w.roam_decision_peak_per_min} roam decisions in one minute "
                    f"({w.roam_decision_peak_minute}); "
                    f"{w.roam_decision_total} total across trace — "
                    f"adapter thrashing between APs",
                )

        if deep.wifi_health_score >= 0 and deep.wifi_health_score < 50:
            _add_trace_finding(
                bridge_findings, "TRACE-WIFI-HEALTH", trace_src,
                f"WiFi health: {deep.wifi_health_score}/100 — POOR",
            )
        elif deep.wifi_health_score >= 0 and deep.wifi_health_score < 70:
            _add_trace_finding(
                bridge_findings, "TRACE-WIFI-HEALTH", trace_src,
                f"WiFi health: {deep.wifi_health_score}/100 — FAIR",
                severity_override="MEDIUM",
            )

        # ── Flow findings (from pcap) ────────────────────────────────────
        if deep.flows:
            fl = deep.flows
            if fl.total_resets > 10:
                _add_trace_finding(
                    bridge_findings, "TRACE-TCP-RST", trace_src,
                    f"{fl.total_resets} TCP RST packets — connections being "
                    f"forcibly closed",
                )
            if fl.total_retransmissions > 50:
                _add_trace_finding(
                    bridge_findings, "TRACE-TCP-RETRANS", trace_src,
                    f"{fl.total_retransmissions} TCP retransmissions — packet loss",
                )
            if len(fl.failed_connections) > 0:
                _add_trace_finding(
                    bridge_findings, "TRACE-TCP-FAIL", trace_src,
                    f"{len(fl.failed_connections)} failed TCP connections "
                    f"(SYN with no SYN-ACK)",
                )
            if len(fl.slow_dns_queries) > 0:
                _add_trace_finding(
                    bridge_findings, "TRACE-DNS-SLOW", trace_src,
                    f"{len(fl.slow_dns_queries)} slow DNS queries (>500ms)",
                )

        if deep.network_health_score >= 0 and deep.network_health_score < 50:
            _add_trace_finding(
                bridge_findings, "TRACE-NETWORK-HEALTH", trace_src,
                f"Network health: {deep.network_health_score}/100 — POOR",
            )

        if deep.dns_health_score >= 0 and deep.dns_health_score < 50:
            _add_trace_finding(
                bridge_findings, "TRACE-DNS-HEALTH", trace_src,
                f"DNS health: {deep.dns_health_score}/100 — POOR",
            )

        # ── EVTX findings ────────────────────────────────────────────────
        if trace_analyses and idx < len(trace_analyses):
            ta = trace_analyses[idx]
            if ta.file_type == "evtx":
                # Count disconnect-related event IDs
                disc_eids = {8001, 8002, 11003, 11004, 12011}
                disc_count = sum(
                    1 for ev in ta.events
                    if ev.event_id in disc_eids
                )
                if disc_count > 0:
                    _add_trace_finding(
                        bridge_findings, "TRACE-WLAN-DISCONNECT", trace_src,
                        f"{disc_count} WLAN disconnect/failure events in EVTX",
                    )

            # ── WFP / cab findings ───────────────────────────────────────
            if ta.file_type == "cab":
                wfp_blocks = ta.event_counts.get("WFP-BlockFilters", 0)
                if wfp_blocks > 0:
                    _add_trace_finding(
                        bridge_findings, "TRACE-WFP-BLOCK", trace_src,
                        f"{wfp_blocks} WFP block filter(s) active — may "
                        f"interfere with Zscaler tunnel",
                    )

    return bridge_findings


def _add_trace_finding(
    findings_list: list,
    issue_id: str,
    source: str,
    message: str,
    severity_override: Optional[str] = None,
) -> None:
    """Create or merge a Finding from a trace issue definition."""
    from .findings import Finding
    from .constants import SEVERITY_ORDER

    issue_def = _load_trace_issue_defs().get(issue_id)
    if not issue_def:
        return

    if severity_override:
        issue_def = dict(issue_def)
        issue_def["severity"] = severity_override

    new_line = (source, f"[Trace Analysis] {message}")
    for existing in findings_list:
        if getattr(existing, "id", None) == issue_id:
            merged_lines = list(existing.matched_lines) + [new_line]
            merged_def = dict(existing.issue_def)
            if SEVERITY_ORDER.get(issue_def["severity"], 99) < SEVERITY_ORDER.get(merged_def.get("severity", "INFO"), 99):
                merged_def["severity"] = issue_def["severity"]
            idx = findings_list.index(existing)
            findings_list[idx] = Finding(merged_def, merged_lines)
            return

    try:
        finding = Finding(issue_def, [new_line])
        findings_list.append(finding)
    except Exception as exc:
        import sys
        print(f"[WARN] _add_trace_finding: failed to create Finding for {issue_id}: {exc}", file=sys.stderr)


# ──────────────────────────────────────────────────────────────────────────────
#  TEXT SUMMARY FORMATTER
# ──────────────────────────────────────────────────────────────────────────────

def format_deep_analysis_text(result: DeepAnalysisResult) -> str:
    """Format the deep analysis as a human-readable text report section."""
    lines = []
    lines.append("=" * 70)
    lines.append("  DEEP TRACE ANALYSIS")
    lines.append("=" * 70)
    lines.append(f"File: {result.trace_file}")
    lines.append(f"Type: {result.trace_type.upper()}")
    lines.append(f"Duration: {result.trace_duration_sec:.0f}s")
    lines.append("")

    # Health scores
    scores = []
    if result.wifi_health_score >= 0:
        scores.append(f"WiFi: {result.wifi_health_score}/100")
    if result.network_health_score >= 0:
        scores.append(f"Network: {result.network_health_score}/100")
    if result.dns_health_score >= 0:
        scores.append(f"DNS: {result.dns_health_score}/100")
    if scores:
        lines.append("Health Scores: " + "  |  ".join(scores))
        lines.append("")

    # Critical findings
    if result.critical_findings:
        lines.append("CRITICAL FINDINGS:")
        for f in result.critical_findings:
            lines.append(f"  ✗ {f}")
        lines.append("")

    # Warnings
    if result.warnings:
        lines.append("WARNINGS:")
        for w in result.warnings:
            lines.append(f"  ⚠ {w}")
        lines.append("")

    # WiFi analysis
    if result.wifi:
        w = result.wifi
        lines.append("─── WiFi Analysis ───")
        if w.signal_min >= 0:
            lines.append(f"Signal: min={w.signal_min}% max={w.signal_max}% avg={w.signal_avg}% trend={w.signal_trend}")
        if w.roaming_events:
            lines.append(f"Roaming: {w.roaming_events} decisions, {w.unique_bssids} AP(s)")
        if w.security_renegotiations:
            lines.append(f"Security: {len(w.security_renegotiations)} WPA re-negotiations")
        if w.recommendations:
            lines.append("Recommendations:")
            for r in w.recommendations:
                lines.append(f"  → {r}")
        lines.append("")

    # Protocol breakdown
    if result.protocols:
        lines.append("─── Protocol Breakdown ───")
        for p in result.protocols:
            lines.append(f"  {p.name}: {p.count:,} events ({p.percentage:.1f}%)")
        lines.append("")

    # Timeline (top events)
    if result.timeline:
        lines.append("─── Significant Events Timeline ───")
        for sec, sev, desc in result.timeline[:30]:
            lines.append(f"  +{sec:8.1f}s [{sev:8s}] {desc}")
        if len(result.timeline) > 30:
            lines.append(f"  ... and {len(result.timeline) - 30} more events")
        lines.append("")

    # Decodable parameters (decoded locally)
    if result.decodable_params:
        lines.append("─── Decodable Parameters (Local Decode) ───")
        for p in result.decodable_params[:10]:
            lines.append(f"  [{p.encoding_type}] {p.context}: {p.name}")
            if p.decoded_preview:
                lines.append(f"    Decoded: {p.decoded_preview}")
        lines.append("")

    return "\n".join(lines)
