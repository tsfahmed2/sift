"""
Network & client trace file parsers for Sift.

Supported formats:
  - ETL  (Windows Event Trace Log) — netsh trace, WiFi diagnostics, etc.
  - PCAP / PCAPNG — Wireshark / tcpdump packet captures
  - EVTX (Windows Event Log XML export)
  - CAB  (Windows diagnostic .cab bundles — auto-extracts and parses contents)

Each parser produces a list of TraceEvent objects that Sift can incorporate
into the report alongside file-based log findings. Parsers are product-
agnostic; product-specific classification (named ports, SNI matches, etc.)
comes from product.yaml at render time.
"""
from __future__ import annotations

import os
import re
import sys
import struct
import datetime
import tempfile
import zipfile
import subprocess
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Set
from collections import Counter

from .utils import _log, _debug


# ──────────────────────────────────────────────────────────────────────────────
#  DATA CLASSES
# ──────────────────────────────────────────────────────────────────────────────

class TraceEventLevel(Enum):
    CRITICAL = 1
    ERROR = 2
    WARNING = 3
    INFO = 4
    VERBOSE = 5

    @classmethod
    def from_int(cls, val: int) -> "TraceEventLevel":
        try:
            return cls(val)
        except ValueError:
            return cls.INFO


@dataclass
class TraceEvent:
    """A single event extracted from a trace file.

    The core fields (timestamp, provider, event_id, event_name, level, message,
    raw_payload) are populated by the parser. The enrichment fields
    (``human_description``, ``category``, ``fields``, ``tags``) are populated
    later by ``trace_enrichment.enrich()`` using the YAML event catalog.
    Enrichment is optional and idempotent — parsers work without it.
    """
    timestamp: Optional[datetime.datetime]  # wall-clock time (UTC) if available
    relative_sec: float                     # seconds from start of trace
    provider: str                           # e.g. "WLAN-AutoConfig", "TCP", "DNS"
    event_id: int
    event_name: str                         # human-readable name
    level: TraceEventLevel
    message: str                            # summary / decoded payload
    raw_payload: bytes = field(default=b"", repr=False)
    # Enrichment fields (filled in by trace_enrichment.enrich())
    human_description: str = ""             # plain-English one-liner
    category: str = ""                      # taxonomy bucket (WiFi-Connection, DNS, Security, ...)
    fields: Dict[str, object] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)

    @property
    def level_str(self) -> str:
        return self.level.name

    @property
    def headline(self) -> str:
        """One-line forensic headline: human_description if enriched, else event_name."""
        return self.human_description or self.event_name or f"Event-{self.event_id}"


@dataclass
class TraceSession:
    """Represents a WiFi / VPN session derived from trace events."""
    start_sec: float
    end_sec: float
    ssid: str = ""
    bssid: str = ""
    signal_pct: int = -1
    rssi_dbm: int = 0
    disconnect_reason: str = ""
    status: str = "connected"  # connected | failed | disconnected

    @property
    def duration_sec(self) -> float:
        return self.end_sec - self.start_sec


@dataclass
class SignalSample:
    """A signal quality measurement at a point in time."""
    relative_sec: float
    signal_pct: int
    rssi_dbm: int = 0


@dataclass
class TraceAnalysis:
    """Complete analysis result from parsing a trace file."""
    file_path: str
    file_type: str  # "etl", "pcap", "pcapng", "evtx", "cab"
    file_size: int
    trace_start: Optional[datetime.datetime] = None
    trace_end: Optional[datetime.datetime] = None
    duration_sec: float = 0.0
    events: List[TraceEvent] = field(default_factory=list)
    sessions: List[TraceSession] = field(default_factory=list)
    signal_samples: List[SignalSample] = field(default_factory=list)
    # Summary counters
    event_counts: Dict[str, int] = field(default_factory=dict)
    provider_counts: Dict[str, int] = field(default_factory=dict)
    roaming_count: int = 0
    disconnect_count: int = 0
    scan_count: int = 0
    auth_count: int = 0
    # Extracted metadata
    ssids_seen: Set[str] = field(default_factory=set)
    bssids_seen: Set[str] = field(default_factory=set)
    adapter_name: str = ""
    # Errors during parsing
    errors: List[str] = field(default_factory=list)
    # For pcap: connection-level summaries
    dns_queries: List[Dict] = field(default_factory=list)
    tcp_connections: List[Dict] = field(default_factory=list)
    tls_handshakes: List[Dict] = field(default_factory=list)

    @property
    def duration_str(self) -> str:
        m, s = divmod(int(self.duration_sec), 60)
        h, m = divmod(m, 60)
        if h:
            return f"{h}h {m}m {s}s"
        if m:
            return f"{m}m {s}s"
        return f"{s}s"


# ──────────────────────────────────────────────────────────────────────────────
#  WELL-KNOWN PROVIDER GUIDS  (Windows ETL)
# ──────────────────────────────────────────────────────────────────────────────

_GUID = bytes  # alias for readability

def _guid_bytes(s: str) -> bytes:
    """Convert a GUID string like '9580D7DD-0379-4658-9870-D5BE7D52D6DE' to
    its little-endian binary representation as stored in ETL files."""
    parts = s.replace("-", "")
    # GUID is stored as: DWORD LE, WORD LE, WORD LE, 8 bytes big-endian
    d1 = int(parts[0:8], 16).to_bytes(4, "little")
    d2 = int(parts[8:12], 16).to_bytes(2, "little")
    d3 = int(parts[12:16], 16).to_bytes(2, "little")
    d4 = bytes.fromhex(parts[16:32])
    return d1 + d2 + d3 + d4


# WiFi providers
WLAN_AUTOCONFIG_GUID = _guid_bytes("9580D7DD-0379-4658-9870-D5BE7D52D6DE")
WLAN_DRIVER_GUID     = _guid_bytes("DAA6A96B-F3E7-4D4D-A0D6-31A350E6A445")
NWIFI_GUID           = _guid_bytes("0BD3506A-9030-4F76-9B88-3E8FE1F7CFB6")
WLAN_DIAG_GUID       = _guid_bytes("637A0F36-DFF5-4B2F-83DD-B106C1C725E2")
WLAN_MSM_GUID        = _guid_bytes("6C2350F8-BC07-11D1-A68A-00C04FC3358C")

# Networking providers
TCPIP_GUID           = _guid_bytes("2F07E2EE-15DB-40F1-90EF-9D7BA282188A")
WINSOCK_AFD_GUID     = _guid_bytes("E53C6823-7BB8-44BB-90DC-3F86090D3513")
DNS_CLIENT_GUID      = _guid_bytes("1C95126E-7EEA-49A9-A3FE-A378B03DDB4D")
NDIS_GUID            = _guid_bytes("CDEAD503-17D5-4073-A360-7D0F3C6B45C2")
IPSEC_GUID           = _guid_bytes("94335EB3-79EA-44D5-8AB9-AA5BCC04EB1E")

# VPN / authentication providers
RASMAN_GUID          = _guid_bytes("A5B92092-0E07-4234-9D5A-E3C8FDABE7CA")
SCHANNEL_GUID        = _guid_bytes("37D2C3CD-C5D4-4587-8531-4696C44244C8")
WDIAG_GUID           = _guid_bytes("E4FF9B43-B891-4A53-9A2E-2CA4F0B1E7F0")

# Wi-Fi / network providers added 2026-05-20 after observing them in the field
# Win11 24H2 wlan-report-latest.cab. EapHost is the smoking gun for 802.1X
# auth events that accompany the BE201 reconnect storms (NET-049 / WIN-020).
EAPHOST_GUID         = _guid_bytes("6EB8DB94-FE96-443F-A366-5FE0CEE7FB1C")
NDIS_PACKET_CAP_GUID = _guid_bytes("2ED6006E-4729-4609-B423-3EE7BCD678EF")
NET_CORRELATION_GUID = _guid_bytes("83ED54F0-4D48-4E45-B16E-726FFD1FA4AF")

# Map GUID bytes → friendly provider name
PROVIDER_NAMES: Dict[bytes, str] = {
    WLAN_AUTOCONFIG_GUID: "WLAN-AutoConfig",
    WLAN_DRIVER_GUID:     "WLAN-Driver",
    NWIFI_GUID:           "NWiFi",
    WLAN_DIAG_GUID:       "WLAN-Diagnostics",
    TCPIP_GUID:           "TCPIP",
    WINSOCK_AFD_GUID:     "Winsock-AFD",
    DNS_CLIENT_GUID:      "DNS-Client",
    NDIS_GUID:            "NDIS",
    IPSEC_GUID:           "IPsec",
    RASMAN_GUID:          "RasMan",
    SCHANNEL_GUID:        "SChannel",
    EAPHOST_GUID:         "EapHost",
    NDIS_PACKET_CAP_GUID: "NDIS-PacketCapture",
    NET_CORRELATION_GUID: "Networking-Correlation",
}

# WLAN-AutoConfig well-known event IDs
_AC_EVENT_NAMES: Dict[int, str] = {
    8000: "WLAN-SVC-Started",
    8001: "WLAN-SVC-Stopped",
    8002: "WLAN-Adapter-Arrival",
    8003: "WLAN-Adapter-Removal",
    11001: "Connect-Attempt",
    11002: "Connect-Success",
    11003: "Connect-Failed",
    11004: "Disconnect",
    11005: "Security-Started",
    11006: "Security-Success",
    11010: "Association-Started",
    12011: "EAPOL-Started",
    12012: "EAPOL-Success",
    12013: "EAPOL-Failed",
    14054: "Scan-State",
    20009: "Profile-Match",
    20014: "Connection-State",
    20025: "Roam-Decision",
    21010: "Auth-State",
    21015: "4Way-Handshake",
    21055: "Port-Authorized",
    21057: "Security-SM",
}


# ──────────────────────────────────────────────────────────────────────────────
#  ETL PARSER
# ──────────────────────────────────────────────────────────────────────────────

def _filetime_to_datetime(ft: int) -> Optional[datetime.datetime]:
    """Convert Windows FILETIME (100-ns ticks since 1601-01-01) → UTC datetime."""
    EPOCH_DIFF = 116444736000000000
    if ft < EPOCH_DIFF or ft > 200000000000000000:
        return None
    ts = (ft - EPOCH_DIFF) / 10_000_000.0
    try:
        return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
    except (OSError, ValueError, OverflowError):
        return None


def _extract_utf16le_strings(payload: bytes, min_len: int = 3) -> List[str]:
    """Extract readable UTF-16LE strings from a binary payload."""
    strings = []
    i = 0
    while i < len(payload) - 1:
        c = struct.unpack_from("<H", payload, i)[0]
        if 0x20 <= c <= 0x7E:
            chars = []
            while i < len(payload) - 1:
                c = struct.unpack_from("<H", payload, i)[0]
                if 0x20 <= c <= 0x7E:
                    chars.append(chr(c))
                    i += 2
                else:
                    break
            if len(chars) >= min_len:
                strings.append("".join(chars))
        else:
            i += 2
    return strings


def _decode_conn_state_signal(payload: bytes) -> int:
    """Extract signal percentage from a CONN_STATE (20014) event payload.
    The signal value is typically a DWORD near the end of the payload.
    Known layout: 16-byte GUID + adapter name (UTF-16LE null-terminated) + 2-byte signal."""
    if len(payload) < 4:
        return -1
    # The last 2 bytes (as a little-endian WORD) often encode signal %
    val = struct.unpack_from("<H", payload, len(payload) - 2)[0]
    if 0 < val <= 100:
        return val
    # Try last 4 bytes as a DWORD
    val = struct.unpack_from("<I", payload, len(payload) - 4)[0]
    if 0 < val <= 100:
        return val
    # Scan the payload for a plausible signal value (small number after the string)
    # Find end of UTF-16 string (first null-null after offset 16)
    for i in range(16, len(payload) - 3, 2):
        if payload[i] == 0 and payload[i + 1] == 0:
            # Next value after the null terminator
            remaining = payload[i + 2:]
            if len(remaining) >= 2:
                val = struct.unpack_from("<H", remaining, 0)[0]
                if 0 < val <= 100:
                    return val
            break
    return -1


def _scan_etl_for_known_providers(
    data: bytes,
    perf_freq: int = 10_000_000,
    base_filetime: int = 0,
) -> List[dict]:
    """Win11 24H2 fallback: scan the full ETL byte stream for occurrences of
    known provider GUIDs. For each match, extract the event using the
    layout we reverse-engineered from real Win11 24H2 Wifi.etl bytes:

        pos-8 ..pos-1  : 8-byte QPC timestamp
        pos+0 ..pos+15 : provider GUID (16 bytes)
        pos+16..pos+17 : 2-byte event ID
        pos+18..pos+19 : version + opcode-class byte
        pos+20..      : payload

    This bypasses the classic-event-record offset arithmetic (which
    misaligns on Win11 24H2 variant headers and ends up reading garbage
    GUIDs from mid-payload). False-positive rate is essentially zero for
    long provider GUIDs.

    Returns event dicts in the same shape the classic walker emits, so
    downstream code is layout-agnostic.
    """
    events: List[dict] = []
    seen_positions: set = set()  # dedupe; the classic walker may have already
                                  # caught some of these events
    for guid, name in PROVIDER_NAMES.items():
        pos = 0
        while True:
            pos = data.find(guid, pos)
            if pos < 0:
                break
            # Need 8 bytes before and at least 4 bytes after for header+id
            if pos < 8 or pos + 20 > len(data):
                pos += 16
                continue
            if pos in seen_positions:
                pos += 16
                continue
            seen_positions.add(pos)
            try:
                qpc = struct.unpack_from("<Q", data, pos - 8)[0]
                ev_id = struct.unpack_from("<H", data, pos + 16)[0]
                ev_version_opcode = struct.unpack_from("<H", data, pos + 18)[0]
                # Heuristic sanity: discard matches where the QPC is wildly
                # out of band (e.g. > 2^60). Real QPCs in a single trace
                # cluster within a few hours' worth of ticks.
                if qpc > (1 << 60):
                    pos += 16
                    continue
                # Payload: grab the next 64 bytes after the event header for
                # detection-pattern matching downstream.
                payload = data[pos + 20: min(pos + 84, len(data))]
                events.append({
                    "qpc": qpc,
                    "provider": name,
                    "id": ev_id,
                    "level": (ev_version_opcode >> 8) & 0xFF or 4,
                    "opcode": ev_version_opcode & 0xFF,
                    "payload": payload,
                })
            except struct.error:
                pass
            pos += 16
    # Sort by QPC so caller can derive duration from min/max
    events.sort(key=lambda e: e["qpc"])
    return events


def _decode_roam_rssi(payload: bytes) -> int:
    """Extract RSSI (signed dBm) from a ROAM_DECISION (20025) event payload.
    The RSSI is a signed 32-bit int at the last 4 bytes of the payload."""
    if len(payload) >= 4:
        rssi_raw = struct.unpack_from("<i", payload, len(payload) - 4)[0]
        if -120 <= rssi_raw <= 0:
            return rssi_raw
    return 0


def parse_etl(filepath: str) -> TraceAnalysis:
    """Parse a Windows ETL trace file and extract network/WiFi events.

    Works entirely from the binary ETL structure — no Windows tools required.
    Extracts events from all known networking and WiFi providers.
    """
    filepath = os.path.abspath(filepath)
    filesize = os.path.getsize(filepath)
    result = TraceAnalysis(
        file_path=filepath,
        file_type="etl",
        file_size=filesize,
    )

    try:
        with open(filepath, "rb") as f:
            alldata = f.read()
    except (OSError, IOError) as e:
        result.errors.append(f"Failed to read ETL file: {e}")
        return result

    if len(alldata) < 524288:
        result.errors.append("ETL file too small — may be empty or corrupt")
        return result

    # ── Read logfile header (buffer 0) ────────────────────────────────────
    BUF_SIZE = struct.unpack_from("<I", alldata, 0)[0]
    if BUF_SIZE == 0 or BUF_SIZE > len(alldata):
        BUF_SIZE = 524288  # fallback

    # PerfFreq and start/end FILETIME from logfile header
    perf_freq = 10_000_000  # default
    start_ft = 0
    end_ft = 0

    # The logfile header is the first event in buffer 0; scan for FILETIME pairs
    for base in range(0x30, min(0x200, BUF_SIZE - 16), 4):
        ft1 = struct.unpack_from("<Q", alldata, base)[0]
        ft2 = struct.unpack_from("<Q", alldata, base + 8)[0]
        dt1 = _filetime_to_datetime(ft1)
        dt2 = _filetime_to_datetime(ft2)
        if dt1 and dt2:
            start_ft = ft1
            # Check if next 8 bytes is PerfFreq
            pf_candidate = struct.unpack_from("<Q", alldata, base + 8)[0]
            pf_candidate2 = struct.unpack_from("<Q", alldata, base + 16)[0]
            if 1_000_000 <= pf_candidate2 <= 100_000_000:
                perf_freq = pf_candidate2
                end_ft_candidate = struct.unpack_from("<Q", alldata, base + 24)[0]
                end_dt = _filetime_to_datetime(end_ft_candidate)
                if end_dt:
                    end_ft = end_ft_candidate
            elif 1_000_000 <= pf_candidate <= 100_000_000:
                perf_freq = pf_candidate
            break

    # Better header parse: look for specific offsets (common pattern)
    for candidate_off in [0x160, 0x148, 0x130]:
        if candidate_off + 24 < BUF_SIZE:
            ft = struct.unpack_from("<Q", alldata, candidate_off)[0]
            pf = struct.unpack_from("<Q", alldata, candidate_off + 8)[0]
            dt = _filetime_to_datetime(ft)
            if dt and 1_000_000 <= pf <= 100_000_000:
                start_ft = ft
                perf_freq = pf
                end_ft_c = struct.unpack_from("<Q", alldata, candidate_off + 16)[0]
                end_dt = _filetime_to_datetime(end_ft_c)
                if end_dt:
                    end_ft = end_ft_c
                break

    result.trace_start = _filetime_to_datetime(start_ft) if start_ft else None
    result.trace_end = _filetime_to_datetime(end_ft) if end_ft else None
    if result.trace_start and result.trace_end:
        result.duration_sec = (result.trace_end - result.trace_start).total_seconds()

    # ── Walk all buffers → extract events from known providers ────────────
    num_buffers = len(alldata) // BUF_SIZE
    all_raw_events: List[dict] = []
    provider_counts: Dict[str, int] = Counter()
    all_driver_qpcs: List[int] = []  # for driver telemetry timing
    # Track compressed-header events. Win11 24H2 enables
    # EVENT_HEADER_FLAG_HEADER_COMPRESSED (0x4000) by default on most
    # providers — the GUID is a reference to a cached table, not literal,
    # so the classic offset+24..+40 read produces garbage. Counting these
    # gives us a credible "ETL is mostly compressed and we can't decode
    # it" message instead of silently returning nothing useful.
    compressed_event_count = 0
    classic_event_count = 0

    for buf_idx in range(num_buffers):
        buf_start = buf_idx * BUF_SIZE
        if buf_start + 48 > len(alldata):
            break
        buf = alldata[buf_start: buf_start + BUF_SIZE]
        b_size = struct.unpack_from("<I", buf, 0)[0]
        saved_off = struct.unpack_from("<I", buf, 4)[0]
        if b_size == 0 or saved_off <= 48:
            continue
        if b_size > BUF_SIZE:
            b_size = BUF_SIZE

        offset = 48
        limit = min(saved_off, b_size)
        while offset < limit - 50:
            ev_size = struct.unpack_from("<H", buf, offset)[0]
            if ev_size < 50 or ev_size > b_size:
                break

            # EVENT_HEADER.Flags at offset+2. EVENT_HEADER_FLAG_HEADER_COMPRESSED
            # is 0x4000. When set, the GUID at offset+24 is a reference into
            # a per-trace cached table (not a literal GUID) and the classic
            # offset+24..+40 read produces nonsense.
            ev_flags = struct.unpack_from("<H", buf, offset + 2)[0]
            if ev_flags & 0x4000:
                compressed_event_count += 1
                offset += ev_size
                offset = (offset + 7) & ~7
                continue
            classic_event_count += 1

            ev_ts = struct.unpack_from("<Q", buf, offset + 16)[0]
            provider = bytes(buf[offset + 24: offset + 40])
            ev_id = struct.unpack_from("<H", buf, offset + 40)[0]
            ev_level = buf[offset + 44]
            ev_opcode = buf[offset + 45]

            provider_name = PROVIDER_NAMES.get(provider)
            if provider_name and ev_ts > 0:
                payload = bytes(buf[offset + 80: offset + ev_size]) if offset + ev_size <= len(buf) else b""

                # Skip boring WLAN-Driver periodic telemetry (events 0-3)
                if provider_name == "WLAN-Driver" and ev_id <= 3:
                    all_driver_qpcs.append(ev_ts)
                    provider_counts["WLAN-Driver-Telemetry"] = provider_counts.get("WLAN-Driver-Telemetry", 0) + 1
                    offset += ev_size
                    offset = (offset + 7) & ~7
                    continue

                all_raw_events.append({
                    "qpc": ev_ts,
                    "provider": provider_name,
                    "id": ev_id,
                    "level": ev_level,
                    "opcode": ev_opcode,
                    "payload": payload,
                })
                provider_counts[provider_name] = provider_counts.get(provider_name, 0) + 1

            offset += ev_size
            offset = (offset + 7) & ~7

    result.provider_counts = dict(provider_counts)

    # Surface the compressed/classic ratio so the user knows whether the
    # parser's silence means "no relevant events" or "the parser can't read
    # this trace because Win11 24H2 compressed all the headers."
    total_events = compressed_event_count + classic_event_count
    if total_events > 0:
        result.provider_counts["__ETL-Events-Total"] = total_events
        result.provider_counts["__ETL-Events-Classic"] = classic_event_count
        result.provider_counts["__ETL-Events-Compressed-Header"] = compressed_event_count

    # ── Hybrid scan-for-known-providers fallback ───────────────────────────
    # On Win11 24H2 ETL traces, the classic walker misaligns and ends up
    # reading garbage from mid-payload — Sift used to report 6 WLAN-AutoConfig
    # events when the file actually contains 3,272 of them. Confirmed by
    # byte-scanning for known provider GUIDs at any alignment.
    #
    # We always run the scan and merge with the classic walker's results,
    # deduping by (provider, qpc) so we don't double-count when both paths
    # see the same event.
    scan_events = _scan_etl_for_known_providers(alldata, perf_freq)
    if scan_events:
        seen = {(e["provider"], e["qpc"]) for e in all_raw_events}
        added = 0
        for ev in scan_events:
            key = (ev["provider"], ev["qpc"])
            if key in seen:
                continue
            seen.add(key)
            all_raw_events.append(ev)
            provider_counts[ev["provider"]] = provider_counts.get(ev["provider"], 0) + 1
            added += 1
        if added:
            result.provider_counts = dict(provider_counts)
            result.provider_counts["__Scan-Recovered-Events"] = added

    if not all_raw_events:
        # If most events have compressed headers, say so explicitly. This is
        # the Win11 24H2 default and is not a Sift bug — it requires
        # manifest-aware decoding that classic ETL parsers don't do.
        if compressed_event_count > 10 and compressed_event_count >= classic_event_count * 4:
            result.errors.append(
                f"ETL contains {compressed_event_count:,} compressed-header "
                f"events (EVENT_HEADER_FLAG_HEADER_COMPRESSED 0x4000) and only "
                f"{classic_event_count:,} classic events. Win11 24H2 enables "
                f"this format by default. The classic-format extractor in "
                f"parse_etl cannot decode compressed headers; use 'netsh "
                f"trace convert input=<file>.etl output=<file>.txt dump=TXT' "
                f"on a Windows host to convert, or fall back to System.evtx "
                f"(same WLAN-AutoConfig events live there)."
            )
        else:
            result.errors.append("No recognized network/WiFi events found in ETL file")
        # Still report driver telemetry count
        if all_driver_qpcs:
            result.provider_counts["WLAN-Driver-Telemetry"] = len(all_driver_qpcs)
            result.duration_sec = max(result.duration_sec,
                                       (max(all_driver_qpcs) - min(all_driver_qpcs)) / perf_freq)
        return result

    # Sort all events by QPC timestamp
    all_raw_events.sort(key=lambda e: e["qpc"])
    first_qpc = all_raw_events[0]["qpc"]
    last_qpc = all_raw_events[-1]["qpc"]

    # If we also have driver telemetry, extend the time range
    if all_driver_qpcs:
        first_qpc = min(first_qpc, min(all_driver_qpcs))
        last_qpc = max(last_qpc, max(all_driver_qpcs))

    trace_duration = (last_qpc - first_qpc) / perf_freq
    result.duration_sec = max(result.duration_sec, trace_duration)

    # ── Convert raw events → TraceEvent objects ──────────────────────────
    for raw in all_raw_events:
        rel_sec = (raw["qpc"] - first_qpc) / perf_freq
        prov = raw["provider"]
        eid = raw["id"]
        lvl = TraceEventLevel.from_int(raw["level"])

        # Determine event name
        if prov == "WLAN-AutoConfig":
            name = _AC_EVENT_NAMES.get(eid, f"AC-Event-{eid}")
        elif prov == "WLAN-Driver":
            name = f"Driver-Event-{eid}"
        else:
            name = f"{prov}-{eid}"

        # Decode message from payload
        payload = raw["payload"]
        msg_parts = []
        strings = _extract_utf16le_strings(payload)
        if strings:
            msg_parts.extend(strings)

        # Special decoding for known event types
        if prov == "WLAN-AutoConfig":
            if eid == 20014:  # Connection-State
                sig = _decode_conn_state_signal(payload)
                if sig > 0:
                    msg_parts.append(f"signal={sig}%")
                    result.signal_samples.append(SignalSample(
                        relative_sec=rel_sec, signal_pct=sig,
                    ))
            elif eid == 20025:  # Roam-Decision
                rssi = _decode_roam_rssi(payload)
                if rssi != 0:
                    msg_parts.append(f"RSSI={rssi}dBm")
                result.roaming_count += 1
            elif eid == 11003:  # Connect-Failed
                result.disconnect_count += 1
            elif eid == 11004:  # Disconnect
                result.disconnect_count += 1
            elif eid == 14054:  # Scan
                result.scan_count += 1
            elif eid in (21010, 21015, 21055, 21057):  # Security events
                result.auth_count += 1
            elif eid == 11001:  # Connect-Attempt
                pass
            elif eid == 11002:  # Connect-Success
                pass

            # Extract SSIDs and BSSIDs
            for s in strings:
                if re.match(r"^[A-Za-z0-9_\-. ]{1,32}$", s) and s not in (
                    "Intel(R) Wi-Fi 6E AX211 160MHz",
                    "Microsoft Wi-Fi Direct Virtual Adapter",
                ) and "Wi-Fi" not in s and "Intel" not in s and "Microsoft" not in s:
                    result.ssids_seen.add(s)
                if re.match(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$", s):
                    result.bssids_seen.add(s.upper())

        # Determine adapter name from payload strings
        for s in strings:
            if "Wi-Fi" in s and "160MHz" in s:
                result.adapter_name = s
            elif "Wireless" in s and "Adapter" in s:
                result.adapter_name = s

        msg = "; ".join(msg_parts) if msg_parts else ""
        ev = TraceEvent(
            timestamp=None,  # Will populate below if we have reference time
            relative_sec=rel_sec,
            provider=prov,
            event_id=eid,
            event_name=name,
            level=lvl,
            message=msg,
            raw_payload=payload,
        )
        result.events.append(ev)
        result.event_counts[name] = result.event_counts.get(name, 0) + 1

    # ── Populate wall-clock timestamps if we have a reference ─────────────
    if result.trace_start:
        for ev in result.events:
            ev.timestamp = result.trace_start + datetime.timedelta(seconds=ev.relative_sec)
        if result.events:
            result.trace_end = result.events[-1].timestamp

    # ── Build WiFi sessions from connect/disconnect event sequences ───────
    _build_wifi_sessions(result)

    # ── Also search for BSSIDs in the raw binary ─────────────────────────
    # MAC pattern in UTF-16LE: XX:XX:XX:XX:XX:XX
    mac_re = re.compile(rb"(?:[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})")
    for m in mac_re.finditer(alldata[:min(len(alldata), 4 * 1024 * 1024)]):
        try:
            mac = m.group().decode("ascii").upper()
            # Skip broadcast, multicast, and all-zeros
            if mac not in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
                result.bssids_seen.add(mac)
        except UnicodeDecodeError:
            pass

    # Also search UTF-16LE encoded MACs
    mac16_re = re.compile(
        rb"[0-9A-Fa-f]\x00[0-9A-Fa-f]\x00:\x00"
        rb"[0-9A-Fa-f]\x00[0-9A-Fa-f]\x00:\x00"
        rb"[0-9A-Fa-f]\x00[0-9A-Fa-f]\x00:\x00"
        rb"[0-9A-Fa-f]\x00[0-9A-Fa-f]\x00:\x00"
        rb"[0-9A-Fa-f]\x00[0-9A-Fa-f]\x00:\x00"
        rb"[0-9A-Fa-f]\x00[0-9A-Fa-f]\x00"
    )
    for m in mac16_re.finditer(alldata[:min(len(alldata), 4 * 1024 * 1024)]):
        try:
            mac = m.group().decode("utf-16-le").upper()
            if mac not in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
                result.bssids_seen.add(mac)
        except (UnicodeDecodeError, struct.error):
            pass

    # ── Extract SSID references from wide strings in the whole file ───────
    ssid_strings = set()

    # Use enterprise config SSID patterns if available
    try:
        from .enterprise_config import get_enterprise_config
        ecfg = get_enterprise_config()
        ssid_byte_patterns = ecfg._ssid_bytes_patterns
    except Exception:
        ssid_byte_patterns = []

    # Scan for configured SSID patterns
    scan_limit = min(len(alldata), 4 * 1024 * 1024)
    for pat in ssid_byte_patterns:
        for m in re.finditer(re.escape(pat), alldata[:scan_limit]):
            start = m.start()
            chars = []
            i = start
            while i < min(start + 64, len(alldata) - 1):
                c = struct.unpack_from("<H", alldata, i)[0]
                if 0x20 <= c <= 0x7E:
                    chars.append(chr(c))
                    i += 2
                else:
                    break
            if chars:
                s = "".join(chars)
                if len(s) <= 32 and not any(c in s for c in "/\\:"):
                    ssid_strings.add(s)

    # Generic SSID extraction: look for WLAN profile XML SSID references
    # Pattern: <name>SSID</name> or <SSID>...</SSID> in UTF-16LE
    ssid_xml_re = re.compile(rb"<\x00n\x00a\x00m\x00e\x00>\x00(.{2,64}?)\x00<\x00/\x00n\x00a\x00m\x00e\x00>", re.DOTALL)
    for m in ssid_xml_re.finditer(alldata[:scan_limit]):
        try:
            candidate = m.group(1).decode("utf-16-le", errors="ignore").strip()
            # Filter to reasonable SSID names (printable, not too long, no XML)
            if 1 <= len(candidate) <= 32 and candidate.isprintable() and "<" not in candidate:
                ssid_strings.add(candidate)
        except (UnicodeDecodeError, struct.error):
            pass

    result.ssids_seen.update(ssid_strings)

    # ── Count notification types from wide strings ────────────────────────
    _count_wlan_notifications(alldata, result)

    return result


def _count_wlan_notifications(data: bytes, result: TraceAnalysis) -> None:
    """Scan the raw ETL data for wlan_notification_* UTF-16LE strings
    and count them for the summary."""
    notification_map = {
        b"w\x00l\x00a\x00n\x00_\x00n\x00o\x00t\x00i\x00f\x00i\x00c\x00a\x00t\x00i\x00o\x00n\x00_\x00m\x00s\x00m\x00_\x00r\x00o\x00a\x00m\x00i\x00n\x00g\x00_\x00s\x00t\x00a\x00r\x00t\x00": "roaming_start",
        b"w\x00l\x00a\x00n\x00_\x00n\x00o\x00t\x00i\x00f\x00i\x00c\x00a\x00t\x00i\x00o\x00n\x00_\x00m\x00s\x00m\x00_\x00r\x00o\x00a\x00m\x00i\x00n\x00g\x00_\x00e\x00n\x00d\x00": "roaming_end",
        b"w\x00l\x00a\x00n\x00_\x00n\x00o\x00t\x00i\x00f\x00i\x00c\x00a\x00t\x00i\x00o\x00n\x00_\x00m\x00s\x00m\x00_\x00s\x00i\x00g\x00n\x00a\x00l\x00_\x00q\x00u\x00a\x00l\x00i\x00t\x00y\x00_\x00c\x00h\x00a\x00n\x00g\x00e\x00": "signal_quality_change",
        b"w\x00l\x00a\x00n\x00_\x00n\x00o\x00t\x00i\x00f\x00i\x00c\x00a\x00t\x00i\x00o\x00n\x00_\x00m\x00s\x00m\x00_\x00l\x00i\x00n\x00k\x00_\x00s\x00t\x00a\x00t\x00e\x00_\x00c\x00h\x00a\x00n\x00g\x00e\x00": "link_state_change",
    }

    # Use faster approach: encode search strings and count
    for search_bytes, name in notification_map.items():
        count = data.count(search_bytes)
        if count:
            result.event_counts[f"msm_{name}"] = count

    # Also count association_completed, port_up/down, authenticating
    for suffix in ["private_association_completed", "private_port_up", "private_port_down",
                    "authenticating"]:
        encoded = ("wlan_notification_msm_" + suffix).encode("utf-16-le")
        count = data.count(encoded)
        if count:
            result.event_counts[f"msm_{suffix}"] = count

    # Scan complete
    scan_complete_encoded = "wlan_notification_acm_scan_complete".encode("utf-16-le")
    count = data.count(scan_complete_encoded)
    if count:
        result.event_counts["acm_scan_complete"] = count
        result.scan_count = max(result.scan_count, count)


def _build_wifi_sessions(result: TraceAnalysis) -> None:
    """Build WiFi session objects from the event sequence."""
    # Look for connect/disconnect event pairs
    current_session: Optional[Dict] = None

    for ev in result.events:
        if ev.provider != "WLAN-AutoConfig":
            continue

        if ev.event_id == 11001:  # Connect-Attempt
            current_session = {
                "start_sec": ev.relative_sec,
                "ssid": "",
                "bssid": "",
            }
            for s in _extract_utf16le_strings(ev.raw_payload):
                if re.match(r"^[A-Za-z0-9_\-. ]{1,32}$", s) and "Wi-Fi" not in s and "Intel" not in s:
                    current_session["ssid"] = s
                    break

        elif ev.event_id == 11002:  # Connect-Success
            if current_session:
                sess = TraceSession(
                    start_sec=current_session["start_sec"],
                    end_sec=ev.relative_sec,
                    ssid=current_session.get("ssid", ""),
                    status="connected",
                )
                result.sessions.append(sess)
                current_session = None

        elif ev.event_id == 11003:  # Connect-Failed
            if current_session:
                sess = TraceSession(
                    start_sec=current_session["start_sec"],
                    end_sec=ev.relative_sec,
                    ssid=current_session.get("ssid", ""),
                    status="failed",
                )
                result.sessions.append(sess)
                current_session = None

        elif ev.event_id == 11004:  # Disconnect
            sess = TraceSession(
                start_sec=ev.relative_sec - 1,  # approximate
                end_sec=ev.relative_sec,
                status="disconnected",
            )
            result.sessions.append(sess)

    # If no explicit connect/disconnect events, build sessions from security events
    if not result.sessions:
        sec_bursts = []
        current_burst_start = None
        last_sec_time = None
        for ev in result.events:
            if ev.provider == "WLAN-AutoConfig" and ev.event_id in (21010, 21015, 21055, 21057):
                if current_burst_start is None:
                    current_burst_start = ev.relative_sec
                last_sec_time = ev.relative_sec
            elif current_burst_start is not None and ev.relative_sec - last_sec_time > 5:
                sec_bursts.append((current_burst_start, last_sec_time))
                current_burst_start = None
        if current_burst_start is not None:
            sec_bursts.append((current_burst_start, last_sec_time))

        for start, end in sec_bursts:
            sess = TraceSession(
                start_sec=start,
                end_sec=end,
                status="re-auth",
            )
            result.sessions.append(sess)


# ──────────────────────────────────────────────────────────────────────────────
#  PCAP / PCAPNG PARSER
# ──────────────────────────────────────────────────────────────────────────────

def parse_pcap(filepath: str) -> TraceAnalysis:
    """Parse a pcap or pcapng file for network connection analysis.

    Extracts: DNS queries/responses, TCP connection stats (SYN/RST/FIN),
    TLS handshakes, and Zscaler-related traffic patterns.

    Uses tshark if available, otherwise falls back to basic binary parsing.
    """
    filepath = os.path.abspath(filepath)
    filesize = os.path.getsize(filepath)
    ext = Path(filepath).suffix.lower()
    result = TraceAnalysis(
        file_path=filepath,
        file_type="pcapng" if ext == ".pcapng" else "pcap",
        file_size=filesize,
    )

    # Try tshark first (most reliable)
    tshark_path = _find_tshark()
    if tshark_path:
        _parse_pcap_with_tshark(filepath, tshark_path, result)
    else:
        _parse_pcap_binary(filepath, result)

    return result


def _find_tshark() -> Optional[str]:
    """Find tshark binary on the system (cross-platform)."""
    import shutil
    # shutil.which is cross-platform and searches PATH on all OSes
    found = shutil.which("tshark")
    if found:
        return found

    # Common install paths by platform
    if sys.platform == "win32":
        candidates = [
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"),
                         "Wireshark", "tshark.exe"),
            os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                         "Wireshark", "tshark.exe"),
        ]
    else:
        candidates = [
            "/usr/bin/tshark", "/usr/local/bin/tshark",
            "/usr/sbin/tshark", "/opt/homebrew/bin/tshark",
        ]
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def _parse_pcap_with_tshark(filepath: str, tshark: str, result: TraceAnalysis) -> None:
    """Use tshark to extract DNS, TCP, and TLS info from a pcap file."""
    try:
        # Get capture duration and packet count
        r = subprocess.run(
            [tshark, "-r", filepath, "-q", "-z", "io,stat,0"],
            capture_output=True, text=True, timeout=120,
        )
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                if "Duration:" in line:
                    m = re.search(r"Duration:\s*([\d.]+)", line)
                    if m:
                        result.duration_sec = float(m.group(1))

        # Extract DNS queries
        r = subprocess.run(
            [tshark, "-r", filepath, "-Y", "dns.qry.name", "-T", "fields",
             "-e", "frame.time_relative", "-e", "dns.qry.name", "-e", "dns.a",
             "-e", "dns.flags.rcode"],
            capture_output=True, text=True, timeout=120,
        )
        if r.returncode == 0:
            for line in r.stdout.strip().splitlines():
                parts = line.split("\t")
                if len(parts) >= 2:
                    result.dns_queries.append({
                        "time": float(parts[0]) if parts[0] else 0,
                        "name": parts[1],
                        "answer": parts[2] if len(parts) > 2 else "",
                        "rcode": parts[3] if len(parts) > 3 else "",
                    })

        # Extract TCP connection summaries
        r = subprocess.run(
            [tshark, "-r", filepath, "-q", "-z", "conv,tcp"],
            capture_output=True, text=True, timeout=120,
        )
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                if "<->" in line:
                    result.tcp_connections.append({"summary": line.strip()})

        # Extract TLS handshakes (Client Hello SNI)
        r = subprocess.run(
            [tshark, "-r", filepath, "-Y", "tls.handshake.type==1",
             "-T", "fields", "-e", "frame.time_relative",
             "-e", "tls.handshake.extensions_server_name",
             "-e", "ip.dst"],
            capture_output=True, text=True, timeout=120,
        )
        if r.returncode == 0:
            for line in r.stdout.strip().splitlines():
                parts = line.split("\t")
                if len(parts) >= 2:
                    result.tls_handshakes.append({
                        "time": float(parts[0]) if parts[0] else 0,
                        "sni": parts[1],
                        "dst": parts[2] if len(parts) > 2 else "",
                    })

        # Get first/last packet timestamps
        r = subprocess.run(
            [tshark, "-r", filepath, "-T", "fields",
             "-e", "frame.time_epoch", "-c", "1"],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode == 0 and r.stdout.strip():
            try:
                ts = float(r.stdout.strip())
                result.trace_start = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
            except (ValueError, OSError):
                pass

    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        result.errors.append(f"tshark error: {e}")

    # Emit unified TraceEvents from the structured data tshark gave us so
    # the report's "Events" card and the master timeline aren't empty.
    # Mirrors the binary fallback's emission logic in _process_raw_packets
    # (Capture-Summary + per-DNS + per-TLS, capped at 200 each).
    _emit_pcap_events_from_tshark(result)


def _emit_pcap_events_from_tshark(result: TraceAnalysis) -> None:
    """Convert the structured tshark output into TraceEvents + provider_counts.

    The tshark path populates ``dns_queries`` / ``tcp_connections`` /
    ``tls_handshakes`` directly, but the report and master timeline
    consume ``result.events`` / ``result.provider_counts``. Without this
    bridge the unified event stream is empty even on captures that
    parsed cleanly.
    """
    n_dns = len(result.dns_queries)
    n_tcp = len(result.tcp_connections)
    n_tls = len(result.tls_handshakes)

    if n_dns:
        result.provider_counts["DNS"] = n_dns
    if n_tcp:
        result.provider_counts["TCP"] = n_tcp
    if n_tls:
        result.provider_counts["TLS"] = n_tls

    if n_dns + n_tcp + n_tls == 0:
        return  # nothing tshark gave us — leave events empty

    # Capture-summary event
    parts = []
    if n_dns: parts.append(f"DNS:{n_dns}")
    if n_tcp: parts.append(f"TCP-conv:{n_tcp}")
    if n_tls: parts.append(f"TLS:{n_tls}")
    result.events.append(TraceEvent(
        timestamp=result.trace_start, relative_sec=0, provider="pcap",
        event_id=0, event_name="Capture-Summary",
        level=TraceEventLevel.INFO,
        message=" ".join(parts),
    ))

    # DNS events (cap matches binary path)
    for dns in result.dns_queries[:200]:
        rcode = str(dns.get("rcode", "")).strip()
        # tshark emits numeric rcodes; 3 = NXDOMAIN per RFC 1035
        is_nx = rcode in ("3", "NXDOMAIN")
        result.events.append(TraceEvent(
            timestamp=None, relative_sec=dns.get("time", 0), provider="DNS",
            event_id=0,
            event_name=f"DNS-{'Response' if dns.get('answer') else 'Query'}",
            level=TraceEventLevel.WARNING if is_nx else TraceEventLevel.INFO,
            message=f"{dns.get('name','')} → {dns.get('answer','')} [{rcode}]",
        ))

    # TLS Client-Hello events (cap matches binary path)
    for tls in result.tls_handshakes[:200]:
        sni = tls.get("sni", "")
        is_zscaler = any(z in sni for z in
                         ("zscaler", "zscloud", "zpath", "zdx", "zscalertwo"))
        result.events.append(TraceEvent(
            timestamp=None, relative_sec=tls.get("time", 0), provider="TLS",
            event_id=0, event_name="TLS-ClientHello",
            level=TraceEventLevel.INFO,
            message=(f"SNI: {sni} → {tls.get('dst','')}"
                     f"{'  [Zscaler]' if is_zscaler else ''}"),
        ))


def _parse_pcap_binary(filepath: str, result: TraceAnalysis) -> None:
    """Full binary pcap/pcapng parsing with IP, TCP, UDP, DNS, TLS decoding."""
    try:
        with open(filepath, "rb") as f:
            data = f.read()

        if len(data) < 8:
            result.errors.append("File too small to be a valid capture")
            return

        magic = data[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
            result.file_type = "pcap"
            _parse_pcap_classic(data, magic, result)
        elif magic == b"\x0a\x0d\x0d\x0a":
            result.file_type = "pcapng"
            _parse_pcapng_blocks(data, result)
        else:
            result.errors.append("Unrecognized pcap/pcapng magic bytes")
            return

    except (OSError, struct.error) as e:
        result.errors.append(f"Binary pcap parse error: {e}")


def _parse_pcap_classic(data: bytes, magic: bytes, result: TraceAnalysis) -> None:
    """Parse classic pcap format."""
    if len(data) < 24:
        return
    endian = "<" if magic == b"\xd4\xc3\xb2\xa1" else ">"
    snaplen = struct.unpack_from(f"{endian}I", data, 16)[0]
    link_type = struct.unpack_from(f"{endian}I", data, 20)[0]

    packets: list = []
    offset = 24
    while offset + 16 <= len(data):
        ts_sec = struct.unpack_from(f"{endian}I", data, offset)[0]
        ts_usec = struct.unpack_from(f"{endian}I", data, offset + 4)[0]
        incl_len = struct.unpack_from(f"{endian}I", data, offset + 8)[0]
        if incl_len > 1 << 24:
            break
        pkt_data = data[offset + 16: offset + 16 + incl_len] if offset + 16 + incl_len <= len(data) else b""
        ts = ts_sec + ts_usec / 1_000_000
        packets.append((ts, pkt_data, link_type))
        offset += 16 + incl_len
        if offset > len(data):
            break

    _process_raw_packets(packets, result)


def _parse_pcapng_blocks(data: bytes, result: TraceAnalysis) -> None:
    """Parse pcapng blocks per RFC pcapng-02.

    Handles:
      • Multiple Section Header Blocks (each may be a different byte order)
      • Per-interface link type AND per-interface time resolution
      • Block 0x00000001  Interface Description (IDB)
      • Block 0x00000002  Packet (deprecated, but still seen)
      • Block 0x00000003  Simple Packet
      • Block 0x00000004  Name Resolution (parsed for completeness, no events)
      • Block 0x00000005  Interface Statistics (skipped — capture-time stats)
      • Block 0x00000006  Enhanced Packet (most common)
      • Block 0x0A0D0D0A  Section Header (resets per-section state)

    Each section gets a fresh interface table because section boundaries
    invalidate prior IDB indices. Endianness is per-section: the SHB's
    byte-order magic at offset+8 tells us how to read THIS section's
    blocks. A new SHB inside the file resets everything.
    """
    # The first SHB always starts at offset 0 with the palindromic
    # block_type 0x0A0D0D0A, which reads the same in both byte orders.
    if len(data) < 12 or data[:4] != b"\x0a\x0d\x0d\x0a":
        result.errors.append("pcapng: missing SHB magic at offset 0")
        return

    packets: list = []
    interfaces: Dict[int, Dict] = {}    # if_id → {link_type, ts_resol}
    endian = "<"                        # set by SHB
    offset = 0

    while offset + 12 <= len(data):
        # block_type for SHB (0x0A0D0D0A) is a palindromic magic that
        # reads the same in either byte order; for everything else, we
        # read in the section's currently-chosen endian.
        block_type = struct.unpack_from("<I", data, offset)[0]
        # Peek the byte-order magic if this is an SHB so we can pick the
        # correct endian BEFORE reading block_len. The first SHB in a
        # big-endian file would otherwise look like a corrupt block.
        if block_type == 0x0A0D0D0A and offset + 12 <= len(data):
            bom_le = struct.unpack_from("<I", data, offset + 8)[0]
            bom_be = struct.unpack_from(">I", data, offset + 8)[0]
            if bom_le == 0x1A2B3C4D:
                endian = "<"
            elif bom_be == 0x1A2B3C4D:
                endian = ">"
        block_len = struct.unpack_from(f"{endian}I", data, offset + 4)[0]
        if block_len < 12 or block_len > len(data) - offset:
            # Malformed block. Log once and abort the parse — continuing
            # would likely produce garbage.
            result.errors.append(
                f"pcapng: invalid block at offset {offset}: "
                f"type=0x{block_type:08x} len={block_len}")
            break

        # Block layout: type(4) length(4) body(variable) length(4)
        # Body is block_len - 12 bytes, padded to 4-byte boundary.
        body_end = offset + block_len - 4
        body = data[offset + 8: body_end]

        if block_type == 0x0A0D0D0A:
            # Section Header Block — determine byte order, reset interfaces.
            if len(body) >= 4:
                bom = struct.unpack_from("<I", body, 0)[0]
                if bom == 0x1A2B3C4D:
                    endian = "<"
                elif bom == 0x4D3C2B1A:
                    endian = ">"
                else:
                    result.errors.append(
                        f"pcapng: unknown byte-order magic 0x{bom:08x} "
                        f"at offset {offset+8}")
                # Re-read block_len with the correct endian (the first SHB
                # we read assumed little-endian; if it was actually
                # big-endian, the length is wrong).
                block_len = struct.unpack_from(
                    f"{endian}I", data, offset + 4)[0]
                if (block_len < 12
                        or block_len > len(data) - offset):
                    result.errors.append(
                        f"pcapng: SHB length corrupt after BOM (offset {offset})")
                    break
                # Each section has independent interface mapping
                interfaces = {}

        elif block_type == 0x00000001:
            # Interface Description Block
            if len(body) >= 8:
                link_type = struct.unpack_from(f"{endian}H", body, 0)[0]
                # snaplen at offset 4 (uint32) — not stored
                if_id = len(interfaces)
                # Default ts_resol = 1e6 (microseconds) per pcapng spec
                ts_resol = 1_000_000
                # Walk options for if_tsresol (option code 9)
                opt_off = 8
                while opt_off + 4 <= len(body):
                    opt_code = struct.unpack_from(f"{endian}H", body, opt_off)[0]
                    opt_len = struct.unpack_from(f"{endian}H", body, opt_off + 2)[0]
                    if opt_code == 0:    # opt_endofopt
                        break
                    if opt_code == 9 and opt_len >= 1:    # if_tsresol
                        resol_byte = body[opt_off + 4]
                        # MSB set = 2^(LSBs); else 10^(LSBs)
                        if resol_byte & 0x80:
                            ts_resol = 2 ** (resol_byte & 0x7F)
                        else:
                            ts_resol = 10 ** resol_byte
                    opt_off += 4 + ((opt_len + 3) & ~3)
                interfaces[if_id] = {
                    "link_type": link_type,
                    "ts_resol": ts_resol,
                }

        elif block_type == 0x00000006:
            # Enhanced Packet Block (most common)
            if len(body) >= 20:
                if_id = struct.unpack_from(f"{endian}I", body, 0)[0]
                ts_hi = struct.unpack_from(f"{endian}I", body, 4)[0]
                ts_lo = struct.unpack_from(f"{endian}I", body, 8)[0]
                cap_len = struct.unpack_from(f"{endian}I", body, 12)[0]
                # orig_len at offset 16 — not stored
                pkt_data = (body[20: 20 + cap_len]
                            if 20 + cap_len <= len(body) else b"")
                raw_ts = (ts_hi << 32) | ts_lo
                iface = interfaces.get(if_id, {"link_type": 1,
                                                "ts_resol": 1_000_000})
                ts_resol = iface["ts_resol"] or 1_000_000
                ts_sec = raw_ts / ts_resol
                packets.append((ts_sec, pkt_data, iface["link_type"]))

        elif block_type == 0x00000003:
            # Simple Packet Block — no per-packet timestamp, link from IDB[0]
            if len(body) >= 4:
                orig_len = struct.unpack_from(f"{endian}I", body, 0)[0]
                cap_len = min(orig_len, len(body) - 4)
                pkt_data = body[4: 4 + cap_len]
                iface = interfaces.get(0, {"link_type": 1})
                packets.append((0.0, pkt_data, iface["link_type"]))

        elif block_type == 0x00000002:
            # Deprecated Packet Block — still seen in older captures.
            # Layout: if_id(2) drops_count(2) ts_hi(4) ts_lo(4) cap_len(4)
            # orig_len(4) packet_data...
            if len(body) >= 20:
                if_id = struct.unpack_from(f"{endian}H", body, 0)[0]
                ts_hi = struct.unpack_from(f"{endian}I", body, 4)[0]
                ts_lo = struct.unpack_from(f"{endian}I", body, 8)[0]
                cap_len = struct.unpack_from(f"{endian}I", body, 12)[0]
                pkt_data = (body[20: 20 + cap_len]
                            if 20 + cap_len <= len(body) else b"")
                raw_ts = (ts_hi << 32) | ts_lo
                iface = interfaces.get(if_id, {"link_type": 1,
                                                "ts_resol": 1_000_000})
                ts_sec = raw_ts / (iface["ts_resol"] or 1_000_000)
                packets.append((ts_sec, pkt_data, iface["link_type"]))

        elif block_type == 0x00000004:
            # Name Resolution Block — record_type uint16, record_len uint16,
            # record_value variable. Skipped: doesn't drive Sift events but
            # could in future surface forensic name-resolution context.
            pass

        elif block_type == 0x00000005:
            # Interface Statistics Block — capture-time counters
            # (received, dropped, accepted by filter, etc.). Useful for
            # detecting packet-drop scenarios but not yet wired into events.
            pass

        # Custom / unknown blocks: silently skip. Per spec, the reader is
        # expected to skip blocks it doesn't understand.

        offset += block_len

    _process_raw_packets(packets, result)


def _process_raw_packets(packets: list, result: TraceAnalysis) -> None:
    """Decode IP/TCP/UDP/DNS/TLS from raw packet data and populate result."""
    if not packets:
        return

    first_ts = packets[0][0]
    last_ts = packets[-1][0]
    if first_ts > 1_000_000_000:  # epoch timestamp
        try:
            result.trace_start = datetime.datetime.fromtimestamp(first_ts, tz=datetime.timezone.utc)
            result.trace_end = datetime.datetime.fromtimestamp(last_ts, tz=datetime.timezone.utc)
        except (OSError, ValueError):
            pass
    result.duration_sec = max(0, last_ts - first_ts)

    pkt_count = len(packets)
    proto_counts: Dict[str, int] = {}
    ip_convo: Dict[str, int] = {}  # "src->dst" -> byte count
    tcp_flags_count = {"SYN": 0, "SYN-ACK": 0, "RST": 0, "FIN": 0, "ACK": 0}
    dns_queries_found: list = []
    tls_snis_found: list = []
    anomalies: list = []
    port_counts: Dict[int, int] = {}
    retransmit_est = 0

    for ts_val, pkt, link_type in packets:
        rel_sec = ts_val - first_ts
        eth_off = 14 if link_type == 1 else 0  # Ethernet vs raw IP

        if len(pkt) < eth_off + 20:
            proto_counts["other"] = proto_counts.get("other", 0) + 1
            continue

        # Check ethertype if Ethernet
        if link_type == 1 and len(pkt) >= 14:
            ethertype = struct.unpack_from(">H", pkt, 12)[0]
            if ethertype == 0x0806:
                proto_counts["ARP"] = proto_counts.get("ARP", 0) + 1
                continue
            elif ethertype == 0x86DD:
                proto_counts["IPv6"] = proto_counts.get("IPv6", 0) + 1
                # Basic IPv6 — extract next header
                if len(pkt) >= eth_off + 40:
                    nh = pkt[eth_off + 6]
                    if nh == 6:
                        proto_counts["TCP"] = proto_counts.get("TCP", 0) + 1
                    elif nh == 17:
                        proto_counts["UDP"] = proto_counts.get("UDP", 0) + 1
                    elif nh == 58:
                        proto_counts["ICMPv6"] = proto_counts.get("ICMPv6", 0) + 1
                continue
            elif ethertype != 0x0800:
                proto_counts["other"] = proto_counts.get("other", 0) + 1
                continue

        # IPv4
        ip_start = eth_off
        if len(pkt) < ip_start + 20:
            continue
        ver_ihl = pkt[ip_start]
        if (ver_ihl >> 4) != 4:
            proto_counts["other"] = proto_counts.get("other", 0) + 1
            continue
        ihl = (ver_ihl & 0x0F) * 4
        total_len = struct.unpack_from(">H", pkt, ip_start + 2)[0]
        ip_proto = pkt[ip_start + 9]
        src_ip = ".".join(str(b) for b in pkt[ip_start + 12: ip_start + 16])
        dst_ip = ".".join(str(b) for b in pkt[ip_start + 16: ip_start + 20])
        pkt_size = total_len

        key = f"{src_ip}->{dst_ip}"
        ip_convo[key] = ip_convo.get(key, 0) + pkt_size

        l4_start = ip_start + ihl

        if ip_proto == 6:  # TCP
            proto_counts["TCP"] = proto_counts.get("TCP", 0) + 1
            if len(pkt) >= l4_start + 14:
                src_port = struct.unpack_from(">H", pkt, l4_start)[0]
                dst_port = struct.unpack_from(">H", pkt, l4_start + 2)[0]
                seq_num = struct.unpack_from(">I", pkt, l4_start + 4)[0]
                flags = pkt[l4_start + 13]
                port_counts[dst_port] = port_counts.get(dst_port, 0) + 1

                syn = bool(flags & 0x02)
                ack = bool(flags & 0x10)
                rst = bool(flags & 0x04)
                fin = bool(flags & 0x01)

                if syn and ack:
                    tcp_flags_count["SYN-ACK"] += 1
                elif syn:
                    tcp_flags_count["SYN"] += 1
                if rst:
                    tcp_flags_count["RST"] += 1
                    if rel_sec > 0:
                        anomalies.append((rel_sec, "WARNING",
                            f"TCP RST: {src_ip}:{src_port} → {dst_ip}:{dst_port}"))
                if fin:
                    tcp_flags_count["FIN"] += 1

                # DNS-over-TLS detection (port 853)
                if dst_port == 853 or src_port == 853:
                    proto_counts["DoT"] = proto_counts.get("DoT", 0) + 1

                # TLS Client Hello detection (port 443/853 or any, type 0x16, handshake 0x01)
                tcp_hdr_len = ((pkt[l4_start + 12] >> 4) * 4) if len(pkt) > l4_start + 12 else 20
                payload_start = l4_start + tcp_hdr_len
                if len(pkt) > payload_start + 6 and pkt[payload_start] == 0x16:
                    # TLS record
                    hs_type = pkt[payload_start + 5] if len(pkt) > payload_start + 5 else 0
                    if hs_type == 0x01:  # Client Hello
                        sni = _extract_tls_sni(pkt[payload_start:])
                        if sni:
                            tls_snis_found.append({
                                "time": rel_sec, "sni": sni,
                                "dst": f"{dst_ip}:{dst_port}",
                            })
                            result.tls_handshakes.append({
                                "time": rel_sec, "sni": sni, "dst": dst_ip,
                            })

        elif ip_proto == 17:  # UDP
            proto_counts["UDP"] = proto_counts.get("UDP", 0) + 1
            if len(pkt) >= l4_start + 8:
                src_port = struct.unpack_from(">H", pkt, l4_start)[0]
                dst_port = struct.unpack_from(">H", pkt, l4_start + 2)[0]
                port_counts[dst_port] = port_counts.get(dst_port, 0) + 1

                # DNS detection (port 53)
                if dst_port == 53 or src_port == 53:
                    proto_counts["DNS"] = proto_counts.get("DNS", 0) + 1
                    dns_payload = pkt[l4_start + 8:]
                    dns_info = _decode_dns(dns_payload, rel_sec)
                    if dns_info:
                        dns_queries_found.append(dns_info)
                        result.dns_queries.append(dns_info)
                # QUIC detection (UDP 443/80 with initial byte pattern)
                if dst_port in (443, 80) and len(pkt) > l4_start + 9:
                    udp_payload = pkt[l4_start + 8:]
                    if udp_payload and (udp_payload[0] & 0xC0) == 0xC0:
                        proto_counts["QUIC"] = proto_counts.get("QUIC", 0) + 1

        elif ip_proto == 1:  # ICMP
            proto_counts["ICMP"] = proto_counts.get("ICMP", 0) + 1
            if len(pkt) >= l4_start + 4:
                icmp_type = pkt[l4_start]
                if icmp_type == 3:  # Destination Unreachable
                    anomalies.append((rel_sec, "WARNING",
                        f"ICMP Destination Unreachable from {src_ip} → {dst_ip}"))
                elif icmp_type == 11:  # Time Exceeded
                    anomalies.append((rel_sec, "WARNING",
                        f"ICMP Time Exceeded from {src_ip}"))
        else:
            proto_counts[f"IP-proto-{ip_proto}"] = proto_counts.get(f"IP-proto-{ip_proto}", 0) + 1

    # ── Populate result ──
    result.event_counts["total_packets"] = pkt_count
    for proto, cnt in proto_counts.items():
        result.provider_counts[proto] = cnt
        result.event_counts[proto] = cnt

    # TCP connection anomalies
    if tcp_flags_count["SYN"] > 0 and tcp_flags_count["SYN-ACK"] == 0:
        anomalies.append((0, "CRITICAL",
            f"All {tcp_flags_count['SYN']} TCP SYNs unanswered — no connectivity"))
    elif tcp_flags_count["SYN"] >= tcp_flags_count["SYN-ACK"] * 2:
        # ≥50% failure rate: at least as many unanswered SYNs as answered ones
        failed = tcp_flags_count["SYN"] - tcp_flags_count["SYN-ACK"]
        anomalies.append((0, "WARNING",
            f"{failed} TCP connection attempts failed (SYN without SYN-ACK)"))
    if pkt_count > 0 and tcp_flags_count["RST"] > pkt_count * 0.05:
        anomalies.append((0, "WARNING",
            f"High RST rate: {tcp_flags_count['RST']} resets ({tcp_flags_count['RST']*100//pkt_count}% of traffic)"))

    # DNS anomaly checks
    dns_nxdomain = sum(1 for d in dns_queries_found if d.get("rcode") == "NXDOMAIN")
    if dns_nxdomain > 5:
        anomalies.append((0, "WARNING", f"{dns_nxdomain} DNS NXDOMAIN responses — potential misconfiguration"))

    # Build summary event
    result.events.append(TraceEvent(
        timestamp=result.trace_start, relative_sec=0, provider="pcap",
        event_id=0, event_name="Capture-Summary", level=TraceEventLevel.INFO,
        message=f"{pkt_count:,} packets | {' '.join(f'{p}:{c}' for p,c in sorted(proto_counts.items(), key=lambda x:-x[1])[:6])}",
    ))

    # TCP flag events
    for flag, cnt in tcp_flags_count.items():
        if cnt > 0:
            result.events.append(TraceEvent(
                timestamp=result.trace_start, relative_sec=0, provider="TCP",
                event_id=0, event_name=f"TCP-{flag}",
                level=TraceEventLevel.WARNING if flag == "RST" else TraceEventLevel.INFO,
                message=f"{cnt:,} {flag} packets",
            ))

    # DNS events
    for dns in dns_queries_found[:200]:
        lvl = TraceEventLevel.WARNING if dns.get("rcode") == "NXDOMAIN" else TraceEventLevel.INFO
        result.events.append(TraceEvent(
            timestamp=None, relative_sec=dns.get("time", 0), provider="DNS",
            event_id=0, event_name=f"DNS-{'Response' if dns.get('answer') else 'Query'}",
            level=lvl,
            message=f"{dns.get('name','')} → {dns.get('answer','')} [{dns.get('rcode','')}]",
        ))

    # TLS SNI events
    for tls in tls_snis_found[:200]:
        # Flag Zscaler-related
        sni = tls.get("sni", "")
        is_zscaler = any(z in sni for z in ("zscaler", "zscloud", "zpath", "zdx", "zscalertwo"))
        result.events.append(TraceEvent(
            timestamp=None, relative_sec=tls.get("time", 0), provider="TLS",
            event_id=0, event_name="TLS-ClientHello",
            level=TraceEventLevel.INFO,
            message=f"SNI: {sni} → {tls.get('dst','')}{'  [Zscaler]' if is_zscaler else ''}",
        ))

    # Anomaly events
    for rel_s, sev, desc in anomalies:
        result.events.append(TraceEvent(
            timestamp=None, relative_sec=rel_s, provider="Anomaly",
            event_id=0, event_name="Network-Anomaly",
            level=TraceEventLevel.WARNING if sev == "WARNING" else TraceEventLevel.CRITICAL,
            message=desc,
        ))

    # Top talkers → tcp_connections for deep analysis
    top_convos = sorted(ip_convo.items(), key=lambda x: -x[1])[:20]
    for conv_key, byte_cnt in top_convos:
        result.tcp_connections.append({
            "summary": conv_key,
            "bytes": byte_cnt,
        })

    # Store port distribution in event_counts
    for port, cnt in sorted(port_counts.items(), key=lambda x: -x[1])[:20]:
        svc = _port_to_service(port)
        result.event_counts[f"port-{port}/{svc}"] = cnt


def _extract_tls_sni(tls_data: bytes) -> str:
    """Extract SNI from a TLS Client Hello payload."""
    try:
        if len(tls_data) < 44:
            return ""
        # Skip TLS record header (5) + handshake header (4) + client version (2) + random (32) = 43
        off = 43
        # Session ID length
        if off >= len(tls_data):
            return ""
        sess_len = tls_data[off]
        off += 1 + sess_len
        # Cipher suites length
        if off + 2 > len(tls_data):
            return ""
        cs_len = struct.unpack_from(">H", tls_data, off)[0]
        off += 2 + cs_len
        # Compression methods length
        if off >= len(tls_data):
            return ""
        comp_len = tls_data[off]
        off += 1 + comp_len
        # Extensions length
        if off + 2 > len(tls_data):
            return ""
        ext_total = struct.unpack_from(">H", tls_data, off)[0]
        off += 2
        end = off + ext_total
        while off + 4 <= min(end, len(tls_data)):
            ext_type = struct.unpack_from(">H", tls_data, off)[0]
            ext_len = struct.unpack_from(">H", tls_data, off + 2)[0]
            if ext_type == 0:  # SNI extension
                # SNI list: 2 bytes list len, 1 byte type, 2 bytes name len, then name
                sni_off = off + 4 + 2 + 1 + 2
                name_len = struct.unpack_from(">H", tls_data, off + 4 + 2 + 1)[0] if off + 4 + 2 + 1 + 2 <= len(tls_data) else 0
                if sni_off + name_len <= len(tls_data):
                    return tls_data[sni_off: sni_off + name_len].decode("ascii", errors="replace")
            off += 4 + ext_len
    except (struct.error, IndexError):
        pass
    return ""


def _decode_dns(payload: bytes, rel_sec: float) -> Optional[Dict]:
    """Decode a DNS message from UDP payload."""
    try:
        if len(payload) < 12:
            return None
        flags = struct.unpack_from(">H", payload, 2)[0]
        is_response = bool(flags & 0x8000)
        rcode = flags & 0x000F
        rcode_str = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
                     5: "REFUSED"}.get(rcode, f"RCODE-{rcode}")
        qd_count = struct.unpack_from(">H", payload, 4)[0]

        # Decode query name
        name_parts = []
        off = 12
        while off < len(payload):
            length = payload[off]
            if length == 0:
                off += 1
                break
            if length >= 0xC0:  # pointer
                off += 2
                break
            off += 1
            if off + length > len(payload):
                break
            name_parts.append(payload[off:off + length].decode("ascii", errors="replace"))
            off += length
        qname = ".".join(name_parts) if name_parts else "?"

        # Try to get answer IP for A records
        answer = ""
        if is_response and rcode == 0:
            # Skip query section
            off += 4  # QTYPE + QCLASS
            an_count = struct.unpack_from(">H", payload, 6)[0]
            for _ in range(min(an_count, 5)):
                if off + 12 > len(payload):
                    break
                # Skip name (might be pointer)
                if off < len(payload) and payload[off] >= 0xC0:
                    off += 2
                else:
                    while off < len(payload) and payload[off] != 0:
                        off += 1 + payload[off]
                    off += 1
                if off + 10 > len(payload):
                    break
                rtype = struct.unpack_from(">H", payload, off)[0]
                rdlen = struct.unpack_from(">H", payload, off + 8)[0]
                off += 10
                if rtype == 1 and rdlen == 4 and off + 4 <= len(payload):  # A record
                    answer = ".".join(str(b) for b in payload[off:off + 4])
                # Guard against malformed rdlen that would walk off the payload
                if off + rdlen > len(payload):
                    break
                off += rdlen

        return {
            "time": rel_sec,
            "name": qname,
            "answer": answer,
            "rcode": rcode_str if is_response else "",
            "is_response": is_response,
        }
    except (struct.error, IndexError):
        return None


def _port_to_service(port: int) -> str:
    """Map common port numbers to service names."""
    return {
        22: "SSH", 53: "DNS", 80: "HTTP", 443: "HTTPS", 853: "DoT",
        8080: "HTTP-proxy", 8443: "HTTPS-alt",
        9480: "Zscaler-ZCC",   # ZCC health check
        9443: "Zscaler-ZPA",   # ZPA broker
        8799: "Zscaler-Health",
        4500: "IPsec-NAT-T", 500: "IKE",
        3389: "RDP", 5353: "mDNS", 1900: "SSDP", 123: "NTP",
        67: "DHCP-Server", 68: "DHCP-Client",
        137: "NetBIOS-NS", 138: "NetBIOS-DG", 445: "SMB",
        993: "IMAPS", 995: "POP3S", 587: "SMTP", 5222: "XMPP",
    }.get(port, "unknown")


# ──────────────────────────────────────────────────────────────────────────────
#  EVTX PARSER (Windows Event Log)
# ──────────────────────────────────────────────────────────────────────────────

def parse_evtx(filepath: str) -> TraceAnalysis:
    """Parse a Windows .evtx event log file.

    Uses python-evtx if available, otherwise falls back to XML string extraction.
    """
    filepath = os.path.abspath(filepath)
    filesize = os.path.getsize(filepath)
    result = TraceAnalysis(
        file_path=filepath,
        file_type="evtx",
        file_size=filesize,
    )

    # Try python-evtx library
    try:
        import Evtx.Evtx as evtx
        import Evtx.Views as evtx_views
        _parse_evtx_lib(filepath, result)
        return result
    except ImportError:
        pass

    # Fallback: extract XML-like strings from binary
    _parse_evtx_strings(filepath, result)
    return result


def _parse_evtx_lib(filepath: str, result: TraceAnalysis) -> None:
    """Parse EVTX using the python-evtx library."""
    # Aggregate so the report's PROVIDERS / DURATION / START cards aren't
    # empty when python-evtx is the active path. The string-fallback
    # branch (_parse_evtx_strings) sets these; this branch was missing
    # them — same shape of bug as pcap-tshark.
    provider_counts: Dict[str, int] = {}
    first_ts: Optional[datetime.datetime] = None
    last_ts: Optional[datetime.datetime] = None
    try:
        import Evtx.Evtx as evtx
        with evtx.Evtx(filepath) as log:
            for record in log.records():
                try:
                    xml = record.xml()
                    # Extract basic info from XML
                    ts_match = re.search(r'SystemTime="([^"]+)"', xml)
                    eid_match = re.search(r'<EventID[^>]*>(\d+)</EventID>', xml)
                    prov_match = re.search(r'Name="([^"]+)"', xml)
                    level_match = re.search(r'<Level>(\d+)</Level>', xml)

                    timestamp = None
                    if ts_match:
                        try:
                            timestamp = datetime.datetime.fromisoformat(
                                ts_match.group(1).replace("Z", "+00:00")
                            )
                        except ValueError:
                            pass

                    provider = prov_match.group(1) if prov_match else "Unknown"
                    provider_counts[provider] = provider_counts.get(provider, 0) + 1
                    if timestamp is not None:
                        if first_ts is None or timestamp < first_ts:
                            first_ts = timestamp
                        if last_ts is None or timestamp > last_ts:
                            last_ts = timestamp

                    ev = TraceEvent(
                        timestamp=timestamp,
                        relative_sec=0,
                        provider=provider,
                        event_id=int(eid_match.group(1)) if eid_match else 0,
                        event_name=f"EVTX-{eid_match.group(1)}" if eid_match else "EVTX-Unknown",
                        level=TraceEventLevel.from_int(
                            int(level_match.group(1)) if level_match else 4
                        ),
                        message=xml[:200],
                    )
                    result.events.append(ev)
                except Exception:
                    continue
    except Exception as e:
        result.errors.append(f"EVTX library error: {e}")

    # Bridge the structured aggregates onto result so the report cards populate.
    if provider_counts:
        result.provider_counts.update(provider_counts)
    if first_ts is not None:
        result.trace_start = first_ts
    if last_ts is not None:
        result.trace_end = last_ts
    if first_ts is not None and last_ts is not None:
        result.duration_sec = (last_ts - first_ts).total_seconds()


_EVTX_FILETIME_EPOCH_DIFF = 116444736000000000  # 100-ns intervals 1601→1970


def _evtx_filetime_to_dt(ft: int) -> Optional[datetime.datetime]:
    if ft <= _EVTX_FILETIME_EPOCH_DIFF:
        return None
    try:
        return datetime.datetime.fromtimestamp(
            (ft - _EVTX_FILETIME_EPOCH_DIFF) / 10_000_000,
            tz=datetime.timezone.utc,
        )
    except (OSError, ValueError, OverflowError):
        return None


# EVTX schema/boilerplate words that should NOT be treated as message or provider strings.
_EVTX_SCHEMA_WORDS = frozenset({
    "Event", "xmlns", "System", "Provider", "Name", "EventID", "Qualifiers",
    "Version", "Level", "Task", "Opcode", "Keywords", "TimeCreated",
    "SystemTime", "EventRecordID", "Correlation", "ActivityID",
    "RelatedActivityID", "Execution", "ProcessID", "ThreadID", "Channel",
    "Computer", "Security", "UserID", "EventData", "UserData", "Data", "Binary",
    "Guid", "Value", "Type", "FileTime", "Message", "RenderingInfo",
    "http://schemas.microsoft.com/win/2004/08/events/event",
})

# Known provider name prefixes / exact patterns (used to pick the provider
# out of a record's or chunk's UTF-16LE string pool).
_EVTX_PROVIDER_PATTERNS = [
    re.compile(r"^Microsoft-Windows-[A-Za-z0-9._/\-]{1,80}$"),
    re.compile(r"^(Application Error|Application Hang|Application Popup)$"),
    re.compile(r"^Windows Error Reporting$"),
    re.compile(r"^MsiInstaller$"),
    re.compile(r"^\.NET Runtime$"),
    re.compile(r"^\.NET Runtime Optimization Service$"),
    re.compile(r"^ESENT$"),
    re.compile(r"^VSS$"),
    re.compile(r"^SecurityCenter$"),
    re.compile(r"^Outlook$"),
    re.compile(r"^SideBySide$"),
    re.compile(r"^Windows Search Service$"),
    re.compile(r"^Perflib$"),
    re.compile(r"^EAPHost$"),
    re.compile(r"^Service Control Manager$"),
    re.compile(r"^Schannel$"),
    re.compile(r"^csc_[A-Za-z0-9_]{1,40}$"),       # Cisco Secure Client providers
    re.compile(r"^Cisco AnyConnect[A-Za-z0-9 _\-]{0,40}$"),
    re.compile(r"^Cisco Secure Client[A-Za-z0-9 _\-]{0,40}$"),
    re.compile(r"^ZscalerNotify$"),
    re.compile(r"^Microsoft-AzureAD-[A-Za-z0-9._/\-]{1,80}$"),
    re.compile(r"^User32$"),
    re.compile(r"^Software Protection Platform Service$"),
    re.compile(r"^ESP$"),
    re.compile(r"^WMI$"),
    re.compile(r"^WinMgmt$"),
    re.compile(r"^gpsvc$"),
]


def _evtx_looks_like_provider(s: str) -> bool:
    """True if s matches a known Windows/Cisco/third-party provider name pattern."""
    if not s or len(s) < 3 or len(s) > 120:
        return False
    if s in _EVTX_SCHEMA_WORDS:
        return False
    for pat in _EVTX_PROVIDER_PATTERNS:
        if pat.match(s):
            return True
    return False


def _evtx_extract_utf16_strings(buf: bytes, min_len: int = 3, max_len: int = 2000) -> List[str]:
    """Extract all UTF-16LE ASCII strings from a binary buffer."""
    out: List[str] = []
    pattern = rb"(?:[\x20-\x7e]\x00){" + str(min_len).encode() + rb",}"
    for sm in re.finditer(pattern, buf):
        raw = sm.group(0)
        if len(raw) > max_len * 2:
            continue
        try:
            out.append(raw.decode("utf-16-le", errors="replace"))
        except (UnicodeDecodeError, AttributeError):
            continue
    return out


def _parse_evtx_strings(filepath: str, result: TraceAnalysis) -> None:
    """Fallback EVTX parser: extracts events from binary EVTX data chunk-by-chunk.

    EVTX layout:
      - File header at 0..4095 ("ElfFile" magic).
      - 64 KB chunks starting at offset 4096, each with its own template cache.
      - Each chunk: "ElfChnk\\0" magic at +0, records begin at +512, with record
        magic 0x2a2a0000, record size uint32, record number uint64,
        FILETIME timestamp uint64, then BinXML.
      - Each record's BinXML references a template (by ref id) that lives in
        the same chunk's template cache. Templates embed per-provider schema
        including the provider Name.

    Because every chunk has its OWN template cache (and hence its own pool of
    providers), we parse chunk-by-chunk and assign each record to the nearest
    preceding provider-looking string within that same chunk. This is
    dramatically more accurate on mixed-provider channels like Application.
    """
    try:
        with open(filepath, "rb") as f:
            data = f.read()

        if data[:7] != b"ElfFile":
            result.errors.append("Not a valid EVTX file (missing ElfFile header)")
            return

        # BinXML value type constants
        BINXML_WSTRING = 0x01
        BINXML_UINT8 = 0x04
        BINXML_UINT16 = 0x06
        BINXML_UINT32 = 0x08
        BINXML_UINT64 = 0x0A
        BINXML_FILETIME = 0x11
        BINXML_BINXML = 0x21

        # WLAN / common event-ID display-name hints
        wlan_event_names = {
            8000: "WLAN-Connected", 8001: "WLAN-Disconnected",
            8002: "WLAN-ConnectFailed", 8003: "WLAN-ProfileChanged",
            11000: "MSM-Connected", 11001: "MSM-ConnectAttempt",
            11002: "MSM-ConnectSuccess", 11003: "MSM-ConnectFailed",
            11004: "MSM-Disconnected", 11005: "MSM-Roaming",
            11010: "MSM-SignalQuality", 12011: "IHV-ConnectFailed",
            14003: "Scan-Start", 14004: "Scan-Complete",
            14031: "Interface-Setting", 14036: "Config-Setting",
            14041: "Adapter-Enum", 14054: "Virtual-Adapter",
            14056: "Capability-Check", 14068: "Feature-Check",
            20014: "Connection-State", 20025: "Roam-Decision",
            # Windows common
            1000: "Application-Crash", 1001: "Windows-Error-Reporting",
            1002: "Application-Hang", 1026: "DotNet-Exception",
            1040: "MSI-Install-Begin", 1042: "MSI-Install-End",
            11707: "MSI-Install-Success", 11708: "MSI-Install-Failed",
            7000: "Service-Start-Failed", 7001: "Service-Dependency-Failed",
            7031: "Service-Crash", 7034: "Service-Terminated",
            7036: "Service-State-Change", 7040: "Service-Start-Type-Changed",
            36871: "Schannel-Fatal", 36874: "Schannel-No-TLS-Cipher",
            36887: "Schannel-Fatal-Alert", 36888: "Schannel-Fatal-Alert",
        }
        warn_eids = {8001, 8002, 11003, 11004, 11005, 12011, 20025,
                     1000, 1001, 1002, 7031, 7034, 11708, 36874, 36887, 36888}
        crit_eids = {8002, 11003, 12011, 1000, 7031, 36871, 36887}

        # ── Scan file for all record offsets (across chunks) ──
        record_magic = b"\x2a\x2a\x00\x00"
        record_offsets: List[int] = []
        off = 0
        while True:
            pos = data.find(record_magic, off)
            if pos < 0 or pos + 24 > len(data):
                break
            record_offsets.append(pos)
            off = pos + 4

        if not record_offsets:
            result.errors.append("No EVTX records found")
            return

        # ── Precompute chunk → provider-string-offset list ──
        # Chunks are 64 KB starting at offset 4096.
        # For each chunk, find all UTF-16LE strings that look like provider names,
        # plus their byte offsets (to associate with records by proximity).
        CHUNK_SIZE = 65536
        CHUNK_BASE = 4096
        chunk_providers: Dict[int, List[Tuple[int, str]]] = {}
        chunk_idx = 0
        while True:
            cstart = CHUNK_BASE + chunk_idx * CHUNK_SIZE
            if cstart + 512 > len(data):
                break
            if data[cstart:cstart + 8] != b"ElfChnk\x00":
                chunk_idx += 1
                continue
            cend = min(cstart + CHUNK_SIZE, len(data))
            chunk_bytes = data[cstart:cend]
            providers_here: List[Tuple[int, str]] = []
            # Scan UTF-16LE strings with positions. Template definitions are
            # dense near the start of each chunk, but provider strings can
            # appear anywhere, so scan the whole chunk.
            for sm in re.finditer(rb"(?:[\x20-\x7e]\x00){3,80}", chunk_bytes):
                try:
                    s = sm.group(0).decode("utf-16-le", errors="replace")
                except (UnicodeDecodeError, AttributeError):
                    continue
                if _evtx_looks_like_provider(s):
                    providers_here.append((cstart + sm.start(), s))
            chunk_providers[cstart] = providers_here
            chunk_idx += 1

        # Helper: for a given absolute offset, find its chunk start
        def _chunk_of(abs_off: int) -> int:
            rel = abs_off - CHUNK_BASE
            if rel < 0:
                return CHUNK_BASE
            return CHUNK_BASE + (rel // CHUNK_SIZE) * CHUNK_SIZE

        # Helper: for a record at abs_off, pick the nearest preceding provider
        # string within the same chunk; if none, fall back to the first
        # provider string in that chunk; else "Unknown".
        def _provider_for_record(abs_off: int) -> str:
            chunk_start = _chunk_of(abs_off)
            pool = chunk_providers.get(chunk_start, [])
            best: Optional[str] = None
            for p_off, name in pool:
                if p_off <= abs_off:
                    best = name
                else:
                    break
            if best is None and pool:
                best = pool[0][1]
            return best or "Unknown"

        # ── Parse each record ──
        prov_counts: Dict[str, int] = {}
        eid_counts: Dict[int, int] = {}
        first_ts: Optional[datetime.datetime] = None
        last_ts: Optional[datetime.datetime] = None

        MAX_RECORDS = 20000
        for rec_off in record_offsets[:MAX_RECORDS]:
            rec_size = struct.unpack_from("<I", data, rec_off + 4)[0]
            if rec_size < 24 or rec_off + rec_size > len(data) or rec_size > 2_000_000:
                continue

            # Record header: FILETIME at +16
            ft_raw = struct.unpack_from("<Q", data, rec_off + 16)[0]
            ts = _evtx_filetime_to_dt(ft_raw)
            if ts:
                if first_ts is None:
                    first_ts = ts
                last_ts = ts

            # Per-record provider (chunk-aware)
            provider_name = _provider_for_record(rec_off)

            # Per-record BinXML substitution parse
            bx = data[rec_off + 24: rec_off + rec_size]
            event_id = 0
            level_val = 4  # default Informational
            substitution_strings: List[str] = []
            substitution_uints: List[Tuple[int, int]] = []  # (type, value) for debug

            for try_offset in (14, 10, 18, 22):
                if try_offset + 4 > len(bx):
                    continue
                count = struct.unpack_from("<I", bx, try_offset)[0]
                if not (4 <= count <= 40):
                    continue

                desc_start = try_offset + 4
                if desc_start + count * 4 > len(bx):
                    continue

                descs: List[Tuple[int, int]] = []
                total_val_size = 0
                valid = True
                for j in range(count):
                    d_off = desc_start + j * 4
                    sz = struct.unpack_from("<H", bx, d_off)[0]
                    tp = bx[d_off + 2]
                    if sz > 64_000 or tp > 0x30:
                        valid = False
                        break
                    descs.append((sz, tp))
                    total_val_size += sz
                if not valid:
                    continue

                vals_start = desc_start + count * 4
                if vals_start + total_val_size > len(bx) + 200:
                    continue

                voff = vals_start
                for j, (sz, tp) in enumerate(descs):
                    if voff + sz > len(bx):
                        break
                    vdata = bx[voff: voff + sz]

                    # Position-based field extraction (schema order for
                    # System/Event: Level, Task, Opcode, EventID, Qualifiers,
                    # etc. but order varies by template).  So try to identify
                    # EventID as the first small UINT16 (1..65535) and Level
                    # as the first UINT8 (0..5).
                    if tp == BINXML_UINT8 and sz >= 1 and level_val == 4:
                        v = vdata[0]
                        if 0 <= v <= 5:
                            level_val = v
                    elif tp == BINXML_UINT16 and sz >= 2 and event_id == 0:
                        v = struct.unpack_from("<H", vdata, 0)[0]
                        if 1 <= v <= 65535:
                            event_id = v

                    # Extract readable strings from WSTRING and embedded BinXML
                    if tp in (BINXML_WSTRING, BINXML_BINXML) and sz >= 4:
                        for s in _evtx_extract_utf16_strings(vdata, min_len=3):
                            s = s.strip()
                            if not s:
                                continue
                            if s in _EVTX_SCHEMA_WORDS:
                                continue
                            # Skip provider name strings — those are the template
                            # name, not the event payload
                            if _evtx_looks_like_provider(s):
                                continue
                            # Skip XML namespace URL leaks
                            if "http://schemas.microsoft" in s or s.startswith("http://"):
                                continue
                            substitution_strings.append(s)

                    voff += sz
                break  # found a valid substitution array

            # Fallback: whole-record UTF-16LE scan if no BinXML array found
            if not substitution_strings:
                for s in _evtx_extract_utf16_strings(bx, min_len=4):
                    s = s.strip()
                    if not s or s in _EVTX_SCHEMA_WORDS:
                        continue
                    if _evtx_looks_like_provider(s):
                        continue
                    # Skip XML schema URL and language code
                    if ("http://schemas.microsoft" in s or
                            s.startswith("http://") or
                            len(s) <= 3):
                        continue
                    substitution_strings.append(s)
                # Also attempt an event-ID heuristic
                if event_id == 0:
                    for scan_off in range(4, min(120, len(bx) - 2)):
                        cand = struct.unpack_from("<H", bx, scan_off)[0]
                        if cand in wlan_event_names:
                            event_id = cand
                            break

            # Dedupe while preserving order
            seen: set = set()
            ordered_strings: List[str] = []
            for s in substitution_strings:
                if s not in seen:
                    seen.add(s)
                    ordered_strings.append(s)

            # Pick the best "headline" string: the LONGEST message-looking string
            # (not just a numeric value). Rank by length, prefer strings with
            # spaces (complete sentences) over short tokens.
            def _headline_score(s: str) -> tuple:
                has_space = 1 if " " in s else 0
                is_sentence = 1 if re.search(r"[a-z][a-z ]{6,}", s) else 0
                return (is_sentence, has_space, len(s))

            headline = ""
            if ordered_strings:
                headline = max(ordered_strings, key=_headline_score)
                # Trim to reasonable length
                if len(headline) > 300:
                    headline = headline[:297] + "..."

            # Build event name
            if event_id in wlan_event_names:
                name = wlan_event_names[event_id]
            elif event_id > 0:
                name = f"Event-{event_id}"
            else:
                name = "EVTX-Record"

            # Build message: headline + supporting strings (up to ~6)
            if headline:
                others = [s for s in ordered_strings
                          if s != headline and len(s) > 2][:6]
                if others:
                    msg = headline + "  ·  " + " | ".join(others)
                else:
                    msg = headline
            else:
                msg = f"EventID={event_id}"

            # Severity
            if event_id in crit_eids:
                level = TraceEventLevel.CRITICAL
            elif event_id in warn_eids:
                level = TraceEventLevel.WARNING
            elif level_val == 1 or level_val == 2:
                level = TraceEventLevel.CRITICAL if level_val == 1 else TraceEventLevel.ERROR
            elif level_val == 3:
                level = TraceEventLevel.WARNING
            elif level_val == 5:
                level = TraceEventLevel.VERBOSE
            else:
                level = TraceEventLevel.INFO

            rel_sec = (ts - first_ts).total_seconds() if ts and first_ts else 0

            prov_counts[provider_name] = prov_counts.get(provider_name, 0) + 1
            eid_counts[event_id] = eid_counts.get(event_id, 0) + 1

            # Build a pretty headline for the TraceEvent (human_description)
            # so the Forensic timeline renders something readable immediately.
            pretty_head = headline if headline else name
            if event_id and pretty_head and not pretty_head.startswith("Event"):
                pretty_head = f"[{event_id}] {pretty_head}"

            result.events.append(TraceEvent(
                timestamp=ts,
                relative_sec=rel_sec,
                provider=provider_name,
                event_id=event_id,
                event_name=name,
                level=level,
                message=msg,
                human_description=pretty_head,
                fields={"event_data": ordered_strings[:20]} if ordered_strings else {},
            ))

        # Set time range
        if first_ts:
            result.trace_start = first_ts
        if last_ts:
            result.trace_end = last_ts
        if first_ts and last_ts:
            result.duration_sec = (last_ts - first_ts).total_seconds()

        for prov, cnt in prov_counts.items():
            result.provider_counts[prov] = cnt
        for eid, cnt in eid_counts.items():
            result.event_counts[f"EventID-{eid}"] = cnt

        # Summary event
        if result.events:
            top_eids = sorted(eid_counts.items(), key=lambda x: -x[1])[:8]
            eid_summary = ", ".join(f"{eid}:{cnt}" for eid, cnt in top_eids)
            top_prov = ", ".join(
                f"{p}:{c}" for p, c in sorted(
                    prov_counts.items(), key=lambda x: -x[1])[:4])
            result.events.insert(0, TraceEvent(
                timestamp=first_ts, relative_sec=0,
                provider=top_prov.split(":", 1)[0] if top_prov else "Unknown",
                event_id=0, event_name="EVTX-Summary",
                level=TraceEventLevel.INFO,
                message=(f"{len(record_offsets):,} records | "
                         f"Providers: {top_prov} | "
                         f"Top EventIDs: {eid_summary}"),
                human_description=f"EVTX summary — {len(record_offsets):,} records across {len(prov_counts)} provider(s)",
            ))

    except (OSError, IOError) as e:
        result.errors.append(f"EVTX parse error: {e}")


# ──────────────────────────────────────────────────────────────────────────────
#  CAB EXTRACTOR
# ──────────────────────────────────────────────────────────────────────────────

def _parse_wfp_xml_regex(xml_text: str, result: TraceAnalysis) -> None:
    """Regex-based fallback for partially corrupted WFP XML files."""
    # Extract system info
    comp_m = re.search(r"<computerName>([^<]+)</computerName>", xml_text)
    build_m = re.search(r"<build>([^<]+)</build>", xml_text)
    if comp_m or build_m:
        result.events.append(TraceEvent(
            timestamp=None, relative_sec=0, provider="WFP",
            event_id=0, event_name="WFP-SystemInfo",
            level=TraceEventLevel.INFO,
            message=f"Computer: {comp_m.group(1) if comp_m else '?'}, Build: {build_m.group(1) if build_m else '?'}",
        ))

    # Count filters and look for Zscaler-related ones
    filter_names = re.findall(r"<name>([^<]{1,200})</name>", xml_text)
    zscaler_count = sum(1 for n in filter_names if any(
        z in n.lower() for z in ("zscaler", "zscloud", "zpa", "zpath")))
    block_count = len(re.findall(r"FWP_ACTION_BLOCK", xml_text))
    permit_count = len(re.findall(r"FWP_ACTION_PERMIT", xml_text))

    result.events.append(TraceEvent(
        timestamp=None, relative_sec=0, provider="WFP",
        event_id=0, event_name="WFP-FilterSummary",
        level=TraceEventLevel.INFO,
        message=f"WFP Filters: {permit_count} permit, {block_count} block, {zscaler_count} Zscaler-related",
    ))
    result.event_counts["WFP-Filters"] = permit_count + block_count
    result.event_counts["WFP-BlockFilters"] = block_count
    result.event_counts["WFP-ZscalerFilters"] = zscaler_count

    # Extract layer keys (useful for understanding what WFP layers are active)
    layers = set(re.findall(r"<layerKey>(FWPM_LAYER_[^<]+)</layerKey>", xml_text))
    if layers:
        result.events.append(TraceEvent(
            timestamp=None, relative_sec=0, provider="WFP",
            event_id=0, event_name="WFP-Layers",
            level=TraceEventLevel.INFO,
            message=f"Active WFP layers: {len(layers)} ({', '.join(sorted(layers)[:10])})",
        ))
        result.event_counts["WFP-Layers"] = len(layers)

    # Extract provider names
    prov_names = set(re.findall(r"<providerKey>([^<]+)</providerKey>", xml_text))
    if prov_names:
        result.event_counts["WFP-Providers"] = len(prov_names)

    result.provider_counts["WFP"] = result.provider_counts.get("WFP", 0) + len(result.events)


def _parse_wfp_xml(filepath: str, result: TraceAnalysis) -> None:
    """Parse a WFP diagnostic XML file for network events and filters.

    WFP (Windows Filtering Platform) diagnostic XML contains firewall
    sessions, providers, filters, and network events useful for diagnosing
    Zscaler tunnel and connectivity issues.
    """
    try:
        import xml.etree.ElementTree as ET
        # WFP XML may contain binary corruption from CAB decompression.
        # Try full parse first; on failure, truncate to last valid XML and re-parse.
        with open(filepath, "r", encoding="utf-8-sig", errors="replace") as f:
            xml_text = f.read()
        # Remove XML-invalid control characters (except tab, newline, carriage return)
        xml_text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", xml_text)

        root = None
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as pe:
            # XML may be partially corrupted from CAB decompression.
            # Try to parse up to the error line.
            error_line = getattr(pe, "position", (0, 0))[0] if hasattr(pe, "position") else 0
            if error_line <= 0:
                # Try to extract line number from error message
                lm = re.search(r"line (\d+)", str(pe))
                error_line = int(lm.group(1)) if lm else 0

            if error_line > 10:
                lines = xml_text.split("\n")
                truncated = "\n".join(lines[:error_line - 1])
                # Close any open tags to make valid XML
                root_match = re.match(r"<\?xml[^?]*\?>\s*<(\w+)", truncated)
                if root_match:
                    root_tag = root_match.group(1)
                    # Close intermediate tags
                    truncated += f"\n</{root_tag}>"
                    try:
                        root = ET.fromstring(truncated)
                    except ET.ParseError:
                        pass

        if root is None:
            # Final fallback: regex-based extraction for key WFP data
            _parse_wfp_xml_regex(xml_text, result)
            return

        # Check if this is a wfpdiag XML
        if root.tag != "wfpdiag":
            return

        # Extract system info
        sys_info = root.find("sysInfo")
        if sys_info is not None:
            computer = sys_info.findtext("computerName", "")
            build = sys_info.findtext("build", "")
            if computer or build:
                result.events.append(TraceEvent(
                    timestamp=None, relative_sec=0, provider="WFP",
                    event_id=0, event_name="WFP-SystemInfo",
                    level=TraceEventLevel.INFO,
                    message=f"Computer: {computer}, Build: {build}",
                ))

        # Extract providers (look for Zscaler-related)
        providers = root.find(".//providers")
        zscaler_providers = []
        if providers is not None:
            for item in providers.findall("item"):
                name = ""
                display = item.find("displayData")
                if display is not None:
                    name = display.findtext("name", "")
                if name:
                    result.event_counts[f"WFP-Provider-{name}"] = 1
                    if any(z in name.lower() for z in ("zscaler", "zscloud", "zpa")):
                        zscaler_providers.append(name)

        if zscaler_providers:
            result.events.append(TraceEvent(
                timestamp=None, relative_sec=0, provider="WFP",
                event_id=0, event_name="WFP-ZscalerProvider",
                level=TraceEventLevel.INFO,
                message=f"Zscaler WFP providers: {', '.join(zscaler_providers)}",
            ))

        # Extract filters — count by layer and look for blocks
        filters = root.find(".//filters")
        filter_count = 0
        block_filters = 0
        permit_filters = 0
        zscaler_filters = 0
        if filters is not None:
            for item in filters.findall("item"):
                filter_count += 1
                action = item.find("action")
                if action is not None:
                    action_type = action.findtext("type", "")
                    if "BLOCK" in action_type:
                        block_filters += 1
                    elif "PERMIT" in action_type:
                        permit_filters += 1

                display = item.find("displayData")
                if display is not None:
                    fname = display.findtext("name", "")
                    if any(z in fname.lower() for z in ("zscaler", "zscloud", "zpa")):
                        zscaler_filters += 1

        result.events.append(TraceEvent(
            timestamp=None, relative_sec=0, provider="WFP",
            event_id=0, event_name="WFP-FilterSummary",
            level=TraceEventLevel.INFO,
            message=f"WFP Filters: {filter_count} total, {permit_filters} permit, {block_filters} block, {zscaler_filters} Zscaler-related",
        ))
        result.event_counts["WFP-Filters"] = filter_count
        result.event_counts["WFP-BlockFilters"] = block_filters
        result.event_counts["WFP-ZscalerFilters"] = zscaler_filters

        # Extract network events (drops, allows) from events section
        events_elem = root.find(".//events")
        if events_elem is not None:
            drop_count = 0
            allow_count = 0
            for item in events_elem.findall("item"):
                etype = item.findtext("type", "")
                if "DROP" in etype.upper():
                    drop_count += 1
                elif "ALLOW" in etype.upper():
                    allow_count += 1

            if drop_count > 0 or allow_count > 0:
                level = TraceEventLevel.WARNING if drop_count > 10 else TraceEventLevel.INFO
                result.events.append(TraceEvent(
                    timestamp=None, relative_sec=0, provider="WFP",
                    event_id=0, event_name="WFP-Events",
                    level=level,
                    message=f"WFP Events: {drop_count} drops, {allow_count} allows",
                ))
                result.event_counts["WFP-Drops"] = drop_count
                result.event_counts["WFP-Allows"] = allow_count

        result.provider_counts["WFP"] = result.provider_counts.get("WFP", 0) + len(result.events)

    except ET.ParseError as e:
        result.errors.append(f"WFP XML parse error: {e}")
    except Exception as e:
        result.errors.append(f"WFP XML error: {e}")


def _extract_cab_native(filepath: str, outdir: str) -> bool:
    """Pure-Python MS-CAB (.cab) extraction.

    MS-CAB format:
    - Header: 'MSCF' magic, cabinet size, file count, etc.
    - CFFOLDER entries: compression type, data block offsets
    - CFFILE entries: filename, uncompressed size, folder index
    - Data blocks: compressed data (type 0=none, 1=MSZIP, 2=LZX)

    Supports uncompressed (type 0) and MSZIP (type 1) cabinets.
    """
    try:
        with open(filepath, "rb") as f:
            data = f.read()

        if data[:4] != b"MSCF":
            return False

        # CFHEADER
        # cab_size = struct.unpack_from("<I", data, 8)[0]
        files_off = struct.unpack_from("<I", data, 16)[0]
        # version = struct.unpack_from("<H", data, 24)[0]
        num_folders = struct.unpack_from("<H", data, 26)[0]
        num_files = struct.unpack_from("<H", data, 28)[0]
        flags = struct.unpack_from("<H", data, 30)[0]

        # Handle optional reserve fields
        hdr_size = 36
        reserve_hdr = 0
        reserve_folder = 0
        # reserve_data = 0
        if flags & 0x0004:  # cfhdrRESERVE_PRESENT
            reserve_hdr = struct.unpack_from("<H", data, hdr_size)[0]
            reserve_folder = data[hdr_size + 2]
            # reserve_data = data[hdr_size + 3]
            hdr_size += 4 + reserve_hdr
        if flags & 0x0001:  # cfhdrPREV_CABINET
            # Skip prev cabinet name + prev disk name (null-terminated strings)
            off = hdr_size
            off = data.index(b"\x00", off) + 1  # prevCabinet
            off = data.index(b"\x00", off) + 1  # prevDisk
            hdr_size = off
        if flags & 0x0002:  # cfhdrNEXT_CABINET
            off = hdr_size
            off = data.index(b"\x00", off) + 1
            off = data.index(b"\x00", off) + 1
            hdr_size = off

        # CFFOLDER entries (8 bytes each + reserve)
        folders = []
        off = hdr_size
        folder_entry_size = 8 + reserve_folder
        for _ in range(num_folders):
            data_off = struct.unpack_from("<I", data, off)[0]
            num_blocks = struct.unpack_from("<H", data, off + 4)[0]
            comp_type = struct.unpack_from("<H", data, off + 6)[0]
            folders.append((data_off, num_blocks, comp_type))
            off += folder_entry_size

        # CFFILE entries
        off = files_off
        files = []
        for _ in range(num_files):
            usize = struct.unpack_from("<I", data, off)[0]
            uoff = struct.unpack_from("<I", data, off + 4)[0]
            folder_idx = struct.unpack_from("<H", data, off + 8)[0]
            # date/time at off+10..13
            # attribs at off+14
            name_start = off + 16
            name_end = data.index(b"\x00", name_start)
            fname = data[name_start:name_end].decode("utf-8", errors="replace")
            files.append((fname, usize, uoff, folder_idx))
            off = name_end + 1

        # Read data blocks for each folder
        folder_data: Dict[int, bytes] = {}
        for fi, (data_off, num_blocks, comp_type) in enumerate(folders):
            blk_off = data_off
            raw_bytes = b""
            for _ in range(num_blocks):
                if blk_off + 8 > len(data):
                    break
                # checksum(4), compressed_size(2), uncompressed_size(2)
                comp_sz = struct.unpack_from("<H", data, blk_off + 4)[0]
                # uncomp_sz = struct.unpack_from("<H", data, blk_off + 6)[0]
                blk_data = data[blk_off + 8: blk_off + 8 + comp_sz]

                if comp_type == 0:  # No compression
                    raw_bytes += blk_data
                elif comp_type == 1:  # MSZIP
                    # Each CFDATA block is independently deflate-compressed,
                    # but blocks 2..N use the previous block's last 32KB of
                    # *uncompressed* output as the sliding-window dictionary.
                    # Calling zlib.decompress() without zdict only works for
                    # block 1 — subsequent blocks decode to garbage (or raise
                    # zlib.error), which was silently dropping ~85% of file
                    # content from multi-block MSZIP cabinets (e.g.
                    # wlan-report-latest.cab).
                    if blk_data[:2] == b"CK":
                        try:
                            import zlib
                            zdict = raw_bytes[-32768:] if raw_bytes else b""
                            d = zlib.decompressobj(-zlib.MAX_WBITS, zdict=zdict)
                            raw_bytes += d.decompress(blk_data[2:]) + d.flush()
                        except zlib.error:
                            # malformed block — skip, don't pollute subsequent
                            # block offsets with raw deflate bytes
                            pass
                    # else: non-'CK' MSZIP block is invalid; skip
                else:
                    # LZX or Quantum — would need an external decoder.
                    # Don't append raw bytes; that corrupts file offsets.
                    pass

                blk_off += 8 + comp_sz

            folder_data[fi] = raw_bytes

        # Extract files
        extracted_any = False
        for fname, usize, uoff, folder_idx in files:
            if folder_idx >= len(folders):
                continue
            fdata = folder_data.get(folder_idx, b"")
            file_bytes = fdata[uoff: uoff + usize]
            if not file_bytes:
                continue

            # Sanitize filename
            safe_name = fname.replace("\\", "/").split("/")[-1]
            if not safe_name:
                continue
            out_path = os.path.join(outdir, safe_name)
            with open(out_path, "wb") as wf:
                wf.write(file_bytes)
            extracted_any = True

        return extracted_any

    except (struct.error, IndexError, ValueError, OSError):
        return False


def parse_cab(filepath: str) -> TraceAnalysis:
    """Parse a Windows diagnostic .cab bundle by extracting and analyzing contents."""
    filepath = os.path.abspath(filepath)
    filesize = os.path.getsize(filepath)
    result = TraceAnalysis(
        file_path=filepath,
        file_type="cab",
        file_size=filesize,
    )

    tmpdir = tempfile.mkdtemp(prefix="zsa_cab_")
    try:
        # Extract CAB using external tools or Python-native parser
        extracted = False
        for cmd in [
            ["cabextract", "-d", tmpdir, filepath],
            ["expand", filepath, "-F:*", tmpdir],
            ["7z", "x", f"-o{tmpdir}", filepath],
        ]:
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                if r.returncode == 0:
                    extracted = True
                    break
            except (FileNotFoundError, subprocess.TimeoutExpired):
                continue

        # Fallback: Python-native MS-CAB extraction
        if not extracted:
            extracted = _extract_cab_native(filepath, tmpdir)

        if not extracted:
            result.errors.append("Could not extract CAB file (install cabextract or 7z)")
            return result

        # Find and parse any ETL, EVTX, PCAP, or XML files inside
        for root, dirs, files in os.walk(tmpdir):
            for fname in files:
                fpath = os.path.join(root, fname)
                ext = Path(fname).suffix.lower()
                try:
                    if ext == ".etl":
                        sub = parse_etl(fpath)
                        result.events.extend(sub.events)
                        result.signal_samples.extend(sub.signal_samples)
                        for k, v in sub.event_counts.items():
                            result.event_counts[k] = result.event_counts.get(k, 0) + v
                    elif ext == ".evtx":
                        sub = parse_evtx(fpath)
                        result.events.extend(sub.events)
                    elif ext in (".pcap", ".pcapng", ".cap"):
                        sub = parse_pcap(fpath)
                        result.events.extend(sub.events)
                        result.dns_queries.extend(sub.dns_queries)
                        result.tcp_connections.extend(sub.tcp_connections)
                        result.tls_handshakes.extend(sub.tls_handshakes)
                    elif ext == ".xml":
                        _parse_wfp_xml(fpath, result)
                except Exception as e:
                    result.errors.append(f"Error parsing {fname}: {e}")

    finally:
        # Clean up temp directory
        import shutil
        try:
            shutil.rmtree(tmpdir, ignore_errors=True)
        except Exception:
            pass

    return result


# ──────────────────────────────────────────────────────────────────────────────
#  UNIFIED ENTRY POINT
# ──────────────────────────────────────────────────────────────────────────────

def parse_evtx_text_export(filepath: str) -> TraceAnalysis:
    """Parse a Cisco DART / wevtutil text export of an event log.

    These files ship inside DART bundles as AnyConnectVPN.txt,
    CiscoSecureClient.txt, NetworkAccessManager.txt, etc. Format:

        Date        : MM/DD/YYYY
        Time        : HH:MM:SS
        Type        : Error | Warning | Information
        Source      : csc_vpnagent
        Event ID    : 12345              (sometimes present)
        Description : Function: Foo::Bar
        Description: CTRANSPORT_ERROR_HTTP_RETURNED_ERROR

        ******************************************

    Produces one TraceEvent per record, with provider = Source, event_id
    pulled from the Event ID line if present, and message = concatenated
    Description lines. The enrichment layer then matches these against the
    trace_events.yaml catalog.

    Only files that match the "Cisco DART text export" shape will be parsed
    here — others fall through to the standard log collector.
    """
    result = TraceAnalysis(file_path=filepath, file_type="evtx_text_export",
                           file_size=os.path.getsize(filepath))
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
            body = fh.read()
    except Exception as exc:
        result.errors.append(f"Read error: {exc}")
        return result

    # Sniff: must contain at least a handful of "Date :"/"Time :" headers
    if body.count("Date        :") < 3 and body.count("Date:") < 3:
        result.errors.append("Not a Cisco DART text export (no Date:/Time: headers)")
        return result

    # Split on the separator line (sequence of *)
    records = re.split(r"\n\*{6,}\n", body)
    levels_map = {"Error":   TraceEventLevel.ERROR,
                  "Warning": TraceEventLevel.WARNING,
                  "Information": TraceEventLevel.INFO,
                  "Critical": TraceEventLevel.CRITICAL,
                  "Verbose": TraceEventLevel.VERBOSE}
    re_field = re.compile(r"^\s*(Date|Time|Type|Source|Event ID|EventID|EventData)\s*:\s*(.+?)\s*$",
                          re.MULTILINE)
    re_desc = re.compile(r"^\s*Description\s*:\s*(.+?)\s*$", re.MULTILINE)

    first_ts = None
    last_ts  = None
    for rec in records:
        rec = rec.strip()
        if not rec:
            continue
        fields = {}
        for m in re_field.finditer(rec):
            fields[m.group(1).lower().replace(" ", "")] = m.group(2).strip()
        descs = [m.group(1).strip() for m in re_desc.finditer(rec)]
        if not fields.get("date") or not fields.get("time"):
            continue
        try:
            ts = datetime.datetime.strptime(
                f"{fields['date']} {fields['time']}", "%m/%d/%Y %H:%M:%S")
        except ValueError:
            continue
        if first_ts is None or ts < first_ts: first_ts = ts
        if last_ts  is None or ts > last_ts:  last_ts  = ts
        provider = fields.get("source", "Unknown")
        try:
            event_id = int(fields.get("eventid", "") or fields.get("eventid", "0") or 0)
        except ValueError:
            event_id = 0
        level = levels_map.get(fields.get("type", "Information"),
                               TraceEventLevel.INFO)
        msg = " | ".join(descs) if descs else ""
        # Take the last Description as a cleaner one-line summary
        event_name = (descs[-1] if descs else f"Event {event_id}")[:120]
        result.events.append(TraceEvent(
            timestamp=ts, relative_sec=0,
            provider=provider, event_id=event_id,
            event_name=event_name, level=level, message=msg,
        ))
        result.event_counts[event_name] = result.event_counts.get(event_name, 0) + 1
        result.provider_counts[provider] = result.provider_counts.get(provider, 0) + 1

    if first_ts and last_ts:
        result.trace_start = first_ts
        result.trace_end   = last_ts
        result.duration_sec = (last_ts - first_ts).total_seconds()
    # Normalize relative_sec from first timestamp
    for ev in result.events:
        if ev.timestamp and first_ts:
            ev.relative_sec = (ev.timestamp - first_ts).total_seconds()
    return result


# ──────────────────────────────────────────────────────────────────────────────
#  Get-WinEvent | Export-Csv parser
#  Native Sift parser for the standard PowerShell event-log CSV export:
#      Get-WinEvent -LogName Microsoft-Windows-WLAN-AutoConfig/Operational |
#      Select-Object TimeCreated, Id, Level, ProviderName, Message |
#      Export-Csv -Path wlan_autoconfig.csv -NoTypeInformation
#  These CSVs are ubiquitous in tier-2/tier-3 evidence collection because
#  the evtx files themselves are often locked/inaccessible to the user.
#  Columns: "TimeCreated", "Id", "Level", "Provider"|"ProviderName", "Message"
# ──────────────────────────────────────────────────────────────────────────────

_WINEVENT_REQUIRED_COLS = {"timecreated", "id", "level", "message"}


def parse_winevent_csv(filepath: str) -> TraceAnalysis:
    """Parse a `Get-WinEvent | Export-Csv` file into TraceEvents.

    Maps the standard PowerShell-exported columns onto the TraceEvent model:
      TimeCreated   → timestamp (ISO 8601 with timezone offset)
      Id            → event_id
      Level         → severity (Information/Warning/Error/Critical/Verbose)
      Provider      → provider (alias: ProviderName)
      Message       → message (also seeds human_description)

    Events flow through enrich_all() so trace_events.yaml provider/event-id
    rules and content-rule fallbacks apply (same as binary EVTX parsing).
    """
    import csv as _csv
    result = TraceAnalysis(file_path=filepath, file_type="winevent_csv",
                           file_size=os.path.getsize(filepath))
    try:
        # PowerShell often writes UTF-16-LE with BOM; utf-8-sig handles
        # both that and plain UTF-8 with BOM transparently.
        with open(filepath, "r", encoding="utf-8-sig", errors="replace",
                  newline="") as fh:
            sample = fh.read(2048)
            fh.seek(0)
            # Robustness: detect UTF-16LE-encoded files (PowerShell default
            # on older Export-Csv) by checking for null bytes between ASCII chars.
            if "\x00" in sample[:200]:
                fh.close()
                with open(filepath, "r", encoding="utf-16",
                          errors="replace", newline="") as fh2:
                    reader = _csv.DictReader(fh2)
                    rows = list(reader)
            else:
                reader = _csv.DictReader(fh)
                rows = list(reader)
    except Exception as exc:
        result.errors.append(f"CSV read error: {exc}")
        return result

    if not rows:
        result.errors.append("Empty CSV")
        return result

    # Normalize column names (case-insensitive lookup)
    first = rows[0]
    cols = {k.strip().lower(): k for k in first.keys() if k}
    if not _WINEVENT_REQUIRED_COLS.issubset(cols.keys()):
        result.errors.append(
            f"Not a Get-WinEvent CSV (cols: {sorted(cols.keys())})")
        return result

    ts_col   = cols.get("timecreated")
    id_col   = cols.get("id")
    lvl_col  = cols.get("level")
    prov_col = cols.get("providername") or cols.get("provider")
    msg_col  = cols.get("message")

    level_map = {
        "critical":    TraceEventLevel.CRITICAL,
        "error":       TraceEventLevel.ERROR,
        "warning":     TraceEventLevel.WARNING,
        "information": TraceEventLevel.INFO,
        "informational": TraceEventLevel.INFO,
        "info":        TraceEventLevel.INFO,
        "verbose":     TraceEventLevel.VERBOSE,
        # Numeric levels (PowerShell sometimes outputs ints): 1=Crit 2=Err
        # 3=Warn 4=Info 5=Verbose
        "1": TraceEventLevel.CRITICAL, "2": TraceEventLevel.ERROR,
        "3": TraceEventLevel.WARNING,  "4": TraceEventLevel.INFO,
        "5": TraceEventLevel.VERBOSE,
    }

    def _parse_ts(s: str) -> Optional[datetime.datetime]:
        if not s:
            return None
        s = s.strip()
        # PowerShell emits 7-digit fractional seconds like
        # "2026-04-26T17:36:57.0985326-04:00" (.NET ticks). Python's
        # strptime / fromisoformat both max at 6 digits — trim the
        # extras to be parseable. The lost precision (sub-microsecond)
        # is irrelevant for log analysis.
        _frac = re.search(r"\.(\d{7,})", s)
        if _frac:
            s = s.replace("." + _frac.group(1),
                          "." + _frac.group(1)[:6])
        # PowerShell: "2026-04-26T17:36:57.098532-04:00"
        for fmt in (None, "%Y-%m-%dT%H:%M:%S.%f%z",
                    "%Y-%m-%dT%H:%M:%S%z",
                    "%m/%d/%Y %I:%M:%S %p",
                    "%m/%d/%Y %H:%M:%S",
                    "%Y-%m-%d %H:%M:%S"):
            try:
                if fmt is None:
                    return datetime.datetime.fromisoformat(s)
                return datetime.datetime.strptime(s, fmt)
            except (ValueError, TypeError):
                continue
        return None

    first_ts: Optional[datetime.datetime] = None
    last_ts: Optional[datetime.datetime] = None
    prov_counts: Dict[str, int] = {}
    eid_counts: Dict[int, int] = {}

    for r in rows:
        ts = _parse_ts(r.get(ts_col, "") if ts_col else "")
        if ts is not None:
            # Normalize to naive UTC for consistent sorting downstream
            if ts.tzinfo is not None:
                ts = ts.astimezone(datetime.timezone.utc).replace(tzinfo=None)
            if first_ts is None or ts < first_ts:
                first_ts = ts
            if last_ts is None or ts > last_ts:
                last_ts = ts

        try:
            eid = int(str(r.get(id_col, "")).strip()) if id_col else 0
        except (ValueError, TypeError):
            eid = 0

        lvl_raw = (r.get(lvl_col, "") if lvl_col else "").strip().lower()
        level = level_map.get(lvl_raw, TraceEventLevel.INFO)

        provider = (r.get(prov_col, "") if prov_col else "").strip() or "Unknown"
        message  = (r.get(msg_col, "")  if msg_col  else "").strip()

        # First-line headline (the rest is supporting context)
        head_line = message.split("\n", 1)[0] if message else ""
        if len(head_line) > 300:
            head_line = head_line[:297] + "..."

        ev = TraceEvent(
            timestamp=ts,
            relative_sec=0,  # filled below
            provider=provider,
            event_id=eid,
            event_name=f"Event-{eid}" if eid else "WinEvent",
            level=level,
            message=message[:4000],
            human_description=head_line or f"{provider} event {eid}",
        )
        result.events.append(ev)
        prov_counts[provider] = prov_counts.get(provider, 0) + 1
        eid_counts[eid] = eid_counts.get(eid, 0) + 1

    # Fill relative_sec
    if first_ts:
        for ev in result.events:
            if ev.timestamp:
                ev.relative_sec = (ev.timestamp - first_ts).total_seconds()
        result.trace_start = first_ts
    if last_ts:
        result.trace_end = last_ts
    if first_ts and last_ts:
        result.duration_sec = (last_ts - first_ts).total_seconds()

    for prov, cnt in prov_counts.items():
        result.provider_counts[prov] = cnt
    for eid, cnt in eid_counts.items():
        result.event_counts[f"EventID-{eid}"] = cnt

    # Summary banner event
    if result.events:
        top_prov = ", ".join(f"{p}:{c}" for p, c in
                             sorted(prov_counts.items(),
                                    key=lambda x: -x[1])[:4])
        top_eids = ", ".join(f"{e}:{c}" for e, c in
                             sorted(eid_counts.items(),
                                    key=lambda x: -x[1])[:6])
        result.events.insert(0, TraceEvent(
            timestamp=first_ts, relative_sec=0,
            provider=top_prov.split(":", 1)[0] if top_prov else "Unknown",
            event_id=0, event_name="WinEvent-CSV-Summary",
            level=TraceEventLevel.INFO,
            message=(f"{len(rows):,} events | Providers: {top_prov} | "
                     f"Top EventIDs: {top_eids}"),
            human_description=(f"Get-WinEvent CSV — {len(rows):,} events "
                               f"across {len(prov_counts)} provider(s)"),
        ))

    return result


# ──────────────────────────────────────────────────────────────────────────────
#  PowerShell `Name : Value` block snapshot parser
#  Many tier-2 evidence kits include flat-text snapshots produced by piping
#  PowerShell `Get-Net*` cmdlets through the default formatter:
#      Get-NetRoute      | Out-File routes.txt
#      Get-NetIPAddress  | Out-File ip_addresses.txt
#      Get-DnsClientServerAddress | Out-File dns_servers.txt
#      Get-NetConnectionProfile  | Out-File connection_profiles.txt
#  Format: blank-line-separated records; each record is a list of
#  "Name : Value" lines.
#
#  These files have no timestamps and no events — they're system STATE
#  snapshots — so we don't emit TraceEvents. Instead we expose the file
#  to the line-scanner pipeline (it's plain text, the detection regex
#  patterns will find what they need) AND we emit a single EVTX-Summary-
#  style banner so the file shows up in the trace files list. The real
#  win is that detection rules can now match patterns like
#  `NetworkCategory\s*:\s*Public` against these snapshots.
# ──────────────────────────────────────────────────────────────────────────────


def _looks_like_psblock(body: str) -> bool:
    """Heuristic: is this a PowerShell `Name : Value` block snapshot?

    Counts how many lines match the `^[A-Z][A-Za-z0-9 _]{2,40}\\s*:\\s*` shape.
    If at least 8 lines do, and they aren't dominated by Cisco DART headers
    (which use a small fixed set of keys), treat it as a psblock snapshot.
    """
    if not body:
        return False
    psblock_re = re.compile(
        r"^[A-Z][A-Za-z0-9 _]{2,40}\s+:\s*", re.MULTILINE)
    matches = psblock_re.findall(body)
    if len(matches) < 8:
        return False
    # Distinguish from DART exports (which have many "Date :" / "Time :" /
    # "Type :" headers). DART exports have ALL of (Date, Time, Type, Source).
    dart_keys = ("Date        :", "Time        :", "Type        :",
                 "Source      :")
    if all(k in body for k in dart_keys[:3]):
        return False
    return True


def parse_psblock_text(filepath: str) -> TraceAnalysis:
    """Parse a PowerShell `Name : Value` block snapshot.

    Returns a minimal TraceAnalysis with:
      - One synthetic banner TraceEvent listing the record count + top keys
      - file_type = "psblock_snapshot"
    The file's raw text remains visible to the line-scanner detection
    pipeline (which is what actually matches detection patterns against
    the snapshot content).
    """
    result = TraceAnalysis(file_path=filepath, file_type="psblock_snapshot",
                           file_size=os.path.getsize(filepath))
    try:
        with open(filepath, "r", encoding="utf-8-sig", errors="replace") as fh:
            body = fh.read()
    except Exception as exc:
        result.errors.append(f"Read error: {exc}")
        return result

    if not _looks_like_psblock(body):
        result.errors.append("Not a PowerShell Name:Value snapshot")
        return result

    # Records are separated by blank lines.
    records = [r for r in re.split(r"\n\s*\n", body) if r.strip()]

    # Parse each record into a {key: value} dict
    kv_re = re.compile(r"^([A-Z][A-Za-z0-9 _]{2,40})\s*:\s*(.*?)\s*$",
                       re.MULTILINE)
    parsed: List[Dict[str, str]] = []
    key_counts: Dict[str, int] = {}
    for rec in records:
        d: Dict[str, str] = {}
        for m in kv_re.finditer(rec):
            k = m.group(1).strip()
            v = m.group(2).strip()
            if k and k not in d:
                d[k] = v
                key_counts[k] = key_counts.get(k, 0) + 1
        if d:
            parsed.append(d)

    if not parsed:
        result.errors.append("No Name:Value records found")
        return result

    # Detect snapshot kind by looking at common keys present
    keys = set(key_counts.keys())
    if {"DestinationPrefix", "InterfaceAlias", "NextHop"} <= keys:
        kind = "Get-NetRoute"
    elif {"InterfaceAlias", "IPAddress", "PrefixLength"} <= keys:
        kind = "Get-NetIPAddress"
    elif {"InterfaceAlias", "ServerAddresses"} <= keys:
        kind = "Get-DnsClientServerAddress"
    elif {"Name", "InterfaceAlias", "NetworkCategory"} <= keys:
        kind = "Get-NetConnectionProfile"
    elif {"Name", "Status", "MacAddress", "LinkSpeed"} <= keys:
        kind = "Get-NetAdapter"
    elif ("ProfileName" in keys and "DateLastConnected" in keys):
        kind = "Get-WlanProfile"
    elif ("Interface" in keys and "Description" in keys and
          "BytesSent" in keys):
        kind = "Get-NetAdapterStatistics"
    elif ("InterfaceAlias" in keys and "NetProfile.Name" in keys):
        kind = "Get-NetIPConfiguration"
    elif ("ComputerName" in keys and "RemoteAddress" in keys and
          "RemotePort" in keys):
        kind = "Test-NetConnection / Get-NetTCPConnection"
    elif ("Name" in keys and "Type" in keys and "TTL" in keys and
          "Section" in keys):
        kind = "Resolve-DnsName"
    else:
        kind = "PowerShell snapshot"

    # Top keys preview
    top_keys = ", ".join(
        f"{k}({c})" for k, c in
        sorted(key_counts.items(), key=lambda x: -x[1])[:8])

    summary = TraceEvent(
        timestamp=None,
        relative_sec=0,
        provider=kind,
        event_id=0,
        event_name="PSBlock-Snapshot",
        level=TraceEventLevel.INFO,
        message=(f"{len(parsed)} record(s) | "
                 f"Top keys: {top_keys}"),
        human_description=(f"{kind} — {len(parsed)} record(s)"),
        fields={
            "kind": kind,
            "record_count": len(parsed),
            "key_counts": key_counts,
            # Preserve a few records for downstream extractors that want
            # structured access without re-parsing the file.
            "records_sample": parsed[:50],
        },
    )
    result.events.append(summary)
    result.provider_counts[kind] = 1
    return result


# ──────────────────────────────────────────────────────────────────────────────
#  .txt content sniffer — DART export OR PowerShell snapshot OR fall-through
#  to the standard log-line scanner.
# ──────────────────────────────────────────────────────────────────────────────

def _parse_txt_dispatch(filepath: str) -> TraceAnalysis:
    """Sniff a .txt file and dispatch to the right parser.

    Order:
      1. Cisco DART export (Date:/Time:/Type:/Source: headers + ****** sep)
      2. PowerShell `Name : Value` block snapshot
      3. Fall-through (let the line-scanner handle it)
    """
    try:
        with open(filepath, "r", encoding="utf-8-sig", errors="replace") as fh:
            head = fh.read(8192)
    except Exception:
        head = ""

    # DART markers are densely packed in the first few KB of a real export
    if (head.count("Date        :") >= 2 or head.count("Date:") >= 2) and \
       ("Source" in head or "Type" in head):
        return parse_evtx_text_export(filepath)

    if _looks_like_psblock(head):
        return parse_psblock_text(filepath)

    # Fall-through: report the file as plain text — the analysis pipeline's
    # line-scanner will still ingest it.
    result = TraceAnalysis(file_path=filepath, file_type="text",
                           file_size=os.path.getsize(filepath))
    return result


def _parse_with_client_os(parser_name: str):
    """Lazy adapter — defers importing client_os_parsers until needed."""
    def _w(filepath: str):
        from . import client_os_parsers as _cop
        return getattr(_cop, parser_name)(filepath)
    return _w


_EXT_PARSERS = {
    ".etl":     parse_etl,
    ".pcap":    parse_pcap,
    ".pcapng":  parse_pcap,
    ".cap":     parse_pcap,
    ".evtx":    parse_evtx,
    ".cab":     parse_cab,
    # .txt is content-sniffed — Cisco DART exports, PowerShell `Name : Value`
    # block snapshots, and other text files all route through here.
    ".txt":     _parse_txt_dispatch,
    ".csv":     parse_winevent_csv,
    # ── Client-OS evidence formats (client_os_parsers.py) ──────────────
    ".plist":   _parse_with_client_os("parse_plist"),
    ".har":     _parse_with_client_os("parse_har"),
    ".ips":     _parse_with_client_os("parse_ips_or_crash"),
    ".crash":   _parse_with_client_os("parse_ips_or_crash"),
    ".reg":     _parse_with_client_os("parse_reg"),
    ".wer":     _parse_with_client_os("parse_wer"),
    ".dmp":     _parse_with_client_os("parse_dmp"),
    ".mdmp":    _parse_with_client_os("parse_dmp"),
    ".nettrace": _parse_with_client_os("parse_nettrace"),
    ".tracev3": _parse_with_client_os("parse_tracev3"),
    # sysdiagnose tarballs are typically .tar.gz — handled below in
    # parse_trace_file via filename-suffix sniffing.
}

SUPPORTED_EXTENSIONS = set(_EXT_PARSERS.keys())


def parse_trace_file(filepath: str) -> TraceAnalysis:
    """Auto-detect file type and parse accordingly.

    Supported (via _EXT_PARSERS): .etl, .pcap, .pcapng, .cap, .evtx,
    .cab, .txt (DART or PSBlock content-sniff), .csv (Get-WinEvent),
    .plist, .har, .ips, .crash, .reg, .wer, .dmp/.mdmp, .nettrace,
    .tracev3, plus filename-suffix-sniffed sysdiagnose .tar.gz.
    """
    filepath = os.path.abspath(filepath)
    if not os.path.isfile(filepath):
        result = TraceAnalysis(file_path=filepath, file_type="unknown", file_size=0)
        result.errors.append(f"File not found: {filepath}")
        return result

    # Multi-suffix sniffing: .tar.gz / .tgz are sysdiagnose archives
    # (only when the filename starts with sysdiagnose_ — generic
    # tarballs aren't safe to extract automatically).
    fname = os.path.basename(filepath).lower()
    if (fname.endswith(".tar.gz") or fname.endswith(".tgz")) \
            and "sysdiagnose" in fname:
        from .client_os_parsers import parse_sysdiagnose
        _log(f"  Parsing sysdiagnose archive: {os.path.basename(filepath)}")
        result = parse_sysdiagnose(filepath)
        return result

    ext = Path(filepath).suffix.lower()
    parser = _EXT_PARSERS.get(ext)
    if parser is None:
        result = TraceAnalysis(
            file_path=filepath, file_type="unknown",
            file_size=os.path.getsize(filepath),
        )
        result.errors.append(
            f"Unsupported trace file format: {ext}\n"
            f"Supported: {', '.join(sorted(SUPPORTED_EXTENSIONS))}"
        )
        return result

    _log(f"  Parsing {ext.upper()} trace: {os.path.basename(filepath)} "
         f"({os.path.getsize(filepath) / 1024 / 1024:.1f} MB)...")
    result = parser(filepath)

    # Enrich every parsed event with human-readable description + category
    # + structured fields via the YAML catalog (detections/trace_events.yaml).
    # Enrichment is best-effort; parse errors here don't discard the parse.
    try:
        from .trace_enrichment import enrich_all
        n_enriched = enrich_all(result)
        if n_enriched:
            _log(f"  Enriched {n_enriched:,} trace event(s) with human descriptions")
    except Exception as exc:
        result.errors.append(f"Enrichment failed: {exc}")

    return result


def format_trace_summary(analysis: TraceAnalysis) -> str:
    """Generate a human-readable summary of the trace analysis."""
    lines = []
    lines.append(f"Trace File: {os.path.basename(analysis.file_path)}")
    lines.append(f"Type: {analysis.file_type.upper()}")
    lines.append(f"Size: {analysis.file_size / 1024 / 1024:.1f} MB")
    if analysis.trace_start:
        lines.append(f"Start: {analysis.trace_start.strftime('%Y-%m-%d %H:%M:%S UTC')}")
    if analysis.trace_end:
        lines.append(f"End:   {analysis.trace_end.strftime('%Y-%m-%d %H:%M:%S UTC')}")
    lines.append(f"Duration: {analysis.duration_str}")
    lines.append("")

    if analysis.adapter_name:
        lines.append(f"Adapter: {analysis.adapter_name}")
    if analysis.ssids_seen:
        lines.append(f"SSIDs: {', '.join(sorted(analysis.ssids_seen))}")
    if analysis.bssids_seen:
        lines.append(f"BSSIDs: {', '.join(sorted(analysis.bssids_seen))}")
    lines.append("")

    # Provider breakdown
    if analysis.provider_counts:
        lines.append("Events by provider:")
        for prov, cnt in sorted(analysis.provider_counts.items(), key=lambda x: -x[1]):
            lines.append(f"  {prov}: {cnt:,}")
        lines.append("")

    # Event type breakdown
    if analysis.event_counts:
        lines.append("Event types:")
        for name, cnt in sorted(analysis.event_counts.items(), key=lambda x: -x[1]):
            lines.append(f"  {name}: {cnt:,}")
        lines.append("")

    # Key counters
    counters = []
    if analysis.roaming_count:
        counters.append(f"{analysis.roaming_count} roaming decisions")
    if analysis.disconnect_count:
        counters.append(f"{analysis.disconnect_count} disconnects")
    if analysis.scan_count:
        counters.append(f"{analysis.scan_count} scans")
    if analysis.auth_count:
        counters.append(f"{analysis.auth_count} security events")
    if counters:
        lines.append("Summary: " + ", ".join(counters))
        lines.append("")

    # Signal samples
    if analysis.signal_samples:
        signals = [s.signal_pct for s in analysis.signal_samples]
        lines.append(f"Signal quality: min={min(signals)}%, max={max(signals)}%, "
                     f"avg={sum(signals)//len(signals)}% ({len(signals)} samples)")
        lines.append("")

    # Sessions
    if analysis.sessions:
        lines.append(f"Sessions: {len(analysis.sessions)}")
        for i, sess in enumerate(analysis.sessions):
            lines.append(f"  [{i+1}] {sess.status} at +{sess.start_sec:.0f}s "
                        f"(dur={sess.duration_sec:.0f}s) "
                        f"SSID={sess.ssid or '?'}")
        lines.append("")

    # DNS queries (pcap)
    if analysis.dns_queries:
        lines.append(f"DNS queries: {len(analysis.dns_queries)}")
        # Show top queried domains
        domain_counts = Counter(q["name"] for q in analysis.dns_queries)
        for domain, cnt in domain_counts.most_common(10):
            lines.append(f"  {domain}: {cnt}x")
        lines.append("")

    # TLS handshakes (pcap)
    if analysis.tls_handshakes:
        lines.append(f"TLS handshakes: {len(analysis.tls_handshakes)}")
        sni_counts = Counter(h["sni"] for h in analysis.tls_handshakes if h.get("sni"))
        for sni, cnt in sni_counts.most_common(10):
            lines.append(f"  {sni}: {cnt}x")
        lines.append("")

    # Errors
    if analysis.errors:
        lines.append("Parse errors:")
        for err in analysis.errors:
            lines.append(f"  ! {err}")

    return "\n".join(lines)
