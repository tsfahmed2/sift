"""
Binary file decoders for Sift.

Includes pure-Python PCAP/PCAPNG decoder, tshark integration,
Windows ETL/EVTX decoders, event log CSV parser, macOS logarchive
decoder, SQLite UPM database analyzer, and ZIP decompressor.
All decoders return List[str] of normalized text lines.
"""

import os
import re
import sys
import csv
import gzip
import glob
import struct
import socket
import sqlite3
import subprocess
import zipfile
import datetime
from typing import Dict, List, Optional, Set, Tuple

from .utils import _log, _debug


_BINARY_EXTENSIONS: Set[str] = {
    ".pcap", ".pcapng", ".cap", ".etl",
    ".evtx",
    ".db", ".sqlite", ".sqlite3",
    ".zip", ".gz", ".tar",
    ".plist", ".bin", ".dat",
    ".logarchive",
}

_RE_NON_PRINTABLE = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ufffd]+')
_MIN_READABLE_LEN = 8


def _sanitize_binary_line(line: str) -> str:
    """Strip non-printable characters from a line while preserving readable text."""
    if not line or len(line) > 50000:
        return ""
    if all(32 <= ord(c) <= 126 or c in '\t' for c in line):
        return line
    cleaned = _RE_NON_PRINTABLE.sub(' | ', line).strip(' |')
    cleaned = re.sub(r'\s*\|\s*\|\s*', ' | ', cleaned)
    cleaned = cleaned.strip(' |').strip()
    text_chars = sum(1 for c in cleaned if c.isalnum())
    if text_chars < _MIN_READABLE_LEN:
        return ""
    return cleaned


def _tshark_available() -> bool:
    """Check if tshark (Wireshark CLI) is available."""
    try:
        result = subprocess.run(["tshark", "--version"], capture_output=True, timeout=10)
        return result.returncode == 0
    except Exception:
        return False


# ── Pure-Python PCAP decoder (zero external dependencies) ────────────────────
# Parses pcap (libpcap) and pcapng format headers + Ethernet/IPv4/IPv6/TCP/UDP
# frames to produce human-readable text lines. Used as fallback when tshark is
# not installed, enabling fully self-contained compiled binaries.

# Aliases used throughout the PCAP decoder (originally imported mid-file)
_struct = struct
_socket = socket

_PCAP_MAGIC_LE = 0xa1b2c3d4
_PCAP_MAGIC_BE = 0xd4c3b2a1
_PCAP_MAGIC_NS_LE = 0xa1b23c4d  # nanosecond resolution
_PCAP_MAGIC_NS_BE = 0x4d3cb2a1
_PCAPNG_MAGIC = 0x0a0d0d0a       # Section Header Block

# Ethernet types
_ETH_IP4 = 0x0800
_ETH_IP6 = 0x86DD
_ETH_VLAN = 0x8100
_ETH_ARP = 0x0806

# IP protocols
_PROTO_ICMP = 1
_PROTO_TCP = 6
_PROTO_UDP = 17
_PROTO_ICMPV6 = 58

# Well-known ports for protocol hints — generic ports are defined here;
# product-specific ports are merged from product.yaml at runtime.
_PORT_NAMES_BASE: Dict[int, str] = {
    53: "DNS", 80: "HTTP", 443: "HTTPS/DTLS", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt", 123: "NTP", 500: "IKE", 4500: "IPSec-NAT-T",
}

def _get_port_names() -> Dict[int, str]:
    """Return merged port name map (generic + product-specific from product.yaml)."""
    try:
        from .product_config import named_ports
        merged = dict(_PORT_NAMES_BASE)
        merged.update(named_ports())
        return merged
    except (ImportError, Exception):
        return dict(_PORT_NAMES_BASE)

_PORT_NAMES = _get_port_names()

_PROTO_NAMES: Dict[int, str] = {
    _PROTO_ICMP: "ICMP", _PROTO_TCP: "TCP", _PROTO_UDP: "UDP",
    _PROTO_ICMPV6: "ICMPv6", 47: "GRE", 50: "ESP", 51: "AH",
}


def _decode_pcap_pure_python(filepath: str, max_packets: int = 5000) -> List[str]:
    """
    Pure-Python pcap/pcapng decoder. No external dependencies.

    Produces one text line per packet in a format similar to tshark summary:
        <pkt#> <timestamp> <src_ip> -> <dst_ip> <protocol> <info>

    Handles:
        - pcap (libpcap) with microsecond and nanosecond timestamps
        - pcapng Section Header Block / Interface Description / Enhanced Packet
        - Ethernet II frames (with 802.1Q VLAN tag stripping)
        - IPv4 and IPv6 headers
        - TCP, UDP, ICMP, ICMPv6 headers
        - DNS query/response name extraction (UDP/TCP port 53)
        - TLS ClientHello SNI extraction
        - Zscaler-specific port annotations
    """
    lines: List[str] = []
    fname = os.path.basename(filepath)

    # Cap in-memory PCAP read (64 MiB is ample for max_packets=5000 summary frames)
    _MAX_PCAP_BYTES = 64 * 1024 * 1024
    try:
        with open(filepath, "rb") as f:
            data = f.read(_MAX_PCAP_BYTES)
    except Exception as e:
        return [f"[WARN] Cannot read pcap {fname}: {e}"]

    if len(data) < 24:
        return [f"[WARN] Pcap {fname} too small ({len(data)} bytes)"]

    magic = _struct.unpack("<I", data[0:4])[0]

    # Dispatch to pcapng or classic pcap
    if magic == _PCAPNG_MAGIC:
        lines = _parse_pcapng(data, fname, max_packets)
    elif magic in (_PCAP_MAGIC_LE, _PCAP_MAGIC_NS_LE):
        lines = _parse_pcap_classic(data, fname, max_packets, little_endian=True,
                                     nanosecond=(magic == _PCAP_MAGIC_NS_LE))
    elif magic in (_PCAP_MAGIC_BE, _PCAP_MAGIC_NS_BE):
        lines = _parse_pcap_classic(data, fname, max_packets, little_endian=False,
                                     nanosecond=(magic == _PCAP_MAGIC_NS_BE))
    else:
        lines = [f"[WARN] Unknown pcap magic 0x{magic:08x} in {fname}"]

    if not lines:
        lines = [f"[INFO] Packet capture {fname}: 0 packets decoded"]

    # Prepend summary line
    pkt_count = sum(1 for l in lines if not l.startswith("["))
    lines.insert(0, f"[INFO] Packet capture {fname}: {pkt_count} packets decoded (pure-Python decoder)")
    return lines


def _parse_pcap_classic(data: bytes, fname: str, max_packets: int,
                         little_endian: bool, nanosecond: bool) -> List[str]:
    """Parse classic libpcap format."""
    lines: List[str] = []
    endian = "<" if little_endian else ">"

    # Global header: magic(4) + ver_major(2) + ver_minor(2) + thiszone(4) +
    #                sigfigs(4) + snaplen(4) + linktype(4) = 24 bytes
    if len(data) < 24:
        return lines
    linktype = _struct.unpack(f"{endian}I", data[20:24])[0]
    offset = 24
    pkt_num = 0

    while offset + 16 <= len(data) and pkt_num < max_packets:
        # Packet header: ts_sec(4) + ts_usec(4) + incl_len(4) + orig_len(4)
        ts_sec, ts_frac, incl_len, orig_len = _struct.unpack(
            f"{endian}IIII", data[offset:offset + 16])
        offset += 16

        if incl_len > 262144 or offset + incl_len > len(data):
            break  # sanity guard

        pkt_data = data[offset:offset + incl_len]
        offset += incl_len
        pkt_num += 1

        # Build timestamp
        if nanosecond:
            ts = datetime.datetime.fromtimestamp(ts_sec + ts_frac / 1e9)
        else:
            ts = datetime.datetime.fromtimestamp(ts_sec + ts_frac / 1e6)
        ts_str = ts.strftime("%Y-%m-%d %H:%M:%S.") + f"{ts_frac:06d}"[:6]

        line = _decode_packet(pkt_num, ts_str, pkt_data, linktype, orig_len)
        if line:
            lines.append(line)

    return lines


def _parse_pcapng(data: bytes, fname: str, max_packets: int) -> List[str]:
    """Parse pcapng format (Section Header + Interface Description + Enhanced Packet blocks)."""
    lines: List[str] = []
    offset = 0
    endian = "<"  # pcapng byte order determined by SHB
    if_tsresol: Dict[int, float] = {}  # interface_id -> timestamp resolution
    pkt_num = 0

    while offset + 8 <= len(data) and pkt_num < max_packets:
        if offset + 8 > len(data):
            break
        block_type = _struct.unpack(f"{endian}I", data[offset:offset + 4])[0]
        block_len = _struct.unpack(f"{endian}I", data[offset + 4:offset + 8])[0]

        if block_len < 12 or offset + block_len > len(data):
            break  # corrupt

        if block_type == 0x0a0d0d0a:  # Section Header Block
            if block_len >= 16:
                bom = _struct.unpack("<I", data[offset + 8:offset + 12])[0]
                if bom == 0x1a2b3c4d:
                    endian = "<"
                elif bom == 0x4d3c2b1a:
                    endian = ">"
                # Re-read block_len with correct endianness
                block_len = _struct.unpack(f"{endian}I", data[offset + 4:offset + 8])[0]

        elif block_type == 0x00000001:  # Interface Description Block
            if block_len >= 20:
                idb_linktype = _struct.unpack(f"{endian}H", data[offset + 8:offset + 10])[0]
                idb_id = len(if_tsresol)
                if_tsresol[idb_id] = 1e-6  # default microsecond

                # Parse options for if_tsresol
                opt_off = offset + 16
                opt_end = offset + block_len - 4  # exclude trailing block_total_length
                while opt_off + 4 <= opt_end:
                    opt_code = _struct.unpack(f"{endian}H", data[opt_off:opt_off + 2])[0]
                    opt_len = _struct.unpack(f"{endian}H", data[opt_off + 2:opt_off + 4])[0]
                    if opt_code == 0:  # opt_endofopt
                        break
                    if opt_code == 9 and opt_len >= 1:  # if_tsresol
                        tsresol_byte = data[opt_off + 4]
                        if tsresol_byte & 0x80:
                            if_tsresol[idb_id] = 1.0 / (2 ** (tsresol_byte & 0x7f))
                        else:
                            if_tsresol[idb_id] = 1.0 / (10 ** tsresol_byte)
                    opt_off += 4 + opt_len
                    if opt_off % 4:  # pad to 4-byte boundary
                        opt_off += 4 - (opt_off % 4)

        elif block_type == 0x00000006:  # Enhanced Packet Block
            if block_len >= 32:
                iface_id = _struct.unpack(f"{endian}I", data[offset + 8:offset + 12])[0]
                ts_hi = _struct.unpack(f"{endian}I", data[offset + 12:offset + 16])[0]
                ts_lo = _struct.unpack(f"{endian}I", data[offset + 16:offset + 20])[0]
                cap_len = _struct.unpack(f"{endian}I", data[offset + 20:offset + 24])[0]
                orig_len = _struct.unpack(f"{endian}I", data[offset + 24:offset + 28])[0]

                ts_raw = (ts_hi << 32) | ts_lo
                resol = if_tsresol.get(iface_id, 1e-6)
                ts_seconds = ts_raw * resol
                try:
                    ts = datetime.datetime.fromtimestamp(ts_seconds)
                    ts_str = ts.strftime("%Y-%m-%d %H:%M:%S.%f")
                except (OSError, OverflowError, ValueError):
                    ts_str = f"ts={ts_raw}"

                pkt_start = offset + 28
                if pkt_start + cap_len <= len(data):
                    pkt_data = data[pkt_start:pkt_start + cap_len]
                    pkt_num += 1
                    linktype = 1  # Ethernet (standard for pcapng)
                    line = _decode_packet(pkt_num, ts_str, pkt_data, linktype, orig_len)
                    if line:
                        lines.append(line)

        offset += block_len
        # pcapng blocks are padded to 4-byte boundaries
        if offset % 4:
            offset += 4 - (offset % 4)

    return lines


def _decode_packet(pkt_num: int, ts_str: str, pkt_data: bytes,
                    linktype: int, orig_len: int) -> str:
    """Decode a single packet from raw bytes to a summary line."""
    # Skip non-Ethernet linktypes (loopback=0, raw IP=101, Linux SLL=113)
    eth_offset = 0
    if linktype == 1:  # Ethernet
        eth_offset = 0
    elif linktype == 0:  # Loopback (BSD null)
        if len(pkt_data) >= 4:
            family = _struct.unpack("<I", pkt_data[0:4])[0]
            if family == 2:  # AF_INET
                return _decode_ip_packet(pkt_num, ts_str, pkt_data[4:], 4, orig_len)
            elif family in (24, 28, 30):  # AF_INET6 variants
                return _decode_ip_packet(pkt_num, ts_str, pkt_data[4:], 6, orig_len)
        return ""
    elif linktype == 101:  # Raw IPv4/IPv6
        if len(pkt_data) >= 1:
            ver = (pkt_data[0] >> 4) & 0xf
            return _decode_ip_packet(pkt_num, ts_str, pkt_data, ver, orig_len)
        return ""
    elif linktype == 113:  # Linux SLL
        if len(pkt_data) >= 16:
            proto = _struct.unpack("!H", pkt_data[14:16])[0]
            if proto == _ETH_IP4:
                return _decode_ip_packet(pkt_num, ts_str, pkt_data[16:], 4, orig_len)
            elif proto == _ETH_IP6:
                return _decode_ip_packet(pkt_num, ts_str, pkt_data[16:], 6, orig_len)
        return ""
    elif linktype == 276:  # Linux SLL2
        if len(pkt_data) >= 20:
            proto = _struct.unpack("!H", pkt_data[0:2])[0]
            if proto == _ETH_IP4:
                return _decode_ip_packet(pkt_num, ts_str, pkt_data[20:], 4, orig_len)
            elif proto == _ETH_IP6:
                return _decode_ip_packet(pkt_num, ts_str, pkt_data[20:], 6, orig_len)
        return ""
    else:
        return f"{pkt_num} {ts_str} [linktype={linktype}] {orig_len} bytes"

    # Ethernet II: dst(6) + src(6) + type(2) = 14 bytes
    if len(pkt_data) < 14:
        return ""

    eth_type = _struct.unpack("!H", pkt_data[12:14])[0]
    payload = pkt_data[14:]

    # Strip 802.1Q VLAN tag(s)
    while eth_type == _ETH_VLAN and len(payload) >= 4:
        eth_type = _struct.unpack("!H", payload[2:4])[0]
        payload = payload[4:]

    if eth_type == _ETH_IP4:
        return _decode_ip_packet(pkt_num, ts_str, payload, 4, orig_len)
    elif eth_type == _ETH_IP6:
        return _decode_ip_packet(pkt_num, ts_str, payload, 6, orig_len)
    elif eth_type == _ETH_ARP:
        return f"{pkt_num} {ts_str} ARP {orig_len} bytes"
    else:
        return f"{pkt_num} {ts_str} EthType=0x{eth_type:04x} {orig_len} bytes"


def _decode_ip_packet(pkt_num: int, ts_str: str, ip_data: bytes,
                       version: int, orig_len: int) -> str:
    """Decode IPv4 or IPv6 header + transport layer."""
    if version == 4:
        if len(ip_data) < 20:
            return ""
        ihl = (ip_data[0] & 0x0f) * 4
        total_len = _struct.unpack("!H", ip_data[2:4])[0]
        proto = ip_data[9]
        src_ip = _socket.inet_ntoa(ip_data[12:16])
        dst_ip = _socket.inet_ntoa(ip_data[16:20])
        transport_data = ip_data[ihl:]
    elif version == 6:
        if len(ip_data) < 40:
            return ""
        proto = ip_data[6]  # next header
        src_ip = _socket.inet_ntop(_socket.AF_INET6, ip_data[8:24])
        dst_ip = _socket.inet_ntop(_socket.AF_INET6, ip_data[24:40])
        transport_data = ip_data[40:]
        # Skip extension headers (simplified — handles common cases)
        ext_headers = {0, 43, 44, 60}  # Hop-by-Hop, Routing, Fragment, Destination
        while proto in ext_headers and len(transport_data) >= 8:
            proto = transport_data[0]
            ext_len = (transport_data[1] + 1) * 8
            transport_data = transport_data[ext_len:]
    else:
        return f"{pkt_num} {ts_str} IP?v{version} {orig_len} bytes"

    proto_name = _PROTO_NAMES.get(proto, f"Proto={proto}")
    info = ""

    if proto == _PROTO_TCP and len(transport_data) >= 20:
        src_port = _struct.unpack("!H", transport_data[0:2])[0]
        dst_port = _struct.unpack("!H", transport_data[2:4])[0]
        flags_byte = transport_data[13]
        flag_strs = []
        if flags_byte & 0x02: flag_strs.append("SYN")
        if flags_byte & 0x10: flag_strs.append("ACK")
        if flags_byte & 0x01: flag_strs.append("FIN")
        if flags_byte & 0x04: flag_strs.append("RST")
        if flags_byte & 0x08: flag_strs.append("PSH")
        flags_label = ",".join(flag_strs) if flag_strs else "."

        # Port annotations
        port_hint = _PORT_NAMES.get(dst_port, _PORT_NAMES.get(src_port, ""))
        if port_hint:
            port_hint = f" ({port_hint})"

        # TLS ClientHello SNI extraction
        data_offset = ((transport_data[12] >> 4) & 0xf) * 4
        tcp_payload = transport_data[data_offset:] if data_offset < len(transport_data) else b""
        sni = _extract_tls_sni(tcp_payload)
        sni_str = f" SNI={sni}" if sni else ""

        # DNS over TCP
        dns_str = ""
        if dst_port == 53 or src_port == 53:
            dns_str = _decode_dns_summary(tcp_payload[2:] if len(tcp_payload) > 2 else b"")

        info = f"{src_port} -> {dst_port} [{flags_label}]{port_hint}{sni_str}{dns_str}"

    elif proto == _PROTO_UDP and len(transport_data) >= 8:
        src_port = _struct.unpack("!H", transport_data[0:2])[0]
        dst_port = _struct.unpack("!H", transport_data[2:4])[0]
        udp_payload = transport_data[8:]

        port_hint = _PORT_NAMES.get(dst_port, _PORT_NAMES.get(src_port, ""))
        if port_hint:
            port_hint = f" ({port_hint})"

        # DNS decode
        dns_str = ""
        if dst_port == 53 or src_port == 53:
            dns_str = _decode_dns_summary(udp_payload)

        # DTLS detection (Zscaler Z-Tunnel 2.0 uses DTLS on UDP 443)
        dtls_str = ""
        if len(udp_payload) >= 13 and udp_payload[0] in (20, 21, 22, 23, 25):
            # ContentType: 20=ChangeCipherSpec 21=Alert 22=Handshake 23=AppData 25=Heartbeat
            dtls_types = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake",
                          23: "ApplicationData", 25: "Heartbeat"}
            ct = dtls_types.get(udp_payload[0], f"Type{udp_payload[0]}")
            dtls_ver = _struct.unpack("!H", udp_payload[1:3])[0]
            if dtls_ver in (0xfeff, 0xfefd, 0xfefc):  # DTLS 1.0, 1.2, 1.3
                ver_names = {0xfeff: "1.0", 0xfefd: "1.2", 0xfefc: "1.3"}
                dtls_str = f" DTLS/{ver_names.get(dtls_ver, '?')} {ct}"
                # Extract SNI from DTLS ClientHello
                if udp_payload[0] == 22 and len(udp_payload) > 25:
                    sni = _extract_tls_sni(udp_payload[13:])  # skip DTLS record header
                    if sni:
                        dtls_str += f" SNI={sni}"

        info = f"{src_port} -> {dst_port}{port_hint}{dns_str}{dtls_str}"

    elif proto == _PROTO_ICMP and len(transport_data) >= 8:
        icmp_type = transport_data[0]
        icmp_code = transport_data[1]
        icmp_names = {0: "Echo Reply", 3: "Dest Unreachable", 8: "Echo Request",
                      11: "Time Exceeded"}
        info = f"Type={icmp_type}({icmp_names.get(icmp_type, '?')}) Code={icmp_code}"

    elif proto == _PROTO_ICMPV6 and len(transport_data) >= 8:
        icmp_type = transport_data[0]
        icmp_code = transport_data[1]
        info = f"Type={icmp_type} Code={icmp_code}"

    return f"{pkt_num} {ts_str} {src_ip} -> {dst_ip} {proto_name} {info} len={orig_len}"


def _extract_tls_sni(payload: bytes) -> str:
    """Extract Server Name Indication from a TLS/DTLS ClientHello."""
    try:
        # TLS record: ContentType(1) + Version(2) + Length(2) + Handshake
        # We may receive just the handshake payload (DTLS case)
        data = payload
        # If it starts with a TLS record header, skip it
        if len(data) > 5 and data[0] == 22:
            data = data[5:]
        # Handshake: Type(1) + Length(3) + ...
        if len(data) < 6 or data[0] != 1:  # ClientHello
            return ""
        # Skip: type(1) + length(3) + client_version(2) + random(32) = 38
        pos = 38
        if pos >= len(data):
            return ""
        # Session ID
        sid_len = data[pos]
        pos += 1 + sid_len
        if pos + 2 > len(data):
            return ""
        # Cipher suites
        cs_len = _struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 2 + cs_len
        if pos >= len(data):
            return ""
        # Compression methods
        cm_len = data[pos]
        pos += 1 + cm_len
        if pos + 2 > len(data):
            return ""
        # Extensions length
        ext_len = _struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 2
        ext_end = pos + ext_len
        while pos + 4 <= ext_end and pos + 4 <= len(data):
            ext_type = _struct.unpack("!H", data[pos:pos + 2])[0]
            ext_data_len = _struct.unpack("!H", data[pos + 2:pos + 4])[0]
            pos += 4
            if ext_type == 0 and ext_data_len >= 5:  # server_name
                # SNI list length (2) + type (1) + name_length (2) + name
                if pos + 5 <= len(data):
                    name_len = _struct.unpack("!H", data[pos + 3:pos + 5])[0]
                    if pos + 5 + name_len <= len(data):
                        return data[pos + 5:pos + 5 + name_len].decode("ascii", errors="replace")
            pos += ext_data_len
    except Exception:
        pass
    return ""


def _decode_dns_summary(dns_data: bytes) -> str:
    """Extract DNS query/response name from raw DNS payload."""
    if len(dns_data) < 12:
        return ""
    try:
        flags = _struct.unpack("!H", dns_data[2:4])[0]
        is_response = bool(flags & 0x8000)
        rcode = flags & 0x000f
        qdcount = _struct.unpack("!H", dns_data[4:6])[0]

        # Parse first question name
        pos = 12
        labels = []
        for _ in range(128):  # safety limit
            if pos >= len(dns_data):
                break
            label_len = dns_data[pos]
            if label_len == 0:
                pos += 1
                break
            if label_len >= 0xc0:  # compression pointer
                if pos + 1 < len(dns_data):
                    ptr = _struct.unpack("!H", dns_data[pos:pos + 2])[0] & 0x3fff
                    # Follow pointer (one level only to avoid loops)
                    p = ptr
                    for _ in range(64):
                        if p >= len(dns_data):
                            break
                        ll = dns_data[p]
                        if ll == 0:
                            break
                        if ll >= 0xc0:
                            break
                        if p + 1 + ll <= len(dns_data):
                            labels.append(dns_data[p + 1:p + 1 + ll].decode("ascii", errors="replace"))
                        p += 1 + ll
                pos += 2
                break
            if pos + 1 + label_len <= len(dns_data):
                labels.append(dns_data[pos + 1:pos + 1 + label_len].decode("ascii", errors="replace"))
            pos += 1 + label_len

        qname = ".".join(labels) if labels else "?"

        if is_response:
            rcode_names = {0: "NoError", 1: "FormErr", 2: "ServFail", 3: "NXDomain",
                           5: "Refused"}
            rc = rcode_names.get(rcode, f"RCode={rcode}")
            return f" DNS Response {qname} [{rc}]"
        else:
            return f" DNS Query {qname}"
    except Exception:
        return ""


def _decode_pcap_via_tshark(filepath: str, max_packets: int = 5000) -> List[str]:
    """Decode a packet capture file. Prefers tshark, falls back to pure-Python decoder."""
    if not _tshark_available():
        return _decode_pcap_pure_python(filepath, max_packets)
    lines: List[str] = []
    try:
        result = subprocess.run(
            ["tshark", "-r", filepath, "-c", str(max_packets),
             "-T", "fields", "-e", "frame.number", "-e", "frame.time",
             "-e", "ip.src", "-e", "ip.dst", "-e", "_ws.col.Protocol",
             "-e", "_ws.col.Info", "-E", "header=y", "-E", "separator=|", "-E", "quote=n"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        if result.returncode == 0 and result.stdout:
            for raw in result.stdout.splitlines():
                raw = raw.strip()
                if raw:
                    parts = [p.strip() for p in raw.split('|') if p.strip()]
                    lines.append(' '.join(parts))
        else:
            result2 = subprocess.run(
                ["tshark", "-r", filepath, "-c", str(max_packets)],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
            if result2.stdout:
                for raw in result2.stdout.splitlines():
                    if raw.strip():
                        lines.append(raw.strip())
    except subprocess.TimeoutExpired:
        lines.append(f"[WARN] tshark timed out for {os.path.basename(filepath)}")
    except Exception as e:
        lines.append(f"[WARN] tshark error for {os.path.basename(filepath)}: {e}")
    if not lines:
        lines.append(f"[INFO] Packet capture: {os.path.basename(filepath)} — no packets decoded")
    return lines


def _decode_etl_trace(filepath: str, max_lines: int = 20000) -> List[str]:
    """Decode a Windows ETW trace (.etl) file from netsh trace or WLAN diagnostics.

    Tries in order:
      1. netsh trace convert (best for netsh trace output)
      2. tracerpt (generic ETW decoder, outputs CSV)
      3. tshark (if it's actually a packet capture .etl)
      4. Binary text extraction fallback
    """
    lines: List[str] = []
    basename = os.path.basename(filepath)

    # Strategy 1: netsh trace convert → text
    if sys.platform == "win32":
        try:
            import tempfile
            with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as tmp:
                tmp_path = tmp.name
            result = subprocess.run(
                ["netsh", "trace", "convert", f"input={filepath}",
                 f"output={tmp_path}", "overwrite=yes", "dump=txt"],
                capture_output=True, text=True, timeout=120,
                encoding="utf-8", errors="replace",
            )
            if result.returncode == 0 and os.path.isfile(tmp_path):
                with open(tmp_path, "r", encoding="utf-8", errors="replace") as fh:
                    count = 0
                    for line in fh:
                        line = line.rstrip()
                        if not line:
                            continue
                        lines.append(line)
                        count += 1
                        if count >= max_lines:
                            lines.append(f"[INFO] Truncated at {max_lines:,} lines")
                            break
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            if lines:
                lines.insert(0, f"[INFO] ETW trace decoded via netsh trace convert: {basename} — {len(lines):,} lines")
                return lines
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
            pass

    # Strategy 2: tracerpt → CSV
    if sys.platform == "win32":
        try:
            import tempfile
            with tempfile.NamedTemporaryFile(suffix=".csv", delete=False) as tmp:
                tmp_path = tmp.name
            result = subprocess.run(
                ["tracerpt", filepath, "-o", tmp_path, "-of", "CSV", "-lr", "-y"],
                capture_output=True, text=True, timeout=120,
                encoding="utf-8", errors="replace",
            )
            if result.returncode == 0 and os.path.isfile(tmp_path):
                with open(tmp_path, "r", encoding="utf-8", errors="replace") as fh:
                    count = 0
                    for line in fh:
                        line = line.rstrip()
                        if not line:
                            continue
                        lines.append(line)
                        count += 1
                        if count >= max_lines:
                            lines.append(f"[INFO] Truncated at {max_lines:,} lines")
                            break
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            # Also try to clean up tracerpt's default summary file
            try:
                os.unlink("dumpfile.xml")
            except OSError:
                pass
            if lines:
                lines.insert(0, f"[INFO] ETW trace decoded via tracerpt: {basename} — {len(lines):,} lines")
                return lines
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
            pass

    # Strategy 3: maybe it's a packet capture .etl (Network Monitor / Message Analyzer)
    try:
        decoded = _decode_pcap_via_tshark(filepath)
        if decoded and not all("[WARN]" in l or "[INFO]" in l for l in decoded):
            return decoded
    except Exception:
        pass

    # Strategy 4: binary text extraction
    try:
        with open(filepath, "rb") as fh:
            raw = fh.read(min(10_000_000, os.path.getsize(filepath)))
        text_chunks = re.findall(rb'[\x20-\x7e]{20,}', raw)
        if text_chunks:
            lines.append(f"[INFO] ETW trace (binary extraction): {basename}")
            for chunk in text_chunks[:max_lines]:
                try:
                    lines.append(chunk.decode("utf-8", errors="replace"))
                except Exception:
                    pass
    except Exception as e:
        lines.append(f"[WARN] Failed to decode ETL {basename}: {e}")

    if not lines:
        lines.append(
            f"[INFO] ETW trace: {basename} — "
            f"decode on Windows with: netsh trace convert input=\"{basename}\" output=\"{basename}.txt\""
        )
    return lines


def _decode_evtx_file(filepath: str, max_events: int = 10000) -> List[str]:
    """Decode a Windows Event Log (.evtx) file."""
    lines: List[str] = []
    basename = os.path.basename(filepath)
    # Strategy 1: python-evtx
    try:
        import Evtx.Evtx as evtx
        import xml.etree.ElementTree as ET
        count = 0
        with evtx.Evtx(filepath) as log:
            for record in log.records():
                if count >= max_events:
                    lines.append(f"[INFO] Truncated at {max_events} events")
                    break
                try:
                    xml_str = record.xml()
                    root = ET.fromstring(xml_str)
                    ns = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event'}
                    sys_el = root.find('e:System', ns)
                    time_created = provider = event_id = level = ""
                    if sys_el is not None:
                        tc = sys_el.find('e:TimeCreated', ns)
                        if tc is not None: time_created = tc.get('SystemTime', '')
                        prov = sys_el.find('e:Provider', ns)
                        if prov is not None: provider = prov.get('Name', '')
                        eid = sys_el.find('e:EventID', ns)
                        if eid is not None and eid.text: event_id = eid.text
                        lvl = sys_el.find('e:Level', ns)
                        if lvl is not None and lvl.text:
                            level = {'1':'Critical','2':'Error','3':'Warning','4':'Information','5':'Verbose'}.get(lvl.text, f'Level{lvl.text}')
                    data_parts = []
                    for data_el in root.iter():
                        if data_el.tag.endswith('}Data') or data_el.tag == 'Data':
                            name = data_el.get('Name', '')
                            text = (data_el.text or '').strip()
                            if text:
                                data_parts.append(f"{name}={text[:300]}" if name else text[:300])
                    data_str = ' | '.join(data_parts)
                    line = f"{time_created} [{level}] {provider} EventID={event_id}"
                    if data_str: line += f" {data_str}"
                    lines.append(line)
                    count += 1
                except Exception:
                    count += 1
        if lines: return lines
    except ImportError:
        pass
    except Exception as e:
        lines.append(f"[WARN] python-evtx failed for {basename}: {e}")
    # Strategy 2: wevtutil (Windows)
    if sys.platform == 'win32' or sys.platform.startswith('win'):
        try:
            result = subprocess.run(
                ['wevtutil', 'qe', filepath, '/lf:true', '/f:text', '/c:' + str(max_events)],
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=120)
            if result.returncode == 0 and result.stdout:
                for raw in result.stdout.splitlines():
                    if raw.strip(): lines.append(raw.strip())
                if lines: return lines
        except Exception: pass
    # Strategy 3: binary text extraction
    try:
        with open(filepath, 'rb') as f:
            raw_bytes = f.read(10 * 1024 * 1024)
        text = raw_bytes.decode('utf-16-le', errors='replace')
        for chunk in text.split('\x00\x00'):
            chunk = chunk.strip('\x00').strip()
            if len(chunk) >= 10:
                sanitized = _sanitize_binary_line(chunk)
                if sanitized:
                    lines.append(sanitized)
                    if len(lines) >= max_events: break
    except Exception as e:
        lines.append(f"[WARN] Binary extraction failed for {basename}: {e}")
    if not lines:
        lines.append(f"[INFO] Windows Event Log: {basename} — install python-evtx for full decode")
    return lines


def _is_windows_eventlog_csv(filepath: str) -> bool:
    """Detect if a CSV is a PowerShell-exported Windows Event Log (UTF-8 or UTF-16)."""
    try:
        from .utils import read_text_auto_encoding
        head = read_text_auto_encoding(filepath, max_bytes=8192)
        header = (head.splitlines()[0] if head else "").lower()
        markers = ('providername', 'timecreated', 'logname', 'leveldisplayname', 'processid')
        return sum(1 for m in markers if m in header) >= 2
    except Exception:
        return False


def _decode_eventlog_csv(filepath: str, max_events: int = 20000) -> List[str]:
    """Parse a PowerShell-exported Event Log CSV into readable lines (UTF-8 or UTF-16)."""
    import io
    from .utils import read_text_auto_encoding
    lines: List[str] = []
    basename = os.path.basename(filepath)
    try:
        text_body = read_text_auto_encoding(filepath)
        with io.StringIO(text_body, newline="") as f:
            reader = csv.DictReader(f)
            if not reader.fieldnames:
                return [f"[INFO] Empty CSV: {basename}"]
            field_map = {fn.lstrip('\ufeff').lower().strip().strip('"'): fn for fn in reader.fieldnames}
            count = 0
            for row in reader:
                if count >= max_events:
                    lines.append(f"[INFO] Truncated at {max_events} events")
                    break
                def _get(key):
                    actual = field_map.get(key.lower(), key)
                    return (row.get(actual, '') or '').strip().strip('"')
                time_created = _get('TimeCreated')
                level = _get('LevelDisplayName') or _get('Level')
                provider = _get('ProviderName')
                event_id = _get('Id')
                log_name = _get('LogName')
                message = _get('Message')
                if message:
                    message = re.sub(r'[\r\n]+', ' | ', message)
                    message = re.sub(r'\s*\|\s*\|\s*', ' | ', message)
                    message = message.strip(' |').strip()
                    if len(message) > 800: message = message[:800] + '...'
                process_id = _get('ProcessId')
                thread_id = _get('ThreadId')
                user_id = _get('UserId')
                parts = []
                if time_created: parts.append(time_created)
                if level: parts.append(f"[{level}]")
                if provider: parts.append(provider)
                if event_id: parts.append(f"EventID={event_id}")
                if process_id and process_id != '0' and process_id != '':
                    parts.append(f"PID={process_id}")
                if thread_id and thread_id != '0' and thread_id != '':
                    parts.append(f"TID={thread_id}")
                if user_id: parts.append(f"UID={user_id}")
                if log_name: parts.append(f"Log={log_name}")
                if message: parts.append(message)
                if parts:
                    lines.append(' '.join(parts))
                    count += 1
    except Exception as e:
        lines.append(f"[WARN] CSV parse failed for {basename}: {e}")
    if not lines:
        lines.append(f"[INFO] CSV: {basename} — no event records parsed")
    return lines


def _decode_logarchive(dirpath: str, max_lines: int = 10000) -> List[str]:
    """Decode a macOS .logarchive directory via `log show`."""
    lines: List[str] = []
    basename = os.path.basename(dirpath)
    if sys.platform == 'darwin':
        try:
            result = subprocess.run(
                ['log', 'show', '--archive', dirpath, '--style', 'syslog', '--info'],
                capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=120)
            if result.returncode == 0 and result.stdout:
                for raw in result.stdout.splitlines():
                    raw = raw.strip()
                    if raw and not raw.startswith('Timestamp'):
                        lines.append(raw)
                        if len(lines) >= max_lines: break
                if lines: return lines
        except Exception as e:
            lines.append(f"[WARN] log show failed for {basename}: {e}")
    if not lines:
        lines.append(f"[INFO] macOS log archive: {basename} — requires macOS `log show` to decode")
    return lines


def _decode_sqlite_rows(filepath: str, max_rows: int = 2000) -> List[str]:
    """Extract readable rows from a SQLite database.

    For UPM device events databases (upm_device_events.db), performs
    event frequency analysis and generates synthetic SQLITE_ANALYSIS lines
    that the pattern matcher can detect as issues (e.g. DTLS timeout storms,
    ZIA state flapping, network disconnect storms).
    """
    lines: List[str] = []
    basename = os.path.basename(filepath).lower()
    is_upm_db = "upm" in basename and "event" in basename

    try:
        import contextlib
        from .utils import open_sqlite_readonly
        with contextlib.closing(open_sqlite_readonly(filepath)) as conn:
            conn.text_factory = lambda b: b.decode('utf-8', errors='replace')
            cursor = conn.cursor()
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = [row[0] for row in cursor.fetchall()]

            # ── UPM Device Events frequency analysis ─────────────────────────
            if is_upm_db and "EVENTS" in tables:
                lines.append(f"[SQLITE_ANALYSIS] Analyzing UPM device events database: {os.path.basename(filepath)}")
                try:
                    # Get total event count
                    cursor.execute("SELECT COUNT(*) FROM EVENTS")
                    total_events = cursor.fetchone()[0]
                    lines.append(f"[SQLITE_ANALYSIS] total_events={total_events}")

                    # Get column names
                    cursor.execute("SELECT * FROM EVENTS LIMIT 1")
                    col_names = [desc[0] for desc in cursor.description] if cursor.description else []

                    # Frequency analysis by EVENT_NAME
                    if "EVENT_NAME" in col_names:
                        cursor.execute(
                            "SELECT EVENT_NAME, COUNT(*) as cnt FROM EVENTS "
                            "GROUP BY EVENT_NAME ORDER BY cnt DESC"
                        )
                        event_counts = cursor.fetchall()

                        # Load storm thresholds from product config
                        try:
                            from .product_config import storm_thresholds as _cfg_storm_thresholds, storm_default_threshold
                            _STORM_THRESHOLDS = _cfg_storm_thresholds()
                            _DEFAULT_STORM_THRESHOLD = storm_default_threshold()
                        except (ImportError, Exception):
                            _STORM_THRESHOLDS = {}
                            _DEFAULT_STORM_THRESHOLD = 100

                        for event_name, count in event_counts:
                            threshold = _STORM_THRESHOLDS.get(event_name, _DEFAULT_STORM_THRESHOLD)
                            exceeded = count >= threshold
                            lines.append(
                                f"[SQLITE_ANALYSIS] event={event_name} count={count} "
                                f"threshold={threshold} threshold_exceeded={exceeded}"
                            )

                        # Time-range analysis for top events (detect bursts)
                        if "EVENT_TIME" in col_names:
                            for event_name, count in event_counts[:10]:  # top 10 events
                                if count < 5:
                                    continue
                                try:
                                    cursor.execute(
                                        "SELECT MIN(EVENT_TIME), MAX(EVENT_TIME) FROM EVENTS "
                                        "WHERE EVENT_NAME = ?", (event_name,)
                                    )
                                    row = cursor.fetchone()
                                    if row and row[0] and row[1]:
                                        min_time, max_time = row[0], row[1]
                                        lines.append(
                                            f"[SQLITE_ANALYSIS] event={event_name} "
                                            f"first_seen={min_time} last_seen={max_time} count={count}"
                                        )
                                except Exception:
                                    pass

                        # Metrics extraction for timeout events
                        if "ZEVENT_METRICS" in col_names:
                            for event_name, count in event_counts[:5]:
                                if "timeout" in event_name.lower() or "fail" in event_name.lower():
                                    try:
                                        cursor.execute(
                                            "SELECT ZEVENT_METRICS FROM EVENTS "
                                            "WHERE EVENT_NAME = ? AND ZEVENT_METRICS IS NOT NULL "
                                            "LIMIT 5", (event_name,)
                                        )
                                        for mrow in cursor:
                                            if mrow[0]:
                                                metrics_str = str(mrow[0])[:300]
                                                lines.append(
                                                    f"[SQLITE_ANALYSIS] event={event_name} "
                                                    f"metrics={metrics_str}"
                                                )
                                    except Exception:
                                        pass

                    # Generate synthetic detection lines for pattern matching
                    for event_name, count in event_counts:
                        threshold = _STORM_THRESHOLDS.get(event_name, _DEFAULT_STORM_THRESHOLD)
                        if count >= threshold:
                            lines.append(
                                f"[SQLITE_ANALYSIS] STORM_DETECTED event={event_name} "
                                f"count={count} threshold={threshold}"
                            )
                        # Also emit individual event names so patterns can match
                        if count > 0:
                            lines.append(
                                f"[SQLITE_ANALYSIS] UPM_EVENT {event_name} total_occurrences={count}"
                            )

                except Exception as e:
                    lines.append(f"[SQLITE_ANALYSIS] Error analyzing EVENTS table: {e}")

            # ── Standard row extraction (for all tables) ─────────────────────
            rows_left = max_rows
            for table in tables:
                if rows_left <= 0:
                    break
                # For UPM DBs, skip EVENTS table in raw extraction (already analyzed)
                if is_upm_db and table == "EVENTS":
                    continue
                try:
                    safe_table = '"' + str(table).replace('"', '""') + '"'
                    cursor.execute(f"SELECT * FROM {safe_table} LIMIT ?", (rows_left,))
                    col_names = [desc[0] for desc in cursor.description] if cursor.description else []
                    if col_names:
                        lines.append(f"[Table: {table}] Columns: {', '.join(col_names)}")
                    for row in cursor:
                        parts = []
                        for i, val in enumerate(row):
                            col = col_names[i] if i < len(col_names) else f"col{i}"
                            if val is not None:
                                sval = str(val)[:500]
                                if any(ord(c) < 32 and c not in '\t\n' for c in sval[:50]):
                                    sval = f"<binary {len(str(val))} bytes>"
                                parts.append(f"{col}={sval}")
                        lines.append(f"[{table}] {' | '.join(parts)}")
                        rows_left -= 1
                except Exception:
                    continue
    except Exception as e:
        lines.append(f"[INFO] Could not read database {os.path.basename(filepath)}: {e}")
    return lines


def _decompress_log_zip(filepath: str, include_debug: bool = False) -> List[str]:
    """Decompress a .log.zip Zscaler log archive and return log lines.

    Zscaler rotated logs are stored as .log.zip files where each zip
    contains a single .log file with the same base name.

    Streams the zip member through ``io.TextIOWrapper`` so we never hold
    the full decompressed text in memory before splitting. On large
    rotated ZSATunnel archives (~10 MB compressed → ~60 MB text) this
    cuts peak RSS during the collection phase by tens of MB per file.
    """
    import io
    _MAX_DECOMPRESSED_BYTES = 512 * 1024 * 1024  # 512 MiB cap per rotated log zip
    lines: List[str] = []
    bytes_read = 0
    try:
        import zipfile
        with zipfile.ZipFile(filepath, "r") as zf:
            for info in zf.infolist():
                # Skip directories and non-text entries
                if info.is_dir():
                    continue
                try:
                    with zf.open(info) as member:
                        # Stream lines instead of materializing the whole
                        # decompressed payload + splitlines list.
                        text_stream = io.TextIOWrapper(
                            member, encoding="utf-8", errors="replace",
                            newline=None,  # universal newlines
                        )
                        for line in text_stream:
                            bytes_read += len(line)
                            if bytes_read > _MAX_DECOMPRESSED_BYTES:
                                lines.append(
                                    f"[INFO] Truncated {os.path.basename(filepath)} "
                                    f"at {_MAX_DECOMPRESSED_BYTES // (1024 * 1024)} MB decompressed limit"
                                )
                                return lines
                            line = line.rstrip()
                            if not line:
                                continue
                            line = _sanitize_binary_line(line)
                            if not line:
                                continue
                            if not include_debug and re.search(r'\bDBG\b|\bDEBUG\b', line):
                                continue
                            lines.append(line)
                except Exception:
                    continue  # skip unreadable zip members
    except Exception as e:
        lines.append(f"[INFO] Could not decompress {os.path.basename(filepath)}: {e}")
    return lines


# ──────────────────────────────────────────────────────────────────────────────
#  SYSTEM INFO  (collected once, cached for use in both report generators)
# ──────────────────────────────────────────────────────────────────────────────

