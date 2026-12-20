"""
Behavioral test suite for trace_parsers.py.

The audit in build5 found that some parser branches populate structured
fields (dns_queries, tcp_connections, tls_handshakes, etc.) but never
bridge those into the unified ``events`` / ``provider_counts`` stream
the report and master timeline read from. This file enforces the
contract at runtime so that class of bug surfaces as a test failure,
not a silent "EVENTS = 0" in the rendered HTML.

Three layers, in increasing cost:

  Layer 1 — universal asymmetry assertion (assert_unified_output_present)
            Runs on every parser. Cheap, catches the audit's bug class.

  Layer 2 — per-parser tests with synthetic / mocked input.
            Text formats (psblock, csv, plist, har, ips, reg, wer):
              build the input as a Python string, write to tmp_path.
            Binary formats with an external tool (pcap → tshark,
              evtx → python-evtx): monkeypatch the tool / library and
              feed canned structured output.

  Layer 3 — real golden fixtures under tests/fixtures/. Tiny captured
            files (~1-2 KB each) that exercise the actual binary
            parsers end-to-end. Add when you change a binary parser
            and want regression coverage a mock can't give you.

Run with:  pytest tests/test_trace_parsers.py -v
"""
from __future__ import annotations

import datetime
import struct
import subprocess
from pathlib import Path
from typing import Callable, List

import pytest

from zscaler_analyzer import trace_parsers
from zscaler_analyzer.trace_parsers import (
    TraceAnalysis,
    TraceEvent,
    TraceEventLevel,
    parse_pcap,
    parse_evtx,
    parse_psblock_text,
    parse_winevent_csv,
    parse_evtx_text_export,
    _emit_pcap_events_from_tshark,
)


# ──────────────────────────────────────────────────────────────────────────────
# Layer 1 — universal contract
# ──────────────────────────────────────────────────────────────────────────────

def assert_unified_output_present(result: TraceAnalysis, *, parser_name: str) -> None:
    """Every parser path that produced anything must also populate the
    unified event stream + provider_counts. This is the asymmetry the
    audit catches; here we catch it at runtime per branch.

    A parser is allowed to return EMPTY (events=[] AND structured fields
    empty) — that's a legitimate "couldn't parse" result. What it must
    NOT do is return WITH structured fields populated and unified output
    empty.
    """
    structured_populated = any([
        result.dns_queries,
        result.tcp_connections,
        result.tls_handshakes,
        result.duration_sec > 0,
        result.trace_start is not None,
    ])
    if not structured_populated and not result.events:
        # Both sides empty — parser couldn't extract anything; not a bug per se.
        # If you expect this parser to produce output for the given input,
        # use a stronger per-parser assertion instead of this contract.
        return

    assert result.events, (
        f"{parser_name}: structured fields populated but result.events is empty — "
        f"unified event stream missing. Bridge structured → events at the end "
        f"of the parser branch (see _emit_pcap_events_from_tshark for the pattern)."
    )
    assert result.provider_counts, (
        f"{parser_name}: structured fields populated but provider_counts is empty — "
        f"the report's PROVIDERS card will show 0. Aggregate provider names "
        f"during parsing and assign at the end."
    )


# ──────────────────────────────────────────────────────────────────────────────
# Layer 2a — pcap with mocked tshark
# ──────────────────────────────────────────────────────────────────────────────

class _FakeCompletedProcess:
    """Stand-in for subprocess.CompletedProcess returned by subprocess.run."""
    def __init__(self, stdout: str = "", returncode: int = 0):
        self.stdout = stdout
        self.stderr = ""
        self.returncode = returncode


def _mock_tshark_runner(
    duration_secs: float = 31.244,
    dns_rows: List[tuple] = None,
    tcp_rows: List[str] = None,
    tls_rows: List[tuple] = None,
    first_epoch: float = 1_730_000_000.0,
) -> Callable:
    """Return a function that mimics tshark's stdout for the four calls
    _parse_pcap_with_tshark makes, in order:
       1. io,stat,0           → "Duration: NN.NN secs"
       2. dns.qry.name fields → tab-separated rows
       3. conv,tcp            → text with "<->" lines
       4. tls.handshake.type==1 fields → tab-separated rows
       5. frame.time_epoch -c 1 → single epoch line
    """
    dns_rows = dns_rows or []
    tcp_rows = tcp_rows or []
    tls_rows = tls_rows or []

    def _format_dns(rows):
        return "\n".join("\t".join(str(c) for c in r) for r in rows) + ("\n" if rows else "")

    sequence = [
        _FakeCompletedProcess(f"=== IO Statistics ===\nDuration: {duration_secs} secs\n"),
        _FakeCompletedProcess(_format_dns(dns_rows)),
        _FakeCompletedProcess("\n".join(f"  fake-conv  <-> {row}" for row in tcp_rows) + "\n"),
        _FakeCompletedProcess(_format_dns(tls_rows)),
        _FakeCompletedProcess(f"{first_epoch}\n"),
    ]
    calls = iter(sequence)

    def _runner(*args, **kwargs):
        try:
            return next(calls)
        except StopIteration:
            return _FakeCompletedProcess("", returncode=0)
    return _runner


def test_pcap_tshark_path_emits_unified_events(tmp_path, monkeypatch):
    """When tshark is the active path AND it returns DNS/TCP/TLS rows,
    the unified events stream and provider_counts must be populated.
    Regression for the bug we fixed in _emit_pcap_events_from_tshark.
    """
    fake_pcap = tmp_path / "fake.pcapng"
    fake_pcap.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 100)  # not actually parsed; tshark is mocked

    monkeypatch.setattr(trace_parsers, "_find_tshark", lambda: "/usr/bin/tshark")
    monkeypatch.setattr(
        subprocess,
        "run",
        _mock_tshark_runner(
            duration_secs=31.244,
            dns_rows=[
                ("0.500", "gateway.zscalertwo.net", "165.225.0.1", "0"),
                ("1.200", "doesnotexist.foo",       "",            "3"),
                ("2.700", "google.com",             "142.250.0.1", "0"),
            ],
            tcp_rows=["10.0.0.1:443 ↔ 165.225.0.1:443"],
            tls_rows=[
                ("1.000", "gateway.zscalertwo.net", "165.225.0.1"),
                ("3.400", "google.com",             "142.250.0.1"),
            ],
        ),
    )

    result = parse_pcap(str(fake_pcap))

    # Universal contract
    assert_unified_output_present(result, parser_name="parse_pcap (tshark path)")

    # Specific shape
    assert result.duration_sec == pytest.approx(31.244)
    assert result.provider_counts == {"DNS": 3, "TCP": 1, "TLS": 2}
    # 1 summary + 3 DNS + 2 TLS
    assert len(result.events) == 6
    assert any(ev.event_name == "Capture-Summary" for ev in result.events)
    # NXDOMAIN gets WARNING level
    nx = [ev for ev in result.events if ev.provider == "DNS" and ev.level == TraceEventLevel.WARNING]
    assert len(nx) == 1
    # Zscaler SNI gets tagged in message
    zs = [ev for ev in result.events if ev.provider == "TLS" and "[Zscaler]" in ev.message]
    assert len(zs) == 1


def test_emit_pcap_events_from_tshark_empty_input_is_noop():
    """Edge: tshark returned no data → bridge must NOT synthesize a fake
    summary event or fake provider entries.
    """
    result = TraceAnalysis(file_path="/x.pcapng", file_type="pcapng", file_size=0)
    _emit_pcap_events_from_tshark(result)
    assert result.events == []
    assert dict(result.provider_counts) == {}


# ──────────────────────────────────────────────────────────────────────────────
# Layer 2b — evtx with mocked python-evtx
# ──────────────────────────────────────────────────────────────────────────────

class _FakeEvtxRecord:
    def __init__(self, xml: str):
        self._xml = xml
    def xml(self) -> str:
        return self._xml


class _FakeEvtxLog:
    def __init__(self, records):
        self._records = records
    def records(self):
        return iter(self._records)
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False


def _evtx_record_xml(provider: str, eid: int, system_time: str, level: int = 4) -> str:
    return (
        f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        f'<System><Provider Name="{provider}"/>'
        f'<EventID>{eid}</EventID>'
        f'<Level>{level}</Level>'
        f'<TimeCreated SystemTime="{system_time}"/>'
        f'</System><EventData/></Event>'
    )


def test_evtx_lib_path_emits_unified_events(tmp_path, monkeypatch):
    """python-evtx branch must populate provider_counts, trace_start,
    trace_end, and duration_sec. Regression for the EVTX bridge bug
    we fixed in _parse_evtx_lib.
    """
    records = [
        _FakeEvtxRecord(_evtx_record_xml(
            "Microsoft-Windows-WLAN-AutoConfig", 8001, "2026-04-28T20:00:00.000000Z")),
        _FakeEvtxRecord(_evtx_record_xml(
            "Microsoft-Windows-WLAN-AutoConfig", 8002, "2026-04-28T20:00:30.000000Z")),
        _FakeEvtxRecord(_evtx_record_xml(
            "ZscalerNotify", 1, "2026-04-28T20:01:00.000000Z", level=2)),
    ]

    # Build a stub Evtx module with the import path _parse_evtx_lib uses
    import sys, types
    fake_module_root = types.ModuleType("Evtx")
    fake_module_inner = types.ModuleType("Evtx.Evtx")
    fake_module_inner.Evtx = lambda path: _FakeEvtxLog(records)
    fake_module_root.Evtx = fake_module_inner
    monkeypatch.setitem(sys.modules, "Evtx", fake_module_root)
    monkeypatch.setitem(sys.modules, "Evtx.Evtx", fake_module_inner)

    fake_evtx = tmp_path / "fake.evtx"
    fake_evtx.write_bytes(b"ElfFile\x00" + b"\x00" * 100)  # header bytes; not actually parsed

    result = TraceAnalysis(file_path=str(fake_evtx), file_type="evtx", file_size=fake_evtx.stat().st_size)
    trace_parsers._parse_evtx_lib(str(fake_evtx), result)

    assert_unified_output_present(result, parser_name="_parse_evtx_lib")

    assert len(result.events) == 3
    assert result.provider_counts == {
        "Microsoft-Windows-WLAN-AutoConfig": 2,
        "ZscalerNotify": 1,
    }
    assert result.trace_start is not None
    assert result.trace_end is not None
    # 60 seconds between 20:00:00 and 20:01:00
    assert result.duration_sec == pytest.approx(60.0)


# ──────────────────────────────────────────────────────────────────────────────
# Layer 2c — text-format parsers with inline string fixtures
# ──────────────────────────────────────────────────────────────────────────────

def test_psblock_parser_basic(tmp_path):
    """PowerShell `Get-NetRoute` snapshot — Name : Value blocks."""
    sample = (
        "InterfaceIndex   : 21\n"
        "DestinationPrefix: 0.0.0.0/0\n"
        "NextHop          : 192.168.1.1\n"
        "RouteMetric      : 0\n"
        "Publish          : No\n"
        "AddressFamily    : IPv4\n"
        "\n"
        "InterfaceIndex   : 14\n"
        "DestinationPrefix: 100.64.0.0/10\n"
        "NextHop          : 0.0.0.0\n"
        "RouteMetric      : 1\n"
        "Publish          : No\n"
        "AddressFamily    : IPv4\n"
    )
    p = tmp_path / "routes.txt"
    p.write_text(sample, encoding="utf-8")

    result = parse_psblock_text(str(p))
    assert_unified_output_present(result, parser_name="parse_psblock_text")
    assert result.events, "expected at least one event from a 2-block snapshot"


def test_winevent_csv_parser_basic(tmp_path):
    """PowerShell `Get-WinEvent | Export-Csv` export. The parser
    requires the canonical PS columns (TimeCreated, Id, Level, Message)
    — Event Viewer's GUI export uses different column names and is
    rejected; that's intentional."""
    sample = (
        "TimeCreated,Id,Level,ProviderName,Message\n"
        "2026-04-28T20:00:00.000-05:00,8001,4,Microsoft-Windows-WLAN-AutoConfig,\"WLAN AutoConfig service started.\"\n"
        "2026-04-28T20:00:30.000-05:00,8002,3,Microsoft-Windows-WLAN-AutoConfig,\"Wireless network connection failed.\"\n"
        "2026-04-28T20:01:00.000-05:00,1,2,ZscalerNotify,\"Zscaler driver failure.\"\n"
    )
    p = tmp_path / "events.csv"
    p.write_text(sample, encoding="utf-8")

    result = parse_winevent_csv(str(p))
    assert_unified_output_present(result, parser_name="parse_winevent_csv")
    assert len(result.events) >= 3
    assert "ZscalerNotify" in result.provider_counts


def test_evtx_text_export_parser_basic(tmp_path):
    """wevtutil text export — `Event[<n>]:` blocks."""
    sample = (
        "Event[0]:\n"
        "  Log Name: System\n"
        "  Source: WLAN-AutoConfig\n"
        "  Date: 2026-04-28T20:00:00.000\n"
        "  Event ID: 8001\n"
        "  Task: N/A\n"
        "  Level: Information\n"
        "  Description:\n"
        "  WLAN AutoConfig service started.\n"
        "\n"
        "Event[1]:\n"
        "  Log Name: System\n"
        "  Source: ZscalerNotify\n"
        "  Date: 2026-04-28T20:01:00.000\n"
        "  Event ID: 1\n"
        "  Task: N/A\n"
        "  Level: Error\n"
        "  Description:\n"
        "  Zscaler driver failure.\n"
    )
    p = tmp_path / "events.txt"
    p.write_text(sample, encoding="utf-8")

    result = parse_evtx_text_export(str(p))
    assert_unified_output_present(result, parser_name="parse_evtx_text_export")


# ──────────────────────────────────────────────────────────────────────────────
# Layer 2d — pcap binary fallback (no tshark)
# ──────────────────────────────────────────────────────────────────────────────

def _build_minimal_classic_pcap_bytes() -> bytes:
    """A 1-packet classic pcap: 24-byte global header + 16-byte record
    header + a tiny IPv4/UDP frame. Enough to exercise the binary parser
    without a real capture file.
    """
    # Global header (little-endian magic)
    gh = struct.pack("<IHHiIII",
                     0xa1b2c3d4,  # magic
                     2, 4,        # version major/minor
                     0,           # tz offset
                     0,           # ts accuracy
                     65535,       # snap len
                     1)           # network = LINKTYPE_ETHERNET

    # Build a minimal Ethernet + IPv4 + UDP packet
    eth = (b"\xff\xff\xff\xff\xff\xff"   # dst MAC
           b"\x00\x11\x22\x33\x44\x55"   # src MAC
           b"\x08\x00")                  # ethertype IPv4
    udp_payload = b"\x00" * 8  # placeholder DNS-shaped payload (not decoded)
    # Minimal IPv4 header + UDP header
    ipv4 = struct.pack("!BBHHHBBHII",
                       0x45, 0,            # ver/ihl, dscp/ecn
                       28,                 # total length
                       1, 0, 64, 17, 0,    # id, flags+frag, ttl, proto=UDP, checksum
                       0xC0A80101,         # src IP 192.168.1.1
                       0x08080808)         # dst IP 8.8.8.8
    udp = struct.pack("!HHHH", 5353, 5353, 8, 0) + udp_payload
    pkt = eth + ipv4 + udp

    # Record header: ts_sec, ts_usec, captured_len, original_len
    rh = struct.pack("<IIII", 1_730_000_000, 0, len(pkt), len(pkt))
    return gh + rh + pkt


def test_pcap_binary_path_emits_unified_events(tmp_path, monkeypatch):
    """When tshark is NOT installed, the binary fallback runs. It must
    populate events + provider_counts via _process_raw_packets.
    """
    monkeypatch.setattr(trace_parsers, "_find_tshark", lambda: None)

    p = tmp_path / "tiny.pcap"
    p.write_bytes(_build_minimal_classic_pcap_bytes())

    result = parse_pcap(str(p))
    assert_unified_output_present(result, parser_name="parse_pcap (binary path)")
    assert any(ev.event_name == "Capture-Summary" for ev in result.events)
    assert "UDP" in result.provider_counts


# ──────────────────────────────────────────────────────────────────────────────
# Layer 1 — sweep: empty-input safety
# ──────────────────────────────────────────────────────────────────────────────
# Nothing exotic; just confirms each parser handles a missing/garbage file
# without throwing AND without fabricating fake events. If a parser starts
# emitting "ghost" events on a 0-byte file, this catches it.

@pytest.mark.parametrize("parser,ext", [
    (parse_pcap,             ".pcap"),
    (parse_evtx,             ".evtx"),
    (parse_psblock_text,     ".txt"),
    (parse_winevent_csv,     ".csv"),
    (parse_evtx_text_export, ".txt"),
])
def test_parser_handles_empty_file_safely(parser, ext, tmp_path):
    p = tmp_path / f"empty{ext}"
    p.write_bytes(b"")
    result = parser(str(p))
    # Either: a clean empty result, OR an error logged. Never: events
    # populated when we gave it nothing.
    if not result.errors:
        # Some parsers are tolerant; if no errors, confirm no spurious events.
        assert result.events == [], f"{parser.__name__} synthesized events from empty input"
        assert dict(result.provider_counts) == {}


# ─────────────────────────────────────────────────────────────────────────────
#  sysdiagnose tar — archive members must stay inside the temp folder
# ─────────────────────────────────────────────────────────────────────────────

def test_sysdiagnose_tar_does_not_write_outside_temp_folder(tmp_path):
    import io, tarfile
    target = tmp_path / "target"
    target.mkdir()
    archive = tmp_path / "sysdiagnose_2026.06.09.tar.gz"
    body = b"planted by archive\n"
    with tarfile.open(archive, "w:gz") as tar:
        for name in ("sysdiagnose/inside.txt",
                     "../" * 12 + str(target / "relative.plist").lstrip("/"),
                     str(target / "absolute.plist")):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    result = trace_parsers.parse_trace_file(str(archive))
    assert list(target.iterdir()) == []
    assert "1 files extracted" in result.events[-1].message
