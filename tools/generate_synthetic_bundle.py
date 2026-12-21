#!/usr/bin/env python3
"""
Generate zero-PII, synthetic diagnostic bundles for Sift demos, CI smoke tests,
and JOSS peer review.

Outputs two reproducible fixtures under --output-dir (default: ./examples):
  1. sase_darkwake_bundle/
       Exercises Sift's default rulepack: UTC log timestamps mislabeled with a
       local (-0700) offset, SQLite millisecond-epoch sleep/wake calibration
       (upm_device_events.db), overnight 5-second Dark-Wake probe failures
       tagged as sleep_time (MAC-057, MAC-064, MAC-065), and an active daytime
       ZIA-010 -> ZIA-009 echo-timeout storm.
  2. iot_gateway_product/ + iot_gateway_bundle/
       Exercises product-agnostic retargeting (--product-dir) with a minimal,
       vendor-neutral edge-gateway product.yaml, 3 DSL detections, and a
       cause-effect chain (EDGE-001 -> EDGE-002 -> EDGE-003).

Usage:
    python3 tools/generate_synthetic_bundle.py --output-dir examples
    python3 tools/generate_synthetic_bundle.py --output-dir examples --verify
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass

REPO_ROOT = Path(__file__).resolve().parent.parent
EPOCH_NAIVE = dt.datetime(1970, 1, 1)


def _load_yaml_optional(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        import yaml  # type: ignore
    except ImportError:
        return {}
    with path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def _fmt_utc_mislabeled_as_local(ts: dt.datetime, fake_offset: str = "-0700") -> str:
    """Format a UTC naive datetime with a misleading local-offset tag, matching field logs."""
    return f"{ts:%Y-%m-%d %H:%M:%S}.000000({fake_offset})"


def _write_upm_ledger(
    db_path: Path,
    ledger_cfg: Dict[str, Any],
    events: List[Tuple[dt.datetime, str]],
) -> None:
    if db_path.exists():
        db_path.unlink()
    table = ledger_cfg.get("table", "EVENTS")
    time_col = ledger_cfg.get("time_column", "EVENT_TIME")
    name_col = ledger_cfg.get("name_column", "EVENT_NAME")

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(f'CREATE TABLE "{table}" ("{time_col}" INTEGER, "{name_col}" TEXT)')
        rows = [
            (int((ts - EPOCH_NAIVE).total_seconds() * 1000), ev_name)
            for ts, ev_name in events
        ]
        conn.executemany(f'INSERT INTO "{table}" VALUES (?, ?)', rows)
        conn.commit()
    finally:
        conn.close()


def build_sase_darkwake_bundle(out_root: Path, product_cfg: Dict[str, Any]) -> Path:
    bundle_dir = out_root / "sase_darkwake_bundle"
    bundle_dir.mkdir(parents=True, exist_ok=True)

    ps = product_cfg.get("power_state") or {}
    ledger_cfg = ps.get("ledger") or {}
    db_filename = os.path.basename(str(ledger_cfg.get("file", "upm_device_events.db")))
    suspend_ev = str(ledger_cfg.get("suspend_event", "sys_os_suspend"))
    resume_ev = str(ledger_cfg.get("resume_event", "sys_os_resume"))

    base_utc = dt.datetime(2026, 6, 9, 1, 30, 0)
    tunnel_lines: List[str] = []
    service_lines: List[str] = []
    ledger_rows: List[Tuple[dt.datetime, str]] = []

    def add_tunnel(ts: dt.datetime, level: str, msg: str) -> None:
        tunnel_lines.append(f"{_fmt_utc_mislabeled_as_local(ts)}[53246:1] {level} {msg}")

    def add_service(ts: dt.datetime, level: str, msg: str) -> None:
        service_lines.append(f"{_fmt_utc_mislabeled_as_local(ts)}[53100:1] {level} {msg}")

    # 1. Healthy startup on macOS + aggressive forwarding profile snapshot (ZIA-010)
    add_service(base_utc, "INF", "Starting Service version 4.3.0 on macOS Darwin")
    add_tunnel(
        base_utc + dt.timedelta(seconds=10),
        "INF",
        "ztunnel/1.0 initialized under /Library/Application Support/Zscaler; state [TUNNEL_FORWARDING]",
    )
    add_tunnel(
        base_utc + dt.timedelta(seconds=20),
        "INF",
        'Updating forwarding profile to: (TUNNEL) {"DTLSTimeout":9,"TLSTimeout":9,"optimiseForUnstableConnections":0}',
    )

    # 2. Overnight suspend (01:37:03 UTC -> 09:49:50 UTC) with 12 brief 5-second Dark-Wake bursts
    sleep_start = dt.datetime(2026, 6, 9, 1, 37, 3)
    sleep_end = dt.datetime(2026, 6, 9, 9, 49, 50)

    add_service(sleep_start, "INF", "sleep notification recvd: NSWorkspaceWillSleepNotification")
    ledger_rows.append((sleep_start, suspend_ev))

    for i in range(1, 13):
        dw = sleep_start + dt.timedelta(minutes=16 * i)
        add_tunnel(dw, "INF", "Skip raising ZPN connection failure events because system is in sleep state")
        add_tunnel(dw + dt.timedelta(seconds=1), "INF", f"===> ID={1000 + i}, TUN-Proxy: connection accepted from background agent")
        add_tunnel(dw + dt.timedelta(seconds=2), "WAR", "ZPHM: Changing proxy state from: [BAD] to [BAD]")
        add_tunnel(dw + dt.timedelta(seconds=4), "INF", "onProxyHealthResult completed millis:960250")

    add_service(sleep_end, "INF", "wake notification recvd: NSWorkspaceDidWakeNotification")
    add_tunnel(sleep_end + dt.timedelta(seconds=2), "INF", "Screen getting Unlocked; state [TUNNEL_FORWARDING] restored")
    ledger_rows.append((sleep_end, resume_ev))

    # Two daytime lid-close calibration cycles so UTC vs local match count is unambiguous
    for cycle in (1, 2):
        s_ts = sleep_end + dt.timedelta(hours=cycle * 2)
        w_ts = s_ts + dt.timedelta(minutes=20)
        add_service(s_ts, "INF", "sleep notification recvd: NSWorkspaceWillSleepNotification")
        ledger_rows.append((s_ts, suspend_ev))
        add_service(w_ts, "INF", "wake notification recvd: NSWorkspaceDidWakeNotification")
        ledger_rows.append((w_ts, resume_ev))

    # 3. Active daytime ZIA-009 echo-timeout storm while user is working (16:15 UTC)
    day_storm = dt.datetime(2026, 6, 9, 16, 15, 0)
    for attempt in range(4):
        t = day_storm + dt.timedelta(seconds=attempt * 45)
        add_tunnel(t, "INF", "checkZtunnelHealth called.")
        add_tunnel(t + dt.timedelta(seconds=9), "ERR", "isUdpEchoServerUpImpl: Connection failed (Error: Timeout)")
        add_tunnel(t + dt.timedelta(seconds=10), "WAR", "zcc_zia_state_flap_down triggered after local health timeout")

    (bundle_dir / "ZSATunnel_2026-06-09_01-30-00.log").write_text(
        "\n".join(tunnel_lines) + "\n", encoding="utf-8"
    )
    (bundle_dir / "ZSAService_2026-06-09_01-30-00.log").write_text(
        "\n".join(service_lines) + "\n", encoding="utf-8"
    )
    _write_upm_ledger(bundle_dir / db_filename, ledger_cfg, ledger_rows)
    return bundle_dir


def build_iot_gateway_fixture(out_root: Path) -> Tuple[Path, Path]:
    """Create a vendor-neutral --product-dir schema and matching synthetic log bundle."""
    prod_dir = out_root / "iot_gateway_product"
    det_dir = prod_dir / "detections"
    bundle_dir = out_root / "iot_gateway_bundle"
    det_dir.mkdir(parents=True, exist_ok=True)
    bundle_dir.mkdir(parents=True, exist_ok=True)

    iot_product_yaml = """# Vendor-neutral example product schema for Sift (--product-dir)
analyzer_name: "Sift"
product_name: "OpenEdge Telemetry Gateway"
product_full_name: "OpenEdge Telemetry Gateway"
report_title: "OpenEdge Gateway Diagnostic Report"
app_id: "sift_openedge"
cef_vendor: "OpenEdge"
cef_product: "EdgeAgent"

log_file_patterns:
  - "edge_agent*.log"
  - "mqtt_uplink*.log"

skip_substrings:
  - "DUMP_SANITIZED_CONFIG:"
"""
    (prod_dir / "product.yaml").write_text(iot_product_yaml, encoding="utf-8")

    edge_rules_yaml = r"""- id: EDGE-001
  name: Aggressive MQTT Keepalive Timeout Configuration
  severity: MEDIUM
  category: Configuration
  description: Edge agent keepalive budget is set below 5 seconds on a cellular uplink.
  log_sources:
    - 'edge_agent.*\.log'
  detect:
    match:
      any_of:
        - 'mqtt_keepalive_sec=[1-4]\b'
      sources:
        - 'edge_agent.*\.log'
  fixes:
    - Increase mqtt_keepalive_sec to at least 15 seconds for cellular links.

- id: EDGE-002
  name: MQTT Broker Heartbeat Timeout Storm
  severity: HIGH
  category: Connectivity
  description: Repeated MQTT PINGRESP timeouts forced uplink session resets.
  log_sources:
    - 'mqtt_uplink.*\.log'
  detect:
    match:
      any_of:
        - 'ERR MQTT_PINGRESP_TIMEOUT: broker heartbeat missed'
      sources:
        - 'mqtt_uplink.*\.log'
      threshold: 3
  fixes:
    - Verify cellular RTT and relax mqtt_keepalive_sec.

- id: EDGE-003
  name: Telemetry Spool Queue Backpressure Drop
  severity: MEDIUM
  category: System
  description: Local ring buffer dropped batches while uplink session was disconnected.
  log_sources:
    - 'edge_agent.*\.log'
  detect:
    match:
      any_of:
        - 'WAR SPOOL_BUFFER_FULL: dropping telemetry batch'
      sources:
        - 'edge_agent.*\.log'
  fixes:
    - Restore MQTT uplink stability to drain the local spool.
"""
    (det_dir / "edge_rules.yaml").write_text(edge_rules_yaml, encoding="utf-8")

    cause_effects_yaml = """- [EDGE-001, EDGE-002]
- [EDGE-002, EDGE-003]
"""
    (det_dir / "cause_effects.yaml").write_text(cause_effects_yaml, encoding="utf-8")

    t0 = dt.datetime(2026, 7, 1, 14, 0, 0)
    agent_lines = [
        f"{t0:%Y-%m-%d %H:%M:%S} INF EdgeAgent v1.4 initialized; mqtt_keepalive_sec=3",
        f"{t0 + dt.timedelta(seconds=2):%Y-%m-%d %H:%M:%S} INF DUMP_SANITIZED_CONFIG: WAR SPOOL_BUFFER_FULL: dropping telemetry batch",
        f"{t0 + dt.timedelta(seconds=45):%Y-%m-%d %H:%M:%S} WAR SPOOL_BUFFER_FULL: dropping telemetry batch seq=104",
        f"{t0 + dt.timedelta(seconds=50):%Y-%m-%d %H:%M:%S} WAR SPOOL_BUFFER_FULL: dropping telemetry batch seq=105",
    ]
    uplink_lines = [
        f"{t0 + dt.timedelta(seconds=10):%Y-%m-%d %H:%M:%S} ERR MQTT_PINGRESP_TIMEOUT: broker heartbeat missed (attempt 1)",
        f"{t0 + dt.timedelta(seconds=20):%Y-%m-%d %H:%M:%S} ERR MQTT_PINGRESP_TIMEOUT: broker heartbeat missed (attempt 2)",
        f"{t0 + dt.timedelta(seconds=30):%Y-%m-%d %H:%M:%S} ERR MQTT_PINGRESP_TIMEOUT: broker heartbeat missed (attempt 3)",
        f"{t0 + dt.timedelta(seconds=35):%Y-%m-%d %H:%M:%S} ERR MQTT_PINGRESP_TIMEOUT: broker heartbeat missed (attempt 4)",
    ]
    (bundle_dir / "edge_agent.log").write_text("\n".join(agent_lines) + "\n", encoding="utf-8")
    (bundle_dir / "mqtt_uplink.log").write_text("\n".join(uplink_lines) + "\n", encoding="utf-8")

    return prod_dir, bundle_dir


def build_linux_systemd_otlp_fixture(out_root: Path) -> Tuple[Path, Path, Path]:
    """Generate a vendor-neutral 10-rule Linux systemd + NetworkManager + OpenTelemetry
    product pack, an incident bundle exercising cross-clock UTC/local alignment +
    S3 sleep/RTC dark-wake isolation + OTLP gRPC cascade, and a healthy baseline bundle."""
    prod_dir = out_root / "linux_systemd_product"
    det_dir = prod_dir / "detections"
    bundle_dir = out_root / "linux_systemd_bundle"
    healthy_dir = out_root / "linux_healthy_bundle"
    det_dir.mkdir(parents=True, exist_ok=True)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    healthy_dir.mkdir(parents=True, exist_ok=True)

    product_yaml = r"""analyzer_name: "Sift"
product_name: "Linux & OTLP Service Node"
product_full_name: "Linux systemd, NetworkManager & OpenTelemetry Service Node"
report_title: "Linux & OpenTelemetry Node Diagnostic Report"
report_filename_prefix: "linux_otlp_report"

log_file_patterns:
  - "systemd_journal*.log"
  - "NetworkManager*.log"
  - "sshd*.log"
  - "*.otlp.jsonl"
  - "power_ledger.db"

skip_substrings:
  - "STATIC_UNIT_CONFIG_DUMP"

power_state:
  client_logs: "^systemd_journal"
  sleep_patterns:
    - "systemd-sleep: Entering sleep state 'suspend'"
  wake_patterns:
    - "systemd-sleep: System returned from sleep state"
  running_patterns:
    - "logind: Operation 'sleep' finished"
  ledger:
    file: "power_ledger.db"
    table: "POWER_EVENTS"
    time_column: "EVENT_MS"
    name_column: "EVENT_KIND"
    suspend_event: "acpi_s3_enter"
    resume_event: "acpi_s3_exit"
"""
    (prod_dir / "product.yaml").write_text(product_yaml, encoding="utf-8")

    rules_yaml = r"""- id: LNX-DNS-001
  name: systemd-resolved Upstream DNS SERVFAIL
  severity: HIGH
  category: DNS
  description: Local stub resolver received SERVFAIL or timed out reaching upstream resolvers.
  log_sources:
    - 'systemd_journal.*\.log'
  detect:
    unresolved:
      condition:
        match:
          any_of:
            - 'systemd-resolved.*Server returned error NXDOMAIN|systemd-resolved.*SERVFAIL'
            - 'systemd-resolved.*Transaction .* timed out'
          sources:
            - 'systemd_journal.*\.log'
      resolved_by:
        match:
          pattern: 'systemd-resolved.*Server returned OK'
          sources:
            - 'systemd_journal.*\.log'
  fixes:
    - Verify DHCP-supplied resolver reachability and /run/systemd/resolve/resolv.conf.

- id: LNX-NET-002
  name: NetworkManager DHCPv4 Lease Renewal Failure
  severity: HIGH
  category: Network
  description: Primary interface lost its DHCPv4 lease and transitioned to failed state.
  log_sources:
    - 'NetworkManager.*\.log'
  detect:
    match:
      any_of:
        - "state change: activated -> failed \\(reason 'dhcp-error'\\)"
        - "dhcp4 \\([^)]+\\): activation: beginning transaction \\(timeout in 45 seconds\\).*timed out"
      sources:
        - 'NetworkManager.*\.log'
  fixes:
    - Inspect DHCP relay reachability and VLAN trunking on the upstream switch.

- id: LNX-MTU-003
  name: Tunnel Path-MTU Blackhole (Fragmentation Needed)
  severity: MEDIUM
  category: Network
  description: Oversized frames dropped on encapsulated link due to blocked ICMP Packet-Too-Big.
  log_sources:
    - 'systemd_journal.*\.log'
  detect:
    match:
      pattern: 'kernel: .*ICMPv6? Packet Too Big|fragmentation needed and DF set'
      sources:
        - 'systemd_journal.*\.log'
  fixes:
    - Clamp TCP MSS or lower tunnel interface MTU to 1380.

- id: LNX-TLS-004
  name: OpenTelemetry Upstream mTLS Certificate Expired
  severity: HIGH
  category: Authentication
  description: Outbound mTLS handshake rejected an expired X.509 peer certificate.
  log_sources:
    - '.*\.otlp\.jsonl'
  detect:
    match:
      pattern: '\[OTLP\] ERROR .*x509: certificate has expired'
      sources:
        - '.*\.otlp\.jsonl'
  fixes:
    - Rotate the workload mTLS certificate bundle via cert-manager or SPIRE.

- id: LNX-RPC-005
  name: OpenTelemetry gRPC Deadline Exceeded Burst
  severity: HIGH
  category: Connectivity
  description: Four or more gRPC DEADLINE_EXCEEDED errors occurred within 60 seconds.
  log_sources:
    - '.*\.otlp\.jsonl'
  detect:
    burst:
      match:
        pattern: '\[OTLP\] ERROR .*rpc_status=DEADLINE_EXCEEDED'
        sources:
          - '.*\.otlp\.jsonl'
      threshold: 4
      window: 60s
  enrich:
    counters:
      deadline_exceeded: 'rpc_status=DEADLINE_EXCEEDED'
  fixes:
    - Check upstream DNS resolution and network link stability before raising RPC deadlines.

- id: LNX-POOL-006
  name: Connection Pool Exhausted / Circuit Breaker Open
  severity: CRITICAL
  category: System
  description: Outbound RPC client tripped its circuit breaker after exhausting worker sockets.
  log_sources:
    - '.*\.otlp\.jsonl'
  detect:
    match:
      pattern: '\[OTLP\] ERROR .*circuit_breaker=OPEN'
      sources:
        - '.*\.otlp\.jsonl'
  fixes:
    - Restore upstream network/DNS health so half-open probes can close the circuit breaker.

- id: LNX-SSH-007
  name: OpenSSH GSSAPI / KDC Lookup Failure Burst
  severity: MEDIUM
  category: Authentication
  description: Repeated sshd Kerberos KDC resolution failures within two minutes.
  log_sources:
    - 'sshd.*\.log'
  detect:
    burst:
      match:
        pattern: 'sshd\[\d+\]: pam_krb5.*Cannot resolve network address for KDC'
        sources:
          - 'sshd.*\.log'
      threshold: 3
      window: 120s
  fixes:
    - Restore DNS resolution for _kerberos._udp SRV records.

- id: LNX-SYS-008
  name: systemd Service Watchdog Restart Storm
  severity: HIGH
  category: System
  description: Service missed its sd_notify watchdog deadline and hit systemd start-limit throttling.
  log_sources:
    - 'systemd_journal.*\.log'
  detect:
    correlate:
      left:
        match:
          pattern: 'systemd\[1\]: [A-Za-z0-9_.-]+\.service: Watchdog timeout'
          sources:
            - 'systemd_journal.*\.log'
      right:
        match:
          pattern: 'systemd\[1\]: [A-Za-z0-9_.-]+\.service: Start request repeated too quickly'
          sources:
            - 'systemd_journal.*\.log'
      within: 120s
      threshold: 1
  fixes:
    - Resolve upstream connection-pool stalls blocking the event loop before restarting the unit.

- id: LNX-SLP-009
  name: RTC Dark-Wake NTP Synchronization Failure
  severity: HIGH
  category: System
  description: chronyd logged transient unreachable NTP peers during brief unattended RTC wakeups.
  log_sources:
    - 'systemd_journal.*\.log'
  detect:
    match:
      pattern: 'chronyd\[\d+\]: No suitable source for synchronisation'
      sources:
        - 'systemd_journal.*\.log'
  fixes:
    - Benign if confined to unattended S3 suspend / RTC dark-wake intervals.

- id: LNX-SLP-010
  name: Suspended Carrier Loss During S3 Sleep
  severity: LOW
  category: Network
  description: NIC link carrier dropped while the node was entering or waking from S3 sleep.
  log_sources:
    - 'systemd_journal.*\.log'
  detect:
    match:
      pattern: 'systemd-networkd.*carrier-lost during suspend'
      sources:
        - 'systemd_journal.*\.log'
  fixes:
    - Expected hardware PHY power-down behavior during S3 suspend.
"""
    (det_dir / "linux_otlp_rules.yaml").write_text(rules_yaml, encoding="utf-8")

    ce_yaml = """- [LNX-NET-002, LNX-DNS-001]
- [LNX-DNS-001, LNX-RPC-005]
- [LNX-DNS-001, LNX-SSH-007]
- [LNX-TLS-004, LNX-RPC-005]
- [LNX-MTU-003, LNX-RPC-005]
- [LNX-RPC-005, LNX-POOL-006]
- [LNX-POOL-006, LNX-SYS-008]
- [LNX-SLP-009, LNX-SLP-010]
- [LNX-SLP-009, LNX-RPC-005]
"""
    (det_dir / "cause_effects.yaml").write_text(ce_yaml, encoding="utf-8")

    # Build SQLite power_ledger.db + UTC journal (mislabeled +0200) + local (+0200) NetworkManager + OTLP JSONL
    def _ms(ts: dt.datetime) -> int:
        return int((ts - EPOCH_NAIVE).total_seconds() * 1000)

    def _j_utc(ts: dt.datetime, msg: str) -> str:
        return f"{ts:%Y-%m-%d %H:%M:%S}.000000(+0200) {msg}"

    db_path = bundle_dir / "power_ledger.db"
    if db_path.exists():
        db_path.unlink()
    ledger_rows: List[Tuple[int, str]] = []
    j_lines: List[str] = [
        _j_utc(dt.datetime(2026, 6, 10, 1, 0, 0), "systemd[1]: Started Telemetry Node."),
    ]

    # Overnight suspend 01:10 -> 07:10 UTC with 6 brief RTC dark-wake pulses
    s_start = dt.datetime(2026, 6, 10, 1, 10, 0)
    s_end = dt.datetime(2026, 6, 10, 7, 10, 0)
    j_lines.append(_j_utc(s_start, "systemd-sleep: Entering sleep state 'suspend'"))
    ledger_rows.append((_ms(s_start), "acpi_s3_enter"))
    for k in range(6):
        wt = s_start + dt.timedelta(minutes=45 * (k + 1))
        j_lines.append(_j_utc(wt, "chronyd[612]: No suitable source for synchronisation"))
        j_lines.append(_j_utc(wt + dt.timedelta(seconds=2), "systemd-networkd[490]: eth0: carrier-lost during suspend"))
    j_lines.append(_j_utc(s_end, "systemd-sleep: System returned from sleep state"))
    j_lines.append(_j_utc(s_end + dt.timedelta(seconds=2), "logind: Operation 'sleep' finished"))
    ledger_rows.append((_ms(s_end), "acpi_s3_exit"))

    # Two short calibration suspends so UTC vs local (+0200) separation is 6 vs 0
    for ch in (9, 10):
        cs = dt.datetime(2026, 6, 10, ch, 0, 0)
        ce = cs + dt.timedelta(minutes=15)
        j_lines.append(_j_utc(cs, "systemd-sleep: Entering sleep state 'suspend'"))
        ledger_rows.append((_ms(cs), "acpi_s3_enter"))
        j_lines.append(_j_utc(ce, "systemd-sleep: System returned from sleep state"))
        j_lines.append(_j_utc(ce + dt.timedelta(seconds=2), "logind: Operation 'sleep' finished"))
        ledger_rows.append((_ms(ce), "acpi_s3_exit"))

    # Active daytime incident at 12:10 UTC (= 14:10 local +0200!):
    # NetworkManager writes device-local 14:10:00 (which is 12:10:00 UTC, 15s BEFORE DNS SERVFAIL!)
    # Without clock calibration, 14:10 looks 2 hours AFTER 12:10:15, inverting LNX-NET-002 -> LNX-DNS-001!
    nm_lines = [
        "2026-06-10 14:09:50 NetworkManager[510]: <info>  dhcp4 (eth0): renewal requested",
        "2026-06-10 14:10:00 NetworkManager[510]: <warn>  device (eth0): state change: activated -> failed (reason 'dhcp-error')",
    ]
    j_lines.append(_j_utc(dt.datetime(2026, 6, 10, 12, 10, 15), "systemd-resolved[488]: Upstream DNS query SERVFAIL for api.internal"))
    j_lines.append(_j_utc(dt.datetime(2026, 6, 10, 12, 10, 50), "systemd[1]: rpc-gateway.service: Watchdog timeout (limit 30s)!"))
    j_lines.append(_j_utc(dt.datetime(2026, 6, 10, 12, 11, 5), "systemd[1]: rpc-gateway.service: Start request repeated too quickly."))

    # Canonical OTLP JSONL logs at 12:10:20..12:10:40 UTC (nanosecond epochs)
    otlp_records = []
    base_rpc = dt.datetime(2026, 6, 10, 12, 10, 20)
    for i in range(4):
        ns = int((base_rpc + dt.timedelta(seconds=i * 4) - EPOCH_NAIVE).total_seconds() * 1_000_000_000)
        otlp_records.append(json.dumps({
            "resourceLogs": [{
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "rpc-gateway"}}]},
                "scopeLogs": [{
                    "logRecords": [{
                        "timeUnixNano": str(ns),
                        "severityText": "ERROR",
                        "body": {"stringValue": "upstream call failed"},
                        "attributes": [
                            {"key": "rpc_status", "value": {"stringValue": "DEADLINE_EXCEEDED"}},
                            {"key": "attempt", "value": {"intValue": i + 1}},
                        ],
                    }]
                }],
            }]
        }))
    ns_cb = int((base_rpc + dt.timedelta(seconds=22) - EPOCH_NAIVE).total_seconds() * 1_000_000_000)
    otlp_records.append(json.dumps({
        "resourceLogs": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "rpc-gateway"}}]},
            "scopeLogs": [{
                "logRecords": [{
                    "timeUnixNano": str(ns_cb),
                    "severityText": "ERROR",
                    "body": {"stringValue": "outbound worker sockets saturated"},
                    "attributes": [{"key": "circuit_breaker", "value": {"stringValue": "OPEN"}}],
                }]
            }],
        }]
    }))

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("CREATE TABLE POWER_EVENTS (EVENT_MS INTEGER, EVENT_KIND TEXT)")
        conn.executemany("INSERT INTO POWER_EVENTS VALUES (?, ?)", ledger_rows)
        conn.commit()
    finally:
        conn.close()

    (bundle_dir / "systemd_journal.log").write_text("\n".join(j_lines) + "\n", encoding="utf-8")
    (bundle_dir / "NetworkManager.log").write_text("\n".join(nm_lines) + "\n", encoding="utf-8")
    (bundle_dir / "rpc_gateway.otlp.jsonl").write_text("\n".join(otlp_records) + "\n", encoding="utf-8")

    # Healthy baseline bundle (zero faults; includes STATIC_UNIT_CONFIG_DUMP noise line)
    (healthy_dir / "systemd_journal.log").write_text(
        "2026-06-10 12:00:00.000000(+0200) systemd[1]: Health check complete.\n"
        "2026-06-10 12:00:05.000000(+0200) STATIC_UNIT_CONFIG_DUMP: chronyd[1]: No suitable source for synchronisation\n",
        encoding="utf-8",
    )
    (healthy_dir / "NetworkManager.log").write_text(
        "2026-06-10 14:00:00 NetworkManager[510]: <info>  device (eth0): lease renewed\n",
        encoding="utf-8",
    )
    ns_ok = int((dt.datetime(2026, 6, 10, 12, 0, 10) - EPOCH_NAIVE).total_seconds() * 1_000_000_000)
    (healthy_dir / "rpc_gateway.otlp.jsonl").write_text(
        json.dumps({
            "Timestamp": ns_ok,
            "SeverityText": "INFO",
            "Resource": {"service.name": "rpc-gateway"},
            "Body": "healthcheck ok",
            "Attributes": {"rpc_status": "OK"},
        }) + "\n",
        encoding="utf-8",
    )

    return prod_dir, bundle_dir, healthy_dir


def build_palo_alto_gp_fixture(out_root: Path) -> Tuple[Path, Path, Path]:
    """Generate a Palo Alto Networks GlobalProtect client product pack + bundles.

    Includes:
      - examples/palo_alto_gp_product/ (product.yaml, 12 GlobalProtect DSL rules, 13 causal edges)
      - examples/palo_alto_gp_bundle/  (PanGPS.log, PanGPA.log, PanGPHip.log, pan_gp_netmonitor.log, gp_power_events.db)
      - examples/palo_alto_gp_healthy_bundle/ (healthy baseline with static <portal-config> XML dump)
    """
    prod_dir = out_root / "palo_alto_gp_product"
    det_dir = prod_dir / "detections"
    bundle_dir = out_root / "palo_alto_gp_bundle"
    healthy_dir = out_root / "palo_alto_gp_healthy_bundle"
    det_dir.mkdir(parents=True, exist_ok=True)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    healthy_dir.mkdir(parents=True, exist_ok=True)

    prod_yaml = """analyzer_name: "Sift"
product_name: "Palo Alto GlobalProtect"
product_full_name: "Palo Alto Networks GlobalProtect & Prisma Access Client"
report_title: "Palo Alto GlobalProtect Diagnostic Report"
report_filename_prefix: "globalprotect_report"
cef_vendor: "PaloAltoNetworks"
cef_product: "GlobalProtect"

log_dirs:
  macos:
    - "/Library/Logs/PaloAltoNetworks/GlobalProtect"
    - "~/Library/Logs/PaloAltoNetworks/GlobalProtect"
    - "/Library/Application Support/PaloAltoNetworks/GlobalProtect"
  windows:
    - "%ProgramFiles%/Palo Alto Networks/GlobalProtect"
    - "%LOCALAPPDATA%/Palo Alto Networks/GlobalProtect"
    - "%ProgramData%/Palo Alto Networks/GlobalProtect"
  linux:
    - "/opt/paloaltonetworks/globalprotect"
    - "~/.GlobalProtect"
    - "/var/log/paloaltonetworks"

process_names:
  - "PanGPS"
  - "PanGPA"
  - "PanGPHip"
  - "PanGPHipMp"

log_file_patterns:
  - "PanGPS*.log*"
  - "PanGPA*.log*"
  - "PanGPHip*.log*"
  - "PanGPInstall*.log*"
  - "pan_gp_*.log*"
  - "PanGP_Network*.txt"
  - "routePrint*.txt"
  - "ipconfig*.txt"
  - "ifconfig*.txt"
  - "netstat*.txt"
  - "system_info*.txt"
  - "gp_power_events.db"
  - "*.log"
  - "*.log.gz"
  - "*.log.zip"
  - "*.evtx"
  - "*.pcap"
  - "*.pcapng"
  - "*.har"

timestamp_formats:
  - regex: '\\((?:P\\d+-)?T[0-9A-Fa-fx]+\\)[^\\n]{0,40}?(\\d{2}/\\d{2}/\\d{4}\\s+\\d{2}:\\d{2}:\\d{2})'
    strptime: "%m/%d/%Y %H:%M:%S"
    line_start_regex: '^\\s*\\((?:P\\d+-)?T[0-9A-Fa-fx]+\\)'
  - regex: '\\((?:P\\d+-)?T[0-9A-Fa-fx]+\\)[^\\n]{0,40}?(\\d{2}/\\d{2}/\\d{2}\\s+\\d{2}:\\d{2}:\\d{2})'
    strptime: "%m/%d/%y %H:%M:%S"
    line_start_regex: '^\\s*\\((?:P\\d+-)?T[0-9A-Fa-fx]+\\)'

skip_substrings:
  - "<portal-config>"
  - "<pan-gp-config>"
  - "GP_STATIC_XML_CONFIG_DUMP"

power_state:
  client_logs: "^(?:PanGPS|PanGPHip)"
  sleep_patterns:
    - "Power event received: PBT_APMSUSPEND|System entering Modern Standby"
  wake_patterns:
    - "Power event received: PBT_APMRESUMEAUTOMATIC|System resumed from Modern Standby"
  running_patterns:
    - "PanGPS active user session unlocked and tunnel monitor resumed"
  ledger:
    file: "gp_power_events.db"
    table: "GP_POWER_LEDGER"
    time_column: "EPOCH_MS"
    name_column: "POWER_EVENT"
    suspend_event: "os_modern_standby_enter"
    resume_event: "os_modern_standby_exit"
"""
    (prod_dir / "product.yaml").write_text(prod_yaml, encoding="utf-8")

    rules_yaml = """- id: PAN-GP-001
  name: GlobalProtect Portal TLS Certificate Validation Failure
  severity: HIGH
  category: Authentication
  description: PanGPS rejected the GlobalProtect portal X.509 certificate chain during pre-login or getconfig.
  log_sources:
    - 'PanGPS.*\\.log'
  detect:
    match:
      any_of:
        - 'SSL connect failed to portal .* certificate verify failed'
        - 'Portal server certificate verification failed: unable to get local issuer certificate'
      sources:
        - 'PanGPS.*\\.log'
  fixes:
    - Install the enterprise intermediate/root CA into the OS system trust store or portal trusted-root-CA profile.

- id: PAN-GP-002
  name: SAML / SSO Authentication Timeout or Expired Auth Cookie
  severity: HIGH
  category: Authentication
  description: Embedded SAML login timed out or cached portal/gateway authcookie was rejected without subsequent recovery.
  log_sources:
    - 'PanGPA.*\\.log'
    - 'PanGPS.*\\.log'
  detect:
    unresolved:
      condition:
        match:
          any_of:
            - 'SAML authentication timed out waiting for IdP callback'
            - 'Gateway rejected authcookie: invalid or expired cookie'
          sources:
            - 'PanGPA.*\\.log'
            - 'PanGPS.*\\.log'
      resolved_by:
        match:
          pattern: 'SAML authentication succeeded and valid authcookie stored'
          sources:
            - 'PanGPA.*\\.log'
            - 'PanGPS.*\\.log'
  fixes:
    - Clear cached GlobalProtect SAML cookies and verify IdP reachability outside the tunnel.

- id: PAN-GP-003
  name: IPSec ESP (UDP/4501) Blocked — Forced SSL Tunnel Fallback
  severity: HIGH
  category: Connectivity
  description: GlobalProtect failed UDP/4501 IPSec negotiation and degraded to TCP/443 SSL tunnel transport.
  log_sources:
    - 'PanGPS.*\\.log'
  detect:
    correlate:
      left:
        match:
          pattern: 'IPSec UDP/4501 ESP probe timed out to gateway'
          sources:
            - 'PanGPS.*\\.log'
      right:
        match:
          pattern: 'Falling back to SSL tunnel mode after IPSec transport failure'
          sources:
            - 'PanGPS.*\\.log'
      within: 90s
      threshold: 1
  fixes:
    - Permit outbound UDP/4501 (GlobalProtect IPSec ESP) on local WLAN/guest firewalls to avoid TCP-over-TCP meltdown.

- id: PAN-GP-004
  name: PanGP Virtual Adapter Path-MTU / Fragmentation Drop
  severity: MEDIUM
  category: Network
  description: Encapsulated frames exceeded the GlobalProtect virtual adapter MTU with DF set.
  log_sources:
    - 'PanGPS.*\\.log'
  detect:
    match:
      pattern: 'PanGP virtual adapter MTU mismatch: frame exceeds tunnel MTU'
      sources:
        - 'PanGPS.*\\.log'
  fixes:
    - Lower the gateway agent tunnel MTU setting (e.g. 1360-1400) or enable TCP MSS clamping.

- id: PAN-GP-005
  name: Split-DNS Tunnel Resolver SERVFAIL / Timeout Burst
  severity: HIGH
  category: DNS
  description: Four or more DNS queries through the GlobalProtect virtual adapter resolver failed within 60 seconds.
  log_sources:
    - 'PanGPS.*\\.log'
  detect:
    burst:
      match:
        pattern: 'PanGP split-DNS resolver query failed status=(?:SERVFAIL|TIMEOUT)'
        sources:
          - 'PanGPS.*\\.log'
      threshold: 4
      window: 60s
  enrich:
    counters:
      split_dns_failures: 'split-DNS resolver query failed'
  fixes:
    - Verify tunnel transport stability and internal DNS server reachability over the GlobalProtect gateway.

- id: PAN-GP-006
  name: Gateway Keepalive / IPSec DPD Timeout Storm
  severity: HIGH
  category: Connectivity
  description: Four or more consecutive gateway keepalive or Dead Peer Detection probes timed out within 90 seconds.
  log_sources:
    - 'PanGPS.*\\.log'
  detect:
    burst:
      match:
        pattern: 'Gateway keepalive/DPD response timeout waiting for tunnel peer'
        sources:
          - 'PanGPS.*\\.log'
      threshold: 4
      window: 90s
  enrich:
    counters:
      keepalive_timeouts: 'Gateway keepalive/DPD response timeout'
  fixes:
    - Inspect physical underlay packet loss, WLAN roam stability, and UDP/4501 path filtering.

- id: PAN-GP-007
  name: GlobalProtect Tunnel Disconnected — Virtual Adapter Down
  severity: CRITICAL
  category: Connectivity
  description: Active GlobalProtect tunnel tore down and disabled the PanGP virtual Ethernet interface.
  log_sources:
    - 'PanGPS.*\\.log'
  detect:
    match:
      pattern: 'Tunnel state changed: Connected -> Disconnected \\(reason: [A-Za-z0-9_-]+\\)'
      sources:
        - 'PanGPS.*\\.log'
  fixes:
    - Restore underlay connectivity or resolve upstream authentication/keepalive failures causing tunnel teardown.

- id: PAN-GP-008
  name: Host Information Profile (HIP) Report Submission Failure
  severity: HIGH
  category: Posture
  description: PanGPHip collected posture data but failed to submit /ssl-vpn/hipreport.esp or failed HIP policy evaluation.
  log_sources:
    - 'PanGPHip.*\\.log'
    - 'PanGPS.*\\.log'
  detect:
    match:
      any_of:
        - 'HIP report submission failed: tunnel transport unavailable'
        - 'HIP posture policy denied access: missing required endpoint protection'
      sources:
        - 'PanGPHip.*\\.log'
        - 'PanGPS.*\\.log'
  fixes:
    - Ensure the GlobalProtect tunnel stays established during HIP submission and verify endpoint EDR/encryption compliance.

- id: PAN-GP-009
  name: PanGP Virtual Ethernet Driver / System Extension Bind Failure
  severity: HIGH
  category: System
  description: GlobalProtect failed to open the PanGP virtual miniport driver (pangpd) or macOS system extension.
  log_sources:
    - 'PanGPS.*\\.log'
    - 'PanGPInstall.*\\.log'
  detect:
    match:
      any_of:
        - 'Failed to open PanGP virtual adapter device driver pangpd'
        - 'macOS system extension com\\.paloaltonetworks\\.GlobalProtect\\.client\\.extension blocked'
      sources:
        - 'PanGPS.*\\.log'
        - 'PanGPInstall.*\\.log'
  fixes:
    - Reinstall or approve the Palo Alto Networks virtual adapter driver / macOS System Extension via MDM.

- id: PAN-GP-010
  name: Physical Underlay Default Gateway / WLAN Roam Loss
  severity: HIGH
  category: Network
  description: Host lost its physical underlay default route or Wi-Fi association prior to tunnel degradation.
  log_sources:
    - 'pan_gp_netmonitor.*\\.log'
  detect:
    match:
      pattern: 'Underlay interface state changed: up -> down \\(default gateway lost\\)'
      sources:
        - 'pan_gp_netmonitor.*\\.log'
  fixes:
    - Stabilize physical Wi-Fi/Ethernet link roaming and DHCP default-gateway reachability.

- id: PAN-GP-011
  name: Modern Standby / Dark-Wake Gateway Reconnect Failure
  severity: HIGH
  category: Connectivity
  description: PanGPS logged transient gateway reconnect failures during brief unattended OS suspend wakeups.
  log_sources:
    - 'PanGPS.*\\.log'
  detect:
    match:
      pattern: 'Auto-reconnect to gateway failed: network unreachable during standby probe'
      sources:
        - 'PanGPS.*\\.log'
  fixes:
    - Benign if isolated to Modern Standby (S0ix) or macOS Dark-Wake intervals; no action required.

- id: PAN-GP-012
  name: Tunnel Socket Teardown Prior to Host Suspend
  severity: LOW
  category: System
  description: GlobalProtect closed its active transport socket while the endpoint entered OS suspend.
  log_sources:
    - 'PanGPS.*\\.log'
  detect:
    match:
      pattern: 'Closing tunnel socket prior to OS suspend transition'
      sources:
        - 'PanGPS.*\\.log'
  fixes:
    - Expected client behavior during host sleep transitions.
"""
    (det_dir / "globalprotect_rules.yaml").write_text(rules_yaml, encoding="utf-8")

    ce_yaml = """- [PAN-GP-010, PAN-GP-003]
- [PAN-GP-010, PAN-GP-005]
- [PAN-GP-010, PAN-GP-006]
- [PAN-GP-001, PAN-GP-007]
- [PAN-GP-002, PAN-GP-007]
- [PAN-GP-003, PAN-GP-004]
- [PAN-GP-003, PAN-GP-006]
- [PAN-GP-006, PAN-GP-005]
- [PAN-GP-006, PAN-GP-007]
- [PAN-GP-007, PAN-GP-008]
- [PAN-GP-009, PAN-GP-007]
- [PAN-GP-011, PAN-GP-012]
- [PAN-GP-011, PAN-GP-007]
"""
    (det_dir / "cause_effects.yaml").write_text(ce_yaml, encoding="utf-8")

    def _ms(ts: dt.datetime) -> int:
        return int((ts - EPOCH_NAIVE).total_seconds() * 1000)

    def _gp_utc(ts: dt.datetime, sev: str, line_no: int, msg: str, tid: int = 9104) -> str:
        # Authentic GlobalProtect (P4812-T9104)Sev(line): MM/DD/YY HH:MM:SS:mmm(+0200) format
        # Written in UTC despite printed (+0200) offset, calibrated against gp_power_events.db
        return f"(P4812-T{tid}){sev:<5}({line_no:4d}): {ts:%m/%d/%y %H:%M:%S}:120(+0200) {msg}"

    db_path = bundle_dir / "gp_power_events.db"
    if db_path.exists():
        db_path.unlink()

    ledger_rows: List[Tuple[int, str]] = []
    gps_lines: List[str] = [
        _gp_utc(dt.datetime(2026, 6, 11, 1, 0, 0), "Info", 210, "PanGPS 6.2.4-c19 starting service; portal=gp.corp.example"),
        _gp_utc(dt.datetime(2026, 6, 11, 1, 0, 5), "Dump", 88, "<portal-config> SSL connect failed to portal template certificate verify failed </portal-config>"),
    ]
    gpa_lines: List[str] = [
        _gp_utc(dt.datetime(2026, 6, 11, 1, 0, 2), "Info", 112, "PanGPA user agent connected to PanGPS local named pipe", tid=6200),
    ]
    hip_lines: List[str] = [
        _gp_utc(dt.datetime(2026, 6, 11, 1, 0, 8), "Info", 304, "PanGPHip initial HIP posture report submitted OK", tid=7310),
    ]

    # 1. Overnight Modern Standby (01:20 -> 07:20 UTC) with 6 unattended Dark-Wake / S0ix maintenance pulses
    s_start = dt.datetime(2026, 6, 11, 1, 20, 0)
    s_end = dt.datetime(2026, 6, 11, 7, 20, 0)
    gps_lines.append(_gp_utc(s_start, "Info", 518, "Power event received: PBT_APMSUSPEND"))
    ledger_rows.append((_ms(s_start), "os_modern_standby_enter"))
    for k in range(6):
        wt = s_start + dt.timedelta(minutes=45 * (k + 1))
        gps_lines.append(_gp_utc(wt, "Warn", 640, "Auto-reconnect to gateway failed: network unreachable during standby probe"))
        gps_lines.append(_gp_utc(wt + dt.timedelta(seconds=2), "Info", 645, "Closing tunnel socket prior to OS suspend transition"))
    gps_lines.append(_gp_utc(s_end, "Info", 524, "Power event received: PBT_APMRESUMEAUTOMATIC"))
    gps_lines.append(_gp_utc(s_end + dt.timedelta(seconds=2), "Info", 530, "PanGPS active user session unlocked and tunnel monitor resumed"))
    ledger_rows.append((_ms(s_end), "os_modern_standby_exit"))

    # 2. Two short morning lid-close suspend cycles (09:00 and 10:00 UTC) so UTC vs local (+0200) anchor score is 6 vs 0
    for ch in (9, 10):
        cs = dt.datetime(2026, 6, 11, ch, 0, 0)
        ce = cs + dt.timedelta(minutes=15)
        gps_lines.append(_gp_utc(cs, "Info", 518, "Power event received: PBT_APMSUSPEND"))
        ledger_rows.append((_ms(cs), "os_modern_standby_enter"))
        gps_lines.append(_gp_utc(ce, "Info", 524, "Power event received: PBT_APMRESUMEAUTOMATIC"))
        gps_lines.append(_gp_utc(ce + dt.timedelta(seconds=2), "Info", 530, "PanGPS active user session unlocked and tunnel monitor resumed"))
        ledger_rows.append((_ms(ce), "os_modern_standby_exit"))

    # 3. Daytime cascade at 15:20 UTC (= 17:20 local +0200 in pan_gp_netmonitor.log!):
    # Physical underlay WLAN roam drops default gateway (PAN-GP-010 at local 17:20:00 = 15:20:00 UTC)
    # -> IPSec UDP/4501 blocked & forced SSL fallback (PAN-GP-003 at 15:20:10..15:20:16 UTC)
    # -> Gateway keepalive/DPD timeout burst (PAN-GP-006 at 15:20:20..15:20:38 UTC)
    # -> Split-DNS SERVFAIL burst (PAN-GP-005 at 15:20:24..15:20:42 UTC)
    # -> Tunnel disconnected (PAN-GP-007 at 15:20:48 UTC)
    # -> HIP report submission failed (PAN-GP-008 at 15:20:54 UTC)
    netmon_lines = [
        "2026-06-11 17:19:50 pan_gp_netmonitor[1840]: INFO  wlan0 RSSI=-84dBm roaming scan started",
        "2026-06-11 17:20:00 pan_gp_netmonitor[1840]: WARN  Underlay interface state changed: up -> down (default gateway lost)",
    ]
    t_inc = dt.datetime(2026, 6, 11, 15, 20, 10)
    gps_lines.append(_gp_utc(t_inc, "Warn", 1102, "IPSec UDP/4501 ESP probe timed out to gateway gw-eu-central.gpcloudservice.com"))
    gps_lines.append(_gp_utc(t_inc + dt.timedelta(seconds=6), "Warn", 1118, "Falling back to SSL tunnel mode after IPSec transport failure"))
    for i in range(4):
        gps_lines.append(_gp_utc(t_inc + dt.timedelta(seconds=10 + i * 6), "Error", 1290, "Gateway keepalive/DPD response timeout waiting for tunnel peer"))
        gps_lines.append(_gp_utc(t_inc + dt.timedelta(seconds=14 + i * 6), "Warn", 1410, "PanGP split-DNS resolver query failed status=SERVFAIL"))
    gps_lines.append(_gp_utc(t_inc + dt.timedelta(seconds=38), "Error", 1502, "Tunnel state changed: Connected -> Disconnected (reason: keepalive-timeout)"))
    hip_lines.append(_gp_utc(t_inc + dt.timedelta(seconds=44), "Error", 412, "HIP report submission failed: tunnel transport unavailable", tid=7310))

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("CREATE TABLE GP_POWER_LEDGER (EPOCH_MS INTEGER, POWER_EVENT TEXT)")
        conn.executemany("INSERT INTO GP_POWER_LEDGER VALUES (?, ?)", ledger_rows)
        conn.commit()
    finally:
        conn.close()

    (bundle_dir / "PanGPS.log").write_text("\n".join(gps_lines) + "\n", encoding="utf-8")
    (bundle_dir / "PanGPA.log").write_text("\n".join(gpa_lines) + "\n", encoding="utf-8")
    (bundle_dir / "PanGPHip.log").write_text("\n".join(hip_lines) + "\n", encoding="utf-8")
    (bundle_dir / "pan_gp_netmonitor.log").write_text("\n".join(netmon_lines) + "\n", encoding="utf-8")

    # Healthy GlobalProtect baseline bundle (zero faults; includes <portal-config> XML dump trap)
    (healthy_dir / "PanGPS.log").write_text(
        _gp_utc(dt.datetime(2026, 6, 11, 12, 0, 0), "Info", 210, "GlobalProtect tunnel connected via IPSec ESP UDP/4501") + "\n"
        + _gp_utc(dt.datetime(2026, 6, 11, 12, 0, 5), "Dump", 90, "<portal-config> Tunnel state changed: Connected -> Disconnected (reason: template) </portal-config>") + "\n",
        encoding="utf-8",
    )
    (healthy_dir / "PanGPA.log").write_text(
        _gp_utc(dt.datetime(2026, 6, 11, 12, 0, 1), "Info", 115, "GlobalProtect agent status: Connected", tid=6200) + "\n",
        encoding="utf-8",
    )
    (healthy_dir / "PanGPHip.log").write_text(
        _gp_utc(dt.datetime(2026, 6, 11, 12, 0, 3), "Info", 308, "HIP report check ok", tid=7310) + "\n",
        encoding="utf-8",
    )
    (healthy_dir / "pan_gp_netmonitor.log").write_text(
        "2026-06-11 14:00:00 pan_gp_netmonitor[1840]: INFO  Underlay default gateway reachable\n",
        encoding="utf-8",
    )

    return prod_dir, bundle_dir, healthy_dir


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate synthetic Sift demo bundles")
    parser.add_argument("--output-dir", default="examples", help="Target directory for synthetic fixtures")
    parser.add_argument("--verify", action="store_true", help="Run Sift validation and analysis on generated fixtures")
    args = parser.parse_args()

    out_root = Path(args.output_dir).resolve()
    product_cfg = _load_yaml_optional(REPO_ROOT / "product.yaml")

    sase_bundle = build_sase_darkwake_bundle(out_root, product_cfg)
    iot_prod, iot_bundle = build_iot_gateway_fixture(out_root)
    lnx_prod, lnx_bundle, lnx_healthy = build_linux_systemd_otlp_fixture(out_root)
    gp_prod, gp_bundle, gp_healthy = build_palo_alto_gp_fixture(out_root)

    print(f"[+] Wrote SASE Dark-Wake bundle : {sase_bundle}")
    print(f"[+] Wrote custom product schema : {iot_prod}")
    print(f"[+] Wrote custom product bundle : {iot_bundle}")
    print(f"[+] Wrote Linux/OTLP product    : {lnx_prod}")
    print(f"[+] Wrote Linux/OTLP bundle     : {lnx_bundle}")
    print(f"[+] Wrote Linux healthy bundle  : {lnx_healthy}")
    print(f"[+] Wrote GlobalProtect product : {gp_prod}")
    print(f"[+] Wrote GlobalProtect bundle  : {gp_bundle}")
    print(f"[+] Wrote GP healthy bundle     : {gp_healthy}")

    if args.verify:
        env = copy.deepcopy(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            sase_json = tmp_p / "sase.json"
            iot_json = tmp_p / "iot.json"

            subprocess.run(
                [sys.executable, "-m", "zscaler_analyzer", "--product-dir", str(iot_prod), "--validate-detections"],
                env=env,
                check=True,
            )
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "zscaler_analyzer",
                    "--product-dir",
                    str(iot_prod),
                    "--analyze-dir",
                    str(iot_bundle),
                    "--output",
                    str(tmp_p / "iot.html"),
                    "--json-output",
                    str(iot_json),
                ],
                env=env,
                check=True,
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "zscaler_analyzer",
                    "--analyze-dir",
                    str(sase_bundle),
                    "--output",
                    str(tmp_p / "sase.html"),
                    "--json-output",
                    str(sase_json),
                ],
                env=env,
            )
            if proc.returncode not in (0, 1):
                raise subprocess.CalledProcessError(proc.returncode, proc.args)

            sase_data = json.loads(sase_json.read_text(encoding="utf-8"))
            iot_data = json.loads(iot_json.read_text(encoding="utf-8"))

            pm_clock = ((sase_data.get("power_model") or {}).get("clock") or {}).get("client_log_clock")
            sase_findings = {f["id"]: f for f in sase_data.get("findings", [])}
            iot_findings = {f["id"]: f for f in iot_data.get("findings", [])}

            assert pm_clock == "utc", f"Expected calibrated UTC clock, got {pm_clock!r}"
            for sleep_id in ("MAC-057", "MAC-064", "MAC-065"):
                assert sleep_id in sase_findings, f"Expected {sleep_id} in SASE findings: {list(sase_findings)}"
                assert sase_findings[sleep_id].get("sleep_time") is True, f"Expected {sleep_id} to be tagged sleep_time"
            for day_id in ("ZIA-010", "ZIA-009"):
                assert day_id in sase_findings, f"Expected {day_id} in SASE findings"
                assert not sase_findings[day_id].get("sleep_time"), f"Expected {day_id} to be awake finding"

            assert set(iot_findings) == {"EDGE-001", "EDGE-002", "EDGE-003"}, f"Unexpected IoT findings: {set(iot_findings)}"
            assert iot_findings["EDGE-001"]["is_root_cause"] is True
            assert iot_findings["EDGE-002"]["is_secondary"] is True
            assert iot_findings["EDGE-003"]["is_secondary"] is True
            assert iot_findings["EDGE-003"]["hit_count"] == 2, "Config dump skip_substrings should exclude fake hit"

            lnx_json = tmp_p / "lnx.json"
            subprocess.run(
                [sys.executable, "-B", "-m", "zscaler_analyzer", "--product-dir", str(lnx_prod), "--validate-detections"],
                env=env,
                check=True,
            )
            proc_lnx = subprocess.run(
                [
                    sys.executable, "-B", "-m", "zscaler_analyzer",
                    "--product-dir", str(lnx_prod),
                    "--analyze-dir", str(lnx_bundle),
                    "--output", str(tmp_p / "lnx.html"),
                    "--json-output", str(lnx_json),
                ],
                env=env,
            )
            if proc_lnx.returncode not in (0, 1):
                raise subprocess.CalledProcessError(proc_lnx.returncode, proc_lnx.args)
            lnx_data = json.loads(lnx_json.read_text(encoding="utf-8"))
            lnx_findings = {f["id"]: f for f in lnx_data.get("findings", [])}
            assert ((lnx_data.get("power_model") or {}).get("clock") or {}).get("client_log_clock") == "utc"
            assert lnx_findings["LNX-NET-002"]["is_root_cause"] is True
            for sec_id in ("LNX-DNS-001", "LNX-RPC-005", "LNX-POOL-006", "LNX-SYS-008"):
                assert lnx_findings[sec_id]["is_secondary"] is True
            for slp_id in ("LNX-SLP-009", "LNX-SLP-010"):
                assert lnx_findings[slp_id]["sleep_time"] is True

            gp_json = tmp_p / "gp.json"
            subprocess.run(
                [sys.executable, "-B", "-m", "zscaler_analyzer", "--product-dir", str(gp_prod), "--validate-detections"],
                env=env,
                check=True,
            )
            proc_gp = subprocess.run(
                [
                    sys.executable, "-B", "-m", "zscaler_analyzer",
                    "--product-dir", str(gp_prod),
                    "--analyze-dir", str(gp_bundle),
                    "--output", str(tmp_p / "gp.html"),
                    "--json-output", str(gp_json),
                ],
                env=env,
            )
            if proc_gp.returncode not in (0, 1):
                raise subprocess.CalledProcessError(proc_gp.returncode, proc_gp.args)
            gp_data = json.loads(gp_json.read_text(encoding="utf-8"))
            gp_findings = {f["id"]: f for f in gp_data.get("findings", [])}
            assert ((gp_data.get("power_model") or {}).get("clock") or {}).get("client_log_clock") == "utc", (
                f"Expected GlobalProtect clock=utc, got {gp_data.get('power_model')}"
            )
            assert gp_findings["PAN-GP-010"]["is_root_cause"] is True, f"GP findings: {gp_findings}"
            for sec_id in ("PAN-GP-003", "PAN-GP-005", "PAN-GP-006", "PAN-GP-007", "PAN-GP-008"):
                assert gp_findings[sec_id]["is_secondary"] is True, f"Expected {sec_id} secondary: {gp_findings[sec_id]}"
            for slp_id in ("PAN-GP-011", "PAN-GP-012"):
                assert gp_findings[slp_id]["sleep_time"] is True, f"Expected {slp_id} sleep_time: {gp_findings[slp_id]}"
            assert "PAN-GP-001" not in gp_findings, "skip_substrings <portal-config> must suppress XML config dump"

            gp_healthy_json = tmp_p / "gp_healthy.json"
            proc_gph = subprocess.run(
                [
                    sys.executable, "-B", "-m", "zscaler_analyzer",
                    "--product-dir", str(gp_prod),
                    "--analyze-dir", str(gp_healthy),
                    "--output", str(tmp_p / "gp_healthy.html"),
                    "--json-output", str(gp_healthy_json),
                ],
                env=env,
            )
            assert proc_gph.returncode == 0
            gph_data = json.loads(gp_healthy_json.read_text(encoding="utf-8"))
            assert gph_data.get("findings") == [], f"Expected 0 findings on GP healthy baseline: {gph_data.get('findings')}"

            print(
                "[+] Verification passed: clock=utc, sleep_time=[MAC-057, MAC-064, MAC-065], "
                "active=[ZIA-010->ZIA-009], custom product=[EDGE-001->EDGE-002->EDGE-003], "
                "linux_otlp=[LNX-NET-002->...], palo_alto_gp=[PAN-GP-010->PAN-GP-003/005/006/007/008]."
            )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
