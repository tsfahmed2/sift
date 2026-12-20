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


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate synthetic Sift demo bundles")
    parser.add_argument("--output-dir", default="examples", help="Target directory for synthetic fixtures")
    parser.add_argument("--verify", action="store_true", help="Run Sift validation and analysis on generated fixtures")
    args = parser.parse_args()

    out_root = Path(args.output_dir).resolve()
    product_cfg = _load_yaml_optional(REPO_ROOT / "product.yaml")

    sase_bundle = build_sase_darkwake_bundle(out_root, product_cfg)
    iot_prod, iot_bundle = build_iot_gateway_fixture(out_root)

    print(f"[+] Wrote SASE Dark-Wake bundle : {sase_bundle}")
    print(f"[+] Wrote custom product schema : {iot_prod}")
    print(f"[+] Wrote custom product bundle : {iot_bundle}")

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

            print("[+] Verification passed: clock=utc, sleep_time=[MAC-057, MAC-064, MAC-065], active=[ZIA-010->ZIA-009], custom product=[EDGE-001->EDGE-002->EDGE-003].")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
