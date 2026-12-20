#!/usr/bin/env python3
"""
Reproducible 18-run synthetic field-sensor experiment accompanying the Sift JOSS paper.

Retargets the unmodified Sift CLI (``--product-dir``) to a minimal synthetic
field sensor with two rules and one directed dependency:
  - SENS-001 (HIGH): Radio link disconnection (single match)
  - SENS-002 (HIGH): Telemetry delivery failure burst (threshold=5, window=2m)
  - Dependency: SENS-001 -> SENS-002

Factorial grid (3 x 2 x 3 = 18 runs):
  - Failed deliveries : 4, 5, or 6
  - Failure span      : 119 s or 121 s
  - Radio event       : absent, 60 s before first failure, or 60 s after first failure

Expected outcomes:
  - 9 / 18 runs produce SENS-002 (n=5 over 119 s; n=6 over 119 s or 121 s,
    because 5 consecutive evenly spaced failures fit within 120 s).
  - 3 / 9 burst runs (radio 60 s before) classify SENS-002 as secondary
    explained by SENS-001 (root cause).
  - 6 / 9 burst runs (radio absent, or radio 60 s after — rejected by the
    30 s temporal-ordering tolerance) classify SENS-002 as unexplained.

Usage:
    python3 experiments/run_sensor_grid.py --verify
    python3 experiments/run_sensor_grid.py --verify --json-out results.json
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass

REPO_ROOT = Path(__file__).resolve().parent.parent

_PRODUCT_YAML = r"""analyzer_name: "Sift"
product_name: "Synthetic Field Sensor"
product_full_name: "Synthetic Field Sensor"
report_title: "Field Sensor Replay Report"
app_id: "sift_field_sensor"
cef_vendor: "FieldSensor"
cef_product: "TelemetryNode"

log_file_patterns:
  - "sensor*.log"

skip_substrings: []
"""

_RULES_YAML = r"""- id: SENS-001
  name: Radio Link Disconnection
  severity: HIGH
  category: Connectivity
  description: Field sensor radio uplink disconnected.
  log_sources:
    - 'sensor.*\.log'
  detect:
    match:
      any_of:
        - 'ERR radio link disconnected'
      sources:
        - 'sensor.*\.log'
  fixes:
    - Inspect radio link quality and antenna placement.

- id: SENS-002
  name: Telemetry Delivery Failure Burst
  severity: HIGH
  category: Connectivity
  description: Five or more telemetry delivery failures within two minutes.
  log_sources:
    - 'sensor.*\.log'
  detect:
    burst:
      match:
        any_of:
          - 'ERR telemetry delivery failed'
        sources:
          - 'sensor.*\.log'
      threshold: 5
      window: 2m
  fixes:
    - Check upstream radio state (SENS-001) and broker reachability.
"""

_CAUSE_EFFECTS_YAML = """- [SENS-001, SENS-002]
"""


def _write_product_dir(prod_dir: Path) -> None:
    det_dir = prod_dir / "detections"
    det_dir.mkdir(parents=True, exist_ok=True)
    (prod_dir / "product.yaml").write_text(_PRODUCT_YAML, encoding="utf-8")
    (det_dir / "sensor_rules.yaml").write_text(_RULES_YAML, encoding="utf-8")
    (det_dir / "cause_effects.yaml").write_text(_CAUSE_EFFECTS_YAML, encoding="utf-8")


def _generate_bundle(bundle_dir: Path, failures: int, span_sec: int, radio_mode: str) -> None:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    t0 = dt.datetime(2026, 6, 15, 12, 0, 0)
    events: List[tuple] = [
        (t0 - dt.timedelta(minutes=5), "INF sensor node booted"),
    ]

    if radio_mode == "before":
        events.append((t0 - dt.timedelta(seconds=60), "ERR radio link disconnected"))
    elif radio_mode == "after":
        events.append((t0 + dt.timedelta(seconds=60), "ERR radio link disconnected"))

    # Evenly space `failures` delivery errors across [0, span_sec] using exact
    # integer seconds so first=0 and last=span_sec.
    for i in range(failures):
        offset_s = round(span_sec * i / max(1, failures - 1))
        events.append(
            (t0 + dt.timedelta(seconds=offset_s), f"ERR telemetry delivery failed seq={i + 1}")
        )

    events.sort(key=lambda pair: pair[0])
    lines = [f"{ts:%Y-%m-%d %H:%M:%S} {msg}" for ts, msg in events]
    (bundle_dir / "sensor.log").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _expected_burst_role(failures: int, span_sec: int, radio_mode: str) -> str:
    # Burst rule: 5 events within 120s.
    # For n=6 over 121s, offsets are [0, 24, 48, 73, 97, 121]: first 5 span 97s <= 120s.
    # For n=5 over 121s, offsets are [0, 30, 60, 91, 121]: all 5 span 121s > 120s.
    burst_fires = (failures >= 6) or (failures == 5 and span_sec <= 120)
    if not burst_fires:
        return "none"
    if radio_mode == "before":
        return "secondary"
    return "unexplained"


def run_grid(verify: bool = False) -> List[Dict[str, Any]]:
    env = copy.deepcopy(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    results: List[Dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="sift_sensor_grid_") as tmp:
        tmp_p = Path(tmp)
        prod_dir = tmp_p / "sensor_product"
        _write_product_dir(prod_dir)

        # Validate the synthetic product via CLI schema gate
        subprocess.run(
            [sys.executable, "-B", "-m", "zscaler_analyzer", "--product-dir", str(prod_dir), "--validate-detections"],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )

        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        from zscaler_analyzer import analyze_bundle, reload_product_context

        reload_product_context(product_dir=str(prod_dir))
        try:
            run_idx = 0
            for failures in (4, 5, 6):
                for span_sec in (119, 121):
                    for radio_mode in ("absent", "before", "after"):
                        run_idx += 1
                        b_dir = tmp_p / f"run_{run_idx:02d}"
                        _generate_bundle(b_dir, failures, span_sec, radio_mode)

                        # Exercise programmatic Python API across all 18 runs,
                        # and cross-check run 8 against CLI --json-output parity.
                        data = analyze_bundle(str(b_dir))
                        if run_idx == 8:
                            json_out = tmp_p / "run_08.json"
                            html_out = tmp_p / "run_08.html"
                            proc = subprocess.run(
                                [
                                    sys.executable, "-B", "-m", "zscaler_analyzer",
                                    "--product-dir", str(prod_dir),
                                    "--analyze-dir", str(b_dir),
                                    "--output", str(html_out),
                                    "--json-output", str(json_out),
                                    "--silent",
                                ],
                                env=env,
                                capture_output=True,
                                text=True,
                                encoding="utf-8",
                                errors="replace",
                            )
                            if proc.returncode not in (0, 1):
                                raise RuntimeError(f"CLI parity check failed: {proc.stderr}")
                            cli_data = json.loads(json_out.read_text(encoding="utf-8"))
                            assert {f["id"] for f in cli_data["findings"]} == {
                                f["id"] for f in data["findings"]
                            }

                        by_id = {f["id"]: f for f in data.get("findings", [])}
                        sens1 = by_id.get("SENS-001")
                        sens2 = by_id.get("SENS-002")

                        if not sens2:
                            actual_role = "none"
                        elif sens2.get("is_secondary"):
                            actual_role = "secondary"
                        elif sens2.get("is_root_cause"):
                            actual_role = "root_cause"
                        else:
                            actual_role = "unexplained"

                        expected_role = _expected_burst_role(failures, span_sec, radio_mode)
                        row = {
                            "run": run_idx,
                            "failures": failures,
                            "span_sec": span_sec,
                            "radio": radio_mode,
                            "sens1_fired": bool(sens1),
                            "sens1_root_cause": bool(sens1 and sens1.get("is_root_cause")),
                            "sens2_role": actual_role,
                            "expected_role": expected_role,
                            "ok": actual_role == expected_role,
                        }
                        results.append(row)
        finally:
            reload_product_context(product_dir=None, detections_dir=None)

    if verify:
        mismatches = [r for r in results if not r["ok"]]
        if mismatches:
            raise AssertionError(f"Sensor grid mismatches: {mismatches}")
        burst_runs = [r for r in results if r["sens2_role"] != "none"]
        explained_runs = [r for r in burst_runs if r["sens2_role"] == "secondary"]
        unexplained_runs = [r for r in burst_runs if r["sens2_role"] == "unexplained"]
        assert len(results) == 18
        assert len(burst_runs) == 9, f"Expected 9 bursts, got {len(burst_runs)}"
        assert len(explained_runs) == 3, f"Expected 3 explained, got {len(explained_runs)}"
        assert len(unexplained_runs) == 6, f"Expected 6 unexplained, got {len(unexplained_runs)}"

    return results


def main() -> int:
    ap = argparse.ArgumentParser(description="Run the 18-case synthetic field-sensor experiment")
    ap.add_argument("--verify", action="store_true", help="Assert all 18 runs match paper expectations")
    ap.add_argument("--json-out", default=None, help="Optional path to write JSON results table")
    args = ap.parse_args()

    results = run_grid(verify=args.verify)

    print("| Run | Failures | Span (s) | Radio Event | SENS-001 Root | SENS-002 Role | Match |")
    print("| --: | -------: | -------: | :---------- | :------------ | :------------ | :---: |")
    for r in results:
        print(
            f"| {r['run']:>2} | {r['failures']:>8} | {r['span_sec']:>8} | {r['radio']:<11} "
            f"| {str(r['sens1_root_cause']):<13} | {r['sens2_role']:<13} | {'OK' if r['ok'] else 'FAIL'} |"
        )
    bursts = sum(1 for r in results if r["sens2_role"] != "none")
    explained = sum(1 for r in results if r["sens2_role"] == "secondary")
    unexplained = sum(1 for r in results if r["sens2_role"] == "unexplained")
    passed = sum(1 for r in results if r["ok"])
    print(f"\nSummary: {passed}/18 matched | {bursts} bursts ({explained} explained, {unexplained} unexplained)")

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(results, indent=2), encoding="utf-8")
    return 0 if passed == 18 else 1


if __name__ == "__main__":
    raise SystemExit(main())
