#!/usr/bin/env python3
"""Regression-bundle harness for Sift detections.

Runs the analyzer against known log bundles and asserts that the expected
detections fire (must_fire) and known false positives stay silent
(must_not_fire). This is the semantic safety net that schema validation
cannot provide: a detection can be syntactically perfect and still never
fire (the MAC-054 ts bug) or fire on every device (the VPN-003 family).

Usage:
    python3 tools/run_regression.py regression/*.yaml
    python3 tools/run_regression.py regression/darkwake_20260609.yaml --keep-json

Case file shape (YAML):
    name: dark-wake duty cycle
    bundle_dir: /path/to/extracted/bundle      # or relative to the case file
    from_date: "2026-06-09"                    # optional analyzer window
    must_fire:      [MAC-055, MAC-057, MAC-058]
    must_not_fire:  [VPN-003, VPN-004, VPN-005]
    min_hits:                                   # optional per-id floors
      MAC-058: 1000
    clock: utc                                  # optional: utc | local | unverified
    sleep_time:     [MAC-055, ZIA-003]          # optional: must be tagged asleep
    not_sleep_time: [MAC-060]                   # optional: must not be
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile

import yaml

if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass


def run_case(case_path: str, keep_json: bool = False) -> bool:
    with open(case_path, encoding="utf-8") as fh:
        case = yaml.safe_load(fh)
    name = case.get("name", os.path.basename(case_path))
    bundle = case["bundle_dir"]
    if not os.path.isabs(bundle):
        bundle = os.path.join(os.path.dirname(os.path.abspath(case_path)), bundle)
    if not os.path.isdir(bundle):
        print(f"  SKIP  {name}: bundle dir not found: {bundle}")
        return True  # absent bundle is a skip, not a failure (CI w/o data)

    json_out = os.path.join(tempfile.gettempdir(),
                            f"regression_{os.path.basename(case_path)}.json")
    cmd = [sys.executable, "-m", "zscaler_analyzer",
           "--analyze-dir", bundle, "--json-output", json_out]
    if case.get("from_date"):
        cmd += ["--from-date", str(case["from_date"])]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if not os.path.exists(json_out):
        print(f"  FAIL  {name}: analyzer produced no JSON "
              f"(rc={r.returncode})\n{r.stderr[-400:]}")
        return False

    with open(json_out, encoding="utf-8") as fh:
        data = json.load(fh)
    findings = data.get("findings", data) if isinstance(data, dict) else data
    fired = {f["id"]: f for f in findings}

    ok = True
    for did in case.get("must_fire", []):
        if did not in fired:
            print(f"  FAIL  {name}: {did} did not fire (must_fire)")
            ok = False
    for did in case.get("must_not_fire", []):
        if did in fired:
            print(f"  FAIL  {name}: {did} fired with "
                  f"{fired[did].get('hit_count')} hit(s) (must_not_fire)")
            ok = False
    for did, floor in (case.get("min_hits") or {}).items():
        hits = fired.get(did, {}).get("hit_count", 0)
        if hits < floor:
            print(f"  FAIL  {name}: {did} hit_count {hits} < floor {floor}")
            ok = False
    if "clock" in case:
        got = ((data.get("power_model") or {}).get("clock") or {}).get("client_log_clock")
        if got != case["clock"]:
            print(f"  FAIL  {name}: client log clock is {got!r}, expected {case['clock']!r}")
            ok = False
    for key, want in (("sleep_time", True), ("not_sleep_time", False)):
        for did in case.get(key, []):
            if did in fired and bool(fired[did].get("sleep_time")) != want:
                print(f"  FAIL  {name}: {did} sleep_time is "
                      f"{fired[did].get('sleep_time')} (power_context "
                      f"{fired[did].get('power_context')}), expected {want}")
                ok = False
    if ok:
        print(f"  PASS  {name}  "
              f"({len(case.get('must_fire', []))} fire / "
              f"{len(case.get('must_not_fire', []))} silent verified)")
    if not keep_json and os.path.exists(json_out):
        os.unlink(json_out)
    return ok


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cases", nargs="+", help="regression case YAML file(s)")
    ap.add_argument("--keep-json", action="store_true")
    args = ap.parse_args()
    results = [run_case(c, args.keep_json) for c in args.cases]
    print(f"\n{sum(results)}/{len(results)} case(s) passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
