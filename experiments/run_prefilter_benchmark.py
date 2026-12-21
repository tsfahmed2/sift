#!/usr/bin/env python3
"""
Deterministic two-stage prefilter pruning and reference-equivalence benchmark for Sift.

Provenance Note:
  The original pre-submission 50,000-line input behind the historical paper
  numbers (14,300,000 pairs -> 7,821,330 source-bucketed -> 560,126 anchor-matched)
  was not stored in version control. This script provides an explicitly labeled,
  untuned, deterministic synthetic replacement workload embedding the 76-record
  ``examples/sase_darkwake_bundle`` incident inside multi-source daytime endpoint
  telemetry (seed=20260609).

Verification Method:
  When ``--verify`` is passed, every rule in Sift's default detection catalog is
  evaluated twice under identical ``skip_substrings``, DSL ``sources:`` filters,
  ``not_any_of`` exclusions, temporal windows, event ordering, and ``recovery``
  semantics:
    1. Optimized path: basename source bucketing (``_scoped_events``) followed by
       AST mandatory-literal prefiltering (``_filter_by_anchor``).
    2. Independent reference path: direct ``evaluate_detection`` evaluation over
       the full eligible event stream with both prefilter optimizations bypassed.
  Verification compares fired rule IDs, hit counts, recovery states, and exact
  ``(source_basename, event_index, line_text)`` matched evidence identities, and
  includes a positive-control self-check proving the comparator catches an
  intentional discrepancy.

Usage:
    python3 experiments/run_prefilter_benchmark.py --lines 5000 --verify --json-out fast.json
    python3 experiments/run_prefilter_benchmark.py --lines 50000 --verify --json-out full.json
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import hashlib
import json
import os
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from zscaler_analyzer import ISSUE_DEFINITIONS, VERSION, reload_product_context  # noqa: E402
from zscaler_analyzer.analysis import (  # noqa: E402
    _bucket_events_by_basename,
    _build_anchor_filter,
    _extract_detect_sources,
    _filter_by_anchor,
    _scoped_events,
)
from zscaler_analyzer.collectors import LogCollector  # noqa: E402
from zscaler_analyzer.detection_dsl.engine import Event, evaluate_detection, lines_to_events  # noqa: E402
from zscaler_analyzer.product_config import skip_substrings as _get_skip_substrings  # noqa: E402

DEFAULT_SEED = 20260609


def _collect_base_sase_lines() -> List[Tuple[str, str]]:
    """Collect the 76 baseline records from ``examples/sase_darkwake_bundle``."""
    bundle_dir = REPO_ROOT / "examples" / "sase_darkwake_bundle"
    if not bundle_dir.is_dir():
        raise FileNotFoundError(f"Baseline fixture missing: {bundle_dir}")
    collector = LogCollector(log_dir=str(bundle_dir), hours=24.0, skip_mtime_filter=True)
    try:
        if not collector.find_log_dir():
            raise RuntimeError(f"Could not open baseline fixture: {bundle_dir}")
        collector.collect_file_logs()
        collector.filter_lines_by_timestamp()
        return [(os.path.basename(src), ln) for src, ln in collector.all_lines()]
    finally:
        collector.cleanup()


def generate_synthetic_workload(
    total_lines: int = 50000,
    seed: int = DEFAULT_SEED,
) -> Tuple[List[Tuple[str, str]], Dict[str, Any]]:
    """Generate a deterministic, non-sensitive multi-source endpoint workload of
    exact length ``total_lines`` grouped by source file (matching ``LogCollector``).

    Routine lines are placed in awake daytime intervals outside the three
    calibrated suspend windows of ``sase_darkwake_bundle`` so power-state and
    dark-wake behavior remain intact at scale.
    """
    base_records = _collect_base_sase_lines()
    if total_lines < len(base_records):
        raise ValueError(f"--lines must be at least {len(base_records)}, got {total_lines}")

    rng = random.Random(seed)
    routine_needed = total_lines - len(base_records)

    # Awake daytime intervals on 2026-06-09 UTC (outside 01:37:03-09:49:50,
    # 11:49:50-12:09:50, and 13:49:50-14:09:50 suspends, and avoiding 16:15-16:18 storm):
    awake_windows = [
        (dt.datetime(2026, 6, 9, 9, 51, 0), 6900),   # 09:51:00 -> 11:46:00
        (dt.datetime(2026, 6, 9, 12, 11, 0), 5700),  # 12:11:00 -> 13:46:00
        (dt.datetime(2026, 6, 9, 14, 11, 0), 7300),  # 14:11:00 -> 16:12:40
        (dt.datetime(2026, 6, 9, 16, 20, 0), 5900),  # 16:20:00 -> 17:58:20
    ]

    # Natural multi-source mix across a 5-log enterprise client + OS bundle
    source_specs = [
        ("ZSATunnel_2026-06-09_01-30-00.log", 0.36),
        ("ZSATray_2026-06-09_01-30-00.log", 0.20),
        ("ZDP_2026-06-09_01-30-00.log", 0.16),
        ("ZSAService_2026-06-09_01-30-00.log", 0.12),
        ("system_network_status.log", 0.16),
    ]

    per_source_counts: Dict[str, int] = {}
    allocated = 0
    for idx, (sname, weight) in enumerate(source_specs):
        if idx == len(source_specs) - 1:
            cnt = routine_needed - allocated
        else:
            cnt = int(round(routine_needed * weight))
            allocated += cnt
        per_source_counts[sname] = cnt

    tunnel_templates = (
        "INF flow_tracker: session={seq} proto=TCP dst_port=443 bytes_tx={btx} bytes_rx={brx} rtt_ms={rtt}",
        "INF keepalive_mux: dtls_channel=primary seq={seq} ack_ms={rtt} state=ESTABLISHED",
        "INF dns_cache_lookup: qtype=AAAA cache_hit=true ttl_remaining_s={ttl}",
        "INF packet_scheduler: queue_depth=1 pacing_us=120 uplink=en0",
    )
    tray_templates = (
        "INF ui_heartbeat: menu_bar_icon=active tunnel_badge=connected poll_seq={seq}",
        "INF ipc_channel: service_ping_ok latency_ms={rtt} client_uid=501",
        # Every ~25th tray line logs a benign policy dump matching skip_substrings ("Policy Snapshot:")
        "INF Policy Snapshot: keepalive_interval=10 proxy_mode=tunnel2 poll_seq={seq}",
    )
    zdp_templates = (
        "INF posture_eval: check_id=disk_encryption compliant=true eval_ms={rtt}",
        "INF posture_eval: check_id=firewall_active compliant=true eval_ms={rtt}",
        "INF telemetry_flush: batch_items=4 status_code=200 seq={seq}",
    )
    service_templates = (
        "INF daemon_watchdog: worker_pid=53246 health=nominal uptime_s={seq}",
        "INF route_monitor: primary_if=en0 link_speed_mbps=1000 status=online",
    )
    os_templates = (
        "INF netifd[210]: interface=en0 link_quality=good rssi_dbm=-54 tx_rate_mbps=866 seq={seq}",
        "INF mDNSResponder[145]: unicast_cache_refresh entries={ttl} status=ok",
    )

    by_source_lines: Dict[str, List[str]] = collections.defaultdict(list)
    for src, ln in base_records:
        by_source_lines[src].append(ln)

    seq_counter = 0
    for sname, count in per_source_counts.items():
         generated: List[Tuple[dt.datetime, str]] = []
         for i in range(count):
             seq_counter += 1
             win_start, win_span = awake_windows[i % len(awake_windows)]
             offset_s = rng.randint(0, win_span)
             ts = win_start + dt.timedelta(seconds=offset_s)
             btx = rng.randint(400, 16000)
             brx = rng.randint(800, 64000)
             rtt = rng.randint(4, 28)
             ttl = rng.randint(30, 600)
             if sname.startswith("ZSATunnel"):
                 tmpl = tunnel_templates[i % len(tunnel_templates)]
                 msg = tmpl.format(seq=seq_counter, btx=btx, brx=brx, rtt=rtt, ttl=ttl)
                 line = f"{ts:%Y-%m-%d %H:%M:%S}.000000(-0700)[53246:1] {msg}"
             elif sname.startswith("ZSATray"):
                 tmpl = tray_templates[0 if (i % 25 != 0) else 2] if (i % 2 == 0) else tray_templates[1]
                 msg = tmpl.format(seq=seq_counter, rtt=rtt)
                 line = f"{ts:%Y-%m-%d %H:%M:%S}.000000(-0700)[53310:1] {msg}"
             elif sname.startswith("ZDP"):
                 tmpl = zdp_templates[i % len(zdp_templates)]
                 msg = tmpl.format(seq=seq_counter, rtt=rtt)
                 line = f"{ts:%Y-%m-%d %H:%M:%S}.000000(-0700)[53400:1] {msg}"
             elif sname.startswith("ZSAService"):
                 tmpl = service_templates[i % len(service_templates)]
                 msg = tmpl.format(seq=seq_counter)
                 line = f"{ts:%Y-%m-%d %H:%M:%S}.000000(-0700)[53100:1] {msg}"
             else:
                 tmpl = os_templates[i % len(os_templates)]
                 msg = tmpl.format(seq=seq_counter, ttl=ttl)
                 line = f"{ts:%Y-%m-%d %H:%M:%S} macbook-pro {msg}"
             generated.append((ts, line))
         generated.sort(key=lambda pair: pair[0])
         by_source_lines[sname].extend(ln for _, ln in generated)

    # Assemble grouped by deterministic source order (matching LogCollector file-by-file order)
    ordered_sources = [
        "ZSATunnel_2026-06-09_01-30-00.log",
        "ZSAService_2026-06-09_01-30-00.log",
        "ZSATray_2026-06-09_01-30-00.log",
        "ZDP_2026-06-09_01-30-00.log",
        "system_network_status.log",
        "upm_device_events.db",
    ]
    all_lines: List[Tuple[str, str]] = []
    for sname in ordered_sources:
        for ln in by_source_lines.get(sname, []):
            all_lines.append((sname, ln))

    assert len(all_lines) == total_lines
    h = hashlib.sha256()
    for src, ln in all_lines:
        h.update(src.encode("utf-8"))
        h.update(b"\t")
        h.update(ln.encode("utf-8"))
        h.update(b"\n")

    meta = {
        "seed": seed,
        "requested_raw_lines": total_lines,
        "embedded_incident_records": len(base_records),
        "routine_background_records": routine_needed,
        "source_raw_line_counts": {s: len(by_source_lines.get(s, [])) for s in ordered_sources},
        "timestamp_span_utc": {
            "start": "2026-06-09T01:30:00Z",
            "end": "2026-06-09T17:58:20Z",
        },
        "input_sha256": h.hexdigest(),
    }
    return all_lines, meta


def compare_rule_outcomes(
    opt_outcomes: Dict[str, Dict[str, Any]],
    ref_outcomes: Dict[str, Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Compare per-rule fired flags, hit counts, recovery states, and exact
    ``(source_basename, event_index, line_text)`` evidence identities.
    """
    mismatches: List[Dict[str, Any]] = []
    all_ids = sorted(set(opt_outcomes) | set(ref_outcomes))
    for rid in all_ids:
        o = opt_outcomes.get(rid)
        r = ref_outcomes.get(rid)
        if o != r:
            mismatches.append({
                "rule_id": rid,
                "optimized": o,
                "reference": r,
            })
    return mismatches


def verify_positive_control_catches_discrepancy() -> bool:
    """Positive control proving ``compare_rule_outcomes`` catches an injected
    drop of even a single matched record or altered hit count.
    """
    sample_ref = {
        "CTRL-001": {
            "fired": True,
            "hit_count": 2,
            "recovery_state": "unknown",
            "evidence_identities": [("a.log", 10, "ERR 1"), ("a.log", 11, "ERR 2")],
        }
    }
    sample_buggy_opt = {
        "CTRL-001": {
            "fired": True,
            "hit_count": 1,
            "recovery_state": "unknown",
            "evidence_identities": [("a.log", 10, "ERR 1")],
        }
    }
    diff = compare_rule_outcomes(sample_buggy_opt, sample_ref)
    if len(diff) != 1 or diff[0]["rule_id"] != "CTRL-001":
        raise AssertionError("Positive control failed: injected discrepancy was not detected!")
    return True


def _clone_events_fresh(events: Sequence[Event]) -> List[Event]:
    """Clone Event objects so timestamp population in the optimized pass cannot
    mutate state observed by the independent reference pass.
    """
    return [
        Event(
            source=ev.source,
            text=ev.text,
            timestamp=ev.timestamp,
            record_text=ev.record_text,
            raw=ev.raw,
            index=ev.index,
        )
        for ev in events
    ]


def run_benchmark(
    total_lines: int = 50000,
    *,
    seed: int = DEFAULT_SEED,
    verify: bool = False,
) -> Dict[str, Any]:
    reload_product_context(product_dir=None, detections_dir=None)
    rules = list(ISSUE_DEFINITIONS)
    skip_subs = list(_get_skip_substrings())

    raw_lines, gen_meta = generate_synthetic_workload(total_lines=total_lines, seed=seed)

    # Build unfiltered & post-skip Event streams with stable 0-based raw indices
    unfiltered_base: List[Event] = [
        Event(source=src, text=ln, index=idx)
        for idx, (src, ln) in enumerate(raw_lines)
    ]
    filtered_base: List[Event] = [
        ev for ev in unfiltered_base
        if not any(sub in ev.text for sub in skip_subs)
    ]

    # Per-source post-skip counts for transparent reporting
    post_skip_by_src: Dict[str, int] = collections.Counter(ev.source for ev in filtered_base)

    # Catalog digest & static structural counts
    cat_hash = hashlib.sha256()
    for r in sorted(rules, key=lambda d: str(d.get("id", ""))):
        cat_hash.update(json.dumps({"id": r.get("id"), "detect": r.get("detect")}, sort_keys=True).encode("utf-8"))

    source_filters_map = {
        r["id"]: _extract_detect_sources(r.get("detect") or {})
        for r in rules
    }
    anchor_filters_map = {
        r["id"]: _build_anchor_filter(r.get("detect") or {})
        for r in rules
    }

    # ── 1. Optimized Two-Stage Prefiltered Run ───────────────────────────────
    opt_unfiltered = _clone_events_fresh(unfiltered_base)
    opt_filtered = [
        ev for ev in opt_unfiltered
        if not any(sub in ev.text for sub in skip_subs)
    ]
    t0_opt = time.perf_counter()
    opt_raw_buckets = _bucket_events_by_basename(opt_unfiltered)
    opt_flt_buckets = _bucket_events_by_basename(opt_filtered)

    stage0_eligible_pairs = 0
    stage1_source_pairs = 0
    stage2_anchor_pairs = 0
    rules_invoking_dsl = 0
    opt_outcomes: Dict[str, Dict[str, Any]] = {}

    for rule in rules:
        rid = str(rule["id"])
        ignore_skips = bool(rule.get("ignore_skip_substrings"))
        eligible_len = len(opt_unfiltered) if ignore_skips else len(opt_filtered)
        stage0_eligible_pairs += eligible_len

        buckets = opt_raw_buckets if ignore_skips else opt_flt_buckets
        detect_spec = rule.get("detect") or {}
        scoped = _scoped_events(detect_spec, buckets)
        stage1_source_pairs += len(scoped)

        anchored = _filter_by_anchor(scoped, anchor_filters_map.get(rid))
        stage2_anchor_pairs += len(anchored)

        if not anchored:
            opt_outcomes[rid] = {
                "fired": False,
                "hit_count": 0,
                "recovery_state": "unknown",
                "evidence_identities": [],
            }
            continue

        rules_invoking_dsl += 1
        rec_events = None
        if "recovery" in rule:
            rec_spec = (rule.get("recovery") or {}).get("resolved_by") or {}
            rec_events = _scoped_events(rec_spec, buckets) if rec_spec else scoped
        res = evaluate_detection(rule, anchored, recovery_events=rec_events)
        if res.fired:
            ev_ids = [
                (os.path.basename(m.event.source), m.event.index, m.event.text)
                for m in res.matches
            ]
        else:
            ev_ids = []
        opt_outcomes[rid] = {
            "fired": bool(res.fired),
            "hit_count": len(res.matched_lines) if res.fired else 0,
            "recovery_state": res.recovery_state if res.fired else "unknown",
            "evidence_identities": ev_ids,
        }
    opt_elapsed_ms = round((time.perf_counter() - t0_opt) * 1000.0, 2)

    # ── 2. Independent Unoptimized Reference Run (when --verify is set) ──────
    ref_elapsed_ms: Optional[float] = None
    mismatches: List[Dict[str, Any]] = []
    pos_ctrl_ok = False
    if verify:
        pos_ctrl_ok = verify_positive_control_catches_discrepancy()
        ref_unfiltered = _clone_events_fresh(unfiltered_base)
        ref_filtered = [
            ev for ev in ref_unfiltered
            if not any(sub in ev.text for sub in skip_subs)
        ]
        t0_ref = time.perf_counter()
        ref_outcomes: Dict[str, Dict[str, Any]] = {}
        for rule in rules:
            rid = str(rule["id"])
            ignore_skips = bool(rule.get("ignore_skip_substrings"))
            eligible_stream = ref_unfiltered if ignore_skips else ref_filtered
            res_ref = evaluate_detection(rule, eligible_stream, recovery_events=eligible_stream)
            if res_ref.fired:
                ev_ids_ref = [
                    (os.path.basename(m.event.source), m.event.index, m.event.text)
                    for m in res_ref.matches
                ]
            else:
                ev_ids_ref = []
            ref_outcomes[rid] = {
                "fired": bool(res_ref.fired),
                "hit_count": len(res_ref.matched_lines) if res_ref.fired else 0,
                "recovery_state": res_ref.recovery_state if res_ref.fired else "unknown",
                "evidence_identities": ev_ids_ref,
            }
        ref_elapsed_ms = round((time.perf_counter() - t0_ref) * 1000.0, 2)
        mismatches = compare_rule_outcomes(opt_outcomes, ref_outcomes)
        if mismatches:
            raise AssertionError(
                f"Prefilter equivalence verification failed on {len(mismatches)} rule(s): "
                f"{[m['rule_id'] for m in mismatches]}"
            )

    naive_raw_pairs = total_lines * len(rules)
    pruned_vs_eligible = 1.0 - (stage2_anchor_pairs / stage0_eligible_pairs)
    reduction_vs_eligible = stage0_eligible_pairs / max(1, stage2_anchor_pairs)
    pruned_vs_raw = 1.0 - (stage2_anchor_pairs / naive_raw_pairs)
    reduction_vs_raw = naive_raw_pairs / max(1, stage2_anchor_pairs)

    fired_summary = {
        rid: out["hit_count"]
        for rid, out in sorted(opt_outcomes.items())
        if out["fired"]
    }

    return {
        "provenance": {
            "status": "deterministic_synthetic_replacement",
            "original_input_available": False,
            "note": (
                "The pre-submission 50,000-line input behind the historical 96.1% / 25.5x "
                "figure was not archived in repository history. This deterministic synthetic "
                "workload embeds the 76-record sase_darkwake_bundle incident inside untuned "
                "multi-source daytime endpoint telemetry."
            ),
        },
        "generator": {
            **gen_meta,
            "source_post_skip_event_counts": {
                s: int(post_skip_by_src.get(s, 0))
                for s in gen_meta["source_raw_line_counts"]
            },
        },
        "catalog": {
            "sift_version": VERSION,
            "total_rules": len(rules),
            "rules_with_source_filter": sum(1 for v in source_filters_map.values() if v is not None),
            "rules_with_literal_anchor": sum(1 for v in anchor_filters_map.values() if v is not None),
            "rules_ignoring_skip_substrings": sum(1 for r in rules if r.get("ignore_skip_substrings")),
            "catalog_sha256": cat_hash.hexdigest(),
        },
        "line_vs_event_accounting": {
            "raw_lines": total_lines,
            "skip_substrings_count": len(skip_subs),
            "lines_dropped_by_skip_substrings": total_lines - len(filtered_base),
            "post_skip_filtered_events": len(filtered_base),
            "unfiltered_events": len(unfiltered_base),
            "explanation": (
                "Routine configuration-dump lines matching product.yaml skip_substrings "
                "(e.g. 'Policy Snapshot:') are dropped before lines_to_events() for rules "
                "without ignore_skip_substrings=true, while rules with ignore_skip_substrings=true "
                "evaluate the full unfiltered event stream."
            ),
        },
        "candidate_stages": {
            "naive_raw_cartesian_pairs": naive_raw_pairs,
            "stage0_eligible_event_rule_pairs": stage0_eligible_pairs,
            "stage1_after_source_bucketing_pairs": stage1_source_pairs,
            "stage1_fraction_of_eligible": round(stage1_source_pairs / stage0_eligible_pairs, 6),
            "stage2_after_literal_anchor_pairs": stage2_anchor_pairs,
            "stage2_fraction_of_eligible": round(stage2_anchor_pairs / stage0_eligible_pairs, 6),
            "rules_invoking_dsl_evaluator": rules_invoking_dsl,
            "pruned_fraction_vs_eligible": round(pruned_vs_eligible, 6),
            "pruned_percent_vs_eligible": round(100.0 * pruned_vs_eligible, 2),
            "reduction_factor_vs_eligible": round(reduction_vs_eligible, 2),
            "pruned_fraction_vs_raw_cartesian": round(pruned_vs_raw, 6),
            "pruned_percent_vs_raw_cartesian": round(100.0 * pruned_vs_raw, 2),
            "reduction_factor_vs_raw_cartesian": round(reduction_vs_raw, 2),
        },
        "timing_ms": {
            "optimized_elapsed_ms": opt_elapsed_ms,
            "reference_unprefiltered_elapsed_ms": ref_elapsed_ms,
            "speedup_factor": (
                round(ref_elapsed_ms / max(0.01, opt_elapsed_ms), 2)
                if ref_elapsed_ms is not None
                else None
            ),
        },
        "verification": {
            "verified": bool(verify),
            "positive_control_caught_injected_mismatch": pos_ctrl_ok if verify else None,
            "rules_compared": len(rules) if verify else 0,
            "mismatched_rules": mismatches,
            "fired_rule_ids": sorted(fired_summary.keys()),
            "fired_hit_counts": fired_summary,
            "scope_note": (
                "Exact per-rule agreement (fired IDs, hit counts, recovery states, and "
                "source+index+line identities) verified on this workload; tested empirical "
                "agreement does not claim a universal formal proof over arbitrary regexes."
            ),
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Run Sift's deterministic two-stage prefilter benchmark and equivalence verification"
    )
    ap.add_argument("--lines", type=int, default=50000, help="Total raw lines in synthetic workload (default: 50000)")
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED, help=f"Deterministic RNG seed (default: {DEFAULT_SEED})")
    ap.add_argument("--verify", action="store_true", help="Verify exact equivalence against unprefiltered reference path")
    ap.add_argument("--json-out", default=None, help="Optional path to write machine-readable JSON results")
    args = ap.parse_args()

    result = run_benchmark(total_lines=args.lines, seed=args.seed, verify=args.verify)
    cs = result["candidate_stages"]
    acc = result["line_vs_event_accounting"]
    ver = result["verification"]
    tm = result["timing_ms"]

    print(
        f"Sift Prefilter Benchmark (seed={args.seed}, raw_lines={acc['raw_lines']:,}, "
        f"post_skip_events={acc['post_skip_filtered_events']:,}, rules={result['catalog']['total_rules']})"
    )
    print(f"  Naive raw Cartesian pairs         : {cs['naive_raw_cartesian_pairs']:>12,}")
    print(f"  Stage 0 (eligible event x rule)   : {cs['stage0_eligible_event_rule_pairs']:>12,}")
    print(
        f"  Stage 1 (after source bucketing)  : {cs['stage1_after_source_bucketing_pairs']:>12,} "
        f"({100.0 * cs['stage1_fraction_of_eligible']:.2f}% of eligible)"
    )
    print(
        f"  Stage 2 (after literal anchors)   : {cs['stage2_after_literal_anchor_pairs']:>12,} "
        f"({100.0 * cs['stage2_fraction_of_eligible']:.2f}% of eligible)"
    )
    print(
        f"  Pruning vs. eligible pairs        : {cs['pruned_percent_vs_eligible']:.2f}% pruned "
        f"({cs['reduction_factor_vs_eligible']:.2f}x reduction)"
    )
    print(f"  Fired rules ({len(ver['fired_rule_ids'])})                   : {ver['fired_hit_counts']}")
    print(
        f"  Elapsed time                      : optimized={tm['optimized_elapsed_ms']:.1f} ms"
        + (
            f", reference={tm['reference_unprefiltered_elapsed_ms']:.1f} ms ({tm['speedup_factor']:.2f}x speedup)"
            if tm["reference_unprefiltered_elapsed_ms"] is not None
            else ""
        )
    )
    if args.verify:
        print(
            f"  Equivalence verification          : PASS ({ver['rules_compared']}/{ver['rules_compared']} rules matched; "
            f"positive_control={ver['positive_control_caught_injected_mismatch']})"
        )

    if args.json_out:
        out_p = Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
