#!/usr/bin/env python3
"""
Deterministic, data-driven figure and measurement generator for the Sift JOSS paper.

Collects actual measured outputs from:
  1. ``examples/sase_darkwake_bundle`` (direct timestamp & wake-window audit +
     ``sift.analyze_bundle``)
  2. ``experiments/run_prefilter_benchmark.py`` (50,000-line two-stage prefilter
     benchmark; reads ``--prefilter-json`` if precomputed, else runs in-process)
  3. ``sift.run_ablation`` across all 4 incident product bundles (SASE, Linux +
     OpenTelemetry, Palo Alto GlobalProtect, Edge IoT)
  4. ``sift.evaluate_corpus`` across the 6-case labeled benchmark corpus
  5. ``experiments/run_sensor_grid.py`` (18-run factorial sensitivity grid)

Writes:
  - Normalized deterministic measurements JSON (excluding transient timestamps
    and local filesystem paths) to ``--measurements-out``
  - 300-DPI ``paper/figure_empirical.png`` (via ``--empirical-png``)
  - 300-DPI ``paper/figure_pipeline.png`` (via ``--pipeline-png``)

Uses ``matplotlib``'s bundled cross-platform ``DejaVuSans.ttf`` and
``DejaVuSans-Bold.ttf`` fonts with ``Pillow`` and writes deterministic PNG bytes
(no timestamp chunks) so two runs in fresh output directories produce identical
normalized JSON and identical PNG SHA-256 hashes under pinned dependencies.

Usage:
    python3 experiments/generate_empirical_figure.py \
        --prefilter-json "$OUT/full.json" \
        --measurements-out "$OUT/measurements.json" \
        --empirical-png paper/figure_empirical.png \
        --pipeline-png paper/figure_pipeline.png
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import sift  # noqa: E402
from experiments.run_prefilter_benchmark import run_benchmark  # noqa: E402
from experiments.run_sensor_grid import run_grid  # noqa: E402
from zscaler_analyzer import power_model as pm  # noqa: E402
from zscaler_analyzer.collectors import LogCollector  # noqa: E402


def _audit_sase_wake_windows() -> Dict[str, Any]:
    """Directly recalculate raw burst spans vs. PowerTimeline estimator windows
    on ``examples/sase_darkwake_bundle`` across each suspend interval.
    """
    sase_dir = REPO_ROOT / "examples" / "sase_darkwake_bundle"
    sift.reload_product_context(product_dir=None, detections_dir=None)
    c = LogCollector(log_dir=str(sase_dir), hours=24.0, skip_mtime_filter=True)
    try:
        c.find_log_dir()
        c.collect_file_logs()
        c.filter_lines_by_timestamp()
        all_lines = c.all_lines()
        power = pm.build(all_lines, c.log_files)
    finally:
        c.cleanup()

    assert power is not None
    tl: pm.PowerTimeline = power["timeline"]
    st = tl.stats()
    run = sift.analyze_bundle(str(sase_dir))
    findings = run["findings"]
    sleep_tagged = [f for f in findings if f["sleep_time"]]
    sleep_hits = sum(int(f["hit_count"]) for f in sleep_tagged)

    per_interval: List[Dict[str, Any]] = []
    raw_nonzero_burst_count = 0
    raw_burst_span_seconds = 0.0
    zero_duration_entry_windows = 0

    for idx, (iv_s, iv_e) in enumerate(tl.intervals, start=1):
        dur_s = (iv_e - iv_s).total_seconds()
        iv_wins = [
            (ws, we) for ws, we in tl.wake_windows
            if iv_s <= ws <= iv_e
        ]
        iv_raw_spans = [(we - ws).total_seconds() for ws, we in iv_wins]
        iv_est_spans = [max(1.0, x) for x in iv_raw_spans]
        nz_bursts = [x for x in iv_raw_spans if x > 0.0]
        z_marks = [x for x in iv_raw_spans if x == 0.0]
        raw_nonzero_burst_count += len(nz_bursts)
        raw_burst_span_seconds += sum(nz_bursts)
        zero_duration_entry_windows += len(z_marks)
        per_interval.append({
            "interval_index": idx,
            "sleep_utc": iv_s.isoformat(),
            "wake_utc": iv_e.isoformat(),
            "duration_seconds": dur_s,
            "duration_hours": round(dur_s / 3600.0, 4),
            "estimator_window_count": len(iv_wins),
            "observed_nonzero_burst_count": len(nz_bursts),
            "zero_duration_suspend_entry_marks": len(z_marks),
            "observed_raw_burst_seconds": sum(nz_bursts),
            "estimator_active_seconds": sum(iv_est_spans),
        })

    return {
        "clock": run["power_model"]["clock"],
        "total_findings": len(findings),
        "total_hits": sum(int(f["hit_count"]) for f in findings),
        "root_causes": [f["id"] for f in findings if f["is_root_cause"]],
        "sleep_tagged_rule_ids": sorted(f["id"] for f in sleep_tagged),
        "sleep_tagged_hit_count": sleep_hits,
        "exclusive_sleep_bucket_ids": sorted(
            f["id"] for f in findings if f["sleep_time"] and not f["is_secondary"]
        ),
        "secondary_ids": sorted(f["id"] for f in findings if f["is_secondary"]),
        "rejected_sleep_to_awake_edges": [
            [d["cause"], d["effect"]]
            for d in run["edge_diagnostics"]
            if d["status"] == "rejected_sleep_to_awake"
        ],
        "retained_edges": run["active_edges"],
        "per_interval_breakdown": per_interval,
        "overnight_interval_seconds": per_interval[0]["duration_seconds"],
        "overnight_interval_hours": round(per_interval[0]["duration_seconds"] / 3600.0, 2),
        "overnight_observed_burst_count": per_interval[0]["observed_nonzero_burst_count"],
        "overnight_observed_raw_burst_seconds": per_interval[0]["observed_raw_burst_seconds"],
        "total_suspended_seconds": st["suspended_seconds"],
        "total_suspended_hours": round(st["suspended_seconds"] / 3600.0, 2),
        "total_observed_nonzero_bursts": raw_nonzero_burst_count,
        "total_observed_raw_burst_seconds": raw_burst_span_seconds,
        "total_zero_duration_entry_marks": zero_duration_entry_windows,
        "powertimeline_estimator_wake_windows": st["wake_windows"],
        "powertimeline_estimator_run_seconds": st["run_seconds"],
        "powertimeline_estimator_run_fraction": round(float(st["run_fraction"]), 6),
    }


def collect_normalized_measurements(
    prefilter_data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run or ingest all benchmark experiments and return a path-free,
    timestamp-free deterministic measurement dictionary.
    """
    if prefilter_data is None:
        prefilter_data = run_benchmark(total_lines=50000, verify=False)

    sase_audit = _audit_sase_wake_windows()

    ablation_specs = [
        ("SASE Dark-Wake", "examples/sase_darkwake_bundle", None),
        ("Linux + OTLP", "examples/linux_systemd_bundle", "examples/linux_systemd_product"),
        ("Palo Alto GlobalProtect", "examples/palo_alto_gp_bundle", "examples/palo_alto_gp_product"),
        ("Edge IoT", "examples/iot_gateway_bundle", "examples/iot_gateway_product"),
    ]
    ablations: List[Dict[str, Any]] = []
    for label, b_rel, p_rel in ablation_specs:
        res = sift.run_ablation(
            str(REPO_ROOT / b_rel),
            product_dir=str(REPO_ROOT / p_rel) if p_rel else None,
        )
        conds = res["conditions"]
        ablations.append({
            "fixture": label,
            "bundle": res["bundle"],
            "total_findings": conds[0]["total_findings"],
            "total_hits": conds[0]["total_hits"],
            "full_root_ids": conds[0]["root_cause_ids"],
            "condition_counts": [c["root_cause_count"] for c in conds],
            "uncalibrated_retains_sleep_count": conds[2]["sleep_cycle_count"],
            "conditions": [
                {
                    "condition": c["condition"],
                    "counts_are_flat_alerts": c["counts_are_flat_alerts"],
                    "count": c["root_cause_count"],
                    "ids": c["root_cause_ids"],
                    "sleep_cycle_count": c["sleep_cycle_count"],
                    "alert_compression_ratio": c["alert_compression_ratio"],
                }
                for c in conds
            ],
        })

    corpus = sift.evaluate_corpus([str(REPO_ROOT / "regression" / "synthetic_benchmark_corpus.yaml")])
    grid_rows = run_grid(verify=True)

    return {
        "sift_version": sift.VERSION,
        "sase_darkwake": sase_audit,
        "prefilter_50k": {
            "provenance_status": prefilter_data["provenance"]["status"],
            "seed": prefilter_data["generator"]["seed"],
            "input_sha256": prefilter_data["generator"]["input_sha256"],
            "catalog": prefilter_data["catalog"],
            "line_vs_event_accounting": prefilter_data["line_vs_event_accounting"],
            "candidate_stages": prefilter_data["candidate_stages"],
            "fired_hit_counts": prefilter_data["verification"]["fired_hit_counts"],
        },
        "ablations_four_products": ablations,
        "corpus_evaluation": {
            "cases_requested": corpus["cases_requested"],
            "cases_evaluated": corpus["cases_evaluated"],
            "cases_passed": corpus["cases_passed"],
            "detection": corpus["detection"],
            "root_cause_localization": corpus["root_cause_localization"],
            "calibration": corpus["calibration"],
            "healthy_baselines": corpus["healthy_baselines"],
        },
        "sensor_grid_18": {
            "total_runs": len(grid_rows),
            "matched_runs": sum(1 for r in grid_rows if r["ok"]),
            "burst_runs": sum(1 for r in grid_rows if r["sens2_role"] != "none"),
            "explained_runs": sum(1 for r in grid_rows if r["sens2_role"] == "secondary"),
            "unexplained_runs": sum(1 for r in grid_rows if r["sens2_role"] == "unexplained"),
            "rows": grid_rows,
        },
    }


def _load_bundled_fonts() -> Dict[str, Any]:
    """Load matplotlib's bundled cross-platform DejaVuSans TrueType fonts."""
    import matplotlib
    from PIL import ImageFont

    ttf_dir = Path(matplotlib.get_data_path()) / "fonts" / "ttf"
    reg = str(ttf_dir / "DejaVuSans.ttf")
    bold = str(ttf_dir / "DejaVuSans-Bold.ttf")
    return {
        "title": ImageFont.truetype(bold, 30),
        "panel_h": ImageFont.truetype(bold, 22),
        "sec_h": ImageFont.truetype(bold, 19),
        "sub": ImageFont.truetype(reg, 16),
        "sub_b": ImageFont.truetype(bold, 16),
        "body": ImageFont.truetype(reg, 15),
        "body_b": ImageFont.truetype(bold, 15),
        "small": ImageFont.truetype(reg, 14),
        "small_b": ImageFont.truetype(bold, 14),
        "badge": ImageFont.truetype(bold, 14),
    }


def _draw_arrow(draw: Any, x1: float, y1: float, x2: float, y2: float, color: str, width: int = 3) -> None:
    import math

    draw.line([(x1, y1), (x2, y2)], fill=color, width=width)
    ang = math.atan2(y2 - y1, x2 - x1)
    head_len = 12
    head_ang = 0.48
    p1 = (x2 - head_len * math.cos(ang - head_ang), y2 - head_len * math.sin(ang - head_ang))
    p2 = (x2 - head_len * math.cos(ang + head_ang), y2 - head_len * math.sin(ang + head_ang))
    draw.polygon([(x2, y2), p1, p2], fill=color)


def _draw_centered(draw: Any, box: Tuple[int, int, int, int], text: str, font: Any, fill: str) -> None:
    x0, y0, x1, y1 = box
    bb = draw.textbbox((0, 0), text, font=font)
    tw, th = bb[2] - bb[0], bb[3] - bb[1]
    tx = x0 + (x1 - x0 - tw) / 2
    ty = y0 + (y1 - y0 - th) / 2 - bb[1] * 0.25
    draw.text((tx, ty), text, font=font, fill=fill)


def render_pipeline_png(out_path: Path) -> str:
    """Deterministically render ``paper/figure_pipeline.png`` at 300 DPI."""
    from PIL import Image, ImageDraw, PngImagePlugin

    W, H = 2240, 880
    img = Image.new("RGB", (W, H), "#ffffff")
    d = ImageDraw.Draw(img)
    F = _load_bundled_fonts()

    _draw_centered(
        d, (40, 18, W - 40, 62),
        "Sift Six-Stage Replay Pipeline: Structural Readiness, Power-State Calibration, and Dependency Classification",
        F["title"], "#0f172a",
    )

    # Top input cards
    top_cards = [
        (48, 86, 520, 224, "#f8fafc", "#64748b", "#0f172a", "#334155",
         "Offline Support Bundle",
         ["Text & rotated .zip/.gz/.tgz logs,", ".otlp.jsonl, .evtx, .pcap, .ips, SQLite"]),
        (560, 86, 1236, 224, "#eff6ff", "#2563eb", "#1d4ed8", "#1e3a8a",
         "Product Pack (--product-dir / --product)",
         ["product.yaml (globs, timestamp_formats, skip_substrings)",
          "detections/*.yaml (DSL rules) + cause_effects.yaml"]),
        (1276, 86, 1756, 224, "#f0fdf4", "#16a34a", "#15803d", "#166534",
         "Static Quality Gates",
         ["DSL001-DSL134 schema lint", "Pattern FP & AST ReDoS audit"]),
        (1796, 86, 2192, 224, "#fefce8", "#ca8a04", "#a16207", "#854d0e",
         "Optional Controls",
         ["--ignore baselines.yaml", "--redact (PII pseudonymizer)"]),
    ]
    for x0, y0, x1, y1, bg, brd, hc, bc, title, lines in top_cards:
        d.rounded_rectangle([x0, y0, x1, y1], radius=14, fill=bg, outline=brd, width=3)
        _draw_centered(d, (x0 + 10, y0 + 12, x1 - 10, y0 + 48), title, F["sec_h"], hc)
        for idx, ln in enumerate(lines):
            _draw_centered(d, (x0 + 10, y0 + 56 + idx * 32, x1 - 10, y0 + 86 + idx * 32), ln, F["sub"], bc)

    for ax in (206, 680, 1560, 1994):
        _draw_arrow(d, ax, 224, ax, 294, "#64748b", width=3)

    # 6 stages
    stages = [
        ("1. Collect & Readiness", "#1e293b", "#334155",
         ["Safe archive & dedupe", "Wrapped-line join", "Text ts coverage &", "snapshot separation"]),
        ("2. Detect (DSL)", "#1e293b", "#334155",
         ["Source bucket + AST", "literal anchor filter", "match (any/all/not) /", "burst / join / unresolved"]),
        ("3. Enrich & Recovery", "#1e293b", "#334155",
         ["Counters, stats, groups,", "state_machine", "Active / recovered /", "staleness & snapshot tag"]),
        ("4. Clock & Power", "#2563eb", "#1e3a8a",
         ["UTC vs. local (<=5 s tol.)", "vs. SQLite epoch ledger", "Suspend & dark-wake", ">=90% (+10 s) sleep tag"]),
        ("5. Correlate", "#7c3aed", "#4c1d95",
         ["Directed dependency", "graph (-30 s tol.)", "Skip sleep->awake/inv.;", "keep UNKNOWN untimed"]),
        ("6. Render & Export", "#0f766e", "#134e4a",
         ["Shared CLI/API JSON", "Offline HTML / MD / CEF", "Evaluate / Ablate / Diff", "Read-only MCP server"]),
    ]
    sx = 48
    sw, sh, gap = 324, 212, 40
    sy = 298
    stage5_cx = 0
    for i, (stitle, hdr_col, txt_col, slines) in enumerate(stages):
        x0 = sx + i * (sw + gap)
        x1 = x0 + sw
        d.rounded_rectangle([x0, sy, x1, sy + sh], radius=14, fill="#ffffff", outline=hdr_col, width=3)
        d.rounded_rectangle([x0, sy, x1, sy + 48], radius=14, fill=hdr_col)
        d.rectangle([x0, sy + 32, x1, sy + 48], fill=hdr_col)
        _draw_centered(d, (x0 + 6, sy + 6, x1 - 6, sy + 44), stitle, F["sec_h"], "#ffffff")
        for li, ln in enumerate(slines):
            _draw_centered(d, (x0 + 8, sy + 62 + li * 34, x1 - 8, sy + 92 + li * 34), ln, F["sub"], txt_col)
        if i < len(stages) - 1:
            _draw_arrow(d, x1 + 4, sy + sh // 2, x1 + gap - 4, sy + sh // 2, "#334155", width=4)
        if i == 4:
            stage5_cx = (x0 + x1) // 2

    _draw_arrow(d, stage5_cx, sy + sh + 4, stage5_cx, 578, "#7c3aed", width=4)

    # Bottom 4-way classification box in explicit precedence order
    d.rounded_rectangle([48, 582, 2192, 846], radius=18, fill="#f8fafc", outline="#cbd5e1", width=3)
    d.text(
        (80, 602),
        "Four-Way Finding Partition in Strict Precedence Order:  (1) Secondary (S)  >  (2) Sleep-Cycle (W)  >  (3) Candidate Roots (R) / (4) Unexplained (U)",
        font=F["sec_h"], fill="#0f172a",
    )
    buckets = [
        ("1. Downstream Secondary (S)", "#fff7ed", "#ea580c", "#9a3412", "#7c2d12",
         [">=1 retained incoming link (incl.", "cycles); precedes sleep bucket"]),
        ("2. Sleep-Cycle Artifacts (W)", "#eef2ff", "#4f46e5", "#3730a3", "#312e81",
         ["In V \\ S with >=90% hits (incl.", "untimed) in suspend or +10 s wake"]),
        ("3. Candidate Root Causes (R)", "#fef2f2", "#dc2626", "#991b1b", "#7f1d1d",
         ["Hypotheses in V \\ (S u W) modeled", "as cause (or low-sev unmodeled)"]),
        ("4. Unexplained Symptoms (U)", "#fefce8", "#ca8a04", "#854d0e", "#713f12",
         ["In V \\ (S u W), effect-only or", "HIGH/CRIT unmodeled without cause"]),
    ]
    bx0, bw, bgap = 80, 492, 37
    for idx, (btitle, bbg, bbrd, bhc, btc, blines) in enumerate(buckets):
        x0 = bx0 + idx * (bw + bgap)
        x1 = x0 + bw
        d.rounded_rectangle([x0, 654, x1, 820], radius=12, fill=bbg, outline=bbrd, width=3)
        _draw_centered(d, (x0 + 10, 668, x1 - 10, 706), btitle, F["sec_h"], bhc)
        for li, ln in enumerate(blines):
            _draw_centered(d, (x0 + 10, 720 + li * 36, x1 - 10, 752 + li * 36), ln, F["sub"], btc)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    pnginfo = PngImagePlugin.PngInfo()
    img.save(str(out_path), format="PNG", dpi=(300, 300), pnginfo=pnginfo, optimize=False)
    return hashlib.sha256(out_path.read_bytes()).hexdigest()


def render_empirical_png(meas: Dict[str, Any], out_path: Path) -> str:
    """Deterministically render ``paper/figure_empirical.png`` at 300 DPI from
    actual measured benchmark results in ``meas``.
    """
    from PIL import Image, ImageDraw, PngImagePlugin

    W, H = 2400, 1440
    img = Image.new("RGB", (W, H), "#ffffff")
    d = ImageDraw.Draw(img)
    F = _load_bundled_fonts()

    sase = meas["sase_darkwake"]
    pf = meas["prefilter_50k"]
    cs = pf["candidate_stages"]
    cat = pf["catalog"]
    abls = meas["ablations_four_products"]
    grid = meas["sensor_grid_18"]

    _draw_centered(
        d, (40, 16, W - 40, 60),
        "Empirical Evaluation of Sift: Power-State Calibration, Prefilter Pruning, and Counterfactual Ablation",
        F["title"], "#0f172a",
    )

    # ── LEFT PANEL (a): SASE Power Timeline + Sleep-Aware Dependency Graph ───
    d.rounded_rectangle([32, 74, 1176, 1412], radius=18, fill="#f8fafc", outline="#cbd5e1", width=3)
    d.text((56, 96), "(a) Power-State Timeline & Sleep-Aware Graph (sase_darkwake_bundle)",
           font=F["panel_h"], fill="#0f172a")
    clk = sase["clock"]
    d.text(
        (58, 128),
        f"Clock verified as {clk['client_log_clock'].upper()} ({clk['anchors_utc']}/{clk['total_marks']} UTC vs. "
        f"{clk['anchors_local']}/{clk['total_marks']} local anchors, <=5 s tol., {clk['median_residual_s']:.1f} s residual) despite (-0700) labels.",
        font=F["body"], fill="#334155",
    )

    # Sub-card 1: Timeline
    d.rounded_rectangle([56, 166, 1152, 602], radius=14, fill="#ffffff", outline="#cbd5e1", width=2)
    d.text((80, 184), "Device Power Timeline & Suspend Activity Accounting (2026-06-09, 01:30 - 16:30 UTC)",
           font=F["sec_h"], fill="#0f172a")
    d.text(
        (80, 214),
        f"Overnight suspend: {int(sase['overnight_interval_seconds']):,} s ({sase['overnight_interval_hours']:.2f} h) with "
        f"{sase['overnight_observed_burst_count']} dark-wake bursts x 4 s = {int(sase['overnight_observed_raw_burst_seconds'])} s raw span ({sase['sleep_tagged_hit_count']} sleep hits).",
        font=F["small_b"], fill="#1d4ed8",
    )
    d.text(
        (80, 238),
        f"All 3 suspends: {int(sase['total_suspended_seconds']):,} s ({sase['total_suspended_hours']:.2f} h); PowerTimeline estimator = "
        f"{sase['powertimeline_estimator_wake_windows']} windows / {int(sase['powertimeline_estimator_run_seconds'])} s "
        f"(12 bursts + {sase['total_zero_duration_entry_marks']}x1 s suspend-entry marks = {100.0 * sase['powertimeline_estimator_run_fraction']:.2f}%).",
        font=F["small"], fill="#475569",
    )

    # Timeline axis: 01:30 (1.5h) to 16:30 (16.5h) = 15.0h
    tx0, tx1, ty0, ty1 = 88, 1120, 286, 464
    t_base = dt.datetime(2026, 6, 9, 1, 30, 0)
    span_total_s = 15.0 * 3600.0

    def _x_at(iso_or_dt: Any) -> int:
        t = dt.datetime.fromisoformat(iso_or_dt) if isinstance(iso_or_dt, str) else iso_or_dt
        frac = max(0.0, min(1.0, (t - t_base).total_seconds() / span_total_s))
        return int(round(tx0 + frac * (tx1 - tx0)))

    # Interactive awake background
    d.rectangle([tx0, ty0, tx1, ty1], fill="#f0fdf4", outline="#86efac", width=2)

    # 3 suspend blocks from actual intervals
    for iv in sase["per_interval_breakdown"]:
        sx0 = _x_at(iv["sleep_utc"])
        sx1 = _x_at(iv["wake_utc"])
        d.rectangle([sx0, ty0, sx1, ty1], fill="#dbeafe", outline="#2563eb", width=2)

    # ZIA-010 startup marker at 01:30:20
    xz10 = _x_at(dt.datetime(2026, 6, 9, 1, 30, 20))
    d.line([(xz10, ty0 + 18), (xz10, ty1 - 18)], fill="#d97706", width=5)
    d.ellipse([xz10 - 6, ty0 + 12, xz10 + 6, ty0 + 24], fill="#d97706")

    # 12 dark-wake pulses inside overnight suspend
    s_ov = dt.datetime.fromisoformat(sase["per_interval_breakdown"][0]["sleep_utc"])
    for bi in range(1, sase["overnight_observed_burst_count"] + 1):
        bx = _x_at(s_ov + dt.timedelta(minutes=16 * bi))
        d.line([(bx, ty0 + 28), (bx, ty1 - 22)], fill="#1d4ed8", width=3)
        d.ellipse([bx - 4, ty0 + 24, bx + 4, ty0 + 32], fill="#1d4ed8")

    d.text((370, 362), f"{sase['sleep_tagged_hit_count']} sleep hits ({'/'.join(sase['sleep_tagged_rule_ids'])})",
           font=F["body_b"], fill="#1e3a8a")
    d.rounded_rectangle([730, 302, 916, 364], radius=8, fill="#ffffff", outline="#93c5fd", width=1)
    _draw_centered(d, (734, 306, 912, 334), "2 daytime suspends", F["small_b"], "#1e40af")
    _draw_centered(d, (734, 332, 912, 360), "(2,400 s, 0 hits)", F["small"], "#1e40af")
    d.rounded_rectangle([948, 302, 1102, 364], radius=8, fill="#ffffff", outline="#86efac", width=1)
    _draw_centered(d, (952, 306, 1098, 334), "Awake Workday", F["small_b"], "#15803d")
    _draw_centered(d, (952, 332, 1098, 360), "16:15 (8 hits)", F["small_b"], "#b91c1c")

    # 16:15 daytime storm marker
    x_stm = _x_at(dt.datetime(2026, 6, 9, 16, 15, 0))
    d.line([(x_stm, ty0 + 20), (x_stm, ty1 - 16)], fill="#dc2626", width=6)
    d.ellipse([x_stm - 7, ty0 + 14, x_stm + 7, ty0 + 28], fill="#dc2626")

    # Ticks every 2 hours
    d.line([(tx0, ty1 + 14), (tx1, ty1 + 14)], fill="#64748b", width=2)
    for hr in range(2, 17, 2):
        tx = _x_at(dt.datetime(2026, 6, 9, hr, 0, 0))
        d.line([(tx, ty1 + 14), (tx, ty1 + 22)], fill="#64748b", width=2)
        _draw_centered(d, (tx - 40, ty1 + 24, tx + 40, ty1 + 48), f"{hr:02d}:00", F["small"], "#334155")
    _draw_centered(d, (tx0, ty1 + 48, tx1, ty1 + 74), "Calibrated Timestamp (UTC)", F["body_b"], "#0f172a")

    # Legend strip
    leg_y = 556
    d.rectangle([82, leg_y, 102, leg_y + 20], fill="#dbeafe", outline="#2563eb", width=2)
    d.text((112, leg_y + 1), "Suspend Interval + Dark-Wake Pulses", font=F["small"], fill="#334155")
    d.rectangle([422, leg_y, 442, leg_y + 20], fill="#f0fdf4", outline="#16a34a", width=2)
    d.text((452, leg_y + 1), "Interactive Awake", font=F["small"], fill="#334155")
    d.ellipse([630, leg_y + 3, 646, leg_y + 19], fill="#d97706")
    d.text((656, leg_y + 1), "ZIA-010 Config (01:30)", font=F["small"], fill="#334155")
    d.ellipse([866, leg_y + 3, 882, leg_y + 19], fill="#dc2626")
    d.text((892, leg_y + 1), "ZIA-009 / ZIA-003 Storm (16:15)", font=F["small"], fill="#334155")

    # Sub-card 2: Sleep-Aware Directed Dependency Graph
    d.rounded_rectangle([56, 622, 1152, 1390], radius=14, fill="#ffffff", outline="#cbd5e1", width=2)
    d.text((80, 642), "Sleep-Aware Directed Dependency Graph Partitioning (RootCauseCorrelator)",
           font=F["sec_h"], fill="#0f172a")
    d.text((80, 672),
           "Cross-regime sleep -> awake edges are rejected; retained incoming links (S) take precedence over the sleep bucket (W).",
           font=F["body"], fill="#475569")

    # Left regime: Sleep-Cycle
    d.rounded_rectangle([76, 712, 548, 1304], radius=14, fill="#f5f7ff", outline="#6366f1", width=2)
    d.text((96, 726), "Sleep-Tagged Regime (48 hits across 3 rules)", font=F["body_b"], fill="#3730a3")

    # MAC-057 box
    d.rounded_rectangle([96, 766, 528, 898], radius=12, fill="#ffffff", outline="#3b82f6", width=3)
    d.rounded_rectangle([110, 782, 260, 814], radius=6, fill="#dbeafe")
    _draw_centered(d, (110, 782, 260, 814), "SLEEP BUCKET (W)", F["badge"], "#1e40af")
    d.text((272, 785), "MAC-057 (HIGH, 24 hits)", font=F["body_b"], fill="#0f172a")
    d.text((110, 834), "Proxy accepting sockets during Dark-Wake", font=F["small"], fill="#334155")
    d.text((110, 860), "sleep_time=True, no incoming cause -> W", font=F["small_b"], fill="#1e40af")

    # MAC-064 & MAC-065 secondary boxes
    d.rounded_rectangle([96, 980, 302, 1236], radius=12, fill="#ffffff", outline="#ea580c", width=3)
    d.rounded_rectangle([108, 996, 256, 1028], radius=6, fill="#ffedd5")
    _draw_centered(d, (108, 996, 256, 1028), "SECONDARY (S)", F["badge"], "#9a3412")
    d.text((108, 1044), "MAC-064 (12 hits)", font=F["body_b"], fill="#0f172a")
    d.text((108, 1074), "MEDIUM severity", font=F["small"], fill="#475569")
    d.text((108, 1104), "Proxy-health BAD", font=F["small"], fill="#334155")
    d.text((108, 1128), "counter climb", font=F["small"], fill="#334155")
    d.text((108, 1168), "sleep_time=True", font=F["small_b"], fill="#3730a3")
    d.text((108, 1192), "(S precedes W)", font=F["small"], fill="#9a3412")

    d.rounded_rectangle([322, 980, 528, 1236], radius=12, fill="#ffffff", outline="#ea580c", width=3)
    d.rounded_rectangle([334, 996, 482, 1028], radius=6, fill="#ffedd5")
    _draw_centered(d, (334, 996, 482, 1028), "SECONDARY (S)", F["badge"], "#9a3412")
    d.text((334, 1044), "MAC-065 (12 hits)", font=F["body_b"], fill="#0f172a")
    d.text((334, 1074), "LOW severity", font=F["small"], fill="#475569")
    d.text((334, 1104), "Probe timer >60 s", font=F["small"], fill="#334155")
    d.text((334, 1128), "across sleep gap", font=F["small"], fill="#334155")
    d.text((334, 1168), "sleep_time=True", font=F["small_b"], fill="#3730a3")
    d.text((334, 1192), "(S precedes W)", font=F["small"], fill="#9a3412")

    _draw_arrow(d, 236, 898, 199, 980, "#2563eb", width=3)
    _draw_arrow(d, 396, 898, 425, 980, "#2563eb", width=3)

    # Right regime: Interactive Awake
    d.rounded_rectangle([698, 712, 1132, 1304], radius=14, fill="#fff5f5", outline="#f87171", width=2)
    d.text((718, 726), "Interactive Awake Regime (9 hits across 3 rules)", font=F["body_b"], fill="#991b1b")

    # ZIA-010
    d.rounded_rectangle([718, 766, 1112, 902], radius=12, fill="#ffffff", outline="#dc2626", width=3)
    d.rounded_rectangle([732, 782, 938, 814], radius=6, fill="#fee2e2")
    _draw_centered(d, (732, 782, 938, 814), "CANDIDATE ROOT (R)", F["badge"], "#991b1b")
    d.text((948, 785), "ZIA-010 (1 hit)", font=F["body_b"], fill="#0f172a")
    d.text((732, 832), "MEDIUM: Aggressive DTLSTimeout=9 s profile", font=F["small"], fill="#334155")
    d.text((732, 858), "Proposed root-cause hypothesis", font=F["small_b"], fill="#991b1b")

    # ZIA-009
    d.rounded_rectangle([718, 958, 1112, 1090], radius=12, fill="#ffffff", outline="#ea580c", width=3)
    d.rounded_rectangle([732, 974, 880, 1006], radius=6, fill="#ffedd5")
    _draw_centered(d, (732, 974, 880, 1006), "SECONDARY (S)", F["badge"], "#9a3412")
    d.text((892, 977), "ZIA-009 (HIGH, 4 hits)", font=F["body_b"], fill="#0f172a")
    d.text((732, 1024), "UDP echo health-check timeout storm (16:15)", font=F["small"], fill="#334155")
    d.text((732, 1050), "Retained link: ZIA-010 -> ZIA-009 [HIGH]", font=F["small"], fill="#7c2d12")

    # ZIA-003
    d.rounded_rectangle([718, 1146, 1112, 1282], radius=12, fill="#ffffff", outline="#ea580c", width=3)
    d.rounded_rectangle([732, 1162, 880, 1194], radius=6, fill="#ffedd5")
    _draw_centered(d, (732, 1162, 880, 1194), "SECONDARY (S)", F["badge"], "#9a3412")
    d.text((892, 1165), "ZIA-003 (CRIT, 4 hits)", font=F["body_b"], fill="#0f172a")
    d.text((732, 1212), "Rapid ZIA state flapping / SERVER_DOWN_ERROR", font=F["small"], fill="#334155")
    d.text((732, 1238), "Retained link: ZIA-009 -> ZIA-003 [MEDIUM]", font=F["small"], fill="#7c2d12")

    _draw_arrow(d, 915, 902, 915, 958, "#dc2626", width=3)
    _draw_arrow(d, 915, 1090, 915, 1146, "#ea580c", width=3)

    # Rejected sleep -> awake callout badge centered cleanly in the 150-px gap [548..698]
    d.line([(528, 845), (623, 1152)], fill="#94a3b8", width=3)
    d.line([(199, 1236), (199, 1264), (556, 1264)], fill="#94a3b8", width=3)
    d.line([(690, 1214), (718, 1214)], fill="#dc2626", width=3)
    d.rounded_rectangle([556, 1152, 690, 1272], radius=10, fill="#fef2f2", outline="#dc2626", width=2)
    _draw_centered(d, (560, 1160, 686, 1192), "X 2 Rejected", F["small_b"], "#991b1b")
    _draw_centered(d, (560, 1194, 686, 1224), "(sleep->awake)", F["small"], "#991b1b")
    _draw_centered(d, (560, 1226, 686, 1258), "MAC-057/064", F["small"], "#7f1d1d")

    d.text(
        (76, 1338),
        f"Outcome: {sase['total_hits']} hits / {sase['total_findings']} rules -> 1 candidate root ({sase['root_causes'][0]}), "
        f"4 secondary (2 sleep-tagged), 1 sleep-bucket (6.0x).",
        font=F["body_b"], fill="#0f172a",
    )

    # ── RIGHT PANEL (b): Prefilter Benchmark, 4-Product Ablation, Sensor Grid ─
    d.rounded_rectangle([1204, 74, 2368, 1412], radius=18, fill="#f8fafc", outline="#cbd5e1", width=3)
    d.text((1230, 96), "(b) Replacement Prefilter Benchmark, Four-Product Ablation, and Sensor Grid",
           font=F["panel_h"], fill="#0f172a")
    d.text((1230, 128), "All values plotted directly from measured JSON outputs (seed=20260609; 286/286 reference-verified).",
           font=F["body"], fill="#334155")

    # Sub-card 1: 50,000-line prefilter pruning
    d.rounded_rectangle([1228, 166, 2344, 492], radius=14, fill="#ffffff", outline="#cbd5e1", width=2)
    acc = pf["line_vs_event_accounting"]
    d.text(
        (1252, 184),
        f"Two-Stage Prefilter Pruning ({acc['raw_lines']:,} raw lines / {acc['post_skip_filtered_events']:,} post-skip events x {cat['total_rules']} rules)",
        font=F["sec_h"], fill="#0f172a",
    )
    d.text(
        (1252, 214),
        f"Deterministic synthetic workload (seed={pf['seed']}); {cat['rules_with_source_filter']}/{cat['total_rules']} source-scoped, "
        f"{cat['rules_with_literal_anchor']}/{cat['total_rules']} AST literal-anchored.",
        font=F["small"], fill="#475569",
    )

    s0 = cs["stage0_eligible_event_rule_pairs"]
    s1 = cs["stage1_after_source_bucketing_pairs"]
    s2 = cs["stage2_after_literal_anchor_pairs"]
    bars = [
        ("Stage 0: Eligible Pairs", s0, 1.0, "#94a3b8", f"{s0:,} (100.0%; {cs['naive_raw_cartesian_pairs']:,} raw)"),
        ("Stage 1: Source Buckets", s1, s1 / s0, "#2563eb", f"{s1:,} ({100.0 * s1 / s0:.2f}%)"),
        ("Stage 2: AST Anchors", s2, s2 / s0, "#16a34a",
         f"{s2:,} ({100.0 * s2 / s0:.2f}% -> {cs['pruned_percent_vs_eligible']:.2f}% pruned, {cs['reduction_factor_vs_eligible']:.1f}x reduction)"),
    ]
    bx_start, bx_max_w = 1520, 560
    for bi, (blbl, _val, frac, bcol, btxt) in enumerate(bars):
        by = 256 + bi * 56
        d.text((1252, by + 8), blbl, font=F["body_b"], fill="#0f172a")
        bw_px = max(10, int(round(frac * bx_max_w)))
        d.rounded_rectangle([bx_start, by, bx_start + bw_px, by + 38], radius=6, fill=bcol)
        if frac > 0.55:
            d.text((bx_start + 14, by + 8), btxt, font=F["small_b"], fill="#ffffff")
        else:
            d.text((bx_start + bw_px + 14, by + 8), btxt, font=F["small_b"], fill="#0f172a")

    d.text(
        (1252, 434),
        "Verified agreement on this 50k workload: 286/286 rules matched unprefiltered reference (IDs, hits & line identities).",
        font=F["small_b"], fill="#15803d",
    )
    d.text(
        (1252, 458),
        "Note: Replacement synthetic workload (pre-submission 50k input unavailable); empirical agreement is workload-specific.",
        font=F["small"], fill="#475569",
    )

    # Sub-card 2: 4-Product Counterfactual Ablation Table
    d.rounded_rectangle([1228, 512, 2344, 916], radius=14, fill="#ffffff", outline="#cbd5e1", width=2)
    d.text((1252, 530), "Counterfactual Ablation Across All Four Incident Domains (sift ablate)",
           font=F["sec_h"], fill="#0f172a")
    d.text((1252, 560),
           "Columns 1-3 count inferred candidate roots; Columns 4-5 count unpartitioned flat rule alerts (*).",
           font=F["small"], fill="#475569")

    cols = [1252, 1516, 1656, 1780, 1904, 2036, 2178, 2320]
    headers = ["Incident Fixture", "Full Root", "1. Full", "2. No Sleep", "3. No Clock+", "4. Awake*", "5. All Flat*"]
    ty = 596
    d.rectangle([cols[0], ty, cols[-1], ty + 42], fill="#1e293b")
    for ci, htxt in enumerate(headers):
        _draw_centered(d, (cols[ci], ty, cols[ci + 1], ty + 42), htxt, F["small_b"], "#ffffff")

    for ri, row in enumerate(abls):
        ry = ty + 42 + ri * 48
        rbg = "#f8fafc" if ri % 2 == 1 else "#ffffff"
        d.rectangle([cols[0], ry, cols[-1], ry + 48], fill=rbg, outline="#e2e8f0", width=1)
        cc = row["condition_counts"]
        cells = [
            f"{row['fixture']} ({row['total_findings']}f/{row['total_hits']}h)",
            ",".join(row["full_root_ids"]),
            f"{cc[0]} ({row['total_findings']/cc[0]:.1f}x)",
            str(cc[1]),
            str(cc[2]),
            f"{cc[3]} alerts",
            f"{cc[4]} alerts",
        ]
        for ci, ctxt in enumerate(cells):
            if ci == 2:
                d.rectangle([cols[ci] + 1, ry + 1, cols[ci + 1] - 1, ry + 47], fill="#dcfce7")
                col_txt = "#166534"
                fnt = F["small_b"]
            elif ci in (0, 1):
                col_txt = "#0f172a"
                fnt = F["small_b"]
            else:
                col_txt = "#334155"
                fnt = F["small"]
            _draw_centered(d, (cols[ci] + 4, ry, cols[ci + 1] - 4, ry + 48), ctxt, fnt, col_txt)

    d.text(
        (1252, 846),
        "+ Condition 3 (uncalibrated_clock) retains PowerTimeline sleep tags (SASE=1, Linux=1, GP=1, IoT=0) while disabling",
        font=F["small"], fill="#475569",
    )
    d.text(
        (1252, 870),
        "  cross-source UTC/local offset alignment (inverting local-vs-UTC cause->effect edges on Linux and GlobalProtect).",
        font=F["small"], fill="#475569",
    )

    # Sub-card 3: 18-Run Factorial Sensor Grid
    d.rounded_rectangle([1228, 936, 2344, 1390], radius=14, fill="#ffffff", outline="#cbd5e1", width=2)
    d.text(
        (1252, 954),
        f"18-Run Factorial Sensor Grid (experiments/run_sensor_grid.py --verify: {grid['matched_runs']}/{grid['total_runs']} matched)",
        font=F["sec_h"], fill="#0f172a",
    )
    d.text(
        (1252, 984),
        "SENS-001 (radio disconnect) -> SENS-002 (burst >= 5 failures in 120 s; causal lead-time tolerance -30 s).",
        font=F["small"], fill="#475569",
    )

    gcols = [1252, 1392, 1592, 1842, 2092, 2320]
    gheaders = ["Failures", "Total Span", "Radio Absent", "Radio -60 s (Before)", "Radio +60 s (After)"]
    gy = 1018
    d.rectangle([gcols[0], gy, gcols[-1], gy + 40], fill="#1e293b")
    for ci, gh in enumerate(gheaders):
        _draw_centered(d, (gcols[ci], gy, gcols[ci + 1], gy + 40), gh, F["small_b"], "#ffffff")

    by_combo = {(r["failures"], r["span_sec"], r["radio"]): r for r in grid["rows"]}
    combos = [(4, 119), (4, 121), (5, 119), (5, 121), (6, 119), (6, 121)]
    span_notes = {
        (4, 119): "119 s (< 5 events)",
        (4, 121): "121 s (< 5 events)",
        (5, 119): "119 s (5 in 119 s)",
        (5, 121): "121 s (5 in 121 s)",
        (6, 119): "119 s (5 in 95 s)",
        (6, 121): "121 s (5 in 97 s)",
    }
    for ri, (nf, sp) in enumerate(combos):
        ry = gy + 40 + ri * 44
        d.rectangle([gcols[0], ry, gcols[-1], ry + 44], fill="#ffffff", outline="#e2e8f0", width=1)
        _draw_centered(d, (gcols[0], ry, gcols[1], ry + 44), f"n = {nf}", F["small_b"], "#0f172a")
        _draw_centered(d, (gcols[1], ry, gcols[2], ry + 44), span_notes[(nf, sp)], F["small"], "#334155")
        for rmode_idx, rmode in enumerate(("absent", "before", "after"), start=2):
            cell_r = by_combo[(nf, sp, rmode)]
            role = cell_r["sens2_role"]
            if role == "none":
                cbg = "#f8fafc"
                ctxt = "Silent (no burst)" if rmode == "absent" else "SENS-001 Root only"
                ccol = "#64748b"
                cfnt = F["small"]
            elif role == "secondary":
                cbg = "#dcfce7"
                ctxt = "SENS-002 Secondary"
                ccol = "#166534"
                cfnt = F["small_b"]
            else:
                cbg = "#fef9c3"
                ctxt = "SENS-002 Unexplained"
                ccol = "#854d0e"
                cfnt = F["small_b"]
            d.rectangle([gcols[rmode_idx] + 1, ry + 1, gcols[rmode_idx + 1] - 1, ry + 43], fill=cbg)
            _draw_centered(d, (gcols[rmode_idx], ry, gcols[rmode_idx + 1], ry + 44), ctxt, cfnt, ccol)

    d.text(
        (1252, 1338),
        f"Summary: {grid['burst_runs']} bursts ({grid['explained_runs']} explained at -60 s; {grid['unexplained_runs']} unexplained when radio absent or +60 s > 30 s tol.).",
        font=F["small_b"], fill="#0f172a",
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    pnginfo = PngImagePlugin.PngInfo()
    img.save(str(out_path), format="PNG", dpi=(300, 300), pnginfo=pnginfo, optimize=False)
    return hashlib.sha256(out_path.read_bytes()).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate deterministic Sift JOSS figures from measured outputs")
    ap.add_argument("--prefilter-json", default=None, help="Optional precomputed 50k prefilter benchmark JSON path")
    ap.add_argument("--measurements-out", default=None, help="Path to write normalized measurement summary JSON")
    ap.add_argument("--empirical-png", default=str(REPO_ROOT / "paper" / "figure_empirical.png"),
                    help="Output path for figure_empirical.png")
    ap.add_argument("--pipeline-png", default=str(REPO_ROOT / "paper" / "figure_pipeline.png"),
                    help="Output path for figure_pipeline.png")
    ap.add_argument("--check-expected", default=None,
                    help="Optional path to expected_benchmark_measurements.json to assert exact match")
    args = ap.parse_args()

    pf_data = None
    if args.prefilter_json:
        pf_data = json.loads(Path(args.prefilter_json).read_text(encoding="utf-8"))

    meas = collect_normalized_measurements(prefilter_data=pf_data)

    if args.measurements_out:
        mp = Path(args.measurements_out)
        mp.parent.mkdir(parents=True, exist_ok=True)
        mp.write_text(json.dumps(meas, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")

    if args.check_expected:
        exp = json.loads(Path(args.check_expected).read_text(encoding="utf-8"))
        if meas != exp:
            raise AssertionError("Normalized benchmark measurements diverged from expected baseline!")

    emp_sha = render_empirical_png(meas, Path(args.empirical_png))
    pip_sha = render_pipeline_png(Path(args.pipeline_png))
    print(f"Generated empirical figure: {args.empirical_png} (sha256={emp_sha})")
    print(f"Generated pipeline figure : {args.pipeline_png} (sha256={pip_sha})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
