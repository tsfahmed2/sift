"""
Counterfactual ablation and parameter-sweep engine for Sift.

Quantifies how each architectural stage of Sift — shared-event clock calibration,
power-state / dark-wake sleep isolation, and directed causal dependency
partitioning — alters root-cause attribution and alert compression on an offline
telemetry bundle, and sweeps temporal sensitivity parameters (inversion
tolerance ``tau_c`` and DSL ``burst.window``).
"""
from __future__ import annotations

import copy
import os
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import power_model as _pm
from .analysis import IssueDetector, RootCauseCorrelator
from .collectors import LogCollector
from .utils import _setup_logging


def _clone_findings_fresh(findings: Sequence[Any], *, keep_sleep: bool) -> List[Any]:
    """Shallow-copy Finding objects and reset correlator-mutated role flags."""
    cloned: List[Any] = []
    for orig in findings:
        f = copy.copy(orig)
        f.is_root_cause = False
        f.is_secondary = False
        f.unexplained = False
        f.caused_findings = []
        if not keep_sleep:
            f.sleep_time = False
        cloned.append(f)
    return cloned


def _summarize_condition(
    condition_id: str,
    label: str,
    findings: List[Any],
    root_causes: List[Any],
    secondary_ids: Iterable[str],
    unexplained: List[Any],
    sleep_findings: List[Any],
    active_edges: Sequence[Tuple[str, str]],
    edge_diagnostics: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    sec_set = set(secondary_ids)
    total_f = len(findings)
    total_hits = sum(int(getattr(f, "hit_count", 0) or 0) for f in findings)
    root_ids = sorted(f.id for f in root_causes)
    high_crit_roots = sorted(
        f.id for f in root_causes
        if str(getattr(f, "severity", "")).upper() in ("CRITICAL", "HIGH")
    )
    rej_sleep = sum(1 for d in edge_diagnostics if d.get("status") == "rejected_sleep_to_awake")
    rej_inv = sum(1 for d in edge_diagnostics if d.get("status") == "rejected_inverted")
    n_roots = len(root_ids)
    alert_comp = round(total_f / n_roots, 4) if n_roots > 0 else None
    hit_comp = round(total_hits / n_roots, 4) if n_roots > 0 else None
    return {
        "condition": condition_id,
        "label": label,
        "counts_are_flat_alerts": condition_id in ("flat_no_causal_dag", "naive_stateless_alerts"),
        "total_findings": total_f,
        "total_hits": total_hits,
        "root_cause_count": n_roots,
        "root_cause_ids": root_ids,
        "high_crit_root_count": len(high_crit_roots),
        "high_crit_root_ids": high_crit_roots,
        "secondary_count": len(sec_set),
        "unexplained_count": len(unexplained),
        "sleep_cycle_count": len(sleep_findings),
        "active_edges_count": len(active_edges),
        "rejected_sleep_edges": rej_sleep,
        "rejected_inverted_edges": rej_inv,
        "alert_compression_ratio": alert_comp,
        "hit_compression_ratio": hit_comp,
    }


def run_ablation(
    bundle_path: str,
    *,
    product_dir: Optional[str] = None,
    hours: float = 24.0,
    tolerances: Sequence[float] = (0.0, 15.0, 30.0, 60.0),
    burst_windows: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Replay ``bundle_path`` across 5 counterfactual pipeline conditions plus
    optional causal-tolerance and burst-window parameter sweeps."""
    from . import scoped_product_context

    with scoped_product_context(product_dir=product_dir):
        return _run_ablation_inner(
            bundle_path,
            hours=hours,
            tolerances=tolerances,
            burst_windows=burst_windows,
        )


def _run_ablation_inner(
    bundle_path: str,
    *,
    hours: float,
    tolerances: Sequence[float],
    burst_windows: Optional[Sequence[str]],
) -> Dict[str, Any]:
    _setup_logging(silent=True, log_output=None, debug_log=None)
    collector = LogCollector(
        log_dir=os.path.abspath(os.path.expanduser(bundle_path)),
        hours=hours,
        skip_mtime_filter=True,
    )
    try:
        if not collector.find_log_dir():
            raise FileNotFoundError(
                "; ".join(collector.errors) or f"Bundle path not found: {bundle_path}"
            )
        collector.collect_file_logs()
        collector.filter_lines_by_timestamp()
        all_lines = collector.all_lines()

        detector = IssueDetector(all_lines)
        base_findings = detector.detect()
        power = _pm.build(all_lines, collector.log_files)
        if power:
            _pm.annotate_findings(base_findings, power["timeline"])
        clock_info = power["clock"] if power else None

        conditions: List[Dict[str, Any]] = []

        # 1. Full Sift pipeline
        f_full = _clone_findings_fresh(base_findings, keep_sleep=True)
        c_full = RootCauseCorrelator(f_full, clock_info=clock_info, tolerance_seconds=30.0, respect_sleep_isolation=True)
        rc_full, sec_full = c_full.correlate()
        conditions.append(_summarize_condition(
            "full_sift", "Full Sift (Calibrated Clock + Sleep Isolation + Dependency Graph)",
            f_full, rc_full, sec_full, c_full.unexplained, c_full.sleep_time,
            c_full.active_edges, c_full.edge_diagnostics,
        ))

        # 2. No power-state / dark-wake sleep isolation
        f_nopwr = _clone_findings_fresh(base_findings, keep_sleep=False)
        c_nopwr = RootCauseCorrelator(f_nopwr, clock_info=clock_info, tolerance_seconds=30.0, respect_sleep_isolation=False)
        rc_nopwr, sec_nopwr = c_nopwr.correlate()
        conditions.append(_summarize_condition(
            "no_power_isolation", "No Power-State Isolation (Sleep Hits Treated as Active)",
            f_nopwr, rc_nopwr, sec_nopwr, c_nopwr.unexplained, c_nopwr.sleep_time,
            c_nopwr.active_edges, c_nopwr.edge_diagnostics,
        ))

        # 3. Uncalibrated cross-source clock (sleep annotations from PowerTimeline retained;
        #    cross-source UTC/local offset normalization in RootCauseCorrelator disabled)
        f_noclk = _clone_findings_fresh(base_findings, keep_sleep=True)
        c_noclk = RootCauseCorrelator(f_noclk, clock_info=None, tolerance_seconds=30.0, respect_sleep_isolation=True)
        rc_noclk, sec_noclk = c_noclk.correlate()
        conditions.append(_summarize_condition(
            "uncalibrated_clock", "Uncalibrated Cross-Source Clock (Sleep Tags Retained, No UTC Alignment)",
            f_noclk, rc_noclk, sec_noclk, c_noclk.unexplained, c_noclk.sleep_time,
            c_noclk.active_edges, c_noclk.edge_diagnostics,
        ))

        # 4. Flat awake rule alerts (sleep-filtered flat alerts, no dependency graph)
        f_nodag = _clone_findings_fresh(base_findings, keep_sleep=True)
        awake_roots = [f for f in f_nodag if not getattr(f, "sleep_time", False)]
        asleep_only = [f for f in f_nodag if getattr(f, "sleep_time", False)]
        conditions.append(_summarize_condition(
            "flat_no_causal_dag", "Flat Awake Rule Alerts (Sleep Filtered, No Dependency Graph)",
            f_nodag, awake_roots, set(), [], asleep_only, [], [],
        ))

        # 5. All flat rule alerts (neither sleep isolation nor dependency graph)
        f_naive = _clone_findings_fresh(base_findings, keep_sleep=False)
        conditions.append(_summarize_condition(
            "naive_stateless_alerts", "All Flat Rule Alerts (No Sleep Isolation, No Dependency Graph)",
            f_naive, list(f_naive), set(), [], [], [], [],
        ))

        # Parameter sweep 1: Causal inversion tolerance tau_c
        tolerance_sweep: List[Dict[str, Any]] = []
        for tau in tolerances:
            f_t = _clone_findings_fresh(base_findings, keep_sleep=True)
            c_t = RootCauseCorrelator(
                f_t, clock_info=clock_info,
                tolerance_seconds=float(tau), respect_sleep_isolation=True,
            )
            rc_t, sec_t = c_t.correlate()
            tolerance_sweep.append({
                "tolerance_seconds": float(tau),
                "root_cause_count": len(rc_t),
                "root_cause_ids": sorted(f.id for f in rc_t),
                "secondary_count": len(sec_t),
                "unexplained_count": len(c_t.unexplained),
                "rejected_inverted_edges": sum(
                    1 for d in c_t.edge_diagnostics if d.get("status") == "rejected_inverted"
                ),
            })

        # Parameter sweep 2: Optional burst-window sweep
        window_sweep: List[Dict[str, Any]] = []
        if burst_windows:
            from .loaders import ISSUE_DEFINITIONS
            for win_str in burst_windows:
                patched_defs = []
                for d in ISSUE_DEFINITIONS:
                    det_blk = d.get("detect")
                    if isinstance(det_blk, dict) and isinstance(det_blk.get("burst"), dict):
                        d_copy = copy.deepcopy(d)
                        d_copy["detect"]["burst"]["window"] = str(win_str)
                        patched_defs.append(d_copy)
                    else:
                        patched_defs.append(d)
                det_w = IssueDetector(all_lines)
                det_w._dsl_detections = patched_defs
                found_w = det_w.detect()
                if power:
                    _pm.annotate_findings(found_w, power["timeline"])
                corr_w = RootCauseCorrelator(found_w, clock_info=clock_info)
                rc_w, sec_w = corr_w.correlate()
                window_sweep.append({
                    "burst_window": str(win_str),
                    "total_findings": len(found_w),
                    "root_cause_count": len(rc_w),
                    "root_cause_ids": sorted(f.id for f in rc_w),
                    "secondary_count": len(sec_w),
                    "unexplained_count": len(corr_w.unexplained),
                })

        full_row = conditions[0]
        nopwr_row = conditions[1]
        naive_row = conditions[4]
        return {
            "bundle": os.path.basename(os.path.abspath(bundle_path)),
            "total_lines": len(all_lines),
            "clock": _pm.to_dict(power)["clock"] if power else None,
            "conditions": conditions,
            "tolerance_sweep": tolerance_sweep,
            "burst_window_sweep": window_sweep,
            "summary": {
                "full_sift_roots": full_row["root_cause_count"],
                "no_power_roots": nopwr_row["root_cause_count"],
                "naive_roots": naive_row["root_cause_count"],
                "sleep_false_root_inflation": nopwr_row["root_cause_count"] - full_row["root_cause_count"],
                "alert_compression_ratio": full_row["alert_compression_ratio"],
                "hit_compression_ratio": full_row["hit_compression_ratio"],
            },
        }
    finally:
        collector.cleanup()


def format_ablation_markdown(result: Dict[str, Any]) -> str:
    """Format a ``run_ablation()`` result dict into a publication-ready Markdown report."""
    lines = [
        f"## Counterfactual Ablation — `{result['bundle']}` ({result['total_lines']:,} log lines)",
        "",
        "| Pipeline Condition | Findings | Candidate Roots / Flat Alerts | HIGH/CRIT | Secondary | Sleep-Cycle | Unexplained | Alert Compression |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for c in result["conditions"]:
        kind_tag = " alerts" if c.get("counts_are_flat_alerts") else ""
        roots_str = f"{c['root_cause_count']}{kind_tag} ({', '.join(c['root_cause_ids']) or 'none'})"
        comp = c.get("alert_compression_ratio")
        comp_str = f"{comp:.2f}x" if comp is not None else "N/A"
        lines.append(
            f"| {c['label']} | {c['total_findings']} | {roots_str} | "
            f"{c['high_crit_root_count']} | {c['secondary_count']} | "
            f"{c['sleep_cycle_count']} | {c['unexplained_count']} | "
            f"{comp_str} |"
        )
    lines.extend([
        "",
        "_Note: Conditions 4 (`flat_no_causal_dag`) and 5 (`naive_stateless_alerts`) report unpartitioned flat rule alert counts rather than inferred causal candidates. Condition 3 (`uncalibrated_clock`) retains calibrated sleep annotations while disabling cross-source clock-offset alignment._",
    ])
    if result.get("tolerance_sweep"):
        lines.extend([
            "",
            "### Causal Inversion Tolerance Sweep (`tau_c`)",
            "",
            "| Tolerance (s) | Candidate Roots | Secondary | Unexplained | Rejected Inverted Edges |",
            "| ---: | ---: | ---: | ---: | ---: |",
        ])
        for t in result["tolerance_sweep"]:
            lines.append(
                f"| {t['tolerance_seconds']:.1f} | {t['root_cause_count']} | "
                f"{t['secondary_count']} | {t['unexplained_count']} | {t['rejected_inverted_edges']} |"
            )
    if result.get("burst_window_sweep"):
        lines.extend([
            "",
            "### Burst Window Sensitivity Sweep",
            "",
            "| Burst Window | Total Findings | Candidate Roots | Secondary | Unexplained |",
            "| :--- | ---: | ---: | ---: | ---: |",
        ])
        for w in result["burst_window_sweep"]:
            lines.append(
                f"| `{w['burst_window']}` | {w['total_findings']} | {w['root_cause_count']} | "
                f"{w['secondary_count']} | {w['unexplained_count']} |"
            )
    return "\n".join(lines)


def format_ablation_csv(result: Dict[str, Any]) -> str:
    """Serialize condition rows of ``run_ablation()`` as CSV.

    Undefined ``alert_compression_ratio`` values (when ``root_cause_count == 0``)
    are serialized as an empty CSV cell.
    """
    hdr = "condition,total_findings,total_hits,root_cause_count,high_crit_root_count,secondary_count,sleep_cycle_count,unexplained_count,alert_compression_ratio"
    rows = [hdr]
    for c in result["conditions"]:
        comp = c.get("alert_compression_ratio")
        comp_cell = "" if comp is None else str(comp)
        rows.append(
            f"{c['condition']},{c['total_findings']},{c['total_hits']},"
            f"{c['root_cause_count']},{c['high_crit_root_count']},"
            f"{c['secondary_count']},{c['sleep_cycle_count']},"
            f"{c['unexplained_count']},{comp_cell}"
        )
    return "\n".join(rows)
