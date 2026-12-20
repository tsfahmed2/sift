"""
Labeled incident corpus evaluation and LLM citation-groundedness scoring for Sift.

Evaluates detection precision/recall/F1, exact and Top-1 root-cause localization
accuracy, clock/sleep calibration accuracy, healthy-baseline false-positive rate,
and ``[source:index]`` citation groundedness across one or more YAML ground-truth
manifests.
"""
from __future__ import annotations

import collections
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import yaml

from . import analyze_bundle

_CITATION_RE = re.compile(r"\[([^\]\s:]+):(\d+)\]")


def verify_llm_citations(
    text: str,
    collected_lines: Sequence[Tuple[str, str]],
) -> Dict[str, Any]:
    """Verify ``[source_basename:line_index]`` citations in LLM output against
    actual collected log lines.

    Accepts either global line indices (matching ``search_logs`` ``index``) or
    per-source line indices (0-based within ``source_basename``).
    """
    by_basename_counts: Dict[str, int] = collections.Counter(
        os.path.basename(src) for src, _ in collected_lines
    )
    total = 0
    valid = 0
    invalid: List[str] = []
    for m in _CITATION_RE.finditer(text or ""):
        src_name, idx_str = m.group(1), m.group(2)
        idx = int(idx_str)
        total += 1
        in_global = (
            0 <= idx < len(collected_lines)
            and os.path.basename(collected_lines[idx][0]) == src_name
        )
        in_per_file = (
            src_name in by_basename_counts
            and 0 <= idx < by_basename_counts[src_name]
        )
        if in_global or in_per_file:
            valid += 1
        else:
            invalid.append(m.group(0))
    return {
        "total_citations": total,
        "valid_citations": valid,
        "invalid_citations": invalid,
        "groundedness_rate": round(valid / total, 4) if total else 1.0,
    }


def _load_manifest_cases(manifest_path: str) -> List[Tuple[str, Dict[str, Any]]]:
    abs_manifest = os.path.abspath(os.path.expanduser(manifest_path))
    base_dir = os.path.dirname(abs_manifest)
    with open(abs_manifest, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    if isinstance(raw, dict) and isinstance(raw.get("cases"), list):
        return [(base_dir, c) for c in raw["cases"] if isinstance(c, dict)]
    if isinstance(raw, list):
        return [(base_dir, c) for c in raw if isinstance(c, dict)]
    if isinstance(raw, dict):
        return [(base_dir, raw)]
    return []


def evaluate_corpus(
    manifest_paths: Sequence[str],
) -> Dict[str, Any]:
    """Evaluate Sift across all labeled cases in ``manifest_paths``."""
    case_results: List[Dict[str, Any]] = []
    tp = fp = fn = tn = 0
    root_gt_cases = exact_root_ok = top1_root_ok = 0
    clock_gt_cases = clock_ok = 0
    sleep_gt_cases = sleep_ok = 0
    healthy_cases = healthy_fp_cases = 0
    compression_ratios: List[float] = []
    total_cit = valid_cit = 0

    for mpath in manifest_paths:
        for base_dir, case in _load_manifest_cases(mpath):
            name = str(case.get("name") or os.path.basename(mpath))
            raw_bundle = str(case.get("bundle_dir") or "")
            bundle_path = (
                raw_bundle if os.path.isabs(raw_bundle)
                else os.path.normpath(os.path.join(base_dir, raw_bundle))
            )
            if not (os.path.isdir(bundle_path) or os.path.isfile(bundle_path)):
                case_results.append({
                    "name": name,
                    "skipped": True,
                    "reason": f"bundle not found: {bundle_path}",
                })
                continue

            raw_pdir = case.get("product_dir")
            pdir = (
                (raw_pdir if os.path.isabs(str(raw_pdir))
                 else os.path.normpath(os.path.join(base_dir, str(raw_pdir))))
                if raw_pdir else None
            )
            hours = float(case.get("hours") or 24.0)
            run = analyze_bundle(bundle_path, product_dir=pdir, hours=hours)

            findings = run.get("findings") or []
            fired_ids = {f["id"] for f in findings}
            actual_roots = {f["id"] for f in findings if f.get("is_root_cause")}
            actual_sleep = {f["id"] for f in findings if f.get("sleep_time")}

            must_fire = set(case.get("must_fire") or [])
            must_not_fire = set(case.get("must_not_fire") or [])
            is_healthy_baseline = bool(case.get("healthy_baseline", False))
            if is_healthy_baseline:
                healthy_cases += 1
                if fired_ids:
                    healthy_fp_cases += 1
                    fp += len(fired_ids - must_not_fire)

            case_tp = len(must_fire & fired_ids)
            case_fn = len(must_fire - fired_ids)
            case_fp = len(must_not_fire & fired_ids)
            case_tn = len(must_not_fire - fired_ids)
            tp += case_tp
            fn += case_fn
            fp += case_fp
            tn += case_tn

            if findings:
                compression_ratios.append(len(findings) / max(1, len(actual_roots)))

            case_ok = (case_fn == 0 and case_fp == 0 and not (is_healthy_baseline and fired_ids))

            # Minimum hit-count assertions (backwards compatible with run_regression.py)
            for fid, floor in (case.get("min_hits") or {}).items():
                hit_map = {f["id"]: int(f.get("hit_count") or 0) for f in findings}
                if hit_map.get(fid, 0) < int(floor):
                    case_ok = False

            # Root-cause localization evaluation
            exp_roots = case.get("expected_root_causes")
            root_exact: Optional[bool] = None
            root_top1: Optional[bool] = None
            if exp_roots is not None:
                exp_root_set = set(exp_roots)
                root_gt_cases += 1
                root_exact = (actual_roots == exp_root_set)
                root_top1 = (
                    (not exp_root_set and not actual_roots)
                    or bool(actual_roots & exp_root_set)
                )
                if root_exact:
                    exact_root_ok += 1
                if root_top1:
                    top1_root_ok += 1
                if not root_exact:
                    case_ok = False

            # Clock calibration evaluation
            exp_clock = case.get("clock")
            actual_clock = ((run.get("power_model") or {}).get("clock") or {}).get("client_log_clock")
            if exp_clock is not None:
                clock_gt_cases += 1
                if actual_clock == exp_clock:
                    clock_ok += 1
                else:
                    case_ok = False

            # Sleep-cycle isolation evaluation
            exp_sleep = case.get("sleep_time")
            exp_not_sleep = set(case.get("not_sleep_time") or [])
            if exp_sleep is not None or exp_not_sleep:
                sleep_gt_cases += 1
                s_match = True
                if exp_sleep is not None and not (set(exp_sleep) <= actual_sleep):
                    s_match = False
                if exp_not_sleep & actual_sleep:
                    s_match = False
                if s_match:
                    sleep_ok += 1
                else:
                    case_ok = False

            # Optional LLM citation groundedness check
            cit_summary = None
            if case.get("llm_response"):
                from . import reload_product_context
                from .collectors import LogCollector
                prev_p = os.environ.get("SIFT_PRODUCT_DIR")
                if pdir:
                    reload_product_context(product_dir=pdir)
                c = LogCollector(log_dir=bundle_path, hours=hours, skip_mtime_filter=True)
                try:
                    c.find_log_dir()
                    c.collect_file_logs()
                    c.filter_lines_by_timestamp()
                    cit_summary = verify_llm_citations(str(case["llm_response"]), c.all_lines())
                    total_cit += cit_summary["total_citations"]
                    valid_cit += cit_summary["valid_citations"]
                finally:
                    c.cleanup()
                    if pdir:
                        reload_product_context(product_dir=prev_p if prev_p else None)

            case_results.append({
                "name": name,
                "skipped": False,
                "passed": case_ok,
                "fired_ids": sorted(fired_ids),
                "actual_roots": sorted(actual_roots),
                "actual_clock": actual_clock,
                "actual_sleep": sorted(actual_sleep),
                "tp": case_tp,
                "fp": case_fp,
                "fn": case_fn,
                "tn": case_tn,
                "root_exact": root_exact,
                "citations": cit_summary,
            })

    precision = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 1.0
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) else 0.0
    evaluated = [c for c in case_results if not c.get("skipped")]

    return {
        "cases_total": len(case_results),
        "cases_evaluated": len(evaluated),
        "cases_passed": sum(1 for c in evaluated if c["passed"]),
        "detection": {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        },
        "root_cause_localization": {
            "labeled_cases": root_gt_cases,
            "exact_match_accuracy": round(exact_root_ok / root_gt_cases, 4) if root_gt_cases else None,
            "top1_hit_accuracy": round(top1_root_ok / root_gt_cases, 4) if root_gt_cases else None,
            "mean_alert_compression": round(
                sum(compression_ratios) / len(compression_ratios), 2
            ) if compression_ratios else 1.0,
        },
        "calibration": {
            "clock_labeled_cases": clock_gt_cases,
            "clock_accuracy": round(clock_ok / clock_gt_cases, 4) if clock_gt_cases else None,
            "sleep_labeled_cases": sleep_gt_cases,
            "sleep_isolation_accuracy": round(sleep_ok / sleep_gt_cases, 4) if sleep_gt_cases else None,
        },
        "healthy_baselines": {
            "cases": healthy_cases,
            "false_positive_cases": healthy_fp_cases,
            "false_positive_rate": round(healthy_fp_cases / healthy_cases, 4) if healthy_cases else 0.0,
        },
        "citations": {
            "total": total_cit,
            "valid": valid_cit,
            "groundedness_rate": round(valid_cit / total_cit, 4) if total_cit else None,
        },
        "cases": case_results,
    }


def format_evaluation_markdown(summary: Dict[str, Any]) -> str:
    """Format an ``evaluate_corpus()`` dict into a Markdown report."""
    det = summary["detection"]
    rc = summary["root_cause_localization"]
    cal = summary["calibration"]
    lines = [
        f"## Sift Corpus Evaluation ({summary['cases_passed']}/{summary['cases_evaluated']} cases passed)",
        "",
        f"- **Detection:** Precision = `{det['precision']:.4f}`, Recall = `{det['recall']:.4f}`, F1 = `{det['f1']:.4f}` "
        f"(TP={det['tp']}, FP={det['fp']}, FN={det['fn']}, TN={det['tn']})",
        f"- **Root-Cause Localization:** Exact Match = `{rc['exact_match_accuracy']}`, "
        f"Top-1 Hit = `{rc['top1_hit_accuracy']}`, Mean Alert Compression = `{rc['mean_alert_compression']:.2f}x`",
        f"- **Clock & Power Calibration:** Clock Accuracy = `{cal['clock_accuracy']}`, "
        f"Sleep Isolation Accuracy = `{cal['sleep_isolation_accuracy']}`",
        "",
        "| Case | Status | Fired | Candidate Roots | Clock | Sleep-Cycle |",
        "| :--- | :---: | ---: | :--- | :--- | :--- |",
    ]
    for c in summary["cases"]:
        if c.get("skipped"):
            lines.append(f"| {c['name']} | SKIP | - | - | - | - |")
            continue
        st = "PASS" if c["passed"] else "FAIL"
        roots = ", ".join(c["actual_roots"]) or "none"
        slp = ", ".join(c["actual_sleep"]) or "none"
        lines.append(
            f"| {c['name']} | {st} | {len(c['fired_ids'])} | {roots} | {c['actual_clock'] or 'n/a'} | {slp} |"
        )
    return "\n".join(lines)
