"""
Labeled incident corpus evaluation and LLM citation-groundedness scoring for Sift.

Evaluates detection precision/recall/F1, incident root-cause localization
(exact-set accuracy, any-candidate overlap accuracy, and ranked Top-1 accuracy),
healthy empty-root agreement, clock/sleep calibration accuracy, healthy-baseline
false-positive rate, and ``[source:index]`` citation groundedness across one or
more YAML ground-truth manifests.

Metric & Schema Conventions:
  - Case states are strictly disjoint: ``passed``, ``failed``, ``invalid``, ``skipped``,
    satisfying ``cases_requested == cases_passed + cases_failed + cases_invalid + cases_skipped``
    and ``cases_evaluated == cases_passed + cases_failed``.
  - ``invalid`` and ``skipped`` cases are excluded from all metric denominators.
  - Undefined metrics (zero denominator) are represented as Python ``None``
    (JSON ``null``, Markdown ``N/A``) without artificial fallback defaults.
  - Field migration note: legacy ``top1_hit_accuracy`` previously computed
    any-candidate set overlap across all root-labeled cases; it is superseded by
    ``any_overlap_accuracy`` (incident set overlap), ``top1_accuracy`` (ranked
    Top-1 on incidents), and ``healthy_empty_root_accuracy`` (explicit ``[]``
    empty-root controls).
"""
from __future__ import annotations

import collections
import os
import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import yaml

from . import analyze_bundle, scoped_product_context
from .triage import _SEVERITY_WEIGHT

_CITATION_RE = re.compile(r"\[([^\]\s:]+):(\d+)\]")
_VALID_CLOCKS = {"utc", "local", "unverified"}


def rank_root_causes(findings: Sequence[Dict[str, Any]]) -> List[str]:
    """Deterministically rank predicted candidate root-cause findings using a
    label-independent ordering shared with Sift's triage severity hierarchy.

    Ordering key (highest priority first):
      1. Severity weight (``CRITICAL`` > ``HIGH`` > ``MEDIUM`` > ``LOW`` > ``INFO``)
      2. Downstream explanatory breadth (``len(caused_findings)`` descending)
      3. Matched evidence volume (``hit_count`` descending)
      4. Earliest observed onset timestamp (``first_seen`` ISO string ascending;
         findings with missing timestamps sort deterministically after timed ones)
      5. Lexicographic rule ``id`` (stable final tie-breaker)
    """
    roots = [f for f in findings if f.get("is_root_cause")]

    def _sort_key(f: Dict[str, Any]) -> Tuple[int, int, int, int, str, str]:
        sev = str(f.get("severity") or "").upper()
        sev_w = _SEVERITY_WEIGHT.get(sev, 0)
        downstream = len(f.get("caused_findings") or [])
        hits = int(f.get("hit_count") or 0)
        first_seen = f.get("first_seen") or ((f.get("timeline") or {}).get("first_seen"))
        has_ts_rank = 0 if (isinstance(first_seen, str) and first_seen) else 1
        ts_str = str(first_seen) if has_ts_rank == 0 else ""
        fid = str(f.get("id") or "")
        return (-sev_w, -downstream, -hits, has_ts_rank, ts_str, fid)

    return [str(f["id"]) for f in sorted(roots, key=_sort_key)]


def verify_llm_citations(
    text: str,
    collected_lines: Sequence[Tuple[str, str]],
) -> Dict[str, Any]:
    """Verify ``[source_basename:line_index]`` citations in LLM output against
    actual collected log lines.

    Returns ``groundedness_rate: None`` when ``total_citations == 0``.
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
        "groundedness_rate": (valid / total) if total > 0 else None,
    }


def _parse_manifest_document(
    manifest_path: str,
) -> Tuple[Optional[str], Optional[str], List[Any], Optional[Dict[str, Any]]]:
    """Parse and validate top-level YAML manifest structure before inspecting cases."""
    abs_manifest = os.path.abspath(os.path.expanduser(str(manifest_path)))
    if not os.path.isfile(abs_manifest):
        return None, None, [], {
            "manifest": str(manifest_path),
            "error_type": "missing_manifest",
            "reason": f"manifest file not found: {abs_manifest}",
        }
    try:
        with open(abs_manifest, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
    except yaml.YAMLError as exc:
        return None, None, [], {
            "manifest": str(manifest_path),
            "error_type": "malformed_yaml",
            "reason": f"malformed YAML in manifest: {exc}",
        }
    except OSError as exc:
        return None, None, [], {
            "manifest": str(manifest_path),
            "error_type": "unreadable_manifest",
            "reason": f"cannot read manifest: {exc}",
        }

    if raw is None:
        return None, None, [], {
            "manifest": str(manifest_path),
            "error_type": "empty_document",
            "reason": "manifest YAML document is empty",
        }

    base_dir = os.path.dirname(abs_manifest)
    if isinstance(raw, list):
        if len(raw) == 0:
            return None, None, [], {
                "manifest": str(manifest_path),
                "error_type": "empty_case_list",
                "reason": "manifest case list is empty",
            }
        return abs_manifest, base_dir, raw, None

    if isinstance(raw, dict):
        if "cases" in raw:
            cases_val = raw["cases"]
            if not isinstance(cases_val, list):
                return None, None, [], {
                    "manifest": str(manifest_path),
                    "error_type": "wrong_document_type",
                    "reason": f"'cases' must be a YAML list, got {type(cases_val).__name__}",
                }
            if len(cases_val) == 0:
                return None, None, [], {
                    "manifest": str(manifest_path),
                    "error_type": "empty_case_list",
                    "reason": "'cases' list in manifest is empty",
                }
            return abs_manifest, base_dir, cases_val, None
        if len(raw) == 0:
            return None, None, [], {
                "manifest": str(manifest_path),
                "error_type": "empty_document",
                "reason": "manifest mapping is empty",
            }
        return abs_manifest, base_dir, [raw], None

    return None, None, [], {
        "manifest": str(manifest_path),
        "error_type": "wrong_document_type",
        "reason": f"manifest root must be a mapping or list of cases, got {type(raw).__name__}",
    }


def _validate_str_list(case: Dict[str, Any], field_name: str) -> Tuple[Optional[List[str]], Optional[str]]:
    if field_name not in case or case[field_name] is None:
        return None, None
    val = case[field_name]
    if not isinstance(val, list):
        return None, f"field '{field_name}' must be a list of rule IDs, got {type(val).__name__}"
    cleaned: List[str] = []
    for item in val:
        if not isinstance(item, str) or not item.strip():
            return None, f"field '{field_name}' contains a non-string or blank rule ID: {item!r}"
        cleaned.append(item.strip())
    return cleaned, None


def _invalid_case_record(
    name: str,
    manifest_path: str,
    error_type: str,
    reason: str,
    *,
    status: str = "invalid",
) -> Dict[str, Any]:
    is_skip = (status == "skipped")
    return {
        "name": name,
        "manifest": str(manifest_path),
        "status": status,
        "skipped": is_skip,
        "passed": None,
        "error_type": error_type,
        "reason": reason,
        "fired_ids": [],
        "unlabeled_fired_ids": [],
        "actual_roots": [],
        "ranked_roots": [],
        "top1_root": None,
        "actual_clock": None,
        "actual_sleep": [],
        "tp": None,
        "fp": None,
        "fn": None,
        "tn": None,
        "root_exact": None,
        "root_any_overlap": None,
        "root_top1": None,
        "empty_root_agreement": None,
        "alert_compression": None,
        "hit_compression": None,
        "signal_quality": None,
        "citations": None,
    }


def _validate_case_before_scan(
    abs_manifest: str,
    base_dir: str,
    manifest_label: str,
    raw_case: Any,
    case_idx: int,
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Validate a single case schema and label consistency prior to bundle resolution/scanning."""
    fallback_name = f"{os.path.basename(abs_manifest)}#{case_idx + 1}"
    if not isinstance(raw_case, dict):
        return None, _invalid_case_record(
            fallback_name,
            manifest_label,
            "wrong_case_type",
            f"case entry must be a mapping, got {type(raw_case).__name__}",
        )

    raw_name = raw_case.get("name")
    if raw_name is not None and (not isinstance(raw_name, str) or not raw_name.strip()):
        return None, _invalid_case_record(
            fallback_name,
            manifest_label,
            "wrong_field_type",
            "field 'name' must be a non-empty string",
        )
    name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else fallback_name

    # 1. Required non-blank bundle_dir (never fall back to scanning base_dir!)
    if "bundle_dir" not in raw_case or raw_case.get("bundle_dir") is None:
        return None, _invalid_case_record(
            name, manifest_label, "missing_bundle_dir", "missing required field 'bundle_dir'"
        )
    raw_bundle = raw_case["bundle_dir"]
    if not isinstance(raw_bundle, str) or not raw_bundle.strip():
        return None, _invalid_case_record(
            name, manifest_label, "blank_bundle_dir", "field 'bundle_dir' must be a non-blank path string"
        )
    raw_bundle_clean = os.path.expanduser(raw_bundle.strip())
    bundle_path = (
        os.path.abspath(raw_bundle_clean)
        if os.path.isabs(raw_bundle_clean)
        else os.path.normpath(os.path.abspath(os.path.join(base_dir, raw_bundle_clean)))
    )
    if os.path.normcase(bundle_path) in (
        os.path.normcase(os.path.abspath(base_dir)),
        os.path.normcase(os.path.abspath(abs_manifest)),
    ):
        return None, _invalid_case_record(
            name,
            manifest_label,
            "invalid_bundle_dir",
            f"bundle_dir must not resolve to the manifest file or its containing directory: {bundle_path}",
        )

    # 2. Optional explicit product_dir validation
    pdir: Optional[str] = None
    if "product_dir" in raw_case and raw_case["product_dir"] is not None:
        raw_pdir = raw_case["product_dir"]
        if not isinstance(raw_pdir, str) or not raw_pdir.strip():
            return None, _invalid_case_record(
                name,
                manifest_label,
                "invalid_product_dir",
                "explicit 'product_dir' must be a non-blank string when provided",
            )
        pdir_clean = os.path.expanduser(raw_pdir.strip())
        pdir = (
            os.path.abspath(pdir_clean)
            if os.path.isabs(pdir_clean)
            else os.path.normpath(os.path.abspath(os.path.join(base_dir, pdir_clean)))
        )
        if not os.path.isdir(pdir) or not os.path.isfile(os.path.join(pdir, "product.yaml")):
            return None, _invalid_case_record(
                name,
                manifest_label,
                "invalid_product_dir",
                f"explicit product_dir is missing or has no product.yaml: {pdir}",
            )

    # 3. Typed scalar & list fields
    if "healthy_baseline" in raw_case and not isinstance(raw_case["healthy_baseline"], bool):
        return None, _invalid_case_record(
            name,
            manifest_label,
            "wrong_field_type",
            f"field 'healthy_baseline' must be a boolean, got {type(raw_case['healthy_baseline']).__name__}",
        )
    is_healthy = bool(raw_case.get("healthy_baseline", False))

    hours = 24.0
    if "hours" in raw_case and raw_case["hours"] is not None:
        raw_h = raw_case["hours"]
        if isinstance(raw_h, bool) or not isinstance(raw_h, (int, float)) or float(raw_h) <= 0:
            return None, _invalid_case_record(
                name, manifest_label, "wrong_field_type", "field 'hours' must be a positive number"
            )
        hours = float(raw_h)

    exp_clock = raw_case.get("clock")
    if exp_clock is not None:
        if not isinstance(exp_clock, str) or exp_clock not in _VALID_CLOCKS:
            return None, _invalid_case_record(
                name,
                manifest_label,
                "wrong_field_type",
                f"field 'clock' must be one of {sorted(_VALID_CLOCKS)}, got {exp_clock!r}",
            )

    parsed_lists: Dict[str, Optional[List[str]]] = {}
    for fname in ("must_fire", "must_not_fire", "expected_root_causes", "sleep_time", "not_sleep_time"):
        lst, err = _validate_str_list(raw_case, fname)
        if err:
            return None, _invalid_case_record(name, manifest_label, "wrong_field_type", err)
        parsed_lists[fname] = lst

    min_hits: Dict[str, int] = {}
    if "min_hits" in raw_case and raw_case["min_hits"] is not None:
        raw_mh = raw_case["min_hits"]
        if not isinstance(raw_mh, dict):
            return None, _invalid_case_record(
                name, manifest_label, "wrong_field_type", "field 'min_hits' must be a mapping of rule_id -> int"
            )
        for k, v in raw_mh.items():
            if not isinstance(k, str) or not k.strip() or isinstance(v, bool) or not isinstance(v, int) or v < 0:
                return None, _invalid_case_record(
                    name,
                    manifest_label,
                    "wrong_field_type",
                    f"invalid min_hits entry {k!r}: {v!r} (expected non-empty rule ID and non-negative int)",
                )
            min_hits[k.strip()] = v

    # 4. Contradictory label checks
    must_fire_set = set(parsed_lists["must_fire"] or [])
    must_not_fire_set = set(parsed_lists["must_not_fire"] or [])
    exp_roots_list = parsed_lists["expected_root_causes"]
    sleep_list = parsed_lists["sleep_time"]
    sleep_set = set(sleep_list or [])
    not_sleep_set = set(parsed_lists["not_sleep_time"] or [])

    overlap_fire = must_fire_set & must_not_fire_set
    if overlap_fire:
        return None, _invalid_case_record(
            name,
            manifest_label,
            "contradictory_labels",
            f"contradictory must_fire and must_not_fire labels: {sorted(overlap_fire)}",
        )

    overlap_sleep = sleep_set & not_sleep_set
    if overlap_sleep:
        return None, _invalid_case_record(
            name,
            manifest_label,
            "contradictory_labels",
            f"contradictory sleep_time and not_sleep_time labels: {sorted(overlap_sleep)}",
        )

    if sleep_set & must_not_fire_set:
        return None, _invalid_case_record(
            name,
            manifest_label,
            "contradictory_labels",
            f"sleep_time cannot require rules listed in must_not_fire: {sorted(sleep_set & must_not_fire_set)}",
        )

    if exp_roots_list is not None and (set(exp_roots_list) & must_not_fire_set):
        return None, _invalid_case_record(
            name,
            manifest_label,
            "contradictory_labels",
            f"expected_root_causes cannot overlap must_not_fire: {sorted(set(exp_roots_list) & must_not_fire_set)}",
        )

    if is_healthy:
        if must_fire_set:
            return None, _invalid_case_record(
                name,
                manifest_label,
                "contradictory_labels",
                "healthy_baseline=true contradicts non-empty must_fire",
            )
        if exp_roots_list is not None and len(exp_roots_list) > 0:
            return None, _invalid_case_record(
                name,
                manifest_label,
                "contradictory_labels",
                "healthy_baseline=true contradicts non-empty expected_root_causes",
            )
        if sleep_set:
            return None, _invalid_case_record(
                name,
                manifest_label,
                "contradictory_labels",
                "healthy_baseline=true contradicts non-empty sleep_time",
            )
        if any(v > 0 for v in min_hits.values()):
            return None, _invalid_case_record(
                name,
                manifest_label,
                "contradictory_labels",
                "healthy_baseline=true contradicts positive min_hits floor",
            )

    normalized = {
        "name": name,
        "manifest": manifest_label,
        "bundle_path": bundle_path,
        "product_dir": pdir,
        "hours": hours,
        "healthy_baseline": is_healthy,
        "must_fire": must_fire_set,
        "must_not_fire": must_not_fire_set,
        "expected_root_causes": exp_roots_list,  # None (absent) | [] (empty expected) | [ids...]
        "clock": exp_clock,
        "sleep_time": sleep_list,
        "not_sleep_time": not_sleep_set,
        "min_hits": min_hits,
        "llm_response": raw_case.get("llm_response"),
    }
    return normalized, None


def evaluate_corpus(
    manifest_paths: Sequence[str],
    *,
    allow_missing_bundles: bool = False,
) -> Dict[str, Any]:
    """Evaluate Sift across all labeled cases in ``manifest_paths``.

    Args:
        manifest_paths: Non-empty sequence of YAML manifest file paths.
        allow_missing_bundles: When ``False`` (strict default), missing bundle
            paths are marked ``invalid`` and fail evaluation. When ``True``,
            only a missing bundle path on disk is recorded as ``skipped``;
            malformed manifests, contradictory labels, invalid ``product_dir``,
            unusable evidence, and zero evaluated cases still fail.
    """
    if (
        isinstance(manifest_paths, (str, bytes))
        or not isinstance(manifest_paths, Sequence)
        or len(manifest_paths) == 0
    ):
        raise ValueError("manifest_paths must be a non-empty sequence of manifest file paths")
    for mp in manifest_paths:
        if not isinstance(mp, (str, os.PathLike)) or not str(mp).strip():
            raise ValueError(f"invalid manifest path argument: {mp!r}")

    document_errors: List[Dict[str, Any]] = []
    case_results: List[Dict[str, Any]] = []

    tp = fp = fn = tn = 0
    unlabeled_fired_total = 0
    incident_root_cases = exact_root_ok = overlap_root_ok = top1_root_ok = 0
    empty_root_cases = empty_root_ok = 0
    unlabeled_root_cases = 0
    clock_gt_cases = clock_ok = 0
    sleep_gt_cases = sleep_ok = 0
    healthy_cases = healthy_fp_cases = healthy_total_fp = 0
    compression_ratios: List[float] = []
    hit_compression_ratios: List[float] = []
    total_cit = valid_cit = 0

    for mpath_raw in manifest_paths:
        mpath = str(mpath_raw)
        abs_manifest, base_dir, raw_cases, doc_err = _parse_manifest_document(mpath)
        if doc_err is not None:
            document_errors.append(doc_err)
            continue
        assert abs_manifest is not None and base_dir is not None

        for idx, raw_case in enumerate(raw_cases):
            norm_case, invalid_rec = _validate_case_before_scan(
                abs_manifest, base_dir, mpath, raw_case, idx
            )
            if invalid_rec is not None:
                case_results.append(invalid_rec)
                continue
            assert norm_case is not None

            name = norm_case["name"]
            bundle_path = norm_case["bundle_path"]
            pdir = norm_case["product_dir"]
            hours = norm_case["hours"]

            if not (os.path.isdir(bundle_path) or os.path.isfile(bundle_path)):
                st = "skipped" if allow_missing_bundles else "invalid"
                reason_msg = (
                    f"bundle not found (skipped via allow_missing_bundles): {bundle_path}"
                    if allow_missing_bundles
                    else f"bundle not found: {bundle_path}"
                )
                case_results.append(
                    _invalid_case_record(
                        name, mpath, "missing_bundle", reason_msg, status=st
                    )
                )
                continue

            try:
                run = analyze_bundle(bundle_path, product_dir=pdir, hours=hours)
            except Exception as exc:
                case_results.append(
                    _invalid_case_record(
                        name,
                        mpath,
                        "unreadable_evidence",
                        f"bundle analysis failed: {exc}",
                    )
                )
                continue

            sig_qual = run.get("signal_quality") or {}
            if not sig_qual.get("analyzable", False):
                r_reason = sig_qual.get("readiness_reason") or "unusable_telemetry"
                case_results.append(
                    {
                        **_invalid_case_record(
                            name,
                            mpath,
                            "unusable_evidence",
                            f"unusable evidence ({r_reason}: total_lines={sig_qual.get('total_lines')}, "
                            f"text_log_lines={sig_qual.get('text_log_lines')}, "
                            f"timestamp_parse_ratio={sig_qual.get('timestamp_parse_ratio')}, "
                            f"collapsed_record_warnings={sig_qual.get('collapsed_record_warnings')})",
                        ),
                        "signal_quality": sig_qual,
                    }
                )
                continue

            findings = run.get("findings") or []
            fired_ids: Set[str] = {str(f["id"]) for f in findings}
            actual_roots: Set[str] = {str(f["id"]) for f in findings if f.get("is_root_cause")}
            ranked_roots = rank_root_causes(findings)
            top1_pred = ranked_roots[0] if ranked_roots else None
            actual_sleep: Set[str] = {str(f["id"]) for f in findings if f.get("sleep_time")}

            must_fire = norm_case["must_fire"]
            must_not_fire = norm_case["must_not_fire"]
            is_healthy_baseline = norm_case["healthy_baseline"]

            # Compute confusion counts ONCE per case and accumulate directly
            if is_healthy_baseline:
                case_tp = 0
                case_fn = 0
                case_fp = len(fired_ids)
                case_tn = len(must_not_fire - fired_ids)
                unlabeled_fired: List[str] = []
                healthy_cases += 1
                if fired_ids:
                    healthy_fp_cases += 1
                    healthy_total_fp += case_fp
            else:
                case_tp = len(must_fire & fired_ids)
                case_fn = len(must_fire - fired_ids)
                case_fp = len(must_not_fire & fired_ids)
                case_tn = len(must_not_fire - fired_ids)
                unlabeled_fired = sorted(fired_ids - (must_fire | must_not_fire))

            tp += case_tp
            fp += case_fp
            fn += case_fn
            tn += case_tn
            unlabeled_fired_total += len(unlabeled_fired)

            n_roots = len(actual_roots)
            total_hits = sum(int(f.get("hit_count") or 0) for f in findings)
            case_alert_comp: Optional[float] = (len(findings) / n_roots) if n_roots > 0 else None
            case_hit_comp: Optional[float] = (total_hits / n_roots) if n_roots > 0 else None
            if case_alert_comp is not None:
                compression_ratios.append(case_alert_comp)
            if case_hit_comp is not None:
                hit_compression_ratios.append(case_hit_comp)

            failure_reasons: List[str] = []
            if case_fn > 0:
                failure_reasons.append(f"missed must_fire: {sorted(must_fire - fired_ids)}")
            if case_fp > 0:
                bad_fp = sorted(fired_ids) if is_healthy_baseline else sorted(must_not_fire & fired_ids)
                failure_reasons.append(f"false positives fired: {bad_fp}")

            hit_map = {str(f["id"]): int(f.get("hit_count") or 0) for f in findings}
            for fid, floor in norm_case["min_hits"].items():
                if hit_map.get(fid, 0) < floor:
                    failure_reasons.append(f"min_hits failed for {fid}: {hit_map.get(fid, 0)} < {floor}")

            # Root-cause localization: separate incident localization vs healthy empty-root agreement
            exp_roots = norm_case["expected_root_causes"]
            root_exact: Optional[bool] = None
            root_any_overlap: Optional[bool] = None
            root_top1: Optional[bool] = None
            empty_root_agreement: Optional[bool] = None

            if exp_roots is None:
                unlabeled_root_cases += 1
            elif len(exp_roots) == 0:
                empty_root_cases += 1
                empty_root_agreement = (len(actual_roots) == 0)
                if empty_root_agreement:
                    empty_root_ok += 1
                else:
                    failure_reasons.append(
                        f"expected empty root set [], got {sorted(actual_roots)}"
                    )
            else:
                exp_root_set = set(exp_roots)
                incident_root_cases += 1
                root_exact = (actual_roots == exp_root_set)
                root_any_overlap = bool(actual_roots & exp_root_set)
                root_top1 = bool(ranked_roots) and (ranked_roots[0] in exp_root_set)
                if root_exact:
                    exact_root_ok += 1
                else:
                    failure_reasons.append(
                        f"root exact-set mismatch: expected {sorted(exp_root_set)}, got {sorted(actual_roots)}"
                    )
                if root_any_overlap:
                    overlap_root_ok += 1
                if root_top1:
                    top1_root_ok += 1

            # Clock calibration evaluation
            exp_clock = norm_case["clock"]
            actual_clock = ((run.get("power_model") or {}).get("clock") or {}).get("client_log_clock")
            if exp_clock is not None:
                clock_gt_cases += 1
                if actual_clock == exp_clock:
                    clock_ok += 1
                else:
                    failure_reasons.append(f"clock mismatch: expected {exp_clock!r}, got {actual_clock!r}")

            # Sleep-cycle isolation evaluation
            exp_sleep = norm_case["sleep_time"]
            exp_not_sleep = norm_case["not_sleep_time"]
            if exp_sleep is not None or exp_not_sleep:
                sleep_gt_cases += 1
                s_match = True
                if exp_sleep is not None and not (set(exp_sleep) <= actual_sleep):
                    s_match = False
                    failure_reasons.append(
                        f"missing expected sleep_time tags: {sorted(set(exp_sleep) - actual_sleep)}"
                    )
                if exp_not_sleep & actual_sleep:
                    s_match = False
                    failure_reasons.append(
                        f"unexpected sleep_time tags: {sorted(exp_not_sleep & actual_sleep)}"
                    )
                if s_match:
                    sleep_ok += 1

            # Optional LLM citation groundedness check
            cit_summary = None
            if norm_case["llm_response"]:
                from .collectors import LogCollector
                with scoped_product_context(product_dir=pdir):
                    c = LogCollector(log_dir=bundle_path, hours=hours, skip_mtime_filter=True)
                    try:
                        c.find_log_dir()
                        c.collect_file_logs()
                        c.filter_lines_by_timestamp()
                        cit_summary = verify_llm_citations(str(norm_case["llm_response"]), c.all_lines())
                        total_cit += cit_summary["total_citations"]
                        valid_cit += cit_summary["valid_citations"]
                    finally:
                        c.cleanup()

            case_ok = (len(failure_reasons) == 0)
            case_results.append({
                "name": name,
                "manifest": mpath,
                "status": "passed" if case_ok else "failed",
                "skipped": False,
                "passed": case_ok,
                "error_type": None,
                "reason": "; ".join(failure_reasons) if failure_reasons else None,
                "healthy_baseline": is_healthy_baseline,
                "fired_ids": sorted(fired_ids),
                "unlabeled_fired_ids": unlabeled_fired,
                "unlabeled_fired_count": len(unlabeled_fired),
                "actual_roots": sorted(actual_roots),
                "ranked_roots": ranked_roots,
                "top1_root": top1_pred,
                "actual_clock": actual_clock,
                "actual_sleep": sorted(actual_sleep),
                "tp": case_tp,
                "fp": case_fp,
                "fn": case_fn,
                "tn": case_tn,
                "root_exact": root_exact,
                "root_any_overlap": root_any_overlap,
                "root_top1": root_top1,
                "empty_root_agreement": empty_root_agreement,
                "alert_compression": case_alert_comp,
                "hit_compression": case_hit_comp,
                "signal_quality": sig_qual,
                "citations": cit_summary,
            })

    cases_requested = len(case_results)
    cases_passed = sum(1 for c in case_results if c["status"] == "passed")
    cases_failed = sum(1 for c in case_results if c["status"] == "failed")
    cases_invalid = sum(1 for c in case_results if c["status"] == "invalid")
    cases_skipped = sum(1 for c in case_results if c["status"] == "skipped")
    cases_evaluated = cases_passed + cases_failed
    assert cases_requested == cases_passed + cases_failed + cases_invalid + cases_skipped

    # Full-precision calculations; None when denominator is zero
    precision = (tp / (tp + fp)) if (tp + fp) > 0 else None
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else None
    f1_denom = 2 * tp + fp + fn
    f1 = (2 * tp / f1_denom) if f1_denom > 0 else None

    all_passed = bool(
        len(document_errors) == 0
        and cases_invalid == 0
        and cases_failed == 0
        and cases_evaluated > 0
        and (allow_missing_bundles or cases_skipped == 0)
    )

    return {
        "allow_missing_bundles": bool(allow_missing_bundles),
        "all_passed": all_passed,
        "document_errors": document_errors,
        "cases_requested": cases_requested,
        "cases_total": cases_requested,
        "cases_evaluated": cases_evaluated,
        "cases_passed": cases_passed,
        "cases_failed": cases_failed,
        "cases_invalid": cases_invalid,
        "cases_skipped": cases_skipped,
        "detection": {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "unlabeled_fired": unlabeled_fired_total,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        },
        "root_cause_localization": {
            "incident_labeled_cases": incident_root_cases,
            "exact_match_count": exact_root_ok,
            "exact_match_accuracy": (exact_root_ok / incident_root_cases) if incident_root_cases > 0 else None,
            "any_overlap_count": overlap_root_ok,
            "any_overlap_accuracy": (overlap_root_ok / incident_root_cases) if incident_root_cases > 0 else None,
            "top1_count": top1_root_ok,
            "top1_accuracy": (top1_root_ok / incident_root_cases) if incident_root_cases > 0 else None,
            "healthy_empty_root_labeled_cases": empty_root_cases,
            "healthy_empty_root_count": empty_root_ok,
            "healthy_empty_root_accuracy": (empty_root_ok / empty_root_cases) if empty_root_cases > 0 else None,
            "unlabeled_root_cases": unlabeled_root_cases,
            "labeled_cases": incident_root_cases + empty_root_cases,
            "mean_alert_compression": (
                (sum(compression_ratios) / len(compression_ratios)) if compression_ratios else None
            ),
            "mean_hit_compression": (
                (sum(hit_compression_ratios) / len(hit_compression_ratios)) if hit_compression_ratios else None
            ),
            "compression_contributing_cases": len(compression_ratios),
        },
        "calibration": {
            "clock_labeled_cases": clock_gt_cases,
            "clock_correct_cases": clock_ok,
            "clock_accuracy": (clock_ok / clock_gt_cases) if clock_gt_cases > 0 else None,
            "sleep_labeled_cases": sleep_gt_cases,
            "sleep_correct_cases": sleep_ok,
            "sleep_isolation_accuracy": (sleep_ok / sleep_gt_cases) if sleep_gt_cases > 0 else None,
        },
        "healthy_baselines": {
            "cases": healthy_cases,
            "false_positive_cases": healthy_fp_cases,
            "total_false_positives": healthy_total_fp,
            "false_positive_rate": (healthy_fp_cases / healthy_cases) if healthy_cases > 0 else None,
        },
        "citations": {
            "total": total_cit,
            "valid": valid_cit,
            "groundedness_rate": (valid_cit / total_cit) if total_cit > 0 else None,
        },
        "cases": case_results,
    }


def _fmt_metric(val: Optional[float], decimals: int = 4, suffix: str = "") -> str:
    if val is None:
        return "N/A"
    return f"{val:.{decimals}f}{suffix}"


def format_evaluation_markdown(summary: Dict[str, Any]) -> str:
    """Format an ``evaluate_corpus()`` dict into a consistent Markdown report."""
    det = summary["detection"]
    rc = summary["root_cause_localization"]
    cal = summary["calibration"]
    hb = summary["healthy_baselines"]
    cit = summary["citations"]
    doc_errs = summary.get("document_errors") or []

    lines = [
        f"## Sift Corpus Evaluation ({summary['cases_passed']}/{summary['cases_evaluated']} evaluated passed; "
        f"{summary['cases_requested']} requested, {summary['cases_failed']} failed, "
        f"{summary['cases_invalid']} invalid, {summary['cases_skipped']} skipped)",
        "",
    ]
    if doc_errs:
        lines.append(f"- **Document Errors ({len(doc_errs)}):**")
        for de in doc_errs:
            lines.append(f"  - `{de['manifest']}` [{de['error_type']}]: {de['reason']}")
        lines.append("")

    lines.extend([
        f"- **Detection:** Precision = `{_fmt_metric(det['precision'])}`, "
        f"Recall = `{_fmt_metric(det['recall'])}`, F1 = `{_fmt_metric(det['f1'])}` "
        f"(TP={det['tp']}, FP={det['fp']}, FN={det['fn']}, TN={det['tn']}, "
        f"Unlabeled={det.get('unlabeled_fired', 0)})",
        f"- **Incident Root-Cause Localization (n={rc['incident_labeled_cases']}):** "
        f"Exact-Set = `{_fmt_metric(rc['exact_match_accuracy'])}` ({rc['exact_match_count']}/{rc['incident_labeled_cases']}), "
        f"Ranked Top-1 = `{_fmt_metric(rc['top1_accuracy'])}` ({rc['top1_count']}/{rc['incident_labeled_cases']}), "
        f"Any-Overlap = `{_fmt_metric(rc['any_overlap_accuracy'])}` ({rc['any_overlap_count']}/{rc['incident_labeled_cases']})",
        f"- **Healthy Empty-Root Agreement (n={rc['healthy_empty_root_labeled_cases']}):** "
        f"`{_fmt_metric(rc['healthy_empty_root_accuracy'])}` ({rc['healthy_empty_root_count']}/{rc['healthy_empty_root_labeled_cases']}); "
        f"Healthy Baseline Case FP Rate (n={hb['cases']}) = `{_fmt_metric(hb['false_positive_rate'])}` "
        f"({hb['total_false_positives']} total FP rules)",
        f"- **Alert Compression (n={rc['compression_contributing_cases']} root-bearing cases):** "
        f"Mean Findings/Root = `{_fmt_metric(rc['mean_alert_compression'], 2, 'x')}`, "
        f"Mean Hits/Root = `{_fmt_metric(rc['mean_hit_compression'], 2, 'x')}`",
        f"- **Clock & Power Calibration:** "
        f"Clock Accuracy (n={cal['clock_labeled_cases']}) = `{_fmt_metric(cal['clock_accuracy'])}`, "
        f"Sleep Isolation Accuracy (n={cal['sleep_labeled_cases']}) = `{_fmt_metric(cal['sleep_isolation_accuracy'])}`",
        f"- **Citations (n={cit['total']}):** Groundedness = `{_fmt_metric(cit['groundedness_rate'])}`",
        "",
        "| Case | Status | Fired | Ranked Candidate Roots | TP/FP/FN/TN | Clock | Sleep-Cycle | Notes / Reason |",
        "| :--- | :---: | ---: | :--- | :---: | :--- | :--- | :--- |",
    ])
    for c in summary["cases"]:
        st_raw = c.get("status", "failed")
        st_map = {"passed": "PASS", "failed": "FAIL", "invalid": "INVALID", "skipped": "SKIP"}
        st = st_map.get(st_raw, st_raw.upper())
        if st_raw in ("invalid", "skipped"):
            lines.append(
                f"| {c['name']} | {st} | - | - | - | - | - | {c.get('reason') or '-'} |"
            )
            continue
        roots = ", ".join(c.get("ranked_roots") or c.get("actual_roots") or []) or "none"
        slp = ", ".join(c.get("actual_sleep") or []) or "none"
        conf_str = f"{c['tp']}/{c['fp']}/{c['fn']}/{c['tn']}"
        note = c.get("reason") or (
            f"unlabeled: {', '.join(c['unlabeled_fired_ids'])}" if c.get("unlabeled_fired_ids") else "-"
        )
        lines.append(
            f"| {c['name']} | {st} | {len(c['fired_ids'])} | {roots} | {conf_str} | "
            f"{c['actual_clock'] or 'N/A'} | {slp} | {note} |"
        )
    return "\n".join(lines)
