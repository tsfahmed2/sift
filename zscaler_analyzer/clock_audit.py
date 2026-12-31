"""
Opt-in, source-aware timing provenance, deduplicated clock-anchor audit,
ambiguity-preserving causal edge classification, and offline marker evaluation.

Design invariants:
  1. Opt-in only: stock ``power_model.calibrate`` and ``RootCauseCorrelator``
     outputs remain unchanged when ``clock_audit=False``.
  2. No manufactured numeric bounds and no claim of drift correction: offset
     selection chooses between UTC-digit and device-local timestamp encodings
     without rewriting raw timestamps. Continuous ``[lead_lower_s, lead_upper_s]``
     bounds are computed strictly when explicit, defensible per-source uncertainty
     bounds ``(lower_s, upper_s)`` are supplied; discrete clock-hypothesis
     disagreement is preserved directly without fabricating an interval.
  3. One ledger event = at most one supporting transition vote per hypothesis:
     duplicate log observations matching the same ledger transition are counted
     separately as ``duplicate_observations`` rather than inflating independent
     transition support, and device ledgers are explicitly flagged as sharing
     the host system clock.
  4. In the opt-in ambiguity-aware graph policy, time-based rejection is declined
     when a plausible non-inverted ordering (``lead >= -tolerance_seconds``)
     remains under any unresolved clock hypothesis or defensible bound, while
     surfacing the downstream finding for review rather than burying it as a
     proven ``secondary`` effect.
  5. Independent reference markers remain strictly outside prediction inputs;
     probe-host markers validate only the probe source and never transfer
     verification to an unmatched vendor or OS log source.
"""
from __future__ import annotations

import bisect
import collections
import copy
import datetime as dt
import fnmatch
import json
import math
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from . import power_model as _pm
from .ablation import _clone_findings_fresh
from .analysis import RootCauseCorrelator
from .product_config import power_state_config
from .timeline import _extract_timestamp
from .utils import normalize_archive_source_name

MARKER_HEADER: List[str] = [
    "episode",
    "source",
    "boot",
    "marker",
    "side",
    "raw_digits",
    "suffix_minutes",
    "lower_utc",
    "upper_utc",
    "tolerance_ms",
]
_PSEUDONYM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")

_RAW_STAMP_RE = re.compile(
    r"(?P<raw>"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?P<frac1>\.\d+)?"
    r"(?P<suf1>\([+-]\d{2}:?\d{2}\)|Z|\s+[+-]\d{2}:?\d{2}|[+-]\d{2}:?\d{2})?"
    r"|\d{2}/\d{2}/\d{2,4}\s+\d{2}:\d{2}:\d{2}(?P<frac2>[:.]\d+)?"
    r"(?P<suf2>\([+-]\d{2}:?\d{2}\)|\s+[+-]\d{2}:?\d{2})?"
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r")"
)
_EXPLICIT_LINE_TZ_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\s*(Z)|(?<!\()\s*([+-])(\d{2}):?(\d{2}))"
)
_PAREN_SUFFIX_RE = re.compile(r"\(([+-])(\d{2}):?(\d{2})\)")
_OTLP_INGEST_DIFF_RE = re.compile(r"ingestion_lag_ms=([+-]?\d+(?:\.\d+)?)")
_GENERIC_BOOT_RE = re.compile(
    r"Starting Service version|Linux version \d|Command line: BOOT_IMAGE|"
    r"systemd\[1\]: Starting |Boot UUID:|boot_id=|PanGPS service started",
    re.IGNORECASE,
)


def _infer_precision(frac: Optional[str]) -> str:
    if not frac:
        return "second"
    digits = len(frac.lstrip(".:"))
    if digits >= 9:
        return "nanosecond"
    if digits >= 6:
        return "microsecond"
    if digits >= 3:
        return "millisecond"
    return "subsecond"


def _extract_raw_stamp_and_suffix(line: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    m = _RAW_STAMP_RE.search(line[:96])
    if not m:
        return None, None, None
    raw = m.group("raw").strip()
    frac = m.group("frac1") or m.group("frac2")
    suf = (m.group("suf1") or m.group("suf2") or "").strip() or None
    return raw, suf, _infer_precision(frac)


def _inspect_otlp_file_delays(log_files: Iterable[str]) -> Dict[str, Dict[str, Any]]:
    """Inspect raw `.otlp.jsonl`/`.otel.jsonl` files for event vs observedTimeUnixNano lag."""
    delays: Dict[str, Dict[str, Any]] = {}
    for fpath in log_files:
        base = os.path.basename(fpath)
        low = base.lower()
        if not (low.endswith((".otlp.jsonl", ".otel.jsonl", ".otlp.json", ".otel.json")) and os.path.isfile(fpath)):
            continue
        lags_s: List[float] = []
        try:
            with open(fpath, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            docs = [json.loads(ln) for ln in text.splitlines() if ln.strip()] if low.endswith(".jsonl") else [json.loads(text)]
        except Exception:
            continue

        def _walk_records(node: Any) -> None:
            if isinstance(node, dict):
                t_ev = node.get("timeUnixNano") or node.get("timestamp_unix_nano")
                t_obs = node.get("observedTimeUnixNano") or node.get("observed_timestamp_unix_nano")
                if t_ev is not None and t_obs is not None:
                    try:
                        lag = (int(t_obs) - int(t_ev)) / 1_000_000_000.0
                        lags_s.append(round(lag, 6))
                    except (TypeError, ValueError):
                        pass
                for v in node.values():
                    _walk_records(v)
            elif isinstance(node, list):
                for item in node:
                    _walk_records(item)

        for d in docs:
            _walk_records(d)
        if lags_s:
            nonzero = [x for x in lags_s if abs(x) > 0.0]
            delays[base] = {
                "records_with_observed_time": len(lags_s),
                "delayed_records": len(nonzero),
                "max_ingestion_lag_s": max(lags_s),
                "min_ingestion_lag_s": min(lags_s),
            }
    return delays


# ─────────────────────────────────────────────────────────────────────────────
#  1. Source-Aware Timing Provenance & Deduplicated Anchor Audit
# ─────────────────────────────────────────────────────────────────────────────

def _match_distinct_transitions(
    client_marks: Sequence[Tuple[dt.datetime, str, str, str]],
    deduped_ledger: Sequence[Tuple[dt.datetime, str]],
    shift: dt.timedelta,
    tolerance_s: float,
) -> Dict[str, Any]:
    """Match client sleep/wake marks (shifted by ``shift``) to unique ledger transitions.

    Each distinct ledger transition ``(ledger_utc, kind)`` can contribute at most
    ONE supporting vote; extra client log lines hitting the same ledger transition
    are tallied in ``duplicate_observations``.
    """
    by_kind: Dict[str, List[dt.datetime]] = {
        "sleep": sorted(t for t, k in deduped_ledger if k == "sleep"),
        "wake": sorted(t for t, k in deduped_ledger if k == "wake"),
    }
    matched_by_ledger: Dict[Tuple[str, dt.datetime], List[Dict[str, Any]]] = collections.defaultdict(list)
    unmatched_count = 0

    for ts, kind, src_base, raw_stamp in client_marks:
        arr = by_kind.get(kind) or []
        cand_utc = ts - shift
        i = bisect.bisect_left(arr, cand_utc)
        best_led: Optional[dt.datetime] = None
        best_res: Optional[float] = None
        for j in (i - 1, i):
            if 0 <= j < len(arr):
                res = (cand_utc - arr[j]).total_seconds()
                if abs(res) <= tolerance_s:
                    if best_res is None or abs(res) < abs(best_res):
                        best_led = arr[j]
                        best_res = round(res, 3)
        if best_led is not None and best_res is not None:
            matched_by_ledger[(kind, best_led)].append(
                {
                    "source": src_base,
                    "raw_timestamp": raw_stamp,
                    "residual_s": best_res,
                }
            )
        else:
            unmatched_count += 1

    distinct_transitions = len(matched_by_ledger)
    raw_matches = sum(len(v) for v in matched_by_ledger.values())
    duplicate_obs = raw_matches - distinct_transitions
    # Representative residual per distinct ledger transition = closest observation
    rep_residuals = [
        min(obs_list, key=lambda o: abs(o["residual_s"]))["residual_s"]
        for _, obs_list in sorted(matched_by_ledger.items(), key=lambda kv: kv[0][1])
    ]
    abs_res = sorted(abs(r) for r in rep_residuals)
    med_abs = (
        round(
            abs_res[len(abs_res) // 2]
            if len(abs_res) % 2 == 1
            else 0.5 * (abs_res[len(abs_res) // 2 - 1] + abs_res[len(abs_res) // 2]),
            3,
        )
        if abs_res
        else None
    )
    return {
        "distinct_transitions": distinct_transitions,
        "raw_matching_observations": raw_matches,
        "duplicate_observations": duplicate_obs,
        "unmatched_observations": unmatched_count,
        "residuals_s": rep_residuals,
        "median_abs_residual_s": med_abs,
        "max_abs_residual_s": round(max(abs_res), 3) if abs_res else None,
    }


def audit_bundle_clocks(
    lines: Sequence[Tuple[str, str]],
    log_files: Sequence[str],
    power_result: Optional[Dict[str, Any]] = None,
    *,
    anchor_tolerance_s: Optional[float] = None,
    dominance_multiplier: int = 5,
) -> Dict[str, Any]:
    """Produce a source-aware timing provenance and deduplicated clock-anchor audit."""
    tol_s = float(_pm.ANCHOR_TOLERANCE_S if anchor_tolerance_s is None else anchor_tolerance_s)
    ps_cfg = power_state_config() or {}
    client_re = re.compile(ps_cfg["client_logs"]) if ps_cfg.get("client_logs") else None
    led_cfg = ps_cfg.get("ledger") or {}
    led_file = led_cfg.get("file")
    led_glob = led_cfg.get("file_glob")

    running_pats = list(ps_cfg.get("running_patterns") or [])
    boot_re = (
        re.compile("|".join([_GENERIC_BOOT_RE.pattern] + running_pats), re.IGNORECASE)
        if running_pats
        else _GENERIC_BOOT_RE
    )

    sleep_pats = list(ps_cfg.get("sleep_patterns") or [])
    wake_pats = list(ps_cfg.get("wake_patterns") or [])
    mark_groups = {k: v for k, v in (("sleep", sleep_pats), ("wake", wake_pats)) if v}
    mark_re = (
        re.compile("|".join(f"(?P<{k}>{'|'.join(v)})" for k, v in mark_groups.items()))
        if mark_groups
        else None
    )

    otlp_delays = _inspect_otlp_file_delays(log_files)
    per_source: Dict[str, Dict[str, Any]] = {}
    client_marks_detailed: List[Tuple[dt.datetime, str, str, str]] = []
    detected_offset: Optional[dt.timedelta] = None

    def _is_client(base: str) -> bool:
        if not client_re:
            return False
        norm = normalize_archive_source_name(base)
        return bool(client_re.search(base) or (norm != base and client_re.search(norm)))

    def _is_ledger(base: str) -> bool:
        norm = normalize_archive_source_name(base)
        if led_file and (base == led_file or norm == led_file):
            return True
        if led_glob and (fnmatch.fnmatch(base, led_glob) or fnmatch.fnmatch(norm, led_glob)):
            return True
        return False

    for idx, (src, line) in enumerate(lines):
        base = os.path.basename(src) if src else "unknown"
        norm_base = normalize_archive_source_name(base)
        is_cli = _is_client(base)
        is_led = _is_ledger(base)
        is_otlp = norm_base.lower().endswith((".otlp.jsonl", ".otel.jsonl", ".otlp.json", ".otel.json"))
        origin = (
            "device_ledger"
            if is_led
            else "client_log"
            if is_cli
            else "otlp_telemetry"
            if is_otlp
            else "secondary_host_log"
        )
        entry = per_source.get(base)
        if entry is None:
            otlp_meta = otlp_delays.get(base)
            semantics = (
                "snapshot_ledger_epoch"
                if is_led
                else (
                    "event_time_with_delayed_ingestion"
                    if (otlp_meta and otlp_meta["delayed_records"] > 0)
                    else "event_time"
                )
            )
            entry = per_source[base] = {
                "source": base,
                "event_origin": origin,
                "timestamp_semantics": semantics,
                "line_count": 0,
                "timed_line_count": 0,
                "precisions_observed": set(),
                "suffixes_observed": set(),
                "raw_first_timestamp": None,
                "raw_last_timestamp": None,
                "boot_or_session_boundaries": [],
                "ingestion_lag": otlp_meta,
            }
        entry["line_count"] += 1

        raw_stamp, suf, prec = _extract_raw_stamp_and_suffix(line)
        ts = _pm._head_ts(line) if is_cli else _extract_timestamp(line)
        if ts is not None:
            entry["timed_line_count"] += 1
            if prec:
                entry["precisions_observed"].add(prec)
            if suf:
                entry["suffixes_observed"].add(suf)
            stamp_repr = raw_stamp or ts.isoformat()
            if entry["raw_first_timestamp"] is None:
                entry["raw_first_timestamp"] = stamp_repr
            entry["raw_last_timestamp"] = stamp_repr

        if is_cli and ts is not None:
            if detected_offset is None:
                m_off = _pm._OFFSET_RE.match(line)
                if m_off:
                    sign = m_off.group(1) or m_off.group(4)
                    hh = int(m_off.group(2) or m_off.group(5))
                    mm = int(m_off.group(3) or m_off.group(6))
                    off_td = dt.timedelta(hours=hh, minutes=mm)
                    detected_offset = -off_td if sign == "-" else off_td
            if mark_re is not None:
                m_mk = mark_re.search(line)
                if m_mk and m_mk.lastgroup in ("sleep", "wake"):
                    client_marks_detailed.append(
                        (ts, m_mk.lastgroup, base, raw_stamp or ts.isoformat())
                    )

        if boot_re.search(line) and len(entry["boot_or_session_boundaries"]) < 20:
            entry["boot_or_session_boundaries"].append(
                {
                    "source_line_index": entry["line_count"] - 1,
                    "raw_timestamp": raw_stamp,
                    "excerpt": line[:120],
                }
            )

    # Also ensure ledger file from log_files is represented even if not in text `lines`
    raw_ledger_rows: List[Tuple[dt.datetime, str]] = []
    ledger_basename: Optional[str] = None
    if led_file or led_glob:
        for path in log_files:
            bname = os.path.basename(path)
            if _is_ledger(bname):
                ledger_basename = bname
                raw_ledger_rows = _pm.read_ledger(path)
                if bname not in per_source:
                    per_source[bname] = {
                        "source": bname,
                        "event_origin": "device_ledger",
                        "timestamp_semantics": "snapshot_ledger_epoch",
                        "line_count": len(raw_ledger_rows),
                        "timed_line_count": len(raw_ledger_rows),
                        "precisions_observed": {"millisecond"} if raw_ledger_rows else set(),
                        "suffixes_observed": {"UTC_EPOCH_MS"} if raw_ledger_rows else set(),
                        "raw_first_timestamp": raw_ledger_rows[0][0].isoformat() + "Z" if raw_ledger_rows else None,
                        "raw_last_timestamp": raw_ledger_rows[-1][0].isoformat() + "Z" if raw_ledger_rows else None,
                        "boot_or_session_boundaries": [],
                        "ingestion_lag": None,
                    }
                break

    kinds: Dict[str, str] = {}
    if led_cfg.get("suspend_event"):
        kinds[str(led_cfg["suspend_event"])] = "sleep"
    for ev_name in led_cfg.get("sleep_events") or []:
        kinds[str(ev_name)] = "sleep"
    if led_cfg.get("resume_event"):
        kinds[str(led_cfg["resume_event"])] = "wake"
    for ev_name in led_cfg.get("wake_events") or []:
        kinds[str(ev_name)] = "wake"

    ledger_transition_rows = [(t, kinds[n]) for t, n in raw_ledger_rows if n in kinds]
    # Deduplicate identical (timestamp, kind) rows in the ledger itself
    deduped_ledger = sorted(set(ledger_transition_rows), key=lambda x: x[0])
    duplicate_ledger_rows = len(ledger_transition_rows) - len(deduped_ledger)

    # Distinct client transition clusters (same second & kind across multiple client log files)
    distinct_client_mark_keys = {(ts, k) for ts, k, _, _ in client_marks_detailed}

    stock_clock = (power_result or {}).get("clock") or {}
    if detected_offset is None and isinstance(stock_clock.get("offset"), dt.timedelta):
        detected_offset = stock_clock["offset"]
    offset_min = (
        int(detected_offset.total_seconds() // 60)
        if isinstance(detected_offset, dt.timedelta)
        else None
    )

    if detected_offset is not None and client_marks_detailed and deduped_ledger:
        utc_match = _match_distinct_transitions(
            client_marks_detailed, deduped_ledger, dt.timedelta(0), tol_s
        )
        loc_match = _match_distinct_transitions(
            client_marks_detailed, deduped_ledger, detected_offset, tol_s
        )
    else:
        empty_m = {
            "distinct_transitions": 0,
            "raw_matching_observations": 0,
            "duplicate_observations": 0,
            "unmatched_observations": len(client_marks_detailed),
            "residuals_s": [],
            "median_abs_residual_s": None,
            "max_abs_residual_s": None,
        }
        utc_match = dict(empty_m)
        loc_match = dict(empty_m)

    u_dist = utc_match["distinct_transitions"]
    l_dist = loc_match["distinct_transitions"]
    min_req = 1 if len(distinct_client_mark_keys) == 1 else 2

    basis_distinguishable = bool(detected_offset is not None and detected_offset != dt.timedelta(0))
    if not client_marks_detailed:
        dedup_decision = "unverified"
        reason = "no_client_transition_marks"
    elif not deduped_ledger:
        dedup_decision = "unverified"
        reason = "missing_ledger_transitions"
    elif detected_offset is None:
        dedup_decision = "unverified"
        reason = "missing_offset_suffix"
    elif detected_offset == dt.timedelta(0):
        if u_dist >= min_req:
            dedup_decision = "utc"
            reason = "zero_offset_readings_coincide"
        elif u_dist > 0:
            dedup_decision = "unverified"
            reason = "insufficient_distinct_transitions"
        else:
            dedup_decision = "unverified"
            reason = "no_anchors_within_tolerance"
    else:
        if u_dist == 0 and l_dist == 0:
            dedup_decision = "unverified"
            reason = "no_anchors_within_tolerance"
        elif u_dist == l_dist:
            dedup_decision = "unverified"
            reason = "tied_anchor_support"
        elif u_dist > l_dist:
            if u_dist < min_req:
                dedup_decision = "unverified"
                reason = "insufficient_distinct_transitions"
            elif u_dist <= dominance_multiplier * l_dist:
                dedup_decision = "unverified"
                reason = "insufficient_dominance_ratio"
            else:
                dedup_decision = "utc"
                reason = "verified_utc_dominant"
        else:
            if l_dist < min_req:
                dedup_decision = "unverified"
                reason = "insufficient_distinct_transitions"
            elif l_dist <= dominance_multiplier * u_dist:
                dedup_decision = "unverified"
                reason = "insufficient_dominance_ratio"
            else:
                dedup_decision = "local"
                reason = "verified_local_dominant"

    serialized_sources: List[Dict[str, Any]] = []
    for sname in sorted(per_source):
        s = per_source[sname]
        precs = sorted(s["precisions_observed"])
        serialized_sources.append(
            {
                "source": s["source"],
                "event_origin": s["event_origin"],
                "timestamp_semantics": s["timestamp_semantics"],
                "precision": precs[0] if len(precs) == 1 else ("|".join(precs) if precs else "untimed"),
                "line_count": s["line_count"],
                "timed_line_count": s["timed_line_count"],
                "observed_suffixes": sorted(s["suffixes_observed"]),
                "raw_first_timestamp": s["raw_first_timestamp"],
                "raw_last_timestamp": s["raw_last_timestamp"],
                "boot_or_session_boundaries": s["boot_or_session_boundaries"],
                "ingestion_lag": s["ingestion_lag"],
            }
        )

    stock_choice = stock_clock.get("clock") or "unverified"
    return {
        "sources": serialized_sources,
        "ledger_vote_audit": {
            "ledger_source": ledger_basename,
            "ledger_clock_caveat": "device_ledger_shares_host_system_clock",
            "anchor_tolerance_seconds": tol_s,
            "dominance_multiplier": dominance_multiplier,
            "device_offset_minutes": offset_min,
            "basis_distinguishable_by_offset": basis_distinguishable,
            "client_mark_observations": len(client_marks_detailed),
            "distinct_client_mark_times": len(distinct_client_mark_keys),
            "ledger_transition_rows": len(ledger_transition_rows),
            "distinct_ledger_transitions": len(deduped_ledger),
            "duplicate_ledger_rows_collapsed": duplicate_ledger_rows,
            "min_distinct_transitions_required": min_req,
            "utc_interpretation": utc_match,
            "local_interpretation": loc_match,
            "stock_clock_decision": stock_choice,
            "stock_anchors_utc": int(stock_clock.get("anchors_utc", 0)),
            "stock_anchors_local": int(stock_clock.get("anchors_local", 0)),
            "deduplicated_clock_decision": dedup_decision,
            "decision_changed_by_deduplication": (stock_choice != dedup_decision),
            "reason": reason,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
#  2. Ambiguity-Preserving Causal Edge & Candidate Policy
# ─────────────────────────────────────────────────────────────────────────────

def _finding_raw_earliest(finding: Any) -> Tuple[Optional[dt.datetime], Optional[str], Optional[str]]:
    ts: Optional[dt.datetime] = None
    if hasattr(finding, "timeline") and finding.timeline and getattr(finding.timeline, "first_seen", None):
        ts = finding.timeline.first_seen
    elif getattr(finding, "first_seen", None):
        ts = finding.first_seen
    if ts is None:
        return None, None, None
    matched = getattr(finding, "matched_lines", None) or []
    chosen: Optional[Tuple[str, str]] = None
    for item in matched:
        if isinstance(item, (tuple, list)) and len(item) >= 2:
            if chosen is None:
                chosen = (str(item[0]), str(item[1]))
            if _extract_timestamp(str(item[1])) == ts:
                chosen = (str(item[0]), str(item[1]))
                break
    if chosen is None:
        return ts, None, None
    return ts, os.path.basename(chosen[0]), chosen[1]


def _normalize_under_hypothesis(
    raw_ts: dt.datetime,
    src_base: Optional[str],
    line_text: Optional[str],
    *,
    is_client_src: bool,
    client_hypothesis: Optional[str],
    dev_offset: Optional[dt.timedelta],
) -> dt.datetime:
    """Map ``raw_ts`` to a comparable timestamp under ``client_hypothesis``:
      - ``"raw"``   : unnormalized raw digits (matches ``g00``/``g01``)
      - ``"utc"``   : client digits are UTC; non-client lines use explicit TZ or ``dev_offset``
      - ``"local"`` : client digits are local (``raw_ts - dev_offset``); non-client lines use explicit TZ or ``dev_offset``
    """
    if client_hypothesis is None or client_hypothesis == "raw" or dev_offset is None:
        return raw_ts
    if is_client_src:
        return raw_ts if client_hypothesis == "utc" else (raw_ts - dev_offset)
    if line_text:
        m_tz = _EXPLICIT_LINE_TZ_RE.search(line_text)
        if m_tz:
            if m_tz.group(1):
                return raw_ts
            sign = -1 if m_tz.group(2) == "-" else 1
            line_off = sign * dt.timedelta(
                hours=int(m_tz.group(3)), minutes=int(m_tz.group(4))
            )
            return raw_ts - line_off
    return raw_ts - dev_offset


def evaluate_ambiguity_aware_graph(
    findings: Sequence[Any],
    power_result: Optional[Dict[str, Any]] = None,
    clock_audit: Optional[Dict[str, Any]] = None,
    *,
    tolerance_seconds: float = 30.0,
    respect_sleep_isolation: bool = True,
    source_uncertainty_bounds: Optional[Dict[str, Tuple[float, float]]] = None,
) -> Dict[str, Any]:
    """Compare stock ``RootCauseCorrelator`` against the opt-in ambiguity-preserving
    policy without modifying stock ``Finding`` instances.

    ``source_uncertainty_bounds`` (optional): maps source basename (or ``"*"``)
    to ``(lower_offset_s, upper_offset_s)`` representing defensible additive
    uncertainty on that source's true event UTC timestamp ``[t + lo, t + hi]``.
    When omitted, no numeric bounds are manufactured.
    """
    tau = max(0.0, float(tolerance_seconds))
    stock_clock = (power_result or {}).get("clock") if power_result else None

    # 1. Run unmodified stock correlator for exact side-by-side comparison
    stock_cloned = _clone_findings_fresh(copy.deepcopy(list(findings)), keep_sleep=respect_sleep_isolation)
    stock_corr = RootCauseCorrelator(
        stock_cloned,
        clock_info=stock_clock,
        tolerance_seconds=tau,
        respect_sleep_isolation=respect_sleep_isolation,
    )
    stock_roots_f, stock_sec = stock_corr.correlate()
    stock_roots = sorted(f.id for f in stock_roots_f)
    stock_unexplained = sorted(f.id for f in stock_corr.unexplained)
    stock_sleep = sorted(f.id for f in stock_corr.sleep_time)

    audit = clock_audit or {"ledger_vote_audit": {}}
    vote_audit = audit.get("ledger_vote_audit") or {}
    dedup_clock = vote_audit.get("deduplicated_clock_decision") or "unverified"
    off_min = vote_audit.get("device_offset_minutes")
    dev_offset = dt.timedelta(minutes=int(off_min)) if off_min is not None else (
        stock_clock.get("offset") if isinstance((stock_clock or {}).get("offset"), dt.timedelta) else None
    )

    # Determine plausible client clock hypotheses:
    # - Verified ('utc' or 'local') under deduplicated audit -> singleton hypothesis
    # - Unverified with nonzero offset -> both 'utc' and 'local' remain plausible!
    # - Unverified with no offset suffix -> 'raw' only
    if dedup_clock in ("utc", "local"):
        hypotheses: Tuple[str, ...] = (dedup_clock,)
    elif dev_offset is not None and dev_offset != dt.timedelta(0):
        hypotheses = ("utc", "local")
    elif dev_offset == dt.timedelta(0):
        hypotheses = ("utc",)
    else:
        hypotheses = ("raw",)

    bounds_cfg = dict(source_uncertainty_bounds or {})
    for src_k, b_pair in bounds_cfg.items():
        if len(b_pair) != 2 or float(b_pair[0]) > float(b_pair[1]):
            raise ValueError(f"Invalid uncertainty bound for {src_k!r}: {b_pair}")

    ps_cfg = power_state_config() or {}
    client_re = re.compile(ps_cfg["client_logs"]) if ps_cfg.get("client_logs") else None

    def _is_client_src(base: Optional[str]) -> bool:
        if not base or not client_re:
            return False
        norm = normalize_archive_source_name(base)
        return bool(client_re.search(base) or (norm != base and client_re.search(norm)))

    f_map = {f.id: f for f in findings}
    earliest_info = {f.id: _finding_raw_earliest(f) for f in findings}

    edge_records: List[Dict[str, Any]] = []
    definitely_retained_effects: Set[str] = set()
    ambiguous_incoming_by_effect: Dict[str, List[str]] = collections.defaultdict(list)
    first_decision_changing_edge: Optional[Dict[str, Any]] = None

    stock_edge_map = {
        (e["cause"], e["effect"]): e for e in stock_corr.edge_diagnostics
    }

    for cause_id, effect_id in stock_corr.CAUSE_EFFECT_PAIRS:
        if cause_id not in f_map or effect_id not in f_map:
            continue
        c_f = f_map[cause_id]
        e_f = f_map[effect_id]
        stock_ev = stock_edge_map.get((cause_id, effect_id), {})

        if (
            respect_sleep_isolation
            and getattr(c_f, "sleep_time", False)
            and not getattr(e_f, "sleep_time", False)
        ):
            edge_records.append(
                {
                    "cause": cause_id,
                    "effect": effect_id,
                    "classification": "rejected_sleep_to_awake",
                    "stock_status": stock_ev.get("status", "rejected_sleep_to_awake"),
                    "stock_lead_time_s": stock_ev.get("lead_time_s"),
                    "leads_by_hypothesis_s": {},
                    "lead_lower_s": None,
                    "lead_upper_s": None,
                    "bounds_applied": False,
                    "fragile_near_tolerance": False,
                    "hypothesis_lead_spread_s": None,
                    "ambiguity_reason": None,
                }
            )
            continue

        c_ts, c_src, c_line = earliest_info[cause_id]
        e_ts, e_src, e_line = earliest_info[effect_id]

        if c_ts is None or e_ts is None:
            definitely_retained_effects.add(effect_id)
            edge_records.append(
                {
                    "cause": cause_id,
                    "effect": effect_id,
                    "classification": "untimed",
                    "stock_status": stock_ev.get("status", "retained"),
                    "stock_lead_time_s": None,
                    "leads_by_hypothesis_s": {},
                    "lead_lower_s": None,
                    "lead_upper_s": None,
                    "bounds_applied": False,
                    "fragile_near_tolerance": False,
                    "hypothesis_lead_spread_s": None,
                    "ambiguity_reason": "missing_timestamp",
                }
            )
            continue

        c_is_cli = _is_client_src(c_src)
        e_is_cli = _is_client_src(e_src)
        leads_by_hyp: Dict[str, float] = {}
        for hyp in hypotheses:
            c_norm = _normalize_under_hypothesis(
                c_ts, c_src, c_line, is_client_src=c_is_cli, client_hypothesis=hyp, dev_offset=dev_offset
            )
            e_norm = _normalize_under_hypothesis(
                e_ts, e_src, e_line, is_client_src=e_is_cli, client_hypothesis=hyp, dev_offset=dev_offset
            )
            leads_by_hyp[hyp] = round((e_norm - c_norm).total_seconds(), 3)

        c_bound = bounds_cfg.get(c_src or "") or bounds_cfg.get("*")
        e_bound = bounds_cfg.get(e_src or "") or bounds_cfg.get("*")
        has_explicit_bounds = (c_bound is not None) or (e_bound is not None)
        c_lo_off, c_hi_off = (float(c_bound[0]), float(c_bound[1])) if c_bound else (0.0, 0.0)
        e_lo_off, e_hi_off = (float(e_bound[0]), float(e_bound[1])) if e_bound else (0.0, 0.0)

        # Evaluate retention/inversion under each hypothesis (and explicit bounds when provided):
        # For a given hypothesis lead L, effect_lower - cause_upper = L + e_lo_off - c_hi_off
        # and effect_upper - cause_lower = L + e_hi_off - c_lo_off.
        hyp_lowers = [round(L + e_lo_off - c_hi_off, 3) for L in leads_by_hyp.values()]
        hyp_uppers = [round(L + e_hi_off - c_lo_off, 3) for L in leads_by_hyp.values()]

        # Only report numeric [lead_lower_s, lead_upper_s] when a single hypothesis is active
        # with explicit defensible bounds; never manufacture a fake continuous span across
        # discrete UTC-vs-local offset choices.
        if has_explicit_bounds and len(leads_by_hyp) == 1:
            lead_lower_s: Optional[float] = hyp_lowers[0]
            lead_upper_s: Optional[float] = hyp_uppers[0]
        else:
            lead_lower_s = None
            lead_upper_s = None

        all_retained = all(lo >= -tau for lo in hyp_lowers)
        all_inverted = all(hi < -tau for hi in hyp_uppers)

        hyp_vals = list(leads_by_hyp.values())
        hyp_spread = round(max(hyp_vals) - min(hyp_vals), 3) if len(hyp_vals) > 1 else 0.0

        ambiguity_reason: Optional[str] = None
        if all_retained:
            classification = "definitely_retained"
            definitely_retained_effects.add(effect_id)
        elif all_inverted:
            classification = "definitely_inverted"
        else:
            classification = "ambiguous"
            ambiguous_incoming_by_effect[effect_id].append(cause_id)
            if len(leads_by_hyp) > 1 and any(L >= -tau for L in hyp_vals) and any(L < -tau for L in hyp_vals):
                ambiguity_reason = "clock_interpretation_disagreement"
            else:
                ambiguity_reason = "uncertainty_interval_straddles_tolerance"

        fragile_tol = any(-tau <= lo < 0.0 for lo in hyp_lowers)
        rec = {
            "cause": cause_id,
            "effect": effect_id,
            "classification": classification,
            "stock_status": stock_ev.get("status"),
            "stock_lead_time_s": stock_ev.get("lead_time_s"),
            "leads_by_hypothesis_s": leads_by_hyp,
            "lead_lower_s": lead_lower_s,
            "lead_upper_s": lead_upper_s,
            "bounds_applied": has_explicit_bounds,
            "fragile_near_tolerance": fragile_tol,
            "hypothesis_lead_spread_s": hyp_spread if len(hyp_vals) > 1 else None,
            "ambiguity_reason": ambiguity_reason,
        }
        edge_records.append(rec)

        if first_decision_changing_edge is None and (
            classification == "ambiguous"
            or (stock_ev.get("status") == "rejected_inverted" and classification != "definitely_inverted")
            or (stock_ev.get("status") == "retained" and classification != "definitely_retained")
        ):
            first_decision_changing_edge = {
                "cause": cause_id,
                "effect": effect_id,
                "stock_status": stock_ev.get("status"),
                "opt_in_classification": classification,
                "reason": ambiguity_reason or "deduplicated_clock_changed_normalization",
                "leads_by_hypothesis_s": leads_by_hyp,
                "lead_lower_s": lead_lower_s,
                "lead_upper_s": lead_upper_s,
            }

    # Partition findings under the opt-in policy:
    # - Findings with >=1 definitely_retained (or untimed) incoming edge -> secondary
    # - Findings with NO definitely_retained incoming edge, >=1 ambiguous incoming edge ->
    #   declined time-based rejection, surfaced in `ambiguous_findings` (and `opt_in_review`),
    #   NOT asserted in `definitely_retained_roots` and NOT hidden in `secondary`!
    catalog_causes = {c for c, _ in stock_corr.CAUSE_EFFECT_PAIRS}
    catalog_effects = {e for _, e in stock_corr.CAUSE_EFFECT_PAIRS}

    opt_roots: List[str] = []
    opt_secondary: List[str] = []
    opt_ambiguous: List[str] = []
    opt_unexplained: List[str] = []
    opt_sleep: List[str] = []

    for f in findings:
        fid = f.id
        if fid in definitely_retained_effects:
            opt_secondary.append(fid)
        elif respect_sleep_isolation and getattr(f, "sleep_time", False):
            opt_sleep.append(fid)
        elif fid in ambiguous_incoming_by_effect:
            opt_ambiguous.append(fid)
        elif fid in catalog_causes:
            opt_roots.append(fid)
        elif fid in catalog_effects or str(getattr(f, "severity", "")).upper() in ("HIGH", "CRITICAL"):
            opt_unexplained.append(fid)
        else:
            opt_roots.append(fid)

    opt_roots.sort()
    opt_secondary.sort()
    opt_ambiguous.sort()
    opt_unexplained.sort()
    opt_sleep.sort()
    opt_review = sorted(set(opt_roots) | set(opt_ambiguous) | set(opt_unexplained))

    by_cat = collections.Counter(e["classification"] for e in edge_records)
    return {
        "tolerance_seconds": tau,
        "plausible_clock_hypotheses": list(hypotheses),
        "stock_output": {
            "roots": stock_roots,
            "secondary": sorted(stock_sec),
            "unexplained": stock_unexplained,
            "sleep_bucket": stock_sleep,
            "review": sorted(set(stock_roots) | set(stock_unexplained)),
        },
        "opt_in_output": {
            "definitely_retained_roots": opt_roots,
            "ambiguous_findings": opt_ambiguous,
            "ambiguous_caused_by": {
                k: sorted(v) for k, v in sorted(ambiguous_incoming_by_effect.items()) if k in opt_ambiguous
            },
            "secondary": opt_secondary,
            "unexplained": opt_unexplained,
            "sleep_bucket": opt_sleep,
            "review": opt_review,
        },
        "edge_counts": {
            "definitely_retained": by_cat.get("definitely_retained", 0),
            "definitely_inverted": by_cat.get("definitely_inverted", 0),
            "ambiguous": by_cat.get("ambiguous", 0),
            "untimed": by_cat.get("untimed", 0),
            "rejected_sleep_to_awake": by_cat.get("rejected_sleep_to_awake", 0),
        },
        "edges": edge_records,
        "first_decision_changing_edge": first_decision_changing_edge,
        "candidates_changed_vs_stock": (opt_roots != stock_roots) or bool(opt_ambiguous),
        "interval_disagreement_without_candidate_change": (
            (opt_roots == stock_roots)
            and not opt_ambiguous
            and any((e.get("hypothesis_lead_spread_s") or 0.0) > 0.0 for e in edge_records)
        ),
    }


def build_compact_clock_explanation(
    clock_audit: Dict[str, Any],
    graph_audit: Dict[str, Any],
) -> Dict[str, Any]:
    """Build a compact machine-readable summary of clock decision and edge sensitivity."""
    va = clock_audit["ledger_vote_audit"]
    return {
        "stock_clock": va["stock_clock_decision"],
        "audited_clock": va["deduplicated_clock_decision"],
        "reason": va["reason"],
        "distinct_votes": {
            "utc": va["utc_interpretation"]["distinct_transitions"],
            "local": va["local_interpretation"]["distinct_transitions"],
        },
        "duplicate_votes_collapsed": {
            "utc": va["utc_interpretation"]["duplicate_observations"],
            "local": va["local_interpretation"]["duplicate_observations"],
        },
        "plausible_hypotheses": graph_audit["plausible_clock_hypotheses"],
        "edge_counts": graph_audit["edge_counts"],
        "first_decision_changing_edge": graph_audit["first_decision_changing_edge"],
        "candidates_changed_vs_stock": graph_audit["candidates_changed_vs_stock"],
        "interval_disagreement_without_candidate_change": graph_audit[
            "interval_disagreement_without_candidate_change"
        ],
    }


# ─────────────────────────────────────────────────────────────────────────────
#  3. Offline Independent Reference Marker Evaluation (Compatible with timing.py)
# ─────────────────────────────────────────────────────────────────────────────

def _parse_utc_reference(iso_str: str) -> dt.datetime:
    # Python 3.10's fromisoformat() rejects a trailing "Z".
    parsed = dt.datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() != dt.timedelta(0):
        raise ValueError(f"Reference bound must carry explicit UTC (+00:00 / Z): {iso_str!r}")
    return parsed.replace(tzinfo=None)


def evaluate_independent_markers(
    rows: Sequence[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Adjudicate UTC-digit vs device-local timestamp basis from held-out reference markers.

    Distinguishes:
      - ``"utc"``          : only UTC-digit reading fits both ``pre`` and ``post`` bounds
      - ``"local"``        : only device-local reading fits both ``pre`` and ``post`` bounds
      - ``"ambiguous"``    : both readings fit all ``pre`` and ``post`` bounds (e.g. 0 offset)
      - ``"inconsistent"`` : neither reading fits all ``pre`` and ``post`` bounds
      - ``"insufficient"`` : missing ``pre`` or ``post`` marker coverage for that ``(episode, source, boot)``
    """
    groups: Dict[Tuple[str, str, str], List[Tuple[str, List[bool]]]] = collections.defaultdict(list)
    seen_markers: Set[Tuple[Tuple[str, str, str], str]] = set()
    details: List[Dict[str, Any]] = []

    for r in rows:
        if list(r.keys()) != MARKER_HEADER:
            raise ValueError(f"Marker columns must match {MARKER_HEADER}, got {list(r.keys())}")
        key = tuple(str(r[k]) for k in ("episode", "source", "boot"))
        for token in key:
            if not _PSEUDONYM_RE.fullmatch(token):
                raise ValueError(f"Invalid pseudonymous identifier in marker row: {token!r}")
        marker_id = str(r["marker"])
        if not _PSEUDONYM_RE.fullmatch(marker_id):
            raise ValueError(f"Invalid marker ID: {marker_id!r}")
        if (key, marker_id) in seen_markers:
            raise ValueError(f"Duplicate marker ID {marker_id!r} for {key}")
        seen_markers.add((key, marker_id))

        side = str(r["side"])
        if side not in ("pre", "post"):
            raise ValueError(f"Marker side must be 'pre' or 'post', got {side!r}")

        raw_t = dt.datetime.fromisoformat(str(r["raw_digits"]))
        off_min = int(r["suffix_minutes"])
        lo = _parse_utc_reference(str(r["lower_utc"]))
        hi = _parse_utc_reference(str(r["upper_utc"]))
        tol_ms = float(r["tolerance_ms"])
        if (
            raw_t.tzinfo is not None
            or not (-840 <= off_min <= 840)
            or hi < lo
            or not math.isfinite(tol_ms)
            or tol_ms < 0
        ):
            raise ValueError(f"Invalid marker numeric/timestamp values in row {marker_id!r}")

        def _gap_ms(cand: dt.datetime) -> float:
            return max(0.0, (lo - cand).total_seconds(), (cand - hi).total_seconds()) * 1000.0

        utc_gap = _gap_ms(raw_t)
        loc_gap = _gap_ms(raw_t - dt.timedelta(minutes=off_min))
        details.append(
            {
                "episode": key[0],
                "source": key[1],
                "boot": key[2],
                "marker": marker_id,
                "utc_gap_ms": utc_gap,
                "local_gap_ms": loc_gap,
            }
        )
        groups[key].append((side, [utc_gap <= tol_ms, loc_gap <= tol_ms]))

    choices: List[Dict[str, Any]] = []
    for key, g in groups.items():
        u_ok = all(v[0] for _, v in g)
        l_ok = all(v[1] for _, v in g)
        sides = {side for side, _ in g}
        if sides != {"pre", "post"}:
            decision = "insufficient"
        elif u_ok and l_ok:
            decision = "ambiguous"
        elif u_ok:
            decision = "utc"
        elif l_ok:
            decision = "local"
        else:
            decision = "inconsistent"
        choices.append(
            {
                "episode": key[0],
                "source": key[1],
                "boot": key[2],
                "markers": len(g),
                "decision": decision,
            }
        )
    return choices, details


def resolve_marker_basis_for_source(
    choices: Sequence[Dict[str, Any]],
    *,
    episode: str,
    target_source: str,
    boot: Optional[str] = None,
) -> Dict[str, Any]:
    """Look up the independently validated clock basis for ``target_source`` only.

    Enforces that probe-host offsets/markers NEVER validate a different vendor
    or system log source without matched markers for ``target_source`` itself.
    """
    ep_rows = [c for c in choices if c["episode"] == episode]
    matched = [
        c for c in ep_rows
        if c["source"] == target_source and (boot is None or c["boot"] == boot)
    ]
    if not matched:
        other_sources = sorted({c["source"] for c in ep_rows if c["source"] != target_source})
        return {
            "episode": episode,
            "source": target_source,
            "validated_basis": "unverified",
            "reason": (
                "probe_or_other_source_markers_cannot_transfer"
                if other_sources
                else "no_independent_markers_for_episode"
            ),
            "other_sources_present": other_sources,
        }
    decisions = {c["decision"] for c in matched}
    if len(decisions) == 1:
        only = next(iter(decisions))
        return {
            "episode": episode,
            "source": target_source,
            "validated_basis": only if only in ("utc", "local") else "unverified",
            "marker_decision": only,
            "reason": f"direct_source_markers_{only}",
            "boots_evaluated": sorted(c["boot"] for c in matched),
        }
    return {
        "episode": episode,
        "source": target_source,
        "validated_basis": "unverified",
        "marker_decision": "inconsistent_across_boots",
        "reason": "boot_segments_disagree",
        "boots_evaluated": sorted(c["boot"] for c in matched),
    }
