"""
Opt-in post-resume candidate review and conservative wake-persistence policy.

Preserves unmodified stock full Sift (``g11``) and the earlier prototype
``guard`` as separate comparators while providing a per-run, zero-global-state
post-resume review policy:

  - Inspects how ``sleep_share`` (default ``0.90``), inclusive ``wake_settle_s``
    (default ``10.0`` s), ``client_logs`` source scoping, ``untimed`` evidence,
    and ``rejected_sleep_to_awake`` edge filtering affect every candidate.
  - Measures persistence strictly from reliably timed **awake** hits
    (``ts > wake_end + wake_settle_s``) within the same post-return incident,
    never spanning earlier pre-wake sleep activity.
  - Checks contrary evidence before promoting a suppressed cause:
      1. Explicit recovery evidence (DSL ``_recovery_state == "recovered"`` or
         post-failure client service/connection/tunnel restoration lines).
      2. A better-supported active upstream cause ``U`` in ``CAUSE_EFFECT_PAIRS``
         with ``(U, candidate)`` present in the bundle.
  - Distinguishes nominated roots (``promote_persisting_root``) from
    review-only escalations (``escalate_review_only``) and uncorroborated lone
    early resets (``indeterminate_lone_early``), never relabeling an
    uncorroborated single hit as confirmed.
"""
from __future__ import annotations

import bisect
import collections
import copy
import dataclasses
import datetime as dt
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from . import power_model as _pm
from .ablation import _clone_findings_fresh
from .analysis import RootCauseCorrelator
from .product_config import power_state_config
from .timeline import _extract_timestamp
from .utils import normalize_archive_source_name

DEFAULT_RECOVERY_PATTERNS: Tuple[str, ...] = (
    r"\b(?:service|connection|tunnel)\s+(?:restored|established|recovered)\b",
    r"state\s+\[TUNNEL_FORWARDING\]\s+restored",
    r"Tunnel state changed:.*->\s*Connected\b",
    r"Server returned OK",
)


@dataclasses.dataclass(frozen=True)
class WakeReviewConfig:
    """Immutable per-run configuration for opt-in post-resume review.

    Never mutates ``power_model`` module globals.
    """

    wake_settle_s: float = 10.0
    sleep_share: float = 0.9
    tolerance_seconds: float = 30.0
    min_awake_hits: int = 2
    min_awake_span_s: float = 10.0
    max_post_wake_onset_s: float = 300.0
    escalate_single_awake_symptom_for_review: bool = True
    recovery_patterns: Tuple[str, ...] = DEFAULT_RECOVERY_PATTERNS

    def __post_init__(self) -> None:
        if self.wake_settle_s < 0:
            raise ValueError("wake_settle_s must be >= 0")
        if not (0.0 < self.sleep_share <= 1.0):
            raise ValueError("sleep_share must be in (0, 1]")
        if self.tolerance_seconds < 0:
            raise ValueError("tolerance_seconds must be >= 0")
        if self.min_awake_hits < 2:
            raise ValueError("min_awake_hits must be >= 2 for persistence")
        if self.min_awake_span_s < 0:
            raise ValueError("min_awake_span_s must be >= 0")
        if self.max_post_wake_onset_s <= 0:
            raise ValueError("max_post_wake_onset_s must be > 0")


def coerce_wake_review_config(
    spec: Union[bool, WakeReviewConfig, Dict[str, Any], None],
) -> Optional[WakeReviewConfig]:
    if spec is None or spec is False:
        return None
    if spec is True:
        return WakeReviewConfig()
    if isinstance(spec, WakeReviewConfig):
        return spec
    if isinstance(spec, dict):
        kw = dict(spec)
        if "recovery_patterns" in kw and isinstance(kw["recovery_patterns"], list):
            kw["recovery_patterns"] = tuple(str(x) for x in kw["recovery_patterns"])
        return WakeReviewConfig(**kw)
    raise TypeError(f"Unsupported wake_review configuration: {type(spec).__name__}")


def _state_at_per_run(
    intervals: Sequence[Tuple[dt.datetime, dt.datetime]],
    starts: Sequence[dt.datetime],
    ts: dt.datetime,
    wake_settle_s: float,
) -> Tuple[str, Optional[dt.datetime]]:
    """Pure per-run equivalent of ``PowerTimeline.state_at`` returning
    ``(state, enclosing_or_preceding_wake_end)`` without mutating ``WAKE_SETTLE_S``."""
    i = bisect.bisect_right(starts, ts) - 1
    if i >= 0:
        end = intervals[i][1]
        if ts <= end:
            return "asleep", end
        if (ts - end).total_seconds() <= wake_settle_s:
            return "waking", end
        return "awake", end
    return "awake", None


def _annotate_findings_per_run(
    findings: Sequence[Any],
    intervals: Sequence[Tuple[dt.datetime, dt.datetime]],
    cfg: WakeReviewConfig,
    client_re: Optional[re.Pattern],
) -> Tuple[List[Any], Dict[str, Dict[str, Any]]]:
    """Clone findings and compute per-hit power breakdown using ``cfg`` without
    mutating input ``Finding`` instances or module constants."""
    cloned: List[Any] = []
    hit_details: Dict[str, Dict[str, Any]] = {}
    starts = [s for s, _ in intervals]

    def _is_client(src: str) -> bool:
        if not client_re:
            return False
        base = os.path.basename(src)
        norm = normalize_archive_source_name(base)
        return bool(client_re.search(base) or (norm != base and client_re.search(norm)))

    for orig in findings:
        f = copy.copy(orig)
        f.is_root_cause = False
        f.is_secondary = False
        f.unexplained = False
        f.caused_findings = []
        f.sleep_time = False
        f.power_context = None

        ctx: collections.Counter = collections.Counter()
        all_timed: List[dt.datetime] = []
        awake_by_epoch: Dict[Optional[dt.datetime], List[dt.datetime]] = collections.defaultdict(list)
        waking_by_epoch: Dict[Optional[dt.datetime], List[dt.datetime]] = collections.defaultdict(list)
        asleep_by_epoch: Dict[Optional[dt.datetime], List[dt.datetime]] = collections.defaultdict(list)

        for src, line in getattr(f, "matched_lines", None) or []:
            is_cli = _is_client(src)
            if intervals:
                if is_cli:
                    ts = _pm._head_ts(line)
                    if ts is not None:
                        state, wake_ref = _state_at_per_run(intervals, starts, ts, cfg.wake_settle_s)
                        all_timed.append(ts)
                        if state == "awake":
                            awake_by_epoch[wake_ref].append(ts)
                        elif state == "waking":
                            waking_by_epoch[wake_ref].append(ts)
                        elif state == "asleep":
                            asleep_by_epoch[wake_ref].append(ts)
                    else:
                        state = "untimed"
                else:
                    # Non-client logs are untimed for sleep tagging in power_model,
                    # though they may still carry timestamps for non-sleep correlation.
                    state = "untimed"
                    ts_other = _extract_timestamp(line)
                    if ts_other is not None:
                        all_timed.append(ts_other)
                        st_o, w_o = _state_at_per_run(intervals, starts, ts_other, cfg.wake_settle_s)
                        if st_o == "awake":
                            awake_by_epoch[w_o].append(ts_other)
                ctx[state] += 1
            else:
                ts_any = _pm._head_ts(line) if is_cli else _extract_timestamp(line)
                if ts_any is not None:
                    all_timed.append(ts_any)
                    awake_by_epoch[None].append(ts_any)
                    ctx["awake"] += 1
                else:
                    ctx["untimed"] += 1

        total_hits = sum(ctx.values())
        sleep_waking = ctx["asleep"] + ctx["waking"]
        share = round(sleep_waking / total_hits, 4) if total_hits > 0 else 0.0
        if intervals and (set(ctx) - {"untimed"}):
            f.power_context = {k: v for k, v in ctx.items() if v > 0}
            f.sleep_time = (sleep_waking / total_hits) >= cfg.sleep_share

        all_sorted = sorted(set(all_timed))
        awake_all_sorted = sorted({t for ts_list in awake_by_epoch.values() for t in ts_list})
        hit_details[f.id] = {
            "asleep": ctx["asleep"],
            "waking": ctx["waking"],
            "awake": ctx["awake"],
            "untimed": ctx["untimed"],
            "total": total_hits,
            "sleep_plus_waking_share": share,
            "tagged_sleep_time": bool(f.sleep_time),
            "all_distinct_times": all_sorted,
            "all_hits_span_s": (
                round((all_sorted[-1] - all_sorted[0]).total_seconds(), 3)
                if len(all_sorted) >= 2
                else 0.0
            ),
            "awake_distinct_times": awake_all_sorted,
            "awake_hits_span_s": (
                round((awake_all_sorted[-1] - awake_all_sorted[0]).total_seconds(), 3)
                if len(awake_all_sorted) >= 2
                else 0.0
            ),
            "awake_by_wake_epoch": {k: sorted(set(v)) for k, v in awake_by_epoch.items()},
            "waking_by_wake_epoch": {k: sorted(set(v)) for k, v in waking_by_epoch.items()},
            "asleep_by_wake_epoch": {k: sorted(set(v)) for k, v in asleep_by_epoch.items()},
        }
        cloned.append(f)

    return cloned, hit_details


def _scan_post_wake_client_activity_and_recovery(
    all_lines: Sequence[Tuple[str, str]],
    intervals: Sequence[Tuple[dt.datetime, dt.datetime]],
    cfg: WakeReviewConfig,
    client_re: Optional[re.Pattern],
) -> Tuple[Dict[Optional[dt.datetime], List[dt.datetime]], List[Tuple[dt.datetime, str, str]]]:
    """Scan client logs for (1) ordinary awake activity timestamps per wake epoch
    and (2) explicit recovery lines ``(timestamp, source_basename, line_excerpt)``."""
    starts = [s for s, _ in intervals]
    rec_re = re.compile("|".join(f"(?:{p})" for p in cfg.recovery_patterns), re.IGNORECASE) if cfg.recovery_patterns else None

    awake_client_seconds: Dict[Optional[dt.datetime], Set[dt.datetime]] = collections.defaultdict(set)
    recovery_events: List[Tuple[dt.datetime, str, str]] = []

    for src, line in all_lines:
        base = os.path.basename(src) if src else ""
        norm = normalize_archive_source_name(base)
        is_cli = bool(client_re and (client_re.search(base) or (norm != base and client_re.search(norm))))
        ts = _pm._head_ts(line) if is_cli else _extract_timestamp(line)
        if ts is None:
            continue
        state, wake_ref = _state_at_per_run(intervals, starts, ts, cfg.wake_settle_s) if intervals else ("awake", None)
        if is_cli and state == "awake":
            awake_client_seconds[wake_ref].add(ts)
        if rec_re is not None and rec_re.search(line):
            recovery_events.append((ts, base, line.strip()[:140]))

    return (
        {k: sorted(v) for k, v in awake_client_seconds.items()},
        sorted(recovery_events, key=lambda r: r[0]),
    )


def _compute_old_guard(
    g10_roots: Sequence[str],
    g11_roots: Sequence[str],
    g10_edges: Sequence[Dict[str, Any]],
    findings_cfg: Sequence[Any],
    hit_details: Dict[str, Dict[str, Any]],
    catalog_edges: Set[Tuple[str, str]],
) -> Tuple[List[str], List[str]]:
    """Exact reproduction of the archived prototype ``guard`` comparator."""
    lost = set(g10_roots) - set(g11_roots)
    rescue: Set[str] = set()
    for a in lost:
        for b in findings_cfg:
            if (a, b.id) not in catalog_edges or getattr(b, "sleep_time", False):
                continue
            ev = next(
                (e for e in g10_edges if e["cause"] == a and e["effect"] == b.id),
                None,
            )
            if (
                not ev
                or ev["status"] != "retained"
                or ev["lead_time_s"] is None
                or ev["lead_time_s"] < 0
            ):
                continue
            awake_cnt = (getattr(b, "power_context", None) or {}).get("awake", 0)
            hd_b = hit_details[b.id]
            # Old guard used len(all_distinct_times) >= 2 and all_hits_span_s >= 10,
            # without checking recovery or upstream active causes!
            if (
                awake_cnt >= 2
                and len(hd_b["all_distinct_times"]) >= 2
                and hd_b["all_hits_span_s"] >= 10.0
            ):
                rescue.add(a)
    return sorted(rescue | set(g11_roots)), sorted(rescue)


def evaluate_post_resume_policy(
    findings: Sequence[Any],
    all_lines: Sequence[Tuple[str, str]],
    power_result: Optional[Dict[str, Any]] = None,
    *,
    config: Optional[WakeReviewConfig] = None,
) -> Dict[str, Any]:
    """Evaluate stock ``g11``, prototype ``old_guard``, and the conservative
    post-resume policy under ``config`` without mutating ``findings`` or globals."""
    cfg = config or WakeReviewConfig()
    ps_cfg = power_state_config() or {}
    client_re = re.compile(ps_cfg["client_logs"]) if ps_cfg.get("client_logs") else None

    intervals: List[Tuple[dt.datetime, dt.datetime]] = (
        list(power_result["timeline"].intervals)
        if (power_result and power_result.get("timeline") is not None)
        else []
    )
    clock_info = (power_result or {}).get("clock") if power_result else None
    cal_clock = (clock_info or {}).get("clock")

    # 1. Pure unmodified stock g11 (using existing findings tags and default constants)
    stock_f = _clone_findings_fresh(copy.deepcopy(list(findings)), keep_sleep=True)
    stock_corr = RootCauseCorrelator(
        stock_f,
        clock_info=clock_info,
        tolerance_seconds=30.0,
        respect_sleep_isolation=True,
    )
    stock_rc, stock_sec = stock_corr.correlate()
    stock_g11_roots = sorted(f.id for f in stock_rc)
    stock_g11_unexplained = sorted(f.id for f in stock_corr.unexplained)
    stock_g11_sleep = sorted(f.id for f in stock_corr.sleep_time)

    # 2. Per-run annotated findings for cfg (matches stock identically under default WakeReviewConfig)
    cfg_findings, hit_details = _annotate_findings_per_run(findings, intervals, cfg, client_re)
    f_g11 = _clone_findings_fresh(copy.deepcopy(cfg_findings), keep_sleep=True)
    c_g11 = RootCauseCorrelator(
        f_g11,
        clock_info=clock_info,
        tolerance_seconds=cfg.tolerance_seconds,
        respect_sleep_isolation=True,
    )
    rc_11, sec_11 = c_g11.correlate()
    g11_roots = sorted(f.id for f in rc_11)
    g11_unexplained = sorted(f.id for f in c_g11.unexplained)
    g11_sleep = sorted(f.id for f in c_g11.sleep_time)
    g11_sec = sorted(sec_11)

    f_g10 = _clone_findings_fresh(copy.deepcopy(cfg_findings), keep_sleep=False)
    c_g10 = RootCauseCorrelator(
        f_g10,
        clock_info=clock_info,
        tolerance_seconds=cfg.tolerance_seconds,
        respect_sleep_isolation=False,
    )
    rc_10, sec_10 = c_g10.correlate()
    g10_roots = sorted(f.id for f in rc_10)

    catalog_edges = set(c_g11.CAUSE_EFFECT_PAIRS)
    old_guard_roots, old_guard_rescued = _compute_old_guard(
        g10_roots, g11_roots, c_g10.edge_diagnostics, cfg_findings, hit_details, catalog_edges
    )

    # 3. Conservative post-resume policy evaluation
    awake_client_by_epoch, recovery_events = _scan_post_wake_client_activity_and_recovery(
        all_lines, intervals, cfg, client_re
    )
    cfg_f_map = {f.id: f for f in cfg_findings}
    lost_vs_g10 = set(g10_roots) - set(g11_roots)

    def _role_in_g11(fid: str) -> str:
        if fid in g11_roots:
            return "root"
        if fid in g11_unexplained:
            return "unexplained"
        if fid in g11_sleep:
            return "sleep_bucket"
        if fid in g11_sec:
            return "secondary"
        return "absent"

    promoted_roots: Set[str] = set()
    review_only_escalations: Set[str] = set()
    inspections: List[Dict[str, Any]] = []

    for f in sorted(cfg_findings, key=lambda x: x.id):
        fid = f.id
        hd = hit_details[fid]
        orig_role = _role_in_g11(fid)
        in_g10_roots = fid in g10_roots
        rej_effects = sorted(
            e["effect"]
            for e in c_g11.edge_diagnostics
            if e["cause"] == fid and e["status"] == "rejected_sleep_to_awake"
        )

        # Inspect every finding that has sleep/waking activity, untimed hits affecting share,
        # rejected sleep-to-awake edges, or was nominated/lost around wake.
        if not (
            hd["asleep"] > 0
            or hd["waking"] > 0
            or hd["untimed"] > 0
            or rej_effects
            or fid in lost_vs_g10
            or orig_role == "root"
        ):
            continue

        t_conf = (
            f"verified_{cal_clock}"
            if cal_clock in ("utc", "local")
            else ("unverified_same_source_awake" if hd["awake"] > 0 else "unverified_clock")
        )

        if orig_role == "root":
            inspections.append(
                {
                    "finding_id": fid,
                    "original_state_g11": orig_role,
                    "was_root_in_g10": in_g10_roots,
                    "proposed_action": "keep_nominated_root",
                    "nominated_as_root": True,
                    "review_only_escalation": False,
                    "hit_breakdown": {
                        k: hd[k]
                        for k in ("asleep", "waking", "awake", "untimed", "total", "sleep_plus_waking_share")
                    },
                    "sleep_to_awake_rejected_effects": rej_effects,
                    "supporting_event_ids": [],
                    "timing_confidence": t_conf,
                    "persistence": {
                        "cause_awake_hits": len(hd["awake_distinct_times"]),
                        "cause_awake_span_s": hd["awake_hits_span_s"],
                        "corroborating_awake_hits": 0,
                        "corroborating_awake_span_s": 0.0,
                        "old_guard_all_hits_span_s": hd["all_hits_span_s"],
                    },
                    "recovery_evidence": {
                        "recovered": getattr(f, "_recovery_state", None) == "recovered",
                        "dsl_recovery_state": getattr(f, "_recovery_state", None),
                        "log_recovery_after_last_hit": False,
                        "recovery_excerpt": None,
                    },
                    "reason": (
                        f"Retained in stock g11 (sleep+waking share {hd['sleep_plus_waking_share']:.2f} "
                        f"< {cfg.sleep_share:.2f} or all hits after +{cfg.wake_settle_s:g}s wake allowance)."
                    ),
                }
            )
            continue

        if fid not in lost_vs_g10:
            inspections.append(
                {
                    "finding_id": fid,
                    "original_state_g11": orig_role,
                    "was_root_in_g10": False,
                    "proposed_action": "keep_non_root_partition",
                    "nominated_as_root": False,
                    "review_only_escalation": False,
                    "hit_breakdown": {
                        k: hd[k]
                        for k in ("asleep", "waking", "awake", "untimed", "total", "sleep_plus_waking_share")
                    },
                    "sleep_to_awake_rejected_effects": rej_effects,
                    "supporting_event_ids": [],
                    "timing_confidence": t_conf,
                    "persistence": {
                        "cause_awake_hits": len(hd["awake_distinct_times"]),
                        "cause_awake_span_s": hd["awake_hits_span_s"],
                        "corroborating_awake_hits": 0,
                        "corroborating_awake_span_s": 0.0,
                        "old_guard_all_hits_span_s": hd["all_hits_span_s"],
                    },
                    "recovery_evidence": {
                        "recovered": getattr(f, "_recovery_state", None) == "recovered",
                        "dsl_recovery_state": getattr(f, "_recovery_state", None),
                        "log_recovery_after_last_hit": False,
                        "recovery_excerpt": None,
                    },
                    "reason": f"Not a root candidate even without sleep isolation (g10 role prevented root nomination; g11={orig_role}).",
                }
            )
            continue

        # Candidate `fid` WAS a root in g10 and WAS suppressed by sleep isolation in g11!
        # Check contrary evidence 1: Active upstream cause U with (U, fid) in catalog
        upstream_active = sorted(
            u_id
            for u_id, eff_id in catalog_edges
            if eff_id == fid
            and u_id in cfg_f_map
            and not getattr(cfg_f_map[u_id], "sleep_time", False)
            and (u_id in g11_roots or u_id in g11_sec)
        )

        # Gather same-incident awake persistence on (a) directly linked awake effects B
        # within the SPECIFIC wake epoch(s) where `fid` fired (never across later sleep
        # cycles or unrelated daytime incidents hours after wake) and (b) `fid` itself.
        relevant_wake_epochs = set(hd["waking_by_wake_epoch"].keys()) | set(
            hd["asleep_by_wake_epoch"].keys()
        )
        if not intervals and not relevant_wake_epochs:
            relevant_wake_epochs = {None}

        corroborating_effects: List[str] = []
        best_corr_hits = 0
        best_corr_span = 0.0
        single_awake_effects: List[str] = []
        latest_incident_failure_ts: Optional[dt.datetime] = (
            hd["all_distinct_times"][-1] if hd["all_distinct_times"] else None
        )

        for b in cfg_findings:
            if (fid, b.id) not in catalog_edges or getattr(b, "sleep_time", False):
                continue
            ev10 = next(
                (e for e in c_g10.edge_diagnostics if e["cause"] == fid and e["effect"] == b.id),
                None,
            )
            if (
                not ev10
                or ev10["status"] != "retained"
                or ev10["lead_time_s"] is None
                or ev10["lead_time_s"] < 0
            ):
                continue
            hd_b = hit_details[b.id]
            for w_ep, b_awake_ts in hd_b["awake_by_wake_epoch"].items():
                if w_ep not in relevant_wake_epochs or not b_awake_ts:
                    continue
                if w_ep is not None and (b_awake_ts[0] - w_ep).total_seconds() > cfg.max_post_wake_onset_s:
                    continue
                cause_ep_times = sorted(
                    hd["asleep_by_wake_epoch"].get(w_ep, []) + hd["waking_by_wake_epoch"].get(w_ep, [])
                )
                if cause_ep_times and any(cause_ep_times[-1] < r[0] < b_awake_ts[0] for r in recovery_events):
                    continue
                if latest_incident_failure_ts is None or b_awake_ts[-1] > latest_incident_failure_ts:
                    latest_incident_failure_ts = b_awake_ts[-1]
                if len(b_awake_ts) >= cfg.min_awake_hits:
                    span_b = round((b_awake_ts[-1] - b_awake_ts[0]).total_seconds(), 3)
                    if span_b >= cfg.min_awake_span_s:
                        corroborating_effects.append(b.id)
                        if (len(b_awake_ts), span_b) > (best_corr_hits, best_corr_span):
                            best_corr_hits = len(b_awake_ts)
                            best_corr_span = span_b
                    else:
                        single_awake_effects.append(b.id)
                elif len(b_awake_ts) == 1:
                    single_awake_effects.append(b.id)

        # Pathway 2: Cause itself recurs reliably across awake time in the same post-wake epoch
        cause_self_persists = False
        best_self_awake_hits = 0
        best_self_awake_span = 0.0
        for w_ep, a_awake_ts in hd["awake_by_wake_epoch"].items():
            if len(a_awake_ts) >= cfg.min_awake_hits:
                sp = round((a_awake_ts[-1] - a_awake_ts[0]).total_seconds(), 3)
                has_ordinary_client = len(awake_client_by_epoch.get(w_ep, [])) >= cfg.min_awake_hits
                if sp >= cfg.min_awake_span_s and has_ordinary_client:
                    cause_self_persists = True
                    if (len(a_awake_ts), sp) > (best_self_awake_hits, best_self_awake_span):
                        best_self_awake_hits = len(a_awake_ts)
                        best_self_awake_span = sp

        # Contrary evidence 2: Explicit recovery after the latest failure timestamp
        dsl_rec = getattr(f, "_recovery_state", None) == "recovered"
        post_fail_rec = next(
            (
                r for r in recovery_events
                if latest_incident_failure_ts is not None and r[0] > latest_incident_failure_ts
            ),
            None,
        )
        has_recovery = bool(dsl_rec or post_fail_rec is not None)

        corroborating_effects = sorted(set(corroborating_effects))
        single_awake_effects = sorted(set(single_awake_effects) - set(corroborating_effects))

        if upstream_active:
            action = "keep_suppressed_upstream_explained"
            nom_root = False
            rev_esc = False
            support_ids = upstream_active
            reason = (
                f"Contrary upstream cause {', '.join(upstream_active)} is already active in g11 "
                f"and links to {fid}; suppressed to prevent duplicate class inflation."
            )
        elif has_recovery:
            action = "keep_suppressed_recovered"
            nom_root = False
            rev_esc = False
            support_ids = corroborating_effects or single_awake_effects
            reason = (
                "Explicit recovery evidence observed after last post-wake failure; "
                "historical pre-recovery fault not nominated as ongoing impairment."
            )
        elif corroborating_effects or cause_self_persists:
            action = "promote_persisting_root"
            nom_root = True
            rev_esc = False
            promoted_roots.add(fid)
            support_ids = corroborating_effects if corroborating_effects else [fid]
            if corroborating_effects:
                reason = (
                    f"Directly linked awake symptom {', '.join(corroborating_effects)} persisted across "
                    f"{best_corr_hits} awake hits spanning {best_corr_span:.1f}s with no recovery."
                )
            else:
                reason = (
                    f"Cause {fid} itself persisted across {best_self_awake_hits} awake hits "
                    f"spanning {best_self_awake_span:.1f}s after wake settle alongside ordinary client activity."
                )
        elif single_awake_effects and cfg.escalate_single_awake_symptom_for_review:
            action = "escalate_review_only"
            nom_root = False
            rev_esc = True
            review_only_escalations.add(fid)
            support_ids = single_awake_effects
            reason = (
                f"Early post-wake {fid} preceded single awake symptom {', '.join(single_awake_effects)} "
                f"without >= {cfg.min_awake_hits} repeated awake hits; surfaced for review only (indeterminate persistence)."
            )
        elif hd["waking"] > 0 and hd["asleep"] == 0:
            action = "indeterminate_lone_early"
            nom_root = False
            rev_esc = False
            support_ids = []
            reason = (
                f"Lone early hit within +{cfg.wake_settle_s:g}s wake allowance with no repeated "
                f"linked awake corroboration; unconfirmed persistence kept out of nominated roots."
            )
        else:
            action = "keep_suppressed_sleep_only"
            nom_root = False
            rev_esc = False
            support_ids = []
            reason = "Confined to suspend/dark-wake activity with no post-settle awake corroboration."

        inspections.append(
            {
                "finding_id": fid,
                "original_state_g11": orig_role,
                "was_root_in_g10": True,
                "proposed_action": action,
                "nominated_as_root": nom_root,
                "review_only_escalation": rev_esc,
                "hit_breakdown": {
                    k: hd[k]
                    for k in ("asleep", "waking", "awake", "untimed", "total", "sleep_plus_waking_share")
                },
                "sleep_to_awake_rejected_effects": rej_effects,
                "supporting_event_ids": support_ids,
                "timing_confidence": t_conf,
                "persistence": {
                    "cause_awake_hits": len(hd["awake_distinct_times"]),
                    "cause_awake_span_s": hd["awake_hits_span_s"],
                    "corroborating_awake_hits": best_corr_hits,
                    "corroborating_awake_span_s": best_corr_span,
                    "old_guard_all_hits_span_s": hd["all_hits_span_s"],
                },
                "recovery_evidence": {
                    "recovered": has_recovery,
                    "dsl_recovery_state": getattr(f, "_recovery_state", None),
                    "log_recovery_after_last_hit": post_fail_rec is not None,
                    "recovery_excerpt": post_fail_rec[2] if post_fail_rec else None,
                },
                "reason": reason,
            }
        )

    new_nominated_roots = sorted(set(g11_roots) | promoted_roots)
    review_only_sorted = sorted(review_only_escalations - set(new_nominated_roots))
    # Any unexplained symptom now explained by a promoted persisting root leaves unexplained in the policy view:
    explained_by_promoted = {
        b_id
        for a_id in promoted_roots
        for (c_id, b_id) in catalog_edges
        if c_id == a_id
    }
    policy_unexplained = sorted(set(g11_unexplained) - explained_by_promoted)
    operator_queue = sorted(set(new_nominated_roots) | set(policy_unexplained) | set(review_only_sorted))

    return {
        "config": dataclasses.asdict(cfg),
        "comparators": {
            "stock_g11": {
                "nominated_roots": stock_g11_roots,
                "unexplained": stock_g11_unexplained,
                "sleep_bucket": stock_g11_sleep,
                "operator_review_queue": sorted(set(stock_g11_roots) | set(stock_g11_unexplained)),
            },
            "timing_only_g10": {
                "nominated_roots": g10_roots,
            },
            "old_guard": {
                "nominated_roots": old_guard_roots,
                "rescued_roots": old_guard_rescued,
            },
            "conservative_wake_policy": {
                "nominated_roots": new_nominated_roots,
                "promoted_persisting_roots": sorted(promoted_roots),
                "review_only_escalations": review_only_sorted,
                "unexplained": policy_unexplained,
                "operator_review_queue": operator_queue,
                "added_review_only_count": len(review_only_sorted),
            },
        },
        "candidate_inspections": inspections,
    }
