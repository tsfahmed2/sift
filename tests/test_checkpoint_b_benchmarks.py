"""Checkpoint B Section 7 regression suite:
- Four-product counterfactual ablation controls (SASE, Linux + OTLP,
  Palo Alto GlobalProtect, Edge IoT) and two healthy zero-finding controls.
- Exact SASE dark-wake raw burst span (12 bursts x 4 s = 48 s, 48 sleep hits
  in 29,567 s overnight suspend) vs. PowerTimeline estimator (15 windows /
  51 s estimated across 31,967 s total suspended time, including 3 x 1 s
  zero-duration suspend-entry marks).
- Prefilter benchmark determinism, reference equivalence, and positive-control
  discrepancy detection.
"""
from __future__ import annotations

import pytest
from pathlib import Path

import sift
from experiments.generate_empirical_figure import _audit_sase_wake_windows
from experiments.run_prefilter_benchmark import (
    compare_rule_outcomes,
    run_benchmark,
    verify_positive_control_catches_discrepancy,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("bundle_rel,prod_rel,exp_findings,exp_hits,exp_root,exp_five_counts,exp_uncal_sleep", [
    ("examples/sase_darkwake_bundle", None, 6, 57, ["ZIA-010"], [1, 2, 1, 3, 6], 1),
    ("examples/linux_systemd_bundle", "examples/linux_systemd_product", 7, 21, ["LNX-NET-002"], [1, 2, 2, 5, 7], 1),
    ("examples/palo_alto_gp_bundle", "examples/palo_alto_gp_product", 8, 25, ["PAN-GP-010"], [1, 2, 2, 6, 8], 1),
    ("examples/iot_gateway_bundle", "examples/iot_gateway_product", 3, 7, ["EDGE-001"], [1, 1, 1, 3, 3], 0),
])
def test_historical_four_product_ablation_controls_and_uncalibrated_sleep_retention(
    bundle_rel: str,
    prod_rel: str | None,
    exp_findings: int,
    exp_hits: int,
    exp_root: list[str],
    exp_five_counts: list[int],
    exp_uncal_sleep: int,
):
    res = sift.run_ablation(
        str(REPO_ROOT / bundle_rel),
        product_dir=str(REPO_ROOT / prod_rel) if prod_rel else None,
    )
    conds = res["conditions"]
    assert [c["condition"] for c in conds] == [
        "full_sift",
        "no_power_isolation",
        "uncalibrated_clock",
        "flat_no_causal_dag",
        "naive_stateless_alerts",
    ]
    assert conds[0]["total_findings"] == exp_findings
    assert conds[0]["total_hits"] == exp_hits
    assert conds[0]["root_cause_ids"] == exp_root
    assert [c["root_cause_count"] for c in conds] == exp_five_counts
    # Condition 3 retains calibrated PowerTimeline sleep annotations
    assert conds[2]["sleep_cycle_count"] == exp_uncal_sleep
    # Conditions 4 and 5 are explicitly flagged as flat rule alert counts
    assert [c["counts_are_flat_alerts"] for c in conds] == [False, False, False, True, True]


def test_healthy_controls_yield_zero_findings():
    r_lnx = sift.analyze_bundle(
        str(REPO_ROOT / "examples" / "linux_healthy_bundle"),
        product_dir=str(REPO_ROOT / "examples" / "linux_systemd_product"),
    )
    r_gp = sift.analyze_bundle(
        str(REPO_ROOT / "examples" / "palo_alto_gp_healthy_bundle"),
        product_dir=str(REPO_ROOT / "examples" / "palo_alto_gp_product"),
    )
    assert r_lnx["findings"] == []
    assert r_gp["findings"] == []


def test_sase_overnight_raw_burst_spans_vs_powertimeline_estimator_accounting():
    audit = _audit_sase_wake_windows()
    # Clock calibration: 6 UTC anchors, 0 local anchors
    assert audit["clock"]["client_log_clock"] == "utc"
    assert audit["clock"]["anchors_utc"] == 6
    assert audit["clock"]["anchors_local"] == 0

    # 48 hits on 3 sleep-tagged rules (MAC-057: 24, MAC-064: 12, MAC-065: 12);
    # MAC-057 alone enters exclusive sleep bucket W while MAC-064/065 enter S.
    assert audit["sleep_tagged_rule_ids"] == ["MAC-057", "MAC-064", "MAC-065"]
    assert audit["sleep_tagged_hit_count"] == 48
    assert audit["exclusive_sleep_bucket_ids"] == ["MAC-057"]

    # Interval 1 (overnight 01:37:03 -> 09:49:50 UTC = 29,567 s):
    # 12 observed 4-second bursts (= 48 s raw span) + 1 zero-duration entry mark = 13 estimator windows (49 s)
    ivs = audit["per_interval_breakdown"]
    assert len(ivs) == 3
    assert ivs[0]["duration_seconds"] == 29567.0
    assert ivs[0]["observed_nonzero_burst_count"] == 12
    assert ivs[0]["zero_duration_suspend_entry_marks"] == 1
    assert ivs[0]["estimator_window_count"] == 13
    assert ivs[0]["observed_raw_burst_seconds"] == 48.0
    assert ivs[0]["estimator_active_seconds"] == 49.0

    # Intervals 2 & 3 (two 1,200 s daytime calibration suspends): 0 bursts + 1 entry mark each (1 s est. each)
    for daytime_iv in (ivs[1], ivs[2]):
        assert daytime_iv["duration_seconds"] == 1200.0
        assert daytime_iv["observed_nonzero_burst_count"] == 0
        assert daytime_iv["zero_duration_suspend_entry_marks"] == 1
        assert daytime_iv["estimator_window_count"] == 1
        assert daytime_iv["observed_raw_burst_seconds"] == 0.0
        assert daytime_iv["estimator_active_seconds"] == 1.0

    # Totals across all 3 suspends: 31,967 s total, 12 observed bursts / 48 s raw vs. 15 windows / 51 s estimated
    assert audit["total_suspended_seconds"] == 31967.0
    assert audit["total_observed_nonzero_bursts"] == 12
    assert audit["total_observed_raw_burst_seconds"] == 48.0
    assert audit["total_zero_duration_entry_marks"] == 3
    assert audit["powertimeline_estimator_wake_windows"] == 15
    assert audit["powertimeline_estimator_run_seconds"] == 51.0


def test_prefilter_benchmark_positive_control_and_deterministic_repeatability():
    assert verify_positive_control_catches_discrepancy() is True
    assert compare_rule_outcomes({"R1": {"fired": False}}, {"R1": {"fired": True}}) != []

    r1 = run_benchmark(total_lines=600, seed=20260609, verify=True)
    r2 = run_benchmark(total_lines=600, seed=20260609, verify=False)

    # Excluding timing_ms and verification.verified/rules_compared, deterministic measurements match 100%
    for key in ("provenance", "generator", "catalog", "line_vs_event_accounting", "candidate_stages"):
        assert r1[key] == r2[key]
    assert r1["verification"]["fired_hit_counts"] == {
        "MAC-057": 24,
        "MAC-064": 12,
        "MAC-065": 12,
        "ZIA-003": 4,
        "ZIA-009": 4,
        "ZIA-010": 1,
    }
