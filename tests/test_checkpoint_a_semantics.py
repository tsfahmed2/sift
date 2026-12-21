"""Checkpoint A Section 3 regression suite: clock calibration, power/sleep
isolation, causal dependency graph partitioning, cross-source temporal
normalization, and burst/ablation boundary controls.

Note: The earlier external 7-power-replay / 6-offset-comparison / 18-sensor
package was not supplied in this checkout; these public synthetic controls
and experiments/run_sensor_grid.py exercise every boundary directly.
"""
from __future__ import annotations

import datetime as dt
import json
import sqlite3
from pathlib import Path
from typing import List, Tuple

import pytest

import sift
from zscaler_analyzer import power_model as pm
from zscaler_analyzer.analysis import Finding, RootCauseCorrelator
from zscaler_analyzer.detection_dsl import evaluate_detection, lines_to_events

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_finding(
    fid: str,
    severity: str = "HIGH",
    matched_lines: List[Tuple[str, str]] | None = None,
) -> Finding:
    lines = matched_lines if matched_lines is not None else []
    return Finding(
        issue_def={
            "id": fid,
            "name": f"Rule {fid}",
            "severity": severity,
            "category": "Test",
            "description": f"Test finding {fid}",
            "fixes": ["Fix it"],
        },
        matched_lines=lines,
    )


def test_distinct_timing_constants_and_timeline_merge_and_prewake_guards():
    assert pm.ANCHOR_TOLERANCE_S == 5
    assert pm.INTERVAL_MERGE_GAP_S == 5
    assert pm.PRE_WAKE_GUARD_S == 5
    assert pm.WAKE_SETTLE_S == 10
    assert pm.SLEEP_SHARE == 0.9

    t0 = dt.datetime(2026, 6, 10, 1, 0, 0)
    # Merge gap <= 5s merges; 6s stays two distinct intervals
    tl_merged = pm.PowerTimeline(
        [(t0, t0 + dt.timedelta(seconds=100)), (t0 + dt.timedelta(seconds=105), t0 + dt.timedelta(seconds=200))],
        [],
    )
    assert len(tl_merged.intervals) == 1

    tl_split = pm.PowerTimeline(
        [(t0, t0 + dt.timedelta(seconds=100)), (t0 + dt.timedelta(seconds=106), t0 + dt.timedelta(seconds=200))],
        [],
    )
    assert len(tl_split.intervals) == 2

    # Pre-wake guard: activity starting strictly > 5s before full wake counts as a wake window;
    # activity starting at <= 5s before full wake is excluded as part of full wake.
    end = t0 + dt.timedelta(seconds=600)
    tl_pw = pm.PowerTimeline(
        [(t0, end)],
        [
            (end - dt.timedelta(seconds=6), end - dt.timedelta(seconds=4)),  # 6s > 5s -> included
            (end - dt.timedelta(seconds=5), end - dt.timedelta(seconds=1)),  # 5s <= 5s -> excluded
        ],
    )
    assert len(tl_pw.wake_windows) == 1
    assert tl_pw.wake_windows[0][0] == end - dt.timedelta(seconds=6)


@pytest.mark.parametrize("residual_s,expected_votes,expected_clock", [
    (0, 2, "utc"),
    (5, 2, "utc"),
    (-5, 2, "utc"),
    (6, 0, None),
    (15, 0, None),
    (16, 0, None),
])
def test_calibrate_utc_hypothesis_exact_5s_boundary_and_same_kind_matching(
    residual_s: int, expected_votes: int, expected_clock: str | None
):
    t0 = dt.datetime(2026, 6, 10, 2, 0, 0)
    offset = dt.timedelta(hours=-7)
    # Place an opposite-kind ledger event right at the residual timestamp when >5s
    # to confirm opposite-kind marks never supply false votes.
    ledger = [
        (t0, "sleep"),
        (t0 + dt.timedelta(seconds=residual_s), "wake") if abs(residual_s) > 5 else (t0 + dt.timedelta(hours=3), "wake"),
        (t0 + dt.timedelta(hours=1), "wake"),
    ]
    marks = [
        (t0 + dt.timedelta(seconds=residual_s), "sleep"),
        (t0 + dt.timedelta(hours=1, seconds=residual_s), "wake"),
    ]
    cal = pm.calibrate(marks, ledger, offset)
    assert cal["anchors_utc"] == expected_votes
    assert cal["anchors_local"] == 0
    assert cal["clock"] == expected_clock
    if expected_clock is not None:
        assert cal["support_ratio"] == 1.0
        assert cal["median_residual_s"] == float(abs(residual_s))
        assert cal["max_residual_s"] == float(abs(residual_s))
    else:
        assert cal["support_ratio"] == 0.0
        assert cal["median_residual_s"] is None
        assert cal["drift_ppm"] is None


@pytest.mark.parametrize("residual_s,expected_votes,expected_clock", [
    (0, 2, "local"),
    (5, 2, "local"),
    (-5, 2, "local"),
    (6, 0, None),
    (15, 0, None),
    (16, 0, None),
])
def test_calibrate_local_hypothesis_exact_5s_boundary(
    residual_s: int, expected_votes: int, expected_clock: str | None
):
    t0_utc = dt.datetime(2026, 6, 10, 9, 0, 0)
    offset = dt.timedelta(hours=2)
    ledger = [
        (t0_utc, "sleep"),
        (t0_utc + dt.timedelta(hours=1), "wake"),
    ]
    # Local timestamps written at UTC + offset + residual_s
    marks = [
        (t0_utc + offset + dt.timedelta(seconds=residual_s), "sleep"),
        (t0_utc + offset + dt.timedelta(hours=1, seconds=residual_s), "wake"),
    ]
    cal = pm.calibrate(marks, ledger, offset)
    assert cal["anchors_local"] == expected_votes
    assert cal["anchors_utc"] == 0
    assert cal["clock"] == expected_clock


def test_calibrate_single_vs_multiple_marks_dominance_5_to_1_vs_6_to_1_and_drift_span():
    t0 = dt.datetime(2026, 6, 10, 0, 0, 0)
    off = dt.timedelta(hours=-5)

    # Single mark: min_anchors == 1 -> verifies with 1 matching mark, drift_ppm None (<2 anchors)
    cal_single = pm.calibrate([(t0, "sleep")], [(t0, "sleep")], off)
    assert cal_single["clock"] == "utc"
    assert cal_single["anchors_utc"] == 1
    assert cal_single["drift_ppm"] is None

    # Multiple marks (2 marks), only 1 matches -> min_anchors == 2 -> unverified
    cal_one_of_two = pm.calibrate(
        [(t0, "sleep"), (t0 + dt.timedelta(hours=2), "wake")],
        [(t0, "sleep")],
        off,
    )
    assert cal_one_of_two["anchors_utc"] == 1
    assert cal_one_of_two["clock"] is None

    # Missing offset, empty marks, empty ledger
    assert pm.calibrate([(t0, "sleep")], [(t0, "sleep")], None)["clock"] is None
    assert pm.calibrate([], [(t0, "sleep")], off)["clock"] is None
    assert pm.calibrate([(t0, "sleep")], [], off)["clock"] is None

    # Zero offset (UTC+00:00): both readings agree -> resolves to "utc"
    cal_zero = pm.calibrate(
        [(t0, "sleep"), (t0 + dt.timedelta(hours=1), "wake")],
        [(t0, "sleep"), (t0 + dt.timedelta(hours=1), "wake")],
        dt.timedelta(0),
    )
    assert cal_zero["clock"] == "utc"
    assert cal_zero["anchors_utc"] == 2 and cal_zero["anchors_local"] == 2

    # Tie (2:2) with nonzero offset -> unverified
    ledger_tie = [
        (t0, "sleep"),
        (t0 + dt.timedelta(hours=1), "wake"),
        (t0 - off + dt.timedelta(hours=2), "sleep"),
        (t0 - off + dt.timedelta(hours=3), "wake"),
    ]
    marks_tie = [
        (t0, "sleep"),
        (t0 + dt.timedelta(hours=1), "wake"),
        (t0 + dt.timedelta(hours=2), "sleep"),
        (t0 + dt.timedelta(hours=3), "wake"),
    ]
    cal_tie = pm.calibrate(marks_tie, ledger_tie, off)
    assert cal_tie["anchors_utc"] == 2 and cal_tie["anchors_local"] == 2
    assert cal_tie["clock"] is None

    # Strict > 5x rule: 5:1 fails (5 > 5 is False), 6:1 succeeds (6 > 5 is True)
    # Use a -11h offset so (ts - off) never collides with any of the 0h..6h UTC marks.
    off_wide = dt.timedelta(hours=-11)
    marks_5_1 = [(t0 + dt.timedelta(hours=i), "sleep") for i in range(6)]
    ledger_5_1 = (
        [(t0 + dt.timedelta(hours=i), "sleep") for i in range(5)]
        + [(t0 + dt.timedelta(hours=5) - off_wide, "sleep")]
    )
    cal_5_1 = pm.calibrate(marks_5_1, ledger_5_1, off_wide)
    assert cal_5_1["anchors_utc"] == 5 and cal_5_1["anchors_local"] == 1
    assert cal_5_1["clock"] is None

    marks_6_1 = [(t0 + dt.timedelta(hours=i), "sleep") for i in range(7)]
    ledger_6_1 = (
        [(t0 + dt.timedelta(hours=i), "sleep") for i in range(6)]
        + [(t0 + dt.timedelta(hours=6) - off_wide, "sleep")]
    )
    cal_6_1 = pm.calibrate(marks_6_1, ledger_6_1, off_wide)
    assert cal_6_1["anchors_utc"] == 6 and cal_6_1["anchors_local"] == 1
    assert cal_6_1["clock"] == "utc"

    # Drift span threshold: 599s -> None, 600s -> finite ppm
    cal_599 = pm.calibrate(
        [(t0, "sleep"), (t0 + dt.timedelta(seconds=599) + dt.timedelta(seconds=0.6), "wake")],
        [(t0, "sleep"), (t0 + dt.timedelta(seconds=599), "wake")],
        off,
    )
    assert cal_599["clock"] == "utc" and cal_599["drift_ppm"] is None

    cal_600 = pm.calibrate(
        [(t0, "sleep"), (t0 + dt.timedelta(seconds=600.6), "wake")],
        [(t0, "sleep"), (t0 + dt.timedelta(seconds=600), "wake")],
        off,
    )
    assert cal_600["clock"] == "utc" and abs(cal_600["drift_ppm"] - 1000.0) < 0.01


def test_text_supported_vs_ledger_only_interval_under_verified_and_unverified_clocks(tmp_path):
    """End-to-end bundle with one text-logged sleep interval and a second
    ledger-only sleep/wake pair within the observed log span. Losing calibration
    preserves the text-supported interval while blocking ledger-only import."""
    prod = tmp_path / "pwr_prod"
    (prod / "detections").mkdir(parents=True)
    (prod / "product.yaml").write_text(
        'product_name: "PowerTest"\n'
        'log_file_patterns: ["client*.log", "events.db"]\n'
        'power_state:\n'
        '  client_logs: "client.*\\\\.log"\n'
        '  sleep_patterns: ["SYSTEM_SLEEP_NOW"]\n'
        '  wake_patterns: ["SYSTEM_WAKE_NOW"]\n'
        '  ledger:\n'
        '    file: "events.db"\n'
        '    table: "events"\n'
        '    time_column: "ts_ms"\n'
        '    name_column: "kind"\n'
        '    suspend_event: "SUSPEND"\n'
        '    resume_event: "RESUME"\n',
        encoding="utf-8",
    )
    (prod / "detections" / "rules.yaml").write_text(
        "- id: TST-SLP-1\n"
        "  name: First Interval Fault\n"
        "  severity: HIGH\n"
        "  category: Connectivity\n"
        "  description: Fault inside text-logged suspend\n"
        "  fixes: [None]\n"
        "  detect:\n"
        "    match:\n"
        "      pattern: 'ERR_FIRST_SUSPEND'\n"
        "- id: TST-SLP-2\n"
        "  name: Second Ledger-Only Interval Fault\n"
        "  severity: HIGH\n"
        "  category: Connectivity\n"
        "  description: Fault inside ledger-only rotated suspend\n"
        "  fixes: [None]\n"
        "  detect:\n"
        "    match:\n"
        "      pattern: 'ERR_SECOND_LEDGER_SUSPEND'\n",
        encoding="utf-8",
    )
    (prod / "detections" / "cause_effects.yaml").write_text("[]\n", encoding="utf-8")

    def build_bundle(name: str, anchor_shift_s: int) -> Path:
        bdir = tmp_path / name
        bdir.mkdir()
        t0 = dt.datetime(2026, 6, 10, 1, 0, 0)
        epoch = dt.datetime(1970, 1, 1)

        def to_ms(t: dt.datetime) -> int:
            return int((t - epoch).total_seconds() * 1000)

        db_path = bdir / "events.db"
        con = sqlite3.connect(str(db_path))
        con.execute("CREATE TABLE events (ts_ms INTEGER, kind TEXT)")
        # Interval 1: 01:00:00 -> 02:00:00 (also in text logs, shifted by anchor_shift_s)
        # Interval 2: 03:00:00 -> 04:00:00 (ledger-only! Text notifications rotated away)
        con.executemany(
            "INSERT INTO events VALUES (?, ?)",
            [
                (to_ms(t0), "SUSPEND"),
                (to_ms(t0 + dt.timedelta(hours=1)), "RESUME"),
                (to_ms(t0 + dt.timedelta(hours=2)), "SUSPEND"),
                (to_ms(t0 + dt.timedelta(hours=3)), "RESUME"),
            ],
        )
        con.commit()
        con.close()

        s1 = t0 + dt.timedelta(seconds=anchor_shift_s)
        w1 = t0 + dt.timedelta(hours=1, seconds=anchor_shift_s)
        lines = [
            f"{t0 - dt.timedelta(minutes=5):%Y-%m-%d %H:%M:%S}(-0700) INF daemon up",
            f"{s1:%Y-%m-%d %H:%M:%S}(-0700) INF SYSTEM_SLEEP_NOW",
            f"{t0 + dt.timedelta(minutes=30):%Y-%m-%d %H:%M:%S}(-0700) ERR ERR_FIRST_SUSPEND",
            f"{w1:%Y-%m-%d %H:%M:%S}(-0700) INF SYSTEM_WAKE_NOW",
            f"{t0 + dt.timedelta(hours=2, minutes=30):%Y-%m-%d %H:%M:%S}(-0700) ERR ERR_SECOND_LEDGER_SUSPEND",
            f"{t0 + dt.timedelta(hours=4):%Y-%m-%d %H:%M:%S}(-0700) INF daemon steady",
        ]
        (bdir / "client.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return bdir

    # Verified clock (anchor shift 3s <= 5s): BOTH intervals active -> both findings sleep_time=True
    b_ver = build_bundle("bundle_verified", anchor_shift_s=3)
    res_ver = sift.analyze_bundle(str(b_ver), product_dir=str(prod))
    assert res_ver["power_model"]["clock"]["client_log_clock"] == "utc"
    by_id_ver = {f["id"]: f for f in res_ver["findings"]}
    assert by_id_ver["TST-SLP-1"]["sleep_time"] is True
    assert by_id_ver["TST-SLP-2"]["sleep_time"] is True
    assert by_id_ver["TST-SLP-2"]["unexplained"] is False

    # Unverified clock (anchor shift 15s > 5s): text-supported interval 1 preserved,
    # ledger-only interval 2 NOT imported -> TST-SLP-2 becomes awake unexplained HIGH finding!
    b_unver = build_bundle("bundle_unverified", anchor_shift_s=15)
    res_unver = sift.analyze_bundle(str(b_unver), product_dir=str(prod))
    assert res_unver["power_model"]["clock"]["client_log_clock"] == "unverified"
    by_id_unver = {f["id"]: f for f in res_unver["findings"]}
    assert by_id_unver["TST-SLP-1"]["sleep_time"] is True
    assert by_id_unver["TST-SLP-2"]["sleep_time"] is False
    assert by_id_unver["TST-SLP-2"]["unexplained"] is True


def test_wake_tail_9_10_11s_and_sleep_share_8_9_9_10_10_10_with_untimed_denominator(monkeypatch):
    t_sleep = dt.datetime(2026, 6, 10, 1, 0, 0)
    t_wake = dt.datetime(2026, 6, 10, 2, 0, 0)
    tl = pm.PowerTimeline([(t_sleep, t_wake)], [])

    assert tl.state_at(t_wake) == "asleep"
    assert tl.state_at(t_wake + dt.timedelta(seconds=9)) == "waking"
    assert tl.state_at(t_wake + dt.timedelta(seconds=10)) == "waking"
    assert tl.state_at(t_wake + dt.timedelta(seconds=11)) == "awake"

    monkeypatch.setattr(pm, "power_state_config", lambda: {"client_logs": r"client\.log"})

    # 8/9 = 0.8889 < 0.9 -> False
    f_8_9 = _make_finding(
        "F-8-9",
        matched_lines=(
            [("client.log", f"{t_sleep + dt.timedelta(minutes=i):%Y-%m-%d %H:%M:%S} hit") for i in range(8)]
            + [("client.log", f"{t_wake + dt.timedelta(seconds=11):%Y-%m-%d %H:%M:%S} awake_hit")]
        ),
    )
    # 9/10 = 0.9 >= 0.9 (8 asleep + 1 waking at +10s + 1 untimed in denominator) -> True
    f_9_10_untimed = _make_finding(
        "F-9-10",
        matched_lines=(
            [("client.log", f"{t_sleep + dt.timedelta(minutes=i):%Y-%m-%d %H:%M:%S} hit") for i in range(8)]
            + [("client.log", f"{t_wake + dt.timedelta(seconds=10):%Y-%m-%d %H:%M:%S} waking_hit")]
            + [("other.txt", "untimed external diagnostic line")]
        ),
    )
    # 8/10 = 0.8 < 0.9 because 2 untimed lines stay in denominator -> False
    f_8_10_untimed = _make_finding(
        "F-8-10-UNTIMED",
        matched_lines=(
            [("client.log", f"{t_sleep + dt.timedelta(minutes=i):%Y-%m-%d %H:%M:%S} hit") for i in range(8)]
            + [("other.txt", "untimed 1"), ("client.log", "continuation without head ts")]
        ),
    )
    # 10/10 = 1.0 -> True
    f_10_10 = _make_finding(
        "F-10-10",
        matched_lines=[("client.log", f"{t_sleep + dt.timedelta(minutes=i):%Y-%m-%d %H:%M:%S} hit") for i in range(10)],
    )
    pm.annotate_findings([f_8_9, f_9_10_untimed, f_8_10_untimed, f_10_10], tl)
    assert f_8_9.sleep_time is False
    assert f_9_10_untimed.sleep_time is True
    assert f_9_10_untimed.power_context["untimed"] == 1
    assert f_8_10_untimed.sleep_time is False
    assert f_8_10_untimed.power_context["untimed"] == 2
    assert f_10_10.sleep_time is True


def test_correlator_precedence_cycles_multiparent_untimed_and_lead_time_boundaries(monkeypatch):
    # 1. Lead-time boundaries: effect - cause in {-31, -30, -29} seconds
    t_base = dt.datetime(2026, 6, 10, 12, 0, 0)
    monkeypatch.setattr(RootCauseCorrelator, "CAUSE_EFFECT_PAIRS", [("C", "E")])

    for delta_s, exp_status, exp_conf, exp_sec in [
        (-31, "rejected_inverted", "INVERTED", False),
        (-30, "retained", "LOW", True),
        (-29, "retained", "LOW", True),
        (0, "retained", "MEDIUM", True),
        (60, "retained", "HIGH", True),
    ]:
        fc = _make_finding("C", matched_lines=[("a.log", f"{t_base:%Y-%m-%d %H:%M:%S} c")])
        fe = _make_finding("E", matched_lines=[("a.log", f"{t_base + dt.timedelta(seconds=delta_s):%Y-%m-%d %H:%M:%S} e")])
        corr = RootCauseCorrelator([fc, fe], tolerance_seconds=30.0)
        corr.correlate()
        assert corr.edge_diagnostics[0]["status"] == exp_status
        assert corr.edge_diagnostics[0]["confidence"] == exp_conf
        assert fe.is_secondary is exp_sec

    # 2. Missing timestamps -> UNKNOWN confidence retained (not rejected)
    fc_nt = _make_finding("C", matched_lines=[("a.txt", "no timestamp on cause")])
    fe_nt = _make_finding("E", matched_lines=[("a.txt", "no timestamp on effect")])
    corr_nt = RootCauseCorrelator([fc_nt, fe_nt])
    corr_nt.correlate()
    assert corr_nt.edge_diagnostics[0]["confidence"] == "UNKNOWN"
    assert corr_nt.edge_diagnostics[0]["status"] == "retained"
    assert corr_nt.edge_diagnostics[0]["lead_time_s"] is None
    assert fc_nt.is_root_cause is True and fe_nt.is_secondary is True

    # 3. Secondary precedence over exclusive sleep category + sleep->awake rejection:
    #    SLP_CAUSE -> SLP_SYMPTOM (both sleep_time=True): SLP_SYMPTOM enters secondary (S),
    #    keeping f.sleep_time=True while NOT appearing in correlator.sleep_time (W).
    #    SLP_CAUSE -> AWAKE_EFFECT: rejected_sleep_to_awake!
    monkeypatch.setattr(
        RootCauseCorrelator,
        "CAUSE_EFFECT_PAIRS",
        [("SLP_CAUSE", "SLP_SYM"), ("SLP_CAUSE", "AWAKE_EFF"), ("OTHER_CAUSE", "AWAKE_EFF")],
    )
    f_sc = _make_finding("SLP_CAUSE", matched_lines=[("a.log", "2026-06-10 02:00:00 sc")])
    f_ss = _make_finding("SLP_SYM", matched_lines=[("a.log", "2026-06-10 02:00:05 ss")])
    f_ae = _make_finding("AWAKE_EFF", matched_lines=[("a.log", "2026-06-10 10:00:00 ae")])
    f_sc.sleep_time = True
    f_ss.sleep_time = True
    f_ae.sleep_time = False
    corr_slp = RootCauseCorrelator([f_sc, f_ss, f_ae])
    corr_slp.correlate()
    # Sleep-tagged count is 2 (SLP_CAUSE, SLP_SYM), whereas exclusive sleep bucket W has 1 (SLP_CAUSE)
    assert sum(1 for f in [f_sc, f_ss, f_ae] if f.sleep_time) == 2
    assert [f.id for f in corr_slp.sleep_time] == ["SLP_CAUSE"]
    assert f_ss.is_secondary is True and f_ss.sleep_time is True
    assert f_ae.is_secondary is False and f_ae.unexplained is True  # effect-only without fired awake cause

    # 4. Directed cycle (CYC_A <-> CYC_B), multi-parent (P1->MP, P2->MP),
    #    unmodeled HIGH (-> unexplained) vs unmodeled LOW (-> root_causes)
    monkeypatch.setattr(
        RootCauseCorrelator,
        "CAUSE_EFFECT_PAIRS",
        [
            ("CYC_A", "CYC_B"),
            ("CYC_B", "CYC_A"),
            ("P1", "MP"),
            ("P2", "MP"),
            ("ABSENT_CAUSE", "EFF_ONLY"),
        ],
    )
    cyc_a = _make_finding("CYC_A", matched_lines=[("a.log", "2026-06-10 12:00:00 a")])
    cyc_b = _make_finding("CYC_B", matched_lines=[("a.log", "2026-06-10 12:00:10 b")])
    p1 = _make_finding("P1", matched_lines=[("a.log", "2026-06-10 12:00:00 p1")])
    p2 = _make_finding("P2", matched_lines=[("a.log", "2026-06-10 12:00:05 p2")])
    mp = _make_finding("MP", matched_lines=[("a.log", "2026-06-10 12:00:20 mp")])
    eff_only = _make_finding("EFF_ONLY", severity="MEDIUM", matched_lines=[("a.log", "2026-06-10 12:00:30 eo")])
    unmod_high = _make_finding("UNMOD_HIGH", severity="HIGH", matched_lines=[("a.log", "2026-06-10 12:00:40 uh")])
    unmod_low = _make_finding("UNMOD_LOW", severity="LOW", matched_lines=[("a.log", "2026-06-10 12:00:50 ul")])

    corr_graph = RootCauseCorrelator([cyc_a, cyc_b, p1, p2, mp, eff_only, unmod_high, unmod_low])
    roots, sec = corr_graph.correlate()
    # Both cycle members have retained incoming edges within 30s tolerance -> neither promoted to root
    assert "CYC_A" in sec and "CYC_B" in sec
    assert {r.id for r in roots} == {"P1", "P2", "UNMOD_LOW"}
    assert "MP" in sec and "MP" in p1.caused_findings and "MP" in p2.caused_findings
    assert {u.id for u in corr_graph.unexplained} == {"EFF_ONLY", "UNMOD_HIGH"}


def test_cross_source_temporal_normalization_utc_local_explicit_offset_and_otlp(monkeypatch):
    from zscaler_analyzer import product_config as pc
    monkeypatch.setattr(pc, "power_state_config", lambda: {"client_logs": r"client\.log"})
    monkeypatch.setattr(
        RootCauseCorrelator,
        "CAUSE_EFFECT_PAIRS",
        [("OS_CAUSE", "CLIENT_EFF"), ("CLIENT_EFF", "OTLP_EFF"), ("ISO_CAUSE", "OTLP_EFF")],
    )
    # Device is at UTC+02:00. True UTC sequence:
    #   10:00:00Z: OS_CAUSE written in local OS syslog as 12:00:00 (no TZ)
    #   10:00:05Z: ISO_CAUSE written with explicit -04:00 offset as 06:00:05-04:00
    #   10:00:10Z: CLIENT_EFF written in UTC client.log as 10:00:10(+0200) (or in local client.log as 12:00:10(+0200))
    #   10:00:20Z: OTLP_EFF written with explicit Z as 2026-06-10T10:00:20Z
    f_os = _make_finding("OS_CAUSE", matched_lines=[("syslog", "2026-06-10 12:00:00 kernel link down")])
    f_iso = _make_finding("ISO_CAUSE", matched_lines=[("sidecar.log", "2026-06-10T06:00:05-04:00 sidecar timeout")])
    f_cli_utc = _make_finding("CLIENT_EFF", matched_lines=[("client.log", "2026-06-10 10:00:10(+0200) tunnel lost")])
    f_otlp = _make_finding("OTLP_EFF", matched_lines=[("traces.otlp.jsonl", "2026-06-10T10:00:20Z [OTLP_SPAN] ERROR")])

    corr_utc = RootCauseCorrelator(
        [f_os, f_iso, f_cli_utc, f_otlp],
        clock_info={"clock": "utc", "offset": dt.timedelta(hours=2)},
    )
    corr_utc.correlate()
    diags_utc = {(d["cause"], d["effect"]): d for d in corr_utc.edge_diagnostics}
    assert diags_utc[("OS_CAUSE", "CLIENT_EFF")]["lead_time_s"] == 10.0
    assert diags_utc[("CLIENT_EFF", "OTLP_EFF")]["lead_time_s"] == 10.0
    assert diags_utc[("ISO_CAUSE", "OTLP_EFF")]["lead_time_s"] == 15.0

    # Now test a client calibrated as "local" (client.log writes 12:00:10(+0200) local time)
    f_cli_loc = _make_finding("CLIENT_EFF", matched_lines=[("client.log", "2026-06-10 12:00:10(+0200) tunnel lost")])
    corr_loc = RootCauseCorrelator(
        [f_os, f_iso, f_cli_loc, f_otlp],
        clock_info={"clock": "local", "offset": dt.timedelta(hours=2)},
    )
    corr_loc.correlate()
    diags_loc = {(d["cause"], d["effect"]): d for d in corr_loc.edge_diagnostics}
    assert diags_loc[("OS_CAUSE", "CLIENT_EFF")]["lead_time_s"] == 10.0
    assert diags_loc[("CLIENT_EFF", "OTLP_EFF")]["lead_time_s"] == 10.0


def test_burst_window_119_120_121_subwindow_and_ablation_parameter_sensitivity(tmp_path):
    rule = {
        "id": "BURST-120",
        "name": "Five Failures Within Two Minutes",
        "severity": "HIGH",
        "category": "Connectivity",
        "description": "5 failures in 2m",
        "fixes": ["Check link"],
        "detect": {
            "burst": {
                "match": {"any_of": ["ERR telemetry failed"]},
                "threshold": 5,
                "window": "2m",
            }
        },
    }
    t0 = dt.datetime(2026, 6, 15, 12, 0, 0)

    def make_even_events(count: int, span_s: float):
        # Exact floating-point or integer timestamps so 5 events over 120s hit [0, 30, 60, 90, 120]
        # and 5 events over 119s / 121s span exactly 119s / 121s between first and 5th event.
        if count == 5 and span_s == 119:
            offsets = [0, 30, 60, 90, 119]
        elif count == 5 and span_s == 120:
            offsets = [0, 30, 60, 90, 120]
        elif count == 5 and span_s == 121:
            offsets = [0, 30, 60, 90, 121]
        elif count == 6 and span_s == 121:
            offsets = [0, 24, 48, 73, 97, 121]  # first 5 span 97s <= 120s!
        else:
            raise ValueError((count, span_s))
        raw = [
            ("sensor.log", f"{t0 + dt.timedelta(seconds=o):%Y-%m-%d %H:%M:%S} ERR telemetry failed")
            for o in offsets
        ]
        return lines_to_events(raw)

    assert evaluate_detection(rule, make_even_events(5, 119)).fired is True
    assert evaluate_detection(rule, make_even_events(5, 120)).fired is True
    assert evaluate_detection(rule, make_even_events(5, 121)).fired is False
    assert evaluate_detection(rule, make_even_events(6, 121)).fired is True

    # Verify ablation tolerance_sweep and burst_window_sweep genuinely alter results on a sensitive bundle
    prod = tmp_path / "sens_ablate_prod"
    (prod / "detections").mkdir(parents=True)
    bdir = tmp_path / "sens_ablate_bundle"
    bdir.mkdir()
    (prod / "product.yaml").write_text(
        'product_name: "SweepTest"\nlog_file_patterns: ["app*.log"]\n',
        encoding="utf-8",
    )
    (prod / "detections" / "rules.yaml").write_text(
        "- id: SWP-CAUSE\n"
        "  name: Cause Logged 20s After Symptom\n"
        "  severity: HIGH\n"
        "  category: Connectivity\n"
        "  description: Slightly delayed cause record\n"
        "  fixes: [Fix]\n"
        "  detect:\n"
        "    match:\n"
        "      pattern: 'ERR_DELAYED_CAUSE'\n"
        "- id: SWP-BURST\n"
        "  name: Burst Spanning 45 Seconds\n"
        "  severity: HIGH\n"
        "  category: Connectivity\n"
        "  description: 3 events spanning 45s\n"
        "  fixes: [Fix]\n"
        "  detect:\n"
        "    burst:\n"
        "      match:\n"
        "        any_of: ['ERR_BURST_ITEM']\n"
        "      threshold: 3\n"
        "      window: 60s\n",
        encoding="utf-8",
    )
    (prod / "detections" / "cause_effects.yaml").write_text("- [SWP-CAUSE, SWP-BURST]\n", encoding="utf-8")
    (bdir / "app.log").write_text(
        "2026-06-15 12:00:00 ERR_BURST_ITEM 1\n"
        "2026-06-15 12:00:20 ERR_DELAYED_CAUSE\n"
        "2026-06-15 12:00:22 ERR_BURST_ITEM 2\n"
        "2026-06-15 12:00:45 ERR_BURST_ITEM 3\n",
        encoding="utf-8",
    )
    ab = sift.run_ablation(
        str(bdir),
        product_dir=str(prod),
        tolerances=(0.0, 30.0),
        burst_windows=("30s", "60s"),
    )
    tol_by_val = {row["tolerance_seconds"]: row for row in ab["tolerance_sweep"]}
    # Lead time is 00:00 - 00:20 = -20s: rejected at tau=0.0, retained at tau=30.0!
    assert tol_by_val[0.0]["rejected_inverted_edges"] == 1
    assert tol_by_val[0.0]["secondary_count"] == 0
    assert tol_by_val[30.0]["rejected_inverted_edges"] == 0
    assert tol_by_val[30.0]["secondary_count"] == 1

    win_by_val = {row["burst_window"]: row for row in ab["burst_window_sweep"]}
    # 3 items span 45s: does not fire at 30s (total_findings=1), fires at 60s (total_findings=2)!
    assert win_by_val["30s"]["total_findings"] == 1
    assert win_by_val["60s"]["total_findings"] == 2
