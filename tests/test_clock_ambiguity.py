"""Tests for Sequence 04 — Source-aware timing provenance, deduplicated clock
anchor voting, ambiguity-preserving causal edge intervals, offline independent
marker adjudication, and unchanged stock behavior when disabled.
"""
from __future__ import annotations

import copy
import datetime as dt
import json
import shutil
import sqlite3
from pathlib import Path
from typing import List, Tuple

import pytest

import sift
from experiments import audit_clocks as ac
from zscaler_analyzer import power_model as pm
from zscaler_analyzer.analysis import Finding
from zscaler_analyzer.clock_audit import (
    MARKER_HEADER,
    audit_bundle_clocks,
    evaluate_ambiguity_aware_graph,
    evaluate_independent_markers,
    resolve_marker_basis_for_source,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
T0 = dt.datetime(2026, 1, 15, 12, 0, 0)


def _mk_finding(fid: str, src: str, line: str | None, severity: str = "HIGH") -> Finding:
    matched: List[Tuple[str, str]] = [(src, line)] if line is not None else []
    return Finding(
        issue_def={
            "id": fid,
            "name": f"Test {fid}",
            "severity": severity,
            "category": "Connectivity",
            "description": f"Desc {fid}",
            "fixes": ["Inspect logs"],
        },
        matched_lines=matched,
    )


def _write_ledger(db_path: Path, transitions: Sequence[Tuple[dt.datetime, str]]) -> Path:
    con = sqlite3.connect(db_path)
    try:
        with con:
            con.execute("CREATE TABLE EVENTS (EVENT_TIME INTEGER, EVENT_NAME TEXT)")
            for ts_utc, kind in transitions:
                ev_name = "sys_os_suspend" if kind == "sleep" else "sys_os_resume"
                ms = int(ts_utc.replace(tzinfo=dt.timezone.utc).timestamp() * 1000)
                con.execute("INSERT INTO EVENTS VALUES (?, ?)", (ms, ev_name))
    finally:
        con.close()
    return db_path


def test_offsets_both_signs_zero_anchor_boundaries_ratios_ties_and_deduplication(
    tmp_path: Path,
) -> None:
    # 1. Positive (+0200), negative (-0200), and zero (+0000) offsets with UTC and local digits
    for off_h in (2, -2, 0):
        for basis in ("utc", "local"):
            sub = tmp_path / f"off_{off_h}_{basis}"
            sub.mkdir()
            db = _write_ledger(sub / "upm_device_events.db", [(T0 - dt.timedelta(minutes=10), "sleep"), (T0, "wake")])
            shift = dt.timedelta(hours=off_h if basis == "local" else 0)
            suf = f"({off_h:+03d}00)"
            lines = [
                ("ZSATunnel_1.log", f"{T0 - dt.timedelta(minutes=10) + shift}.123456{suf} INF sleep notification recvd"),
                ("ZSATunnel_1.log", f"{T0 + shift}.654321{suf} INF wake notification recvd"),
            ]
            pwr = pm.build(lines, [str(db)])
            ca = audit_bundle_clocks(lines, [str(db)], pwr)
            va = ca["ledger_vote_audit"]
            assert va["ledger_clock_caveat"] == "device_ledger_shares_host_system_clock"
            if off_h == 0:
                assert va["deduplicated_clock_decision"] == "utc"
                assert va["reason"] == "zero_offset_readings_coincide"
                assert va["basis_distinguishable_by_offset"] is False
            else:
                assert va["deduplicated_clock_decision"] == basis
                assert va["reason"] == f"verified_{basis}_dominant"
                assert va["basis_distinguishable_by_offset"] is True

    # 2. Anchor tolerance exact boundary: +/-5s matches, +/-6s abstains
    for skew_s, expect_dec, expect_reason in [
        (5, "utc", "verified_utc_dominant"),
        (-5, "utc", "verified_utc_dominant"),
        (6, "unverified", "no_anchors_within_tolerance"),
        (-6, "unverified", "no_anchors_within_tolerance"),
    ]:
        sub = tmp_path / f"skew_{skew_s}"
        sub.mkdir()
        db = _write_ledger(sub / "upm_device_events.db", [(T0 - dt.timedelta(minutes=10), "sleep"), (T0, "wake")])
        lines = [
            ("ZSATunnel_1.log", f"{T0 - dt.timedelta(minutes=10) + dt.timedelta(seconds=skew_s)}.000000(+0200) INF sleep notification recvd"),
            ("ZSATunnel_1.log", f"{T0 + dt.timedelta(seconds=skew_s)}.000000(+0200) INF wake notification recvd"),
        ]
        ca = audit_bundle_clocks(lines, [str(db)], pm.build(lines, [str(db)]))
        assert ca["ledger_vote_audit"]["deduplicated_clock_decision"] == expect_dec
        assert ca["ledger_vote_audit"]["reason"] == expect_reason

    # 3. 5:1 versus 6:1 distinct transition support, plus 2:2 tie
    for n_utc, n_loc, exp_dec, exp_reason in [
        (5, 1, "unverified", "insufficient_dominance_ratio"),
        (6, 1, "utc", "verified_utc_dominant"),
        (2, 2, "unverified", "tied_anchor_support"),
    ]:
        sub = tmp_path / f"ratio_{n_utc}_{n_loc}"
        sub.mkdir()
        led_rows = []
        lines = []
        for i in range(n_utc):
            t_ev = T0 + dt.timedelta(hours=10 * i)
            led_rows.append((t_ev, "wake"))
            lines.append(("ZSATunnel_1.log", f"{t_ev}.000000(+0200) INF wake notification recvd"))
        for j in range(n_loc):
            t_ev = T0 + dt.timedelta(days=10 + j)
            led_rows.append((t_ev, "sleep"))
            # Written in local (+02:00) digits so local hypothesis matches this transition
            lines.append(("ZSATunnel_1.log", f"{t_ev + dt.timedelta(hours=2)}.000000(+0200) INF sleep notification recvd"))
        db = _write_ledger(sub / "upm_device_events.db", led_rows)
        ca = audit_bundle_clocks(lines, [str(db)], pm.build(lines, [str(db)]))
        assert ca["ledger_vote_audit"]["utc_interpretation"]["distinct_transitions"] == n_utc
        assert ca["ledger_vote_audit"]["local_interpretation"]["distinct_transitions"] == n_loc
        assert ca["ledger_vote_audit"]["deduplicated_clock_decision"] == exp_dec
        assert ca["ledger_vote_audit"]["reason"] == exp_reason

    # 4. Duplicate log copies of ONE ledger event must NOT inflate distinct votes to 6:1!
    sub_dup = tmp_path / "dup_votes"
    sub_dup.mkdir()
    t_wake = T0
    t_noise = T0 + dt.timedelta(days=5)
    # 6 copies of the same wake line hitting 1 UTC ledger wake, plus 1 local-matching transition:
    # Stock calibrate counts 6 vs 1 (>5x -> 'utc'), whereas deduplicated audit counts 1 vs 1 (tie -> 'unverified')!
    db_dup = _write_ledger(sub_dup / "upm_device_events.db", [(t_wake, "wake"), (t_wake, "wake"), (t_noise, "sleep")])
    dup_lines = [
        (f"ZSATunnel_{i}.log", f"{t_wake}.000000(+0200) INF wake notification recvd")
        for i in range(6)
    ] + [
        ("ZSAService_1.log", f"{t_noise + dt.timedelta(hours=2)}.000000(+0200) INF sleep notification recvd")
    ]
    pwr_dup = pm.build(dup_lines, [str(db_dup)])
    assert pwr_dup["clock"]["clock"] == "utc"  # stock raw count 6 > 5*1
    ca_dup = audit_bundle_clocks(dup_lines, [str(db_dup)], pwr_dup)
    va_dup = ca_dup["ledger_vote_audit"]
    assert va_dup["duplicate_ledger_rows_collapsed"] == 1
    assert va_dup["utc_interpretation"]["raw_matching_observations"] == 6
    assert va_dup["utc_interpretation"]["distinct_transitions"] == 1
    assert va_dup["utc_interpretation"]["duplicate_observations"] == 5
    assert va_dup["local_interpretation"]["distinct_transitions"] == 1
    assert va_dup["deduplicated_clock_decision"] == "unverified"
    assert va_dup["decision_changed_by_deduplication"] is True
    assert va_dup["reason"] == "tied_anchor_support"


def test_edge_tolerance_boundaries_defensible_intervals_and_untimed_edges() -> None:
    # Use default catalog edge NET-003 -> DISC-002 (DISC-002 is effect_only)
    verified_audit = {
        "ledger_vote_audit": {
            "deduplicated_clock_decision": "utc",
            "device_offset_minutes": 0,
        }
    }
    pwr_utc = {"clock": {"clock": "utc", "offset": dt.timedelta(0)}}

    # 1. Exact point leads: -29s, -30s (definitely_retained & fragile), -31s (definitely_inverted)
    for lead_s, exp_cls, exp_fragile, exp_roots in [
        (-29, "definitely_retained", True, ["NET-003"]),
        (-30, "definitely_retained", True, ["NET-003"]),
        (-31, "definitely_inverted", False, ["NET-003"]),  # DISC-002 is effect_only -> unexplained when inverted!
    ]:
        f_cause = _mk_finding("NET-003", "ZSATunnel_1.log", f"{T0}.000000(+0000) INF firewall blocking port")
        f_eff = _mk_finding(
            "DISC-002",
            "ZSATunnel_1.log",
            f"{T0 + dt.timedelta(seconds=lead_s)}.000000(+0000) INF reconnect attempt",
        )
        ga = evaluate_ambiguity_aware_graph([f_cause, f_eff], pwr_utc, verified_audit, tolerance_seconds=30.0)
        edge = next(e for e in ga["edges"] if e["cause"] == "NET-003" and e["effect"] == "DISC-002")
        assert edge["classification"] == exp_cls
        assert edge["fragile_near_tolerance"] is exp_fragile
        # No manufactured bounds when source_uncertainty_bounds is omitted!
        assert edge["lead_lower_s"] is None and edge["lead_upper_s"] is None
        assert ga["opt_in_output"]["definitely_retained_roots"] == exp_roots
        if lead_s == -31:
            assert ga["opt_in_output"]["unexplained"] == ["DISC-002"]

    # 2. Defensible uncertainty bounds: effect_lo - cause_hi and effect_hi - cause_lo
    # Cause at T0 with bound [-2, +2], Effect at T0 - 30s with bound [0, 0] ->
    # lead_lower = (-30 + 0) - (+2) = -32s (< -30), lead_upper = (-30 + 0) - (-2) = -28s (>= -30) -> ambiguous!
    f_c = _mk_finding("NET-003", "ZSATunnel_1.log", f"{T0}.000000(+0000) INF firewall blocking port")
    f_e = _mk_finding("DISC-002", "system.log", f"{T0 - dt.timedelta(seconds=30)} INF reconnect attempt")
    ga_amb = evaluate_ambiguity_aware_graph(
        [f_c, f_e],
        pwr_utc,
        verified_audit,
        tolerance_seconds=30.0,
        source_uncertainty_bounds={"ZSATunnel_1.log": (-2.0, 2.0), "system.log": (0.0, 0.0)},
    )
    edge_amb = next(e for e in ga_amb["edges"] if e["cause"] == "NET-003" and e["effect"] == "DISC-002")
    assert edge_amb["lead_lower_s"] == -32.0
    assert edge_amb["lead_upper_s"] == -28.0
    assert edge_amb["classification"] == "ambiguous"
    assert edge_amb["ambiguity_reason"] == "uncertainty_interval_straddles_tolerance"
    # Declines time-based rejection AND surfaces DISC-002 for review without hiding in secondary!
    assert "DISC-002" in ga_amb["opt_in_output"]["ambiguous_findings"]
    assert "DISC-002" not in ga_amb["opt_in_output"]["secondary"]
    assert "DISC-002" in ga_amb["opt_in_output"]["review"]

    # 3. Untimed finding -> classification == 'untimed'
    f_untimed = _mk_finding("DISC-002", "snapshot.db", "[SQLITE] reconnect count=5")
    ga_unt = evaluate_ambiguity_aware_graph([f_c, f_untimed], pwr_utc, verified_audit)
    edge_unt = next(e for e in ga_unt["edges"] if e["cause"] == "NET-003" and e["effect"] == "DISC-002")
    assert edge_unt["classification"] == "untimed"


def test_archived_clock_probe_delayed_otlp_ingestion_markers_and_stock_disabled_parity(
    tmp_path: Path,
) -> None:
    # 1. Archived 11-encoding clock probe audit: changed candidate (+2h UTC no ledger) AND wrong interval (-2h UTC no ledger)
    cp_out = tmp_path / "cp_audit"
    res_cp = ac.run_clock_probe_audit(cp_out)
    rows = res_cp["rows"]
    assert len(rows) == 11

    p2_utc_no_led = next(r for r in rows if "_p2_utc_led0_" in r["episode"])
    assert p2_utc_no_led["edge_classification"] == "ambiguous"
    assert p2_utc_no_led["stock_roots"] == "LAB-001|LAB-002"
    assert p2_utc_no_led["opt_in_definite_roots"] == "LAB-001"
    assert p2_utc_no_led["opt_in_ambiguous"] == "LAB-002"
    assert p2_utc_no_led["candidates_changed_vs_stock"] == 1
    assert p2_utc_no_led["first_decision_changing_edge"] == "LAB-001->LAB-002"

    m2_utc_no_led = next(r for r in rows if "_m2_utc_led0_" in r["episode"])
    assert m2_utc_no_led["edge_classification"] == "definitely_retained"
    assert m2_utc_no_led["stock_roots"] == "LAB-001"
    assert m2_utc_no_led["opt_in_definite_roots"] == "LAB-001"
    assert m2_utc_no_led["candidates_changed_vs_stock"] == 0
    assert m2_utc_no_led["wrong_interval_unchanged_candidates"] == 1
    assert float(m2_utc_no_led["hypothesis_spread_s"]) == 7200.0

    # Wrong secondary clock (+172s step on system.log with verified UTC ledger) -> definitely_inverted at -31s
    step172 = next(r for r in rows if r["episode"].endswith("_step172"))
    assert step172["audited_clock"] == "utc"
    assert step172["edge_classification"] == "definitely_inverted"
    assert float(step172["stock_lead_s"]) == -31.0

    # 2. Delayed ingestion in OTLP JSONL (observedTimeUnixNano 90s after timeUnixNano)
    lnx_copy = tmp_path / "linux_delayed"
    shutil.copytree(REPO_ROOT / "examples" / "linux_systemd_bundle", lnx_copy)
    otlp_p = lnx_copy / "rpc_gateway.otlp.jsonl"
    otlp_docs = [json.loads(ln) for ln in otlp_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
    # Inject observedTimeUnixNano = timeUnixNano + 90s on the first log record
    rec0 = otlp_docs[0]["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
    rec0["observedTimeUnixNano"] = str(int(rec0["timeUnixNano"]) + 90_000_000_000)
    otlp_p.write_text("\n".join(json.dumps(d) for d in otlp_docs) + "\n", encoding="utf-8")

    lnx_prod = str(REPO_ROOT / "examples" / "linux_systemd_product")
    lnx_audited = sift.analyze_bundle(str(lnx_copy), product_dir=lnx_prod, clock_audit=True)
    otlp_src = next(s for s in lnx_audited["clock_audit"]["sources"] if s["source"] == "rpc_gateway.otlp.jsonl")
    assert otlp_src["timestamp_semantics"] == "event_time_with_delayed_ingestion"
    assert otlp_src["ingestion_lag"]["delayed_records"] >= 1
    assert otlp_src["ingestion_lag"]["max_ingestion_lag_s"] == 90.0
    # Event time was preserved, so LNX-NET-002 remains the sole root cause!
    assert [f["id"] for f in lnx_audited["findings"] if f["is_root_cause"]] == ["LNX-NET-002"]

    # 3. Offline independent reviewer markers + non-transferability from probe_host to client_log
    base_mk = [
        dict(zip(MARKER_HEADER, ["E01", "probe_host", "b1", "m1", "pre", "2026-01-15T12:00:00", "120", "2026-01-15T12:00:00Z", "2026-01-15T12:00:01Z", "0"])),
        dict(zip(MARKER_HEADER, ["E01", "probe_host", "b1", "m2", "post", "2026-01-15T12:10:00", "120", "2026-01-15T12:10:00Z", "2026-01-15T12:10:01Z", "0"])),
        dict(zip(MARKER_HEADER, ["E01", "zero_src", "b1", "m3", "pre", "2026-01-15T12:00:00", "0", "2026-01-15T12:00:00Z", "2026-01-15T12:00:00Z", "0"])),
        dict(zip(MARKER_HEADER, ["E01", "zero_src", "b1", "m4", "post", "2026-01-15T12:10:00", "0", "2026-01-15T12:10:00Z", "2026-01-15T12:10:00Z", "0"])),
        dict(zip(MARKER_HEADER, ["E01", "pre_only", "b1", "m5", "pre", "2026-01-15T12:00:00", "120", "2026-01-15T12:00:00Z", "2026-01-15T12:00:00Z", "0"])),
        dict(zip(MARKER_HEADER, ["E01", "bad_ingest", "b1", "m6", "pre", "2026-01-15T12:01:30", "120", "2026-01-15T12:00:00Z", "2026-01-15T12:00:01Z", "0"])),
        dict(zip(MARKER_HEADER, ["E01", "bad_ingest", "b1", "m7", "post", "2026-01-15T12:11:30", "120", "2026-01-15T12:10:00Z", "2026-01-15T12:10:01Z", "0"])),
    ]
    choices, _ = evaluate_independent_markers(base_mk)
    by_src = {c["source"]: c["decision"] for c in choices}
    assert by_src == {
        "probe_host": "utc",
        "zero_src": "ambiguous",
        "pre_only": "insufficient",
        "bad_ingest": "inconsistent",
    }
    # Probe-host markers MUST NOT transfer validation to client_log!
    transfer = resolve_marker_basis_for_source(choices, episode="E01", target_source="client_log")
    assert transfer["validated_basis"] == "unverified"
    assert transfer["reason"] == "probe_or_other_source_markers_cannot_transfer"

    # 4. Raw-identity transform & unchanged stock output when clock_audit=False
    sase_orig = REPO_ROOT / "examples" / "sase_darkwake_bundle"
    sase_copy = tmp_path / "sase_identity_copy"
    shutil.copytree(sase_orig, sase_copy)

    stock_off = sift.analyze_bundle(str(sase_orig))
    assert "clock_audit" not in stock_off

    aud_orig = sift.analyze_bundle(str(sase_orig), clock_audit=True)
    aud_copy = sift.analyze_bundle(str(sase_copy), clock_audit=True)
    assert aud_orig["clock_audit"] == aud_copy["clock_audit"]

    # Stripping opt-in clock_audit leaves every stock field identical
    stripped = copy.deepcopy(aud_orig)
    stripped.pop("clock_audit")
    assert stripped == stock_off
