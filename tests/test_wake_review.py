"""Tests for Sequence 05 — Opt-in conservative post-resume review policy:
- Wake onset boundaries (+2, +9, +10, +11 s) and sustained +9/+25/+55 s hits.
- Normal reconnect, explicit recovery, unrelated timeout, upstream path loss,
  missing ledger, and simultaneous independent failure.
- 17/20, 18/20, and 19/20 tagged hit shares plus untimed evidence.
- Awake-only persistence span vs old_guard's all-hit (sleep-spanning) span.
- Per-run WakeReviewConfig isolation (zero leakage into power_model module globals)
  and unchanged stock analyze_bundle contract when wake_review=False.
- Disjoint development and 1,152-row challenge suite comparison separating
  extra classes, genuine losses, rescues, false alarms, and review-only volume.
"""
from __future__ import annotations

import copy
import datetime as dt
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

import pytest
import yaml

import sift
import zscaler_analyzer as za
from experiments import evaluate_wake_policy as ewp
from zscaler_analyzer import power_model as pm
from zscaler_analyzer.analysis import Finding, IssueDetector
from zscaler_analyzer.wake_review import WakeReviewConfig, evaluate_post_resume_policy

REPO_ROOT = Path(__file__).resolve().parent.parent
T0 = dt.datetime(2026, 1, 15, 12, 0, 0)


def _build_lab_pack(root: Path) -> Tuple[Path, Path]:
    """4-rule synthetic pack:
      LAB-001 (carrier lost) -> LAB-002 (tunnel reset) -> LAB-003 (transaction timeout)
      LAB-004 (dns failure)  -> LAB-003
      LAB-005 (unrelated background timeout, NO causal link from LAB-002!)
    """
    prod, ledger = ewp._build_challenge_pack(root)
    rules_p = prod / "detections" / "lab.yaml"
    rules = yaml.safe_load(rules_p.read_text(encoding="utf-8"))
    rules.append(
        {
            **rules[2],
            "id": "LAB-005",
            "name": "unrelated printer timeout",
            "description": "Unlinked background symptom",
            "detect": {"match": {"pattern": "unrelated printer timeout", "threshold": 1}},
        }
    )
    rules_p.write_text(yaml.safe_dump(rules), encoding="utf-8")
    return prod, ledger


def _eval_lines(
    prod: Path,
    lines: List[Tuple[str, str]],
    files: Sequence[str],
    cfg: WakeReviewConfig | None = None,
) -> Dict[str, Any]:
    with za.scoped_product_context(product_dir=str(prod)):
        fs = IssueDetector(lines).detect()
        pwr = pm.build(lines, list(files))
        if pwr:
            pm.annotate_findings(fs, pwr["timeline"])
        return evaluate_post_resume_policy(fs, lines, pwr, config=cfg)


def test_wake_onsets_sustained_reconnect_recovery_unrelated_upstream_noledger_simultaneous(
    tmp_path: Path,
) -> None:
    prod, ledger = _build_lab_pack(tmp_path)
    at = lambda s: f"{T0 + dt.timedelta(seconds=s)}.000000(+0200) INF "

    # 1. Lone early resets at +2, +9, +10s (uncorroborated) vs +11s (awake)
    for onset_s, expect_roots, expect_action in [
        (2, [], "indeterminate_lone_early"),
        (9, [], "indeterminate_lone_early"),
        (10, [], "indeterminate_lone_early"),
        (11, ["LAB-002"], "keep_nominated_root"),
    ]:
        lns = [
            ("client.log", at(-120) + "begin rest"),
            ("client.log", at(0) + "resume done"),
            ("client.log", at(onset_s) + "tunnel reset"),
            ("client.log", at(60) + "end capture"),
        ]
        res = _eval_lines(prod, lns, [str(ledger)])
        assert res["comparators"]["conservative_wake_policy"]["nominated_roots"] == expect_roots
        insp = next(i for i in res["candidate_inspections"] if i["finding_id"] == "LAB-002")
        assert insp["proposed_action"] == expect_action

    # 2. Lone early reset (+9s) with a SINGLE unrepeated awake symptom (+21s) -> review_only, NOT confirmed root!
    lns_single_sym = [
        ("client.log", at(-120) + "begin rest"),
        ("client.log", at(0) + "resume done"),
        ("client.log", at(9) + "tunnel reset"),
        ("client.log", at(21) + "transaction timeout"),
        ("client.log", at(60) + "end capture"),
    ]
    res_single = _eval_lines(prod, lns_single_sym, [str(ledger)])
    c_pol = res_single["comparators"]["conservative_wake_policy"]
    assert c_pol["nominated_roots"] == []
    assert c_pol["review_only_escalations"] == ["LAB-002"]
    assert c_pol["added_review_only_count"] == 1

    # 3. Sustained +9 / +25 / +55s cause hits -> retained as nominated root (1/3 = 0.33 < 0.90)
    lns_sustained = [
        ("client.log", at(-120) + "begin rest"),
        ("client.log", at(0) + "resume done"),
        ("client.log", at(9) + "tunnel reset"),
        ("client.log", at(25) + "tunnel reset"),
        ("client.log", at(55) + "tunnel reset"),
    ]
    res_sus = _eval_lines(prod, lns_sustained, [str(ledger)])
    assert res_sus["comparators"]["stock_g11"]["nominated_roots"] == ["LAB-002"]
    assert res_sus["comparators"]["conservative_wake_policy"]["nominated_roots"] == ["LAB-002"]

    # 4. Normal benign reconnect (+2s reset + "service restored" at +15s, no awake symptoms)
    lns_benign = [
        ("client.log", at(-120) + "begin rest"),
        ("client.log", at(0) + "resume done"),
        ("client.log", at(2) + "tunnel reset"),
        ("client.log", at(15) + "service restored"),
        ("client.log", at(60) + "end capture"),
    ]
    res_benign = _eval_lines(prod, lns_benign, [str(ledger)])
    assert res_benign["comparators"]["conservative_wake_policy"]["nominated_roots"] == []
    assert res_benign["comparators"]["conservative_wake_policy"]["review_only_escalations"] == []

    # 5. Recovery after repeated awake symptoms (old_guard false-alarms; conservative policy suppresses!)
    lns_rec = [
        ("client.log", at(-120) + "begin rest"),
        ("client.log", at(0) + "resume done"),
        ("client.log", at(2) + "tunnel reset"),
        ("client.log", at(22) + "transaction timeout"),
        ("client.log", at(42) + "transaction timeout"),
        ("client.log", at(47) + "service restored"),
        ("client.log", at(65) + "end capture"),
    ]
    res_rec = _eval_lines(prod, lns_rec, [str(ledger)])
    assert res_rec["comparators"]["old_guard"]["nominated_roots"] == ["LAB-002"]
    assert res_rec["comparators"]["conservative_wake_policy"]["nominated_roots"] == []
    insp_rec = next(i for i in res_rec["candidate_inspections"] if i["finding_id"] == "LAB-002")
    assert insp_rec["proposed_action"] == "keep_suppressed_recovered"
    assert insp_rec["recovery_evidence"]["recovered"] is True

    # 6. Unrelated awake timeout (LAB-005 repeated at +22s and +42s, NOT linked to LAB-002) -> MUST NOT rescue LAB-002!
    lns_unrel = [
        ("client.log", at(-120) + "begin rest"),
        ("client.log", at(0) + "resume done"),
        ("client.log", at(2) + "tunnel reset"),
        ("client.log", at(22) + "unrelated printer timeout"),
        ("client.log", at(42) + "unrelated printer timeout"),
        ("client.log", at(65) + "end capture"),
    ]
    res_unrel = _eval_lines(prod, lns_unrel, [str(ledger)])
    assert "LAB-002" not in res_unrel["comparators"]["conservative_wake_policy"]["nominated_roots"]

    # 7. Awake-only persistence check: 1 sleep symptom hit (-50s) + 2 awake hits only 3s apart (+22s, +25s),
    #    with asleep/early tunnel reset hits (-60s, +2s) so LAB-002->LAB-003 is retained (+10s lead) in g10:
    #    Old guard computes all-hit span 25 - (-50) = 75s >= 10s -> falsely rescues!
    #    New policy computes awake-only span 25 - 22 = 3s < 10s -> refuses to confirm persistence!
    lns_span_trap = [
        ("client.log", at(-120) + "begin rest"),
        ("client.log", at(-60) + "tunnel reset"),
        ("client.log", at(-50) + "transaction timeout"),
        ("client.log", at(0) + "resume done"),
        ("client.log", at(2) + "tunnel reset"),
        ("client.log", at(22) + "transaction timeout"),
        ("client.log", at(25) + "transaction timeout"),
        ("client.log", at(65) + "end capture"),
    ]
    res_trap = _eval_lines(prod, lns_span_trap, [str(ledger)])
    assert res_trap["comparators"]["old_guard"]["nominated_roots"] == ["LAB-002"]
    assert res_trap["comparators"]["conservative_wake_policy"]["nominated_roots"] == []

    # 8. Upstream path loss active (LAB-001 active in g11, with unverified clock inverting LAB-001->LAB-002 in g10):
    #    Old guard inflates roots to ['LAB-001', 'LAB-002']; conservative policy keeps ['LAB-001'] only!
    lns_path = [
        ("client.log", at(-120) + "begin rest"),
        ("client.log", at(0) + "resume done"),
        ("client.log", at(2) + "tunnel reset"),
        ("client.log", at(22) + "transaction timeout"),
        ("client.log", at(42) + "transaction timeout"),
        ("system.log", f"{T0 + dt.timedelta(seconds=7200 - 130)} INF carrier lost"),
    ]
    # Missing ledger -> unverified clock!
    res_path_noled = _eval_lines(prod, lns_path, [])
    assert res_path_noled["comparators"]["old_guard"]["nominated_roots"] == ["LAB-001", "LAB-002"]
    assert res_path_noled["comparators"]["conservative_wake_policy"]["nominated_roots"] == ["LAB-001"]
    insp_up = next(i for i in res_path_noled["candidate_inspections"] if i["finding_id"] == "LAB-002")
    assert insp_up["proposed_action"] == "keep_suppressed_upstream_explained"

    # 9. Missing ledger on persistent tunnel fault -> still rescues via same-source awake persistence!
    lns_noled_tun = [
        ("client.log", at(-120) + "begin rest"),
        ("client.log", at(0) + "resume done"),
        ("client.log", at(2) + "tunnel reset"),
        ("client.log", at(22) + "transaction timeout"),
        ("client.log", at(42) + "transaction timeout"),
    ]
    res_noled_tun = _eval_lines(prod, lns_noled_tun, [])
    assert res_noled_tun["comparators"]["conservative_wake_policy"]["nominated_roots"] == ["LAB-002"]

    # 10. Simultaneous independent failure: early LAB-002 (+2s) AND awake independent LAB-004 (+15s)
    #     with persistent LAB-003 (+22s, +42s) -> BOTH LAB-002 and LAB-004 are nominated!
    lns_joint = [
        ("client.log", at(-120) + "begin rest"),
        ("client.log", at(0) + "resume done"),
        ("client.log", at(2) + "tunnel reset"),
        ("client.log", at(15) + "dns failure"),
        ("client.log", at(22) + "transaction timeout"),
        ("client.log", at(42) + "transaction timeout"),
    ]
    res_joint = _eval_lines(prod, lns_joint, [str(ledger)])
    assert res_joint["comparators"]["stock_g11"]["nominated_roots"] == ["LAB-004"]
    assert res_joint["comparators"]["conservative_wake_policy"]["nominated_roots"] == ["LAB-002", "LAB-004"]


def test_hit_share_17_18_19_of_20_untimed_evidence_and_no_global_leakage(
    tmp_path: Path,
) -> None:
    prod, ledger = _build_lab_pack(tmp_path)
    at = lambda s: f"{T0 + dt.timedelta(seconds=s)}.000000(+0200) INF "

    # 1. 17/20 (0.85 < 0.90), 18/20 (0.90 >= 0.90), and 19/20 (0.95 >= 0.90) early hits
    #    Case A: remaining awake hits are within 2s of each other (< 10s awake span) -> 18/20 and 19/20 stay suppressed
    for early_n, expect_stock_root in [(17, ["LAB-002"]), (18, []), (19, [])]:
        lns = [("client.log", at(-120) + "begin rest"), ("client.log", at(0) + "resume done")]
        for i in range(20):
            t_hit = 2 if i < early_n else (50 + i - early_n)  # 1-2s apart -> <10s span
            lns.append(("client.log", at(t_hit) + f"tunnel reset seq={i}"))
        res = _eval_lines(prod, lns, [str(ledger)])
        assert res["comparators"]["stock_g11"]["nominated_roots"] == expect_stock_root
        assert res["comparators"]["conservative_wake_policy"]["nominated_roots"] == expect_stock_root

    #    Case B: 18/20 early hits, where the 2 awake hits span 30s (+25s and +55s) alongside ordinary client activity ->
    #    stock suppresses (18/20 = 0.90), conservative policy rescues via Pathway 2!
    lns_18_persisting = [("client.log", at(-120) + "begin rest"), ("client.log", at(0) + "resume done")]
    for i in range(18):
        lns_18_persisting.append(("client.log", at(2) + f"tunnel reset early={i}"))
    lns_18_persisting.extend(
        [
            ("client.log", at(25) + "tunnel reset awake_1"),
            ("client.log", at(40) + "ordinary keepalive ok"),
            ("client.log", at(55) + "tunnel reset awake_2"),
        ]
    )
    res_18p = _eval_lines(prod, lns_18_persisting, [str(ledger)])
    assert res_18p["comparators"]["stock_g11"]["nominated_roots"] == []
    assert res_18p["comparators"]["conservative_wake_policy"]["nominated_roots"] == ["LAB-002"]

    # 2. Untimed evidence: 18 asleep/waking hits + 3 untimed non-client hits -> 18/21 = 0.8571 < 0.90 (not tagged!)
    with za.scoped_product_context(product_dir=str(prod)):
        base_lns = [("client.log", at(-120) + "begin rest"), ("client.log", at(0) + "resume done")]
        pwr = pm.build(base_lns, [str(ledger)])
        matched = [("client.log", at(2) + f"tunnel reset {i}") for i in range(18)] + [
            ("system.log", "untimed snapshot tunnel reset") for _ in range(3)
        ]
        f_unt = Finding(
            issue_def={
                "id": "LAB-002",
                "name": "tunnel reset",
                "severity": "HIGH",
                "category": "Connectivity",
                "description": "test",
                "fixes": ["fix"],
            },
            matched_lines=matched,
        )
        pm.annotate_findings([f_unt], pwr["timeline"])
        ev_unt = evaluate_post_resume_policy([f_unt], base_lns, pwr)
        assert ev_unt["comparators"]["stock_g11"]["nominated_roots"] == ["LAB-002"]
        insp_u = ev_unt["candidate_inspections"][0]
        assert insp_u["hit_breakdown"]["untimed"] == 3
        assert insp_u["hit_breakdown"]["sleep_plus_waking_share"] == round(18 / 21, 4)

    # 3. Per-run configuration causes ZERO process-wide leakage into power_model globals,
    #    and default sift.analyze_bundle omits wake_review completely!
    custom_cfg = WakeReviewConfig(wake_settle_s=45.0, sleep_share=0.5, min_awake_span_s=25.0)
    _ = _eval_lines(prod, lns_18_persisting, [str(ledger)], cfg=custom_cfg)
    assert (pm.WAKE_SETTLE_S, pm.SLEEP_SHARE, pm.ANCHOR_TOLERANCE_S) == (10, 0.9, 5)

    sase_path = str(REPO_ROOT / "examples" / "sase_darkwake_bundle")
    default_out = sift.analyze_bundle(sase_path)
    assert "wake_review" not in default_out
    opted_out = sift.analyze_bundle(sase_path, wake_review=True)
    assert "wake_review" in opted_out
    stripped = copy.deepcopy(opted_out)
    stripped.pop("wake_review")
    assert stripped == default_out


def test_disjoint_development_and_1152_challenge_suites_tradeoff() -> None:
    _, dev_rows = ewp.run_development_suite()
    dev_all = {r["policy"]: r for r in dev_rows if r["stratum"] == "all"}
    assert dev_all["stock_g11"]["n"] == 112
    # On development suite, conservative policy adds 0 false alarms while rescuing dark-wake persisting faults
    # where old_guard false-alarms on the 8 darkwake_recovered_tunnel cases!
    assert dev_all["conservative_wake_policy"]["false_alarm_cases"] == dev_all["stock_g11"]["false_alarm_cases"]
    assert dev_all["conservative_wake_policy"]["rescues_vs_g11"] >= 8

    _, chal_rows = ewp.run_challenge_suite()
    chal_all = {r["policy"]: r for r in chal_rows if r["stratum"] == "all"}
    assert chal_all["stock_g11"]["n"] == 1152
    # Verify exact reproduction of archived challenge counts for stock_g11 and old_guard:
    assert chal_all["stock_g11"]["false_alarm_cases"] == 192
    assert chal_all["old_guard"]["false_alarm_cases"] == 224  # +32 false alarms
    assert chal_all["old_guard"]["rescues_vs_g11"] == 96
    # Verify conservative policy adds ZERO new false alarms vs stock (192 vs 224)
    # AND adds ZERO extra-class errors on path vs stock (eliminating old_guard's +40 path extras),
    # while rescuing persistent dns/tunnel/joint variants and tracking review-only escalations separately!
    assert chal_all["conservative_wake_policy"]["false_alarm_cases"] == 192
    assert chal_all["conservative_wake_policy"]["extra_class_cases"] == chal_all["stock_g11"]["extra_class_cases"]
    assert chal_all["conservative_wake_policy"]["rescues_vs_g11"] > 0
    assert chal_all["conservative_wake_policy"]["added_review_only_escalations"] > 0


def test_multi_sleep_cycle_darkwake_bundles_do_not_falsely_promote_old_sleep_artifacts() -> None:
    """Old sleep-epoch artifacts (e.g. MAC-057 in sleep #1, LNX-SLP-009 in sleep #1)
    must never be promoted by daytime symptoms hours later after subsequent sleep cycles."""
    for bundle_rel, prod_rel, expected_roots in (
        ("examples/sase_darkwake_bundle", None, ["ZIA-010"]),
        ("examples/palo_alto_gp_bundle", "examples/palo_alto_gp_product", ["PAN-GP-010"]),
        ("examples/linux_systemd_bundle", "examples/linux_systemd_product", ["LNX-NET-002"]),
    ):
        res = sift.analyze_bundle(
            str(REPO_ROOT / bundle_rel),
            product_dir=str(REPO_ROOT / prod_rel) if prod_rel else None,
            wake_review=True,
        )
        comp = res["wake_review"]["comparators"]
        assert comp["stock_g11"]["nominated_roots"] == expected_roots
        assert comp["conservative_wake_policy"]["nominated_roots"] == expected_roots

