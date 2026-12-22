"""Tests for Stage 08 label validation and paired outcomes scorer (`experiments/score_paired_study.py`)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import pytest

from experiments import score_paired_study as sps


def _make_mini_fixture(
    base_dir: Path,
    *,
    schedule_rows: list[dict[str, Any]],
    label_rows: list[dict[str, Any]],
    pred_specs: dict[str, dict[str, Any]],
    unsupported_classes: list[str] | None = None,
    rev1_rows: list[dict[str, Any]] | None = None,
    rev2_rows: list[dict[str, Any]] | None = None,
    simulated: bool = False,
) -> dict[str, Path]:
    base_dir.mkdir(parents=True, exist_ok=True)
    lock_obj = {
        "pack": "default",
        "pin": sps.PIN,
        "classes": {
            "DNS-001": "dns",
            "DISC-001": "tunnel",
            "NET-001": "path",
            "AUTH-001": "auth",
            "APP-001": "app",
            "SYM-001": "symptom",
            "OTH-001": "other",
        },
        "unsupported": unsupported_classes or [],
    }
    lock_path = base_dir / "lock.json"
    sps.save_json_exclusive(lock_path, lock_obj)
    lock_sha = sps.sha256_file(lock_path)

    op_csv = base_dir / "operator.csv"
    sps.write_csv_exclusive(op_csv, schedule_rows)
    sched_json = base_dir / "schedule.json"
    sps.save_json_exclusive(
        sched_json,
        {
            "pin": sps.PIN,
            "operator_digest": sps.sha256_file(op_csv),
            "simulated": simulated,
        },
    )

    adj_csv = base_dir / "adjudicated.csv"
    sps.write_csv_exclusive(adj_csv, label_rows, fieldnames=sps.LABEL_COLUMNS)

    r1_csv = base_dir / "reviewer1.csv"
    r2_csv = base_dir / "reviewer2.csv"
    sps.write_csv_exclusive(r1_csv, rev1_rows or label_rows, fieldnames=sps.LABEL_COLUMNS)
    sps.write_csv_exclusive(r2_csv, rev2_rows or label_rows, fieldnames=sps.LABEL_COLUMNS)

    pred_dir = base_dir / "pred"
    pred_dir.mkdir()
    audit_rows: list[dict[str, Any]] = []
    for ep, spec in sorted(pred_specs.items()):
        if spec.get("audit_failed"):
            audit_rows.append(
                {
                    "episode": ep,
                    "status": "failed",
                    "reason": spec.get("reason", "zero_events_empty_telemetry"),
                    "rows": spec.get("rows", 0),
                    "fired": "",
                    "clock": "",
                    "input_sha": "",
                    "pred_sha": "",
                }
            )
            continue

        hits = spec.get(
            "hits",
            {"DNS-001": 1, "DISC-001": 1, "NET-001": 1, "AUTH-001": 1, "APP-001": 1, "SYM-001": 1, "OTH-001": 1},
        )
        base_methods = {m: [] for m in sps.STOCK_METHODS}
        base_methods.update(spec.get("methods", {}))
        inp_sha = spec.get("input_sha", f"sha_{ep}")
        ep_payload: dict[str, Any] = {
            "pin": spec.get("pin", sps.PIN),
            "episode": ep,
            "input_sha": inp_sha,
            "lock_sha": lock_sha,
            "methods": base_methods,
            "policy_extensions": {
                "conservative_wake_policy": {
                    "nominated_roots": spec.get("cwp_nominated", base_methods["g11"]),
                    "review_only_escalations": spec.get("cwp_review_only", []),
                    "unexplained": spec.get("full_unexplained", []),
                }
            },
            "independent_baseline": spec.get(
                "independent_baseline",
                {
                    "spec_sha256": "base_spec_v1",
                    "supported": True,
                    "unsupported": False,
                    "abstained": False,
                    "predicted_classes": spec.get("ib_classes", []),
                },
            ),
            "info": {
                "clock": spec.get("clock", "utc"),
                "has_sqlite_ledger": spec.get("has_sqlite_ledger", True),
                "rows": spec.get("rows", 12),
                "warnings": 0,
                "hits": hits,
                "full_unexplained": spec.get("full_unexplained", []),
                "first_changed_edge_g10_to_g11": spec.get("edge_sleep", "NONE"),
                "first_changed_edge_g00_to_g10": spec.get("edge_clock", "NONE"),
            },
        }
        ep_json = pred_dir / f"{ep}.json"
        sps.save_json_exclusive(ep_json, ep_payload)
        audit_rows.append(
            {
                "episode": ep,
                "status": spec.get("audit_status", "ok"),
                "reason": "",
                "rows": spec.get("rows", 12),
                "fired": len(hits),
                "clock": spec.get("clock", "utc"),
                "input_sha": inp_sha,
                "pred_sha": sps.sha256_file(ep_json),
            }
        )

    sps.write_csv_exclusive(
        pred_dir / "audit.csv",
        audit_rows,
        fieldnames=["episode", "status", "reason", "rows", "fired", "clock", "input_sha", "pred_sha"],
    )
    sps.save_json_exclusive(
        pred_dir / "manifest.json",
        {
            "pin": sps.PIN,
            "pack": "default",
            "lock_sha": lock_sha,
            "audit_sha": sps.sha256_file(pred_dir / "audit.csv"),
            "independent_baseline_spec_sha256": "base_spec_v1",
            "platform": "Windows",
        },
    )
    return {
        "base": base_dir,
        "op_csv": op_csv,
        "sched_json": sched_json,
        "adj_csv": adj_csv,
        "r1_csv": r1_csv,
        "r2_csv": r2_csv,
        "lock": lock_path,
        "pred": pred_dir,
    }


def test_hand_calculated_sample_always_silent_nominate_all_unequal_counts_and_review_only(tmp_path: Path) -> None:
    """Verify exact hand-calculated benefit, harm (unconditional & conditional), unequal device counts,
    always_silent, nominate_all, separate transient stratum, failed capture, unsupported class, and review-only non-credit."""
    all_rules = ["DNS-001", "DISC-001", "NET-001", "AUTH-001", "APP-001", "SYM-001", "OTH-001"]

    # Unequal episode counts across 3 devices (D1: 3 eps on SITE1, D2: 5 eps on SITE1, D3: 2 eps on SITE2)
    # Plus 1 capture_failure (E10) and 1 raw_clock_perturbation row (E11)
    sched = [
        # Resumed shams: D1 has 1 (-1 diff), D2 has 3 (0, 0, 0 -> 0.0 mean), D3 has 1 (-1 diff)
        # Cluster mean = (-1 + 0 + 0 + 0 + -1) / 5 = -0.40; Equal-device mean = (-1 + 0 + -1) / 3 = -0.666667!
        {"episode": "E01", "device": "D1", "site": "SITE1", "session_day": 1, "order": 1, "assigned_power": "resume", "assigned_condition": "sham"},
        {"episode": "E02", "device": "D2", "site": "SITE1", "session_day": 1, "order": 1, "assigned_power": "resume", "assigned_condition": "sham"},
        {"episode": "E03", "device": "D2", "site": "SITE1", "session_day": 1, "order": 2, "assigned_power": "resume", "assigned_condition": "sham"},
        {"episode": "E04", "device": "D2", "site": "SITE1", "session_day": 1, "order": 3, "assigned_power": "resume", "assigned_condition": "sham"},
        {"episode": "E05", "device": "D3", "site": "SITE2", "session_day": 1, "order": 1, "assigned_power": "resume", "assigned_condition": "sham"},
        # Separate resolved transient on D1 (g00 extra=1, g11 extra=0 -> diff = -1.0, must NOT mix into sham!)
        {"episode": "E06", "device": "D1", "site": "SITE1", "session_day": 1, "order": 2, "assigned_power": "resume", "assigned_condition": "transient_resolved"},
        # Resumed persistent faults (3 eligible + 1 capture_failure E10):
        # E07 (D1, persistent_dns): g10=['DNS-001'] (hit), g11=[] (lost!), cwp nominated=[], cwp review_only=['DNS-001'] (NO CREDIT!)
        {"episode": "E07", "device": "D1", "site": "SITE1", "session_day": 1, "order": 3, "assigned_power": "resume", "assigned_condition": "persistent_dns"},
        # E08 (D2, persistent_tunnel): g10=[] (miss), g11=[] (miss -> lost=0!)
        {"episode": "E08", "device": "D2", "site": "SITE1", "session_day": 1, "order": 4, "assigned_power": "resume", "assigned_condition": "persistent_tunnel"},
        # E09 (D3, persistent_tunnel): g10=['DISC-001'] (hit), g11=['DISC-001'] (kept -> lost=0!)
        {"episode": "E09", "device": "D3", "site": "SITE2", "session_day": 1, "order": 2, "assigned_power": "resume", "assigned_condition": "persistent_tunnel"},
        # E10 (D2, persistent_dns): capture_failure -> kept in enrollment.csv, widens ITT bounds!
        {"episode": "E10", "device": "D2", "site": "SITE1", "session_day": 1, "order": 5, "assigned_power": "resume", "assigned_condition": "persistent_dns"},
        # E11 (D1, sham): raw_clock_perturbation -> separated from primary clusters!
        {"episode": "E11", "device": "D1", "site": "SITE1", "session_day": 1, "order": 4, "assigned_power": "resume", "assigned_condition": "sham", "experiment_type": "raw_clock_perturbation"},
    ]

    labels = []
    for r in sched:
        if r["episode"] == "E10":
            labels.append(
                {
                    "episode": "E10",
                    "status": "capture_failure",
                    "observed_power": "",
                    "observed_condition": "",
                    "power_checked": "no",
                    "service_checked": "no",
                    "record_id": "REC_E10",
                }
            )
        else:
            labels.append(
                {
                    "episode": r["episode"],
                    "status": "eligible",
                    "observed_power": r["assigned_power"],
                    "observed_condition": r["assigned_condition"],
                    "power_checked": "yes",
                    "service_checked": "yes",
                    "record_id": f"REC_{r['episode']}",
                }
            )

    def make_spec(g00: list[str], g10: list[str], g11: list[str], **kw: Any) -> dict[str, Any]:
        return {
            "methods": {
                "g00": g00,
                "g10": g10,
                "g01": g11,
                "g11": g11,
                "guard": g11,
                "always_silent": [],
                "nominate_all": all_rules,
            },
            **kw,
        }

    specs = {
        "E01": make_spec(["DISC-001"], ["DISC-001"], []),
        "E02": make_spec([], [], []),
        "E03": make_spec([], [], []),
        "E04": make_spec([], [], []),
        "E05": make_spec(["DISC-001"], ["DISC-001"], []),
        "E06": make_spec(["DISC-001"], ["DISC-001"], []),
        "E07": make_spec(
            ["DNS-001"],
            ["DNS-001"],
            [],
            cwp_nominated=[],
            cwp_review_only=["DNS-001"],  # Review-only flag MUST NOT earn localization credit!
            edge_sleep="DNS-001->SYM-001:retained->rejected_sleep_to_awake",
        ),
        "E08": make_spec([], [], []),
        "E09": make_spec(["DISC-001"], ["DISC-001"], ["DISC-001"], ib_classes=["tunnel"]),
        "E10": {"audit_failed": True, "reason": "capture_incomplete"},
        "E11": make_spec(["DISC-001"], [], [], edge_clock="DISC-001->SYM-001:retained->rejected_inverted"),
    }

    # Reviewer 2 disagrees on E05 before adjudication
    rev2 = [dict(x) for x in labels]
    rev2[4] = {
        "episode": "E05",
        "status": "indeterminate",
        "observed_power": "",
        "observed_condition": "",
        "power_checked": "yes",
        "service_checked": "no",
        "record_id": "REC_E05_R2",
    }

    fx = _make_mini_fixture(
        tmp_path / "hand_calc",
        schedule_rows=sched,
        label_rows=labels,
        pred_specs=specs,
        unsupported_classes=["dns"],  # Mark dns unsupported by pack to verify enrollment flagging
        rev2_rows=rev2,
        simulated=False,
    )

    ag = sps.compute_reviewer_agreement(fx["base"], tmp_path / "agree_out")
    assert ag["scheduled_episodes"] == 11
    assert ag["exact_agreements"] == 10
    assert ag["disagreements"] == 1

    out_dir = tmp_path / "scored_out"
    manifest = sps.score_study(
        fx["op_csv"],
        fx["adj_csv"],
        fx["lock"],
        fx["pred"],
        out_dir,
        schedule_json=fx["sched_json"],
        reviewer1_csv=fx["r1_csv"],
        reviewer2_csv=fx["r2_csv"],
    )
    acc = manifest["accounting"]
    assert acc["scheduled_total_rows"] == 11
    assert acc["scheduled_primary_rows"] == 10
    assert acc["eligible_primary_rows"] == 9
    assert acc["non_eligible_primary_rows"] == 1
    assert acc["separated_raw_clock_perturbation_rows"] == 1
    assert acc["independent_acquisition_clusters"] == 9
    assert (out_dir / "clock_perturbation_summary.csv").is_file()

    outcomes = {r["outcome_id"]: r for r in sps.read_csv_rows(out_dir / "primary_outcomes.csv")}
    # 1. Primary benefit on resumed shams: cluster mean = -2/5 = -0.4, equal-device mean = (-1 + 0 + -1)/3 = -0.666667
    ben = outcomes["primary_benefit_resumed_sham"]
    assert float(ben["cluster_equal_estimate"]) == pytest.approx(-0.4)
    assert float(ben["device_equal_estimate"]) == pytest.approx(-2.0 / 3.0, abs=1e-5)
    assert float(ben["leaveout_device_low"]) == pytest.approx(-1.0)
    assert float(ben["leaveout_device_high"]) == pytest.approx(-0.5)

    # 2. Separate resolved transient stratum
    tr = outcomes["separate_resumed_transient_benefit"]
    assert int(tr["independent_clusters"]) == 1
    assert float(tr["cluster_equal_estimate"]) == pytest.approx(-1.0)

    # 3. Primary harm: unconditional = 1/3 = 0.333333, conditional on g10 hits = 1/2 = 0.50!
    #    And ITT scheduled bounds with 1 excluded persistent episode (E10): best = 1/4 = 0.25, worst = 2/4 = 0.50!
    harm_u = outcomes["primary_harm_unconditional_loss"]
    assert float(harm_u["cluster_equal_estimate"]) == pytest.approx(1.0 / 3.0, abs=1e-5)
    assert float(harm_u["scheduled_itt_best_case"]) == pytest.approx(0.25)
    assert float(harm_u["scheduled_itt_worst_case"]) == pytest.approx(0.50)

    harm_c = outcomes["conditional_harm_among_g10_successes"]
    assert int(harm_c["independent_clusters"]) == 2
    assert float(harm_c["cluster_equal_estimate"]) == pytest.approx(0.50)

    # 4. Review-only flag on E07 earned ZERO localization credit, while adding +1 to review_volume!
    ep_rows = {r["episode"]: r for r in sps.read_csv_rows(out_dir / "episodes_scored.csv")}
    assert ep_rows["E07"]["conservative_wake_policy"] == "NONE"
    assert int(ep_rows["E07"]["conservative_wake_policy_miss"]) == 1
    assert ep_rows["E07"]["conservative_wake_policy_review_only"] == "DNS-001"
    assert int(ep_rows["E07"]["conservative_wake_policy_review_volume"]) == 1
    assert int(ep_rows["E07"]["unsupported_by_pack"]) == 1

    # 5. Verify always_silent vs nominate_all in by_method.csv
    bm = {
        (r["power"], r["condition"], r["evidence_regime"], r["method"]): r
        for r in sps.read_csv_rows(out_dir / "by_method.csv")
    }
    silent_sham = bm[("resume", "sham", "all_eligible", "always_silent")]
    assert int(silent_sham["extra_n"]) == 0 and float(silent_sham["exact_accuracy"]) == 1.0
    silent_pers = bm[("resume", "persistent_all", "all_eligible", "always_silent")]
    assert int(silent_pers["miss_n"]) == 3 and float(silent_pers["exact_accuracy"]) == 0.0

    nom_all_sham = bm[("resume", "sham", "all_eligible", "nominate_all")]
    assert int(nom_all_sham["extra_n"]) == 5 and float(nom_all_sham["exact_accuracy"]) == 0.0
    nom_all_pers = bm[("resume", "persistent_all", "all_eligible", "nominate_all")]
    assert int(nom_all_pers["miss_n"]) == 0 and int(nom_all_pers["extra_n"]) == 3 and float(nom_all_pers["exact_accuracy"]) == 0.0


def test_copying_one_variant_100_times_cannot_increase_independent_sample_count(tmp_path: Path) -> None:
    sched_100 = [
        {
            "episode": f"E{i:03d}",
            "device": "D1",
            "site": "SITE1",
            "session_day": 1,
            "order": i,
            "assigned_power": "resume",
            "assigned_condition": "persistent_tunnel",
        }
        for i in range(1, 101)
    ]
    labels_100 = [
        {
            "episode": f"E{i:03d}",
            "status": "eligible",
            "observed_power": "resume",
            "observed_condition": "persistent_tunnel",
            "power_checked": "yes",
            "service_checked": "yes",
            "record_id": f"REC_{i:03d}",
        }
        for i in range(1, 101)
    ]
    # All 100 rows are copies of the exact same bundle variant (same input_sha)
    specs_100 = {
        f"E{i:03d}": {
            "input_sha": "identical_variant_sha256",
            "methods": {"g00": ["DISC-001"], "g10": ["DISC-001"], "g01": ["DISC-001"], "g11": ["DISC-001"], "guard": ["DISC-001"]},
        }
        for i in range(1, 101)
    }

    fx = _make_mini_fixture(
        tmp_path / "dup100",
        schedule_rows=sched_100,
        label_rows=labels_100,
        pred_specs=specs_100,
        simulated=False,
    )

    # Strict default rejects ungrouped duplicate physical bundle submissions outright
    with pytest.raises(sps.ScoringValidationError, match="Identical bundle input_sha submitted twice"):
        sps.score_study(
            fx["op_csv"],
            fx["adj_csv"],
            fx["lock"],
            fx["pred"],
            tmp_path / "strict_reject",
            schedule_json=fx["sched_json"],
        )

    # Even when variant clustering is enabled, 100 copies collapse to strictly 1 independent cluster (and zero-loss bootstrap stays empty!)
    out_clustered = tmp_path / "clustered_100"
    res = sps.score_study(
        fx["op_csv"],
        fx["adj_csv"],
        fx["lock"],
        fx["pred"],
        out_clustered,
        schedule_json=fx["sched_json"],
        allow_duplicate_variant_clusters=True,
    )
    assert res["accounting"]["eligible_primary_rows"] == 100
    assert res["accounting"]["independent_acquisition_clusters"] == 1

    outcomes = {r["outcome_id"]: r for r in sps.read_csv_rows(out_clustered / "primary_outcomes.csv")}
    harm = outcomes["primary_harm_unconditional_loss"]
    assert int(harm["eligible_rows"]) == 100
    assert int(harm["independent_clusters"]) == 1
    assert harm["exploratory_bootstrap_lo"] == ""
    assert harm["exploratory_bootstrap_hi"] == ""
    assert float(harm["zero_loss_upper_95_icc0"]) > 0.90  # 1 trial with 0 losses has >0.95 upper risk bound, NEVER 0!


def test_strict_integrity_rejections_zero_events_and_compound_extension_separation(tmp_path: Path) -> None:
    sched = [
        {"episode": "E01", "device": "D1", "session_day": 1, "order": 1, "assigned_power": "resume", "assigned_condition": "sham"}
    ]
    labels = [
        {"episode": "E01", "status": "eligible", "observed_power": "resume", "observed_condition": "sham", "power_checked": "yes", "service_checked": "yes", "record_id": "R1"}
    ]

    # 1. Zero-event replay CANNOT be scored as an eligible negative!
    fx_zero = _make_mini_fixture(
        tmp_path / "zero_ev",
        schedule_rows=sched,
        label_rows=labels,
        pred_specs={"E01": {"rows": 0}},
    )
    with pytest.raises(sps.ScoringValidationError, match="zero-event|Zero events"):
        sps.score_study(fx_zero["op_csv"], fx_zero["adj_csv"], fx_zero["lock"], fx_zero["pred"], tmp_path / "zero_out", schedule_json=fx_zero["sched_json"])

    # 2. Inconsistent assignment without explicit protocol_deviation rejected
    bad_dev_labels = [
        {"episode": "E01", "status": "eligible", "observed_power": "awake", "observed_condition": "sham", "power_checked": "yes", "service_checked": "yes", "record_id": "R1"}
    ]
    fx_dev = _make_mini_fixture(
        tmp_path / "bad_dev",
        schedule_rows=sched,
        label_rows=bad_dev_labels,
        pred_specs={"E01": {"rows": 10}},
    )
    with pytest.raises(sps.ScoringValidationError, match="protocol_deviation"):
        sps.score_study(fx_dev["op_csv"], fx_dev["adj_csv"], fx_dev["lock"], fx_dev["pred"], tmp_path / "dev_out", schedule_json=fx_dev["sched_json"])

    # 3. Unmapped fired rule rejected
    fx_unmap = _make_mini_fixture(
        tmp_path / "unmapped",
        schedule_rows=sched,
        label_rows=labels,
        pred_specs={"E01": {"hits": {"UNKNOWN-999": 1}}},
    )
    with pytest.raises(sps.ScoringValidationError, match="Unmapped fired rule"):
        sps.score_study(fx_unmap["op_csv"], fx_unmap["adj_csv"], fx_unmap["lock"], fx_unmap["pred"], tmp_path / "unmap_out", schedule_json=fx_unmap["sched_json"])

    # 4. Mixed revision rejected
    fx_mix = _make_mini_fixture(
        tmp_path / "mixed_rev",
        schedule_rows=sched,
        label_rows=labels,
        pred_specs={"E01": {"pin": "0000000000000000000000000000000000000000"}},
    )
    with pytest.raises(sps.ScoringValidationError, match="Mixed revision"):
        sps.score_study(fx_mix["op_csv"], fx_mix["adj_csv"], fx_mix["lock"], fx_mix["pred"], tmp_path / "mix_out", schedule_json=fx_mix["sched_json"])

    # 5. Altered schedule digest rejected
    with fx_mix["op_csv"].open("a", encoding="utf-8") as fh:
        fh.write("\n")
    with pytest.raises(sps.ScoringValidationError, match="digest mismatch"):
        sps.score_study(fx_mix["op_csv"], fx_mix["adj_csv"], fx_mix["lock"], fx_mix["pred"], tmp_path / "tamper_out", schedule_json=fx_mix["sched_json"])

    # 6. Compound fault condition rejected in default single-cause field scorer, accepted only in --compound-extension
    sched_cmp = [
        {"episode": "E01", "device": "D1", "session_day": 1, "order": 1, "assigned_power": "resume", "assigned_condition": "persistent_dns_and_tunnel"}
    ]
    labels_cmp = [
        {"episode": "E01", "status": "eligible", "observed_power": "resume", "observed_condition": "persistent_dns_and_tunnel", "power_checked": "yes", "service_checked": "yes", "record_id": "RC1"}
    ]
    fx_cmp = _make_mini_fixture(
        tmp_path / "compound",
        schedule_rows=sched_cmp,
        label_rows=labels_cmp,
        pred_specs={"E01": {"methods": {"g11": ["DNS-001", "DISC-001"]}}},
    )
    with pytest.raises(sps.ScoringValidationError, match="Invalid observed_condition"):
        sps.score_study(fx_cmp["op_csv"], fx_cmp["adj_csv"], fx_cmp["lock"], fx_cmp["pred"], tmp_path / "cmp_fail", schedule_json=fx_cmp["sched_json"], compound_extension=False)

    cmp_ok = sps.score_study(
        fx_cmp["op_csv"],
        fx_cmp["adj_csv"],
        fx_cmp["lock"],
        fx_cmp["pred"],
        tmp_path / "cmp_pass",
        schedule_json=fx_cmp["sched_json"],
        compound_extension=True,
    )
    assert cmp_ok["scoring_mode"] == "compound_fault_extension"


def test_96_row_synthetic_rehearsal_end_to_end(tmp_path: Path) -> None:
    reh_dir = tmp_path / "rehearsal_96"
    summary = sps.run_96_row_synthetic_rehearsal(reh_dir)
    assert summary["simulated"] is True
    assert summary["independent_physical_acquisitions"] == 0
    assert "SYNTHETIC" in summary["synthetic_label"]

    scored_dir = reh_dir / "synthetic_scored"
    acc = sps.load_json(scored_dir / "accounting.json")
    assert acc["simulated"] is True
    assert acc["scheduled_primary_rows"] == 96
    assert acc["eligible_primary_rows"] == 96
    assert acc["independent_acquisition_clusters"] == 96
    assert acc["independent_physical_acquisitions"] == 0
    assert acc["distinct_devices"] == 4

    report_md = (scored_dir / "report.md").read_text(encoding="utf-8")
    assert "SYNTHETIC REHEARSAL NOTICE" in report_md
