"""Tests for Sequence 03 — Product coverage audit, PAN-GP-005 reachability,
16 unpaired default rules, strict mapping/catalog validation, failure-mechanism
attribution, and dual-denominator accounting.
"""
from __future__ import annotations

import copy
import csv
import datetime as dt
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict

import pytest

from experiments import pack_coverage as pc
from experiments import run_replay_comparison as rrc

REPO_ROOT = Path(__file__).resolve().parent.parent
MAPPINGS_DIR = REPO_ROOT / "experiments" / "mappings"


def _replay_single(bundle_dir: Path, product_dir: Path | None) -> Dict[str, Any]:
    return rrc._evaluate_episode_in_worker(
        bundle_dir,
        product_dir,
        hours=24.0,
        tolerance_seconds=30.0,
        parity=True,
    )


def test_four_pack_coverage_table_pan_gp_005_and_16_unpaired_default_rules(tmp_path: Path) -> None:
    out_dir = tmp_path / "four_packs_out"
    audits = pc.audit_all_four_packs(REPO_ROOT, MAPPINGS_DIR, out_dir)
    by_pack = {a["pack"]: a for a in audits}

    # 1. Default pack: 286 rules, 482 edges, 16 unpaired (13 unexplained + 3 other_candidate)
    d_aud = by_pack["default"]
    assert d_aud["total_rules"] == 286
    assert d_aud["total_edges"] == 482
    assert d_aud["role_counts"] == {
        "cause": 230,
        "effect_only": 40,
        "unexplained": 13,
        "other_candidate": 3,
    }
    assert d_aud["unpaired_count"] == 16
    assert d_aud["unsupported_study_targets"] == []
    unpaired_ids = {u["id"] for u in d_aud["unpaired_rules"]}
    assert {
        "CFG-001", "CFG-002", "CSC-016", "MAC-036", "MAC-061", "NET-047",
        "TRAY-001", "ZDX-009", "ZIA-013", "ZIA-014", "ZIA-016", "ZIA-017",
        "ZIA-018", "ZPA-013", "ZPA-014", "ZPA-015",
    } == unpaired_ids
    low_med_unpaired = {u["id"] for u in d_aud["unpaired_rules"] if u["can_be_root"]}
    assert low_med_unpaired == {"MAC-061", "TRAY-001", "ZDX-009"}

    # 2. GlobalProtect pack: PAN-GP-005 is effect_only -> dns is mapped-but-unreachable!
    gp_aud = by_pack["globalprotect"]
    assert gp_aud["total_rules"] == 12
    assert gp_aud["total_edges"] == 13
    assert gp_aud["unsupported_study_targets"] == ["dns"]
    assert "dns" in gp_aud["mapped_but_unreachable_classes"]
    pan005 = next(r for r in gp_aud["rules"] if r["id"] == "PAN-GP-005")
    assert pan005["role"] == "effect_only"
    assert pan005["can_be_root"] is False
    assert pan005["outgoing"] == 0
    assert pan005["incoming_causes"] == ["PAN-GP-006", "PAN-GP-010"]
    assert pan005["mapped_class"] == "dns"
    assert pan005["class_reachable"] is False

    # 3. Linux & IoT packs: explicit structural target limitations
    assert by_pack["linux"]["unsupported_study_targets"] == ["tunnel"]
    assert by_pack["iot"]["unsupported_study_targets"] == ["dns", "tunnel"]
    assert by_pack["iot"]["has_power_state_model"] is False
    assert (out_dir / "four_pack_coverage.md").is_file()
    assert (out_dir / "default_unpaired_16.csv").is_file()


def test_mapping_and_lock_validation_catches_duplicates_unknowns_and_catalog_drift(
    tmp_path: Path,
) -> None:
    gp_cat = pc.inspect_pack_catalog(REPO_ROOT, pack="globalprotect")
    gp_map_csv = MAPPINGS_DIR / "globalprotect_map.csv"

    # 1. Duplicate CSV entry rejected
    dup_csv = tmp_path / "dup.csv"
    lines = gp_map_csv.read_text(encoding="utf-8").splitlines()
    dup_csv.write_text("\n".join(lines + [lines[1]]) + "\n", encoding="utf-8")
    with pytest.raises(pc.CoverageAuditError, match="Duplicate rule ID in CSV mapping"):
        pc.parse_and_validate_mapping(gp_cat, dup_csv)

    # 2. Duplicate JSON key rejected
    dup_json = tmp_path / "dup.json"
    items = [f'"{r["id"]}": "other"' for r in gp_cat["rules"]]
    items.append(f'"{gp_cat["rules"][0]["id"]}": "dns"')
    dup_json.write_text("{" + ", ".join(items) + "}", encoding="utf-8")
    with pytest.raises(pc.CoverageAuditError, match="Duplicate rule ID in JSON mapping"):
        pc.parse_and_validate_mapping(gp_cat, dup_json)

    # 3. Unknown rule rejected
    unk_json = tmp_path / "unk.json"
    valid_dict = {r["id"]: "other" for r in gp_cat["rules"]}
    valid_dict["PAN-GP-999"] = "dns"
    unk_json.write_text(json.dumps(valid_dict), encoding="utf-8")
    with pytest.raises(pc.CoverageAuditError, match="Unknown rule ID in mapping"):
        pc.parse_and_validate_mapping(gp_cat, unk_json)

    # 4. Missing rule (incomplete mapping / added rule in catalog) rejected
    miss_json = tmp_path / "miss.json"
    partial_dict = {r["id"]: "other" for r in gp_cat["rules"][1:]}
    miss_json.write_text(json.dumps(partial_dict), encoding="utf-8")
    with pytest.raises(pc.CoverageAuditError, match="missing rule"):
        pc.parse_and_validate_mapping(gp_cat, miss_json)

    # 5. Changed catalog metadata (e.g. role or outgoing count altered) rejected against CSV & frozen lock
    drifted_cat = copy.deepcopy(gp_cat)
    drifted_cat["rules"][4]["role"] = "cause"
    drifted_cat["rules"][4]["outgoing"] = 1
    drifted_cat["catalog_sha256"] = "0" * 64
    with pytest.raises(pc.CoverageAuditError, match="Catalog changed"):
        pc.parse_and_validate_mapping(drifted_cat, gp_map_csv)

    lock_file = tmp_path / "gp_lock.json"
    lock_obj = pc.freeze_pack_lock(
        REPO_ROOT,
        pack="globalprotect",
        mapping_path=gp_map_csv,
        out_lock_path=lock_file,
    )
    assert lock_obj["unsupported"] == ["dns"]
    with pytest.raises(pc.CoverageAuditError, match="Catalog changed relative to frozen lock"):
        pc.verify_lock_against_catalog(drifted_cat, lock_obj)


def test_five_episode_mechanisms_and_dual_denominator_accounting(tmp_path: Path) -> None:
    """Exercise all five verification scenarios and verify dual-denominator accounting:
      1. Isolated PAN-GP-005 hit (unsupported_by_catalog:effect_only_unexplained; NOT filtering miss!)
      2. Legitimately linked underlay failure (palo_alto_gp_bundle -> nominated_root for path,
         and changed_edge_order / explained_as_secondary for tunnel!)
      3. Eligible default DNS rule (DNS-001 awake nominated_root AND post-wake +9s suppressed_by_sleep_isolation)
      4. Missing source evidence (pan_gp_netmonitor.log absent for GlobalProtect path target)
      5. Healthy bundle (palo_alto_gp_healthy_bundle -> true_negative_empty)
    """
    gp_prod = REPO_ROOT / "examples" / "palo_alto_gp_product"
    gp_audit = pc.audit_pack_with_mapping(
        REPO_ROOT,
        pack="globalprotect",
        mapping_path=MAPPINGS_DIR / "globalprotect_map.csv",
    )
    def_audit = pc.audit_pack_with_mapping(
        REPO_ROOT,
        pack="default",
        mapping_path=MAPPINGS_DIR / "default_map.csv",
    )

    # Case 1: Isolated PAN-GP-005 split-DNS burst (4 failures in 60s, no underlay or DPD events)
    ep_iso_dns = tmp_path / "E_ISO_DNS"
    ep_iso_dns.mkdir()
    (ep_iso_dns / "PanGPS.log").write_text(
        "\n".join(
            [
                "(P1200-T01)Info( 10): 06/15/2026 10:00:00:000 PanGPS session active",
                "(P1200-T01)Error( 42): 06/15/2026 10:01:05:000 PanGP split-DNS resolver query failed status=SERVFAIL",
                "(P1200-T01)Error( 42): 06/15/2026 10:01:10:000 PanGP split-DNS resolver query failed status=TIMEOUT",
                "(P1200-T01)Error( 42): 06/15/2026 10:01:15:000 PanGP split-DNS resolver query failed status=SERVFAIL",
                "(P1200-T01)Error( 42): 06/15/2026 10:01:20:000 PanGP split-DNS resolver query failed status=SERVFAIL",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    pred_iso = _replay_single(ep_iso_dns, gp_prod)
    assert pred_iso["hits"] == {"PAN-GP-005": 4}
    assert pred_iso["methods"]["g11"] == []
    assert pred_iso["methods"]["g10"] == []
    assert pred_iso["arms"]["11"]["unexplained"] == ["PAN-GP-005"]
    attr_iso = pc.attribute_episode_outcome(
        pred_iso,
        gp_audit,
        target_classes={"dns"},
        collected_basenames=pred_iso["collected_sources"],
    )
    assert attr_iso["supported_target"] is False
    assert attr_iso["primary_mechanism"] == "unsupported_by_catalog:effect_only_unexplained"
    assert attr_iso["miss_11"] == 1
    assert attr_iso["filtering_induced_miss_vs_g10"] == 0
    assert attr_iso["target_in_unexplained_11"] == 1

    # Case 2: Legitimately linked underlay failure (stock palo_alto_gp_bundle)
    gp_bundle = REPO_ROOT / "examples" / "palo_alto_gp_bundle"
    pred_underlay = _replay_single(gp_bundle, gp_prod)
    attr_underlay_path = pc.attribute_episode_outcome(
        pred_underlay,
        gp_audit,
        target_classes={"path"},
        collected_basenames=pred_underlay["collected_sources"],
    )
    assert attr_underlay_path["supported_target"] is True
    assert attr_underlay_path["primary_mechanism"] == "nominated_root"
    assert attr_underlay_path["miss_11"] == 0
    # Also check edge-order attribution when querying why tunnel (PAN-GP-003) left g00/g01 roots in g10/g11:
    attr_underlay_tun = pc.attribute_episode_outcome(
        pred_underlay,
        gp_audit,
        target_classes={"tunnel"},
        collected_basenames=pred_underlay["collected_sources"],
    )
    assert attr_underlay_tun["primary_mechanism"] == "changed_edge_order"
    assert attr_underlay_tun["filtering_induced_miss_vs_g10"] == 0

    # Case 3a: Eligible default DNS rule (DNS-001 awake -> nominated_root)
    ep_def_dns_ok = tmp_path / "E_DEF_DNS_OK"
    ep_def_dns_ok.mkdir()
    (ep_def_dns_ok / "ZSATunnel_study.log").write_text(
        "2026-06-15 12:00:00.000000(+0000) INF session initialized\n"
        "2026-06-15 12:00:25.000000(+0000) ERR DNS resolution failed for service.sift.test\n",
        encoding="utf-8",
    )
    pred_dns_ok = _replay_single(ep_def_dns_ok, None)
    assert pred_dns_ok["methods"]["g11"] == ["DNS-001"]
    attr_dns_ok = pc.attribute_episode_outcome(
        pred_dns_ok,
        def_audit,
        target_classes={"dns"},
        collected_basenames=pred_dns_ok["collected_sources"],
    )
    assert attr_dns_ok["supported_target"] is True
    assert attr_dns_ok["primary_mechanism"] == "nominated_root"
    assert attr_dns_ok["miss_11"] == 0

    # Case 3b: Eligible default DNS rule inside 10s wake settle (+9s -> genuine filtering_induced_miss!)
    ep_def_dns_wake = tmp_path / "E_DEF_DNS_WAKE"
    ep_def_dns_wake.mkdir()
    t0 = dt.datetime(2026, 6, 15, 12, 0, 0)
    (ep_def_dns_wake / "ZSATunnel_study.log").write_text(
        f"{t0 - dt.timedelta(seconds=180)}.000000(+0000) INF sleep notification recvd\n"
        f"{t0}.000000(+0000) INF wake notification recvd\n"
        f"{t0 + dt.timedelta(seconds=9)}.000000(+0000) ERR DNS resolution failed for service.sift.test\n"
        f"{t0 + dt.timedelta(seconds=60)}.000000(+0000) INF capture complete\n",
        encoding="utf-8",
    )
    con = sqlite3.connect(ep_def_dns_wake / "upm_device_events.db")
    try:
        with con:
            con.execute("CREATE TABLE EVENTS (EVENT_TIME INTEGER, EVENT_NAME TEXT)")
            for sec, ev_name in [(-180, "sys_os_suspend"), (0, "sys_os_resume")]:
                ms = int((t0 + dt.timedelta(seconds=sec)).replace(tzinfo=dt.timezone.utc).timestamp() * 1000)
                con.execute("INSERT INTO EVENTS VALUES (?, ?)", (ms, ev_name))
    finally:
        con.close()
    pred_dns_wake = _replay_single(ep_def_dns_wake, None)
    attr_dns_wake = pc.attribute_episode_outcome(
        pred_dns_wake,
        def_audit,
        target_classes={"dns"},
        collected_basenames=pred_dns_wake["collected_sources"],
    )
    assert attr_dns_wake["primary_mechanism"] == "suppressed_by_sleep_isolation"
    assert attr_dns_wake["filtering_induced_miss_vs_g10"] == 1

    # Case 4: Missing source evidence (pan_gp_netmonitor.log omitted for GlobalProtect path target)
    ep_miss_src = tmp_path / "E_MISS_SRC"
    ep_miss_src.mkdir()
    (ep_miss_src / "PanGPS.log").write_text(
        "(P1200-T01)Info( 10): 06/15/2026 10:00:00:000 PanGPS session active\n"
        "(P1200-T01)Info( 11): 06/15/2026 10:02:00:000 PanGPS keepalive ok\n",
        encoding="utf-8",
    )
    pred_miss_src = _replay_single(ep_miss_src, gp_prod)
    attr_miss_src = pc.attribute_episode_outcome(
        pred_miss_src,
        gp_audit,
        target_classes={"path"},
        collected_basenames=pred_miss_src["collected_sources"],
    )
    assert attr_miss_src["supported_target"] is True
    assert attr_miss_src["primary_mechanism"] == "missing_source_evidence"
    assert attr_miss_src["filtering_induced_miss_vs_g10"] == 0

    # Case 5: Healthy bundle (palo_alto_gp_healthy_bundle)
    pred_healthy = _replay_single(
        REPO_ROOT / "examples" / "palo_alto_gp_healthy_bundle", gp_prod
    )
    attr_healthy = pc.attribute_episode_outcome(
        pred_healthy,
        gp_audit,
        target_classes=set(),
        collected_basenames=pred_healthy["collected_sources"],
    )
    assert attr_healthy["primary_mechanism"] == "true_negative_empty"
    assert attr_healthy["miss_11"] == 0
    assert attr_healthy["extra_11"] == 0

    # Dual-denominator accounting retaining every scheduled case (including 1 non-eligible capture_failure)
    summary = pc.summarize_dual_denominators(
        [
            {"episode": "E01", "status": "eligible", "attribution": attr_iso},
            {"episode": "E02", "status": "eligible", "attribution": attr_underlay_path},
            {"episode": "E03", "status": "eligible", "attribution": attr_dns_ok},
            {"episode": "E04", "status": "eligible", "attribution": attr_dns_wake},
            {"episode": "E05", "status": "eligible", "attribution": attr_miss_src},
            {"episode": "E06", "status": "eligible", "attribution": attr_healthy},
            {"episode": "E07", "status": "capture_failure", "assigned_target": "tunnel"},
        ]
    )
    assert summary["denominators"] == {
        "n_scheduled": 7,
        "n_eligible_all": 6,
        "n_excluded_non_eligible": 1,
        "n_eligible_supported": 5,
        "n_eligible_unsupported": 1,
    }
    # All-eligible counts 3 positive misses (1 unsupported, 1 sleep-suppressed, 1 missing-source),
    # but ONLY 1 filtering_induced_miss_vs_g10!
    assert summary["all_eligible"]["misses_g11"] == 3
    assert summary["all_eligible"]["filtering_induced_misses_vs_g10"] == 1
    assert summary["all_eligible"]["catalog_unsupported_misses"] == 1
    assert summary["all_eligible"]["missing_source_misses"] == 1
    # Supported-only has n_episodes=5, n_positive=4, misses=2, filtering_induced=1
    assert summary["supported_only"]["n_episodes"] == 5
    assert summary["supported_only"]["n_positive"] == 4
    assert summary["supported_only"]["misses_g11"] == 2
    assert summary["supported_only"]["filtering_induced_misses_vs_g10"] == 1
    # Unsupported-only keeps E01 explicitly visible with 0 filtering-induced misses
    assert summary["unsupported_only"]["n_episodes"] == 1
    assert summary["unsupported_only"]["misses_g11"] == 1
    assert summary["unsupported_only"]["filtering_induced_misses_vs_g10"] == 0
