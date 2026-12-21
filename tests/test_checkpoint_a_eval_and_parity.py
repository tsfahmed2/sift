"""Checkpoint A Sections 4 & 5 regression suite:
- Evaluation manifest pre-scan validation, disjoint case states, strict vs
  optional missing-bundle handling, unusable-evidence rejection, confusion
  counts, zero-denominator None/null/N/A metrics, and ranked Top-1 vs overlap
  vs exact-set root localization.
- Structural readiness (compute_signal_quality), CLI/API JSON parity across
  all 4 incident bundles + 2 healthy baselines + redaction + suppression, and
  exception-safe in-process product isolation.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

import pytest
import yaml

import sift
from zscaler_analyzer import ISSUE_DEFINITIONS
from zscaler_analyzer.evaluation import verify_llm_citations

REPO_ROOT = Path(__file__).resolve().parent.parent
NO_BYTECODE_ENV = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}


def _run_cli(*args: str, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", "-m", "sift", *args],
        cwd=str(cwd),
        env=NO_BYTECODE_ENV,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
    )


def test_six_public_cases_strict_and_missing_bundle_modes(tmp_path):
    pub_manifest = REPO_ROOT / "regression" / "synthetic_benchmark_corpus.yaml"
    placeholder_manifest = REPO_ROOT / "regression" / "darkwake_20260609.yaml"

    # 1. Six public cases pass with 24 TP, 22 TN, 0 FP, 0 FN, exit 0
    json_out = tmp_path / "pub6.json"
    p_ok = _run_cli("evaluate", str(pub_manifest), "--format", "json", "-o", str(json_out))
    assert p_ok.returncode == 0
    s_ok = json.loads(json_out.read_text(encoding="utf-8"))
    assert s_ok["cases_requested"] == 6
    assert s_ok["cases_evaluated"] == 6
    assert s_ok["cases_passed"] == 6
    assert s_ok["cases_failed"] == 0
    assert s_ok["cases_invalid"] == 0
    assert s_ok["cases_skipped"] == 0
    assert s_ok["detection"] == {
        "tp": 24,
        "fp": 0,
        "fn": 0,
        "tn": 22,
        "unlabeled_fired": 0,
        "precision": 1.0,
        "recall": 1.0,
        "f1": 1.0,
    }
    rc = s_ok["root_cause_localization"]
    assert rc["incident_labeled_cases"] == 4
    assert rc["exact_match_accuracy"] == 1.0
    assert rc["any_overlap_accuracy"] == 1.0
    assert rc["top1_accuracy"] == 1.0
    assert rc["healthy_empty_root_labeled_cases"] == 2
    assert rc["healthy_empty_root_accuracy"] == 1.0
    assert rc["compression_contributing_cases"] == 4
    assert rc["mean_alert_compression"] == 6.0
    assert s_ok["calibration"]["clock_labeled_cases"] == 3
    assert s_ok["calibration"]["clock_accuracy"] == 1.0
    assert s_ok["calibration"]["sleep_labeled_cases"] == 3
    assert s_ok["calibration"]["sleep_isolation_accuracy"] == 1.0

    # 2. Placeholder manifest alone in strict mode -> invalid, 0 evaluated, nonzero exit
    p_miss = _run_cli("evaluate", str(placeholder_manifest), "--format", "json")
    assert p_miss.returncode != 0
    s_miss = json.loads(p_miss.stdout)
    assert s_miss["cases_requested"] == 1
    assert s_miss["cases_evaluated"] == 0
    assert s_miss["cases_invalid"] == 1
    assert s_miss["detection"]["precision"] is None
    assert s_miss["detection"]["recall"] is None
    assert s_miss["detection"]["f1"] is None

    # 3. Placeholder manifest alone EVEN with --allow-missing-bundles -> 0 evaluated -> nonzero exit!
    p_miss_allow = _run_cli("evaluate", str(placeholder_manifest), "--allow-missing-bundles", "--format", "json")
    assert p_miss_allow.returncode != 0
    s_miss_allow = json.loads(p_miss_allow.stdout)
    assert s_miss_allow["cases_requested"] == 1
    assert s_miss_allow["cases_evaluated"] == 0
    assert s_miss_allow["cases_skipped"] == 1
    assert s_miss_allow["all_passed"] is False

    # 4. Six valid + one missing in strict mode -> 7 requested, 6 evaluated, 1 invalid, nonzero exit
    p_mix_strict = _run_cli("evaluate", str(pub_manifest), str(placeholder_manifest), "--format", "json")
    assert p_mix_strict.returncode != 0
    s_mix_strict = json.loads(p_mix_strict.stdout)
    assert s_mix_strict["cases_requested"] == 7
    assert s_mix_strict["cases_evaluated"] == 6
    assert s_mix_strict["cases_passed"] == 6
    assert s_mix_strict["cases_invalid"] == 1
    assert s_mix_strict["cases_skipped"] == 0

    # 5. Six valid + one missing with --allow-missing-bundles -> 7 requested, 6 evaluated, 1 skipped, exit 0
    p_mix_allow = _run_cli(
        "evaluate", str(pub_manifest), str(placeholder_manifest), "--allow-missing-bundles", "--format", "json"
    )
    assert p_mix_allow.returncode == 0
    s_mix_allow = json.loads(p_mix_allow.stdout)
    assert s_mix_allow["cases_requested"] == 7
    assert s_mix_allow["cases_evaluated"] == 6
    assert s_mix_allow["cases_skipped"] == 1
    md_mix = sift.format_evaluation_markdown(s_mix_allow)
    assert "1 skipped" in md_mix and "| SKIP |" in md_mix


def test_manifest_validation_rejects_malformed_empty_omitted_bundle_and_contradictions(tmp_path):
    # Put a trap log file in tmp_path to verify omitted/dot bundle_dir NEVER scans the manifest directory!
    (tmp_path / "ZSATunnel.log").write_text(
        "2026-06-09 10:00:00(-0700) ERR SERVER_DOWN_ERROR trap\n", encoding="utf-8"
    )

    m_malformed = tmp_path / "malformed.yaml"
    m_malformed.write_text("cases: [\n  unclosed", encoding="utf-8")
    res_mal = sift.evaluate_corpus([str(m_malformed)])
    assert len(res_mal["document_errors"]) == 1 and res_mal["document_errors"][0]["error_type"] == "malformed_yaml"
    assert _run_cli("evaluate", str(m_malformed)).returncode != 0

    m_empty = tmp_path / "empty.yaml"
    m_empty.write_text("", encoding="utf-8")
    res_emp = sift.evaluate_corpus([str(m_empty)])
    assert res_emp["document_errors"][0]["error_type"] == "empty_document"

    m_empty_list = tmp_path / "empty_list.yaml"
    m_empty_list.write_text("cases: []\n", encoding="utf-8")
    res_el = sift.evaluate_corpus([str(m_empty_list)])
    assert res_el["document_errors"][0]["error_type"] == "empty_case_list"

    valid_bundle = str(REPO_ROOT / "examples" / "iot_gateway_bundle")
    valid_prod = str(REPO_ROOT / "examples" / "iot_gateway_product")

    m_cases = tmp_path / "bad_cases.yaml"
    m_cases.write_text(
        yaml.safe_dump({
            "cases": [
                {"name": "omitted_bundle"},
                {"name": "blank_bundle", "bundle_dir": "   "},
                {"name": "dot_manifest_dir", "bundle_dir": "."},
                {"name": "bad_product_dir", "bundle_dir": valid_bundle, "product_dir": str(tmp_path / "no_such_prod")},
                {
                    "name": "contradict_fire",
                    "bundle_dir": valid_bundle,
                    "product_dir": valid_prod,
                    "must_fire": ["EDGE-001"],
                    "must_not_fire": ["EDGE-001"],
                },
                {
                    "name": "contradict_healthy",
                    "bundle_dir": valid_bundle,
                    "product_dir": valid_prod,
                    "healthy_baseline": True,
                    "must_fire": ["EDGE-001"],
                },
                "not_a_mapping",
            ]
        }),
        encoding="utf-8",
    )
    # Even with allow_missing_bundles=True, NONE of these may be skipped; all 7 must be invalid!
    res_bad = sift.evaluate_corpus([str(m_cases)], allow_missing_bundles=True)
    assert res_bad["cases_requested"] == 7
    assert res_bad["cases_invalid"] == 7
    assert res_bad["cases_skipped"] == 0
    assert res_bad["cases_evaluated"] == 0
    # Confirm trap ZSATunnel.log in tmp_path was never analyzed
    assert all(c["fired_ids"] == [] for c in res_bad["cases"])


def test_signal_quality_readiness_and_unusable_healthy_rejection(tmp_path):
    # 1. Timestamped snapshot + 1 untimed text line -> 0.0 text coverage, analyzable=False
    sq_mixed = sift.compute_signal_quality(
        [
            ("events.db", "2026-06-09 10:00:00 SUSPEND"),
            ("app.log", "plain untimed text line without any clock"),
        ],
        [],
    )
    assert sq_mixed["text_log_lines"] == 1
    assert sq_mixed["snapshot_lines"] == 1
    assert sq_mixed["timestamped_text_lines"] == 0
    assert sq_mixed["timestamped_snapshot_lines"] == 1
    assert sq_mixed["timestamp_parse_ratio"] == 0.0
    assert sq_mixed["snapshot_only"] is False
    assert sq_mixed["analyzable"] is False
    assert sq_mixed["temporal_span_population"] == "timestamped_text_lines"
    assert sq_mixed["temporal_span_seconds"] == 0.0

    # 2. Snapshot-only data -> timestamp_parse_ratio=None, snapshot_only=True, analyzable=True
    sq_snap = sift.compute_signal_quality(
        [("crash_report.ips", "Process: helper\nException Type: EXC_BAD_ACCESS")],
        [],
    )
    assert sq_snap["snapshot_only"] is True
    assert sq_snap["timestamp_parse_ratio"] is None
    assert sq_snap["analyzable"] is True

    # 3. Empty data -> timestamp_parse_ratio=None, snapshot_only=False, analyzable=False
    sq_empty = sift.compute_signal_quality([], [])
    assert sq_empty["snapshot_only"] is False
    assert sq_empty["timestamp_parse_ratio"] is None
    assert sq_empty["analyzable"] is False

    # 4. End-to-end mixed snapshot + untimed text bundle:
    #    Ordinary analysis warns and returns signal_quality; formal evaluation rejects as invalid!
    mixed_bundle = tmp_path / "mixed_unusable"
    mixed_bundle.mkdir()
    (mixed_bundle / "crash.ips").write_text("2026-06-09 01:00:00 crash snapshot\n", encoding="utf-8")
    (mixed_bundle / "ZSATunnel.log").write_text("untimed text line without timestamp\n", encoding="utf-8")

    ordinary = sift.analyze_bundle(str(mixed_bundle))
    assert ordinary["signal_quality"]["analyzable"] is False
    assert ordinary["signal_quality"]["timestamp_parse_ratio"] == 0.0

    p_ord = _run_cli("analyze", str(mixed_bundle), "--output", str(tmp_path / "ord.html"), "--json-output", str(tmp_path / "ord.json"))
    assert p_ord.returncode == 0
    assert "Readiness warning" in p_ord.stdout

    empty_bundle = tmp_path / "empty_dir"
    empty_bundle.mkdir()
    untimed_bundle = tmp_path / "untimed_dir"
    untimed_bundle.mkdir()
    (untimed_bundle / "ZSATunnel.log").write_text("no timestamp anywhere\nanother untimed row\n", encoding="utf-8")

    trap_manifest = tmp_path / "false_healthy_traps.yaml"
    trap_manifest.write_text(
        yaml.safe_dump({
            "cases": [
                {"name": "empty_healthy_trap", "bundle_dir": str(empty_bundle), "healthy_baseline": True},
                {"name": "untimed_healthy_trap", "bundle_dir": str(untimed_bundle), "healthy_baseline": True},
                {"name": "mixed_snap_untimed_trap", "bundle_dir": str(mixed_bundle), "healthy_baseline": True},
            ]
        }),
        encoding="utf-8",
    )
    res_trap = sift.evaluate_corpus([str(trap_manifest)])
    assert res_trap["cases_invalid"] == 3
    assert res_trap["cases_evaluated"] == 0
    assert _run_cli("evaluate", str(trap_manifest)).returncode != 0


def test_confusion_counts_undefined_metrics_zero_roots_and_competing_top1_ranking(tmp_path):
    linux_bundle = str(REPO_ROOT / "examples" / "linux_systemd_bundle")
    linux_prod = str(REPO_ROOT / "examples" / "linux_systemd_product")
    linux_healthy = str(REPO_ROOT / "examples" / "linux_healthy_bundle")
    gp_healthy = str(REPO_ROOT / "examples" / "palo_alto_gp_healthy_bundle")
    gp_prod = str(REPO_ROOT / "examples" / "palo_alto_gp_product")

    # 1. Linux incident deliberately labeled healthy with NO must_not_fire list -> 7 FP in row AND aggregate!
    m_mislabeled = tmp_path / "mislabeled_healthy.yaml"
    m_mislabeled.write_text(
        yaml.safe_dump({
            "cases": [{
                "name": "linux_incident_as_healthy",
                "product_dir": linux_prod,
                "bundle_dir": linux_bundle,
                "healthy_baseline": True,
            }]
        }),
        encoding="utf-8",
    )
    s_mis = sift.evaluate_corpus([str(m_mislabeled)])
    assert s_mis["cases"][0]["status"] == "failed"
    assert s_mis["cases"][0]["fp"] == 7
    assert s_mis["detection"]["fp"] == 7
    assert s_mis["detection"]["tp"] == 0 and s_mis["detection"]["fn"] == 0
    # TP=0, FP=7, FN=0 -> precision=0.0, recall=None, f1=0.0!
    assert s_mis["detection"]["precision"] == 0.0
    assert s_mis["detection"]["recall"] is None
    assert s_mis["detection"]["f1"] == 0.0

    # 2. Exact TP=0, FP=2, FN=0 check + partially labeled incident check
    m_tp0_fp2 = tmp_path / "tp0_fp2.yaml"
    m_tp0_fp2.write_text(
        yaml.safe_dump({
            "cases": [{
                "name": "partial_with_2_fp",
                "product_dir": linux_prod,
                "bundle_dir": linux_bundle,
                "must_not_fire": ["LNX-NET-002", "LNX-DNS-001"],
            }]
        }),
        encoding="utf-8",
    )
    s_fp2 = sift.evaluate_corpus([str(m_tp0_fp2)])
    assert s_fp2["detection"]["tp"] == 0
    assert s_fp2["detection"]["fp"] == 2
    assert s_fp2["detection"]["fn"] == 0
    assert s_fp2["detection"]["precision"] == 0.0
    assert s_fp2["detection"]["recall"] is None
    assert s_fp2["detection"]["f1"] == 0.0
    assert s_fp2["detection"]["unlabeled_fired"] == 5

    # 3. Healthy-only corpus with 0 findings -> passes (exit 0), TP=FP=FN=0 -> precision/recall/f1 all None!
    m_healthy_only = tmp_path / "healthy_only.yaml"
    m_healthy_only.write_text(
        yaml.safe_dump({
            "cases": [
                {
                    "name": "h_linux",
                    "product_dir": linux_prod,
                    "bundle_dir": linux_healthy,
                    "healthy_baseline": True,
                    "must_not_fire": ["LNX-NET-002", "LNX-DNS-001"],
                    "expected_root_causes": [],
                },
                {
                    "name": "h_gp",
                    "product_dir": gp_prod,
                    "bundle_dir": gp_healthy,
                    "healthy_baseline": True,
                    "must_not_fire": ["PAN-GP-010"],
                    "expected_root_causes": [],
                },
            ]
        }),
        encoding="utf-8",
    )
    p_ho = _run_cli("evaluate", str(m_healthy_only), "--format", "json")
    assert p_ho.returncode == 0
    s_ho = json.loads(p_ho.stdout)
    assert s_ho["detection"]["precision"] is None
    assert s_ho["detection"]["recall"] is None
    assert s_ho["detection"]["f1"] is None
    assert s_ho["detection"]["tn"] == 3
    assert s_ho["root_cause_localization"]["incident_labeled_cases"] == 0
    assert s_ho["root_cause_localization"]["exact_match_accuracy"] is None
    assert s_ho["root_cause_localization"]["healthy_empty_root_accuracy"] == 1.0
    assert s_ho["citations"]["groundedness_rate"] is None
    md_ho = sift.format_evaluation_markdown(s_ho)
    assert "`N/A`" in md_ho

    # Zero citations in verify_llm_citations -> None
    assert verify_llm_citations("No bracket citations here.", [("a.log", "line")])["groundedness_rate"] is None

    # 4. Nonempty analysis with ZERO candidate roots (effect-only unexplained finding LNX-SSH-007)
    zero_root_bundle = tmp_path / "zero_root_bundle"
    zero_root_bundle.mkdir()
    (zero_root_bundle / "sshd.log").write_text(
        "2026-06-10 10:00:00 edge-gw sshd[412]: pam_krb5(sshd:auth): Cannot resolve network address for KDC in requested realm\n"
        "2026-06-10 10:00:05 edge-gw sshd[412]: pam_krb5(sshd:auth): Cannot resolve network address for KDC in requested realm\n"
        "2026-06-10 10:00:10 edge-gw sshd[412]: pam_krb5(sshd:auth): Cannot resolve network address for KDC in requested realm\n",
        encoding="utf-8",
    )
    m_zero_root = tmp_path / "zero_root.yaml"
    m_zero_root.write_text(
        yaml.safe_dump({
            "cases": [{
                "name": "effect_only_zero_roots",
                "product_dir": linux_prod,
                "bundle_dir": str(zero_root_bundle),
                "expected_root_causes": ["LNX-NET-002"],
            }]
        }),
        encoding="utf-8",
    )
    s_zr = sift.evaluate_corpus([str(m_zero_root)])
    c_zr = s_zr["cases"][0]
    assert len(c_zr["fired_ids"]) >= 1
    assert c_zr["actual_roots"] == []
    assert c_zr["alert_compression"] is None
    assert c_zr["root_top1"] is False
    assert s_zr["root_cause_localization"]["compression_contributing_cases"] == 0
    assert s_zr["root_cause_localization"]["mean_alert_compression"] is None

    # 5. Competing candidates LNX-NET-002 and LNX-MTU-003: switch ONLY expected_root_causes!
    comp_bundle = tmp_path / "two_roots_bundle"
    comp_bundle.mkdir()
    for child in Path(linux_bundle).iterdir():
        (comp_bundle / child.name).write_bytes(child.read_bytes())
    # Append MTU blackhole line to systemd_journal.log so both LNX-NET-002 and LNX-MTU-003 fire as candidate roots
    with (comp_bundle / "systemd_journal.log").open("a", encoding="utf-8") as fh:
        fh.write(
            "2026-06-10 14:10:02 edge-gw kernel: wg0: fragmentation needed and DF set on tunnel interface\n"
        )

    overlaps = exacts = top1s = 0
    for sole_expected in ("LNX-NET-002", "LNX-MTU-003"):
        m_comp = tmp_path / f"comp_{sole_expected}.yaml"
        m_comp.write_text(
            yaml.safe_dump({
                "cases": [{
                    "name": f"expect_{sole_expected}",
                    "product_dir": linux_prod,
                    "bundle_dir": str(comp_bundle),
                    "expected_root_causes": [sole_expected],
                }]
            }),
            encoding="utf-8",
        )
        p_comp = _run_cli("evaluate", str(m_comp), "--format", "json")
        assert p_comp.returncode == 1  # failed exact match, valid execution (not 2)
        s_comp = json.loads(p_comp.stdout)
        row = s_comp["cases"][0]
        assert row["status"] == "failed"
        assert set(row["actual_roots"]) == {"LNX-NET-002", "LNX-MTU-003"}
        assert len(row["ranked_roots"]) == 2
        overlaps += int(bool(row["root_any_overlap"]))
        exacts += int(bool(row["root_exact"]))
        top1s += int(bool(row["root_top1"]))

    assert overlaps == 2
    assert exacts == 0
    assert top1s == 1


@pytest.mark.parametrize("bundle_rel,prod_rel", [
    ("examples/sase_darkwake_bundle", None),
    ("examples/linux_systemd_bundle", "examples/linux_systemd_product"),
    ("examples/palo_alto_gp_bundle", "examples/palo_alto_gp_product"),
    ("examples/iot_gateway_bundle", "examples/iot_gateway_product"),
    ("examples/linux_healthy_bundle", "examples/linux_systemd_product"),
    ("examples/palo_alto_gp_healthy_bundle", "examples/palo_alto_gp_product"),
])
def test_cli_json_and_python_api_parity_across_six_bundles(
    tmp_path, bundle_rel: str, prod_rel: str | None
):
    bundle_path = REPO_ROOT / bundle_rel
    prod_path = str(REPO_ROOT / prod_rel) if prod_rel else None

    api_res = sift.analyze_bundle(str(bundle_path), product_dir=prod_path)

    out_html = tmp_path / "report.html"
    out_json = tmp_path / "report.json"
    cli_args = ["analyze", str(bundle_path), "--output", str(out_html), "--json-output", str(out_json), "--silent"]
    if prod_path:
        cli_args = ["--product-dir", prod_path, *cli_args]
    proc = _run_cli(*cli_args)
    assert proc.returncode in (0, 1)
    cli_res = json.loads(out_json.read_text(encoding="utf-8"))

    # Normalize only inherently variable/mode-specific meta fields (documented in build_analysis_payload)
    assert cli_res["signal_quality"] == api_res["signal_quality"]
    assert cli_res["stats"] == api_res["stats"]
    assert cli_res["active_edges"] == api_res["active_edges"]
    assert cli_res["edge_diagnostics"] == api_res["edge_diagnostics"]
    assert cli_res["power_model"] == api_res["power_model"]
    assert cli_res["suppressed_findings"] == api_res["suppressed_findings"]
    assert cli_res["collection_warnings"] == api_res["collection_warnings"]
    assert cli_res["redacted"] == api_res["redacted"]
    assert len(cli_res["findings"]) == len(api_res["findings"])
    for cf, af in zip(cli_res["findings"], api_res["findings"]):
        for key in (
            "id", "name", "severity", "confidence", "category", "hit_count",
            "first_seen", "last_seen", "is_root_cause", "is_secondary",
            "unexplained", "sleep_time", "power_context", "caused_findings",
        ):
            assert cf[key] == af[key], f"Mismatch on {bundle_rel} finding {cf['id']} key {key}"


def test_redaction_and_suppression_parity_and_exception_safe_product_isolation(tmp_path):
    # 1. Synthetic bundle with harmless synthetic PII markers + suppression file
    bdir = tmp_path / "pii_iot_bundle"
    bdir.mkdir()
    pdir = REPO_ROOT / "examples" / "iot_gateway_product"
    src_iot = REPO_ROOT / "examples" / "iot_gateway_bundle"
    for child in src_iot.iterdir():
        text = child.read_text(encoding="utf-8")
        text += (
            "\n2026-06-11 09:05:00 gw modem[99]: user=synthetic.operator@example.org "
            "src_ip=10.199.88.77 mac=AA:BB:CC:11:22:33 Authorization: Bearer SYNTHETIC_SECRET_TOKEN_999\n"
        )
        (bdir / child.name).write_text(text, encoding="utf-8")

    ignore_yml = tmp_path / "ignore.yaml"
    ignore_yml.write_text(
        "suppressions:\n"
        "  - id: EDGE-003\n"
        "    reason: Ticketed maintenance for synthetic.operator@example.org\n",
        encoding="utf-8",
    )

    api_red = sift.analyze_bundle(
        str(bdir), product_dir=str(pdir), redact=True, ignore_path=str(ignore_yml)
    )
    out_html = tmp_path / "red.html"
    out_json = tmp_path / "red.json"
    out_md = tmp_path / "red.md"
    proc = _run_cli(
        "--product-dir", str(pdir),
        "analyze", str(bdir),
        "--redact", "--ignore", str(ignore_yml),
        "--output", str(out_html),
        "--json-output", str(out_json),
        "--markdown", str(out_md),
        "--silent",
    )
    assert proc.returncode == 0
    cli_red = json.loads(out_json.read_text(encoding="utf-8"))

    assert api_red["redacted"] is True and cli_red["redacted"] is True
    assert [f["id"] for f in api_red["findings"]] == ["EDGE-002", "EDGE-001"]
    assert [f["id"] for f in cli_red["findings"]] == ["EDGE-002", "EDGE-001"]
    assert [s["id"] for s in api_red["suppressed_findings"]] == ["EDGE-003"]
    assert [s["id"] for s in cli_red["suppressed_findings"]] == ["EDGE-003"]
    assert api_red["active_edges"] == [["EDGE-001", "EDGE-002"]]
    assert cli_red["active_edges"] == [["EDGE-001", "EDGE-002"]]

    forbidden_markers = (
        "synthetic.operator@example.org",
        "10.199.88.77",
        "AA:BB:CC:11:22:33",
        "SYNTHETIC_SECRET_TOKEN_999",
    )
    for blob_name, blob in [
        ("api_json", json.dumps(api_red)),
        ("cli_json", out_json.read_text(encoding="utf-8")),
        ("html", out_html.read_text(encoding="utf-8")),
        ("markdown", out_md.read_text(encoding="utf-8")),
    ]:
        for marker in forbidden_markers:
            assert marker not in blob, f"Marker {marker!r} leaked in {blob_name}"

    # 2. Exception-safe product alternation within a single Python process
    assert len(ISSUE_DEFINITIONS) == 286
    assert os.environ.get("SIFT_PRODUCT_DIR") is None

    # Valid custom pack 1
    r_lnx = sift.analyze_bundle(
        str(REPO_ROOT / "examples" / "linux_systemd_bundle"),
        product_dir=str(REPO_ROOT / "examples" / "linux_systemd_product"),
    )
    assert [f["id"] for f in r_lnx["findings"] if f["is_root_cause"]] == ["LNX-NET-002"]
    assert len(ISSUE_DEFINITIONS) == 286
    assert os.environ.get("SIFT_PRODUCT_DIR") is None

    # Invalid missing product.yaml raises FileNotFoundError without leaking state
    with pytest.raises(FileNotFoundError):
        sift.analyze_bundle(
            str(REPO_ROOT / "examples" / "sase_darkwake_bundle"),
            product_dir=str(tmp_path / "nonexistent_product"),
        )
    assert len(ISSUE_DEFINITIONS) == 286
    assert os.environ.get("SIFT_PRODUCT_DIR") is None

    # Product pack with valid product.yaml but missing bundle raises FileNotFoundError cleanly
    with pytest.raises(FileNotFoundError):
        sift.analyze_bundle(
            str(tmp_path / "nonexistent_bundle"),
            product_dir=str(REPO_ROOT / "examples" / "palo_alto_gp_product"),
        )
    assert len(ISSUE_DEFINITIONS) == 286
    assert os.environ.get("SIFT_PRODUCT_DIR") is None

    # Default SASE bundle immediately succeeds with all 286 default rules intact
    r_sase = sift.analyze_bundle(str(REPO_ROOT / "examples" / "sase_darkwake_bundle"))
    assert [f["id"] for f in r_sase["findings"] if f["is_root_cause"]] == ["ZIA-010"]
    assert len(ISSUE_DEFINITIONS) == 286
