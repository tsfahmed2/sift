"""Tests for Sift's research-library API, counterfactual ablation, corpus evaluation,
Sigma rule importer, OpenTelemetry (OTLP) ingestion, and clock-drift/edge diagnostics."""
from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys
from pathlib import Path

import sift
from zscaler_analyzer import power_model as pm
from zscaler_analyzer.detection_dsl import evaluate_detection, lines_to_events
from zscaler_analyzer.detection_dsl.schema import lint_yaml_file
from zscaler_analyzer.evaluation import verify_llm_citations

REPO_ROOT = Path(__file__).resolve().parent.parent
NO_BYTECODE_ENV = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}


def test_sift_top_level_namespace_and_python_m_sift():
    assert sift.VERSION == sift.__version__
    run = sift.analyze_bundle(
        str(REPO_ROOT / "examples" / "linux_systemd_bundle"),
        product_dir=str(REPO_ROOT / "examples" / "linux_systemd_product"),
    )
    assert run["power_model"]["clock"]["client_log_clock"] == "utc"
    assert [f["id"] for f in run["findings"] if f["is_root_cause"]] == ["LNX-NET-002"]
    retained = [d for d in run["edge_diagnostics"] if d["status"] == "retained"]
    rejected_slp = [d for d in run["edge_diagnostics"] if d["status"] == "rejected_sleep_to_awake"]
    assert len(retained) == 5
    assert len(rejected_slp) == 1 and rejected_slp[0]["cause"] == "LNX-SLP-009"

    proc = subprocess.run(
        [sys.executable, "-B", "-m", "sift", "validate", "--product", "linux_systemd"],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=str(REPO_ROOT), env=NO_BYTECODE_ENV, timeout=60,
    )
    assert proc.returncode == 0 and "Loaded 10 detection definitions" in proc.stdout


def test_clock_calibration_residuals_and_drift_ppm():
    t0 = dt.datetime(2026, 6, 10, 0, 0, 0)
    # Client clock drifts +2.0s over 10,000s = +200.0 ppm
    ledger = [
        (t0, "sleep"),
        (t0 + dt.timedelta(seconds=5000), "wake"),
        (t0 + dt.timedelta(seconds=10000), "sleep"),
    ]
    marks = [
        (t0 + dt.timedelta(seconds=0.0), "sleep"),
        (t0 + dt.timedelta(seconds=5001.0), "wake"),
        (t0 + dt.timedelta(seconds=10002.0), "sleep"),
    ]
    cal = pm.calibrate(marks, ledger, dt.timedelta(hours=-7))
    assert cal["clock"] == "utc"
    assert cal["support_ratio"] == 1.0
    assert cal["median_residual_s"] == 1.0
    assert cal["max_residual_s"] == 2.0
    assert abs(cal["drift_ppm"] - 200.0) < 0.01


def test_counterfactual_ablation_engine_and_cli():
    res = sift.run_ablation(
        str(REPO_ROOT / "examples" / "linux_systemd_bundle"),
        product_dir=str(REPO_ROOT / "examples" / "linux_systemd_product"),
        tolerances=(0.0, 30.0),
        burst_windows=("10s", "60s"),
    )
    by_cond = {c["condition"]: c for c in res["conditions"]}
    assert by_cond["full_sift"]["root_cause_ids"] == ["LNX-NET-002"]
    assert by_cond["full_sift"]["alert_compression_ratio"] == 7.0
    # Ablating power-state isolation leaks overnight RTC dark-wake NTP fault
    assert by_cond["no_power_isolation"]["root_cause_ids"] == ["LNX-NET-002", "LNX-SLP-009"]
    # Ablating clock calibration inverts local (+0200) DHCP loss vs UTC DNS SERVFAIL
    assert by_cond["uncalibrated_clock"]["root_cause_ids"] == ["LNX-DNS-001", "LNX-NET-002"]
    # Ablating causal DAG inflates active findings to 5 roots
    assert by_cond["flat_no_causal_dag"]["root_cause_count"] == 5
    assert by_cond["naive_stateless_alerts"]["root_cause_count"] == 7
    assert len(res["burst_window_sweep"]) == 2
    md = sift.format_ablation_markdown(res)
    assert "Counterfactual Ablation" in md and "7.00x" in md

    proc = subprocess.run(
        [sys.executable, "-B", "-m", "sift", "ablate",
         str(REPO_ROOT / "examples" / "sase_darkwake_bundle"), "--format", "csv"],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=str(REPO_ROOT), env=NO_BYTECODE_ENV, timeout=60,
    )
    assert proc.returncode == 0 and "full_sift,6," in proc.stdout


def test_corpus_evaluation_and_llm_citation_groundedness():
    manifest = str(REPO_ROOT / "regression" / "synthetic_benchmark_corpus.yaml")
    summary = sift.evaluate_corpus([manifest])
    assert summary["cases_evaluated"] == 6
    assert summary["cases_passed"] == 6
    assert summary["detection"]["precision"] == 1.0
    assert summary["detection"]["recall"] == 1.0
    assert summary["detection"]["f1"] == 1.0
    assert summary["root_cause_localization"]["exact_match_accuracy"] == 1.0
    assert summary["healthy_baselines"]["false_positive_rate"] == 0.0

    # Verify LLM [source:index] citation groundedness checker
    sample_lines = [
        ("/b/ZSATunnel.log", "2026-06-09 10:00:00 ERR SERVER_DOWN_ERROR"),
        ("/b/ZSAService.log", "2026-06-09 10:00:01 INF wake"),
    ]
    cit = verify_llm_citations(
        "Root cause seen at [ZSATunnel.log:0] and [ZSAService.log:1], "
        "plus hallucinated [ZSATunnel.log:99] and [Ghost.log:0].",
        sample_lines,
    )
    assert cit["total_citations"] == 4
    assert cit["valid_citations"] == 2
    assert cit["groundedness_rate"] == 0.5


def test_sigma_rule_importer_match_filter_and_timeframe_burst(tmp_path):
    sigma_doc = """
title: SSH Failed Password Brute Force Burst
id: SSH-BRUTE-01
level: high
description: Three or more failed SSH login attempts within two minutes excluding local healthchecks.
logsource:
  product: linux
  service: sshd
detection:
  selection:
    Message|contains:
      - 'Failed password for'
      - 'authentication failure'
  filter_local:
    Message|contains: 'from 127.0.0.1'
  condition: selection and not filter_local | count() >= 3
  timeframe: 2m
references:
  - https://example.org/ssh-brute
falsepositives:
  - Automated localhost monitoring probes
"""
    sift_yaml = sift.convert_sigma_yaml(sigma_doc, sources=[r"auth.*\.log"])
    out_yml = tmp_path / "sigma_imported.yaml"
    out_yml.write_text(sift_yaml, encoding="utf-8")

    # Must pass Sift's strict DSL schema validator with 0 errors and 0 warnings
    issues = lint_yaml_file(str(out_yml))
    assert issues == []

    import yaml
    rules = yaml.safe_load(sift_yaml)
    assert len(rules) == 1
    rule = rules[0]
    assert rule["id"] == "SSH-BRUTE-01"
    assert rule["severity"] == "HIGH"
    assert rule["detect"]["burst"]["threshold"] == 3
    assert rule["detect"]["burst"]["window"] == "2m"

    # Evaluate against sample events: 2 real + 2 filtered localhost -> must NOT fire (2 < 3)
    evs_below = lines_to_events([
        ("auth.log", "2026-06-10 10:00:01 sshd: Failed password for root from 198.51.100.9"),
        ("auth.log", "2026-06-10 10:00:05 sshd: Failed password for health from 127.0.0.1"),
        ("auth.log", "2026-06-10 10:00:10 sshd: Failed password for health from 127.0.0.1"),
        ("auth.log", "2026-06-10 10:00:15 sshd: Failed password for admin from 198.51.100.9"),
    ])
    assert evaluate_detection(rule, evs_below).fired is False

    # Add 3rd non-localhost event within 2m -> MUST fire!
    evs_fire = evs_below + lines_to_events([
        ("auth.log", "2026-06-10 10:00:25 sshd: authentication failure from 198.51.100.9"),
    ])
    res = evaluate_detection(rule, evs_fire)
    assert res.fired is True and len(res.matched_lines) == 3


def test_opentelemetry_otlp_spans_and_logs_ingestion(tmp_path):
    bundle = tmp_path / "otlp_bundle"
    prod = tmp_path / "otlp_prod"
    (prod / "detections").mkdir(parents=True)
    bundle.mkdir()

    (prod / "product.yaml").write_text(
        'product_name: "OTLP Microservice"\nlog_file_patterns: ["*.otlp.jsonl"]\n',
        encoding="utf-8",
    )
    (prod / "detections" / "otlp.yaml").write_text(
        "- id: OTLP-SPAN-001\n"
        "  name: Span Error Detected\n"
        "  severity: HIGH\n"
        "  category: Connectivity\n"
        "  description: Error span in OTLP trace stream\n"
        "  fixes: [Check upstream service]\n"
        "  detect:\n"
        "    match:\n"
        "      pattern: '\\[OTLP_SPAN\\] ERROR service=checkout.*status=STATUS_CODE_ERROR'\n",
        encoding="utf-8",
    )
    (prod / "detections" / "cause_effects.yaml").write_text("[]\n", encoding="utf-8")

    span_payload = {
        "resourceSpans": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "checkout"}}]},
            "scopeSpans": [{
                "spans": [{
                    "name": "ChargeCard",
                    "startTimeUnixNano": "1781092800000000000",
                    "endTimeUnixNano": "1781092801250000000",
                    "status": {"code": "STATUS_CODE_ERROR", "message": "gateway timeout"},
                    "attributes": [{"key": "http.status_code", "value": {"intValue": 504}}],
                }]
            }],
        }]
    }
    (bundle / "traces.otlp.jsonl").write_text(json.dumps(span_payload) + "\n", encoding="utf-8")

    run = sift.analyze_bundle(str(bundle), product_dir=str(prod))
    assert [f["id"] for f in run["findings"]] == ["OTLP-SPAN-001"]
    assert "duration_ms=1250.00" in run["findings"][0]["sample_lines"][0]["line"]


def test_signal_quality_readiness_validation():
    run_ok = sift.analyze_bundle(
        str(REPO_ROOT / "examples" / "linux_systemd_bundle"),
        product_dir=str(REPO_ROOT / "examples" / "linux_systemd_product"),
    )
    sq = run_ok["signal_quality"]
    assert sq["analyzable"] is True
    assert sq["timestamp_parse_ratio"] >= 0.95
    assert sq["distinct_sources"] >= 3
    assert sq["collapsed_record_warnings"] == 0

    # Unparseable / collapsed log lines fail signal-readiness check
    bad_sq = sift.compute_signal_quality(
        [("broken.log", "no timestamp line 1"), ("broken.log", "no timestamp line 2")],
        ["broken.log: 50 of 52 lines carry a time of day but were merged"],
    )
    assert bad_sq["analyzable"] is False
    assert bad_sq["collapsed_record_warnings"] == 1


def test_palo_alto_globalprotect_pack_tgz_archive_and_ablation(tmp_path):
    import tarfile
    from zscaler_analyzer.product_config import resolve_named_product

    gp_prod = resolve_named_product("globalprotect")
    assert gp_prod is not None and Path(gp_prod).name == "palo_alto_gp_product"

    # Pack examples/palo_alto_gp_bundle into an authentic GlobalProtectLogs.tgz archive
    tgz_path = tmp_path / "GlobalProtectLogs.tgz"
    src_bundle = REPO_ROOT / "examples" / "palo_alto_gp_bundle"
    with tarfile.open(tgz_path, "w:gz") as tf:
        for child in sorted(src_bundle.iterdir()):
            tf.add(child, arcname=f"GlobalProtectLogs/{child.name}")

    run = sift.analyze_bundle(str(tgz_path), product_dir=gp_prod)
    assert run["signal_quality"]["analyzable"] is True
    assert run["signal_quality"]["collapsed_record_warnings"] == 0
    assert run["power_model"]["clock"]["client_log_clock"] == "utc"
    assert [f["id"] for f in run["findings"] if f["is_root_cause"]] == ["PAN-GP-010"]
    sleep_ids = sorted(f["id"] for f in run["findings"] if f["sleep_time"])
    assert sleep_ids == ["PAN-GP-011", "PAN-GP-012"]

    ablation = sift.run_ablation(str(src_bundle), product_dir=gp_prod)
    by_cond = {c["condition"]: c for c in ablation["conditions"]}
    assert by_cond["full_sift"]["root_cause_ids"] == ["PAN-GP-010"]
    assert by_cond["full_sift"]["alert_compression_ratio"] == 8.0
    assert by_cond["no_power_isolation"]["root_cause_ids"] == ["PAN-GP-010", "PAN-GP-011"]
    assert by_cond["uncalibrated_clock"]["root_cause_ids"] == ["PAN-GP-003", "PAN-GP-010"]

