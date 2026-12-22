"""Tests for Stage 07 independent diagnostic baseline comparator."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from experiments import compare_independent_baseline as cib
from experiments import independent_baseline as ib


def _write_log(folder: Path, filename: str, lines: list[str]) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    p = folder / filename
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


def test_runs_with_sift_unavailable_and_blocks_sift_imports(tmp_path: Path) -> None:
    ep_dir = tmp_path / "episodes" / "E001"
    _write_log(
        ep_dir,
        "client.log",
        [
            "2026-06-09 12:00:00.000000(+0000) INF session initialized",
            "2026-06-09 12:01:00.000000(+0000) INF sleep notification recvd",
            "2026-06-09 12:04:00.000000(+0000) INF wake notification recvd",
            "2026-06-09 12:04:20.000000(+0000) ERR DNS resolution failed for study name",
            "2026-06-09 12:04:45.000000(+0000) ERR DNS resolution failed for study name",
            "2026-06-09 12:06:00.000000(+0000) INF end of diagnostic interval",
        ],
    )
    out_dir = tmp_path / "pred_no_sift"

    # Subprocess explicitly activates MetaPathFinder blocking `sift` and `zscaler_analyzer`
    code = (
        "import sys, pytest\n"
        "from pathlib import Path\n"
        "from experiments import independent_baseline as ib\n"
        "ib.install_sift_import_blocker()\n"
        "try:\n"
        "    import sift\n"
        "    raise AssertionError('sift import should have failed')\n"
        "except ImportError:\n"
        "    pass\n"
        "try:\n"
        "    import zscaler_analyzer\n"
        "    raise AssertionError('zscaler_analyzer import should have failed')\n"
        "except ImportError:\n"
        "    pass\n"
        f"m = ib.predict_episodes_dir(Path(r'{ep_dir.parent}'), Path(r'{out_dir}'))\n"
        "assert m['sift_loaded'] is False\n"
    )
    proc = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    pred = json.loads((out_dir / "E001.json").read_text(encoding="utf-8"))
    assert pred["status"] == "predicted_fault"
    assert pred["predicted_classes"] == ["dns"]
    assert pred["landmark_mode"] == "observed_wake_marker"


def test_invariance_to_filenames_labels_schedule_order_and_sift_outputs(tmp_path: Path) -> None:
    lines = [
        "2026-06-09 12:00:00.000000(-0500)[101:1] INF session initialized",
        "2026-06-09 12:01:00.000000(-0500)[101:1] INF sleep notification recvd",
        "2026-06-09 12:04:00.000000(-0500)[101:1] INF wake notification recvd",
        "2026-06-09 12:04:18.000000(-0500)[101:1] ERR tunnel disconnect",
        "2026-06-09 12:04:42.000000(-0500)[101:1] ERR tunnel disconnect",
        "2026-06-09 12:06:00.000000(-0500)[101:1] INF end of diagnostic interval",
    ]

    # Variant A: standard filename, no auxiliary files
    dir_a = tmp_path / "run_a" / "E010"
    _write_log(dir_a, "ZSATunnel_2026.log", lines)
    pred_a = ib.predict_episode(dir_a, episode_id="FIXED")

    # Variant B: completely renamed files split across two arbitrary `.log` names, reversed line order,
    # plus altered labels, schedule CSVs, and bogus Sift output files in parent and episode directories
    dir_b = tmp_path / "run_b" / "E999"
    _write_log(dir_b, "arbitrary_ part1.log", list(reversed(lines[:3])))
    _write_log(dir_b, "zzz_renamed_part2.log", list(reversed(lines[3:])))
    (dir_b / "truth_labels.csv").write_text("episode,observed_condition\nE999,persistent_dns\n", encoding="utf-8")
    (dir_b / "operator_schedule.csv").write_text("episode,order,assigned_condition\nE999,8,sham\n", encoding="utf-8")
    (dir_b / "sift_review_output.json").write_text('{"nominated_roots":["DNS-001"]}\n', encoding="utf-8")
    (tmp_path / "run_b" / "adjudicated.csv").write_text("episode,status\nE999,capture_failure\n", encoding="utf-8")

    pred_b = ib.predict_episode(dir_b, episode_id="FIXED")
    assert pred_a == pred_b
    assert pred_a["predicted_classes"] == ["tunnel"]


def test_distractors_unrelated_dns_duplicates_recovery_mixed_faults_quiet_and_unsupported(tmp_path: Path) -> None:
    # 1. Quiet control + distracting sleep-suppressed tunnel lines + unrelated DNS text -> predicted_clean
    d_quiet = tmp_path / "quiet"
    _write_log(
        d_quiet,
        "a.log",
        [
            "2026-06-09 09:00:00.000000(+0000) INF Updating forwarding profile to: (TUNNEL)",
            "2026-06-09 09:01:00.000000(+0000) INF sleep notification recvd",
            "2026-06-09 09:02:00.000000(+0000) INF Skip raising ZPN connection failure events because system is in sleep state",
            "2026-06-09 09:04:00.000000(+0000) INF wake notification recvd",
            "2026-06-09 09:04:04.000000(+0000) WAR tunnel disconnect",  # single hit within 10s wake settle grace!
            "2026-06-09 09:04:20.000000(+0000) INF DNS cache initialized; DNS TTL=60s",
            "2026-06-09 09:04:30.000000(+0000) INF DNS server configured: 192.168.50.1 (mDNS bonjour active)",
            "2026-06-09 09:04:40.000000(+0000) INF tunnel keepalive ok",
            "2026-06-09 09:06:00.000000(+0000) INF end of diagnostic interval",
        ],
    )
    r_quiet = ib.predict_episode(d_quiet)
    assert r_quiet["status"] == "predicted_clean"
    assert r_quiet["predicted_classes"] == []
    assert r_quiet["abstained"] is False

    # 2. Duplicated fault lines at exact same timestamp -> must NOT count as >=2 distinct timestamps >=10s; abstains!
    d_dup = tmp_path / "dup"
    _write_log(
        d_dup,
        "dup1.log",
        [
            "2026-06-09 09:00:00.000000(+0000) INF session initialized",
            "2026-06-09 09:04:00.000000(+0000) INF wake notification recvd",
            "2026-06-09 09:04:25.000000(+0000) ERR DNS resolution failed for study name",
            "2026-06-09 09:04:25.000000(+0000) ERR DNS resolution failed for study name",
            "2026-06-09 09:06:00.000000(+0000) INF end",
        ],
    )
    _write_log(
        d_dup,
        "dup2.log",
        [
            "2026-06-09 09:04:25.000000(+0000) ERR DNS resolution failed for study name",
        ],
    )
    r_dup = ib.predict_episode(d_dup)
    assert r_dup["status"] == "abstained"
    assert r_dup["abstained"] is True
    assert r_dup["predicted_classes"] == []
    assert r_dup["diagnostics"]["duplicates_removed"] == 2

    # 3. Repeated failures followed by explicit recovery -> predicted_clean
    d_rec = tmp_path / "recovered"
    _write_log(
        d_rec,
        "rec.log",
        [
            "2026-06-09 09:00:00.000000(+0000) INF session initialized",
            "2026-06-09 09:04:00.000000(+0000) INF wake notification recvd",
            "2026-06-09 09:04:15.000000(+0000) ERR tunnel disconnect",
            "2026-06-09 09:04:35.000000(+0000) ERR tunnel disconnect",
            "2026-06-09 09:04:50.000000(+0000) INF connection restored",
            "2026-06-09 09:06:00.000000(+0000) INF end",
        ],
    )
    r_rec = ib.predict_episode(d_rec)
    assert r_rec["status"] == "predicted_clean"
    assert r_rec["predicted_classes"] == []
    assert r_rec["diagnostics"]["class_summaries"]["tunnel"]["recovered_hits"] == 2

    # 4. Mixed faults (both DNS and tunnel persist post-return in an awake control using trailing_awake_window)
    d_mix = tmp_path / "mixed_awake"
    _write_log(
        d_mix,
        "awake.log",
        [
            "2026-06-09 08:56:00.000000(+0000) INF session initialized",
            "2026-06-09 09:00:15.000000(+0000) ERR DNS resolution failed for study name",
            "2026-06-09 09:00:20.000000(+0000) ERR tunnel disconnect",
            "2026-06-09 09:00:40.000000(+0000) ERR DNS lookup timed out",
            "2026-06-09 09:00:45.000000(+0000) ERR tunnel session lost",
            "2026-06-09 09:02:00.000000(+0000) INF end of diagnostic interval",
        ],
    )
    r_mix = ib.predict_episode(d_mix)
    assert r_mix["landmark_mode"] == "trailing_awake_window"
    assert r_mix["status"] == "predicted_fault"
    assert r_mix["predicted_classes"] == ["dns", "tunnel"]
    assert r_mix["predicted_label"] == "dns|tunnel"

    # 5. Unsupported formats: OTLP JSONL only & non-ISO PanGPS format
    d_otlp = tmp_path / "otlp_only"
    d_otlp.mkdir()
    (d_otlp / "gateway.otlp.jsonl").write_text('{"resourceLogs":[]}\n', encoding="utf-8")
    r_otlp = ib.predict_episode(d_otlp)
    assert r_otlp["status"] == "unsupported"
    assert r_otlp["unsupported"] is True
    assert r_otlp["predicted_label"] == "UNSUPPORTED"


def test_paired_comparison_regimes_and_format_coverage(tmp_path: Path) -> None:
    out_dir = tmp_path / "comparison_run"
    overall = cib.run_synthetic_and_pack_comparison(out_dir)
    assert overall["simulated"] is True
    assert overall["physical_trials"] == 0

    syn = overall["synthetic_96_summary"]
    assert syn["stripped_sqlite_ledgers_for_shared_regime"] == 36  # 3 devices (D1..D3) * 3 days * 4 resume conds
    assert set(syn["regimes"]) == {"shared_logs_only", "full_bundle_with_ledger"}

    shared = syn["regimes"]["shared_logs_only"]
    assert shared["episodes_evaluated"] == 96
    assert shared["baseline_supported_episodes"] == 96
    assert shared["baseline_unsupported_episodes"] == 0
    assert shared["baseline_abstained_episodes"] > 0
    assert shared["paired_disagreements_vs_stock_g11"] > 0
    assert shared["sift_loaded_in_baseline_subprocess"] is False
    assert syn["neither_method_isolates_count"] > 0
    assert (out_dir / "synthetic_96" / "neither_method_isolates.csv").is_file()

    # Check stock pack coverage includes both supported default pack and honestly unsupported GlobalProtect pack
    by_pack = {r["pack_episode"]: r for r in overall["stock_packs_coverage"]}
    assert by_pack["STOCK_DEFAULT"]["baseline_supported"] == 1
    assert by_pack["STOCK_DEFAULT"]["baseline_label"] == "tunnel"
    assert by_pack["STOCK_GP"]["baseline_unsupported"] == 1
    assert by_pack["STOCK_GP"]["baseline_status"] == "unsupported"
