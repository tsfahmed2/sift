"""Tests for experiments/pilot_workflow.py (Stage 06 supervised physical-device pilot)."""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from experiments import pilot_workflow as pw


def _make_loopback_servers(tmp_path: Path):
    rec_a = tmp_path / "rec_direct.jsonl"
    rec_b = tmp_path / "rec_tunnel.jsonl"
    srv_a = pw.make_echo_server("127.0.0.1", 0, rec_a, allow_loopback=True)
    srv_b = pw.make_echo_server("127.0.0.2", srv_a.server_address[1], rec_b, allow_loopback=True)
    for srv in (srv_a, srv_b):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv_a, srv_b, rec_a, rec_b


def test_plan_seed_210126_eight_unique_cells_and_preflight_guards(tmp_path: Path) -> None:
    plan_dir = tmp_path / "block01"
    res = pw.cmd_plan(plan_dir, devices=1, days=1, seed=210126, pack="default", service_grace_s=15.0)
    assert res["schedule"]["scheduled_episodes"] == 8
    assert res["schedule"]["simulated"] is False
    assert len(res["unique_cells"]) == 8
    expected_cells = sorted(
        f"{p}:{c}"
        for p in ("awake", "resume")
        for c in ("sham", "transient_resolved", "persistent_dns", "persistent_tunnel")
    )
    assert res["unique_cells"] == expected_cells

    # Verify strict folder separation and opaque reviewer files without assignments
    op_rows = pw.read_csv_rows(plan_dir / "private_operator" / "operator.csv")
    assert len(op_rows) == 8
    for rev_name in ("reviewer1.csv", "reviewer2.csv", "adjudicated.csv"):
        r_rows = pw.read_csv_rows(plan_dir / "reviewers" / rev_name)
        assert len(r_rows) == 8
        assert list(r_rows[0].keys()) == pw.LABEL_COLUMNS
        assert "assigned_condition" not in r_rows[0]
        assert "assigned_power" not in r_rows[0]

    # Collision check on plan output
    with pytest.raises(pw.PilotWorkflowError, match="collision"):
        pw.cmd_plan(plan_dir, devices=1, days=1, seed=210126)

    # Config inside repository must be rejected
    inside_repo_cfg = pw.REPO_ROOT / "Sift_Gemini_Prompts.md"
    with pytest.raises(pw.PilotWorkflowError, match="outside the Sift repository"):
        pw.cmd_preflight(inside_repo_cfg)

    # Loopback disallowed in live lab config, public IP disallowed everywhere
    zlog = tmp_path / "ZSATunnel_test.log"
    zlog.write_bytes(b"2026-12-21T00:00:00Z INF init\n")
    bad_loop_cfg = tmp_path / "loop.json"
    bad_loop_cfg.write_text(
        json.dumps(
            {
                "direct": "127.0.0.1",
                "tunnel": "127.0.0.2",
                "dns_name": "service.sift.test.",
                "port": 8765,
                "timeout": 1.0,
                "rest_seconds": 60,
                "logs": [str(zlog)],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(pw.PilotWorkflowError, match="loopback disallowed"):
        pw.cmd_preflight(bad_loop_cfg, rehearsal=False)

    bad_pub_cfg = tmp_path / "pub.json"
    bad_pub_cfg.write_text(
        json.dumps(
            {
                "direct": "8.8.8.8",
                "tunnel": "10.66.0.10",
                "dns_name": "service.sift.test.",
                "port": 8765,
                "timeout": 1.0,
                "rest_seconds": 60,
                "logs": [str(zlog)],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(pw.PilotWorkflowError, match="private IPv4"):
        pw.cmd_preflight(bad_pub_cfg, rehearsal=True)

    # Valid lab config passes preflight on ordinal 1, rejects ordinal 2 before ordinal 1 is captured
    first_ep = next(r["episode"] for r in op_rows if int(r["order"]) == 1)
    second_ep = next(r["episode"] for r in op_rows if int(r["order"]) == 2)
    good_cfg = tmp_path / "lab.json"
    good_cfg.write_text(
        json.dumps(
            {
                "direct": "192.168.50.10",
                "tunnel": "10.66.0.10",
                "dns_name": "service.sift.test.",
                "port": 8765,
                "timeout": 1.5,
                "rest_seconds": 180,
                "logs": [str(zlog)],
            }
        ),
        encoding="utf-8",
    )
    pre_ok = pw.cmd_preflight(
        good_cfg,
        schedule_dir=plan_dir,
        episode=first_ep,
        out_dir=plan_dir / "private_evidence" / first_ep,
    )
    assert pre_ok["status"] == "ok"
    assert pre_ok["config"]["matched_pack_logs"] == ["ZSATunnel_test.log"]
    assert pre_ok["ordinal"]["order"] == 1

    with pytest.raises(pw.PilotWorkflowError, match="ordinal 2"):
        pw.validate_schedule_ordinal(plan_dir, second_ep, plan_dir / "private_evidence")


def test_loopback_rehearsal_and_mocked_os_collectors(tmp_path: Path) -> None:
    reh_out = tmp_path / "rehearsal_run"
    summary = pw.run_rehearsal_suite(reh_out)
    assert summary["simulated"] is True
    assert summary["physical_trials"] == 0
    assert summary["checks_passed"] == summary["checks_total"] == 10
    assert (reh_out / "rehearsal_summary.json").is_file()
    assert (reh_out / "rehearsal_checks.csv").is_file()

    # Empty Windows CSV header must report no_records_manual_trace_required
    empty_win = tmp_path / "empty_win"
    empty_win.mkdir()
    res_empty = pw.collect_readonly_power_trace(
        empty_win,
        1767268800000000000,
        platform_override="win32",
        runner=lambda *a, **k: argparse.Namespace(stdout='"UTC","Id","ProviderName","RecordId"\n'),
    )
    assert res_empty["status"] == "no_records_manual_trace_required"
    assert not (empty_win / "private_power.txt").exists()


def test_log_integrity_partial_write_rotation_truncation_and_blind_export(tmp_path: Path) -> None:
    # 1. Partial starting line rejected
    p_log = tmp_path / "ZSATunnel_partial.log"
    p_log.write_bytes(b"incomplete line without newline")
    with pytest.raises(pw.PilotWorkflowError, match="Partial starting line"):
        pw.begin_log_snapshots({"logs": [str(p_log)]})

    # 2. Truncation rejected
    t_log = tmp_path / "ZSATunnel_trunc.log"
    t_log.write_bytes(b"line one\nline two\n")
    snaps = pw.begin_log_snapshots({"logs": [str(t_log)]})
    t_log.write_bytes(b"short\n")
    with pytest.raises(pw.PilotWorkflowError, match="truncated|rotated"):
        pw.finish_log_snapshots(snaps, tmp_path / "cand_trunc")

    # 3. Rotation (replaced file with new inode/prefix) rejected
    r_log = tmp_path / "ZSATunnel_rot.log"
    r_log.write_bytes(b"original prefix line\n")
    snaps_rot = pw.begin_log_snapshots({"logs": [str(r_log)]})
    rotated_new = tmp_path / "ZSATunnel_rot_new.log"
    rotated_new.write_bytes(b"different prefix after rotation\nmore bytes\n")
    r_log.unlink()
    rotated_new.rename(r_log)
    with pytest.raises(pw.PilotWorkflowError, match="rotated|Baseline prefix bytes mutated"):
        pw.finish_log_snapshots(snaps_rot, tmp_path / "cand_rot")

    # 4. Partial ending line rejected
    e_log = tmp_path / "ZSATunnel_end.log"
    e_log.write_bytes(b"clean start\n")
    snaps_end = pw.begin_log_snapshots({"logs": [str(e_log)]})
    with e_log.open("ab") as fh:
        fh.write(b"unfinished trailing line")
    with pytest.raises(pw.PilotWorkflowError, match="Partial trailing line"):
        pw.finish_log_snapshots(snaps_end, tmp_path / "cand_end")

    # 5. Blind export allowlist preview + leakage rejection
    vault_ep = tmp_path / "vault" / "E007"
    (vault_ep / "candidate_logs").mkdir(parents=True)
    (vault_ep / "probes.jsonl").write_text('{"marker":"abc"}\n', encoding="utf-8")
    (vault_ep / "operator.jsonl").write_text('{"event":"begin"}\n', encoding="utf-8")
    (vault_ep / "private_power.txt").write_text("Sleep Wake\n", encoding="utf-8")
    (vault_ep / "candidate_logs" / "ZSATunnel_clean.log").write_text(
        "2026-12-21T15:30:04Z ERR tunnel session lost\n",
        encoding="utf-8",
    )
    (vault_ep / "candidate_logs" / "unlisted_notes.log").write_text("hello\n", encoding="utf-8")

    blind_root = tmp_path / "blind_out"
    prev = pw.export_blind_bundle(vault_ep, blind_root, preview_only=True)
    assert prev["preview_only"] is True
    assert prev["exported"] is False
    assert not (blind_root / "E007").exists()
    assert [f["basename"] for f in prev["approved_files"]] == ["ZSATunnel_clean.log"]
    assert prev["blocked_count"] == 4

    done = pw.export_blind_bundle(vault_ep, blind_root, preview_only=False)
    assert done["exported"] is True
    assert (blind_root / "E007" / "ZSATunnel_clean.log").is_file()
    assert not (blind_root / "E007" / "probes.jsonl").exists()

    # Leaked condition label inside a candidate log must be blocked!
    vault_leak = tmp_path / "vault" / "E008"
    (vault_leak / "candidate_logs").mkdir(parents=True)
    (vault_leak / "candidate_logs" / "ZSATunnel_leak.log").write_text(
        "2026-12-21T15:30:04Z assigned_condition=persistent_tunnel\n",
        encoding="utf-8",
    )
    with pytest.raises(pw.PilotWorkflowError, match="zero approved files"):
        pw.export_blind_bundle(vault_leak, blind_root, preview_only=True)


def test_capture_failures_time_jump_failed_baseline_failed_recovery_and_independent_review(tmp_path: Path) -> None:
    srv_a, srv_b, rec_a, rec_b = _make_loopback_servers(tmp_path)
    try:
        port = srv_a.server_address[1]
        zlog = tmp_path / "ZSATunnel_cap.log"
        zlog.write_bytes(b"2026-12-21T00:00:00Z INF ready\n")
        cfg = {
            "direct": "127.0.0.1",
            "tunnel": "127.0.0.2",
            "dns_name": "localhost",
            "port": port,
            "timeout": 0.4,
            "rest_seconds": 30,
            "logs": [str(zlog)],
        }
        vault_root = tmp_path / "vault_failures"

        # 1. Failed baseline control stops immediately and writes incomplete timing_landmarks.json
        srv_a.lab_status = 503  # type: ignore[attr-defined]
        with pytest.raises(pw.PilotWorkflowError, match="Baseline control failed"):
            pw.execute_capture(
                cfg,
                "FAIL_BASE",
                vault_root,
                rehearsal=True,
                interval_s=0.01,
                lookup=lambda: "127.0.0.1",
                prompt_fn=lambda _: "",
            )
        srv_a.lab_status = 200  # type: ignore[attr-defined]
        lm_base = pw.load_json(vault_root / "FAIL_BASE" / "timing_landmarks.json")
        assert lm_base["status"] == "incomplete"
        assert lm_base["actual_os_resume_utc"] == "unknown"

        # 2. Abnormal wall-clock backward/stalled movement vs monotonic budget during rest
        wall_val = [1_767_268_800_000_000_000]
        mono_val = [1_000_000_000]

        def stalled_wall_ns() -> int:
            return wall_val[0]  # wall clock stays frozen while monotonic advances past rest+60s

        def advancing_mono_ns() -> int:
            mono_val[0] += int(15 * 1e9)
            return mono_val[0]

        with pytest.raises(pw.PilotWorkflowError, match="Abnormal wall-vs-monotonic clock movement"):
            pw.execute_capture(
                cfg,
                "FAIL_CLOCK",
                vault_root,
                rehearsal=True,
                interval_s=0.01,
                lookup=lambda: "127.0.0.1",
                wall_ns_fn=stalled_wall_ns,
                monotonic_ns_fn=advancing_mono_ns,
                sleep_fn=lambda _: None,
                prompt_fn=lambda _: "",
            )
        lm_clk = pw.load_json(vault_root / "FAIL_CLOCK" / "timing_landmarks.json")
        assert "abnormal_clock_change" in lm_clk["issues"]

        # 3. Failed recovery/washout after post-return capture
        fast_wall = [time.time_ns()]

        def step_wall() -> int:
            fast_wall[0] += int(5 * 1e9)
            return fast_wall[0]

        def break_on_restore(_prompt: str) -> str:
            srv_b.lab_status = 503  # type: ignore[attr-defined]
            return ""

        with pytest.raises(pw.PilotWorkflowError, match="Recovery/washout probe failed"):
            pw.execute_capture(
                cfg,
                "FAIL_REC",
                vault_root,
                rehearsal=True,
                interval_s=0.01,
                lookup=lambda: "127.0.0.1",
                wall_ns_fn=step_wall,
                sleep_fn=lambda _: None,
                prompt_fn=break_on_restore,
            )
        srv_b.lab_status = 200  # type: ignore[attr-defined]
        lm_rec = pw.load_json(vault_root / "FAIL_REC" / "timing_landmarks.json")
        assert "recovery_failure" in lm_rec["issues"]

        # 4. Distinguish probe timeout vs absent attempt, keep grace independent of 10s wake threshold,
        #    and require external confirmations before confirming service truth
        probes_to = tmp_path / "probes_timeout_vs_absent.jsonl"
        pw.run_probe_phase(cfg, probes_to, "baseline", 3, interval_s=0.01, lookup=lambda: "127.0.0.1")
        ret_ns = time.time_ns()
        ret_utc = pw.utc_iso(ret_ns)

        def timeout_lookup() -> str:
            raise subprocess.TimeoutExpired(cmd="resolver", timeout=0.4)

        pw.run_probe_phase(cfg, probes_to, "post", 5, interval_s=0.01, lookup=timeout_lookup)
        pw.run_probe_phase(cfg, probes_to, "washout", 3, interval_s=0.01, lookup=lambda: "127.0.0.1")

        # Without external confirmations -> confirmed_service_state MUST remain "unknown"
        rev_unconfirmed = pw.evaluate_episode_evidence(
            probes_to,
            [rec_a, rec_b],
            return_utc=ret_utc,
            grace_s=0.02,
            post_slots=5,
            post_interval_s=0.01,
            simulated=True,
        )
        assert rev_unconfirmed["service_grace_s"] == 0.02
        assert rev_unconfirmed["sift_wake_settle_s_independent"] == 10.0
        assert len(rev_unconfirmed["timeouts"]) == 5
        assert len(rev_unconfirmed["absent_attempts"]) == 0
        assert rev_unconfirmed["probe_observation"] == "named_impairment"
        assert rev_unconfirmed["confirmed_service_state"] == "unknown"
        assert set(rev_unconfirmed["missing_external_confirmations"]) == {"route", "resolver", "service", "power"}
        assert rev_unconfirmed["landmarks"]["scheduled_return_utc"] == "unknown"
        assert rev_unconfirmed["landmarks"]["interactive_readiness_utc"] == "unknown"
        assert rev_unconfirmed["landmarks"]["first_transaction_utc"] != "unknown"
    finally:
        srv_a.shutdown()
        srv_b.shutdown()
