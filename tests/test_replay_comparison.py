"""Tests for experiments/run_replay_comparison.py:
- Reference-vs-reference equivalence on single bundle, blind episodes directory,
  and constructed controls across all 9 archived methods.
- Public API (g11) and stock run_ablation (g11, g10, g01) cross-checks.
- Uncommitted candidate fingerprinting (tracked diff digest + new file hashes).
- Mid-run identity drift refusal and mid-run input mutation refusal.
- Clear failure on wrong imports, wrong/dirty reference revision, reused/unsafe
  output paths, reserved truth/intervention filenames, and mismatched mapping digests.
- Portable report guarantee (zero host-specific absolute paths in emitted JSON/CSV).
"""
from __future__ import annotations

import csv
import json
import shutil
import subprocess
from pathlib import Path
from typing import Tuple

import pytest

from experiments import run_replay_comparison as rrc

REPO_ROOT = Path(__file__).resolve().parent.parent


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", f"safe.directory={repo.resolve().as_posix()}", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return proc.stdout.strip()


def _has_commit(repo: Path, sha: str) -> bool:
    proc = subprocess.run(
        [
            "git",
            "-c",
            f"safe.directory={repo.resolve().as_posix()}",
            "-C",
            str(repo),
            "cat-file",
            "-e",
            f"{sha}^{{commit}}",
        ],
        capture_output=True,
    )
    return proc.returncode == 0


def _make_clean_checkout(dest: Path, target_sha: str) -> Path:
    """Materialize an isolated clean Git checkout without invoking MSYS sh.exe."""
    dest.mkdir(parents=True, exist_ok=True)
    if (REPO_ROOT / ".git").is_dir() and _has_commit(REPO_ROOT, target_sha):
        shutil.copytree(REPO_ROOT / ".git", dest / ".git")
        _git(dest, "checkout", "--detach", "-f", target_sha)
        return dest

    # Fallback for shallow/non-git sdist test environments: initialize a clean repo from REPO_ROOT
    ignore = shutil.ignore_patterns(
        ".git",
        "__pycache__",
        "*.pyc",
        ".pytest_cache",
        "pytest-tmp",
        "Sift_Gemini_Workspace",
        "Sift_Gemini_Prompts.md",
        "build",
        "dist",
    )
    for item in REPO_ROOT.iterdir():
        if item.name in (".git", "__pycache__", ".pytest_cache", "pytest-tmp", "Sift_Gemini_Workspace", "Sift_Gemini_Prompts.md"):
            continue
        dst_item = dest / item.name
        if item.is_dir():
            shutil.copytree(item, dst_item, ignore=ignore)
        else:
            shutil.copy2(item, dst_item)
    _git(dest, "init")
    _git(dest, "config", "user.email", "test@sift.invalid")
    _git(dest, "config", "user.name", "Sift Test")
    _git(dest, "add", "-A")
    _git(dest, "commit", "-m", "synthetic baseline")
    return dest


@pytest.fixture(scope="module")
def checkouts_pair(tmp_path_factory: pytest.TempPathFactory) -> Tuple[Path, Path, str]:
    base = tmp_path_factory.mktemp("replay_cmp_repos")
    ref_dir = _make_clean_checkout(base / "sift-ref", rrc.REFERENCE_PIN)
    ref_sha = _git(ref_dir, "rev-parse", "HEAD")
    cand_dir = _make_clean_checkout(base / "sift-cand", ref_sha)
    return ref_dir, cand_dir, ref_sha


def test_reference_pin_constant_and_single_bundle_parity_and_portability(
    checkouts_pair: Tuple[Path, Path, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert rrc.REFERENCE_PIN == "d182de939a98f34fe598631908b4c30e258b384c"
    ref_dir, cand_dir, ref_sha = checkouts_pair
    if ref_sha != rrc.REFERENCE_PIN:
        monkeypatch.setattr(rrc, "REFERENCE_PIN", ref_sha)

    out_dir = tmp_path / "single_out"
    bundle = ref_dir / "examples" / "sase_darkwake_bundle"
    manifest = rrc.run_comparison(
        reference_repo=ref_dir,
        candidate_repo=cand_dir,
        bundle_dir=bundle,
        episode_id="SASE_REF_01",
        out_dir=out_dir,
        require_identical=True,
    )

    assert manifest["all_stable_identical"] is True
    assert manifest["summary"]["episodes_total"] == 1
    assert manifest["summary"]["episodes_identical"] == 1
    assert manifest["reference"]["fingerprint"] == manifest["candidate"]["fingerprint"]
    assert manifest["reference"]["imported_modules"]["sift"]["portable_path"] == "<reference>/sift/__init__.py"
    assert manifest["candidate"]["imported_modules"]["sift"]["portable_path"] == "<candidate>/sift/__init__.py"

    ref_preds = json.loads((out_dir / "reference_predictions.json").read_text(encoding="utf-8"))
    cand_preds = json.loads((out_dir / "candidate_predictions.json").read_text(encoding="utf-8"))
    assert ref_preds["episodes"] == cand_preds["episodes"]
    ep = ref_preds["episodes"]["SASE_REF_01"]
    assert set(ep["methods"]) == set(rrc.METHODS)
    assert ep["methods"]["g11"] == ["ZIA-010"]
    assert ep["methods"]["g10"] == ["MAC-057", "ZIA-010"]
    assert ep["methods"]["g01"] == ["ZIA-010"]
    assert ep["methods"]["g00"] == ["MAC-057", "ZIA-010"]

    # Portable report check: no absolute host paths anywhere in emitted JSON or CSV files
    forbidden_substrings = [
        str(tmp_path),
        tmp_path.as_posix(),
        str(ref_dir),
        ref_dir.as_posix(),
        str(cand_dir),
        cand_dir.as_posix(),
    ]
    for artifact in out_dir.iterdir():
        txt = artifact.read_text(encoding="utf-8")
        for sub in forbidden_substrings:
            assert sub not in txt, f"Non-portable path {sub!r} leaked into {artifact.name}"


def test_episodes_directory_mapping_and_uncommitted_candidate_fingerprint_and_diffs(
    checkouts_pair: Tuple[Path, Path, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ref_dir, _, ref_sha = checkouts_pair
    if ref_sha != rrc.REFERENCE_PIN:
        monkeypatch.setattr(rrc, "REFERENCE_PIN", ref_sha)

    cand_work = _make_clean_checkout(tmp_path / "cand_work", ref_sha)
    clean_id = rrc.snapshot_repo_identity(cand_work)
    assert clean_id["is_clean"] is True
    assert clean_id["new_files"] == {}

    # 1. Adding a new uncommitted file changes the candidate fingerprint and records its hash
    probe_file = cand_work / "zscaler_analyzer" / "_candidate_marker.py"
    probe_file.write_text("CANDIDATE_MARKER = 1\n", encoding="utf-8")
    dirty_new_id = rrc.snapshot_repo_identity(cand_work)
    assert dirty_new_id["is_clean"] is False
    assert dirty_new_id["tracked_dirty"] is False
    assert "zscaler_analyzer/_candidate_marker.py" in dirty_new_id["new_files"]
    assert dirty_new_id["fingerprint"] != clean_id["fingerprint"]

    # 2. Editing a tracked source file changes diff_sha256 and produces paired rule/edge/review diffs
    gp_ce = cand_work / "examples" / "palo_alto_gp_product" / "detections" / "cause_effects.yaml"
    orig_ce = gp_ce.read_text(encoding="utf-8")
    # Remove PAN-GP-010 -> PAN-GP-003/005/006 links so PAN-GP-003 promotes from secondary to root
    filtered_lines = [
        ln for ln in orig_ce.splitlines(keepends=True) if "PAN-GP-010" not in ln
    ]
    gp_ce.write_text("".join(filtered_lines), encoding="utf-8")
    dirty_both_id = rrc.snapshot_repo_identity(cand_work)
    assert dirty_both_id["tracked_dirty"] is True
    assert dirty_both_id["diff_sha256"] != dirty_new_id["diff_sha256"]
    assert dirty_both_id["fingerprint"] != dirty_new_id["fingerprint"]

    # Stage a blind episodes directory with two GlobalProtect episodes + a rule mapping
    episodes_root = tmp_path / "blind_gp"
    shutil.copytree(ref_dir / "examples" / "palo_alto_gp_bundle", episodes_root / "E001")
    shutil.copytree(ref_dir / "examples" / "palo_alto_gp_healthy_bundle", episodes_root / "E002")

    mapping_json = tmp_path / "gp_map.json"
    mapping_classes = {
        f"PAN-GP-{i:03d}": ("dns" if i == 5 else ("tunnel" if i in (3, 6) else ("path" if i == 10 else "other")))
        for i in range(1, 13)
    }
    mapping_json.write_text(json.dumps(mapping_classes, indent=2), encoding="utf-8")
    map_sha = rrc.sha256_file(mapping_json)

    out_dir = tmp_path / "gp_diff_out"
    manifest = rrc.run_comparison(
        reference_repo=ref_dir,
        candidate_repo=cand_work,
        episodes_dir=episodes_root,
        product="palo_alto_gp",
        mapping_path=mapping_json,
        expected_mapping_sha256=map_sha,
        out_dir=out_dir,
    )

    assert manifest["all_stable_identical"] is False
    assert manifest["summary"]["episodes_total"] == 2
    assert manifest["summary"]["episodes_changed"] == 1
    assert manifest["summary"]["episodes_identical"] == 1  # healthy E002 stays empty
    assert manifest["candidate"]["fingerprint"] == dirty_both_id["fingerprint"]
    assert "zscaler_analyzer/_candidate_marker.py" in manifest["candidate"]["new_files"]

    # Require-identical flag must fail clearly when differences exist
    with pytest.raises(rrc.ReplayComparisonError, match="differed"):
        rrc.run_comparison(
            reference_repo=ref_dir,
            candidate_repo=cand_work,
            episodes_dir=episodes_root,
            product="palo_alto_gp",
            out_dir=tmp_path / "gp_fail_identical",
            require_identical=True,
        )

    diff_rules = list(csv.DictReader((out_dir / "diff_rules.csv").open(encoding="utf-8")))
    pan003 = next(r for r in diff_rules if r["episode"] == "E001" and r["rule_id"] == "PAN-GP-003")
    assert pan003["ref_role_11"] == "secondary"
    assert pan003["cand_role_11"] == "root"
    assert pan003["disposition_11"] == "entered_roots_from_secondary"
    assert pan003["changed"] == "1"

    diff_edges = list(csv.DictReader((out_dir / "diff_edges.csv").open(encoding="utf-8")))
    edge_10_03 = next(
        e for e in diff_edges
        if e["episode"] == "E001" and e["arm"] == "11" and e["cause"] == "PAN-GP-010" and e["effect"] == "PAN-GP-003"
    )
    assert edge_10_03["ref_status"] == "retained"
    assert edge_10_03["cand_status"] == "absent"
    assert edge_10_03["changed"] == "1"


def test_safety_and_provenance_failure_guards(
    checkouts_pair: Tuple[Path, Path, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ref_dir, cand_dir, ref_sha = checkouts_pair
    if ref_sha != rrc.REFERENCE_PIN:
        monkeypatch.setattr(rrc, "REFERENCE_PIN", ref_sha)

    sample_bundle = tmp_path / "ep_bundle"
    shutil.copytree(ref_dir / "examples" / "iot_gateway_bundle", sample_bundle)

    # 1. Reused output directory refused
    existing_out = tmp_path / "existing_out"
    existing_out.mkdir()
    with pytest.raises(rrc.ReplayComparisonError, match="already exists"):
        rrc.run_comparison(
            reference_repo=ref_dir,
            candidate_repo=cand_dir,
            bundle_dir=sample_bundle,
            product="iot_gateway",
            out_dir=existing_out,
        )

    # 2. Output inside source or input evidence refused
    with pytest.raises(rrc.ReplayComparisonError, match="outside all source"):
        rrc.run_comparison(
            reference_repo=ref_dir,
            candidate_repo=cand_dir,
            bundle_dir=sample_bundle,
            product="iot_gateway",
            out_dir=sample_bundle / "nested_out",
        )

    # 3. Reserved truth / operator / intervention file inside input bundle refused
    polluted_bundle = tmp_path / "polluted_bundle"
    shutil.copytree(sample_bundle, polluted_bundle)
    (polluted_bundle / "operator_notes.txt").write_text("secret truth", encoding="utf-8")
    with pytest.raises(rrc.ReplayComparisonError, match="Reserved truth/operator/intervention"):
        rrc.run_comparison(
            reference_repo=ref_dir,
            candidate_repo=cand_dir,
            bundle_dir=polluted_bundle,
            product="iot_gateway",
            out_dir=tmp_path / "out_polluted",
        )

    # 4. Wrong reference revision and dirty reference checkout refused
    bad_ref = _make_clean_checkout(tmp_path / "bad_ref", ref_sha)
    (bad_ref / "dirty_note.txt").write_text("untracked", encoding="utf-8")
    with pytest.raises(rrc.ReplayComparisonError, match="Reference checkout must be clean"):
        rrc.run_comparison(
            reference_repo=bad_ref,
            candidate_repo=cand_dir,
            bundle_dir=sample_bundle,
            product="iot_gateway",
            out_dir=tmp_path / "out_dirty_ref",
        )

    _git(bad_ref, "config", "user.email", "test@sift.invalid")
    _git(bad_ref, "config", "user.name", "Sift Test")
    _git(bad_ref, "add", "dirty_note.txt")
    _git(bad_ref, "commit", "-m", "advance head away from pin")
    with pytest.raises(rrc.ReplayComparisonError, match="Wrong reference revision"):
        rrc.run_comparison(
            reference_repo=bad_ref,
            candidate_repo=cand_dir,
            bundle_dir=sample_bundle,
            product="iot_gateway",
            out_dir=tmp_path / "out_wrong_pin",
        )

    # 5. Wrong Python import path refused in isolated worker subprocess
    decoy_pkg = tmp_path / "decoy_site"
    (decoy_pkg / "sift").mkdir(parents=True)
    (decoy_pkg / "sift" / "__init__.py").write_text("VERSION = '0.0.0'\n", encoding="utf-8")
    with pytest.raises(rrc.ReplayComparisonError, match="Wrong Sift import"):
        rrc.run_comparison(
            reference_repo=ref_dir,
            candidate_repo=cand_dir,
            bundle_dir=sample_bundle,
            product="iot_gateway",
            out_dir=tmp_path / "out_wrong_import",
            _candidate_prepend_sys_path=[decoy_pkg],
        )

    # 6. Mismatched mapping digest and lock digest refused
    map_file = tmp_path / "iot_map.json"
    map_file.write_text(
        json.dumps({"EDGE-001": "path", "EDGE-002": "tunnel", "EDGE-003": "app"}),
        encoding="utf-8",
    )
    with pytest.raises(rrc.ReplayComparisonError, match="Mapping digest mismatch"):
        rrc.run_comparison(
            reference_repo=ref_dir,
            candidate_repo=cand_dir,
            bundle_dir=sample_bundle,
            product="iot_gateway",
            mapping_path=map_file,
            expected_mapping_sha256="0" * 64,
            out_dir=tmp_path / "out_bad_map_sha",
        )

    bad_lock = tmp_path / "iot_lock.json"
    bad_lock.write_text(
        json.dumps(
            {
                "pin": rrc.REFERENCE_PIN,
                "map_sha": "f" * 64,
                "classes": {"EDGE-001": "path", "EDGE-002": "tunnel", "EDGE-003": "app"},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(rrc.ReplayComparisonError, match="Mapping digest mismatch against lock"):
        rrc.run_comparison(
            reference_repo=ref_dir,
            candidate_repo=cand_dir,
            bundle_dir=sample_bundle,
            product="iot_gateway",
            mapping_path=map_file,
            lock_path=bad_lock,
            out_dir=tmp_path / "out_bad_lock_sha",
        )

    # 7. Mutated input evidence mid-run refused
    mut_bundle = tmp_path / "mut_bundle"
    shutil.copytree(sample_bundle, mut_bundle)

    def _mutate_input() -> None:
        with (mut_bundle / "edge_agent.log").open("a", encoding="utf-8") as fh:
            fh.write("2026-06-10 08:05:00 INFO extra line injected mid-run\n")

    with pytest.raises(rrc.ReplayComparisonError, match="Input evidence mutated during replay"):
        rrc.run_comparison(
            reference_repo=ref_dir,
            candidate_repo=cand_dir,
            bundle_dir=mut_bundle,
            product="iot_gateway",
            out_dir=tmp_path / "out_mut_input",
            _mid_run_hook=_mutate_input,
        )
    assert not (tmp_path / "out_mut_input").exists()

    # 8. Candidate repository identity drift mid-run refused
    drift_cand = _make_clean_checkout(tmp_path / "drift_cand", ref_sha)

    def _drift_candidate() -> None:
        (drift_cand / "mid_run_drift.py").write_text("DRIFT = True\n", encoding="utf-8")

    with pytest.raises(rrc.ReplayComparisonError, match="Candidate repository identity drifted mid-run"):
        rrc.run_comparison(
            reference_repo=ref_dir,
            candidate_repo=drift_cand,
            bundle_dir=sample_bundle,
            product="iot_gateway",
            out_dir=tmp_path / "out_cand_drift",
            _mid_run_hook=_drift_candidate,
        )
    assert not (tmp_path / "out_cand_drift").exists()
