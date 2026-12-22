"""Label validation, enrollment accounting, and cluster-aware paired outcomes scorer.

Consumes locked blind predictions (Sift 9 stock methods + opt-in conservative
wake policy + optional independent plain-text baseline + optional custom test
comparators), frozen rule-to-class locks, schedules, and reviewer/adjudicated
label tables.

Key methodological guarantees:
1. Reviewer agreement is computed and saved prior to label reconciliation.
2. Strict integrity checks reject missing/duplicate scheduled IDs, inconsistent
   assignments without explicit `protocol_deviation`, unreviewed labels,
   altered digests, unmapped fired rules, zero-event replays masquerading as
   clean negatives, and predictions mixed across revisions.
3. All failures, deviations, indeterminate cases, and unsupported diagnoses are
   retained in `enrollment.csv` with explicit reasons and best/worst-case
   scheduled-denominator bounds; missing evidence never becomes a negative label.
4. Review-only flags (`review_only_escalations`) increase `review_volume` only
   and never earn localization credit.
5. Episode variants or duplicated bundles (`acquisition_id` / identical
   `input_sha`) collapse to a single cluster so copying one variant 100 times
   cannot inflate the independent sample count.
6. Inference is restricted to independent physical acquisitions (>=10 devices);
   the 4-device pilot and all synthetic rehearsals are explicitly descriptive,
   and all-zero losses are never bootstrapped into a zero-risk interval.
7. Single-cause field scoring (`sham`, `transient_resolved`, `persistent_dns`,
   `persistent_tunnel`) is strictly separated from `--compound-extension`.
"""

from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import hashlib
import itertools
import json
import math
import platform
import random
import re
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

PIN = "d182de939a98f34fe598631908b4c30e258b384c"
STOCK_METHODS = ("early", "literal", "window", "repeat", "g00", "g10", "g01", "g11", "guard")
POWERS = ("awake", "resume")

SINGLE_CAUSE_REFERENCE: dict[str, set[str]] = {
    "sham": set(),
    "transient_resolved": set(),
    "persistent_dns": {"dns"},
    "persistent_tunnel": {"tunnel"},
}

COMPOUND_EXTENSION_REFERENCE: dict[str, set[str]] = {
    **SINGLE_CAUSE_REFERENCE,
    "persistent_dns_and_tunnel": {"dns", "tunnel"},
}

NON_ELIGIBLE_STATUSES = ("indeterminate", "capture_failure", "replay_failure", "protocol_deviation")
LABEL_COLUMNS = [
    "episode",
    "status",
    "observed_power",
    "observed_condition",
    "power_checked",
    "service_checked",
    "record_id",
]
VALID_CLASSES = frozenset({"dns", "tunnel", "other", "symptom", "path", "app", "auth"})


class ScoringValidationError(ValueError):
    """Raised when schedule, label, digest, mapping, or revision integrity fails."""


def require(ok: Any, msg: str) -> None:
    if not ok:
        raise ScoringValidationError(msg)


def validate_id(val: str, field: str = "identifier") -> str:
    require(
        isinstance(val, str) and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}", val)),
        f"Invalid {field}: {val!r}",
    )
    return val


def sha256_file(path: Path) -> str:
    with Path(path).open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def sha256_json(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode("utf-8")).hexdigest()


def load_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def save_json_exclusive(path: Path, payload: Any) -> None:
    path = Path(path)
    require(not path.exists(), f"Refusing output collision at {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True, allow_nan=False)
        fh.write("\n")


def write_csv_exclusive(path: Path, rows: list[dict[str, Any]], fieldnames: list[str] | None = None) -> None:
    path = Path(path)
    require(not path.exists(), f"Refusing output collision at {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        require(fieldnames is not None, f"Cannot write empty CSV without fieldnames: {path}")
        cols = list(fieldnames)  # type: ignore[arg-type]
    else:
        cols = fieldnames or list(dict.fromkeys(k for r in rows for k in r))
    with path.open("x", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=cols)
        writer.writeheader()
        writer.writerows(rows)


def read_csv_rows(path: Path) -> list[dict[str, str]]:
    with Path(path).open("r", encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def index_csv_by_episode(path: Path, required_columns: list[str] | None = None) -> dict[str, dict[str, str]]:
    rows = read_csv_rows(path)
    require(bool(rows), f"Empty CSV input: {path}")
    if required_columns is not None:
        require(list(rows[0].keys()) == required_columns, f"Column mismatch in {path}: got {list(rows[0].keys())}, expected {required_columns}")
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        require(None not in row and None not in row.values(), f"Ragged CSV row in {path}: {row}")
        ep = validate_id(row["episode"], "episode")
        require(ep not in indexed, f"Duplicate episode ID {ep!r} in {path}")
        indexed[ep] = row
    return indexed


def validate_label_row(row: dict[str, str], allowed_conditions: set[str]) -> tuple[str, str, str]:
    status = row["status"].strip()
    require(status in ("eligible", *NON_ELIGIBLE_STATUSES), f"Unreviewed or invalid status {status!r} for episode {row.get('episode')}")
    validate_id(row["record_id"].strip(), "record_id")
    obs_power = row["observed_power"].strip()
    obs_cond = row["observed_condition"].strip()
    if status == "eligible":
        require(obs_power in POWERS, f"Invalid observed_power {obs_power!r} on eligible episode {row['episode']}")
        require(obs_cond in allowed_conditions, f"Invalid observed_condition {obs_cond!r} on eligible episode {row['episode']}")
        require(
            row["power_checked"].strip() == "yes" and row["service_checked"].strip() == "yes",
            f"Eligible episode {row['episode']} lacks confirmed power_checked/service_checked='yes'",
        )
    return status, obs_power, obs_cond


def _resolve_plan_paths(folder: Path) -> tuple[Path, Path, Path, Path, Path]:
    """Support both separated pilot layout (`private_operator/` + `reviewers/`) and flat `study.py` layout."""
    op_dir = folder / "private_operator" if (folder / "private_operator").is_dir() else folder
    rev_dir = folder / "reviewers" if (folder / "reviewers").is_dir() else folder
    return (
        op_dir / "operator.csv",
        op_dir / "schedule.json",
        rev_dir / "reviewer1.csv",
        rev_dir / "reviewer2.csv",
        rev_dir / "adjudicated.csv",
    )


def compute_reviewer_agreement(
    plan_folder: Path,
    out_dir: Path,
    *,
    compound_extension: bool = False,
) -> dict[str, Any]:
    """Record pre-reconciliation reviewer agreement with strict schedule/digest validation."""
    require(not out_dir.exists(), f"Refusing output collision at {out_dir}")
    op_csv, sched_json, rev1_csv, rev2_csv, _ = _resolve_plan_paths(plan_folder)
    require(op_csv.is_file() and sched_json.is_file(), f"Missing schedule files in {plan_folder}")
    require(rev1_csv.is_file() and rev2_csv.is_file(), f"Missing reviewer1.csv or reviewer2.csv in {plan_folder}")

    sched_meta = load_json(sched_json)
    require(sched_meta.get("operator_digest") == sha256_file(op_csv), "Schedule digest mismatch (altered operator.csv)")

    allowed_conds = set(COMPOUND_EXTENSION_REFERENCE if compound_extension else SINGLE_CAUSE_REFERENCE)
    op = index_csv_by_episode(op_csv)
    left = index_csv_by_episode(rev1_csv, LABEL_COLUMNS)
    right = index_csv_by_episode(rev2_csv, LABEL_COLUMNS)
    require(set(left) == set(right) == set(op), "Omitted or unknown scheduled episode IDs in reviewer tables")

    rows: list[dict[str, Any]] = []
    cats_left: list[str] = []
    cats_right: list[str] = []
    for ep in sorted(op):
        a = validate_label_row(left[ep], allowed_conds)
        b = validate_label_row(right[ep], allowed_conds)
        a_key = "|".join(a)
        b_key = "|".join(b)
        cats_left.append(a_key)
        cats_right.append(b_key)
        rows.append(
            {
                "episode": ep,
                "agreement": int(a == b),
                "reviewer1": a_key,
                "reviewer2": b_key,
                "disagreement_fields": "|".join(
                    name
                    for name, va, vb in zip(("status", "power", "condition"), a, b)
                    if va != vb
                )
                or "NONE",
            }
        )

    n = len(rows)
    agreed = sum(r["agreement"] for r in rows)
    p_obs = agreed / n if n else 0.0
    all_cats = sorted(set(cats_left) | set(cats_right))
    p_exp = sum((cats_left.count(c) / n) * (cats_right.count(c) / n) for c in all_cats) if n else 0.0
    kappa: float | None = None
    if n > 0 and abs(1.0 - p_exp) > 1e-12:
        kappa = round((p_obs - p_exp) / (1.0 - p_exp), 6)

    out_dir.mkdir(parents=True)
    write_csv_exclusive(out_dir / "reviewer_agreement.csv", rows)
    summary = {
        "evaluated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "scheduled_episodes": n,
        "exact_agreements": agreed,
        "disagreements": n - agreed,
        "raw_agreement_rate": round(p_obs, 6),
        "cohens_kappa": kappa,
        "operator_sha256": sha256_file(op_csv),
        "reviewer1_sha256": sha256_file(rev1_csv),
        "reviewer2_sha256": sha256_file(rev2_csv),
    }
    save_json_exclusive(out_dir / "reviewer_agreement.json", summary)
    return summary


def beta_binomial_zero_loss_upper_95(devices: int, trials_per_device: int, icc: float, alpha: float = 0.05) -> float:
    """Upper (1-alpha) risk bound when 0 losses occur across `devices` exchangeable clusters."""
    require(devices > 0 and trials_per_device > 0 and 0.0 <= icc < 1.0 and 0.0 < alpha < 1.0, "Invalid Beta-Binomial domain")

    def logprob_zero(risk: float) -> float:
        if risk <= 0.0:
            return 0.0
        if risk >= 1.0:
            return -math.inf
        if icc == 0.0:
            return devices * trials_per_device * math.log1p(-risk)
        s = (1.0 - icc) / icc
        return devices * sum(math.log1p(-risk * s / (s + j)) for j in range(trials_per_device))

    lo, hi = 0.0, 1.0
    target = math.log(alpha)
    for _ in range(60):
        mid = (lo + hi) / 2.0
        if logprob_zero(mid) < target:
            hi = mid
        else:
            lo = mid
    return round(hi, 6)


def _inventory_episode_dir(folder: Path) -> dict[str, str]:
    require(folder.is_dir() and not folder.is_symlink(), f"Episode input is not a regular directory: {folder}")
    files: dict[str, str] = {}
    for p in sorted(folder.iterdir()):
        require(not p.is_symlink() and p.is_file(), f"Invalid non-regular file or symlink in episode bundle: {p}")
        name_lower = p.name.lower()
        valid_ext = p.suffix.lower() in (".db", ".log", ".gz", ".evtx", ".jsonl") or name_lower.endswith(
            (".otlp.jsonl", ".otel.jsonl", ".otlp.json", ".otel.json")
        )
        reserved = bool(
            re.search(
                r"(truth|operator|probe|receipt|prior|answer|assign|private|review|label|intervention|schedule)",
                p.name,
                re.IGNORECASE,
            )
        )
        require(valid_ext and not reserved, f"Unsupported or reserved file in blind episode bundle: {p.name}")
        files[p.name] = sha256_file(p)
    require(bool(files), f"Empty episode directory: {folder}")
    return files


def _compute_first_changed_edge(
    edges_before: list[dict[str, Any]],
    edges_after: list[dict[str, Any]],
) -> str:
    before_map = {(e["cause"], e["effect"]): e.get("status", "") for e in edges_before}
    after_map = {(e["cause"], e["effect"]): e.get("status", "") for e in edges_after}
    changed: list[str] = []
    for pair in sorted(set(before_map) | set(after_map)):
        sb = before_map.get(pair, "absent")
        sa = after_map.get(pair, "absent")
        if sb != sa:
            changed.append(f"{pair[0]}->{pair[1]}:{sb}->{sa}")
    return changed[0] if changed else "NONE"


def lock_candidate_predictions(
    episodes_dir: Path,
    lock_path: Path,
    out_dir: Path,
    *,
    product_dir: Path | None = None,
    include_independent_baseline: bool = True,
    revision_id: str = PIN,
) -> dict[str, Any]:
    """Replay blind episodes and lock all 9 stock methods + conservative_wake_policy + independent baseline."""
    require(not out_dir.exists(), f"Refusing output collision at {out_dir}")
    require(not out_dir.resolve().is_relative_to(episodes_dir.resolve()), "Keep locked predictions outside episodes_dir")

    lock_data = load_json(lock_path)
    lock_sha = sha256_file(lock_path)
    classes_map: dict[str, str] = lock_data["classes"]
    require(all(v in VALID_CLASSES for v in classes_map.values()), "Frozen lock contains unreviewed class names")

    import zscaler_analyzer as za
    from zscaler_analyzer import power_model as pm
    from zscaler_analyzer.ablation import _clone_findings_fresh
    from zscaler_analyzer.analysis import IssueDetector, RootCauseCorrelator
    from zscaler_analyzer.collectors import LogCollector, _extract_timestamp
    from zscaler_analyzer.utils import _setup_logging
    from zscaler_analyzer.wake_review import evaluate_post_resume_policy

    out_dir.mkdir(parents=True)
    baseline_dir: Path | None = None
    baseline_spec_sha: str | None = None
    if include_independent_baseline:
        baseline_dir = out_dir / "independent_baseline"
        cmd = [
            sys.executable,
            "-B",
            str(REPO_ROOT / "experiments" / "independent_baseline.py"),
            "--block-sift-imports",
            "predict-dir",
            "--episodes-dir",
            str(episodes_dir),
            "--out",
            str(baseline_dir),
        ]
        cp = subprocess.run(cmd, capture_output=True, text=True, check=False)
        require(cp.returncode == 0, f"Independent baseline failed: {cp.stderr}")
        baseline_spec_sha = load_json(baseline_dir / "manifest.json")["spec_sha256"]

    prod_str = str(product_dir.resolve()) if product_dir is not None else None
    audit_rows: list[dict[str, Any]] = []

    for folder in sorted(p for p in episodes_dir.iterdir() if p.is_dir()):
        ep = validate_id(folder.name, "episode")
        try:
            before_inv = _inventory_episode_dir(folder)
            input_sha = sha256_json(before_inv)
            has_db_ledger = any(fn.lower().endswith(".db") for fn in before_inv)

            with za.scoped_product_context(product_dir=prod_str):
                _setup_logging(silent=True, log_output=None, debug_log=None)
                collector = LogCollector(log_dir=str(folder), hours=24, skip_mtime_filter=True)
                try:
                    found = collector.find_log_dir()
                    if found:
                        collector.collect_file_logs()
                        collector.filter_lines_by_timestamp()
                    lines = collector.all_lines() if found else []
                    quality = za.compute_signal_quality(lines, collector.errors)
                    if not found or len(lines) == 0:
                        raise ValueError("zero_events_empty_telemetry")
                    if (
                        not quality.get("analyzable")
                        or quality.get("snapshot_only")
                        or (quality.get("temporal_span_seconds") or 0) >= 86400
                    ):
                        raise ValueError("insufficient_or_overlong_evidence")

                    findings = IssueDetector(lines).detect()
                    power = pm.build(lines, collector.log_files)
                    if power:
                        pm.annotate_findings(findings, power["timeline"])
                    clock = power["clock"] if power else {}

                    methods: dict[str, list[str]] = {}
                    graphs: dict[str, Any] = {}
                    for code_bits in ("00", "10", "01", "11"):
                        corr = RootCauseCorrelator(
                            _clone_findings_fresh(findings, keep_sleep=(code_bits[1] == "1")),
                            clock_info=(clock if code_bits[0] == "1" else None),
                            tolerance_seconds=30,
                            respect_sleep_isolation=(code_bits[1] == "1"),
                        )
                        roots, _ = corr.correlate()
                        methods["g" + code_bits] = sorted(r.id for r in roots)
                        graphs[code_bits] = corr

                    raw_corr = graphs["00"]
                    edges = set(raw_corr.CAUSE_EFFECT_PAIRS)
                    causes = {a for a, _ in edges}
                    seen = {f.id: raw_corr._get_first_seen(f) for f in findings if f.id in causes}
                    known = {k: t for k, t in seen.items() if t is not None}
                    methods["early"] = sorted(k for k, t in known.items() if t == min(known.values())) if known else []

                    forced_local = {"clock": "local", "offset": clock.get("offset")}
                    corr_lit = RootCauseCorrelator(
                        _clone_findings_fresh(findings, keep_sleep=False),
                        clock_info=forced_local,
                        tolerance_seconds=30,
                        respect_sleep_isolation=False,
                    )
                    lit_roots, _ = corr_lit.correlate()
                    methods["literal"] = sorted(r.id for r in lit_roots)

                    methods["window"] = sorted(
                        set(seen)
                        - {
                            b
                            for a, b in edges
                            if a in known and b in known and 0 <= (known[b] - known[a]).total_seconds() <= 60
                        }
                    )
                    times_by_id: dict[str, list[Any]] = {}
                    for f in findings:
                        vals = {_extract_timestamp(m[1]) for m in (f.matched_lines or [])}
                        times_by_id[f.id] = sorted(vals - {None})
                    methods["repeat"] = sorted(
                        k
                        for k in seen
                        if len(times_by_id.get(k, [])) >= 2
                        and (times_by_id[k][-1] - times_by_id[k][0]).total_seconds() >= 10
                    )

                    # Prototype guard + new conservative wake policy
                    wr = evaluate_post_resume_policy(
                        findings,
                        all_lines=lines,
                        power_result=power,
                        config=None,
                    )
                    methods["guard"] = sorted(wr["comparators"]["old_guard"]["nominated_roots"])
                    cwp_roots = sorted(wr["comparators"]["conservative_wake_policy"]["nominated_roots"])
                    cwp_review_only = sorted(wr["comparators"]["conservative_wake_policy"]["review_only_escalations"])
                    cwp_unexplained = sorted(wr["comparators"]["conservative_wake_policy"]["unexplained"])

                    hits_map = {f.id: len(f.matched_lines or []) for f in findings}
                    unmapped = sorted(set(hits_map) - set(classes_map))
                    require(not unmapped, f"Unmapped fired rules in {ep}: {unmapped}")

                    first_edge_sleep = _compute_first_changed_edge(
                        graphs["10"].edge_diagnostics,
                        graphs["11"].edge_diagnostics,
                    )
                    first_edge_clock = _compute_first_changed_edge(
                        graphs["00"].edge_diagnostics,
                        graphs["10"].edge_diagnostics,
                    )

                    info = {
                        "clock": clock.get("clock") or "unverified",
                        "has_sqlite_ledger": has_db_ledger,
                        "rows": len(lines),
                        "warnings": len(collector.errors),
                        "hits": hits_map,
                        "full_unexplained": sorted(f.id for f in graphs["11"].unexplained),
                        "full_sleep": sorted(f.id for f in graphs["11"].sleep_time),
                        "cwp_nominated_roots": cwp_roots,
                        "cwp_review_only": cwp_review_only,
                        "cwp_unexplained": cwp_unexplained,
                        "first_changed_edge_g10_to_g11": first_edge_sleep,
                        "first_changed_edge_g00_to_g10": first_edge_clock,
                    }
                finally:
                    collector.cleanup()

            require(_inventory_episode_dir(folder) == before_inv, f"Input mutated during replay of {ep}")

            ep_payload: dict[str, Any] = {
                "pin": revision_id,
                "episode": ep,
                "input_sha": input_sha,
                "lock_sha": lock_sha,
                "methods": methods,
                "policy_extensions": {
                    "conservative_wake_policy": {
                        "nominated_roots": cwp_roots,
                        "review_only_escalations": cwp_review_only,
                        "unexplained": cwp_unexplained,
                    }
                },
                "info": info,
            }
            if baseline_dir is not None:
                ep_payload["independent_baseline"] = load_json(baseline_dir / f"{ep}.json")

            ep_json_path = out_dir / f"{ep}.json"
            save_json_exclusive(ep_json_path, ep_payload)
            audit_rows.append(
                {
                    "episode": ep,
                    "status": "ok" if info["warnings"] == 0 else "warnings",
                    "reason": "",
                    "rows": info["rows"],
                    "fired": len(info["hits"]),
                    "clock": info["clock"],
                    "input_sha": input_sha,
                    "pred_sha": sha256_file(ep_json_path),
                }
            )
        except ScoringValidationError:
            raise
        except Exception as exc:
            reason_code = str(exc) if str(exc) in ("zero_events_empty_telemetry", "insufficient_or_overlong_evidence") else type(exc).__name__
            audit_rows.append(
                {
                    "episode": ep,
                    "status": "failed",
                    "reason": reason_code,
                    "rows": 0 if reason_code == "zero_events_empty_telemetry" else "",
                    "fired": "",
                    "clock": "",
                    "input_sha": "",
                    "pred_sha": "",
                }
            )

    write_csv_exclusive(out_dir / "audit.csv", audit_rows)
    manifest = {
        "pin": revision_id,
        "locked_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "pack": lock_data.get("pack", "default"),
        "lock_sha": lock_sha,
        "audit_sha": sha256_file(out_dir / "audit.csv"),
        "independent_baseline_spec_sha256": baseline_spec_sha,
        "platform": platform.system(),
        "python": platform.python_version(),
    }
    save_json_exclusive(out_dir / "manifest.json", manifest)
    return manifest


def _evaluate_class_set(
    predicted_classes: set[str],
    target_classes: set[str],
) -> dict[str, int]:
    return {
        "extra": int(bool(predicted_classes - target_classes)),
        "miss": int(bool(target_classes - predicted_classes)),
        "error": int(predicted_classes != target_classes),
        "exact": int(predicted_classes == target_classes),
        "empty": int(not predicted_classes),
    }


def score_study(
    schedule_csv: Path,
    labels_csv: Path,
    lock_json: Path,
    pred_dir: Path,
    out_dir: Path,
    *,
    schedule_json: Path | None = None,
    reviewer1_csv: Path | None = None,
    reviewer2_csv: Path | None = None,
    simulated: bool = False,
    compound_extension: bool = False,
    allow_duplicate_variant_clusters: bool = False,
) -> dict[str, Any]:
    """Validate labels/digests/revisions and compute enrollment + cluster-aware paired outcomes."""
    require(not out_dir.exists(), f"Refusing output collision at {out_dir}")

    sched_meta_path = schedule_json or schedule_csv.with_name("schedule.json")
    require(sched_meta_path.is_file(), f"Missing schedule.json next to {schedule_csv}")
    sched_meta = load_json(sched_meta_path)
    require(sched_meta.get("operator_digest") == sha256_file(schedule_csv), "Schedule digest mismatch (edited operator.csv)")

    eff_simulated = bool(simulated or sched_meta.get("simulated", False))
    ref_table = COMPOUND_EXTENSION_REFERENCE if compound_extension else SINGLE_CAUSE_REFERENCE
    scoring_mode = "compound_fault_extension" if compound_extension else "single_cause_field"

    lock = load_json(lock_json)
    lock_sha = sha256_file(lock_json)
    class_map: dict[str, str] = lock["classes"]
    require(all(v in VALID_CLASSES for v in class_map.values()), "Unreviewed class in frozen lock")
    unsupported_pack_classes = set(lock.get("unsupported", []))

    manifest = load_json(pred_dir / "manifest.json")
    expected_rev = manifest["pin"]
    require(lock["pin"] == expected_rev, f"Revision mismatch between lock ({lock['pin']}) and predictions ({expected_rev})")
    require(manifest["lock_sha"] == lock_sha, "Prediction manifest lock_sha mismatch")
    require(manifest["audit_sha"] == sha256_file(pred_dir / "audit.csv"), "Prediction manifest audit_sha mismatch (altered audit.csv)")

    op = index_csv_by_episode(schedule_csv)
    truth = index_csv_by_episode(labels_csv, LABEL_COLUMNS)
    require(set(op) == set(truth), "Scheduled episodes and adjudicated label IDs must match 1-to-1")

    audit = index_csv_by_episode(pred_dir / "audit.csv")
    require(set(audit) <= set(op), "Extra unknown prediction IDs in audit.csv")

    agreement_summary = None
    if reviewer1_csv is not None and reviewer2_csv is not None and reviewer1_csv.is_file() and reviewer2_csv.is_file():
        # Validate and record pre-reconciliation reviewer agreement inside out_dir/agreement
        left = index_csv_by_episode(reviewer1_csv, LABEL_COLUMNS)
        right = index_csv_by_episode(reviewer2_csv, LABEL_COLUMNS)
        require(set(left) == set(right) == set(op), "Reviewer tables must match scheduled episode IDs")
        ag_rows = []
        for ep in sorted(op):
            la = validate_label_row(left[ep], set(ref_table))
            lb = validate_label_row(right[ep], set(ref_table))
            ag_rows.append({"episode": ep, "agreement": int(la == lb), "reviewer1": "|".join(la), "reviewer2": "|".join(lb)})
        agreement_summary = {
            "scheduled_episodes": len(ag_rows),
            "exact_agreements": sum(r["agreement"] for r in ag_rows),
            "raw_agreement_rate": round(sum(r["agreement"] for r in ag_rows) / len(ag_rows), 6),
        }
    else:
        ag_rows = []

    enrollment_rows: list[dict[str, Any]] = []
    scored_rows: list[dict[str, Any]] = []
    perturbation_rows: list[dict[str, Any]] = []
    seen_input_shas: dict[str, str] = {}
    expected_baseline_spec_sha = manifest.get("independent_baseline_spec_sha256")
    discovered_custom_methods: set[str] = set()
    has_cwp = False
    has_indep_baseline = False

    for ep in sorted(op):
        sched_row = op[ep]
        status, obs_power, obs_cond = validate_label_row(truth[ep], set(ref_table))
        device = sched_row["device"].strip()
        site = sched_row.get("site", "SITE1").strip() or "SITE1"
        day = str(sched_row["session_day"]).strip()
        pack_name = sched_row.get("pack", lock.get("pack", "default")).strip() or lock.get("pack", "default")
        plat_name = sched_row.get("platform", manifest.get("platform", "unknown")).strip() or "unknown"
        assigned_pwr = sched_row["assigned_power"].strip()
        assigned_cnd = sched_row["assigned_condition"].strip()
        experiment_type = sched_row.get("experiment_type", "primary").strip() or "primary"
        explicit_acq = sched_row.get("acquisition_id", "").strip()

        require(assigned_pwr in POWERS and assigned_cnd in ref_table, f"Invalid scheduled assignment on {ep}")

        audit_row = audit.get(ep)
        if status != "eligible":
            enrollment_rows.append(
                {
                    "episode": ep,
                    "acquisition_cluster_id": explicit_acq or ep,
                    "device": device,
                    "site": site,
                    "session_day": day,
                    "pack": pack_name,
                    "platform": plat_name,
                    "assigned_power": assigned_pwr,
                    "assigned_condition": assigned_cnd,
                    "enrollment_status": status,
                    "experiment_type": experiment_type,
                    "unsupported_target_by_pack": int(bool(ref_table[assigned_cnd] & unsupported_pack_classes)),
                    "baseline_unsupported": "",
                    "baseline_abstained": "",
                    "included_in_eligible_denominator": 0,
                    "included_in_scheduled_denominator": 1,
                    "reason": f"adjudicated_{status}",
                }
            )
            continue

        # Eligible episode MUST match assignment; deviations require explicit status='protocol_deviation'
        require(
            (obs_power, obs_cond) == (assigned_pwr, assigned_cnd),
            f"Episode {ep} observed ({obs_power}, {obs_cond}) differs from assigned ({assigned_pwr}, {assigned_cnd}); "
            "deviations require explicit status='protocol_deviation'",
        )
        require(audit_row is not None, f"Eligible episode {ep} is missing from prediction audit.csv")
        if audit_row["status"] != "ok" or str(audit_row.get("rows", "")).strip() in ("", "0"):
            raise ScoringValidationError(
                f"Eligible episode {ep} has failed/warning or zero-event replay (status={audit_row['status']!r}, "
                f"reason={audit_row.get('reason')!r}, rows={audit_row.get('rows')!r}); record explicit replay_failure status instead of converting missing evidence to a negative label"
            )

        pred_path = pred_dir / f"{ep}.json"
        require(pred_path.is_file() and sha256_file(pred_path) == audit_row["pred_sha"], f"Altered prediction file for {ep}")
        pred = load_json(pred_path)
        require(
            pred.get("pin") == expected_rev
            and pred.get("episode") == ep
            and pred.get("lock_sha") == lock_sha
            and pred.get("input_sha") == audit_row["input_sha"],
            f"Mixed revision, lock, or input_sha mismatch in {ep}.json",
        )
        if int(pred.get("info", {}).get("rows", 0)) <= 0:
            raise ScoringValidationError(f"Zero events in {ep}.json; cannot score empty telemetry as negative")

        inp_sha = str(pred["input_sha"])
        if inp_sha in seen_input_shas:
            first_ep = seen_input_shas[inp_sha]
            if not allow_duplicate_variant_clusters and not explicit_acq:
                raise ScoringValidationError(
                    f"Identical bundle input_sha submitted twice ({first_ep} and {ep}); "
                    "rejecting duplicate submission (or pass --allow-duplicate-variant-clusters to collapse variant copies into 1 cluster)"
                )
        else:
            seen_input_shas[inp_sha] = ep
        cluster_id = explicit_acq or f"CLUSTER_SHA_{inp_sha[:16]}"

        hits_dict: dict[str, int] = pred["info"]["hits"]
        require(set(hits_dict) <= set(class_map), f"Unmapped fired rule in {ep}: {sorted(set(hits_dict) - set(class_map))}")
        require(set(STOCK_METHODS) <= set(pred["methods"]), f"Missing stock methods in {ep}.json")

        target_set = ref_table[obs_cond]
        pack_unsupported_target = int(bool(target_set & unsupported_pack_classes))
        clock_val = str(pred["info"].get("clock") or "unverified")
        clock_identifiability = "calibrated" if clock_val not in ("unverified", "none", "") else "unverified"

        row: dict[str, Any] = {
            "episode": ep,
            "acquisition_cluster_id": cluster_id,
            "experiment_type": experiment_type,
            "device": device,
            "site": site,
            "day": day,
            "pack": pack_name,
            "platform": plat_name,
            "power": obs_power,
            "condition": obs_cond,
            "clock": clock_val,
            "clock_identifiability": clock_identifiability,
            "has_sqlite_ledger": int(bool(pred["info"].get("has_sqlite_ledger", False))),
            "unsupported_by_pack": pack_unsupported_target,
            "target": "|".join(sorted(target_set)) or "NONE",
            "first_changed_edge_g10_to_g11": pred["info"].get("first_changed_edge_g10_to_g11", "NONE"),
            "first_changed_edge_g00_to_g10": pred["info"].get("first_changed_edge_g00_to_g10", "NONE"),
        }

        # Score all 9 stock methods + any extra custom methods (e.g. always_silent, nominate_all)
        for m_name, rule_ids in pred["methods"].items():
            if m_name in STOCK_METHODS:
                require(
                    len(rule_ids) == len(set(rule_ids)) and set(rule_ids) <= set(hits_dict),
                    f"Unknown or duplicate rule IDs for method {m_name} in {ep}",
                )
                mapped_set = {class_map[rid] for rid in rule_ids}
            else:
                discovered_custom_methods.add(m_name)
                # Custom synthetic test comparators may emit either rule IDs in class_map or direct valid class names
                mapped_set = set()
                for token in rule_ids:
                    if token in class_map:
                        mapped_set.add(class_map[token])
                    elif token in VALID_CLASSES:
                        mapped_set.add(token)
                    else:
                        raise ScoringValidationError(f"Unmapped token {token!r} in custom method {m_name}")
            row[m_name] = "|".join(sorted(mapped_set)) or "NONE"
            ev = _evaluate_class_set(mapped_set, target_set)
            for k_out, v_out in ev.items():
                row[f"{m_name}_{k_out}"] = v_out
            row[f"{m_name}_supported"] = 1
            row[f"{m_name}_abstained"] = 0
            row[f"{m_name}_review_volume"] = (
                len(rule_ids) + len(pred["info"].get("full_unexplained", []))
                if m_name == "g11"
                else len(rule_ids)
            )

        # Score conservative_wake_policy (review_only flags NEVER earn localization credit!)
        cwp_ext = (pred.get("policy_extensions") or {}).get("conservative_wake_policy")
        if cwp_ext is not None:
            has_cwp = True
            cwp_nom = cwp_ext["nominated_roots"]
            cwp_rev_only = cwp_ext.get("review_only_escalations", [])
            cwp_unexp = cwp_ext.get("unexplained", pred["info"].get("full_unexplained", []))
            require(
                len(cwp_nom) == len(set(cwp_nom)) and set(cwp_nom) <= set(hits_dict),
                f"Invalid nominated_roots in conservative_wake_policy for {ep}",
            )
            require(set(cwp_rev_only) <= set(hits_dict), f"Invalid review_only_escalations in {ep}")
            # Localization set uses STRICTLY cwp_nom, never cwp_rev_only!
            cwp_set = {class_map[rid] for rid in cwp_nom}
            row["conservative_wake_policy"] = "|".join(sorted(cwp_set)) or "NONE"
            row["conservative_wake_policy_review_only"] = "|".join(sorted(cwp_rev_only)) or "NONE"
            row["conservative_wake_policy_review_only_count"] = len(cwp_rev_only)
            ev_cwp = _evaluate_class_set(cwp_set, target_set)
            for k_out, v_out in ev_cwp.items():
                row[f"conservative_wake_policy_{k_out}"] = v_out
            row["conservative_wake_policy_supported"] = 1
            row["conservative_wake_policy_abstained"] = 0
            row["conservative_wake_policy_review_volume"] = len(set(cwp_nom) | set(cwp_unexp) | set(cwp_rev_only))

        # Score independent_baseline if locked
        ib_pred = pred.get("independent_baseline")
        ib_unsup = 0
        ib_abst = 0
        if ib_pred is not None:
            has_indep_baseline = True
            if expected_baseline_spec_sha is not None:
                require(
                    ib_pred.get("spec_sha256") == expected_baseline_spec_sha,
                    f"Mixed independent baseline spec revision in {ep}",
                )
            ib_unsup = int(bool(ib_pred.get("unsupported", False)))
            ib_abst = int(bool(ib_pred.get("abstained", False)))
            if ib_unsup:
                row["independent_baseline"] = "UNSUPPORTED"
                row["independent_baseline_supported"] = 0
                row["independent_baseline_abstained"] = 0
                # On unsupported episodes, record empty outcomes only for full-sample accounting while excluding from supported coverage accuracy
                for k_out in ("extra", "miss", "error", "exact", "empty"):
                    row[f"independent_baseline_{k_out}"] = ""
                row["independent_baseline_review_volume"] = ""
            else:
                ib_classes = set() if ib_abst else set(ib_pred.get("predicted_classes", []))
                require(ib_classes <= VALID_CLASSES, f"Invalid baseline class in {ep}: {ib_classes}")
                row["independent_baseline"] = "|".join(sorted(ib_classes)) or "NONE"
                row["independent_baseline_supported"] = 1
                row["independent_baseline_abstained"] = ib_abst
                ev_ib = _evaluate_class_set(ib_classes, target_set)
                for k_out, v_out in ev_ib.items():
                    row[f"independent_baseline_{k_out}"] = v_out
                row["independent_baseline_review_volume"] = len(ib_classes) + ib_abst

        row["lost_g10_to_g11"] = int(row["g11_miss"] > row["g10_miss"])
        row["rescued_g10_to_g11"] = int(row["g11_miss"] < row["g10_miss"])
        row["guard_recovered"] = int(row["guard_miss"] < row["g11_miss"])
        if has_cwp:
            row["cwp_recovered_vs_g11"] = int(row["conservative_wake_policy_miss"] < row["g11_miss"])
        row["interaction"] = row["g11_error"] - row["g10_error"] - row["g01_error"] + row["g00_error"]
        row["queue"] = row["g11_review_volume"]

        enrollment_rows.append(
            {
                "episode": ep,
                "acquisition_cluster_id": cluster_id,
                "device": device,
                "site": site,
                "session_day": day,
                "pack": pack_name,
                "platform": plat_name,
                "assigned_power": assigned_pwr,
                "assigned_condition": assigned_cnd,
                "enrollment_status": "eligible",
                "experiment_type": experiment_type,
                "unsupported_target_by_pack": pack_unsupported_target,
                "baseline_unsupported": ib_unsup if has_indep_baseline else "",
                "baseline_abstained": ib_abst if has_indep_baseline else "",
                "included_in_eligible_denominator": 1 if experiment_type == "primary" else 0,
                "included_in_scheduled_denominator": 1 if experiment_type == "primary" else 0,
                "reason": "eligible_on_protocol" if experiment_type == "primary" else "raw_clock_perturbation_separated",
            }
        )

        if experiment_type == "raw_clock_perturbation":
            perturbation_rows.append(row)
        else:
            scored_rows.append(row)

    out_dir.mkdir(parents=True)
    if ag_rows:
        write_csv_exclusive(out_dir / "reviewer_agreement.csv", ag_rows)
        save_json_exclusive(out_dir / "reviewer_agreement.json", agreement_summary)

    write_csv_exclusive(out_dir / "enrollment.csv", enrollment_rows)

    # Collapse repeated variant copies sharing an `acquisition_cluster_id` so 100 copies of 1 variant = 1 independent acquisition!
    clusters_by_id: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for r in scored_rows:
        clusters_by_id[r["acquisition_cluster_id"]].append(r)

    independent_acquisition_count = len(clusters_by_id)
    distinct_devices = sorted({rows[0]["device"] for rows in clusters_by_id.values()})
    distinct_sites = sorted({rows[0]["site"] for rows in clusters_by_id.values()})
    independent_physical_acquisitions = 0 if eff_simulated else independent_acquisition_count
    independent_physical_devices = 0 if eff_simulated else len(distinct_devices)

    if eff_simulated:
        inferential_status = "descriptive_only_synthetic_rehearsal"
    elif independent_physical_devices < 10:
        inferential_status = f"descriptive_only_pilot_devices_lt_10(devices={independent_physical_devices})"
    else:
        inferential_status = "eligible_for_cluster_inference"

    non_eligible_primary = [
        e for e in enrollment_rows if e["experiment_type"] == "primary" and e["enrollment_status"] != "eligible"
    ]

    accounting = {
        "evaluated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "scoring_mode": scoring_mode,
        "simulated": eff_simulated,
        "inferential_status": inferential_status,
        "scheduled_total_rows": len(enrollment_rows),
        "scheduled_primary_rows": sum(1 for e in enrollment_rows if e["experiment_type"] == "primary"),
        "eligible_primary_rows": len(scored_rows),
        "non_eligible_primary_rows": len(non_eligible_primary),
        "separated_raw_clock_perturbation_rows": len(perturbation_rows),
        "independent_acquisition_clusters": independent_acquisition_count,
        "independent_physical_acquisitions": independent_physical_acquisitions,
        "distinct_devices": len(distinct_devices),
        "distinct_sites": len(distinct_sites),
        "unsupported_pack_classes": sorted(unsupported_pack_classes),
        "non_eligible_breakdown": dict(collections.Counter(e["enrollment_status"] for e in non_eligible_primary)),
        "digests": {
            "schedule_sha256": sha256_file(schedule_csv),
            "labels_sha256": sha256_file(labels_csv),
            "lock_sha256": lock_sha,
            "prediction_manifest_sha256": sha256_file(pred_dir / "manifest.json"),
        },
    }
    save_json_exclusive(out_dir / "accounting.json", accounting)

    all_methods = list(STOCK_METHODS)
    if has_cwp:
        all_methods.append("conservative_wake_policy")
    if has_indep_baseline:
        all_methods.append("independent_baseline")
    all_methods.extend(sorted(discovered_custom_methods))

    if scored_rows:
        write_csv_exclusive(out_dir / "episodes_scored.csv", scored_rows)
    if perturbation_rows:
        write_csv_exclusive(out_dir / "clock_perturbation_episodes.csv", perturbation_rows)
        _write_perturbation_summary(perturbation_rows, out_dir / "clock_perturbation_summary.csv")

    primary_outcomes, paired_cells, by_method, by_device, by_site, stratified = _compute_all_tables(
        scored_rows=scored_rows,
        clusters_by_id=clusters_by_id,
        non_eligible_primary=non_eligible_primary,
        all_methods=all_methods,
        eff_simulated=eff_simulated,
        independent_physical_devices=independent_physical_devices,
        has_cwp=has_cwp,
        has_indep_baseline=has_indep_baseline,
    )

    write_csv_exclusive(
        out_dir / "primary_outcomes.csv",
        primary_outcomes,
        fieldnames=[
            "outcome_id",
            "stratum",
            "metric",
            "unit",
            "denominator_label",
            "eligible_rows",
            "independent_clusters",
            "devices",
            "numerator_or_sum",
            "cluster_equal_estimate",
            "device_equal_estimate",
            "leaveout_device_low",
            "leaveout_device_high",
            "scheduled_itt_best_case",
            "scheduled_itt_worst_case",
            "exploratory_bootstrap_lo",
            "exploratory_bootstrap_hi",
            "zero_loss_upper_95_icc0",
            "zero_loss_upper_95_icc010",
            "note",
        ],
    )
    write_csv_exclusive(
        out_dir / "paired_cells.csv",
        paired_cells,
        fieldnames=[
            "stratum",
            "contrast",
            "outcome_indicator",
            "unit",
            "denominator_clusters",
            "both_0",
            "left_0_right_1",
            "left_1_right_0",
            "both_1",
            "paired_diff_right_minus_left",
        ],
    )
    write_csv_exclusive(
        out_dir / "by_method.csv",
        by_method,
        fieldnames=[
            "power",
            "condition",
            "evidence_regime",
            "method",
            "unit",
            "eligible_clusters",
            "supported_clusters",
            "coverage_rate",
            "unsupported_clusters",
            "abstained_clusters",
            "exact_n",
            "exact_accuracy",
            "extra_n",
            "miss_n",
            "error_n",
            "empty_n",
            "mean_review_volume",
        ],
    )
    write_csv_exclusive(
        out_dir / "by_device.csv",
        by_device,
        fieldnames=["device", "site", "power", "condition", "metric", "independent_clusters", "device_mean"],
    )
    write_csv_exclusive(
        out_dir / "by_site.csv",
        by_site,
        fieldnames=["site", "devices_in_site", "independent_clusters", "power", "condition", "metric", "site_equal_device_mean"],
    )
    write_csv_exclusive(
        out_dir / "stratified_summary.csv",
        stratified,
        fieldnames=[
            "pack",
            "platform",
            "power",
            "clock_identifiability",
            "condition",
            "independent_clusters",
            "g00_error_rate",
            "g10_error_rate",
            "g11_error_rate",
            "cwp_error_rate",
            "baseline_supported_clusters",
            "baseline_error_rate_on_supported",
        ],
    )

    settings_manifest = {
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "pin": expected_rev,
        "scoring_mode": scoring_mode,
        "simulated": eff_simulated,
        "inferential_status": inferential_status,
        "allow_duplicate_variant_clusters": allow_duplicate_variant_clusters,
        "methods_evaluated": all_methods,
        "review_only_credit_policy": "never_credited_for_localization",
        "missing_evidence_policy": "retained_in_enrollment_never_converted_to_negative",
        "zero_loss_bootstrap_policy": "suppressed_never_zero_width_interval",
        "accounting": accounting,
    }
    save_json_exclusive(out_dir / "settings_manifest.json", settings_manifest)
    _write_markdown_report(out_dir / "report.md", settings_manifest, agreement_summary, primary_outcomes, by_method)
    return settings_manifest


def _cluster_representatives(clusters_by_id: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Collapse identical/variant copies within each `acquisition_cluster_id` to one cluster record."""
    reps: list[dict[str, Any]] = []
    for cid in sorted(clusters_by_id):
        members = clusters_by_id[cid]
        base = dict(members[0])
        base["cluster_member_rows"] = len(members)
        reps.append(base)
    return reps


def _write_perturbation_summary(rows: list[dict[str, Any]], out_csv: Path) -> None:
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = collections.defaultdict(list)
    for r in rows:
        grouped[(r["pack"], r["clock_identifiability"])].append(r)
    summary_rows: list[dict[str, Any]] = []
    for (pack_name, clk_id), grp in sorted(grouped.items()):
        summary_rows.append(
            {
                "experiment_type": "raw_clock_perturbation",
                "pack": pack_name,
                "clock_identifiability": clk_id,
                "perturbation_rows": len(grp),
                "base_acquisitions": len({r["acquisition_cluster_id"] for r in grp}),
                "g00_error_n": sum(int(r["g00_error"]) for r in grp),
                "g10_error_n": sum(int(r["g10_error"]) for r in grp),
                "g11_error_n": sum(int(r["g11_error"]) for r in grp),
                "changed_clock_edges_n": sum(1 for r in grp if r["first_changed_edge_g00_to_g10"] != "NONE"),
            }
        )
    write_csv_exclusive(out_csv, summary_rows)


def _compute_all_tables(
    *,
    scored_rows: list[dict[str, Any]],
    clusters_by_id: dict[str, list[dict[str, Any]]],
    non_eligible_primary: list[dict[str, Any]],
    all_methods: list[str],
    eff_simulated: bool,
    independent_physical_devices: int,
    has_cwp: bool,
    has_indep_baseline: bool,
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    reps = _cluster_representatives(clusters_by_id)
    rng = random.Random(4816)

    def summarize_metric_over_clusters(
        outcome_id: str,
        stratum_name: str,
        metric_name: str,
        unit: str,
        denom_label: str,
        sub_reps: list[dict[str, Any]],
        sub_raw_rows: int,
        val_fn: Any,
        non_elig_count: int = 0,
        min_possible: float = 0.0,
        max_possible: float = 1.0,
        is_loss_metric: bool = False,
    ) -> dict[str, Any]:
        if not sub_reps:
            return {
                "outcome_id": outcome_id,
                "stratum": stratum_name,
                "metric": metric_name,
                "unit": unit,
                "denominator_label": denom_label,
                "eligible_rows": 0,
                "independent_clusters": 0,
                "devices": 0,
                "numerator_or_sum": 0,
                "cluster_equal_estimate": "",
                "device_equal_estimate": "",
                "leaveout_device_low": "",
                "leaveout_device_high": "",
                "scheduled_itt_best_case": "",
                "scheduled_itt_worst_case": "",
                "exploratory_bootstrap_lo": "",
                "exploratory_bootstrap_hi": "",
                "zero_loss_upper_95_icc0": "",
                "zero_loss_upper_95_icc010": "",
                "note": "empty_stratum",
            }

        vals = [float(val_fn(r)) for r in sub_reps]
        by_dev: dict[str, list[float]] = collections.defaultdict(list)
        for r in sub_reps:
            by_dev[r["device"]].append(float(val_fn(r)))
        dev_means = [statistics.mean(v) for v in by_dev.values()]
        leaveout = (
            [statistics.mean(dev_means[:i] + dev_means[i + 1 :]) for i in range(len(dev_means))]
            if len(dev_means) > 1
            else []
        )

        # Exploratory whole-device bootstrap ONLY for >=10 independent physical devices AND non-degenerate variance!
        boot_lo: Any = ""
        boot_hi: Any = ""
        if (not eff_simulated) and independent_physical_devices >= 10 and len(dev_means) >= 10 and len(set(dev_means)) > 1:
            draws = sorted(statistics.mean(rng.choices(dev_means, k=len(dev_means))) for _ in range(4000))
            boot_lo = round(draws[99], 6)
            boot_hi = round(draws[3899], 6)

        total_sum = sum(vals)
        n_clust = len(vals)
        itt_denom = n_clust + non_elig_count
        itt_best = round((total_sum + non_elig_count * min_possible) / itt_denom, 6) if itt_denom > 0 else ""
        itt_worst = round((total_sum + non_elig_count * max_possible) / itt_denom, 6) if itt_denom > 0 else ""

        upper_icc0: Any = ""
        upper_icc010: Any = ""
        note = "simulated_descriptive_only" if eff_simulated else (
            "pilot_descriptive_only" if independent_physical_devices < 10 else "physical_cluster_summary"
        )
        if is_loss_metric and total_sum == 0.0:
            note += "; zero_observed_losses_never_imply_zero_risk"
            counts_per_dev = [len(v) for v in by_dev.values()]
            if counts_per_dev and min(counts_per_dev) > 0:
                min_trials = min(counts_per_dev)
                upper_icc0 = beta_binomial_zero_loss_upper_95(len(by_dev), min_trials, 0.0)
                upper_icc010 = beta_binomial_zero_loss_upper_95(len(by_dev), min_trials, 0.10)

        return {
            "outcome_id": outcome_id,
            "stratum": stratum_name,
            "metric": metric_name,
            "unit": unit,
            "denominator_label": denom_label,
            "eligible_rows": sub_raw_rows,
            "independent_clusters": n_clust,
            "devices": len(dev_means),
            "numerator_or_sum": round(total_sum, 6),
            "cluster_equal_estimate": round(statistics.mean(vals), 6),
            "device_equal_estimate": round(statistics.mean(dev_means), 6),
            "leaveout_device_low": round(min(leaveout), 6) if leaveout else "",
            "leaveout_device_high": round(max(leaveout), 6) if leaveout else "",
            "scheduled_itt_best_case": itt_best,
            "scheduled_itt_worst_case": itt_worst,
            "exploratory_bootstrap_lo": boot_lo,
            "exploratory_bootstrap_hi": boot_hi,
            "zero_loss_upper_95_icc0": upper_icc0,
            "zero_loss_upper_95_icc010": upper_icc010,
            "note": note,
        }

    # Strata definitions over independent clusters
    resumed_sham = [r for r in reps if r["power"] == "resume" and r["condition"] == "sham"]
    resumed_sham_raw = sum(r["cluster_member_rows"] for r in resumed_sham)
    non_elig_resumed_sham = sum(
        1 for e in non_eligible_primary if e["assigned_power"] == "resume" and e["assigned_condition"] == "sham"
    )

    resumed_trans = [r for r in reps if r["power"] == "resume" and r["condition"] == "transient_resolved"]
    resumed_trans_raw = sum(r["cluster_member_rows"] for r in resumed_trans)
    non_elig_resumed_trans = sum(
        1 for e in non_eligible_primary if e["assigned_power"] == "resume" and e["assigned_condition"] == "transient_resolved"
    )

    resumed_pers = [r for r in reps if r["power"] == "resume" and r["target"] != "NONE"]
    resumed_pers_raw = sum(r["cluster_member_rows"] for r in resumed_pers)
    non_elig_resumed_pers = sum(
        1
        for e in non_eligible_primary
        if e["assigned_power"] == "resume" and e["assigned_condition"].startswith("persistent")
    )
    resumed_pers_g10_ok = [r for r in resumed_pers if int(r["g10_miss"]) == 0]

    primary_outcomes: list[dict[str, Any]] = [
        # Primary benefit: resumed shams g11 - g00 unsupported nomination fraction
        summarize_metric_over_clusters(
            "primary_benefit_resumed_sham",
            "resume:sham",
            "unsupported_nomination_diff_g11_minus_g00",
            "proportion_difference",
            "eligible_healthy_resumed_shams",
            resumed_sham,
            resumed_sham_raw,
            lambda r: int(r["g11_extra"]) - int(r["g00_extra"]),
            non_elig_resumed_sham,
            min_possible=-1.0,
            max_possible=1.0,
        ),
        summarize_metric_over_clusters(
            "resumed_sham_false_alarm_g00",
            "resume:sham",
            "unsupported_nomination_rate_g00",
            "proportion",
            "eligible_healthy_resumed_shams",
            resumed_sham,
            resumed_sham_raw,
            lambda r: int(r["g00_extra"]),
            non_elig_resumed_sham,
            min_possible=0.0,
            max_possible=1.0,
        ),
        summarize_metric_over_clusters(
            "resumed_sham_false_alarm_g11",
            "resume:sham",
            "unsupported_nomination_rate_g11",
            "proportion",
            "eligible_healthy_resumed_shams",
            resumed_sham,
            resumed_sham_raw,
            lambda r: int(r["g11_extra"]),
            non_elig_resumed_sham,
            min_possible=0.0,
            max_possible=1.0,
        ),
        # Separate resolved transients analysis!
        summarize_metric_over_clusters(
            "separate_resumed_transient_benefit",
            "resume:transient_resolved",
            "unsupported_nomination_diff_g11_minus_g00",
            "proportion_difference",
            "eligible_resumed_resolved_transients",
            resumed_trans,
            resumed_trans_raw,
            lambda r: int(r["g11_extra"]) - int(r["g00_extra"]),
            non_elig_resumed_trans,
            min_possible=-1.0,
            max_possible=1.0,
        ),
        # Primary harm: loss of correct candidate between g10 and g11 / ALL confirmed persistent resumed episodes
        summarize_metric_over_clusters(
            "primary_harm_unconditional_loss",
            "resume:persistent_all",
            "candidate_loss_g10_to_g11_unconditional",
            "proportion",
            "all_confirmed_persistent_resumed_episodes",
            resumed_pers,
            resumed_pers_raw,
            lambda r: int(r["lost_g10_to_g11"]),
            non_elig_resumed_pers,
            min_possible=0.0,
            max_possible=1.0,
            is_loss_metric=True,
        ),
        # Conditional loss among g10 successes
        summarize_metric_over_clusters(
            "conditional_harm_among_g10_successes",
            "resume:persistent_g10_successes",
            "candidate_loss_g10_to_g11_given_g10_hit",
            "proportion",
            "confirmed_persistent_resumed_episodes_detected_by_g10",
            resumed_pers_g10_ok,
            sum(r["cluster_member_rows"] for r in resumed_pers_g10_ok),
            lambda r: int(r["lost_g10_to_g11"]),
            0,
            min_possible=0.0,
            max_possible=1.0,
            is_loss_metric=True,
        ),
        # Opposite-direction rescues, total misses, and false alarms
        summarize_metric_over_clusters(
            "opposite_direction_rescues_g10_to_g11",
            "resume:persistent_all",
            "candidate_rescue_g10_to_g11",
            "proportion",
            "all_confirmed_persistent_resumed_episodes",
            resumed_pers,
            resumed_pers_raw,
            lambda r: int(r["rescued_g10_to_g11"]),
            non_elig_resumed_pers,
            min_possible=0.0,
            max_possible=1.0,
        ),
        summarize_metric_over_clusters(
            "total_misses_g11_resumed_persistent",
            "resume:persistent_all",
            "total_miss_rate_g11",
            "proportion",
            "all_confirmed_persistent_resumed_episodes",
            resumed_pers,
            resumed_pers_raw,
            lambda r: int(r["g11_miss"]),
            non_elig_resumed_pers,
            min_possible=0.0,
            max_possible=1.0,
        ),
    ]

    if has_cwp:
        primary_outcomes.append(
            summarize_metric_over_clusters(
                "cwp_vs_stock_g11_persistent_miss_diff",
                "resume:persistent_all",
                "miss_diff_cwp_minus_g11",
                "proportion_difference",
                "all_confirmed_persistent_resumed_episodes",
                resumed_pers,
                resumed_pers_raw,
                lambda r: int(r["conservative_wake_policy_miss"]) - int(r["g11_miss"]),
                non_elig_resumed_pers,
                min_possible=-1.0,
                max_possible=1.0,
            )
        )
        primary_outcomes.append(
            summarize_metric_over_clusters(
                "cwp_vs_stock_g11_sham_false_alarm_diff",
                "resume:sham",
                "extra_diff_cwp_minus_g11",
                "proportion_difference",
                "eligible_healthy_resumed_shams",
                resumed_sham,
                resumed_sham_raw,
                lambda r: int(r["conservative_wake_policy_extra"]) - int(r["g11_extra"]),
                non_elig_resumed_sham,
                min_possible=-1.0,
                max_possible=1.0,
            )
        )

    if has_indep_baseline:
        shared_log_pers = [
            r for r in resumed_pers if int(r["has_sqlite_ledger"]) == 0 and int(r["independent_baseline_supported"]) == 1
        ]
        if not shared_log_pers:
            shared_log_pers = [r for r in resumed_pers if int(r["independent_baseline_supported"]) == 1]
        primary_outcomes.append(
            summarize_metric_over_clusters(
                "independent_baseline_vs_g11_supported_persistent",
                "resume:persistent_supported",
                "miss_diff_baseline_minus_g11",
                "proportion_difference",
                "supported_confirmed_persistent_resumed_episodes",
                shared_log_pers,
                sum(r["cluster_member_rows"] for r in shared_log_pers),
                lambda r: int(r["independent_baseline_miss"]) - int(r["g11_miss"]),
                0,
                min_possible=-1.0,
                max_possible=1.0,
            )
        )

    # Raw 2x2 paired cells
    paired_cells: list[dict[str, Any]] = []

    def add_2x2(stratum_label: str, contrast: str, indicator: str, sub: list[dict[str, Any]], left_key: str, right_key: str) -> None:
        if not sub:
            return
        b00 = sum(int(r[left_key]) == 0 and int(r[right_key]) == 0 for r in sub)
        b01 = sum(int(r[left_key]) == 0 and int(r[right_key]) == 1 for r in sub)
        b10 = sum(int(r[left_key]) == 1 and int(r[right_key]) == 0 for r in sub)
        b11 = sum(int(r[left_key]) == 1 and int(r[right_key]) == 1 for r in sub)
        paired_cells.append(
            {
                "stratum": stratum_label,
                "contrast": contrast,
                "outcome_indicator": indicator,
                "unit": "cluster_counts",
                "denominator_clusters": len(sub),
                "both_0": b00,
                "left_0_right_1": b01,
                "left_1_right_0": b10,
                "both_1": b11,
                "paired_diff_right_minus_left": round((b01 - b10) / len(sub), 6),
            }
        )

    add_2x2("resume:sham", "g00_vs_g11", "unsupported_nomination_extra", resumed_sham, "g00_extra", "g11_extra")
    add_2x2("resume:transient_resolved", "g00_vs_g11", "unsupported_nomination_extra", resumed_trans, "g00_extra", "g11_extra")
    add_2x2("resume:persistent_all", "g10_vs_g11", "target_miss", resumed_pers, "g10_miss", "g11_miss")
    if has_cwp:
        add_2x2("resume:persistent_all", "g11_vs_cwp", "target_miss", resumed_pers, "g11_miss", "conservative_wake_policy_miss")
        add_2x2("resume:sham", "g11_vs_cwp", "unsupported_nomination_extra", resumed_sham, "g11_extra", "conservative_wake_policy_extra")
    if has_indep_baseline:
        sup_pers = [r for r in resumed_pers if int(r["independent_baseline_supported"]) == 1]
        sup_sham = [r for r in resumed_sham if int(r["independent_baseline_supported"]) == 1]
        add_2x2("resume:persistent_supported", "g11_vs_independent_baseline", "target_miss", sup_pers, "g11_miss", "independent_baseline_miss")
        add_2x2("resume:sham_supported", "g11_vs_independent_baseline", "unsupported_nomination_extra", sup_sham, "g11_extra", "independent_baseline_extra")

    # Per-method descriptive summary (across all conditions + evidence regimes `all_eligible` and `logs_only_equivalent`)
    by_method: list[dict[str, Any]] = []
    seen_conds = sorted({r["condition"] for r in reps})
    for pwr in POWERS:
        for cnd in (*seen_conds, "persistent_all"):
            for regime_label, regime_filter in (
                ("all_eligible", lambda r: True),
                ("logs_only_equivalent", lambda r: int(r["has_sqlite_ledger"]) == 0),
            ):
                grp = [
                    r
                    for r in reps
                    if r["power"] == pwr
                    and regime_filter(r)
                    and (r["condition"] == cnd or (cnd == "persistent_all" and r["target"] != "NONE"))
                ]
                if not grp:
                    continue
                for m_name in all_methods:
                    sup = [r for r in grp if int(r.get(f"{m_name}_supported", 1)) == 1]
                    unsup_n = len(grp) - len(sup)
                    abst_n = sum(int(r.get(f"{m_name}_abstained", 0)) for r in sup)
                    by_method.append(
                        {
                            "power": pwr,
                            "condition": cnd,
                            "evidence_regime": regime_label,
                            "method": m_name,
                            "unit": "clusters",
                            "eligible_clusters": len(grp),
                            "supported_clusters": len(sup),
                            "coverage_rate": round(len(sup) / len(grp), 6),
                            "unsupported_clusters": unsup_n,
                            "abstained_clusters": abst_n,
                            "exact_n": sum(int(r[f"{m_name}_exact"]) for r in sup) if sup else "",
                            "exact_accuracy": round(sum(int(r[f"{m_name}_exact"]) for r in sup) / len(sup), 6) if sup else "",
                            "extra_n": sum(int(r[f"{m_name}_extra"]) for r in sup) if sup else "",
                            "miss_n": sum(int(r[f"{m_name}_miss"]) for r in sup) if sup else "",
                            "error_n": sum(int(r[f"{m_name}_error"]) for r in sup) if sup else "",
                            "empty_n": sum(int(r[f"{m_name}_empty"]) for r in sup) if sup else "",
                            "mean_review_volume": round(
                                statistics.mean(float(r[f"{m_name}_review_volume"]) for r in sup),
                                4,
                            )
                            if sup
                            else "",
                        }
                    )

    # Per-device and per-site summaries accounting for unequal episode counts and shared sites
    by_device: list[dict[str, Any]] = []
    by_site: list[dict[str, Any]] = []
    metric_fns = {
        "g11_minus_g00_extra": lambda r: int(r["g11_extra"]) - int(r["g00_extra"]),
        "g11_error": lambda r: int(r["g11_error"]),
        "lost_g10_to_g11": lambda r: int(r["lost_g10_to_g11"]),
    }
    for pwr in POWERS:
        for cnd in (*seen_conds, "persistent_all"):
            grp = [
                r
                for r in reps
                if r["power"] == pwr and (r["condition"] == cnd or (cnd == "persistent_all" and r["target"] != "NONE"))
            ]
            if not grp:
                continue
            for m_key, fn in metric_fns.items():
                dev_buckets: dict[tuple[str, str], list[float]] = collections.defaultdict(list)
                for r in grp:
                    dev_buckets[(r["device"], r["site"])].append(float(fn(r)))
                site_dev_means: dict[str, list[float]] = collections.defaultdict(list)
                site_clusters: dict[str, int] = collections.Counter()
                for (dev, st), vals in sorted(dev_buckets.items()):
                    d_mean = round(statistics.mean(vals), 6)
                    by_device.append(
                        {
                            "device": dev,
                            "site": st,
                            "power": pwr,
                            "condition": cnd,
                            "metric": m_key,
                            "independent_clusters": len(vals),
                            "device_mean": d_mean,
                        }
                    )
                    site_dev_means[st].append(d_mean)
                    site_clusters[st] += len(vals)
                for st, d_means in sorted(site_dev_means.items()):
                    by_site.append(
                        {
                            "site": st,
                            "devices_in_site": len(d_means),
                            "independent_clusters": site_clusters[st],
                            "power": pwr,
                            "condition": cnd,
                            "metric": m_key,
                            "site_equal_device_mean": round(statistics.mean(d_means), 6),
                        }
                    )

    # Stratification by pack, platform, power status, and clock identifiability
    stratified: list[dict[str, Any]] = []
    strat_groups: dict[tuple[str, str, str, str, str], list[dict[str, Any]]] = collections.defaultdict(list)
    for r in reps:
        strat_groups[(r["pack"], r["platform"], r["power"], r["clock_identifiability"], r["condition"])].append(r)
    for (pk, pl, pw_s, clk_s, cnd_s), grp in sorted(strat_groups.items()):
        sup_ib = [r for r in grp if int(r.get("independent_baseline_supported", 0)) == 1] if has_indep_baseline else []
        stratified.append(
            {
                "pack": pk,
                "platform": pl,
                "power": pw_s,
                "clock_identifiability": clk_s,
                "condition": cnd_s,
                "independent_clusters": len(grp),
                "g00_error_rate": round(statistics.mean(int(r["g00_error"]) for r in grp), 6),
                "g10_error_rate": round(statistics.mean(int(r["g10_error"]) for r in grp), 6),
                "g11_error_rate": round(statistics.mean(int(r["g11_error"]) for r in grp), 6),
                "cwp_error_rate": round(statistics.mean(int(r["conservative_wake_policy_error"]) for r in grp), 6)
                if has_cwp
                else "",
                "baseline_supported_clusters": len(sup_ib) if has_indep_baseline else "",
                "baseline_error_rate_on_supported": round(
                    statistics.mean(int(r["independent_baseline_error"]) for r in sup_ib),
                    6,
                )
                if sup_ib
                else "",
            }
        )

    return primary_outcomes, paired_cells, by_method, by_device, by_site, stratified


def _write_markdown_report(
    report_path: Path,
    settings: dict[str, Any],
    agreement: dict[str, Any] | None,
    primary_outcomes: list[dict[str, Any]],
    by_method: list[dict[str, Any]],
) -> None:
    acc = settings["accounting"]
    lines = [
        "# Paired Diagnostic Study Outcomes Report",
        "",
        f"- **Generated UTC**: `{settings['generated_at_utc']}`",
        f"- **Reference Pin / Revision**: `{settings['pin']}`",
        f"- **Scoring Mode**: `{settings['scoring_mode']}`",
        f"- **Simulated / Synthetic**: `{settings['simulated']}`",
        f"- **Inferential Status**: `{settings['inferential_status']}`",
        f"- **Scheduled Primary Rows**: `{acc['scheduled_primary_rows']}` (`eligible={acc['eligible_primary_rows']}`, `non_eligible={acc['non_eligible_primary_rows']}`)",
        f"- **Independent Acquisition Clusters**: `{acc['independent_acquisition_clusters']}` (`independent_physical_acquisitions={acc['independent_physical_acquisitions']}`, `devices={acc['distinct_devices']}`, `sites={acc['distinct_sites']}`)",
        "",
    ]
    if settings["simulated"]:
        lines.extend(
            [
                "> **SYNTHETIC REHEARSAL NOTICE**: Every outcome in this run comes from constructed synthetic data (`independent_physical_acquisitions = 0`). Do not interpret these counts as empirical population rates or operational superiority.",
                "",
            ]
        )
    if agreement is not None:
        lines.extend(
            [
                "## Pre-Reconciliation Reviewer Agreement",
                "",
                f"- Exact agreement: `{agreement['exact_agreements']} / {agreement['scheduled_episodes']}` (`{agreement['raw_agreement_rate']}`)",
                "",
            ]
        )

    lines.extend(
        [
            "## Primary Benefit, Harm & Sensitivity Summary",
            "",
            "| Outcome ID | Stratum | Denominator | Clusters | Devices | Equal-Device Estimate | LODO Range | Scheduled ITT [Best, Worst] | Note |",
            "|---|---|---|---:|---:|---:|---|---|---|",
        ]
    )
    for row in primary_outcomes:
        lodo = (
            f"[{row['leaveout_device_low']}, {row['leaveout_device_high']}]"
            if row["leaveout_device_low"] != ""
            else "N/A"
        )
        itt = (
            f"[{row['scheduled_itt_best_case']}, {row['scheduled_itt_worst_case']}]"
            if row["scheduled_itt_best_case"] != ""
            else "N/A"
        )
        lines.append(
            f"| `{row['outcome_id']}` | `{row['stratum']}` | `{row['denominator_label']}` | "
            f"{row['independent_clusters']} | {row['devices']} | {row['device_equal_estimate']} | {lodo} | {itt} | {row['note']} |"
        )

    lines.extend(
        [
            "",
            "## Key Method Coverage & Accuracy (`resume`, `all_eligible`)",
            "",
            "| Condition | Method | Eligible | Supported | Abstain | Exact Acc | Extra | Miss | Mean Review Vol |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for mrow in by_method:
        if mrow["power"] == "resume" and mrow["evidence_regime"] == "all_eligible" and mrow["method"] in (
            "g00",
            "g10",
            "g11",
            "guard",
            "conservative_wake_policy",
            "independent_baseline",
        ):
            lines.append(
                f"| `{mrow['condition']}` | `{mrow['method']}` | {mrow['eligible_clusters']} | "
                f"{mrow['supported_clusters']} | {mrow['abstained_clusters']} | {mrow['exact_accuracy']} | "
                f"{mrow['extra_n']} | {mrow['miss_n']} | {mrow['mean_review_volume']} |"
            )

    with report_path.open("x", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def run_96_row_synthetic_rehearsal(out_dir: Path, seed: int = 210126) -> dict[str, Any]:
    """Execute the 4-device x 3-day = 96-row synthetic rehearsal with explicit synthetic labeling."""
    require(not out_dir.exists(), f"Refusing output collision at {out_dir}")
    from experiments.pack_coverage import freeze_pack_lock
    from experiments.pilot_workflow import cmd_plan

    out_dir.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as tmp_raw:
        tmp = Path(tmp_raw)
        plan_dir = tmp / "plan_96"
        cmd_plan(plan_dir, devices=4, days=3, seed=seed, pack="default")
        op_csv, sched_json, rev1_csv, rev2_csv, adj_csv = _resolve_plan_paths(plan_dir)
        # Mark schedule simulated
        s_meta = load_json(sched_json)
        s_meta["simulated"] = True
        sched_json.write_text(json.dumps(s_meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        op_rows = read_csv_rows(op_csv)
        captures_dir = tmp / "captures"
        captures_dir.mkdir()
        label_rows: list[dict[str, str]] = []

        for r in op_rows:
            ep = r["episode"]
            cond = r["assigned_condition"]
            state = r["assigned_power"]
            day = int(r["session_day"])
            ep_dir = captures_dir / ep
            ep_dir.mkdir()
            zero = dt.datetime(2026, 1, day + 5, 12) + dt.timedelta(
                minutes=int(r["order"]) * 30,
                seconds=int(r["device"][1:]),
            )
            marks: list[tuple[int, str]] = [(-240, "session initialized"), (120, "end of diagnostic interval")]
            if state == "resume":
                marks.extend([(-180, "sleep notification recvd"), (0, "wake notification recvd")])
            if cond == "transient_resolved":
                marks.extend([(-40, "tunnel disconnect"), (-25, "connection restored")])
            if cond.startswith("persistent"):
                onsets = {1: [9], 2: [11], 3: [9, 25, 55]}[day]
                msg = "DNS resolution failed for study name" if cond == "persistent_dns" else "tunnel disconnect"
                for t_off in onsets:
                    marks.append((t_off, msg))
            if cond == "sham" and day == 3:
                marks.append((4, "tunnel disconnect"))

            offset_h = -5 if r["device"] in ("D1", "D3") else 2
            local_shift = r["device"] in ("D2", "D3")
            shift_td = dt.timedelta(hours=offset_h if local_shift else 0)
            (ep_dir / "ZSATunnel_study.log").write_text(
                "".join(
                    f"{zero + dt.timedelta(seconds=t) + shift_td}.000000({offset_h:+03d}00) INF {m}\n"
                    for t, m in sorted(marks)
                ),
                encoding="utf-8",
            )
            if state == "resume" and r["device"] != "D4":
                con = sqlite3.connect(ep_dir / "upm_device_events.db")
                with con:
                    con.execute("CREATE TABLE EVENTS (EVENT_TIME INTEGER, EVENT_NAME TEXT)")
                    for t_off, ev_name in ((-180, "sys_os_suspend"), (0, "sys_os_resume")):
                        epoch_ms = int((zero + dt.timedelta(seconds=t_off)).replace(tzinfo=dt.timezone.utc).timestamp() * 1000)
                        con.execute("INSERT INTO EVENTS VALUES (?,?)", (epoch_ms, ev_name))
                con.close()

            label_rows.append(
                {
                    "episode": ep,
                    "status": "eligible",
                    "observed_power": state,
                    "observed_condition": cond,
                    "power_checked": "yes",
                    "service_checked": "yes",
                    "record_id": f"SYNTH_{ep}",
                }
            )

        sorted_labels = sorted(label_rows, key=lambda x: x["episode"])
        for p_csv in (rev1_csv, rev2_csv, adj_csv):
            p_csv.unlink()
            write_csv_exclusive(p_csv, sorted_labels, fieldnames=LABEL_COLUMNS)

        lock_path = out_dir / "frozen_default_lock.json"
        freeze_pack_lock(
            REPO_ROOT,
            pack="default",
            mapping_path=REPO_ROOT / "experiments" / "mappings" / "default_map.csv",
            out_lock_path=lock_path,
        )

        pred_dir = out_dir / "locked_predictions"
        lock_candidate_predictions(captures_dir, lock_path, pred_dir, include_independent_baseline=True)

        agree_dir = out_dir / "pre_reconciliation_agreement"
        agree_res = compute_reviewer_agreement(plan_dir, agree_dir)

        scored_dir = out_dir / "synthetic_scored"
        manifest = score_study(
            op_csv,
            adj_csv,
            lock_path,
            pred_dir,
            scored_dir,
            schedule_json=sched_json,
            reviewer1_csv=rev1_csv,
            reviewer2_csv=rev2_csv,
            simulated=True,
        )

    summary = {
        "simulated": True,
        "synthetic_label": "CONSTRUCTED_SYNTHETIC_96_REHEARSAL_ZERO_PHYSICAL_TRIALS",
        "independent_physical_acquisitions": 0,
        "agreement_self_check_notice": "Constructed duplicate reviewer labels for pipeline verification only; zero scientific agreement meaning.",
        "agreement": agree_res,
        "settings_manifest": manifest,
    }
    save_json_exclusive(out_dir / "synthetic_rehearsal_summary.json", summary)
    return summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ag = sub.add_parser("agree", help="Compute pre-reconciliation reviewer agreement")
    p_ag.add_argument("--plan-dir", type=Path, required=True)
    p_ag.add_argument("--out", type=Path, required=True)
    p_ag.add_argument("--compound-extension", action="store_true")

    p_lk = sub.add_parser("lock-predictions", help="Lock Sift + conservative wake + independent baseline predictions")
    p_lk.add_argument("--episodes-dir", type=Path, required=True)
    p_lk.add_argument("--lock", type=Path, required=True)
    p_lk.add_argument("--product-dir", type=Path, default=None)
    p_lk.add_argument("--no-independent-baseline", action="store_true")
    p_lk.add_argument("--out", type=Path, required=True)

    p_sc = sub.add_parser("score", help="Validate labels/digests and score paired study outcomes")
    p_sc.add_argument("--schedule", type=Path, required=True)
    p_sc.add_argument("--labels", type=Path, required=True)
    p_sc.add_argument("--lock", type=Path, required=True)
    p_sc.add_argument("--pred", type=Path, required=True)
    p_sc.add_argument("--out", type=Path, required=True)
    p_sc.add_argument("--schedule-json", type=Path, default=None)
    p_sc.add_argument("--reviewer1", type=Path, default=None)
    p_sc.add_argument("--reviewer2", type=Path, default=None)
    p_sc.add_argument("--simulated", action="store_true")
    p_sc.add_argument("--compound-extension", action="store_true")
    p_sc.add_argument("--allow-duplicate-variant-clusters", action="store_true")

    p_syn = sub.add_parser("synthetic-rehearsal-96", help="Run labeled 96-row 4-device synthetic rehearsal")
    p_syn.add_argument("--out", type=Path, required=True)
    p_syn.add_argument("--seed", type=int, default=210126)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "agree":
        res = compute_reviewer_agreement(args.plan_dir, args.out, compound_extension=args.compound_extension)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.cmd == "lock-predictions":
        res = lock_candidate_predictions(
            args.episodes_dir,
            args.lock,
            args.out,
            product_dir=args.product_dir,
            include_independent_baseline=not args.no_independent_baseline,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.cmd == "score":
        res = score_study(
            args.schedule,
            args.labels,
            args.lock,
            args.pred,
            args.out,
            schedule_json=args.schedule_json,
            reviewer1_csv=args.reviewer1,
            reviewer2_csv=args.reviewer2,
            simulated=args.simulated,
            compound_extension=args.compound_extension,
            allow_duplicate_variant_clusters=args.allow_duplicate_variant_clusters,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.cmd == "synthetic-rehearsal-96":
        res = run_96_row_synthetic_rehearsal(args.out, seed=args.seed)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
