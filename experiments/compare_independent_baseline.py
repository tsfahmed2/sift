"""Paired comparison between Sift and the independent plain-text diagnostic baseline.

Executes `experiments/independent_baseline.py --block-sift-imports` in an
isolated subprocess (guaranteeing Sift is unavailable to the baseline) and
compares its operational predictions against Sift (`stock_g11`, `stock_g10`,
and `conservative_wake_policy`) without conflating prediction and scoring.

Reports two separate evidence regimes whenever SQLite power ledgers are present:
1. `shared_logs_only`: Both methods receive identical plain-text `.log` files
   only (no `.db` device power ledgers).
2. `full_bundle_with_ledger`: Sift receives the complete bundle including
   SQLite power ledgers (`upm_device_events.db`), while the log-only baseline
   ignores `.db` files—explicitly isolating the ledger-evidence asymmetry.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import itertools
import json
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

BASELINE_SCRIPT = REPO_ROOT / "experiments" / "independent_baseline.py"
DEFAULT_MAP_CSV = REPO_ROOT / "experiments" / "mappings" / "default_map.csv"

STOCK_PACK_BUNDLES: tuple[tuple[str, str, str | None, str], ...] = (
    ("STOCK_DEFAULT", "examples/sase_darkwake_bundle", None, "experiments/mappings/default_map.csv"),
    ("STOCK_GP", "examples/palo_alto_gp_bundle", "examples/palo_alto_gp_product", "experiments/mappings/globalprotect_map.csv"),
    ("STOCK_LINUX", "examples/linux_systemd_bundle", "examples/linux_systemd_product", "experiments/mappings/linux_map.csv"),
    ("STOCK_IOT", "examples/iot_gateway_bundle", "examples/iot_gateway_product", "experiments/mappings/iot_map.csv"),
)


def _load_class_map(map_csv: Path) -> dict[str, str]:
    with map_csv.open("r", encoding="utf-8-sig", newline="") as fh:
        return {row["id"]: row["mapped_class"] for row in csv.DictReader(fh)}


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def _save_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True)
        fh.write("\n")


def run_baseline_subprocess(episodes_dir: Path, baseline_out: Path) -> dict[str, Any]:
    """Invoke independent_baseline.py in a clean subprocess with Sift imports blocked."""
    cmd = [
        sys.executable,
        "-B",
        str(BASELINE_SCRIPT),
        "--block-sift-imports",
        "predict-dir",
        "--episodes-dir",
        str(episodes_dir),
        "--out",
        str(baseline_out),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Independent baseline subprocess failed (rc={proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return json.loads((baseline_out / "manifest.json").read_text(encoding="utf-8"))


def run_sift_predictions(
    episode_dir: Path,
    class_map: dict[str, str],
    *,
    product_dir: Path | None = None,
) -> dict[str, Any]:
    import sift

    prod_arg = str(product_dir) if product_dir is not None else None
    res = sift.analyze_bundle(str(episode_dir), product_dir=prod_arg, wake_review=True)
    wr = res["wake_review"]
    g11_rules = sorted(wr["comparators"]["stock_g11"]["nominated_roots"])
    g10_rules = sorted(wr["comparators"]["timing_only_g10"]["nominated_roots"])
    cwp_rules = sorted(wr["comparators"]["conservative_wake_policy"]["nominated_roots"])
    review_only_rules = sorted(wr["comparators"]["conservative_wake_policy"]["review_only_escalations"])

    def map_classes(rule_ids: list[str]) -> list[str]:
        return sorted({class_map.get(rid, "other") for rid in rule_ids})

    g11_cls = map_classes(g11_rules)
    g10_cls = map_classes(g10_rules)
    cwp_cls = map_classes(cwp_rules)

    return {
        "g11_rules": g11_rules,
        "g10_rules": g10_rules,
        "cwp_rules": cwp_rules,
        "cwp_review_only_rules": review_only_rules,
        "g11_classes": g11_cls,
        "g10_classes": g10_cls,
        "cwp_classes": cwp_cls,
        "g11_label": "|".join(g11_cls) or "NONE",
        "g10_label": "|".join(g10_cls) or "NONE",
        "cwp_label": "|".join(cwp_cls) or "NONE",
        "clock_status": (res.get("power_context") or {}).get("clock", {}).get("clock") or "unverified",
    }


def _copy_logs_only(src_episodes: Path, dst_episodes: Path) -> int:
    """Copy episode subdirectories stripping `.db` ledgers for shared-evidence Experiment A."""
    stripped_ledgers = 0
    dst_episodes.mkdir(parents=True)
    for ep_dir in sorted(p for p in src_episodes.iterdir() if p.is_dir() and not p.is_symlink()):
        target = dst_episodes / ep_dir.name
        target.mkdir()
        for item in sorted(ep_dir.iterdir()):
            if not item.is_file() or item.is_symlink():
                continue
            if item.suffix.lower() == ".db":
                stripped_ledgers += 1
                continue
            shutil.copyfile(item, target / item.name)
    return stripped_ledgers


def compare_episodes_directory(
    episodes_dir: Path,
    out_dir: Path,
    *,
    mapping_csv: Path = DEFAULT_MAP_CSV,
    product_dir: Path | None = None,
    reference_targets: dict[str, dict[str, Any]] | None = None,
    simulated: bool = False,
) -> dict[str, Any]:
    if out_dir.exists():
        raise ValueError(f"Refusing output collision at {out_dir}")
    out_dir.mkdir(parents=True)
    class_map = _load_class_map(mapping_csv)

    with tempfile.TemporaryDirectory() as tmp_raw:
        tmp = Path(tmp_raw)
        logs_only_dir = tmp / "shared_logs_only_inputs"
        stripped_db_count = _copy_logs_only(episodes_dir, logs_only_dir)

        regimes: list[tuple[str, Path]] = [("shared_logs_only", logs_only_dir)]
        if stripped_db_count > 0:
            regimes.append(("full_bundle_with_ledger", episodes_dir))

        regime_summaries: dict[str, Any] = {}
        all_rows: list[dict[str, Any]] = []
        neither_isolates_cases: list[dict[str, Any]] = []

        for regime_name, reg_input_dir in regimes:
            base_out = out_dir / f"baseline_{regime_name}"
            base_manifest = run_baseline_subprocess(reg_input_dir, base_out)

            ep_folders = sorted(p for p in reg_input_dir.iterdir() if p.is_dir() and not p.is_symlink())
            disagreements_g11 = 0
            disagreements_cwp = 0
            supported_eps = 0
            abstained_eps = 0
            unsupported_eps = 0

            for folder in ep_folders:
                ep = folder.name
                base_pred = json.loads((base_out / f"{ep}.json").read_text(encoding="utf-8"))
                sift_pred = run_sift_predictions(folder, class_map, product_dir=product_dir)

                supported_eps += int(base_pred["supported"])
                abstained_eps += int(base_pred["abstained"])
                unsupported_eps += int(base_pred["unsupported"])

                # Compare operational class sets on supported episodes (treating abstention as NONE prediction + abstained flag)
                base_effective_label = "NONE" if base_pred["abstained"] else base_pred["predicted_label"]
                diff_vs_g11 = (
                    (not base_pred["unsupported"])
                    and (base_effective_label != sift_pred["g11_label"] or base_pred["abstained"])
                )
                diff_vs_cwp = (
                    (not base_pred["unsupported"])
                    and (base_effective_label != sift_pred["cwp_label"] or base_pred["abstained"])
                )
                disagreements_g11 += int(diff_vs_g11)
                disagreements_cwp += int(diff_vs_cwp)

                ref_meta = (reference_targets or {}).get(ep, {})
                target_label = ref_meta.get("target_label", "")
                neither_reason = ""
                if target_label and target_label != "NONE":
                    sift_got_it = (sift_pred["g11_label"] == target_label) or (sift_pred["cwp_label"] == target_label)
                    base_got_it = (not base_pred["unsupported"]) and (not base_pred["abstained"]) and (
                        base_pred["predicted_label"] == target_label
                    )
                    if not sift_got_it and not base_got_it:
                        neither_reason = (
                            "single_unrepeated_early_post_wake_hit_within_10s_settle_indistinguishable_from_wake_transient"
                            if base_pred["status"] in ("predicted_clean", "abstained")
                            else "insufficient_or_unsupported_log_evidence"
                        )
                        neither_isolates_cases.append(
                            {
                                "regime": regime_name,
                                "episode": ep,
                                "target_label": target_label,
                                "power": ref_meta.get("power", ""),
                                "day": ref_meta.get("day", ""),
                                "sift_g11": sift_pred["g11_label"],
                                "sift_cwp": sift_pred["cwp_label"],
                                "baseline_status": base_pred["status"],
                                "baseline_label": base_pred["predicted_label"],
                                "explanation": neither_reason,
                            }
                        )

                all_rows.append(
                    {
                        "evidence_regime": regime_name,
                        "episode": ep,
                        "target_label": target_label,
                        "power": ref_meta.get("power", ""),
                        "condition": ref_meta.get("condition", ""),
                        "day": ref_meta.get("day", ""),
                        "sift_clock": sift_pred["clock_status"],
                        "sift_g10_label": sift_pred["g10_label"],
                        "sift_g11_label": sift_pred["g11_label"],
                        "sift_cwp_label": sift_pred["cwp_label"],
                        "sift_cwp_review_only": "|".join(sift_pred["cwp_review_only_rules"]) or "NONE",
                        "baseline_status": base_pred["status"],
                        "baseline_supported": int(base_pred["supported"]),
                        "baseline_abstained": int(base_pred["abstained"]),
                        "baseline_unsupported": int(base_pred["unsupported"]),
                        "baseline_label": base_pred["predicted_label"],
                        "baseline_landmark": base_pred["landmark_mode"],
                        "disagrees_with_g11": int(diff_vs_g11),
                        "disagrees_with_cwp": int(diff_vs_cwp),
                        "neither_isolates_reason": neither_reason,
                    }
                )

            regime_summaries[regime_name] = {
                "episodes_evaluated": len(ep_folders),
                "sift_supported_episodes": len(ep_folders),
                "baseline_supported_episodes": supported_eps,
                "baseline_abstained_episodes": abstained_eps,
                "baseline_unsupported_episodes": unsupported_eps,
                "paired_disagreements_vs_stock_g11": disagreements_g11,
                "paired_disagreements_vs_conservative_wake": disagreements_cwp,
                "baseline_spec_sha256": base_manifest["spec_sha256"],
                "sift_loaded_in_baseline_subprocess": base_manifest["sift_loaded"],
            }

    _write_csv(out_dir / "paired_comparison.csv", all_rows)
    if neither_isolates_cases:
        _write_csv(out_dir / "neither_method_isolates.csv", neither_isolates_cases)

    summary = {
        "simulated": bool(simulated),
        "physical_trials": 0 if simulated else None,
        "claim_restriction": (
            "Constructed/synthetic data included; do not claim operational superiority or real-world rates."
            if simulated
            else "Blind prediction comparison without outcome scoring."
        ),
        "stripped_sqlite_ledgers_for_shared_regime": stripped_db_count,
        "regimes": regime_summaries,
        "neither_method_isolates_count": len(neither_isolates_cases),
    }
    _save_json(out_dir / "comparison_summary.json", summary)
    return summary


def _build_96_synthetic_episodes(dest: Path, seed: int = 210126) -> dict[str, dict[str, Any]]:
    """Construct the 4-device x 3-day = 96-episode synthetic default-pack rehearsal corpus."""
    powers = ["awake", "resume"]
    conds = ["sham", "transient_resolved", "persistent_dns", "persistent_tunnel"]
    ref_map = {
        "sham": "NONE",
        "transient_resolved": "NONE",
        "persistent_dns": "dns",
        "persistent_tunnel": "tunnel",
    }

    rng = random.Random(seed)
    ids = list(range(1, 4 * 3 * 8 + 1))
    rng.shuffle(ids)
    schedule_rows: list[dict[str, Any]] = []
    for dev_idx, day_idx in itertools.product(range(1, 5), range(1, 4)):
        block = list(itertools.product(powers, conds))
        rng.shuffle(block)
        for order_idx, (pwr, cnd) in enumerate(block, 1):
            schedule_rows.append(
                {
                    "episode": f"E{ids.pop():03d}",
                    "device": f"D{dev_idx}",
                    "day": day_idx,
                    "order": order_idx,
                    "power": pwr,
                    "condition": cnd,
                }
            )

    dest.mkdir(parents=True)
    targets: dict[str, dict[str, Any]] = {}
    for row in schedule_rows:
        ep = row["episode"]
        cond = row["condition"]
        state = row["power"]
        day = int(row["day"])
        ep_dir = dest / ep
        ep_dir.mkdir()

        zero = dt.datetime(2026, 1, day + 5, 12) + dt.timedelta(
            minutes=int(row["order"]) * 30,
            seconds=int(row["device"][1:]),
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

        offset_h = -5 if row["device"] in ("D1", "D3") else 2
        local_shift = row["device"] in ("D2", "D3")
        shift_td = dt.timedelta(hours=offset_h if local_shift else 0)
        (ep_dir / "ZSATunnel_study.log").write_text(
            "".join(
                f"{zero + dt.timedelta(seconds=t) + shift_td}.000000({offset_h:+03d}00) INF {m}\n"
                for t, m in sorted(marks)
            ),
            encoding="utf-8",
        )
        if state == "resume" and row["device"] != "D4":
            con = sqlite3.connect(ep_dir / "upm_device_events.db")
            with con:
                con.execute("CREATE TABLE EVENTS (EVENT_TIME INTEGER, EVENT_NAME TEXT)")
                for t_off, ev_name in ((-180, "sys_os_suspend"), (0, "sys_os_resume")):
                    epoch_ms = int((zero + dt.timedelta(seconds=t_off)).replace(tzinfo=dt.timezone.utc).timestamp() * 1000)
                    con.execute("INSERT INTO EVENTS VALUES (?,?)", (epoch_ms, ev_name))
            con.close()

        targets[ep] = {
            "power": state,
            "condition": cond,
            "day": day,
            "device": row["device"],
            "target_label": ref_map[cond],
        }
    return targets


def run_synthetic_and_pack_comparison(out_dir: Path) -> dict[str, Any]:
    if out_dir.exists():
        raise ValueError(f"Refusing output collision at {out_dir}")
    out_dir.mkdir(parents=True)

    with tempfile.TemporaryDirectory() as tmp_raw:
        tmp = Path(tmp_raw)
        syn_dir = tmp / "synthetic_96"
        targets = _build_96_synthetic_episodes(syn_dir)
        syn_summary = compare_episodes_directory(
            syn_dir,
            out_dir / "synthetic_96",
            mapping_csv=DEFAULT_MAP_CSV,
            reference_targets=targets,
            simulated=True,
        )

        # Also evaluate the 4 public stock example packs to demonstrate honest unsupported/format boundaries
        pack_rows: list[dict[str, Any]] = []
        stock_stage = tmp / "stock_packs"
        stock_stage.mkdir()
        for ep_id, bundle_rel, _, _ in STOCK_PACK_BUNDLES:
            shutil.copytree(REPO_ROOT / bundle_rel, stock_stage / ep_id)
        stock_base_out = out_dir / "stock_packs_baseline"
        run_baseline_subprocess(stock_stage, stock_base_out)

        for ep_id, bundle_rel, prod_rel, map_rel in STOCK_PACK_BUNDLES:
            base_pred = json.loads((stock_base_out / f"{ep_id}.json").read_text(encoding="utf-8"))
            sift_pred = run_sift_predictions(
                REPO_ROOT / bundle_rel,
                _load_class_map(REPO_ROOT / map_rel),
                product_dir=(REPO_ROOT / prod_rel) if prod_rel else None,
            )
            pack_rows.append(
                {
                    "pack_episode": ep_id,
                    "bundle": bundle_rel,
                    "sift_g11_label": sift_pred["g11_label"],
                    "sift_cwp_label": sift_pred["cwp_label"],
                    "baseline_status": base_pred["status"],
                    "baseline_supported": int(base_pred["supported"]),
                    "baseline_abstained": int(base_pred["abstained"]),
                    "baseline_unsupported": int(base_pred["unsupported"]),
                    "baseline_label": base_pred["predicted_label"],
                    "baseline_reason": base_pred["reason"],
                }
            )

    _write_csv(out_dir / "stock_packs_format_coverage.csv", pack_rows)
    overall = {
        "simulated": True,
        "physical_trials": 0,
        "claim_restriction": "Constructed synthetic rehearsal and stock example bundles only. Zero operational superiority claims.",
        "synthetic_96_summary": syn_summary,
        "stock_packs_coverage": pack_rows,
    }
    _save_json(out_dir / "overall_summary.json", overall)
    return overall


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_syn = sub.add_parser("synthetic-rehearsal", help="Compare Sift vs independent baseline on 96-case rehearsal + 4 stock packs")
    p_syn.add_argument("--out", type=Path, required=True)

    p_dir = sub.add_parser("episodes-dir", help="Compare Sift vs independent baseline on a blind episodes directory")
    p_dir.add_argument("--episodes-dir", type=Path, required=True)
    p_dir.add_argument("--mapping", type=Path, default=DEFAULT_MAP_CSV)
    p_dir.add_argument("--product-dir", type=Path, default=None)
    p_dir.add_argument("--out", type=Path, required=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "synthetic-rehearsal":
        res = run_synthetic_and_pack_comparison(args.out)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if args.cmd == "episodes-dir":
        res = compare_episodes_directory(
            args.episodes_dir,
            args.out,
            mapping_csv=args.mapping,
            product_dir=args.product_dir,
            simulated=False,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
