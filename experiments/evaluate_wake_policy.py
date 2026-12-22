#!/usr/bin/env python3
"""
Opt-in post-resume wake review CLI and disjoint development-vs-challenge benchmark.

Compares three policies without relabeling or dropping difficult cases:
  1. ``stock_g11``                : Unmodified full Sift
  2. ``old_guard``                : Prototype research guard from Sift_TNSM
  3. ``conservative_wake_policy`` : Per-run awake-only persistence + recovery &
                                    upstream-cause checks + separate review-only
                                    escalation tracking

Disjoint benchmark suites:
  - ``development`` : Default Zscaler SASE catalog (286 rules) across 96 simulated
                      post-wake & awake episodes (sole +9s, sole +11s, sustained
                      +9/+25/+55s) plus overnight dark-wake + post-return profiles.
  - ``challenge``   : All 1,152 constructed encodings across the 9 behavioral
                      profiles (`healthy`, `benign`, `recovered`, `noisy_recovery`,
                      `dns`, `tunnel`, `sparse_tunnel`, `path`, `joint`) using the
                      disjoint 4-rule `LAB-001..004` pack.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import itertools
import json
import random
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import yaml  # noqa: E402
import sift  # noqa: E402
import zscaler_analyzer as za  # noqa: E402
from experiments.pack_coverage import audit_pack_with_mapping  # noqa: E402
from experiments.run_replay_comparison import _build_synthetic_control_fixture  # noqa: E402
from zscaler_analyzer import power_model as pm  # noqa: E402
from zscaler_analyzer.analysis import IssueDetector  # noqa: E402
from zscaler_analyzer.product_config import resolve_named_product  # noqa: E402
from zscaler_analyzer.utils import _setup_logging  # noqa: E402
from zscaler_analyzer.wake_review import (  # noqa: E402
    WakeReviewConfig,
    evaluate_post_resume_policy,
)

CHALLENGE_DATE = dt.datetime(2026, 1, 15, 12, 0, 0)
CHALLENGE_MAP = {"LAB-001": "path", "LAB-002": "tunnel", "LAB-003": "app", "LAB-004": "dns"}
CHALLENGE_TRUTH: Dict[str, Set[str]] = {
    "healthy": set(),
    "benign": set(),
    "recovered": set(),
    "noisy_recovery": set(),
    "dns": {"dns"},
    "tunnel": {"tunnel"},
    "sparse_tunnel": {"tunnel"},
    "path": {"path"},
    "joint": {"tunnel", "dns"},
}


def _require(ok: Any, msg: str) -> None:
    if not ok:
        raise ValueError(msg)


def _save_json_x(path: Path, obj: Any) -> None:
    with Path(path).open("x", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True, allow_nan=False)
        fh.write("\n")


def _save_csv_x(path: Path, fieldnames: Sequence[str], rows: Sequence[Dict[str, Any]]) -> None:
    with Path(path).open("x", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(fieldnames))
        w.writeheader()
        w.writerows(rows)


def _build_challenge_pack(tmp_root: Path) -> Tuple[Path, Path]:
    b_dir, p_dir = _build_synthetic_control_fixture(tmp_root, True, 11)
    rules_p = p_dir / "detections" / "lab.yaml"
    rules = yaml.safe_load(rules_p.read_text(encoding="utf-8"))
    rules.append(
        {
            **rules[1],
            "id": "LAB-004",
            "name": "dns failure",
            "description": "Synthetic DNS event",
            "detect": {"match": {"pattern": "dns failure", "threshold": 1}},
        }
    )
    rules_p.write_text(yaml.safe_dump(rules), encoding="utf-8")
    with (p_dir / "detections" / "cause_effects.yaml").open("a", encoding="utf-8") as fh:
        fh.write("- [LAB-004, LAB-003]\n")
    return p_dir, b_dir / "events.db"


def _challenge_lines(
    profile: str,
    power: str,
    after: int,
    off: int,
    basis: str,
    step: int,
) -> List[Tuple[str, str]]:
    r: List[Tuple[int, str]] = [(-180, "control start"), (140, "end capture")]
    if power == "resume":
        r.extend([(-120, "begin rest"), (0, "resume done")])
    if profile in ("path", "benign", "recovered", "noisy_recovery", "tunnel", "sparse_tunnel", "joint"):
        r.append((after, "tunnel reset"))
    if profile in ("dns", "joint"):
        r.append((after, "dns failure"))
    if profile not in ("healthy", "benign"):
        r.append((after + 20, "transaction timeout"))
    if profile in ("path", "dns", "tunnel", "joint", "noisy_recovery"):
        r.append((after + 40, "transaction timeout"))
    if profile in ("recovered", "noisy_recovery", "benign"):
        r.append((after + 45, "service restored"))

    shift = off * 3600 if basis == "local" else 0
    out = [
        (
            "client.log",
            f"{CHALLENGE_DATE + dt.timedelta(seconds=t + shift)}.000000({off:+03d}00) INF {msg}",
        )
        for t, msg in sorted(r)
    ]
    out.append(
        (
            "system.log",
            f"{CHALLENGE_DATE + dt.timedelta(seconds=off * 3600 - 130 + step)} INF "
            + ("carrier lost" if profile == "path" else "carrier stable"),
        )
    )
    return out


def _score_comparator_rows(
    episodes: Sequence[Dict[str, Any]],
    suite_name: str,
    strata: Sequence[str],
) -> List[Dict[str, Any]]:
    metrics: List[Dict[str, Any]] = []
    policies = ("stock_g11", "old_guard", "conservative_wake_policy")
    for st in strata:
        subset = [
            e for e in episodes
            if st == "all" or e["power"] == st or e["profile"] == st
        ]
        if not subset:
            continue
        for pol in policies:
            exact = 0
            extra = 0
            any_miss = 0
            false_alarm = 0
            genuine_losses_vs_g10 = 0
            rescues_vs_g11 = 0
            added_review_only = 0
            nominated_volume = 0

            for e in subset:
                truth = e["target_set"]
                g10_set = e["g10_classes"]
                g11_set = e["stock_g11_classes"]
                pred = e[f"{pol}_classes"]
                exact += int(pred == truth)
                extra += int(bool(pred - truth))
                any_miss += int(bool(truth - pred))
                false_alarm += int((not truth) and bool(pred))
                genuine_losses_vs_g10 += int(bool((g10_set & truth) - pred))
                rescues_vs_g11 += int(bool((pred & truth) - g11_set))
                nominated_volume += len(e[f"{pol}_ids"])
                if pol == "conservative_wake_policy":
                    added_review_only += e["added_review_only_count"]

            metrics.append(
                {
                    "suite": suite_name,
                    "stratum": st,
                    "policy": pol,
                    "n": len(subset),
                    "positive": sum(bool(e["target_set"]) for e in subset),
                    "negative": sum(not e["target_set"] for e in subset),
                    "exact_match": exact,
                    "extra_class_cases": extra,
                    "any_miss_cases": any_miss,
                    "false_alarm_cases": false_alarm,
                    "genuine_losses_vs_g10": genuine_losses_vs_g10,
                    "rescues_vs_g11": rescues_vs_g11,
                    "total_nominated_roots": nominated_volume,
                    "added_review_only_escalations": added_review_only,
                }
            )
    return metrics


def run_challenge_suite(cfg: Optional[WakeReviewConfig] = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Evaluate all 1,152 constructed challenge variants without dropping or relabeling any row."""
    episodes: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="sift_wake_chal_") as td:
        p_dir, ledger_p = _build_challenge_pack(Path(td))
        with za.scoped_product_context(product_dir=str(p_dir)):
            _setup_logging(silent=True, log_output=None, debug_log=None)
            grid = itertools.product(
                CHALLENGE_TRUTH,
                ["resume", "awake"],
                [-5, 2, 9, 10, 11, 15, 30, 61],
                [-2, 2],
                ["utc", "local"],
                [False, True],
                [-180, 0, 141, 172],
            )
            for profile, power, after, off, basis, has_led, step in grid:
                if step and profile != "path":
                    continue
                if power == "awake" and has_led:
                    continue
                lns = _challenge_lines(profile, power, after, off, basis, step)
                files = [str(ledger_p)] if has_led else []
                fs = IssueDetector(lns).detect()
                pwr = pm.build(lns, files)
                if pwr:
                    pm.annotate_findings(fs, pwr["timeline"])
                ev = evaluate_post_resume_policy(fs, lns, pwr, config=cfg)
                comp = ev["comparators"]

                to_cls = lambda ids: {CHALLENGE_MAP[i] for i in ids}
                episodes.append(
                    {
                        "profile": profile,
                        "power": power,
                        "onset": after,
                        "target_set": set(CHALLENGE_TRUTH[profile]),
                        "g10_classes": to_cls(comp["timing_only_g10"]["nominated_roots"]),
                        "stock_g11_ids": comp["stock_g11"]["nominated_roots"],
                        "stock_g11_classes": to_cls(comp["stock_g11"]["nominated_roots"]),
                        "old_guard_ids": comp["old_guard"]["nominated_roots"],
                        "old_guard_classes": to_cls(comp["old_guard"]["nominated_roots"]),
                        "conservative_wake_policy_ids": comp["conservative_wake_policy"]["nominated_roots"],
                        "conservative_wake_policy_classes": to_cls(
                            comp["conservative_wake_policy"]["nominated_roots"]
                        ),
                        "added_review_only_count": comp["conservative_wake_policy"]["added_review_only_count"],
                    }
                )
    _require(len(episodes) == 1152, f"Expected 1,152 challenge variants, got {len(episodes)}")
    strata = ("all", "awake", "resume", *CHALLENGE_TRUTH.keys())
    return episodes, _score_comparator_rows(episodes, "challenge", strata)


def run_development_suite(cfg: Optional[WakeReviewConfig] = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Evaluate the disjoint default-pack development profiles (96 pilot rehearsal
    cells + 16 dark-wake-plus-post-wake profiles = 112 default-pack episodes)."""
    def_audit = audit_pack_with_mapping(
        REPO_ROOT,
        pack="default",
        mapping_path=REPO_ROOT / "experiments" / "mappings" / "default_map.csv",
    )
    class_map = {r["id"]: r["mapped_class"] for r in def_audit["rules"]}
    dev_truth = {
        "sham": set(),
        "transient_resolved": set(),
        "persistent_dns": {"dns"},
        "persistent_tunnel": {"tunnel"},
        "darkwake_persisting_tunnel": {"tunnel"},
        "darkwake_recovered_tunnel": set(),
    }

    episodes: List[Dict[str, Any]] = []
    _setup_logging(silent=True, log_output=None, debug_log=None)
    rng = random.Random(210126)

    with tempfile.TemporaryDirectory(prefix="sift_wake_dev_") as td:
        tmp = Path(td)
        # 1. 96 pilot-schedule episodes (4 devices x 3 days x 8 cells)
        for dev_idx, day in itertools.product(range(1, 5), range(1, 4)):
            block = list(
                itertools.product(
                    ["awake", "resume"],
                    ["sham", "transient_resolved", "persistent_dns", "persistent_tunnel"],
                )
            )
            rng.shuffle(block)
            for order, (power, cond) in enumerate(block, 1):
                zero = dt.datetime(2026, 1, day + 5, 12) + dt.timedelta(minutes=order * 30, seconds=dev_idx)
                marks: List[Tuple[int, str]] = [(-240, "session initialized"), (120, "end of diagnostic interval")]
                if power == "resume":
                    marks.extend([(-180, "sleep notification recvd"), (0, "wake notification recvd")])
                if cond == "transient_resolved":
                    marks.extend([(-40, "tunnel disconnect"), (-25, "connection restored")])
                if cond.startswith("persistent"):
                    onsets = {1: [9], 2: [11], 3: [9, 25, 55]}[day]
                    msg = (
                        "DNS resolution failed for study name"
                        if cond == "persistent_dns"
                        else "tunnel disconnect"
                    )
                    for t_s in onsets:
                        marks.append((t_s, msg))
                if cond == "sham" and day == 3:
                    marks.append((4, "tunnel disconnect"))

                offset = -5 if dev_idx in (1, 3) else 2
                local = dev_idx in (2, 3)
                shift = dt.timedelta(hours=offset if local else 0)
                lns = [
                    (
                        "ZSATunnel_study.log",
                        f"{zero + dt.timedelta(seconds=t_s) + shift}.000000({offset:+03d}00) INF {m}",
                    )
                    for t_s, m in sorted(marks)
                ]
                files: List[str] = []
                if power == "resume" and dev_idx != 4:
                    db_p = tmp / f"led_{dev_idx}_{day}_{order}.db"
                    con = sqlite3.connect(db_p)
                    try:
                        with con:
                            con.execute("CREATE TABLE EVENTS (EVENT_TIME INTEGER, EVENT_NAME TEXT)")
                            for t_s, k in [(-180, "sys_os_suspend"), (0, "sys_os_resume")]:
                                ms = int((zero + dt.timedelta(seconds=t_s)).replace(tzinfo=dt.timezone.utc).timestamp() * 1000)
                                con.execute("INSERT INTO EVENTS VALUES (?, ?)", (ms, k))
                    finally:
                        con.close()
                    files.append(str(db_p))

                fs = IssueDetector(lns).detect()
                pwr = pm.build(lns, files)
                if pwr:
                    pm.annotate_findings(fs, pwr["timeline"])
                ev = evaluate_post_resume_policy(fs, lns, pwr, config=cfg)
                comp = ev["comparators"]
                to_cls = lambda ids: {class_map[i] for i in ids}
                episodes.append(
                    {
                        "profile": cond,
                        "power": power,
                        "target_set": set(dev_truth[cond]),
                        "g10_classes": to_cls(comp["timing_only_g10"]["nominated_roots"]),
                        "stock_g11_ids": comp["stock_g11"]["nominated_roots"],
                        "stock_g11_classes": to_cls(comp["stock_g11"]["nominated_roots"]),
                        "old_guard_ids": comp["old_guard"]["nominated_roots"],
                        "old_guard_classes": to_cls(comp["old_guard"]["nominated_roots"]),
                        "conservative_wake_policy_ids": comp["conservative_wake_policy"]["nominated_roots"],
                        "conservative_wake_policy_classes": to_cls(
                            comp["conservative_wake_policy"]["nominated_roots"]
                        ),
                        "added_review_only_count": comp["conservative_wake_policy"]["added_review_only_count"],
                    }
                )

        # 2. 16 overnight dark-wake (18 asleep hits + 2 awake hits = 18/20 >= 0.90) development episodes:
        #    8 persisting post-return vs 8 explicitly recovered post-return
        for idx, (prof, is_rec) in enumerate(
            [("darkwake_persisting_tunnel", False)] * 8 + [("darkwake_recovered_tunnel", True)] * 8
        ):
            zero = dt.datetime(2026, 2, 1, 12) + dt.timedelta(hours=idx)
            marks = [(-3600, "sleep notification recvd")]
            for h_i in range(18):
                marks.append((-3000 + h_i * 60, "tunnel disconnect"))
            marks.extend([(0, "wake notification recvd"), (15, "ordinary client telemetry ok"), (25, "tunnel disconnect"), (55, "tunnel disconnect"), (70, "ordinary client telemetry ok")])
            if is_rec:
                marks.append((65, "connection restored"))
            lns = [
                ("ZSATunnel_study.log", f"{zero + dt.timedelta(seconds=t_s)}.000000(+0000) INF {m}")
                for t_s, m in sorted(marks)
            ]
            fs = IssueDetector(lns).detect()
            pwr = pm.build(lns, [])
            if pwr:
                pm.annotate_findings(fs, pwr["timeline"])
            ev = evaluate_post_resume_policy(fs, lns, pwr, config=cfg)
            comp = ev["comparators"]
            to_cls = lambda ids: {class_map[i] for i in ids}
            episodes.append(
                {
                    "profile": prof,
                    "power": "resume",
                    "target_set": set(dev_truth[prof]),
                    "g10_classes": to_cls(comp["timing_only_g10"]["nominated_roots"]),
                    "stock_g11_ids": comp["stock_g11"]["nominated_roots"],
                    "stock_g11_classes": to_cls(comp["stock_g11"]["nominated_roots"]),
                    "old_guard_ids": comp["old_guard"]["nominated_roots"],
                    "old_guard_classes": to_cls(comp["old_guard"]["nominated_roots"]),
                    "conservative_wake_policy_ids": comp["conservative_wake_policy"]["nominated_roots"],
                    "conservative_wake_policy_classes": to_cls(
                        comp["conservative_wake_policy"]["nominated_roots"]
                    ),
                    "added_review_only_count": comp["conservative_wake_policy"]["added_review_only_count"],
                }
            )

    strata = ("all", "awake", "resume", *dev_truth.keys())
    return episodes, _score_comparator_rows(episodes, "development", strata)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_b = sub.add_parser("bundle", help="Run opt-in post-resume wake review on a single bundle")
    p_b.add_argument("--bundle", type=Path, required=True)
    p_b.add_argument("--product", default=None)
    p_b.add_argument("--product-dir", type=Path, default=None)
    p_b.add_argument("--wake-settle-s", type=float, default=10.0)
    p_b.add_argument("--sleep-share", type=float, default=0.9)
    p_b.add_argument("--out", type=Path, required=True)

    p_cmp = sub.add_parser(
        "compare-suites",
        help="Compare stock g11, old guard, and conservative wake policy on disjoint development and challenge suites",
    )
    p_cmp.add_argument("--out", type=Path, required=True)

    args = ap.parse_args(argv)
    try:
        if args.cmd == "bundle":
            out_p = Path(args.out).resolve()
            _require(not out_p.exists(), f"Output path already exists: {out_p.name}")
            _require(not out_p.is_relative_to(REPO_ROOT), "Output path must reside outside repository")
            resolved_prod = None
            if args.product_dir is not None:
                resolved_prod = str(Path(args.product_dir).resolve())
            elif args.product and args.product.lower() not in ("default", "zscaler"):
                resolved_prod = resolve_named_product(args.product)
                _require(bool(resolved_prod), f"Unknown product pack {args.product!r}")

            cfg = WakeReviewConfig(
                wake_settle_s=args.wake_settle_s,
                sleep_share=args.sleep_share,
            )
            res = sift.analyze_bundle(
                str(Path(args.bundle).resolve()),
                product_dir=resolved_prod,
                wake_review=cfg,
            )
            out_p.parent.mkdir(parents=True, exist_ok=True)
            _save_json_x(out_p, res["wake_review"])
            c = res["wake_review"]["comparators"]
            print(
                f"Wake review: stock_g11={c['stock_g11']['nominated_roots']} "
                f"old_guard={c['old_guard']['nominated_roots']} "
                f"conservative={c['conservative_wake_policy']['nominated_roots']} "
                f"review_only={c['conservative_wake_policy']['review_only_escalations']}"
            )
            return 0

        if args.cmd == "compare-suites":
            out_res = Path(args.out).resolve()
            _require(not out_res.exists(), f"Output directory already exists: {out_res.name}")
            _require(not out_res.is_relative_to(REPO_ROOT), "Output directory must reside outside repository")
            _, dev_metrics = run_development_suite()
            _, chal_metrics = run_challenge_suite()
            all_rows = dev_metrics + chal_metrics
            out_res.mkdir(parents=True, exist_ok=False)
            _save_csv_x(out_res / "wake_comparison_metrics.csv", list(all_rows[0].keys()), all_rows)
            _save_json_x(
                out_res / "wake_comparison_summary.json",
                {
                    "development_all": [r for r in dev_metrics if r["stratum"] == "all"],
                    "challenge_all": [r for r in chal_metrics if r["stratum"] == "all"],
                },
            )
            for row in [r for r in all_rows if r["stratum"] == "all"]:
                print(
                    f"[{row['suite']}] {row['policy']:<25} n={row['n']:<4} "
                    f"exact={row['exact_match']:<4} extra={row['extra_class_cases']:<3} "
                    f"false_alarms={row['false_alarm_cases']:<3} "
                    f"losses_vs_g10={row['genuine_losses_vs_g10']:<3} "
                    f"rescues_vs_g11={row['rescues_vs_g11']:<3} "
                    f"review_only={row['added_review_only_escalations']}"
                )
            return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
