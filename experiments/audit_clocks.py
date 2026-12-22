#!/usr/bin/env python3
"""
Opt-in clock ambiguity, fragile causal-edge, and independent marker audit CLI.

Subcommands:
  - ``bundle``      : Run ``sift.analyze_bundle(..., clock_audit=True)`` on a bundle
                      and emit portable source provenance, deduplicated anchor votes,
                      edge classifications, and first decision-changing edge.
  - ``clock-probe`` : Replay the 11-encoding constructed clock probe with opt-in
                      clock auditing enabled, demonstrating both changed root
                      candidates (+2h UTC without ledger) and wrong 2h lead
                      intervals with unchanged root candidates (-2h UTC without ledger).
  - ``markers``     : Offline evaluation of held-out independent reference markers
                      (never exposed to prediction inputs), distinguishing ``utc``,
                      ``local``, ``ambiguous``, ``inconsistent``, and ``insufficient``.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import sift  # noqa: E402
from experiments.run_replay_comparison import _materialize_constructed_controls  # noqa: E402
from zscaler_analyzer.clock_audit import (  # noqa: E402
    MARKER_HEADER,
    evaluate_independent_markers,
)
from zscaler_analyzer.product_config import resolve_named_product  # noqa: E402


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


def audit_single_bundle(
    bundle_dir: Path,
    *,
    product: Optional[str] = None,
    product_dir: Optional[Path] = None,
    tolerance_seconds: float = 30.0,
    bounds_json: Optional[Path] = None,
) -> Dict[str, Any]:
    _require(not (product and product_dir), "Use at most one of --product or --product-dir")
    resolved_prod: Optional[str] = None
    if product_dir is not None:
        resolved_prod = str(Path(product_dir).resolve())
    elif product and product.lower() not in ("default", "zscaler"):
        resolved_prod = resolve_named_product(product)
        _require(bool(resolved_prod), f"Unknown product pack {product!r}")

    bounds = None
    if bounds_json is not None:
        raw_b = json.loads(Path(bounds_json).read_text(encoding="utf-8"))
        bounds = {str(k): (float(v[0]), float(v[1])) for k, v in raw_b.items()}

    res = sift.analyze_bundle(
        str(Path(bundle_dir).resolve()),
        product_dir=resolved_prod,
        clock_audit=True,
        source_uncertainty_bounds=bounds,
        tolerance_seconds=tolerance_seconds,
    )
    # Return portable clock_audit + stock vs opt-in summary (no host local paths)
    return {
        "version": res["meta"]["version"],
        "stock_roots": sorted(f["id"] for f in res["findings"] if f["is_root_cause"]),
        "clock_audit": res["clock_audit"],
    }


def run_clock_probe_audit(out_dir: Path) -> Dict[str, Any]:
    out_res = Path(out_dir).resolve()
    _require(not out_res.exists(), f"Output directory already exists: {out_res.name}")
    _require(
        not out_res.is_relative_to(REPO_ROOT),
        "Output directory must reside outside repository",
    )

    rows: List[Dict[str, Any]] = []
    details: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="sift_clock_probe_audit_") as td:
        specs = [
            s for s in _materialize_constructed_controls(Path(td))
            if s["episode"].startswith("clock_")
        ]
        _require(len(specs) == 11, f"Expected 11 clock probe encodings, got {len(specs)}")
        for spec in specs:
            ep = spec["episode"]
            res = sift.analyze_bundle(
                str(spec["bundle_dir"]),
                product_dir=str(spec["cand_product_dir"]),
                clock_audit=True,
            )
            ca = res["clock_audit"]
            ga = ca["ambiguity_graph"]
            va = ca["ledger_vote_audit"]
            edge = next(e for e in ga["edges"] if e["cause"] == "LAB-001" and e["effect"] == "LAB-002")
            first_chg = ga["first_decision_changing_edge"]
            details[ep] = ca
            rows.append(
                {
                    "episode": ep,
                    "offset_minutes": va["device_offset_minutes"],
                    "stock_clock": va["stock_clock_decision"],
                    "audited_clock": va["deduplicated_clock_decision"],
                    "reason": va["reason"],
                    "stock_lead_s": edge["stock_lead_time_s"],
                    "utc_hypothesis_lead_s": edge["leads_by_hypothesis_s"].get("utc", ""),
                    "local_hypothesis_lead_s": edge["leads_by_hypothesis_s"].get("local", ""),
                    "hypothesis_spread_s": "" if edge["hypothesis_lead_spread_s"] is None else edge["hypothesis_lead_spread_s"],
                    "edge_classification": edge["classification"],
                    "fragile_near_tolerance": int(edge["fragile_near_tolerance"]),
                    "stock_roots": "|".join(ga["stock_output"]["roots"]) or "NONE",
                    "opt_in_definite_roots": "|".join(ga["opt_in_output"]["definitely_retained_roots"]) or "NONE",
                    "opt_in_ambiguous": "|".join(ga["opt_in_output"]["ambiguous_findings"]) or "NONE",
                    "opt_in_review": "|".join(ga["opt_in_output"]["review"]) or "NONE",
                    "candidates_changed_vs_stock": int(ga["candidates_changed_vs_stock"]),
                    "wrong_interval_unchanged_candidates": int(ga["interval_disagreement_without_candidate_change"]),
                    "first_decision_changing_edge": (
                        f"{first_chg['cause']}->{first_chg['effect']}" if first_chg else ""
                    ),
                }
            )

    out_res.mkdir(parents=True, exist_ok=False)
    _save_csv_x(out_res / "clock_probe_audit.csv", list(rows[0].keys()), rows)
    _save_json_x(out_res / "clock_probe_audit.json", {"episodes": details, "summary_rows": rows})
    return {"rows": rows}


def run_marker_audit(markers_csv: Path, out_dir: Path) -> Dict[str, Any]:
    out_res = Path(out_dir).resolve()
    _require(not out_res.exists(), f"Output directory already exists: {out_res.name}")
    _require(not out_res.is_relative_to(REPO_ROOT), "Output directory must reside outside repository")
    mp = Path(markers_csv).resolve()
    with mp.open(encoding="utf-8-sig", newline="") as fh:
        raw_rows = list(csv.DictReader(fh))
    _require(bool(raw_rows), "Empty markers CSV")
    choices, residuals = evaluate_independent_markers(raw_rows)
    out_res.mkdir(parents=True, exist_ok=False)
    _save_csv_x(out_res / "choices.csv", list(choices[0].keys()), choices)
    _save_csv_x(out_res / "residuals.csv", list(residuals[0].keys()), residuals)
    return {"choices": choices, "residuals": residuals}


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_b = sub.add_parser("bundle", help="Run opt-in clock and edge audit on one bundle")
    p_b.add_argument("--bundle", type=Path, required=True)
    p_b.add_argument("--product", default=None)
    p_b.add_argument("--product-dir", type=Path, default=None)
    p_b.add_argument("--tolerance-seconds", type=float, default=30.0)
    p_b.add_argument("--bounds-json", type=Path, default=None)
    p_b.add_argument("--out", type=Path, required=True)

    p_cp = sub.add_parser("clock-probe", help="Audit the 11-variant clock probe")
    p_cp.add_argument("--out", type=Path, required=True)

    p_mk = sub.add_parser("markers", help="Evaluate held-out independent reference markers")
    p_mk.add_argument("--markers", type=Path, required=True)
    p_mk.add_argument("--out", type=Path, required=True)

    args = ap.parse_args(argv)
    try:
        if args.cmd == "bundle":
            out_p = Path(args.out).resolve()
            _require(not out_p.exists(), f"Output file already exists: {out_p.name}")
            _require(not out_p.is_relative_to(REPO_ROOT), "Output path must reside outside repository")
            payload = audit_single_bundle(
                args.bundle,
                product=args.product,
                product_dir=args.product_dir,
                tolerance_seconds=args.tolerance_seconds,
                bounds_json=args.bounds_json,
            )
            out_p.parent.mkdir(parents=True, exist_ok=True)
            _save_json_x(out_p, payload)
            exp = payload["clock_audit"]["explanation"]
            print(
                f"Clock audit: stock={exp['stock_clock']} audited={exp['audited_clock']} "
                f"reason={exp['reason']} edges={exp['edge_counts']}"
            )
            return 0
        if args.cmd == "clock-probe":
            res = run_clock_probe_audit(args.out)
            changed = sum(r["candidates_changed_vs_stock"] for r in res["rows"])
            wrong_iv = sum(r["wrong_interval_unchanged_candidates"] for r in res["rows"])
            print(
                f"Audited {len(res['rows'])} clock-probe encodings: "
                f"{changed} changed-candidate ambiguity case(s), "
                f"{wrong_iv} wrong-interval-with-unchanged-candidates case(s)."
            )
            return 0
        if args.cmd == "markers":
            res = run_marker_audit(args.markers, args.out)
            print(f"Evaluated {len(res['residuals'])} marker(s) across {len(res['choices'])} (episode,source,boot) group(s).")
            return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
