"""
Product scaffolding (``sift init-product``) and step-by-step single-rule
debugging (``sift test-rule``) for Sift rule authors.
"""
from __future__ import annotations

import datetime as dt
import gzip
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from .analysis import _build_anchor_filter, _bucket_events_by_basename, _filter_by_anchor, _scoped_events
from .detection_dsl.engine import evaluate_detection, lines_to_events
from .detection_dsl.schema import lint_yaml_file
from .product_config import skip_substrings as _get_skip_substrings
from .regex_guard import check_redos_risk


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_")
    return slug or "custom_product"


def init_product(name: str, output_dir: str = ".") -> Dict[str, str]:
    """Scaffold a starter product folder with ``product.yaml``, detections,
    cause-effect graph, and a matching sample log bundle.

    Returns a dict of created paths.
    """
    slug = _slugify(name)
    prefix = re.sub(r"[^A-Z0-9]", "", slug.upper())[:4] or "APP"
    base = Path(output_dir).resolve() / f"{slug}_product"
    det_dir = base / "detections"
    sample_dir = base / "sample_bundle"
    det_dir.mkdir(parents=True, exist_ok=True)
    sample_dir.mkdir(parents=True, exist_ok=True)

    q_name = json.dumps(name)
    q_title = json.dumps(f"{name} Diagnostic Report")
    product_yaml = f"""# Sift product configuration for {name}
analyzer_name: "Sift"
product_name: {q_name}
product_full_name: {q_name}
report_title: {q_title}
app_id: "sift_{slug}"
cef_vendor: {q_name}
cef_product: "{slug}"

log_file_patterns:
  - "{slug}*.log"
  - "*.log"

# Optional custom timestamp formats (checked before Sift's built-in formats)
timestamp_formats:
  - regex: '^(\\d{{4}}-\\d{{2}}-\\d{{2}} \\d{{2}}:\\d{{2}}:\\d{{2}})'
    strptime: '%Y-%m-%d %H:%M:%S'

# Lines containing any of these substrings are ignored before detection
skip_substrings:
  - "CONFIG_DUMP:"
"""
    rules_yaml = f"""- id: {prefix}-001
  name: {json.dumps(f"{name} Upstream Connection Timeout Burst")}
  severity: HIGH
  category: Connectivity
  description: {json.dumps(f"Repeated upstream timeout errors detected in {name} logs.")}
  log_sources:
    - '{slug}.*\\.log'
  detect:
    burst:
      match:
        any_of:
          - 'ERR upstream timeout'
        sources:
          - '{slug}.*\\.log'
      threshold: 3
      window: 5m
  enrich:
    stats:
      - count_total
      - first_seen
      - last_seen
  fixes:
    - Verify upstream endpoint reachability and timeout settings.

- id: {prefix}-002
  name: {json.dumps(f"{name} Request Queue Backpressure")}
  severity: MEDIUM
  category: System
  description: Downstream request queue dropped items while upstream was degraded.
  log_sources:
    - '{slug}.*\\.log'
  detect:
    match:
      any_of:
        - 'WAR queue backpressure drop'
      sources:
        - '{slug}.*\\.log'
  fixes:
    - Resolve upstream timeout errors ({prefix}-001) so the queue can drain.
"""
    ce_yaml = f"""- [{prefix}-001, {prefix}-002]
"""
    now = dt.datetime.now().replace(microsecond=0)
    sample_lines = [
        f"{now - dt.timedelta(minutes=4):%Y-%m-%d %H:%M:%S} INF {name} started",
        f"{now - dt.timedelta(minutes=3):%Y-%m-%d %H:%M:%S} INF CONFIG_DUMP: WAR queue backpressure drop (ignored)",
        f"{now - dt.timedelta(minutes=2, seconds=30):%Y-%m-%d %H:%M:%S} ERR upstream timeout host=api.example.invalid",
        f"{now - dt.timedelta(minutes=2):%Y-%m-%d %H:%M:%S} ERR upstream timeout host=api.example.invalid",
        f"{now - dt.timedelta(minutes=1, seconds=30):%Y-%m-%d %H:%M:%S} ERR upstream timeout host=api.example.invalid",
        f"{now - dt.timedelta(minutes=1):%Y-%m-%d %H:%M:%S} WAR queue backpressure drop count=12",
    ]

    p_yaml_path = base / "product.yaml"
    r_yaml_path = det_dir / "rules.yaml"
    ce_yaml_path = det_dir / "cause_effects.yaml"
    log_path = sample_dir / f"{slug}.log"

    p_yaml_path.write_text(product_yaml, encoding="utf-8")
    r_yaml_path.write_text(rules_yaml, encoding="utf-8")
    ce_yaml_path.write_text(ce_yaml, encoding="utf-8")
    log_path.write_text("\n".join(sample_lines) + "\n", encoding="utf-8")

    return {
        "product_dir": str(base),
        "product_yaml": str(p_yaml_path),
        "rules_yaml": str(r_yaml_path),
        "cause_effects_yaml": str(ce_yaml_path),
        "sample_bundle": str(sample_dir),
        "sample_log": str(log_path),
    }


def _collect_regexes(obj: Any, out: List[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("pattern", "from") and isinstance(v, str):
                out.append(v)
            elif k in ("any_of", "all_of", "not_any_of") and isinstance(v, list):
                for x in v:
                    if isinstance(x, str):
                        out.append(x)
                    else:
                        _collect_regexes(x, out)
            else:
                _collect_regexes(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_regexes(item, out)


def test_rule(
    rule_yaml_path: str,
    log_path: str,
    *,
    rule_id: Optional[str] = None,
    skip_substrings: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Trace one or more DSL rules in ``rule_yaml_path`` against ``log_path``
    (a single log file or a directory of log files).

    Returns a structured trace dictionary suitable for CLI printing or GUI display.
    """
    yaml_issues = lint_yaml_file(rule_yaml_path)
    with open(rule_yaml_path, "r", encoding="utf-8") as fh:
        raw_rules = yaml.safe_load(fh)
    if isinstance(raw_rules, dict):
        rules = [raw_rules]
    elif isinstance(raw_rules, list):
        rules = [r for r in raw_rules if isinstance(r, dict)]
    else:
        rules = []

    if rule_id:
        rules = [r for r in rules if str(r.get("id", "")).lower() == rule_id.lower()]

    # Collect raw lines from file or directory (including .gz / .log.zip)
    from .collectors import LogCollector
    from .decoders import _decompress_log_zip

    def _read_sample_file(fp: Path) -> List[tuple]:
        out_lines: List[str] = []
        low = fp.name.lower()
        if low.endswith(".log.zip") or low.endswith(".zip"):
            out_lines = _decompress_log_zip(str(fp), include_debug=True)
        elif low.endswith(".gz"):
            with gzip.open(fp, "rt", encoding="utf-8", errors="replace") as gfh:
                out_lines = [ln for ln in gfh.read().splitlines() if ln.strip()]
        else:
            out_lines = [ln for ln in fp.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        merged = LogCollector._join_wrapped_lines(out_lines) if low.endswith((".log", ".txt", ".gz", ".zip")) else out_lines
        return [(str(fp), ln) for ln in merged if ln.strip()]

    p = Path(log_path)
    raw_lines: List[tuple] = []
    if p.is_file():
        raw_lines.extend(_read_sample_file(p))
    elif p.is_dir():
        for child in sorted(p.rglob("*")):
            if child.is_file() and (
                child.suffix.lower() in (".log", ".txt", ".csv", ".har", ".ips", ".gz")
                or child.name.lower().endswith(".log.zip")
            ):
                raw_lines.extend(_read_sample_file(child))
    else:
        raise FileNotFoundError(f"Log path not found: {log_path}")

    # Auto-discover sibling ../product.yaml when testing a rule inside a product pack
    # without an explicit global SIFT_PRODUCT_YAML override.
    sibling_product_cfg: Dict[str, Any] = {}
    if not os.environ.get("SIFT_PRODUCT_YAML"):
        cand_prod = Path(rule_yaml_path).resolve().parent.parent / "product.yaml"
        if cand_prod.is_file():
            try:
                loaded_cfg = yaml.safe_load(cand_prod.read_text(encoding="utf-8"))
                if isinstance(loaded_cfg, dict):
                    sibling_product_cfg = loaded_cfg
            except Exception:
                pass

    if skip_substrings is not None:
        skips = list(skip_substrings)
    elif "skip_substrings" in sibling_product_cfg and isinstance(sibling_product_cfg["skip_substrings"], list):
        skips = [str(x) for x in sibling_product_cfg["skip_substrings"]]
    else:
        skips = list(_get_skip_substrings())
    filtered_events = lines_to_events(raw_lines, skip_subs=skips)
    unfiltered_events = lines_to_events(raw_lines, skip_subs=())
    filtered_buckets = _bucket_events_by_basename(filtered_events)
    unfiltered_buckets = _bucket_events_by_basename(unfiltered_events)

    results: List[Dict[str, Any]] = []
    for rule in rules:
        rid = str(rule.get("id", "UNKNOWN"))
        detect_spec = rule.get("detect") or {}
        ignore_skips = bool(rule.get("ignore_skip_substrings"))
        buckets = unfiltered_buckets if ignore_skips else filtered_buckets
        total_after_skip = len(unfiltered_events if ignore_skips else filtered_events)
        dropped_by_skip = len(unfiltered_events) - total_after_skip

        scoped = _scoped_events(detect_spec, buckets)
        anchor_re = _build_anchor_filter(detect_spec)
        anchored = _filter_by_anchor(scoped, anchor_re)

        redos_warnings: List[str] = []
        pats: List[str] = []
        _collect_regexes(detect_spec, pats)
        for pat in pats:
            risk = check_redos_risk(pat)
            if risk:
                redos_warnings.append(f"{pat!r}: {risk}")

        rec_events = None
        if "recovery" in rule:
            rec_spec = (rule.get("recovery") or {}).get("resolved_by") or {}
            rec_events = _scoped_events(rec_spec, buckets) if rec_spec else scoped
        res = evaluate_detection(rule, anchored, recovery_events=rec_events)
        rule_schema_issues = [
            f"[{i.code}] ({i.severity}) {i.field_path}: {i.message}"
            for i in yaml_issues
            if not i.detection_id or i.detection_id == rid
        ]
        results.append({
            "id": rid,
            "name": rule.get("name", ""),
            "severity": rule.get("severity", ""),
            "schema_issues": rule_schema_issues,
            "redos_warnings": redos_warnings,
            "input_lines": len(raw_lines),
            "dropped_by_skip_substrings": dropped_by_skip,
            "scoped_events": len(scoped),
            "anchor_prefilter": anchor_re.pattern if anchor_re is not None else None,
            "after_anchor_events": len(anchored),
            "fired": res.fired,
            "hit_count": len(res.matched_lines),
            "sample_matches": [
                f"{os.path.basename(src)}: {ln[:200]}"
                for src, ln in res.matched_lines[:5]
            ],
            "enrich_data": res.enrich_data,
        })

    return {
        "rule_file": str(rule_yaml_path),
        "log_path": str(log_path),
        "input_lines": len(raw_lines),
        "rules": results,
    }


def format_rule_test_report(trace: Dict[str, Any]) -> str:
    """Render a ``test_rule()`` trace dict into readable console/GUI text."""
    lines = [
        f"Rule file : {trace['rule_file']}",
        f"Log input : {trace['log_path']} ({trace['input_lines']:,} lines)",
        "=" * 64,
    ]
    if not trace["rules"]:
        lines.append("No matching rules found in YAML file.")
        return "\n".join(lines)
    for r in trace["rules"]:
        status = "FIRED" if r["fired"] else "SILENT"
        lines.append(f"[{status}] {r['id']} ({r['severity']}) — {r['name']}")
        lines.append(
            f"  Pipeline : {r['input_lines']} lines"
            f" -> -{r['dropped_by_skip_substrings']} skip_substrings"
            f" -> {r['scoped_events']} source-matched"
            f" -> {r['after_anchor_events']} anchor-matched"
            f" -> {r['hit_count']} hit(s)"
        )
        if r["anchor_prefilter"]:
            lines.append(f"  Anchor   : {r['anchor_prefilter'][:100]}")
        if r["schema_issues"]:
            for iss in r["schema_issues"]:
                lines.append(f"  Schema ! : {iss}")
        if r["redos_warnings"]:
            for w in r["redos_warnings"]:
                lines.append(f"  ReDoS  ! : {w}")
        if r["sample_matches"]:
            lines.append("  Matches  :")
            for sm in r["sample_matches"]:
                lines.append(f"    - {sm}")
        if r["enrich_data"]:
            lines.append(f"  Enrich   : {r['enrich_data']}")
        lines.append("")
    return "\n".join(lines)
