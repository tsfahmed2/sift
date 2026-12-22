#!/usr/bin/env python3
"""
Product-pack rule reachability audit, mapping validation, and failure-mechanism
attribution for Sift.

Prevents catalog and telemetry-coverage limitations from being misreported as
clock-calibration or sleep-isolation failures:

  1. Classifies every rule in a product pack using Sift's exact runtime
     ``RootCauseCorrelator`` partition logic:
       - ``cause``           : appears as a cause in ``CAUSE_EFFECT_PAIRS`` (root-eligible)
       - ``effect_only``     : appears only as an effect (never root; secondary or unexplained)
       - ``unexplained``     : unpaired ``HIGH``/``CRITICAL`` rule (never root; unexplained)
       - ``other_candidate`` : unpaired ``MEDIUM``/``LOW``/``INFO`` rule (root-eligible)
  2. Extracts sound ``required_sources`` regexes from each rule's ``detect:`` AST,
     outgoing/incoming dependency counts, unpaired standalone rule dispositions,
     and per-class root reachability under a reviewed rule-to-class mapping.
  3. Validates mappings and frozen locks against duplicate entries, unknown rules,
     missing rules, or changed catalog metadata/digests.
  4. Attributes episode non-nominations across five distinct mechanisms:
       - ``unsupported_by_catalog``
       - ``missing_source_evidence``
       - ``no_detector_hit``
       - ``changed_edge_order`` / ``explained_as_secondary``
       - ``suppressed_by_sleep_isolation`` (counted as a filtering-induced miss
         ONLY when the target class actually existed in comparison arm ``g10``)
  5. Preserves every scheduled episode in accounting and reports both the
     all-eligible outcome and the supported-class outcome with explicit denominators.
"""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import os
import re
import sys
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

REFERENCE_PIN = "d182de939a98f34fe598631908b4c30e258b384c"
ALLOWED_CLASSES: Tuple[str, ...] = (
    "dns",
    "tunnel",
    "path",
    "auth",
    "app",
    "symptom",
    "other",
)
PRIMARY_STUDY_CLASSES: Tuple[str, ...] = ("dns", "tunnel", "path", "auth", "app")
PACK_SPECS: Dict[str, Optional[str]] = {
    "default": None,
    "globalprotect": "examples/palo_alto_gp_product",
    "linux": "examples/linux_systemd_product",
    "iot": "examples/iot_gateway_product",
}
PACK_ALIASES: Dict[str, str] = {
    "default": "default",
    "zscaler": "default",
    "globalprotect": "globalprotect",
    "palo_alto_gp": "globalprotect",
    "linux": "linux",
    "linux_systemd": "linux",
    "iot": "iot",
    "iot_gateway": "iot",
}


class CoverageAuditError(ValueError):
    """Raised on invalid mappings, catalog drift, or unsafe output paths."""


def _require(condition: Any, message: str) -> None:
    if not condition:
        raise CoverageAuditError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    with Path(path).open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def sha256_json(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return sha256_bytes(raw)


def normalize_pack_key(pack: str) -> str:
    key = pack.strip().lower()
    _require(
        key in PACK_ALIASES,
        f"Unknown pack {pack!r} (expected one of {sorted(PACK_ALIASES)})",
    )
    return PACK_ALIASES[key]


def resolve_pack_product_dir(checkout_root: Path, pack: str) -> Optional[Path]:
    canon = normalize_pack_key(pack)
    rel = PACK_SPECS[canon]
    return (Path(checkout_root).resolve() / rel).resolve() if rel else None


# ─────────────────────────────────────────────────────────────────────────────
#  Catalog Inspection & Runtime Role Classification
# ─────────────────────────────────────────────────────────────────────────────

def classify_runtime_role(
    rule_id: str,
    severity: str,
    cause_ids: Set[str],
    effect_ids: Set[str],
) -> str:
    """Match ``RootCauseCorrelator.correlate()``'s exact non-secondary partition."""
    if rule_id in cause_ids:
        return "cause"
    if rule_id in effect_ids:
        return "effect_only"
    if str(severity).upper() in ("HIGH", "CRITICAL"):
        return "unexplained"
    return "other_candidate"


def is_root_eligible_role(role: str) -> bool:
    return role in ("cause", "other_candidate")


def inspect_pack_catalog(
    checkout_root: Path,
    *,
    pack: Optional[str] = None,
    product_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Inspect a product pack inside ``checkout_root`` using Sift's runtime loaders."""
    _require(
        not (pack and product_dir),
        "Specify either pack name or product_dir, not both",
    )
    repo = Path(checkout_root).resolve()
    if product_dir is not None:
        resolved_prod = Path(product_dir).resolve()
        pack_label = resolved_prod.name
    else:
        canon = normalize_pack_key(pack or "default")
        resolved_prod = resolve_pack_product_dir(repo, canon)
        pack_label = canon

    import zscaler_analyzer as za
    from zscaler_analyzer.analysis import RootCauseCorrelator, _extract_detect_sources
    from zscaler_analyzer.product_config import log_file_patterns, power_state_config

    p_str = str(resolved_prod) if resolved_prod is not None else None
    with za.scoped_product_context(product_dir=p_str):
        pairs = list(RootCauseCorrelator([]).CAUSE_EFFECT_PAIRS)
        unique_pairs = sorted(set(pairs))
        cause_ids = {a for a, _ in unique_pairs}
        effect_ids = {b for _, b in unique_pairs}
        ps_cfg = power_state_config()
        has_power = bool(ps_cfg)
        ledger_file = ((ps_cfg or {}).get("ledger") or {}).get("file") if ps_cfg else None
        client_logs_re = (ps_cfg or {}).get("client_logs") if ps_cfg else None
        pack_globs = list(log_file_patterns() or [])

        outgoing_map: Dict[str, List[str]] = collections.defaultdict(list)
        incoming_map: Dict[str, List[str]] = collections.defaultdict(list)
        for a, b in unique_pairs:
            outgoing_map[a].append(b)
            incoming_map[b].append(a)

        rules_list: List[Dict[str, Any]] = []
        seen_rule_ids: Set[str] = set()
        for issue in za.ISSUE_DEFINITIONS:
            rid = str(issue["id"])
            _require(rid not in seen_rule_ids, f"Duplicate detection ID in catalog: {rid}")
            seen_rule_ids.add(rid)
            sev = str(issue["severity"]).upper()
            cat = str(issue.get("category") or "")
            role = classify_runtime_role(rid, sev, cause_ids, effect_ids)
            can_root = is_root_eligible_role(role)
            out_targets = sorted(outgoing_map.get(rid, []))
            in_causes = sorted(incoming_map.get(rid, []))

            det_sources = _extract_detect_sources(issue.get("detect") or {})
            # Preserve unique order of extracted DSL source regexes; None means unscoped (*)
            scoped_sources = list(dict.fromkeys(det_sources)) if det_sources else []
            declared_log_sources = list(dict.fromkeys(str(s) for s in (issue.get("log_sources") or [])))

            rules_list.append(
                {
                    "id": rid,
                    "name": str(issue["name"]),
                    "severity": sev,
                    "category": cat,
                    "role": role,
                    "can_be_root": can_root,
                    "outgoing": len(out_targets),
                    "outgoing_targets": out_targets,
                    "incoming": len(in_causes),
                    "incoming_causes": in_causes,
                    "unscoped_sources": det_sources is None,
                    "required_sources": scoped_sources,
                    "declared_log_sources": declared_log_sources,
                }
            )

    catalog_projection = [
        {
            "id": r["id"],
            "name": r["name"],
            "severity": r["severity"],
            "role": r["role"],
            "outgoing": r["outgoing"],
            "incoming": r["incoming"],
            "required_sources": r["required_sources"],
        }
        for r in rules_list
    ]
    unpaired = [
        {
            "id": r["id"],
            "name": r["name"],
            "severity": r["severity"],
            "category": r["category"],
            "runtime_role": r["role"],
            "can_be_root": r["can_be_root"],
            "runtime_bucket_when_awake": "root_causes" if r["can_be_root"] else "unexplained",
            "disposition": (
                "retain_standalone_unexplained_review"
                if not r["can_be_root"]
                else "retain_standalone_low_medium_candidate"
            ),
        }
        for r in rules_list
        if r["outgoing"] == 0 and r["incoming"] == 0
    ]

    return {
        "pack": pack_label,
        "total_rules": len(rules_list),
        "total_edges": len(unique_pairs),
        "has_power_state_model": has_power,
        "client_logs_regex": client_logs_re,
        "ledger_file": ledger_file,
        "log_file_patterns_count": len(pack_globs),
        "catalog_sha256": sha256_json(catalog_projection),
        "rules": rules_list,
        "unpaired_rules": unpaired,
    }


# ─────────────────────────────────────────────────────────────────────────────
#  Strict Mapping Validation & Reachability Audit
# ─────────────────────────────────────────────────────────────────────────────

def _load_json_rejecting_duplicate_keys(text: str) -> Any:
    def _no_dupes(pairs: Sequence[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise CoverageAuditError(f"Duplicate rule ID in JSON mapping: {k}")
            out[k] = v
        return out

    return json.loads(text, object_pairs_hook=_no_dupes)


def parse_and_validate_mapping(
    catalog: Dict[str, Any],
    mapping_path: Path,
) -> Dict[str, Any]:
    """Validate a CSV or JSON rule-to-class mapping against ``catalog``.

    Detects:
      - duplicate map entries (CSV rows or JSON duplicate keys)
      - unknown rules (not in ``catalog``)
      - missing rules (in ``catalog`` but omitted from mapping)
      - changed catalog metadata (when CSV supplies ``name``, ``severity``, ``outgoing``, ``role``)
      - unreviewed or invalid operational class labels
    """
    mp = Path(mapping_path).resolve()
    _require(mp.is_file() and not mp.is_symlink(), f"Mapping file not found: {mp.name}")
    map_sha = sha256_file(mp)
    cat_by_id = {r["id"]: r for r in catalog["rules"]}

    mapped: Dict[str, str] = {}
    if mp.suffix.lower() == ".json":
        raw = _load_json_rejecting_duplicate_keys(mp.read_text(encoding="utf-8"))
        _require(isinstance(raw, dict) and raw, "JSON mapping must be a non-empty object")
        for rid_raw, cls_raw in raw.items():
            rid = str(rid_raw)
            _require(rid in cat_by_id, f"Unknown rule ID in mapping (not in catalog): {rid}")
            cls = str(cls_raw)
            _require(
                cls in ALLOWED_CLASSES,
                f"Invalid or unreviewed mapped_class {cls!r} for {rid} (allowed: {list(ALLOWED_CLASSES)})",
            )
            mapped[rid] = cls
    else:
        with mp.open(encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            _require(
                reader.fieldnames is not None
                and "id" in reader.fieldnames
                and "mapped_class" in reader.fieldnames,
                "CSV mapping must contain 'id' and 'mapped_class' columns",
            )
            rows = list(reader)
        _require(bool(rows), "CSV mapping is empty")
        for row in rows:
            _require(None not in row and None not in row.values(), "Malformed ragged CSV row in mapping")
            rid = str(row["id"]).strip()
            _require(rid not in mapped, f"Duplicate rule ID in CSV mapping: {rid}")
            _require(rid in cat_by_id, f"Unknown rule ID in mapping (not in catalog): {rid}")
            orig = cat_by_id[rid]
            for meta_col in ("name", "severity", "outgoing", "role"):
                if meta_col in row and row[meta_col] != "":
                    _require(
                        str(orig[meta_col]) == str(row[meta_col]),
                        f"Catalog changed for {rid} field {meta_col!r}: catalog={orig[meta_col]!r}, mapping={row[meta_col]!r}",
                    )
            cls = str(row["mapped_class"]).strip()
            _require(
                cls in ALLOWED_CLASSES,
                f"Invalid or unreviewed mapped_class {cls!r} for {rid} (allowed: {list(ALLOWED_CLASSES)})",
            )
            mapped[rid] = cls

    missing_ids = sorted(set(cat_by_id) - set(mapped))
    _require(
        not missing_ids,
        f"Catalog changed / incomplete mapping: missing rule(s) {', '.join(missing_ids[:10])}",
    )

    return {
        "mapping_sha256": map_sha,
        "classes": mapped,
    }


def audit_pack_with_mapping(
    checkout_root: Path,
    *,
    pack: Optional[str] = None,
    product_dir: Optional[Path] = None,
    mapping_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Produce a full rule-level and class-level reachability audit for a pack."""
    catalog = inspect_pack_catalog(checkout_root, pack=pack, product_dir=product_dir)
    mapping_meta = (
        parse_and_validate_mapping(catalog, mapping_path)
        if mapping_path is not None
        else None
    )
    class_map = mapping_meta["classes"] if mapping_meta else {}

    role_counts = collections.Counter(r["role"] for r in catalog["rules"])
    rules_by_class: Dict[str, List[str]] = {c: [] for c in ALLOWED_CLASSES}
    eligible_by_class: Dict[str, List[str]] = {c: [] for c in ALLOWED_CLASSES}
    non_root_by_class: Dict[str, List[str]] = {c: [] for c in ALLOWED_CLASSES}

    audited_rules: List[Dict[str, Any]] = []
    for r in catalog["rules"]:
        rid = r["id"]
        m_cls = class_map.get(rid)
        if m_cls:
            rules_by_class[m_cls].append(rid)
            if r["can_be_root"]:
                eligible_by_class[m_cls].append(rid)
            else:
                non_root_by_class[m_cls].append(rid)
        audited_rules.append(
            {
                **r,
                "mapped_class": m_cls,
            }
        )

    reachable_classes = sorted(c for c in ALLOWED_CLASSES if eligible_by_class[c])
    unreachable_classes = sorted(c for c in ALLOWED_CLASSES if not eligible_by_class[c]) if mapping_meta else []
    mapped_but_unreachable = (
        sorted(c for c in ALLOWED_CLASSES if rules_by_class[c] and not eligible_by_class[c])
        if mapping_meta
        else []
    )
    unsupported_primary_targets = (
        sorted(c for c in ("dns", "tunnel") if not eligible_by_class[c])
        if mapping_meta
        else []
    )

    for r in audited_rules:
        m_cls = r["mapped_class"]
        r["class_reachable"] = (m_cls in reachable_classes) if m_cls else None

    class_summary: Dict[str, Any] = {}
    if mapping_meta:
        for c in ALLOWED_CLASSES:
            class_summary[c] = {
                "total_mapped_rules": len(rules_by_class[c]),
                "eligible_root_rules_count": len(eligible_by_class[c]),
                "eligible_root_rules": sorted(eligible_by_class[c]),
                "non_root_rules_count": len(non_root_by_class[c]),
                "non_root_rules": sorted(non_root_by_class[c]),
                "reachable_as_root": bool(eligible_by_class[c]),
            }

    return {
        "pack": catalog["pack"],
        "catalog_sha256": catalog["catalog_sha256"],
        "mapping_sha256": mapping_meta["mapping_sha256"] if mapping_meta else None,
        "total_rules": catalog["total_rules"],
        "total_edges": catalog["total_edges"],
        "has_power_state_model": catalog["has_power_state_model"],
        "client_logs_regex": catalog["client_logs_regex"],
        "ledger_file": catalog["ledger_file"],
        "role_counts": {
            "cause": role_counts.get("cause", 0),
            "effect_only": role_counts.get("effect_only", 0),
            "unexplained": role_counts.get("unexplained", 0),
            "other_candidate": role_counts.get("other_candidate", 0),
        },
        "unpaired_count": len(catalog["unpaired_rules"]),
        "unpaired_rules": catalog["unpaired_rules"],
        "reachable_classes": reachable_classes,
        "unreachable_classes": unreachable_classes,
        "mapped_but_unreachable_classes": mapped_but_unreachable,
        "unsupported_study_targets": unsupported_primary_targets,
        "class_summary": class_summary,
        "rules": audited_rules,
    }


def freeze_pack_lock(
    checkout_root: Path,
    *,
    pack: Optional[str] = None,
    product_dir: Optional[Path] = None,
    mapping_path: Path,
    out_lock_path: Path,
) -> Dict[str, Any]:
    """Freeze a reviewed mapping + catalog audit into a verifiable lock JSON."""
    out_p = Path(out_lock_path).resolve()
    _require(not out_p.exists(), f"Lock output path already exists: {out_p.name}")
    audit = audit_pack_with_mapping(
        checkout_root,
        pack=pack,
        product_dir=product_dir,
        mapping_path=mapping_path,
    )
    lock_payload = {
        "pack": audit["pack"],
        "pin": REFERENCE_PIN,
        "catalog_sha256": audit["catalog_sha256"],
        "map_sha": audit["mapping_sha256"],
        "classes": {r["id"]: r["mapped_class"] for r in audit["rules"]},
        "rule_roles": {r["id"]: r["role"] for r in audit["rules"]},
        "required_sources": {
            r["id"]: (None if r["unscoped_sources"] else r["required_sources"])
            for r in audit["rules"]
        },
        "reachable_classes": audit["reachable_classes"],
        "unreachable_classes": audit["unreachable_classes"],
        "mapped_but_unreachable_classes": audit["mapped_but_unreachable_classes"],
        "unsupported": audit["unsupported_study_targets"],
    }
    out_p.parent.mkdir(parents=True, exist_ok=True)
    with out_p.open("x", encoding="utf-8") as fh:
        json.dump(lock_payload, fh, indent=2, sort_keys=True, allow_nan=False)
        fh.write("\n")
    return lock_payload


def verify_lock_against_catalog(catalog: Dict[str, Any], lock_obj: Dict[str, Any]) -> None:
    """Detect if a catalog has changed relative to a frozen lock JSON."""
    if "catalog_sha256" in lock_obj and lock_obj["catalog_sha256"] is not None:
        _require(
            lock_obj["catalog_sha256"] == catalog["catalog_sha256"],
            "Catalog changed relative to frozen lock digest",
        )
    cat_ids = {r["id"] for r in catalog["rules"]}
    lock_classes = lock_obj.get("classes") or {}
    _require(
        set(lock_classes) == cat_ids,
        "Catalog rule IDs changed relative to frozen lock",
    )
    lock_roles = lock_obj.get("rule_roles") or {}
    if lock_roles:
        for r in catalog["rules"]:
            _require(
                lock_roles.get(r["id"]) == r["role"],
                f"Catalog runtime role changed for {r['id']}: lock={lock_roles.get(r['id'])}, current={r['role']}",
            )


# ─────────────────────────────────────────────────────────────────────────────
#  Source Matching, Failure-Mechanism Attribution & Dual-Denominator Accounting
# ─────────────────────────────────────────────────────────────────────────────

def rule_has_matching_source(
    rule_audit_entry: Dict[str, Any],
    collected_basenames: Sequence[str],
) -> bool:
    """Return True if ``collected_basenames`` can satisfy ``rule_audit_entry``'s DSL ``sources:``."""
    if not collected_basenames:
        return False
    if rule_audit_entry.get("unscoped_sources"):
        return True
    pats = rule_audit_entry.get("required_sources") or []
    if not pats:
        return True
    from zscaler_analyzer.utils import normalize_archive_source_name

    compiled = [re.compile(p, re.IGNORECASE) for p in pats]
    for base in collected_basenames:
        norm = normalize_archive_source_name(base)
        if any(c.search(base) or (norm != base and c.search(norm)) for c in compiled):
            return True
    return False


def check_class_source_coverage(
    pack_audit: Dict[str, Any],
    collected_basenames: Sequence[str],
    target_class: str,
) -> Dict[str, Any]:
    """Evaluate whether collected files cover at least one root-eligible rule for ``target_class``."""
    eligible_rules = [
        r for r in pack_audit["rules"]
        if r["mapped_class"] == target_class and r["can_be_root"]
    ]
    any_class_rules = [
        r for r in pack_audit["rules"]
        if r["mapped_class"] == target_class
    ]
    covered_eligible = [
        r["id"] for r in eligible_rules if rule_has_matching_source(r, collected_basenames)
    ]
    covered_any = [
        r["id"] for r in any_class_rules if rule_has_matching_source(r, collected_basenames)
    ]
    required_patterns = sorted(
        {
            pat
            for r in eligible_rules
            for pat in (r.get("required_sources") or [])
        }
    )
    return {
        "target_class": target_class,
        "eligible_root_rules": [r["id"] for r in eligible_rules],
        "eligible_sources_present": bool(covered_eligible),
        "covered_eligible_rules": covered_eligible,
        "any_class_sources_present": bool(covered_any),
        "required_source_patterns": required_patterns,
    }


def attribute_episode_outcome(
    episode_prediction: Dict[str, Any],
    pack_audit: Dict[str, Any],
    *,
    target_classes: Iterable[str],
    collected_basenames: Sequence[str],
) -> Dict[str, Any]:
    """Distinguish catalog coverage, missing source evidence, no detector hit,
    changed edge order / secondary explanation, and sleep-isolation suppression.

    Guarantees that an unsupported target class NEVER counts as a filtering-induced
    miss unless the target class actually existed in comparison arm ``g10``.
    """
    targets = sorted(set(target_classes))
    class_map = {r["id"]: r["mapped_class"] for r in pack_audit["rules"]}
    rules_by_id = {r["id"]: r for r in pack_audit["rules"]}

    def _arm_classes(method_key: str) -> Set[str]:
        return {class_map[rid] for rid in episode_prediction["methods"][method_key]}

    g00_cls = _arm_classes("g00")
    g10_cls = _arm_classes("g10")
    g01_cls = _arm_classes("g01")
    g11_cls = _arm_classes("g11")
    hits: Dict[str, int] = episode_prediction["hits"]
    arm11 = episode_prediction["arms"]["11"]

    # Negative / healthy / sham / resolved episode (empty target set)
    if not targets:
        extra_11 = bool(g11_cls)
        extra_00 = bool(g00_cls)
        if not g11_cls and not hits:
            mechanism = "true_negative_empty"
        elif not g11_cls and hits:
            mechanism = "benign_filtered_empty"
        else:
            mechanism = "false_positive_extra"
        return {
            "target": "NONE",
            "supported_target": True,
            "g00_classes": "|".join(sorted(g00_cls)) or "NONE",
            "g10_classes": "|".join(sorted(g10_cls)) or "NONE",
            "g01_classes": "|".join(sorted(g01_cls)) or "NONE",
            "g11_classes": "|".join(sorted(g11_cls)) or "NONE",
            "miss_11": 0,
            "extra_11": int(extra_11),
            "error_11": int(extra_11),
            "filtering_induced_miss_vs_g10": 0,
            "extra_reduced_vs_g00": int(extra_00 and not extra_11),
            "primary_mechanism": mechanism,
            "per_target_mechanisms": {},
            "fired_target_rules": [],
            "target_in_unexplained_11": 0,
        }

    reachable_set = set(pack_audit["reachable_classes"])
    supported_target = all(t in reachable_set for t in targets)

    per_target: Dict[str, str] = {}
    fired_target_rules_all: List[str] = []
    target_in_unexplained = False

    for t in targets:
        t_fired_all = sorted(rid for rid in hits if class_map.get(rid) == t)
        t_fired_eligible = [rid for rid in t_fired_all if rules_by_id[rid]["can_be_root"]]
        fired_target_rules_all.extend(t_fired_all)
        if any(rid in arm11["unexplained"] for rid in t_fired_all):
            target_in_unexplained = True

        if t in g11_cls:
            per_target[t] = "nominated_root"
        elif t not in reachable_set:
            if any(rid in arm11["unexplained"] for rid in t_fired_all):
                per_target[t] = "unsupported_by_catalog:effect_only_unexplained"
            elif any(rid in arm11["secondary"] for rid in t_fired_all):
                per_target[t] = "unsupported_by_catalog:effect_only_secondary"
            else:
                per_target[t] = "unsupported_by_catalog:no_eligible_rule"
        else:
            src_cov = check_class_source_coverage(pack_audit, collected_basenames, t)
            if not src_cov["eligible_sources_present"] and not t_fired_eligible:
                per_target[t] = "missing_source_evidence"
            elif not t_fired_eligible:
                per_target[t] = "no_detector_hit"
            elif t in g10_cls and t not in g11_cls:
                per_target[t] = "suppressed_by_sleep_isolation"
            elif (t in g00_cls or t in g01_cls) and t not in g10_cls:
                per_target[t] = "changed_edge_order"
            elif any(rid in arm11["secondary"] for rid in t_fired_eligible):
                per_target[t] = "explained_as_secondary"
            else:
                per_target[t] = "suppressed_other"

    t_set = set(targets)
    miss_11 = bool(t_set - g11_cls)
    extra_11 = bool(g11_cls - t_set)
    # Strictly requires target class to have existed in g10 and been lost in g11:
    filtering_miss = bool((t_set & g10_cls) - g11_cls)
    if not supported_target and len(targets) == 1:
        assert not filtering_miss, "Unreachable class cannot exist in g10"

    primary_mech = (
        "nominated_root"
        if not miss_11
        else "|".join(f"{t}:{m}" for t, m in per_target.items() if m != "nominated_root")
        if len(targets) > 1
        else next(iter(per_target.values()))
    )

    return {
        "target": "|".join(targets),
        "supported_target": supported_target,
        "g00_classes": "|".join(sorted(g00_cls)) or "NONE",
        "g10_classes": "|".join(sorted(g10_cls)) or "NONE",
        "g01_classes": "|".join(sorted(g01_cls)) or "NONE",
        "g11_classes": "|".join(sorted(g11_cls)) or "NONE",
        "miss_11": int(miss_11),
        "extra_11": int(extra_11),
        "error_11": int(g11_cls != t_set),
        "filtering_induced_miss_vs_g10": int(filtering_miss),
        "extra_reduced_vs_g00": int(bool(g00_cls - t_set) and not extra_11),
        "primary_mechanism": primary_mech,
        "per_target_mechanisms": per_target,
        "fired_target_rules": sorted(set(fired_target_rules_all)),
        "target_in_unexplained_11": int(target_in_unexplained),
    }


def summarize_dual_denominators(
    scheduled_cases: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """Account for every scheduled case and compute both all-eligible and
    supported-class summaries with explicit denominators.

    Each item in ``scheduled_cases`` carries:
      - ``episode``: str
      - ``status``: ``"eligible"`` | ``"indeterminate"`` | ``"capture_failure"`` |
                    ``"replay_failure"`` | ``"protocol_deviation"``
      - ``attribution``: dict from ``attribute_episode_outcome`` (required when ``status == "eligible"``)
    """
    seen_eps: Set[str] = set()
    eligible_rows: List[Dict[str, Any]] = []
    excluded_rows: List[Dict[str, Any]] = []

    for item in scheduled_cases:
        ep = str(item["episode"])
        _require(ep not in seen_eps, f"Duplicate scheduled episode in accounting: {ep}")
        seen_eps.add(ep)
        st = str(item["status"])
        if st != "eligible":
            excluded_rows.append(
                {
                    "episode": ep,
                    "status": st,
                    "assigned_target": item.get("assigned_target", "UNKNOWN"),
                }
            )
            continue
        attr = item.get("attribution")
        _require(isinstance(attr, dict), f"Eligible episode {ep} is missing outcome attribution")
        eligible_rows.append({"episode": ep, **attr})

    _require(
        len(eligible_rows) + len(excluded_rows) == len(scheduled_cases),
        "Scheduled episode accounting mismatch",
    )

    def _stratum_metrics(stratum_name: str, subset: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
        pos = [r for r in subset if r["target"] != "NONE"]
        neg = [r for r in subset if r["target"] == "NONE"]
        mech_counts = dict(collections.Counter(r["primary_mechanism"] for r in subset))
        return {
            "stratum": stratum_name,
            "n_episodes": len(subset),
            "n_positive": len(pos),
            "n_negative": len(neg),
            "misses_g11": sum(int(r["miss_11"]) for r in pos),
            "filtering_induced_misses_vs_g10": sum(int(r["filtering_induced_miss_vs_g10"]) for r in pos),
            "catalog_unsupported_misses": sum(
                1 for r in pos if str(r["primary_mechanism"]).startswith("unsupported_by_catalog")
            ),
            "missing_source_misses": sum(
                1 for r in pos if r["primary_mechanism"] == "missing_source_evidence"
            ),
            "no_detector_hit_misses": sum(
                1 for r in pos if r["primary_mechanism"] == "no_detector_hit"
            ),
            "edge_order_or_secondary_misses": sum(
                1 for r in pos if r["primary_mechanism"] in ("changed_edge_order", "explained_as_secondary")
            ),
            "false_positive_episodes_g11": sum(int(r["extra_11"]) for r in neg),
            "extra_class_episodes_g11": sum(int(r["extra_11"]) for r in subset),
            "exact_match_episodes_g11": sum(1 - int(r["error_11"]) for r in subset),
            "positive_recall_g11": (
                round((len(pos) - sum(int(r["miss_11"]) for r in pos)) / len(pos), 4)
                if pos
                else None
            ),
            "mechanism_counts": mech_counts,
        }

    supported_subset = [r for r in eligible_rows if r["supported_target"]]
    unsupported_subset = [r for r in eligible_rows if not r["supported_target"]]

    return {
        "denominators": {
            "n_scheduled": len(scheduled_cases),
            "n_eligible_all": len(eligible_rows),
            "n_excluded_non_eligible": len(excluded_rows),
            "n_eligible_supported": len(supported_subset),
            "n_eligible_unsupported": len(unsupported_subset),
        },
        "excluded_episodes": excluded_rows,
        "all_eligible": _stratum_metrics("all_eligible", eligible_rows),
        "supported_only": _stratum_metrics("supported_only", supported_subset),
        "unsupported_only": _stratum_metrics("unsupported_only", unsupported_subset),
        "episodes": eligible_rows,
    }


# ─────────────────────────────────────────────────────────────────────────────
#  CLI & Markdown Summary Table across All Four Packs
# ─────────────────────────────────────────────────────────────────────────────

def format_four_pack_markdown_table(pack_audits: Sequence[Dict[str, Any]]) -> str:
    lines = [
        "| Pack | Rules | Edges | Power Model | Cause | Effect-Only | Unexplained (HIGH/CRIT) | Other Candidate | Reachable Root Classes | Unreachable Study Targets (`dns`,`tunnel`) | Mapped-but-Unreachable |",
        "| :--- | ---: | ---: | :---: | ---: | ---: | ---: | ---: | :--- | :--- | :--- |",
    ]
    for a in pack_audits:
        rc = a["role_counts"]
        lines.append(
            f"| `{a['pack']}` | {a['total_rules']} | {a['total_edges']} | "
            f"{'yes' if a['has_power_state_model'] else 'no'} | "
            f"{rc['cause']} | {rc['effect_only']} | {rc['unexplained']} | {rc['other_candidate']} | "
            f"{', '.join(a['reachable_classes']) or 'none'} | "
            f"{', '.join(a['unsupported_study_targets']) or 'none'} | "
            f"{', '.join(a['mapped_but_unreachable_classes']) or 'none'} |"
        )
    return "\n".join(lines)


def _save_csv(path: Path, fieldnames: Sequence[str], rows: Sequence[Dict[str, Any]]) -> None:
    with Path(path).open("x", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(fieldnames))
        w.writeheader()
        w.writerows(rows)


def audit_all_four_packs(
    checkout_root: Path,
    mappings_dir: Path,
    out_dir: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    repo = Path(checkout_root).resolve()
    mdir = Path(mappings_dir).resolve()
    if out_dir is not None:
        out_res = Path(out_dir).resolve()
        _require(not out_res.exists(), f"Output directory already exists: {out_res.name}")
        _require(
            not out_res.is_relative_to(repo) and not repo.is_relative_to(out_res),
            "Output directory must reside outside checkout",
        )

    audits: List[Dict[str, Any]] = []
    for pack_key in ("default", "globalprotect", "linux", "iot"):
        map_p = mdir / f"{pack_key}_map.csv"
        audits.append(
            audit_pack_with_mapping(repo, pack=pack_key, mapping_path=map_p)
        )

    if out_dir is not None:
        out_res = Path(out_dir).resolve()
        out_res.mkdir(parents=True, exist_ok=False)
        with (out_res / "four_pack_coverage.json").open("x", encoding="utf-8") as fh:
            json.dump({"packs": audits}, fh, indent=2, sort_keys=True, allow_nan=False)
            fh.write("\n")

        summary_rows = []
        for a in audits:
            rc = a["role_counts"]
            summary_rows.append(
                {
                    "pack": a["pack"],
                    "total_rules": a["total_rules"],
                    "total_edges": a["total_edges"],
                    "has_power_state_model": int(a["has_power_state_model"]),
                    "cause_rules": rc["cause"],
                    "effect_only_rules": rc["effect_only"],
                    "unexplained_high_crit_rules": rc["unexplained"],
                    "other_candidate_rules": rc["other_candidate"],
                    "unpaired_rules": a["unpaired_count"],
                    "reachable_classes": "|".join(a["reachable_classes"]) or "NONE",
                    "unreachable_classes": "|".join(a["unreachable_classes"]) or "NONE",
                    "mapped_but_unreachable_classes": "|".join(a["mapped_but_unreachable_classes"]) or "NONE",
                    "unsupported_study_targets": "|".join(a["unsupported_study_targets"]) or "NONE",
                    "catalog_sha256": a["catalog_sha256"],
                    "mapping_sha256": a["mapping_sha256"],
                }
            )
            rule_rows = [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "severity": r["severity"],
                    "category": r["category"],
                    "role": r["role"],
                    "can_be_root": int(r["can_be_root"]),
                    "outgoing": r["outgoing"],
                    "outgoing_targets": "|".join(r["outgoing_targets"]),
                    "incoming": r["incoming"],
                    "incoming_causes": "|".join(r["incoming_causes"]),
                    "required_sources": "*" if r["unscoped_sources"] else ("|".join(r["required_sources"]) or "*"),
                    "mapped_class": r["mapped_class"],
                    "class_reachable": int(bool(r["class_reachable"])),
                }
                for r in a["rules"]
            ]
            _save_csv(out_res / f"{a['pack']}_coverage.csv", list(rule_rows[0].keys()), rule_rows)

        _save_csv(out_res / "four_pack_summary.csv", list(summary_rows[0].keys()), summary_rows)

        default_audit = next(a for a in audits if a["pack"] == "default")
        if default_audit["unpaired_rules"]:
            _save_csv(
                out_res / "default_unpaired_16.csv",
                list(default_audit["unpaired_rules"][0].keys()),
                default_audit["unpaired_rules"],
            )
        (out_res / "four_pack_coverage.md").write_text(
            format_four_pack_markdown_table(audits) + "\n",
            encoding="utf-8",
        )

    return audits


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_all = sub.add_parser("audit-all", help="Audit all four packs using reviewed mappings")
    p_all.add_argument("--repo", type=Path, default=REPO_ROOT, help="Target Sift checkout")
    p_all.add_argument(
        "--mappings-dir",
        type=Path,
        default=REPO_ROOT / "experiments" / "mappings",
        help="Directory holding <pack>_map.csv files",
    )
    p_all.add_argument("--out", type=Path, default=None, help="Fresh output directory outside checkout")

    p_one = sub.add_parser("audit", help="Audit a single product pack")
    p_one.add_argument("--repo", type=Path, default=REPO_ROOT)
    p_one.add_argument("--pack", default="default")
    p_one.add_argument("--product-dir", type=Path, default=None)
    p_one.add_argument("--mapping", type=Path, required=True)
    p_one.add_argument("--out", type=Path, default=None)

    p_frz = sub.add_parser("freeze", help="Freeze a validated rule mapping lock JSON")
    p_frz.add_argument("--repo", type=Path, default=REPO_ROOT)
    p_frz.add_argument("--pack", default=None)
    p_frz.add_argument("--product-dir", type=Path, default=None)
    p_frz.add_argument("--mapping", type=Path, required=True)
    p_frz.add_argument("--out", type=Path, required=True)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "audit-all":
            audits = audit_all_four_packs(args.repo, args.mappings_dir, args.out)
            print(format_four_pack_markdown_table(audits))
            return 0
        if args.cmd == "audit":
            res = audit_pack_with_mapping(
                args.repo,
                pack=None if args.product_dir else args.pack,
                product_dir=args.product_dir,
                mapping_path=args.mapping,
            )
            if args.out is not None:
                out_p = Path(args.out).resolve()
                _require(not out_p.exists(), f"Output already exists: {out_p.name}")
                out_p.parent.mkdir(parents=True, exist_ok=True)
                with out_p.open("x", encoding="utf-8") as fh:
                    json.dump(res, fh, indent=2, sort_keys=True, allow_nan=False)
                    fh.write("\n")
            print(format_four_pack_markdown_table([res]))
            return 0
        if args.cmd == "freeze":
            lock = freeze_pack_lock(
                args.repo,
                pack=None if args.product_dir else (args.pack or "default"),
                product_dir=args.product_dir,
                mapping_path=args.mapping,
                out_lock_path=args.out,
            )
            print(
                f"Frozen {lock['pack']} lock: reachable={lock['reachable_classes']} "
                f"unsupported_targets={lock['unsupported']}"
            )
            return 0
    except CoverageAuditError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
