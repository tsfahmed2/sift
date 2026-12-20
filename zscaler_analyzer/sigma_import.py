"""
Sigma YAML rule importer / translator into Sift's typed ``detect:`` DSL.

Translates community Sigma detection rules (keyword lists, field modifiers
``|contains``, ``|startswith``, ``|endswith``, ``|re``, ``|all``, negated
``not filter`` clauses, and ``timeframe`` + ``| count() >= K`` burst conditions)
into schema-valid Sift YAML rules so researchers can replay standard SigmaHQ
rules offline with Sift's clock/power-state model and causal DAG correlator.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence

import yaml

_SIGMA_LEVEL_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "informational": "INFO",
    "info": "INFO",
}

_COUNT_COND_RE = re.compile(
    r"\|\s*count\(([^)]*)\)(?:\s+by\s+([A-Za-z0-9_.-]+))?\s*(>=|>)\s*(\d+)",
    re.IGNORECASE,
)


def _sigma_wildcard_to_regex(val: str) -> str:
    """Translate Sigma ``*`` / ``?`` wildcards (with ``\\*`` escapes) to Python regex."""
    out: List[str] = []
    i = 0
    n = len(val)
    while i < n:
        ch = val[i]
        if ch == "\\" and i + 1 < n and val[i + 1] in ("*", "?", "\\"):
            out.append(re.escape(val[i + 1]))
            i += 2
        elif ch == "*":
            out.append(r"[^\n]*")
            i += 1
        elif ch == "?":
            out.append(r"[^\n]")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    return "".join(out)


def _selection_item_to_patterns(key: Optional[str], raw_val: Any) -> List[str]:
    """Convert one Sigma selection entry (keyword list or field|modifier: val) into regexes."""
    if key is None:
        vals = raw_val if isinstance(raw_val, list) else [raw_val]
        return [_sigma_wildcard_to_regex(str(v)) for v in vals if v is not None]

    parts = str(key).split("|")
    field = parts[0].strip()
    mods = {m.strip().lower() for m in parts[1:] if m.strip()}
    vals = raw_val if isinstance(raw_val, list) else [raw_val]
    str_vals = [str(v) for v in vals if v is not None]
    if not str_vals:
        return []

    def _one(v: str) -> str:
        if "re" in mods:
            body = v
        elif "startswith" in mods:
            body = _sigma_wildcard_to_regex(v) + r"[^\s]*"
        elif "endswith" in mods:
            body = r"[^\s]*" + _sigma_wildcard_to_regex(v)
        elif "contains" in mods:
            body = _sigma_wildcard_to_regex(v)
        else:
            body = _sigma_wildcard_to_regex(v)
        if not field or field.lower() in ("keywords", "message", "msg", "raw"):
            return body
        # Match either structured key=val / "key": "val" OR plain log token
        f_esc = re.escape(field)
        return rf"(?:{f_esc}\s*[:=]\s*[\"']?{body}|\b{f_esc}\b[^\n]{{0,40}}?{body})"

    if "all" in mods and len(str_vals) > 1:
        lookaheads = "".join(f"(?=.*{_one(v)})" for v in str_vals)
        return [f"^{lookaheads}.*"]
    return [_one(v) for v in str_vals]


def _selection_block_to_patterns(sel: Any) -> List[str]:
    """Convert a Sigma selection object (list or dict) into a list of regex alternatives."""
    if isinstance(sel, list):
        pats: List[str] = []
        for item in sel:
            if isinstance(item, dict):
                pats.extend(_selection_block_to_patterns(item))
            elif item is not None:
                pats.extend(_selection_item_to_patterns(None, item))
        return pats
    if isinstance(sel, dict):
        field_groups: List[List[str]] = []
        for k, v in sel.items():
            p = _selection_item_to_patterns(str(k), v)
            if p:
                field_groups.append(p)
        if not field_groups:
            return []
        if len(field_groups) == 1:
            return field_groups[0]
        # Multiple keys in a single Sigma dict are ANDed together across the record
        lookaheads = "".join(
            f"(?=.*(?:{'|'.join(grp)}))" if len(grp) > 1 else f"(?=.*{grp[0]})"
            for grp in field_groups
        )
        return [f"^{lookaheads}.*"]
    return []


def convert_sigma_rule(
    sigma: Dict[str, Any],
    *,
    id_prefix: str = "SIGMA",
    index: int = 1,
    sources: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Convert a parsed Sigma rule dictionary into a Sift DSL rule dictionary."""
    if not isinstance(sigma, dict) or "detection" not in sigma:
        raise ValueError("Invalid Sigma rule: missing 'detection' mapping")

    raw_id = str(sigma.get("id") or "").strip()
    if raw_id and re.match(r"^[A-Z][A-Z0-9_-]{1,18}$", raw_id):
        rule_id = raw_id
    elif raw_id:
        rule_id = f"{id_prefix}-{raw_id[:8].upper()}"
    else:
        rule_id = f"{id_prefix}-{index:03d}"

    title = str(sigma.get("title") or rule_id).strip()
    sev = _SIGMA_LEVEL_MAP.get(str(sigma.get("level") or "medium").lower(), "MEDIUM")
    logs = sigma.get("logsource") if isinstance(sigma.get("logsource"), dict) else {}
    cat_parts = [str(logs.get(k)) for k in ("product", "service", "category") if logs.get(k)]
    category = "/".join(cat_parts) if cat_parts else "Security"
    desc = str(sigma.get("description") or f"Imported Sigma rule: {title}").strip()

    det_map = sigma["detection"]
    if not isinstance(det_map, dict):
        raise ValueError("Sigma 'detection' block must be a mapping")

    condition = str(det_map.get("condition") or "").strip()
    timeframe = str(det_map.get("timeframe") or det_map.get("window") or "").strip()

    # Partition named detection blocks into positive selections vs negated filters
    negated_names = set(re.findall(r"\bnot\s+(?:1\s+of\s+|all\s+of\s+)?([A-Za-z0-9_*]+)", condition))
    pos_patterns: List[str] = []
    neg_patterns: List[str] = []

    for name, block in det_map.items():
        if name in ("condition", "timeframe", "window"):
            continue
        is_neg = (
            name in negated_names
            or name.lower().startswith("filter")
            or any(
                n.endswith("*") and name.startswith(n[:-1])
                for n in negated_names
            )
        )
        pats = _selection_block_to_patterns(block)
        if is_neg:
            neg_patterns.extend(pats)
        else:
            pos_patterns.extend(pats)

    if not pos_patterns:
        raise ValueError(f"Sigma rule {title!r} produced no positive match patterns")

    match_block: Dict[str, Any] = {"any_of": pos_patterns}
    if neg_patterns:
        match_block["not_any_of"] = neg_patterns
    if sources:
        match_block["sources"] = list(sources)

    # Check for Sigma count aggregation / timeframe burst
    m_cnt = _COUNT_COND_RE.search(condition)
    if m_cnt or timeframe:
        threshold = 5
        if m_cnt:
            op, num = m_cnt.group(3), int(m_cnt.group(4))
            threshold = num if op == ">=" else (num + 1)
        win = timeframe or "5m"
        detect_spec: Dict[str, Any] = {
            "burst": {
                "match": match_block,
                "threshold": max(1, threshold),
                "window": win,
            }
        }
    else:
        detect_spec = {"match": match_block}

    fps = sigma.get("falsepositives")
    fixes: List[str] = [
        f"Investigate matched telemetry events for Sigma rule '{title}'.",
    ]
    if isinstance(fps, list) and fps:
        fixes.append("Known benign contexts to verify: " + "; ".join(str(x) for x in fps[:4]))

    rule: Dict[str, Any] = {
        "id": rule_id,
        "name": title,
        "severity": sev,
        "category": category,
        "description": desc,
        "detect": detect_spec,
        "fixes": fixes,
    }
    refs = sigma.get("references")
    if isinstance(refs, list) and refs:
        rule["references"] = [
            {"title": f"Reference {i + 1}", "url": str(u)}
            for i, u in enumerate(refs[:5])
            if isinstance(u, str) and u.startswith(("http://", "https://"))
        ]
        if not rule["references"]:
            rule.pop("references", None)
    return rule


def convert_sigma_yaml(
    sigma_yaml_text: str,
    *,
    id_prefix: str = "SIGMA",
    sources: Optional[Sequence[str]] = None,
) -> str:
    """Convert one or more YAML documents containing Sigma rules into Sift DSL YAML."""
    docs = [d for d in yaml.safe_load_all(sigma_yaml_text) if isinstance(d, dict) and "detection" in d]
    if not docs:
        raise ValueError("No valid Sigma rule documents (with 'detection:') found in input YAML")
    converted = [
        convert_sigma_rule(doc, id_prefix=id_prefix, index=idx + 1, sources=sources)
        for idx, doc in enumerate(docs)
    ]
    return yaml.safe_dump(converted, sort_keys=False, allow_unicode=True)
