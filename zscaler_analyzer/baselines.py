"""
Suppression / baseline file support (``--ignore baselines.yaml``).

Allows teams to suppress known-benign or already-ticketed findings with a
human-readable reason and optional expiry date (``YYYY-MM-DD``). Suppressed
findings are recorded separately rather than silently discarded, and expired
suppressions emit a warning so stale ignores are revisited.

Expected YAML shape::

    suppressions:
      - id: ZIA-010
        reason: "Dev forwarding profile rollout tracked in NET-4421"
        expires: "2027-06-30"
      - id: MAC-065
        reason: "Known overnight wake-gap probe artifact"

A bare list of dicts (or bare list of finding ID strings) is also accepted.
"""
from __future__ import annotations

import datetime
import os
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import yaml


@dataclass
class SuppressionRule:
    id: str
    reason: str = ""
    expires: Optional[datetime.date] = None

    def is_expired(self, today: Optional[datetime.date] = None) -> bool:
        if self.expires is None:
            return False
        ref = today or datetime.date.today()
        return ref > self.expires


def load_suppressions(
    path: str,
    today: Optional[datetime.date] = None,
) -> Tuple[Dict[str, SuppressionRule], List[str]]:
    """Load suppression rules from a YAML file.

    Returns ``(active_rules_by_id, warnings)``.
    """
    warnings: List[str] = []
    if not path or not os.path.isfile(path):
        warnings.append(f"Suppression file not found: {path}")
        return {}, warnings

    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
    except (OSError, yaml.YAMLError) as exc:
        warnings.append(f"Failed to parse suppression file {path}: {exc}")
        return {}, warnings

    if raw is None:
        return {}, warnings
    if isinstance(raw, dict):
        entries = raw.get("suppressions") or raw.get("ignore") or []
    elif isinstance(raw, list):
        entries = raw
    else:
        warnings.append(f"Invalid suppression file format in {path}")
        return {}, warnings

    active: Dict[str, SuppressionRule] = {}
    ref = today or datetime.date.today()
    for item in entries:
        if isinstance(item, str):
            fid = item.strip()
            if fid:
                active[fid] = SuppressionRule(id=fid, reason="Suppressed via baseline file")
            continue
        if not isinstance(item, dict) or not item.get("id"):
            continue
        fid = str(item["id"]).strip()
        reason = str(item.get("reason") or "Suppressed via baseline file").strip()
        exp_date: Optional[datetime.date] = None
        raw_exp = item.get("expires")
        if raw_exp:
            try:
                if isinstance(raw_exp, datetime.datetime):
                    exp_date = raw_exp.date()
                elif isinstance(raw_exp, datetime.date):
                    exp_date = raw_exp
                else:
                    s_exp = str(raw_exp).strip()
                    if "T" in s_exp or " " in s_exp:
                        s_exp = s_exp.split("T", 1)[0].split(" ", 1)[0]
                    exp_date = datetime.date.fromisoformat(s_exp)
            except ValueError:
                warnings.append(
                    f"Suppression {fid}: invalid expires date {raw_exp!r} (expected YYYY-MM-DD); ignoring expiry"
                )
        rule = SuppressionRule(id=fid, reason=reason, expires=exp_date)
        if rule.is_expired(ref):
            warnings.append(
                f"Suppression for {fid} expired on {exp_date.isoformat()} — finding will NOT be suppressed"
            )
            continue
        active[fid] = rule
    return active, warnings


def apply_suppressions(
    findings: List[Any],
    rules: Dict[str, SuppressionRule],
) -> Tuple[List[Any], List[Dict[str, Any]]]:
    """Partition findings into ``(kept_findings, suppressed_records)``."""
    if not rules:
        return list(findings), []
    kept: List[Any] = []
    suppressed: List[Dict[str, Any]] = []
    for f in findings:
        fid = getattr(f, "id", None)
        if fid and fid in rules:
            r = rules[fid]
            suppressed.append({
                "id": fid,
                "name": getattr(f, "name", ""),
                "severity": getattr(f, "severity", ""),
                "hit_count": getattr(f, "hit_count", 0),
                "reason": r.reason,
                "expires": r.expires.isoformat() if r.expires else None,
            })
        else:
            kept.append(f)
    return kept, suppressed
