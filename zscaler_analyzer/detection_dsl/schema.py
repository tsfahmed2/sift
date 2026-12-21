"""
Schema definitions for Sift's detection DSL.

Pure dataclass-based — no Pydantic dependency. The linter's job is to
validate that a YAML detection conforms to this shape and produce
high-quality error messages when it doesn't.

Grammar reference: see DSL_DESIGN.md.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union


# ─────────────────────────────────────────────────────────────────────────────
#  Constants — built-in stat names, severity levels, etc.
# ─────────────────────────────────────────────────────────────────────────────

VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

# Built-in aggregations exposed under `enrich.stats:`
VALID_STATS = (
    "count_total",        # total matched events
    "first_seen",         # earliest match timestamp
    "last_seen",          # latest match timestamp
    "median_gap",         # median seconds between consecutive matches
    "min_gap",            # min seconds between consecutive matches
    "max_gap",            # max seconds between consecutive matches
    "rate_per_minute",    # avg matches per minute over the window
    "rate_per_second",    # avg matches per second
    "longest_gap_above_45s",   # longest stable period (gap >= 45s)
    "stable_period_count",     # count of gaps >= 45s
    "unique_sources",     # distinct source files contributing to matches
)

# Duration units accepted in YAML strings ("5m", "30s", "2h", "1d")
_DURATION_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhd])\s*$")


# ─────────────────────────────────────────────────────────────────────────────
#  Issue diagnostic — every problem the linter finds becomes one of these
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class Issue:
    code: str            # DSL001, DSL002, ...
    severity: str        # error | warning | hint
    detection_id: str    # which detection
    field_path: str      # dotted path to the offending field
    message: str
    hint: str = ""


# ─────────────────────────────────────────────────────────────────────────────
#  Helpers
# ─────────────────────────────────────────────────────────────────────────────

def parse_duration_seconds(s: Any) -> Optional[float]:
    """Parse '5m' → 300.0, '30s' → 30.0, '2h' → 7200.0. Returns None on
    invalid input — the caller decides whether that's an error.
    """
    if isinstance(s, (int, float)):
        return float(s)
    if not isinstance(s, str):
        return None
    m = _DURATION_RE.match(s)
    if not m:
        return None
    n = float(m.group(1))
    unit = m.group(2)
    return n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]


def is_compilable_regex(pattern: str) -> Optional[str]:
    """Returns None if pattern compiles, else the compile error message."""
    try:
        re.compile(pattern)
        return None
    except re.error as e:
        return str(e)


# ─────────────────────────────────────────────────────────────────────────────
#  Validator — walks a detection dict and emits Issue diagnostics
# ─────────────────────────────────────────────────────────────────────────────

class DetectionValidator:
    """Validate one detection definition. Accumulates Issue diagnostics
    rather than raising — so a detection with 5 problems gets all 5
    reported in one pass.
    """

    # All known top-level fields on a detection (legacy + DSL).
    KNOWN_TOP_FIELDS = {
        # Legacy fields kept so existing detections still validate
        "id", "name", "severity", "category", "description",
        "patterns", "log_sources", "fixes", "min_count",
        "extends", "abstract",
        "wide_context", "extract_domains",
        "evidence", "verification",
        # Documentation-only: which target OS this detection is intended
        # for. Today the engine relies on log_sources regex to gate the
        # actual scan, but `platforms:` makes the intent explicit and
        # may be wired to fix recommendations / report grouping later.
        "platforms",
        # Optional confidence rating ("high" / "medium" / "low")
        "confidence",
        # Opt out of product.yaml skip_substrings filtering for rules
        # that intentionally inspect configuration snapshot lines
        "ignore_skip_substrings",
        # DSL fields
        "detect", "enrich",
        # Recovery semantics — applies to ANY detection (legacy or DSL).
        # When present, the engine classifies the finding as
        # active / recovered / intermittent based on whether a resolver
        # event appears after the last matched event.
        "recovery",
        # External documentation references — list of {title, url} dicts
        # (or bare URL strings). Rendered as a "See also" section on the
        # finding card so users can cross-check Sift's diagnosis against
        # the official vendor docs.
        "references",
    }

    KNOWN_RECOVERY_FIELDS = {
        "resolved_by",
        "resolved_within",
        "label_recovered",     # optional human label for recovered state
        "label_active",        # optional human label for active state
        "label_intermittent",  # optional human label for intermittent state
    }

    # Allowed keys inside `match:`
    KNOWN_MATCH_FIELDS = {
        "pattern", "any_of", "all_of", "not_any_of", "sources", "extract", "extract_record",
        "where", "threshold",
    }

    KNOWN_BOOLEAN_CLAUSE_FIELDS = {
        "pattern", "any_of", "all_of", "not_any_of",
    }

    KNOWN_BURST_FIELDS = {
        "match", "threshold", "window", "dedupe_within", "group_by",
    }

    KNOWN_CORRELATE_FIELDS = {
        "left", "right", "where", "within", "threshold", "presence_gate",
    }

    KNOWN_UNRESOLVED_FIELDS = {
        "condition", "resolved_by", "threshold", "resolved_within",
    }

    KNOWN_ENRICH_FIELDS = {
        "counters", "extract_first", "extract_each",
        "aggregate", "rate", "stats",
        # Surfaced by Phase C extractor translations:
        "state_machine",      # ZIA-003 — state transitions + bad-state durations
        "collect_unique",     # PAC-001 — dedup-collect distinct error messages
    }

    # Allowed sub-keys per aggregate-entry. An aggregate entry can either
    # inherit the surrounding match (no `match:` block, just group_by /
    # as / top) or specify its own match.
    KNOWN_AGGREGATE_FIELDS = {
        "match", "group_by", "as", "top", "normalize", "where",
    }
    # Aggregations exposed under `aggregate.<name>.as`
    VALID_AGGREGATE_KINDS = ("count", "sum", "min", "max", "avg",
                             "first", "last", "list")
    # Built-in normalizers
    VALID_NORMALIZERS = ("uppercase", "lowercase", "strip",
                         "uppercase_with_0x_prefix",
                         "lowercase_with_0x_prefix",
                         "trim_quotes")
    # state_machine sub-fields
    KNOWN_STATE_MACHINE_FIELDS = {
        "state_field", "bad_states", "compute",
    }
    VALID_STATE_MACHINE_COMPUTES = (
        "state_durations",
        "total_time_in_bad_states",
        "longest_period_in_bad_states",
        "transition_count",
    )
    # collect_unique sub-fields
    KNOWN_COLLECT_UNIQUE_FIELDS = {
        "match", "strip", "max", "max_length", "normalize",
    }
    VALID_COLLECT_STRIP_KINDS = ("timestamp", "leading_whitespace",
                                 "trailing_whitespace", "ansi_codes")

    def __init__(self, detection: Dict[str, Any], filename: str = ""):
        self.det = detection
        self.filename = filename
        self.issues: List[Issue] = []
        self.det_id = str(detection.get("id", "<missing-id>"))
        # Field refs that the where: clauses use — used to validate they
        # resolve against the surrounding extract: blocks.
        self.declared_fields: set = set()

    # ─── Entry point ─────────────────────────────────────────────────────
    def validate(self) -> List[Issue]:
        self._check_top_level()
        if "detect" in self.det:
            self._check_detect_stage()
        if "enrich" in self.det:
            self._check_enrich_stage()
        if "recovery" in self.det:
            self._check_recovery_block()
        if "references" in self.det:
            self._check_references_block()
        # If neither legacy patterns nor DSL detect is present, that's an error
        if "detect" not in self.det and "patterns" not in self.det:
            self._err("DSL010", "detect|patterns",
                      "detection has neither `patterns:` (legacy) nor `detect:` (DSL)",
                      hint="add either a top-level `patterns:` list "
                           "(legacy) or a `detect:` operator block (DSL)")
        return self.issues

    def _check_references_block(self) -> None:
        refs = self.det["references"]
        if not isinstance(refs, list):
            self._err("DSL130", "references",
                      "`references:` must be a list of {title, url} "
                      "mappings or bare URL strings")
            return
        for i, r in enumerate(refs):
            path = f"references[{i}]"
            if isinstance(r, str):
                if not r.startswith(("http://", "https://")):
                    self._err("DSL131", path,
                              f"URL must start with http:// or https:// — "
                              f"got {r!r}")
                continue
            if not isinstance(r, dict):
                self._err("DSL132", path,
                          f"reference must be a string URL or "
                          f"{{title, url}} mapping — got "
                          f"{type(r).__name__}")
                continue
            if not r.get("url"):
                self._err("DSL133", path, "reference missing `url:` field")
                continue
            url = str(r["url"])
            if not url.startswith(("http://", "https://")):
                self._err("DSL131", f"{path}.url",
                          f"URL must start with http:// or https:// — got {url!r}")
            for k in r:
                if k not in {"title", "url", "note"}:
                    self._warn("DSL134", f"{path}.{k}",
                               f"unknown reference field {k!r}",
                               hint="valid: title, url, note")

    def _check_recovery_block(self) -> None:
        rec = self.det["recovery"]
        if not isinstance(rec, dict):
            self._err("DSL120", "recovery",
                      "`recovery:` must be a mapping")
            return
        for k in rec:
            if k not in self.KNOWN_RECOVERY_FIELDS:
                self._warn("DSL121", f"recovery.{k}",
                           f"unknown recovery field {k!r}",
                           hint=f"valid: "
                                f"{', '.join(sorted(self.KNOWN_RECOVERY_FIELDS))}")
        if "resolved_by" not in rec:
            self._err("DSL122", "recovery",
                      "`recovery:` requires a `resolved_by:` block")
        else:
            self._check_match_or_op("recovery.resolved_by", rec["resolved_by"])
        if "resolved_within" in rec:
            if parse_duration_seconds(rec["resolved_within"]) is None:
                self._err("DSL123", "recovery.resolved_within",
                          f"invalid duration {rec['resolved_within']!r}",
                          hint="use 30s, 5m, 2h, or 1d")

    # ─── Top-level checks ────────────────────────────────────────────────
    def _check_top_level(self) -> None:
        # Required: id, name, severity, category, description, fixes
        for field_name in ("id", "name", "severity", "category", "description"):
            if not self.det.get(field_name):
                self._err("DSL001", field_name,
                          f"missing required field `{field_name}`")
        # severity must be a valid level
        sev = self.det.get("severity", "")
        if sev and sev.upper() not in VALID_SEVERITIES:
            self._err("DSL002", "severity",
                      f"invalid severity {sev!r}",
                      hint=f"valid: {', '.join(VALID_SEVERITIES)}")

        # Unknown top-level fields → warning (typo guard)
        for k in self.det:
            if k not in self.KNOWN_TOP_FIELDS:
                self._warn("DSL003", k,
                           f"unknown top-level field {k!r}",
                           hint=f"valid fields: "
                                f"{', '.join(sorted(self.KNOWN_TOP_FIELDS))}")

        # legacy patterns: must compile
        for i, pat in enumerate(self.det.get("patterns") or []):
            err = is_compilable_regex(str(pat))
            if err:
                self._err("DSL004", f"patterns[{i}]",
                          f"invalid regex: {err}",
                          hint="check escaping; in YAML, single-quote "
                               "the string to avoid backslash interpretation")

    # ─── detect: stage ──────────────────────────────────────────────────
    def _check_detect_stage(self) -> None:
        d = self.det["detect"]
        if not isinstance(d, dict):
            self._err("DSL011", "detect",
                      "`detect:` must be a mapping with one of "
                      "`match`, `burst`, or `correlate`")
            return
        keys = set(d.keys())
        ops = keys & {"match", "burst", "correlate", "unresolved"}
        if not ops:
            self._err("DSL012", "detect",
                      f"`detect:` must contain one of `match`, `burst`, "
                      f"`correlate`, `unresolved` — found {sorted(keys)}",
                      hint="see DSL_DESIGN.md for the operator catalog")
            return
        if len(ops) > 1:
            self._err("DSL013", "detect",
                      f"`detect:` has multiple operators: {sorted(ops)} "
                      "(only one allowed at this level)",
                      hint="combine via nested operators "
                           "(e.g. `correlate.left.match`)")
            return
        op = next(iter(ops))
        if op == "match":
            self._check_match("detect.match", d["match"])
        elif op == "burst":
            self._check_burst("detect.burst", d["burst"])
        elif op == "correlate":
            self._check_correlate("detect.correlate", d["correlate"])
        elif op == "unresolved":
            self._check_unresolved("detect.unresolved", d["unresolved"])

    def _collect_clause_regexes(self, clause: Any, out: List[str]) -> None:
        if isinstance(clause, str):
            out.append(clause)
        elif isinstance(clause, dict):
            if isinstance(clause.get("pattern"), str):
                out.append(clause["pattern"])
            for key in ("any_of", "all_of"):
                items = clause.get(key)
                if isinstance(items, list):
                    for sub in items:
                        self._collect_clause_regexes(sub, out)

    def _check_boolean_clause_items(self, path: str, items: Any, field_name: str) -> None:
        if not isinstance(items, list) or len(items) == 0:
            self._err("DSL022", f"{path}.{field_name}",
                      f"`{field_name}:` must be a non-empty list of regex strings or boolean clauses")
            return
        for i, item in enumerate(items):
            ipath = f"{path}.{field_name}[{i}]"
            if isinstance(item, str):
                err = is_compilable_regex(item)
                if err:
                    self._err("DSL024", ipath, f"invalid regex: {err}")
            elif isinstance(item, dict):
                self._check_nested_boolean_clause(ipath, item)
            else:
                self._err("DSL024", ipath,
                          f"`{field_name}` item must be a regex string or boolean clause mapping, "
                          f"got {type(item).__name__}")

    def _check_nested_boolean_clause(self, path: str, clause: Dict[str, Any]) -> None:
        for k in clause:
            if k not in self.KNOWN_BOOLEAN_CLAUSE_FIELDS:
                self._warn("DSL021", f"{path}.{k}",
                           f"unknown boolean clause field {k!r}",
                           hint=f"valid: {', '.join(sorted(self.KNOWN_BOOLEAN_CLAUSE_FIELDS))}")
        has_any = any(bool(clause.get(k)) for k in self.KNOWN_BOOLEAN_CLAUSE_FIELDS)
        if not has_any:
            self._err("DSL022", path,
                      "nested boolean clause must specify at least one of `pattern:`, `any_of:`, `all_of:`, or `not_any_of:`")
            return
        if clause.get("pattern") and (clause.get("any_of") or clause.get("all_of")):
            self._err("DSL023", path,
                      "`pattern:` is mutually exclusive with `any_of:` and `all_of:`")
        if clause.get("pattern"):
            if not isinstance(clause["pattern"], str):
                self._err("DSL024", f"{path}.pattern", "`pattern:` must be a regex string")
            else:
                err = is_compilable_regex(clause["pattern"])
                if err:
                    self._err("DSL024", f"{path}.pattern", f"invalid regex: {err}")
        for lkey in ("any_of", "all_of", "not_any_of"):
            if lkey in clause and clause[lkey] is not None:
                self._check_boolean_clause_items(path, clause[lkey], lkey)

    def _check_match(self, path: str, m: Any) -> None:
        if not isinstance(m, dict):
            self._err("DSL020", path, "`match:` must be a mapping")
            return
        # Unknown keys
        for k in m:
            if k not in self.KNOWN_MATCH_FIELDS:
                self._warn("DSL021", f"{path}.{k}",
                           f"unknown match field {k!r}",
                           hint=f"valid: {', '.join(sorted(self.KNOWN_MATCH_FIELDS))}")
        # Need at least one positive matcher: pattern, any_of, or all_of
        if not m.get("pattern") and not m.get("any_of") and not m.get("all_of"):
            self._err("DSL022", path,
                      "`match:` must specify `pattern:`, `any_of:`, or `all_of:`")
            return
        if m.get("pattern") and (m.get("any_of") or m.get("all_of")):
            self._err("DSL023", path,
                      "`pattern:` is mutually exclusive with `any_of:` and `all_of:`")
        if m.get("pattern"):
            err = is_compilable_regex(str(m["pattern"]))
            if err:
                self._err("DSL024", f"{path}.pattern",
                          f"invalid regex: {err}",
                          hint="single-quote the YAML string to "
                               "avoid backslash interpretation")
        for lkey in ("any_of", "all_of", "not_any_of"):
            if lkey in m and m[lkey] is not None:
                self._check_boolean_clause_items(path, m[lkey], lkey)
        # extract: { name: capture_group_int } — capture indices must be valid
        ext = m.get("extract")
        if ext is not None:
            if not isinstance(ext, dict):
                self._err("DSL025", f"{path}.extract",
                          "`extract:` must be a mapping of name → capture group index")
            else:
                # Validate against the maximum capture group count across positive regexes
                pats_to_check: List[str] = []
                self._collect_clause_regexes(m, pats_to_check)
                ngroups = 0
                min_ngroups: Optional[int] = None
                for pat in pats_to_check:
                    if pat:
                        try:
                            g = re.compile(str(pat)).groups
                            ngroups = max(ngroups, g)
                            min_ngroups = g if min_ngroups is None else min(min_ngroups, g)
                        except re.error:
                            pass
                for name, idx in ext.items():
                    self.declared_fields.add(name)
                    if not isinstance(idx, int):
                        self._err("DSL026", f"{path}.extract.{name}",
                                  f"capture group index must be an int, "
                                  f"got {type(idx).__name__}")
                        continue
                    if idx < 1 or idx > ngroups:
                        self._err("DSL027", f"{path}.extract.{name}",
                                  f"capture group {idx} out of range; "
                                  f"pattern has {ngroups} group(s)",
                                  hint="add () around the part of the regex "
                                       "you want to extract")
        # extract_record: { name: regex_with_capture }
        rec = m.get("extract_record")
        if rec is not None:
            if not isinstance(rec, dict):
                self._err("DSL028", f"{path}.extract_record",
                          "`extract_record:` must be a mapping of name → regex")
            else:
                for name, pat in rec.items():
                    self.declared_fields.add(name)
                    err = is_compilable_regex(str(pat))
                    if err:
                        self._err("DSL029", f"{path}.extract_record.{name}",
                                  f"invalid regex: {err}")
        # where:
        if m.get("where"):
            self._check_where(f"{path}.where", str(m["where"]))

    def _check_burst(self, path: str, b: Any) -> None:
        if not isinstance(b, dict):
            self._err("DSL030", path, "`burst:` must be a mapping")
            return
        for k in b:
            if k not in self.KNOWN_BURST_FIELDS:
                self._warn("DSL031", f"{path}.{k}",
                           f"unknown burst field {k!r}",
                           hint=f"valid: {', '.join(sorted(self.KNOWN_BURST_FIELDS))}")
        if "match" not in b:
            self._err("DSL032", path,
                      "`burst:` requires a nested `match:` block")
            return
        if "threshold" not in b:
            self._err("DSL033", path,
                      "`burst:` requires `threshold: <int>`")
        else:
            t = b["threshold"]
            if not isinstance(t, int) or t < 1:
                self._err("DSL034", f"{path}.threshold",
                          f"threshold must be a positive int, got {t!r}")
        if "window" not in b:
            self._err("DSL035", path,
                      "`burst:` requires `window: <duration>`",
                      hint="example: `window: 5m`")
        else:
            if parse_duration_seconds(b["window"]) is None:
                self._err("DSL036", f"{path}.window",
                          f"invalid duration {b['window']!r}",
                          hint="use 30s, 5m, 2h, or 1d")
        if "dedupe_within" in b:
            if parse_duration_seconds(b["dedupe_within"]) is None:
                self._err("DSL037", f"{path}.dedupe_within",
                          f"invalid duration {b['dedupe_within']!r}")
        self._check_match(f"{path}.match", b["match"])
        if "group_by" in b and b["group_by"] is not None:
            gb = [b["group_by"]] if isinstance(b["group_by"], str) else list(b["group_by"])
            for g_field in gb:
                if str(g_field) not in self.declared_fields:
                    self._err("DSL038", f"{path}.group_by",
                              f"`group_by` references undeclared field {g_field!r}",
                              hint="declare it in `match.extract` or `match.extract_record`")

    def _check_correlate(self, path: str, c: Any) -> None:
        if not isinstance(c, dict):
            self._err("DSL040", path, "`correlate:` must be a mapping")
            return
        for k in c:
            if k not in self.KNOWN_CORRELATE_FIELDS:
                self._warn("DSL041", f"{path}.{k}",
                           f"unknown correlate field {k!r}",
                           hint=f"valid: {', '.join(sorted(self.KNOWN_CORRELATE_FIELDS))}")
        if "left" not in c:
            self._err("DSL042", path,
                      "`correlate:` requires `left:` operand")
        else:
            self._check_match_or_op(f"{path}.left", c["left"], side="left")
        if "right" not in c:
            self._err("DSL043", path,
                      "`correlate:` requires `right:` operand")
        else:
            self._check_match_or_op(f"{path}.right", c["right"], side="right")
        if "threshold" not in c:
            self._err("DSL044", path,
                      "`correlate:` requires `threshold: <int>`")
        if "within" in c:
            if parse_duration_seconds(c["within"]) is None:
                self._err("DSL045", f"{path}.within",
                          f"invalid duration {c['within']!r}")
        if "where" in c:
            self._check_where(f"{path}.where", str(c["where"]))
            # DSL072: left.*/right.* refs must resolve to fields the side
            # actually declares (extract/extract_record) or the builtin `ts`.
            # Without this, a typo'd or undeclared field silently evaluates
            # False at runtime and the detection never fires (the MAC-054
            # post-resume rollup shipped with exactly this bug).
            from .expression import parse_where, collect_field_refs, WhereParseError
            def _side_fields(op):
                m = (op or {}).get("match") or {}
                fields = set(m.get("extract") or {}) | set(m.get("extract_record") or {})
                fields.add("ts")
                return fields
            try:
                refs = collect_field_refs(parse_where(str(c["where"])))
            except WhereParseError:
                refs = []  # DSL070 already reported by _check_where
            for parts in refs:
                if parts[0] in ("left", "right") and len(parts) > 1:
                    allowed = _side_fields(c.get(parts[0]))
                    if parts[1] not in allowed:
                        self._err("DSL072", f"{path}.where",
                                  f"`where:` references {'.'.join(parts)!r} but the "
                                  f"{parts[0]} side declares no field {parts[1]!r}",
                                  hint=f"declare it via extract/extract_record on the "
                                       f"{parts[0]} side, or use the builtin `ts`; "
                                       f"available: {', '.join(sorted(allowed))}")
        if "presence_gate" in c and not isinstance(c["presence_gate"], bool):
            self._err("DSL047", f"{path}.presence_gate",
                      f"`presence_gate:` must be a boolean, got {c['presence_gate']!r}")
        # Static cost analysis: O(N²) self-join with no within: and no
        # group_by/where filtering is dangerous on large bundles
        if ("within" not in c
                and "where" not in c
                and not c.get("presence_gate")):
            self._warn("DSL046", path,
                       "`correlate:` has neither `within:` nor `where:` — "
                       "this is an O(N²) self-join with no filtering",
                       hint="add `within: 60s` to bound the temporal join "
                            "or `where:` to filter the cross-product")

    def _check_unresolved(self, path: str, u: Any) -> None:
        if not isinstance(u, dict):
            self._err("DSL110", path, "`unresolved:` must be a mapping")
            return
        for k in u:
            if k not in self.KNOWN_UNRESOLVED_FIELDS:
                self._warn("DSL111", f"{path}.{k}",
                           f"unknown unresolved field {k!r}",
                           hint=f"valid: {', '.join(sorted(self.KNOWN_UNRESOLVED_FIELDS))}")
        if "condition" not in u:
            self._err("DSL112", path,
                      "`unresolved:` requires `condition:` block")
        else:
            self._check_match_or_op(f"{path}.condition", u["condition"])
        if "resolved_by" not in u:
            self._err("DSL113", path,
                      "`unresolved:` requires `resolved_by:` block")
        else:
            self._check_match_or_op(f"{path}.resolved_by", u["resolved_by"])
        if "resolved_within" in u:
            if parse_duration_seconds(u["resolved_within"]) is None:
                self._err("DSL114", f"{path}.resolved_within",
                          f"invalid duration {u['resolved_within']!r}",
                          hint="use 30s, 5m, 2h, or 1d")
        if "threshold" in u:
            t = u["threshold"]
            if not isinstance(t, int) or t < 1:
                self._err("DSL115", f"{path}.threshold",
                          f"threshold must be a positive int, got {t!r}")

    def _check_match_or_op(self, path: str, val: Any, side: str = "") -> None:
        """A correlate operand can be a `match:` (most common) or a nested
        burst/correlate. We recursively validate."""
        if not isinstance(val, dict):
            self._err("DSL050", path,
                      "operand must be a mapping containing `match:`, "
                      "`burst:`, or `correlate:`")
            return
        if "match" in val:
            self._check_match(f"{path}.match", val["match"])
        elif "burst" in val:
            self._check_burst(f"{path}.burst", val["burst"])
        elif "correlate" in val:
            self._check_correlate(f"{path}.correlate", val["correlate"])
        else:
            self._err("DSL051", path,
                      "operand must contain `match:`, `burst:`, or `correlate:`")

    # ─── enrich: stage ──────────────────────────────────────────────────
    def _check_enrich_stage(self) -> None:
        e = self.det["enrich"]
        if not isinstance(e, dict):
            self._err("DSL060", "enrich",
                      "`enrich:` must be a mapping")
            return
        for k in e:
            if k not in self.KNOWN_ENRICH_FIELDS:
                self._warn("DSL061", f"enrich.{k}",
                           f"unknown enrich field {k!r}",
                           hint=f"valid: {', '.join(sorted(self.KNOWN_ENRICH_FIELDS))}")
        # counters: { name: regex }
        counters = e.get("counters") or {}
        if not isinstance(counters, dict):
            self._err("DSL062", "enrich.counters",
                      "`counters:` must be a mapping of name → regex")
        else:
            for name, pat in counters.items():
                err = is_compilable_regex(str(pat))
                if err:
                    self._err("DSL063", f"enrich.counters.{name}",
                              f"invalid regex: {err}")
        # extract_first: { name: { from: regex, as: { ... } } }
        ef = e.get("extract_first") or {}
        if not isinstance(ef, dict):
            self._err("DSL064", "enrich.extract_first",
                      "`extract_first:` must be a mapping")
        else:
            for name, spec in ef.items():
                if not isinstance(spec, dict):
                    self._err("DSL065", f"enrich.extract_first.{name}",
                              "spec must be a mapping with `from:` and `as:`")
                    continue
                if "from" not in spec:
                    self._err("DSL066", f"enrich.extract_first.{name}",
                              "missing `from: <regex>`")
                else:
                    err = is_compilable_regex(str(spec["from"]))
                    if err:
                        self._err("DSL067",
                                  f"enrich.extract_first.{name}.from",
                                  f"invalid regex: {err}")
                if "as" not in spec or not isinstance(spec["as"], dict):
                    self._err("DSL068", f"enrich.extract_first.{name}",
                              "`as:` must be a mapping of "
                              "field-name → capture-group-int")
        # stats: must be from VALID_STATS
        for s in e.get("stats") or []:
            if s not in VALID_STATS:
                self._err("DSL069", f"enrich.stats[{s}]",
                          f"unknown stat {s!r}",
                          hint=f"valid: {', '.join(VALID_STATS)}")

        # aggregate: { name: { match?, group_by, as, top?, normalize? } }
        agg = e.get("aggregate") or {}
        if not isinstance(agg, dict):
            self._err("DSL080", "enrich.aggregate",
                      "`aggregate:` must be a mapping of name → spec")
        else:
            for name, spec in agg.items():
                self._check_aggregate_entry(
                    f"enrich.aggregate.{name}", spec)

        # state_machine
        if "state_machine" in e:
            self._check_state_machine("enrich.state_machine",
                                      e["state_machine"])

        # collect_unique
        cu = e.get("collect_unique") or {}
        if cu and not isinstance(cu, dict):
            self._err("DSL090", "enrich.collect_unique",
                      "`collect_unique:` must be a mapping of name → spec")
        else:
            for name, spec in cu.items():
                self._check_collect_unique_entry(
                    f"enrich.collect_unique.{name}", spec)

    def _check_aggregate_entry(self, path: str, spec: Any) -> None:
        if not isinstance(spec, dict):
            self._err("DSL081", path,
                      "aggregate entry must be a mapping")
            return
        for k in spec:
            if k not in self.KNOWN_AGGREGATE_FIELDS:
                self._warn("DSL082", f"{path}.{k}",
                           f"unknown aggregate field {k!r}",
                           hint=f"valid: "
                                f"{', '.join(sorted(self.KNOWN_AGGREGATE_FIELDS))}")
        # If a per-aggregate match: is supplied, validate it like any match
        if "match" in spec:
            self._check_match(f"{path}.match", spec["match"])
        # group_by must be a list of strings
        gb = spec.get("group_by")
        if gb is not None and not (isinstance(gb, list)
                                   and all(isinstance(x, str) for x in gb)):
            self._err("DSL083", f"{path}.group_by",
                      "`group_by:` must be a list of field names",
                      hint="example: `group_by: [dst_ip, dst_port]`")
        # as: must be a known aggregate kind
        kind = spec.get("as")
        if kind is not None and kind not in self.VALID_AGGREGATE_KINDS:
            self._err("DSL084", f"{path}.as",
                      f"unknown aggregate kind {kind!r}",
                      hint=f"valid: {', '.join(self.VALID_AGGREGATE_KINDS)}")
        # top: must be a positive int
        top = spec.get("top")
        if top is not None and not (isinstance(top, int) and top > 0):
            self._err("DSL085", f"{path}.top",
                      f"`top:` must be a positive int, got {top!r}")
        # normalize: { field: kind }
        norm = spec.get("normalize")
        if norm is not None:
            if not isinstance(norm, dict):
                self._err("DSL086", f"{path}.normalize",
                          "`normalize:` must be a mapping of "
                          "field-name → normalizer-kind")
            else:
                for field_name, kind in norm.items():
                    if kind not in self.VALID_NORMALIZERS:
                        self._err("DSL087", f"{path}.normalize.{field_name}",
                                  f"unknown normalizer {kind!r}",
                                  hint=f"valid: "
                                       f"{', '.join(self.VALID_NORMALIZERS)}")
        # where: applies to the aggregate's row source
        if "where" in spec:
            self._check_where(f"{path}.where", str(spec["where"]))

    def _check_state_machine(self, path: str, spec: Any) -> None:
        if not isinstance(spec, dict):
            self._err("DSL091", path,
                      "`state_machine:` must be a mapping")
            return
        for k in spec:
            if k not in self.KNOWN_STATE_MACHINE_FIELDS:
                self._warn("DSL092", f"{path}.{k}",
                           f"unknown state_machine field {k!r}",
                           hint=f"valid: "
                                f"{', '.join(sorted(self.KNOWN_STATE_MACHINE_FIELDS))}")
        if "state_field" not in spec:
            self._err("DSL093", path,
                      "`state_machine:` requires `state_field:` "
                      "(name of the extracted field holding the "
                      "current state)")
        elif spec["state_field"] not in self.declared_fields:
            self._warn("DSL094", f"{path}.state_field",
                       f"state_field {spec['state_field']!r} is not "
                       f"declared in any extract block",
                       hint="add it via "
                            "`detect.match.extract: { %s: <group_num> }`"
                            % spec["state_field"])
        bs = spec.get("bad_states")
        if bs is not None and not (isinstance(bs, list)
                                   and all(isinstance(s, str) for s in bs)):
            self._err("DSL095", f"{path}.bad_states",
                      "`bad_states:` must be a list of state-name strings")
        comp = spec.get("compute") or []
        if not isinstance(comp, list):
            self._err("DSL096", f"{path}.compute",
                      "`compute:` must be a list of metric names")
        else:
            for c in comp:
                if c not in self.VALID_STATE_MACHINE_COMPUTES:
                    self._err("DSL097", f"{path}.compute[{c}]",
                              f"unknown compute metric {c!r}",
                              hint=f"valid: "
                                   f"{', '.join(self.VALID_STATE_MACHINE_COMPUTES)}")

    def _check_collect_unique_entry(self, path: str, spec: Any) -> None:
        if not isinstance(spec, dict):
            self._err("DSL100", path,
                      "collect_unique entry must be a mapping")
            return
        for k in spec:
            if k not in self.KNOWN_COLLECT_UNIQUE_FIELDS:
                self._warn("DSL101", f"{path}.{k}",
                           f"unknown collect_unique field {k!r}",
                           hint=f"valid: "
                                f"{', '.join(sorted(self.KNOWN_COLLECT_UNIQUE_FIELDS))}")
        if "match" not in spec:
            self._err("DSL102", path,
                      "collect_unique entry requires `match:`")
        else:
            self._check_match(f"{path}.match", spec["match"])
        strip = spec.get("strip")
        if strip is not None and strip not in self.VALID_COLLECT_STRIP_KINDS:
            self._err("DSL103", f"{path}.strip",
                      f"unknown strip kind {strip!r}",
                      hint=f"valid: "
                           f"{', '.join(self.VALID_COLLECT_STRIP_KINDS)}")
        for fld in ("max", "max_length"):
            v = spec.get(fld)
            if v is not None and not (isinstance(v, int) and v > 0):
                self._err("DSL104", f"{path}.{fld}",
                          f"`{fld}:` must be a positive int")

    # ─── where: parsing ──────────────────────────────────────────────────
    def _check_where(self, path: str, source: str) -> None:
        # Lazy import — keeps module loadable even if expression.py errors
        from .expression import parse_where, collect_field_refs, WhereParseError
        try:
            ast = parse_where(source)
        except WhereParseError as e:
            self._err("DSL070", path,
                      f"invalid `where:` expression: {e}")
            return
        # All field refs must reference declared fields OR be free variables
        # (the engine binds those at runtime). For correlate, allow `left.*`
        # and `right.*`.
        refs = collect_field_refs(ast)
        for parts in refs:
            top = parts[0]
            if top in ("left", "right"):
                # Correlate context — runtime resolution
                continue
            if top not in self.declared_fields:
                self._warn("DSL071", path,
                           f"`where:` references field {'.'.join(parts)!r} "
                           f"which isn't declared in any extract block "
                           f"(declared so far: {sorted(self.declared_fields) or 'none'})",
                           hint="add the field via "
                                "`extract: {%s: <group_num>}` or "
                                "`extract_record: {%s: <regex>}`"
                                % (top, top))

    # ─── Diagnostic helpers ──────────────────────────────────────────────
    def _err(self, code: str, path: str, msg: str, hint: str = "") -> None:
        self.issues.append(Issue(code, "error", self.det_id, path, msg, hint))

    def _warn(self, code: str, path: str, msg: str, hint: str = "") -> None:
        self.issues.append(Issue(code, "warning", self.det_id, path, msg, hint))


# ─────────────────────────────────────────────────────────────────────────────
#  File-level entry point
# ─────────────────────────────────────────────────────────────────────────────

def lint_yaml_file(path: str) -> List[Issue]:
    """Load a detections YAML file and validate every detection in it."""
    import yaml
    issues: List[Issue] = []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except yaml.YAMLError as e:
        issues.append(Issue("DSL000", "error", "<file>", "<root>",
                            f"YAML parse error: {e}"))
        return issues
    if not isinstance(data, list):
        issues.append(Issue("DSL000", "error", "<file>", "<root>",
                            "file must contain a YAML list of detections"))
        return issues
    for det in data:
        if not isinstance(det, dict):
            issues.append(Issue("DSL000", "error", "<file>", "<root>",
                                f"non-mapping entry: {type(det).__name__}"))
            continue
        v = DetectionValidator(det, filename=path)
        issues.extend(v.validate())
    return issues
