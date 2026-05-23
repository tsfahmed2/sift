"""
Detection DSL engine — runtime evaluator for compiled detection specs.

This module implements the operators surfaced by Phase B (linter) and
validated by Phase C (extractor translations). Operators are built
incrementally:

  Step 1 (DONE):   match
  Step 2 (next):   enrich.counters + enrich.extract_first
  Step 3:          burst (with dedupe_within + built-in stats)
  Step 4:          enrich.aggregate (with normalize, top, group_by, where)
  Step 5:          enrich.state_machine
  Step 6:          correlate (with where + within)
  Step 7:          enrich.collect_unique + enrich.rate

Each operator is a pure function: spec dict + input event stream → output
data. No global state, no side effects. The legacy detection scanner
remains the default; detections with a `detect:` block opt in to this
engine.

The engine produces shapes compatible with the legacy `Finding`
constructor so the rest of Sift (renderers, evidence_window,
investigation correlator) doesn't change.
"""

from __future__ import annotations

import datetime
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from .expression import parse_where, evaluate as eval_expr, Node


# ─────────────────────────────────────────────────────────────────────────────
#  Common types
# ─────────────────────────────────────────────────────────────────────────────

# An event is the smallest unit the engine matches against. Sift currently
# generates events from two sources:
#
#   1. The line scanner (LogCollector) → (source_path, line_text)
#   2. Trace parsers (TraceEvent objects)
#
# To keep the engine uniform we wrap both into the same shape.

@dataclass(slots=True)
class Event:
    """A single event the engine can match against.

    For line-scanned text events: `source` is the source file path,
    `text` is the line, `timestamp` may be None if the line has no
    parseable timestamp, `record_text` is None (each line is its own
    record).

    For trace events: `source` is the trace file path, `text` is the
    rendered headline + message, `timestamp` is the parsed event time,
    `record_text` may be the multi-line block (DART, psblock) the
    event came from — used for `extract_record`.

    `slots=True` cuts per-instance memory from ~80 to ~50 bytes —
    matters when materializing 10M+ events in `lines_to_events()`.
    On a multi-GB log corpus this saves several hundred MB of RSS.
    """
    source: str
    text: str
    timestamp: Optional[datetime.datetime] = None
    record_text: Optional[str] = None
    # The trace event itself (TraceEvent), if applicable. Some operators
    # need access to fields like provider/event_id/level.
    raw: Any = None
    # Index in the original event stream — useful for stable sorting
    # and for the engine's downstream operators that need to cross-
    # reference matches.
    index: int = 0


@dataclass
class MatchResult:
    """One event that matched a `match:` spec, with any extracted fields."""
    event: Event
    fields: Dict[str, Any] = field(default_factory=dict)


# ─────────────────────────────────────────────────────────────────────────────
#  Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _basename(path: str) -> str:
    """Extract the filename component (handle both / and \\ separators)."""
    return path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]


def _compile_pattern(pat: Any, flags: int = re.IGNORECASE) -> re.Pattern:
    """Compile a YAML-loaded pattern. Default IGNORECASE matches the
    legacy scanner's behavior. Raises re.error on failure (linter
    should have caught these already).
    """
    return re.compile(str(pat), flags)


def _compile_match_patterns(spec: Dict[str, Any]) -> List[re.Pattern]:
    """`match:` spec → list of compiled regexes.
    A spec has either `pattern: regex` or `any_of: [regex, ...]`.
    """
    if spec.get("pattern"):
        return [_compile_pattern(spec["pattern"])]
    return [_compile_pattern(p) for p in (spec.get("any_of") or [])]


def _compile_source_filters(spec: Dict[str, Any]) -> List[re.Pattern]:
    """`sources:` is a list of glob-ish or regex patterns matched against
    the basename of each event's source path. We compile them as regex
    (the linter accepts anything compilable).
    """
    out: List[re.Pattern] = []
    for s in spec.get("sources") or []:
        # Treat YAML strings as regex patterns. Most existing detection
        # YAMLs use names like "ZSATunnel.*\\.log" already.
        try:
            out.append(_compile_pattern(s))
        except re.error:
            # Fallback: literal substring match
            out.append(re.compile(re.escape(str(s)), re.IGNORECASE))
    return out


def _source_matches(filters: List[re.Pattern], event_source: str) -> bool:
    """No filters → match anything. Else any filter matching the basename
    OR full path counts."""
    if not filters:
        return True
    base = _basename(event_source)
    return any(f.search(base) or f.search(event_source) for f in filters)


def _apply_extract(pattern: re.Pattern, match_obj: re.Match,
                   extract_spec: Optional[Dict[str, int]]) -> Dict[str, Any]:
    """Pull named fields from a regex match. The extract spec maps
    field-name → 1-based capture-group index."""
    if not extract_spec:
        return {}
    out: Dict[str, Any] = {}
    for name, idx in extract_spec.items():
        try:
            out[name] = match_obj.group(int(idx))
        except (IndexError, ValueError):
            out[name] = None
    return out


def _apply_extract_record(record_text: Optional[str], event_text: str,
                          extract_record_spec: Optional[Dict[str, str]]
                          ) -> Dict[str, Any]:
    """Pull fields from the WHOLE record this event belongs to (not just
    the matched line). Falls back to the event's own text when the
    parser didn't supply record context.
    """
    if not extract_record_spec:
        return {}
    haystack = record_text if record_text is not None else event_text
    out: Dict[str, Any] = {}
    for name, regex_str in extract_record_spec.items():
        try:
            m = re.search(str(regex_str), haystack)
        except re.error:
            out[name] = None
            continue
        if m and m.groups():
            out[name] = m.group(1)
        elif m:
            out[name] = m.group(0)
        else:
            out[name] = None
    return out


# ─────────────────────────────────────────────────────────────────────────────
#  Step 1 — match operator
# ─────────────────────────────────────────────────────────────────────────────

def evaluate_match(spec: Dict[str, Any],
                   events: Iterable[Event]) -> List[MatchResult]:
    """Evaluate a `match:` spec against a stream of events.

    Returns the events that matched, with extracted fields and the
    where: filter applied. Order is preserved.

    Spec shape:
        match:
          pattern: <regex>           # OR any_of: [...]
          any_of: [<regex>, ...]
          sources: [<regex>, ...]    # optional source filter
          extract: { name: group_idx, ... }
          extract_record: { name: regex_with_capture, ... }
          where: <expression>
          threshold: <int>           # informational; doesn't affect match()
    """
    if not isinstance(spec, dict):
        return []

    patterns = _compile_match_patterns(spec)
    if not patterns:
        return []

    src_filters = _compile_source_filters(spec)
    extract_spec = spec.get("extract") or {}
    extract_record_spec = spec.get("extract_record") or {}

    where_ast: Optional[Node] = None
    where_src = spec.get("where")
    if where_src:
        try:
            where_ast = parse_where(str(where_src))
        except Exception:
            # Linter would have caught this; defensive at runtime.
            where_ast = None

    results: List[MatchResult] = []
    for ev in events:
        # Source filter
        if not _source_matches(src_filters, ev.source):
            continue
        # Pattern match — first hit wins (for any_of)
        match_obj: Optional[re.Match] = None
        winning_pat: Optional[re.Pattern] = None
        for pat in patterns:
            m = pat.search(ev.text)
            if m:
                match_obj = m
                winning_pat = pat
                break
        if not match_obj:
            continue

        # Build extracted fields
        fields = _apply_extract(winning_pat, match_obj, extract_spec)
        record_fields = _apply_extract_record(
            ev.record_text, ev.text, extract_record_spec)
        # Record-level fields override line-level on conflict (record is
        # the authoritative source when both apply)
        all_fields = {**fields, **record_fields}

        # where: predicate — evaluated with extracted fields as the
        # context dict. Bare field references resolve against this dict
        # (no `left.`/`right.` prefix here — that's correlate-only).
        if where_ast is not None:
            try:
                if not bool(eval_expr(where_ast, all_fields)):
                    continue
            except Exception:
                # Skip events where the where: expression errors out.
                # The linter validates syntax; runtime errors here are
                # almost always missing fields (extract didn't capture
                # anything). Treat as "predicate failed".
                continue

        results.append(MatchResult(event=ev, fields=all_fields))

    return results


# ─────────────────────────────────────────────────────────────────────────────
#  Timestamp extraction — burst/correlate need event timestamps; line-scanner
#  events arrive without them, so we extract from the line text.
# ─────────────────────────────────────────────────────────────────────────────

# Common timestamp shapes seen in Zscaler / Cisco / Windows logs.
_TS_PATTERNS = [
    # 2026-04-27 16:19:06.645301
    (re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?)"),
     "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"),
    # 04/27/2026 16:19:06
    (re.compile(r"(\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2})"),
     "%m/%d/%Y %H:%M:%S", None),
]


def _extract_event_timestamp(ev: Event) -> Optional[datetime.datetime]:
    """Resolve the event's effective timestamp.

    Order: event.timestamp (if set by parser) → regex-extract from event.text.
    Returns None if no timestamp is recoverable.
    """
    if ev.timestamp is not None:
        return ev.timestamp
    text = ev.text or ""
    for pat, fmt_a, fmt_b in _TS_PATTERNS:
        m = pat.search(text)
        if not m:
            continue
        s = m.group(1).replace("T", " ")
        for fmt in (fmt_a, fmt_b):
            if not fmt:
                continue
            try:
                return datetime.datetime.strptime(s, fmt)
            except (ValueError, TypeError):
                continue
    return None


def _populate_timestamps(matches: List[MatchResult]) -> None:
    """Mutate each MatchResult's underlying event to fill in `timestamp`
    if it's missing, and to strip tzinfo so cross-format detections can
    compare timestamps without crashing.

    A single detection can match across log formats with different tz
    conventions — e.g. CSC-011 fires on AnyConnectVPN.txt (DART format,
    tz-naive) AND AnyConnectVPN.evtx (Windows event format, tz-aware
    UTC). Mixing the two raises ``TypeError: can't compare offset-naive
    and offset-aware datetimes`` from any sort/subtract. Forcing all
    timestamps to naive (wall-clock preserved) keeps the detection
    pipeline consistent.

    Note: timestamp population is idempotent — events that already had
    a non-tz-naive timestamp simply have their tzinfo stripped here on
    first visit, and stay naive thereafter.
    """
    for m in matches:
        ev = m.event
        if ev.timestamp is None:
            ev.timestamp = _extract_event_timestamp(ev)
        if ev.timestamp is not None and ev.timestamp.tzinfo is not None:
            ev.timestamp = ev.timestamp.replace(tzinfo=None)


# ─────────────────────────────────────────────────────────────────────────────
#  Step 2 — enrich.counters + enrich.extract_first
# ─────────────────────────────────────────────────────────────────────────────

def evaluate_enrich_counters(spec: Dict[str, str],
                             matches: List[MatchResult]) -> Dict[str, int]:
    """Per-event regex tally. `spec` maps counter-name → regex; the result
    is counter-name → number of MatchResult.event.text that match the
    regex.

    Used by NCSI-001 (probe_failures vs probe_successes), VPN-004
    (route_failures, dual_stack_detections, ...), MDM-001
    (total_failures, delete_operations), etc.
    """
    if not isinstance(spec, dict) or not spec:
        return {}
    compiled: Dict[str, re.Pattern] = {}
    for name, pat in spec.items():
        try:
            compiled[name] = _compile_pattern(pat)
        except re.error:
            # Linter validates these at load time; skip at runtime.
            continue
    out = {name: 0 for name in compiled}
    for m in matches:
        for name, pat in compiled.items():
            if pat.search(m.event.text):
                out[name] += 1
    return out


def evaluate_enrich_extract_first(
        spec: Dict[str, Dict[str, Any]],
        matches: List[MatchResult]) -> Dict[str, Dict[str, Any]]:
    """Walk matches in order; for each name, capture the FIRST event
    whose `from:` regex matches and emit the named fields per `as:`.

    Spec shape:
        extract_first:
          anyconnect_iface:
            from:  '<regex with N capture groups>'
            as:    { ip: 1, ipv6: 2, service: 3, interface: 4 }

    Output:
        { anyconnect_iface: { ip: ..., ipv6: ..., service: ..., interface: ... } }

    Names without any matching event are absent from the output (so
    downstream renderers can distinguish "we tried and didn't find" via
    `if not result.get('anyconnect_iface')`).
    """
    if not isinstance(spec, dict) or not spec:
        return {}
    # Pre-compile all the patterns
    compiled: Dict[str, Tuple[re.Pattern, Dict[str, int]]] = {}
    for name, sub in spec.items():
        if not isinstance(sub, dict) or not sub.get("from"):
            continue
        try:
            pat = _compile_pattern(sub["from"])
        except re.error:
            continue
        as_map = sub.get("as") or {}
        if not isinstance(as_map, dict):
            continue
        compiled[name] = (pat, {k: int(v) for k, v in as_map.items()
                                 if isinstance(v, (int, str))
                                 and str(v).isdigit()})
    found: Dict[str, Dict[str, Any]] = {}
    for m in matches:
        # Stop early if every name is already filled
        if len(found) == len(compiled):
            break
        for name, (pat, as_map) in compiled.items():
            if name in found:
                continue
            mo = pat.search(m.event.text)
            if not mo:
                continue
            row: Dict[str, Any] = {}
            for field_name, group_idx in as_map.items():
                try:
                    row[field_name] = mo.group(group_idx)
                except (IndexError, ValueError):
                    row[field_name] = None
            # Strip leading/trailing whitespace from string captures —
            # near-universal expectation when extracting from log lines.
            for k, v in list(row.items()):
                if isinstance(v, str):
                    row[k] = v.strip()
            found[name] = row
    return found


def evaluate_enrich_extract_each(
        spec: List[Dict[str, Any]],
        matches: List[MatchResult]) -> Dict[str, List[Dict[str, Any]]]:
    """Walk matches; for each spec entry, collect EVERY matching event's
    captures into a list. Output keyed by the spec entry's index (or
    `name` field if provided).

    Spec is a list of dicts; each dict has `pattern` and `as:` like
    extract_first, plus optional `name` for the result key. Used by
    detections that need to enumerate every occurrence (e.g. listing
    all PROXY targets in a PAC file, all WiFi profile names from a
    DM sync stream). Most current translations route through
    enrich.aggregate instead — extract_each remains as a low-cardinality
    enumerator for cases where you want raw items rather than a tally.
    """
    if not isinstance(spec, list) or not spec:
        return {}
    out: Dict[str, List[Dict[str, Any]]] = {}
    for i, entry in enumerate(spec):
        if not isinstance(entry, dict) or not entry.get("pattern"):
            continue
        try:
            pat = _compile_pattern(entry["pattern"])
        except re.error:
            continue
        as_map = entry.get("as") or {}
        if not isinstance(as_map, dict):
            continue
        name = entry.get("name") or f"item_{i}"
        rows: List[Dict[str, Any]] = []
        for m in matches:
            mo = pat.search(m.event.text)
            if not mo:
                continue
            row: Dict[str, Any] = {}
            for field_name, group_idx in as_map.items():
                try:
                    row[field_name] = mo.group(int(group_idx))
                except (IndexError, ValueError, TypeError):
                    row[field_name] = None
            for k, v in list(row.items()):
                if isinstance(v, str):
                    row[k] = v.strip()
            rows.append(row)
        if rows:
            out[name] = rows
    return out


def evaluate_enrich(enrich_spec: Dict[str, Any],
                    matches: List[MatchResult]) -> Dict[str, Any]:
    """Run an entire `enrich:` block, dispatching to each sub-operator.
    Returns a flat dict combining all sub-operator outputs.

    Currently implements: counters, extract_first, extract_each.
    Steps 4-7 add: aggregate, state_machine, collect_unique, rate, stats.
    """
    if not isinstance(enrich_spec, dict) or not enrich_spec:
        return {}
    out: Dict[str, Any] = {}

    # counters: flat counter-name → int dict — merge directly
    counters = evaluate_enrich_counters(
        enrich_spec.get("counters") or {}, matches)
    if counters:
        out["counters"] = counters

    # extract_first: name → {fields...}
    ef = evaluate_enrich_extract_first(
        enrich_spec.get("extract_first") or {}, matches)
    if ef:
        out["extract_first"] = ef

    # extract_each: name → [{fields...}, ...]
    ee = evaluate_enrich_extract_each(
        enrich_spec.get("extract_each") or [], matches)
    if ee:
        out["extract_each"] = ee

    # stats: built-in aggregations (step 3)
    stats = evaluate_enrich_stats(
        enrich_spec.get("stats") or [], matches)
    if stats:
        out["stats"] = stats

    # aggregate: group_by + count + top + normalize (step 4)
    agg = evaluate_enrich_aggregate(
        enrich_spec.get("aggregate") or {}, matches)
    if agg:
        out["aggregate"] = agg

    # state_machine: time-based per-state durations + outage tracking (step 5)
    sm_spec = enrich_spec.get("state_machine")
    if isinstance(sm_spec, dict):
        sm = evaluate_enrich_state_machine(sm_spec, matches)
        if sm:
            out["state_machine"] = sm

    # collect_unique: dedup distinct messages (step 7)
    cu = evaluate_enrich_collect_unique(
        enrich_spec.get("collect_unique") or {}, matches)
    if cu:
        out["collect_unique"] = cu

    # rate: time-bucketed rate aggregations (step 7)
    rate = evaluate_enrich_rate(
        enrich_spec.get("rate") or {}, matches)
    if rate:
        out["rate"] = rate

    return out


# ─────────────────────────────────────────────────────────────────────────────
#  Step 3 — burst operator (sliding window + dedupe_within + group_by) + stats
# ─────────────────────────────────────────────────────────────────────────────

def _parse_duration(s: Any) -> Optional[float]:
    """Parse '5m' / '30s' / '2h' / '1d' / numeric seconds → seconds.
    Returns None on invalid input."""
    if isinstance(s, (int, float)):
        return float(s)
    if not isinstance(s, str):
        return None
    s = s.strip()
    m = re.match(r"^\s*(\d+(?:\.\d+)?)\s*([smhd])\s*$", s)
    if not m:
        return None
    n = float(m.group(1))
    return n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def _dedupe_within(matches: List[MatchResult],
                   window_sec: float) -> List[MatchResult]:
    """Collapse matches whose timestamps are within `window_sec` of the
    most recent KEPT match. Preserves chronological order. Matches
    without a timestamp are kept as-is (no temporal info to dedupe on).

    This is what CSC-009 needs: one reconnect cycle emits four trigger
    phrases over a few seconds; without dedupe we'd count one cycle as
    four bursts.
    """
    if window_sec <= 0:
        return list(matches)
    out: List[MatchResult] = []
    last_kept_ts: Optional[datetime.datetime] = None
    # Walk in chronological order — assume input is already sorted by ts
    for m in matches:
        ts = m.event.timestamp
        if ts is None:
            out.append(m)
            continue
        if last_kept_ts is None or (ts - last_kept_ts).total_seconds() >= window_sec:
            out.append(m)
            last_kept_ts = ts
        # else: dropped (within dedupe window of previous)
    return out


def _group_key(fields: Dict[str, Any], group_by: List[str]) -> Tuple:
    """Build a stable hashable key from extracted fields per group_by spec.
    Missing fields contribute None — events with all-None group keys still
    group together (degenerate case)."""
    return tuple(fields.get(g) for g in group_by)


def _max_count_in_window(timestamps: List[datetime.datetime],
                         window_sec: float) -> int:
    """Sliding-window max occupancy. Given sorted timestamps, return the
    maximum number of timestamps within any contiguous `window_sec`
    range. O(n) using a two-pointer technique.
    """
    if not timestamps:
        return 0
    if window_sec <= 0:
        return len(timestamps)
    left = 0
    max_count = 0
    for right in range(len(timestamps)):
        # Slide left forward while window > window_sec
        while ((timestamps[right] - timestamps[left]).total_seconds()
               > window_sec):
            left += 1
        cur = right - left + 1
        if cur > max_count:
            max_count = cur
    return max_count


def evaluate_burst(spec: Dict[str, Any],
                   events: Iterable[Event]) -> Tuple[List[MatchResult], bool, Dict[str, Any]]:
    """Evaluate a `burst:` operator.

    Returns (matches_after_dedupe, fired, diagnostics).

    Algorithm:
      1. Run the inner match operator → raw matches.
      2. Populate timestamps from event.text where missing.
      3. Sort by timestamp.
      4. Apply `dedupe_within:` (collapse repeats within N seconds).
      5. If `group_by:` is set, partition by extracted-field key and
         evaluate per-group sliding windows. Burst fires if ANY group
         meets threshold.
      6. Else, evaluate one global sliding window.

    Spec shape:
        burst:
          match: <MatchOp>
          threshold: <int>
          window: <duration>            # required
          dedupe_within: <duration>     # optional
          group_by: [<field_name>, ...] # optional
    """
    diag: Dict[str, Any] = {"max_in_window": 0, "groups": {}}
    if not isinstance(spec, dict):
        return [], False, diag

    inner_match = spec.get("match")
    if not isinstance(inner_match, dict):
        return [], False, diag

    threshold = int(spec.get("threshold", 1))
    window_sec = _parse_duration(spec.get("window"))
    dedupe_sec = _parse_duration(spec.get("dedupe_within"))
    group_by = spec.get("group_by") or []

    # 1-2. Inner match + timestamp population
    matches = evaluate_match(inner_match, events)
    _populate_timestamps(matches)

    # 3. Sort by timestamp (None → end so they don't anchor the window)
    _SENTINEL = datetime.datetime.max
    matches.sort(key=lambda m: m.event.timestamp or _SENTINEL)

    # 4. Dedupe
    if dedupe_sec:
        matches = _dedupe_within(matches, dedupe_sec)

    if window_sec is None:
        window_sec = 0

    # 5/6. Sliding window check
    if group_by:
        # Bucket by extracted key
        buckets: Dict[Tuple, List[MatchResult]] = {}
        for m in matches:
            key = _group_key(m.fields, group_by)
            buckets.setdefault(key, []).append(m)
        fired = False
        per_group_diag: Dict[str, int] = {}
        for key, group_matches in buckets.items():
            tses = [m.event.timestamp for m in group_matches
                    if m.event.timestamp is not None]
            cnt_in_window = _max_count_in_window(tses, window_sec)
            # Without timestamps, fall back to total count
            if not tses:
                cnt_in_window = len(group_matches)
            key_str = "|".join(str(x) for x in key)
            per_group_diag[key_str] = cnt_in_window
            if cnt_in_window >= threshold:
                fired = True
        diag["groups"] = per_group_diag
        diag["max_in_window"] = max(per_group_diag.values()) \
            if per_group_diag else 0
        return matches, fired, diag

    # No group_by — global window
    tses = [m.event.timestamp for m in matches
            if m.event.timestamp is not None]
    if not tses:
        # Without timestamps the burst degenerates to a plain count check
        diag["max_in_window"] = len(matches)
        return matches, len(matches) >= threshold, diag

    cnt_in_window = _max_count_in_window(tses, window_sec)
    diag["max_in_window"] = cnt_in_window
    return matches, cnt_in_window >= threshold, diag


# ─────────────────────────────────────────────────────────────────────────────
#  Built-in stats — declared via `enrich.stats: [name, name, ...]`
# ─────────────────────────────────────────────────────────────────────────────

def _format_ts(ts: datetime.datetime) -> str:
    return ts.strftime("%Y-%m-%d %H:%M:%S")


def _strip_tz(ts: datetime.datetime) -> datetime.datetime:
    """Coerce a timestamp to naive (drop tzinfo) so a list of mixed
    naive + aware datetimes can be sorted and subtracted.

    A detection's matches can span multiple log formats — DART
    AnyConnectVPN.txt parses to naive datetimes, while AnyConnectVPN.evtx
    parses to UTC-aware datetimes. ``sorted([naive, aware])`` raises
    ``TypeError: can't compare offset-naive and offset-aware datetimes``.
    This helper normalizes both sides to naive (in their original wall-
    clock fields) so comparisons across formats work. Wall-clock values
    are preserved; timezone metadata is the only thing dropped.
    """
    if ts.tzinfo is not None:
        return ts.replace(tzinfo=None)
    return ts


def _normalize_ts_list(timestamps: List[datetime.datetime]) -> List[datetime.datetime]:
    """Apply :func:`_strip_tz` across a list, filtering out None."""
    return [_strip_tz(t) for t in timestamps if t is not None]


def _gaps_between(timestamps: List[datetime.datetime]) -> List[float]:
    """Return list of inter-event gap durations in seconds. Empty if
    fewer than 2 timestamps."""
    if len(timestamps) < 2:
        return []
    sorted_ts = sorted(_normalize_ts_list(timestamps))
    return [(sorted_ts[i] - sorted_ts[i - 1]).total_seconds()
            for i in range(1, len(sorted_ts))]


def _median(values: List[float]) -> float:
    if not values:
        return 0.0
    v = sorted(values)
    n = len(v)
    return v[n // 2] if n % 2 == 1 else (v[n // 2 - 1] + v[n // 2]) / 2


def evaluate_enrich_stats(stat_names: List[str],
                          matches: List[MatchResult]) -> Dict[str, Any]:
    """Compute requested built-in stats over the matched event set.

    Spec: `enrich.stats: [count_total, first_seen, median_gap, ...]`
    Output: dict keyed by stat name with the computed value.

    Unknown stat names return None (the linter validates these at load
    time, so this should be unreachable in practice).
    """
    if not stat_names:
        return {}
    # Normalize tz metadata so we don't crash on a mix of tz-aware EVTX
    # timestamps and tz-naive DART text timestamps for the same detection.
    timestamps = _normalize_ts_list([m.event.timestamp for m in matches])
    sorted_ts = sorted(timestamps)
    gaps = _gaps_between(timestamps)
    out: Dict[str, Any] = {}
    for name in stat_names:
        if name == "count_total":
            out[name] = len(matches)
        elif name == "first_seen":
            out[name] = _format_ts(sorted_ts[0]) if sorted_ts else None
        elif name == "last_seen":
            out[name] = _format_ts(sorted_ts[-1]) if sorted_ts else None
        elif name == "median_gap":
            out[name] = round(_median(gaps), 2) if gaps else 0.0
        elif name == "min_gap":
            out[name] = round(min(gaps), 2) if gaps else 0.0
        elif name == "max_gap":
            out[name] = round(max(gaps), 2) if gaps else 0.0
        elif name == "rate_per_minute":
            if len(sorted_ts) >= 2:
                span = (sorted_ts[-1] - sorted_ts[0]).total_seconds()
                out[name] = (round(len(matches) / (span / 60), 2)
                             if span > 0 else 0.0)
            else:
                out[name] = 0.0
        elif name == "rate_per_second":
            if len(sorted_ts) >= 2:
                span = (sorted_ts[-1] - sorted_ts[0]).total_seconds()
                out[name] = (round(len(matches) / span, 4)
                             if span > 0 else 0.0)
            else:
                out[name] = 0.0
        elif name == "longest_gap_above_45s":
            big_gaps = [g for g in gaps if g >= 45]
            out[name] = round(max(big_gaps), 2) if big_gaps else 0.0
        elif name == "stable_period_count":
            out[name] = sum(1 for g in gaps if g >= 45)
        elif name == "unique_sources":
            out[name] = len({m.event.source for m in matches})
        else:
            out[name] = None  # linter should have caught
    return out


# ─────────────────────────────────────────────────────────────────────────────
#  Step 4 — enrich.aggregate (group_by + as + top + normalize + where)
# ─────────────────────────────────────────────────────────────────────────────

def _normalize_value(value: Any, kind: Optional[str]) -> Any:
    """Apply a built-in normalizer to a captured field value before
    grouping. None values pass through unchanged.

    Linter validates kind names; runtime falls through to the original
    value on unknown kinds (defensive).
    """
    if value is None or kind is None:
        return value
    s = str(value)
    if kind == "uppercase":
        return s.upper()
    if kind == "lowercase":
        return s.lower()
    if kind == "strip":
        return s.strip()
    if kind == "trim_quotes":
        return s.strip("\"'")
    if kind == "uppercase_with_0x_prefix":
        # Strip an existing 0x/0X prefix if present, then format
        body = s
        if body.lower().startswith("0x"):
            body = body[2:]
        return f"0x{body.upper()}"
    if kind == "lowercase_with_0x_prefix":
        body = s
        if body.lower().startswith("0x"):
            body = body[2:]
        return f"0x{body.lower()}"
    return value


def _format_group_key(key: Tuple) -> str:
    """Render a group-by key tuple as a stable display string. Single-key
    groups render as the bare value; multi-key groups join with `|`.
    """
    if len(key) == 1:
        return "" if key[0] is None else str(key[0])
    return "|".join("" if v is None else str(v) for v in key)


def evaluate_enrich_aggregate(
        spec: Dict[str, Dict[str, Any]],
        matches: List[MatchResult]) -> Dict[str, Dict[str, Any]]:
    """Evaluate `enrich.aggregate:` — group matched events by extracted
    field(s), apply optional normalization + where filter, count (or
    other aggregate), cap to top-N.

    Spec shape:
        aggregate:
          <name>:
            match:                    # OPTIONAL — defaults to using matches as-is
              pattern: <regex>
              extract: { field: idx }
            group_by: [<field>, ...]
            as: count                 # only count is implemented today
            top: <int>                # optional cap
            normalize:                # optional pre-grouping transforms
              <field>: <kind>
            where: <expression>       # optional filter

    Output:
        { <name>: { <key_str>: <agg_value>, ... }, ... }

    Each aggregate's match runs against the same input events the parent
    detect produced. When `match:` is absent, the aggregate operates on
    the parent matches' extracted fields directly.
    """
    if not isinstance(spec, dict) or not spec:
        return {}
    out: Dict[str, Dict[str, Any]] = {}

    # Re-derive the input event stream from the parent matches.
    # aggregate.<name>.match runs against this stream — same line
    # scanner semantics, but already filtered by the parent.
    parent_events = [m.event for m in matches]

    for name, agg_spec in spec.items():
        if not isinstance(agg_spec, dict):
            continue

        # Get the rows to aggregate over: either re-match against parent
        # events (if `match:` provided) or use the parent matches' fields
        # directly.
        sub_match_spec = agg_spec.get("match")
        if isinstance(sub_match_spec, dict):
            rows = evaluate_match(sub_match_spec, parent_events)
            row_fields_list = [r.fields for r in rows]
        else:
            row_fields_list = [m.fields for m in matches]

        # Apply normalize to each row's fields BEFORE grouping
        norm_spec = agg_spec.get("normalize") or {}
        if norm_spec:
            for fields in row_fields_list:
                for f_name, kind in norm_spec.items():
                    if f_name in fields:
                        fields[f_name] = _normalize_value(fields[f_name], kind)

        # Apply where: filter (operates per-row over extracted fields)
        where_src = agg_spec.get("where")
        if where_src:
            try:
                where_ast = parse_where(str(where_src))
            except Exception:
                where_ast = None
            if where_ast is not None:
                row_fields_list = [
                    fields for fields in row_fields_list
                    if _safe_eval(where_ast, fields)
                ]

        # Group by the named fields
        group_by = agg_spec.get("group_by") or []
        kind = (agg_spec.get("as") or "count").lower()

        if group_by:
            buckets: Dict[Tuple, int] = {}
            for fields in row_fields_list:
                key = tuple(fields.get(g) for g in group_by)
                buckets[key] = buckets.get(key, 0) + 1
            # Convert to ordered name → count, sorted desc by count
            sorted_items = sorted(buckets.items(),
                                  key=lambda kv: (-kv[1],
                                                   _format_group_key(kv[0])))
            top = agg_spec.get("top")
            if isinstance(top, int) and top > 0:
                sorted_items = sorted_items[:top]
            grouped: Dict[str, Any] = {}
            for key, val in sorted_items:
                if kind == "count":
                    grouped[_format_group_key(key)] = val
                # Other kinds (sum/min/max/avg/first/last/list) require
                # tracking a value field; not yet implemented — leave
                # explicit so consumers can detect.
                else:
                    grouped[_format_group_key(key)] = None
            out[name] = grouped
        else:
            # No group_by — return a single scalar
            if kind == "count":
                out[name] = {"_total": len(row_fields_list)}
            else:
                out[name] = {"_total": None}
    return out


def _safe_eval(ast: Node, ctx: Dict[str, Any]) -> bool:
    """Evaluate a where-clause AST as a bool; return False on any error.
    Used by aggregate's where filter where missing fields shouldn't
    crash the whole detection.
    """
    try:
        return bool(eval_expr(ast, ctx))
    except Exception:
        return False


# ─────────────────────────────────────────────────────────────────────────────
#  Step 5 — enrich.state_machine
# ─────────────────────────────────────────────────────────────────────────────

def evaluate_enrich_state_machine(
        spec: Dict[str, Any],
        matches: List[MatchResult]) -> Dict[str, Any]:
    """Walk timestamped state transitions and compute time-based metrics.

    Spec shape:
        state_machine:
          state_field: to_state          # name of extracted field
          bad_states: [DISCONNECTED, SERVER_DOWN_ERROR, TUNNEL_DOWN]
          compute:
            - state_durations
            - total_time_in_bad_states
            - longest_period_in_bad_states
            - transition_count

    Algorithm:
      For consecutive matches sorted by timestamp:
        - State between [t_i, t_{i+1}) is matches[i].fields[state_field]
        - duration = t_{i+1} - t_i
        - state_durations[state] += duration
        - if state in bad_states: total_bad_time += duration
        - track contiguous bad periods → longest_period_in_bad_states

    Drops gaps > 1 day (treated as session boundary, not state continuity).
    Used by ZIA-003 — replaces ~50 lines of imperative Python.
    """
    if not isinstance(spec, dict) or not matches:
        return {}

    state_field = spec.get("state_field")
    if not state_field:
        return {}
    bad_states = set(spec.get("bad_states") or [])
    compute = set(spec.get("compute") or [
        "state_durations", "total_time_in_bad_states",
        "longest_period_in_bad_states", "transition_count",
    ])

    # Sort by timestamp; rows without timestamps can't contribute to
    # duration math but still count for transition_count.
    timestamped = [(m.event.timestamp, m.fields.get(state_field))
                   for m in matches if m.event.timestamp is not None]
    timestamped.sort(key=lambda x: x[0])

    state_durations: Dict[str, float] = {}
    total_bad_time = 0.0
    longest_outage = 0.0
    current_outage_start: Optional[datetime.datetime] = None

    SESSION_GAP_MAX = 86400.0   # 1 day — gaps larger than this are session boundaries

    for i in range(len(timestamped) - 1):
        t1, state = timestamped[i]
        t2, _ = timestamped[i + 1]
        if state is None:
            continue
        delta = (t2 - t1).total_seconds()
        if delta < 0 or delta > SESSION_GAP_MAX:
            continue
        state_durations[state] = state_durations.get(state, 0.0) + delta

        in_bad = state in bad_states
        if in_bad:
            total_bad_time += delta
            if current_outage_start is None:
                current_outage_start = t1
        else:
            # Crossed back to a good state — close out the contiguous bad period
            if current_outage_start is not None:
                outage_dur = (t1 - current_outage_start).total_seconds()
                if outage_dur > longest_outage:
                    longest_outage = outage_dur
                current_outage_start = None

    # If we ended in a bad state, close it out at the last seen timestamp
    if current_outage_start is not None and timestamped:
        last_ts = timestamped[-1][0]
        outage_dur = (last_ts - current_outage_start).total_seconds()
        if outage_dur > longest_outage:
            longest_outage = outage_dur

    out: Dict[str, Any] = {}
    if "state_durations" in compute:
        # Round to 2 decimals for stable output
        out["state_durations"] = {
            k: round(v, 2) for k, v in
            sorted(state_durations.items(), key=lambda kv: -kv[1])
        }
    if "total_time_in_bad_states" in compute:
        out["total_time_in_bad_states"] = round(total_bad_time, 2)
    if "longest_period_in_bad_states" in compute:
        out["longest_period_in_bad_states"] = round(longest_outage, 2)
    if "transition_count" in compute:
        out["transition_count"] = len(matches)
    return out


# ─────────────────────────────────────────────────────────────────────────────
#  Step 7 — enrich.collect_unique + enrich.rate
# ─────────────────────────────────────────────────────────────────────────────

# Built-in normalizers used by collect_unique's `strip:` parameter
_TIMESTAMP_STRIP_PAT = re.compile(
    r"^\s*\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\S*\s*"
    r"|^\s*\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}\s*"
    r"|^\s*\[?[A-Z]{3}\s+\d{1,2}\s+\d{1,2}:\d{2}:\d{2}\]?\s*"
)
_ANSI_STRIP_PAT = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")


def _apply_strip(s: str, kind: Optional[str]) -> str:
    """Apply a `strip:` normalizer to a captured line before deduping."""
    if kind == "timestamp":
        return _TIMESTAMP_STRIP_PAT.sub("", s).rstrip()
    if kind == "leading_whitespace":
        return s.lstrip()
    if kind == "trailing_whitespace":
        return s.rstrip()
    if kind == "ansi_codes":
        return _ANSI_STRIP_PAT.sub("", s)
    return s


def evaluate_enrich_collect_unique(
        spec: Dict[str, Dict[str, Any]],
        matches: List[MatchResult]) -> Dict[str, List[str]]:
    """Walk matched events; for each name, collect distinct lines whose
    `match.pattern` triggers, with optional pre-dedup normalization.

    Spec shape:
        collect_unique:
          fetch_errors:
            match: { pattern: '...' }
            strip: timestamp           # optional pre-dedup normalizer
            max: 10                    # cap distinct entries (default 50)
            max_length: 200            # truncate each before deduping
            normalize: { msg: lowercase }   # field-level normalize

    Output:  { fetch_errors: ["error A", "error B", ...] }

    Used by PAC-001 (`unique_errors`) and any detection wanting a deduped
    list of distinct messages rather than a count.
    """
    if not isinstance(spec, dict) or not spec:
        return {}
    out: Dict[str, List[str]] = {}
    parent_events = [m.event for m in matches]

    for name, sub in spec.items():
        if not isinstance(sub, dict):
            continue
        sub_match_spec = sub.get("match")
        if not isinstance(sub_match_spec, dict):
            continue
        rows = evaluate_match(sub_match_spec, parent_events)
        max_n = sub.get("max", 50)
        max_len = sub.get("max_length", 0)
        strip_kind = sub.get("strip")
        seen: set = set()
        result: List[str] = []
        for r in rows:
            if len(result) >= max_n:
                break
            text = r.event.text or ""
            text = _apply_strip(text, strip_kind)
            if max_len and len(text) > max_len:
                text = text[:max_len - 3] + "..."
            text = text.strip()
            if not text or text in seen:
                continue
            seen.add(text)
            result.append(text)
        if result:
            out[name] = result
    return out


def evaluate_enrich_rate(
        spec: Dict[str, Any],
        matches: List[MatchResult]) -> Dict[str, Any]:
    """Time-bucketed rate aggregations.

    Spec shape:
        rate:
          total_connections: count_total
          per_second_peak:   max_count_per(1s)
          per_second_avg:    avg_count_per(1s)
          storm_duration:    last_ts - first_ts

    Output: name → numeric value.

    Used by STORM-001. Replaces hand-rolled per-second bucketing.
    """
    if not isinstance(spec, dict) or not spec:
        return {}
    # Coerce tz-aware EVTX timestamps and tz-naive DART text timestamps
    # to the same shape so sorted() / subtraction don't blow up.
    timestamps = _normalize_ts_list([m.event.timestamp for m in matches])
    sorted_ts = sorted(timestamps)
    out: Dict[str, Any] = {}

    # Pre-compute per-bucket counts at common granularities
    def _bucket_counts(seconds: int) -> List[int]:
        if not sorted_ts:
            return []
        buckets: Dict[int, int] = {}
        for ts in sorted_ts:
            key = int(ts.timestamp() // seconds)
            buckets[key] = buckets.get(key, 0) + 1
        return list(buckets.values())

    for name, expr in spec.items():
        e = str(expr).strip()
        if e == "count_total":
            out[name] = len(matches)
        elif e == "first_seen":
            out[name] = sorted_ts[0].isoformat() if sorted_ts else None
        elif e == "last_seen":
            out[name] = sorted_ts[-1].isoformat() if sorted_ts else None
        elif e == "last_ts - first_ts":
            if len(sorted_ts) >= 2:
                out[name] = round((sorted_ts[-1] - sorted_ts[0]).total_seconds(), 2)
            else:
                out[name] = 0.0
        elif e.startswith("max_count_per("):
            m = re.match(r"max_count_per\((\d+)([smhd]?)\)", e)
            if m:
                secs = int(m.group(1))
                unit = m.group(2)
                secs *= {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
                cnts = _bucket_counts(secs)
                out[name] = max(cnts) if cnts else 0
        elif e.startswith("avg_count_per("):
            m = re.match(r"avg_count_per\((\d+)([smhd]?)\)", e)
            if m:
                secs = int(m.group(1))
                unit = m.group(2)
                secs *= {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
                cnts = _bucket_counts(secs)
                out[name] = round(sum(cnts) / len(cnts), 2) if cnts else 0.0
        else:
            # Unknown rate expression — surface for the linter, not crash
            out[name] = None
    return out


# ─────────────────────────────────────────────────────────────────────────────
#  Step 8 (post-Phase A) — `unresolved` operator
#
#  Detects conditions that exist in the log stream but were never resolved
#  by a follow-up event. Fixes the AUTH-005 false-positive class:
#  "loginName is empty" events at startup are transient if loginName
#  populates later; only fire when the LAST condition event has no
#  matching resolver event after it.
# ─────────────────────────────────────────────────────────────────────────────

def evaluate_unresolved(
        spec: Dict[str, Any],
        events: Iterable[Event]
        ) -> Tuple[List[MatchResult], bool, Dict[str, Any]]:
    """Evaluate `unresolved:` — fires when a condition was never followed
    by a resolution event.

    Spec shape:
        unresolved:
          condition:
            match: <MatchOp>          # the "bad state" indicator
          resolved_by:
            match: <MatchOp>          # the "good state" / resolution event
          threshold: <int>             # default 1; min condition events
          resolved_within: <duration>  # optional — fire if ANY condition
                                       # event has no resolver within window

    Default semantics (no `resolved_within`):
      • Find timestamp of the LAST condition event:  t_last_cond
      • Find timestamp of the LATEST resolver event with ts > t_last_cond
      • If none exists  → unresolved → fire if cond_count >= threshold
      • If one exists   → resolved → don't fire

    With `resolved_within: <duration>`:
      • For each condition event at time t_c, check whether any resolver
        event exists in (t_c, t_c + duration]
      • If any condition has no in-window resolver → fire if there are
        threshold or more such "stranded" conditions

    Returns (matches, fired, diag). `matches` includes the unresolved
    condition events (so they appear in the master timeline + evidence
    window) but NOT the resolver events.
    """
    diag: Dict[str, Any] = {
        "condition_count": 0,
        "resolver_count": 0,
        "unresolved_count": 0,
        "resolved": False,
    }
    if not isinstance(spec, dict):
        return [], False, diag

    cond_spec = (spec.get("condition") or {}).get("match")
    resolver_spec = (spec.get("resolved_by") or {}).get("match")
    if not cond_spec or not resolver_spec:
        return [], False, diag

    threshold = int(spec.get("threshold", 1))
    resolved_within_sec = _parse_duration(spec.get("resolved_within"))

    cond_matches = evaluate_match(cond_spec, events)
    resolver_matches = evaluate_match(resolver_spec, events)
    _populate_timestamps(cond_matches)
    _populate_timestamps(resolver_matches)
    diag["condition_count"] = len(cond_matches)
    diag["resolver_count"] = len(resolver_matches)

    if not cond_matches:
        return [], False, diag

    # Sort both by timestamp
    cond_matches.sort(
        key=lambda m: m.event.timestamp or datetime.datetime.min)
    resolver_matches.sort(
        key=lambda m: m.event.timestamp or datetime.datetime.min)

    # Resolver timestamps for lookup
    resolver_ts = [m.event.timestamp for m in resolver_matches
                   if m.event.timestamp is not None]

    if resolved_within_sec is not None:
        # Per-condition windowed mode: a condition is "stranded" if no
        # resolver event happens within `resolved_within` after it.
        stranded: List[MatchResult] = []
        import bisect
        for m in cond_matches:
            ts = m.event.timestamp
            if ts is None:
                # Without a timestamp we can't reason temporally — treat
                # as stranded (errs on the side of detection)
                stranded.append(m)
                continue
            # Find first resolver after this condition
            idx = bisect.bisect_right(resolver_ts, ts)
            if idx >= len(resolver_ts):
                stranded.append(m)
                continue
            delta = (resolver_ts[idx] - ts).total_seconds()
            if delta > resolved_within_sec:
                stranded.append(m)
        diag["unresolved_count"] = len(stranded)
        diag["resolved"] = len(stranded) == 0
        return stranded, len(stranded) >= threshold, diag

    # End-of-stream mode: only the last condition matters. If a resolver
    # exists after it, the situation was resolved by capture-end.
    last_cond_ts = next((m.event.timestamp for m in reversed(cond_matches)
                         if m.event.timestamp is not None), None)
    if last_cond_ts is None:
        # No timestamps at all — fire if we have enough condition events
        diag["unresolved_count"] = len(cond_matches)
        diag["resolved"] = False
        return cond_matches, len(cond_matches) >= threshold, diag

    has_later_resolver = any(rt > last_cond_ts for rt in resolver_ts)
    if has_later_resolver:
        diag["resolved"] = True
        diag["unresolved_count"] = 0
        return [], False, diag

    # Unresolved → return all condition events (for evidence) and fire
    # if threshold is met
    diag["unresolved_count"] = len(cond_matches)
    diag["resolved"] = False
    return cond_matches, len(cond_matches) >= threshold, diag


# ─────────────────────────────────────────────────────────────────────────────
#  Step 6 — correlate operator
# ─────────────────────────────────────────────────────────────────────────────

# Maximum cartesian-product size we'll attempt without explicit user opt-in.
# Beyond this, correlate refuses to run and surfaces the cardinality in diag.
# Chosen so a worst-case 1k×1k self-join (1M evaluations) still completes in
# milliseconds; bigger workloads should add `where:` filters to scope down.
_CORRELATE_MAX_PAIRS = 1_000_000


@dataclass
class CorrelatePair:
    """One (left, right) match pair that satisfied the correlate predicate.
    Surfaced via DetectionResult.matches with a special `pair` field on
    each MatchResult so downstream renderers can show the relationship."""
    left: MatchResult
    right: MatchResult
    delta_seconds: Optional[float] = None


def evaluate_correlate(
        spec: Dict[str, Any],
        events: Iterable[Event]
        ) -> Tuple[List[MatchResult], bool, Dict[str, Any]]:
    """Evaluate `correlate:` — join left/right matches via where + within.

    Returns (flattened_matches, fired, diag).

    Spec shape:
        correlate:
          left:  { match: MatchOp }   # or nested burst/correlate
          right: { match: MatchOp }
          where: <expression>          # over `left.field` / `right.field`
          within: <duration>           # max time delta between left and right
          threshold: <int>             # min number of pairs

    Algorithm:
      1. Run left.match → left_matches; right.match → right_matches.
      2. Populate timestamps for both sides.
      3. Cardinality guardrail: refuse if |left| × |right| > limit AND
         no `within:` is specified (would be O(N²) over potentially huge
         streams). Surfaces in diag for the linter to expose at runtime.
      4. For each (l, r) pair:
         - if `within:` set, require |l.ts - r.ts| <= within
         - if `where:` set, evaluate over `{left: l.fields, right: r.fields}`
         - if both pass → record CorrelatePair
      5. fired = pair_count >= threshold

    The flattened matches return value contains BOTH halves of each pair
    (deduplicated) so downstream evidence_window / matched_lines rendering
    sees the full event set involved. The diag dict carries pair_count
    and per-pair delta info for renderers that want to show the join.
    """
    diag: Dict[str, Any] = {
        "pair_count": 0,
        "left_count": 0,
        "right_count": 0,
        "guardrail_skipped": False,
    }
    if not isinstance(spec, dict):
        return [], False, diag

    # Resolve left/right operands. Each can be a {match:...}, {burst:...},
    # or nested {correlate:...}. Today we only support match.
    left_spec = (spec.get("left") or {}).get("match")
    right_spec = (spec.get("right") or {}).get("match")
    if not left_spec or not right_spec:
        return [], False, diag

    left_matches = evaluate_match(left_spec, events)
    right_matches = evaluate_match(right_spec, events)
    _populate_timestamps(left_matches)
    _populate_timestamps(right_matches)
    diag["left_count"] = len(left_matches)
    diag["right_count"] = len(right_matches)

    threshold = int(spec.get("threshold", 1))
    within_sec = _parse_duration(spec.get("within"))

    # where: AST
    where_ast: Optional[Node] = None
    where_src = spec.get("where")
    if where_src:
        try:
            where_ast = parse_where(str(where_src))
        except Exception:
            where_ast = None

    # Cardinality guardrail
    pair_estimate = len(left_matches) * len(right_matches)
    if (pair_estimate > _CORRELATE_MAX_PAIRS
            and within_sec is None and where_ast is None):
        diag["guardrail_skipped"] = True
        diag["pair_estimate"] = pair_estimate
        return [], False, diag

    # Cartesian join with both filters
    pairs: List[CorrelatePair] = []
    for l in left_matches:
        for r in right_matches:
            # Skip self-pairs (l and r refer to the same event in self-joins)
            if l.event is r.event:
                continue
            # Temporal bound
            delta_sec: Optional[float] = None
            if within_sec is not None:
                if l.event.timestamp is None or r.event.timestamp is None:
                    # Without timestamps we can't honor `within:` — skip
                    continue
                delta = abs((l.event.timestamp - r.event.timestamp).total_seconds())
                if delta > within_sec:
                    continue
                delta_sec = delta
            # Predicate
            if where_ast is not None:
                ctx = {"left": dict(l.fields), "right": dict(r.fields)}
                if not _safe_eval(where_ast, ctx):
                    continue
            pairs.append(CorrelatePair(l, r, delta_sec))

    diag["pair_count"] = len(pairs)
    if pairs:
        # Median delta for diagnostic output
        deltas = [p.delta_seconds for p in pairs if p.delta_seconds is not None]
        if deltas:
            diag["median_delta_sec"] = round(_median(deltas), 3)

    fired = len(pairs) >= threshold

    # Flatten to a single matched-event list (deduped) for downstream
    # consumers (evidence_window, etc.). Preserves chronological order.
    seen_events = set()
    flat: List[MatchResult] = []
    for p in pairs:
        for mr in (p.left, p.right):
            if id(mr.event) in seen_events:
                continue
            seen_events.add(id(mr.event))
            # Annotate with whether it was the left or right side
            flat.append(mr)
    flat.sort(key=lambda m: m.event.timestamp or datetime.datetime.max)
    return flat, fired, diag


# ─────────────────────────────────────────────────────────────────────────────
#  Detect-stage dispatcher (currently only knows match; burst/correlate
#  arrive in steps 3 and 6)
# ─────────────────────────────────────────────────────────────────────────────

def evaluate_detect(detect_spec: Dict[str, Any],
                    events: Iterable[Event]) -> List[MatchResult]:
    """Run a top-level `detect:` block, dispatching to the right operator.

    Currently supports `match:` only. `burst:` and `correlate:` will be
    added in Phase A steps 3 and 6 respectively. Until then, calling
    them returns an empty list and the legacy scanner takes over for
    those detections (Sift's detect-stage routing keeps both paths
    alive).
    """
    if not isinstance(detect_spec, dict):
        return []
    if "match" in detect_spec:
        return evaluate_match(detect_spec["match"], events)
    if "burst" in detect_spec:
        # burst returns (matches, fired, diag) — only matches are
        # propagated through evaluate_detect. evaluate_detection() calls
        # evaluate_burst directly so it can use the fired/diag info.
        matches, _fired, _diag = evaluate_burst(detect_spec["burst"], events)
        return matches
    if "correlate" in detect_spec:
        matches, _fired, _diag = evaluate_correlate(detect_spec["correlate"], events)
        return matches
    if "unresolved" in detect_spec:
        matches, _fired, _diag = evaluate_unresolved(
            detect_spec["unresolved"], events)
        return matches
    return []


# ─────────────────────────────────────────────────────────────────────────────
#  Adapters — bridge the legacy data shapes to Event
# ─────────────────────────────────────────────────────────────────────────────

# ── DART (Cisco AnyConnect) block-format timestamp parser ──────────────────────
# Cisco's DART bundles use a multi-line record format where the timestamp lives
# on its own line at the start of each block, separated from the event-bearing
# `Description :` line by several intermediate lines:
#
#     Date        : 04/28/2026
#     Time        : 08:55:01
#     Type        : Information
#     Source      : csc_vpnagent
#
#     Description : Tunnel level reconnect reason code 6:
#     ...
#     ******************************************
#
# The default per-line timestamp extractor (used elsewhere in the engine)
# inspects only the matched line and finds no timestamp on the `Description`
# line, so events from DART logs end up with `timestamp=None`. That silently
# breaks any `correlate:` or `burst:` operator that needs a `within:` window
# evaluation across DART events. The fix is to stamp DART events at ingest
# time, by stashing the most recent `Date:` + `Time:` block header and
# propagating that timestamp forward through every subsequent line in the
# same source until a new Date/Time header replaces it. Non-DART logs are
# untouched — the line-based extractor still does its job downstream.
_DART_SOURCE_RE = re.compile(
    r'(?:AnyConnectVPN|CiscoSecureClient)[^/\\]*\.(?:txt|log)$',
    re.IGNORECASE,
)
_DART_DATE_RE = re.compile(r'^\s*Date\s+:\s+(\d{2}/\d{2}/\d{4})\s*$')
_DART_TIME_RE = re.compile(r'^\s*Time\s+:\s+(\d{2}:\d{2}:\d{2})\s*$')


def _is_dart_source(src: Optional[str]) -> bool:
    return bool(src) and bool(_DART_SOURCE_RE.search(src))


def lines_to_events(line_tuples: Iterable[Tuple[str, str]],
                    skip_subs: Tuple[str, ...] = ()) -> List[Event]:
    """Convert the legacy `(source, line)` stream to Event objects.
    The collector's lines have no parsed timestamp here; downstream
    operators that need timestamps will pull them via the standard
    timestamp regex (in burst/correlate steps).

    `skip_subs` mirrors the legacy scanner's product-config skip
    substring filter — lines containing any of these are dropped
    before reaching DSL detect/enrich. Without this, detections
    written in the DSL form would still be exposed to config-dump
    spam that the legacy pipeline filters out.

    DART block-format handling: when the source filename matches
    AnyConnectVPN*.txt or CiscoSecureClient*.txt, the timestamp from
    the block header (Date + Time lines) is propagated forward to
    every subsequent event in the same source until a new header
    replaces it. This is the only path by which `correlate:` and
    `burst:` operators can see DART event times — without it those
    operators silently treat DART events as un-timestamped and skip
    them in `within:` windows.
    """
    out: List[Event] = []
    # Per-source DART block parser state. Two fields per source:
    #   'date' — most recently seen Date:    string (cleared once paired)
    #   'ts'   — most recently completed full datetime, applied to every
    #            subsequent event in that source until a new pair lands
    dart_state: Dict[str, Dict[str, Any]] = {}
    i = 0
    for src, line in line_tuples:
        if skip_subs and any(s in line for s in skip_subs):
            continue
        ts: Optional[datetime.datetime] = None
        if _is_dart_source(src):
            st = dart_state.setdefault(src, {"date": None, "ts": None})
            m_date = _DART_DATE_RE.match(line)
            if m_date:
                st["date"] = m_date.group(1)
            else:
                m_time = _DART_TIME_RE.match(line)
                if m_time and st["date"] is not None:
                    try:
                        st["ts"] = datetime.datetime.strptime(
                            f'{st["date"]} {m_time.group(1)}',
                            "%m/%d/%Y %H:%M:%S",
                        )
                    except (ValueError, TypeError):
                        pass
                    # Whether or not the parse succeeded, the Date is
                    # spent — a subsequent Time without a fresh Date
                    # shouldn't re-stamp using stale date.
                    st["date"] = None
            ts = st["ts"]
        out.append(Event(source=src, text=line, timestamp=ts, index=i))
        i += 1
    return out


@dataclass
class DetectionResult:
    """Output of running a full detection (detect + enrich) on an event
    stream. Plug-compatible with downstream Sift consumers (Finding
    constructor, evidence_window, renderers).
    """
    detection_id: str
    matches: List[MatchResult]
    enrich_data: Dict[str, Any] = field(default_factory=dict)
    fired: bool = False             # threshold met?

    # Recovery state — populated when the detection has a `recovery:`
    # block. `unknown` means the detection didn't declare recovery
    # semantics and the report should use legacy "fired/not fired"
    # display. The other three states surface as a status pill on the
    # finding card.
    recovery_state: str = "unknown"   # active | recovered | intermittent | unknown
    recovery_at: Optional[datetime.datetime] = None  # when recovery happened
    recovery_label: str = ""          # human-readable label for the state

    @property
    def hit_count(self) -> int:
        return len(self.matches)

    @property
    def matched_lines(self) -> List[Tuple[str, str]]:
        """Plug-compatible with `Finding.matched_lines` (for legacy
        renderers / evidence_window code that expects this shape)."""
        return [(m.event.source, m.event.text) for m in self.matches]


def compute_recovery_state(
        recovery_spec: Dict[str, Any],
        matches: List[MatchResult],
        all_events: List[Event],
        ) -> Tuple[str, Optional[datetime.datetime], str]:
    """Classify a finding as active / recovered / intermittent based on
    whether a resolver event appears after the matched events.

    Three states:
      • active        — last match has no resolver after it. Issue ongoing.
      • recovered     — every match is followed by a resolver. Issue self-healed.
      • intermittent  — at least one match has a later resolver, AND a later
                        match still has no resolver. Issue is flapping.

    `resolved_within` (optional) — only resolvers within N seconds of a
    match count toward recovery. Useful for "fast-recovery only counts"
    semantics where a 10-minute-late resolver shouldn't qualify.

    Returns (state, recovery_at, label).
    """
    if not isinstance(recovery_spec, dict):
        return "unknown", None, ""
    resolved_by = (recovery_spec.get("resolved_by") or {}).get("match")
    if not isinstance(resolved_by, dict):
        return "unknown", None, ""
    if not matches:
        return "unknown", None, ""

    # Populate timestamps on the matches too — the legacy scanner
    # builds MatchResult objects with no timestamps (they're regex
    # hits with no parsing), and the temporal classification below
    # needs `event.timestamp`. Idempotent: events that already have
    # a timestamp are skipped.
    _populate_timestamps(matches)

    resolver_results = evaluate_match(resolved_by, all_events)
    _populate_timestamps(resolver_results)

    # Sort matches and resolvers by timestamp; events without timestamps
    # can't participate in temporal classification.
    timestamped_matches = sorted(
        [m for m in matches if m.event.timestamp is not None],
        key=lambda m: m.event.timestamp)
    resolver_ts = sorted([
        r.event.timestamp for r in resolver_results
        if r.event.timestamp is not None])

    if not timestamped_matches or not resolver_ts:
        # Without temporal info, can't classify — fall back to "active"
        # if matches exist (otherwise nothing to classify).
        if matches and not resolver_ts:
            return "active", None, _label(recovery_spec, "active")
        return "unknown", None, ""

    last_match_ts = timestamped_matches[-1].event.timestamp
    resolved_within = _parse_duration(recovery_spec.get("resolved_within"))

    # Helper: does this match have a resolver after it (within window)?
    import bisect
    def _resolver_after(t: datetime.datetime) -> Optional[datetime.datetime]:
        idx = bisect.bisect_right(resolver_ts, t)
        if idx >= len(resolver_ts):
            return None
        candidate = resolver_ts[idx]
        if resolved_within is not None:
            if (candidate - t).total_seconds() > resolved_within:
                return None
        return candidate

    last_resolver = _resolver_after(last_match_ts)

    if last_resolver is None:
        # Last match wasn't followed by a resolver — but some EARLIER
        # match might have been. That means the issue self-healed and
        # came back: intermittent.
        any_earlier_resolved = any(
            _resolver_after(m.event.timestamp) is not None
            for m in timestamped_matches[:-1]
        )
        if any_earlier_resolved:
            return "intermittent", None, _label(recovery_spec, "intermittent")
        return "active", None, _label(recovery_spec, "active")

    # Last match has a resolver after it. Check if EVERY match has one.
    all_resolved = all(
        _resolver_after(m.event.timestamp) is not None
        for m in timestamped_matches
    )
    if all_resolved:
        return "recovered", last_resolver, _label(recovery_spec, "recovered")
    # Some earlier match had no resolver, but the last one did — flapping
    return "intermittent", last_resolver, _label(recovery_spec, "intermittent")


def _label(recovery_spec: Dict[str, Any], state: str) -> str:
    """Pick the human-readable label for a recovery state."""
    custom_key = f"label_{state}"
    if recovery_spec.get(custom_key):
        return str(recovery_spec[custom_key])
    return {
        "active":       "Ongoing",
        "recovered":    "Recovered",
        "intermittent": "Intermittent",
    }.get(state, state)


def evaluate_detection(detection: Dict[str, Any],
                       events: Iterable[Event]) -> DetectionResult:
    """Run a full detection (detect + enrich stages) against events.

    For detections with only `patterns:` (legacy), returns an empty
    result — caller should route those through the legacy scanner.
    For detections with `detect:` (DSL form), runs the engine.

    Threshold semantics differ by operator:
      - match:    fired iff hit_count >= match.threshold (default 1)
      - burst:    fired iff sliding-window count meets threshold within window
      - correlate: fired iff threshold pairs satisfy left/right within join window
    """
    detect_spec = detection.get("detect")
    if not detect_spec:
        return DetectionResult(detection_id=detection.get("id", ""),
                               matches=[], fired=False)

    diag: Dict[str, Any] = {}
    if "match" in detect_spec:
        matches = evaluate_match(detect_spec["match"], events)
        threshold = int((detect_spec["match"] or {}).get("threshold", 1))
        fired = len(matches) >= threshold
    elif "burst" in detect_spec:
        # Use the proper sliding-window evaluator
        matches, fired, diag = evaluate_burst(detect_spec["burst"], events)
    elif "correlate" in detect_spec:
        matches, fired, diag = evaluate_correlate(
            detect_spec["correlate"], events)
    elif "unresolved" in detect_spec:
        matches, fired, diag = evaluate_unresolved(
            detect_spec["unresolved"], events)
    else:
        matches, fired = [], False

    # Need timestamps populated for stats/correlate downstream
    _populate_timestamps(matches)

    enrich_data: Dict[str, Any] = {}
    if fired and "enrich" in detection:
        enrich_data = evaluate_enrich(detection["enrich"], matches)
    if diag:
        enrich_data.setdefault("_diag", {}).update(diag)

    # Recovery state — applies to ANY detection with a `recovery:` block,
    # regardless of which detect operator ran. The classification needs
    # the full event stream (not just matches) so it can find resolver
    # events that may not be in the matched set.
    recovery_state, recovery_at, recovery_label = "unknown", None, ""
    if fired and "recovery" in detection:
        events_list = events if isinstance(events, list) else list(events)
        recovery_state, recovery_at, recovery_label = compute_recovery_state(
            detection["recovery"], matches, events_list)

    return DetectionResult(
        detection_id=detection.get("id", ""),
        matches=matches,
        enrich_data=enrich_data,
        fired=fired,
        recovery_state=recovery_state,
        recovery_at=recovery_at,
        recovery_label=recovery_label,
    )


def trace_events_to_events(trace_events: Iterable[Any]) -> List[Event]:
    """Convert TraceEvent objects (from trace_parsers) to engine Events.
    Pulls timestamp + the rendered message text. Preserves the original
    object on `raw` so operators that need provider/event_id/level can
    still get at them.
    """
    out: List[Event] = []
    for i, te in enumerate(trace_events):
        text_parts: List[str] = []
        for attr in ("human_description", "message"):
            v = getattr(te, attr, None)
            if v:
                text_parts.append(str(v))
        text = "\n".join(text_parts) or getattr(te, "event_name", "")
        out.append(Event(
            source=getattr(te, "provider", "") or
                   getattr(te, "file_path", "") or "trace",
            text=text,
            timestamp=getattr(te, "timestamp", None),
            raw=te,
            index=i,
        ))
    return out
