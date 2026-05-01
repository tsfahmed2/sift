"""
Detection engine and root-cause correlation for the Log Analyzer.

DSL-only architecture: every detection runs through
`zscaler_analyzer.detection_dsl.engine`. Detections that historically
used the `patterns:` shorthand get an equivalent `detect: { match: ... }`
synthesized at YAML load time (see loaders.py::_synthesize_dsl_detect).

Modules in this file:
  IssueDetector       — main scanning engine (DSL pass + recovery + staleness)
  RootCauseCorrelator — temporal cause-effect analysis
  Statistics          — severity / category aggregation
"""
from __future__ import annotations

import os
import re
import collections
import datetime
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .constants import SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SEV_LOW, SEV_INFO, SEVERITY_ORDER
from .utils import _log, _debug, _extract_literal_hint
from .loaders import ISSUE_DEFINITIONS, _load_cause_effects_from_yaml
from .product_config import skip_substrings as _get_skip_substrings
from .findings import Finding
from .timeline import _extract_timestamp


def _collect_source_patterns(spec: Any, out: List[str]) -> None:
    """Recursively walk a `detect:` block and accumulate every
    `sources:` regex list it contains.

    A detection's source filter can live at multiple depths:
      detect: { match: { sources: [...] } }
      detect: { burst: { match: { sources: [...] } } }
      detect: { correlate: { left: { sources: [...] }, right: { sources: [...] } } }
      detect: { unresolved: { condition: { match: { sources: [...] } },
                              resolver: { match: { sources: [...] } } } }
      detect: { state_machine: { match: { sources: [...] } } }

    The pre-filter computes the UNION across all of these so we don't
    accidentally drop events the inner operator still needs. If a
    spec has no `sources:` anywhere, ``out`` stays empty and the
    caller should pass the full event list.
    """
    if isinstance(spec, dict):
        srcs = spec.get("sources")
        if isinstance(srcs, list):
            for s in srcs:
                if isinstance(s, str):
                    out.append(s)
        for v in spec.values():
            _collect_source_patterns(v, out)
    elif isinstance(spec, list):
        for item in spec:
            _collect_source_patterns(item, out)


def _bucket_events_by_basename(events: Iterable) -> Dict[str, List]:
    """Group events by `os.path.basename(event.source)`.

    The DSL engine's source filters are matched against the basename
    only, so bucketing this way lets us answer "which events does
    detection X care about" in O(unique_basenames) regex matches
    instead of O(total_events).
    """
    out: Dict[str, List] = {}
    for ev in events:
        base = os.path.basename(ev.source) if ev.source else ""
        out.setdefault(base, []).append(ev)
    return out


def _collect_any_of_patterns(spec: Any, out: List[str]) -> None:
    """Recursively walk a `detect:` block and accumulate every regex
    string in any nested `any_of:` (or `pattern:`) field.

    Used by the literal-anchor prefilter to figure out which line
    fragments a detection requires.
    """
    if isinstance(spec, dict):
        any_of = spec.get("any_of")
        if isinstance(any_of, list):
            for p in any_of:
                if isinstance(p, str):
                    out.append(p)
        single = spec.get("pattern")
        if isinstance(single, str):
            out.append(single)
        for v in spec.values():
            _collect_any_of_patterns(v, out)
    elif isinstance(spec, list):
        for item in spec:
            _collect_any_of_patterns(item, out)


def _build_anchor_filter(detect_spec: Dict[str, Any]
                         ) -> Optional["re.Pattern"]:
    """Compile a fast literal-anchor regex for a detection, or return
    None if the detection can't be safely prefiltered.

    For each ``any_of`` regex inside ``detect_spec``, ``_extract_literal_hint``
    returns the longest unbroken literal substring the line MUST contain
    if the regex is to match. We union those literals into one
    case-insensitive alternation. If even one pattern lacks a literal
    hint (e.g. ``^.*$``) we abort — the detection might match a line
    that contains none of the others, so the prefilter would be unsound.

    Patterns are matched as the regex engine sees them: bare
    ``any_of: ['foo', 'bar']`` produces ``(?i)foo|bar`` and is fed to
    ``re.search``.
    """
    pats: List[str] = []
    _collect_any_of_patterns(detect_spec, pats)
    if not pats:
        return None
    anchors: List[str] = []
    for pat in pats:
        hint = _extract_literal_hint(pat)
        if not hint or len(hint) < 4:
            # Pattern can match too generically — abort prefilter for
            # the entire detection. We'd rather over-scan than miss.
            return None
        anchors.append(hint)
    # Dedupe + sort longest-first so the regex engine's literal
    # alternation prefix-matches the most selective anchor first.
    uniq = sorted(set(anchors), key=len, reverse=True)
    try:
        return re.compile("|".join(re.escape(a) for a in uniq), re.IGNORECASE)
    except re.error:
        return None


def _filter_by_anchor(events: List, anchor_re: Optional["re.Pattern"]
                      ) -> List:
    """Return the subset of events whose text matches the anchor regex.

    If ``anchor_re`` is None, all events pass. Otherwise we run a
    single literal-alternation regex search per event, which is
    typically 10-100x faster than running the full detection regex
    set, because (a) the regex engine fast-paths literal alternation,
    and (b) we short-circuit on the first hit.
    """
    if anchor_re is None:
        return events
    return [ev for ev in events if anchor_re.search(ev.text)]


def _scoped_events(detect_spec: Dict[str, Any],
                   events_by_basename: Dict[str, List],
                   full_events: Optional[List] = None) -> List:
    """Return the slice of events a detection should be evaluated against.

    Walks ``detect_spec`` to gather every `sources:` regex pattern,
    compiles them once, and unions the buckets whose basename matches
    any pattern. If the detection declares no source filter at all,
    falls back to the union of every bucket — equivalent to the full
    event stream but constructed from the bucket dict so the caller
    can drop its reference to the original list.

    `full_events` is accepted for backward compatibility but is only
    used as a fast path when provided. None is the recommended new
    callsite shape.
    """
    pats: List[str] = []
    _collect_source_patterns(detect_spec, pats)
    if not pats:
        # No source filter → caller wants the full stream. Reconstruct
        # from the bucket dict so we don't pin a parallel `full_events`
        # reference upstream just to satisfy this branch.
        if full_events is not None:
            return full_events
        out: List = []
        for evs in events_by_basename.values():
            out.extend(evs)
        return out
    compiled: List[re.Pattern] = []
    for p in pats:
        try:
            compiled.append(re.compile(p, re.IGNORECASE))
        except re.error:
            # Bad pattern — fall back to full set so we don't accidentally
            # drop events the engine needs. The DSL engine itself will
            # also error, but at least we won't lose hits silently.
            if full_events is not None:
                return full_events
            out = []
            for evs in events_by_basename.values():
                out.extend(evs)
            return out
    scoped: List = []
    for base, evs in events_by_basename.items():
        if any(c.search(base) for c in compiled):
            scoped.extend(evs)
    return scoped


class IssueDetector:
    def __init__(
        self,
        lines: List[Tuple[str, str]],
        verbose: bool = False,
        trace_path: Optional[str] = None,
        trace_analyses: Optional[List] = None,
    ) -> None:
        self.lines = lines
        self.verbose = verbose
        self.findings: List[Finding] = []
        self._trace_path: Optional[str] = trace_path
        self._trace_analyses: List = trace_analyses or []
        # Single-track loading: every detection runs through the DSL
        # engine. Detections that only declare legacy `patterns:` get
        # a `detect:` block synthesized at YAML load time
        # (loaders.py::_synthesize_dsl_detect). The legacy multiprocess
        # scanner has been retired.
        self._dsl_detections: List[Dict] = list(ISSUE_DEFINITIONS)

    def _vprint(self, msg: str) -> None:
        if self.verbose:
            _log(f"  [detector] {msg}")

    def detect(self) -> List[Finding]:
        total_checks = len(self._dsl_detections)
        num_lines = len(self.lines)
        _log(f"  Scanning {num_lines:,} lines against {total_checks} detection definitions...")
        # RSS watchdog: log peak resident memory after each heavy phase
        # so a future memory blow-up has a paper trail (which phase
        # consumed how much). Cross-platform: tries psutil first, falls
        # back to resource.getrusage on POSIX, no-op on Windows w/o psutil.
        def _rss_mb() -> str:
            try:
                import psutil  # type: ignore
                return f"{psutil.Process().memory_info().rss / 1024 / 1024:.0f} MB"
            except Exception:
                try:
                    import resource, sys as _sys
                    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                    # ru_maxrss units differ by platform:
                    #   macOS    → bytes
                    #   Linux    → kilobytes
                    #   FreeBSD  → kilobytes
                    if _sys.platform == "darwin":
                        return f"{rss / 1024 / 1024:.0f} MB"
                    return f"{rss / 1024:.0f} MB"
                except Exception:
                    return "?"
        _log(f"  [RSS] before scan: {_rss_mb()}")
        self._rss_watch = _rss_mb  # let other phases call it
        # Diagnostic trace hook (no-op when --diagnostic not in use)
        try:
            from .diagnostic import get_tracer as _get_tracer
            _tr = _get_tracer()
        except Exception:
            _tr = None
        if _tr:
            _tr.note(f"detect() entry: lines={num_lines:,} checks={total_checks}")
            _tr.add_source_stats(self.lines)
            _tr.phase("scan_start")
        self._diag = _tr

        # Fast path: no lines to scan
        if num_lines == 0:
            _log(f"  ✓  0 issue(s) found across {total_checks} checks")
            self._compute_staleness()
            return self.findings

        # ── Source-line index ──
        # The DSL engine pass below builds Finding objects. Each Finding
        # holds a per-source slice of the log lines for evidence-window
        # context lookups. Build that index once, capped per-source via
        # collections.deque(maxlen=N) so the in-memory copy can't grow
        # unboundedly on multi-week log corpora.
        _skip_subs = _get_skip_substrings()
        _log(f"  Loaded {len(_skip_subs)} skip_substrings filter(s) from product.yaml")

        # Trace file (optional): if --trace-lines was set, the DSL pass
        # writes every matched line to disk for offline forensic review.
        trace_file = None
        if self._trace_path:
            try:
                trace_file = open(self._trace_path, "w", encoding="utf-8")
                _log(f"  Tracing matched lines to: {self._trace_path}")
            except OSError as exc:
                self._vprint(f"Could not open trace file {self._trace_path!r}: {exc}")
                trace_file = None

        # Discover evidence-only sources (referenced by detection
        # `evidence.{collected_state,related_log_patterns}.source` regex)
        evidence_source_patterns: List["re.Pattern"] = []
        for issue in ISSUE_DEFINITIONS:
            ev = issue.get("evidence") or {}
            if not isinstance(ev, dict):
                continue
            for key in ("collected_state", "related_log_patterns"):
                entries = ev.get(key) or []
                if not isinstance(entries, list):
                    continue
                for cfg in entries:
                    if not isinstance(cfg, dict):
                        continue
                    src_re = cfg.get("source")
                    if not src_re:
                        continue
                    try:
                        evidence_source_patterns.append(
                            re.compile(src_re, re.IGNORECASE)
                        )
                    except re.error:
                        continue
        evidence_sources: Set[str] = set()
        if evidence_source_patterns:
            all_sources = {src for src, _ in self.lines}
            for src in all_sources:
                if any(pat.search(src) for pat in evidence_source_patterns):
                    evidence_sources.add(src)

        # All sources go into the index (capped per-source). The DSL
        # engine determines which findings fire; the index is here
        # purely so Findings can do evidence-window lookups.
        all_index_sources = {src for src, _ in self.lines} | evidence_sources

        # Per-source cap: keep most recent N lines. 500K × ~120 bytes
        # ≈ 60 MB per source. collections.deque(maxlen=N) provides
        # sliding-window eviction.
        from collections import deque as _deque
        from .product_config import get_product_config as _get_pc
        try:
            _MAX_PER_SOURCE = int(_get_pc().get("limits", {})
                                  .get("max_lines_per_source", 500_000))
        except Exception:
            _MAX_PER_SOURCE = 500_000
        _log(f"  Building source line index for {len(all_index_sources)} source(s) "
             f"(out of {num_lines:,} total lines, per-source cap={_MAX_PER_SOURCE:,})...")
        source_lines_index: Dict[str, List[str]] = {}
        _deques: Dict[str, "_deque"] = {}
        if all_index_sources:
            for src, line in self.lines:
                if src in all_index_sources:
                    if src not in _deques:
                        _deques[src] = _deque(maxlen=_MAX_PER_SOURCE)
                    _deques[src].append(line)
            for src, dq in _deques.items():
                source_lines_index[src] = list(dq)
        _truncated = sum(1 for src in source_lines_index
                         if len(source_lines_index[src]) >= _MAX_PER_SOURCE)
        _log(f"  Indexed {len(source_lines_index)} source file(s); "
             f"{_truncated} hit cap and were truncated to last-N")
        _log(f"  [RSS] after source index: {self._rss_watch() if hasattr(self,'_rss_watch') else '?'}")
        if getattr(self, '_diag', None):
            self._diag.phase("after_source_index")
        # The legacy scanner above only ran detections with `patterns:`.
        # Detections that opt into the new DSL grammar are evaluated here
        # by the in-process engine (zscaler_analyzer.detection_dsl.engine).
        # Both paths produce Finding objects with the same shape so all
        # downstream consumers (renderers, evidence_window, root-cause
        # correlator) work identically.
        if self._dsl_detections:
            try:
                from .detection_dsl import (
                    evaluate_detection, lines_to_events,
                    trace_events_to_events,
                )
            except Exception as _exc:
                _log(f"  ⚠  DSL engine import failed: {_exc}")
                evaluate_detection = None
                lines_to_events = None
                trace_events_to_events = None
            if evaluate_detection is not None:
                _log(f"  DSL engine: scanning {len(self._dsl_detections)} "
                     f"detection(s) with `detect:` blocks...")
                # The DSL engine consumes a unified Event stream covering both:
                #   (1) raw log lines from LogCollector
                #   (2) parsed TraceEvent objects (DART, EVTX-CSV, PCAP, ETL)
                # Trace events arrive with proper timestamps + record_text
                # context already populated by their parsers, which makes
                # operators like dedupe_within / state_machine / correlate
                # work on those formats out of the box. The line-event stream
                # carries the raw log content for everything else.
                dsl_events = lines_to_events(self.lines, skip_subs=_skip_subs)
                trace_analyses = getattr(self, "_trace_analyses", None) or []
                for ta in trace_analyses:
                    try:
                        for ev in trace_events_to_events(
                                getattr(ta, "events", []) or []):
                            dsl_events.append(ev)
                    except Exception as _exc:
                        _log(f"  ⚠  DSL engine: trace adapter error: {_exc}")
                if trace_analyses:
                    _log(f"  DSL engine: {len(self.lines):,} log lines + "
                         f"{sum(len(getattr(ta, 'events', []) or []) for ta in trace_analyses):,} "
                         f"trace events fed to detections")
                # Pre-bucket events by source basename so each detection
                # only sees the events its `sources:` filter cares about.
                # On a typical 590k-event bundle this turns a per-detection
                # full-stream walk into a tiny union of buckets, often a
                # 5-15x scan-time speedup. Detections without any
                # `sources:` filter still see the full stream.
                events_by_basename = _bucket_events_by_basename(dsl_events)
                _log(f"  DSL engine: bucketed events into "
                     f"{len(events_by_basename)} source group(s) for fast scoping")
                # Release the parallel list reference. The buckets dict
                # holds every Event already; keeping `dsl_events` alive
                # for the duration of the scan was pinning ~84 bytes ×
                # line_count of working memory we don't need (496k lines
                # → ~42 MB on the bundle that motivated this fix).
                # `_scoped_events` reconstructs the no-source-filter
                # case from the bucket dict on demand.
                dsl_events = None
                # Pre-build a per-detection anchor regex so we can skip
                # detections whose required literal substrings don't
                # appear in their scoped events at all.
                anchor_filters: Dict[str, Optional[re.Pattern]] = {
                    issue["id"]: _build_anchor_filter(issue.get("detect") or {})
                    for issue in self._dsl_detections
                }
                _anchored = sum(1 for v in anchor_filters.values() if v is not None)
                _log(f"  DSL engine: literal-anchor prefilter armed for "
                     f"{_anchored}/{len(self._dsl_detections)} detection(s)")
                for issue in self._dsl_detections:
                    try:
                        scoped = _scoped_events(
                            issue.get("detect") or {},
                            events_by_basename)
                        # Cheap second pass: drop scoped events that
                        # can't possibly satisfy ANY of this detection's
                        # alternations because the required literal
                        # isn't present. Skip evaluate_detection
                        # entirely if the result is empty.
                        scoped = _filter_by_anchor(
                            scoped, anchor_filters.get(issue["id"]))
                        if not scoped:
                            self._vprint(
                                f"[dsl] - {issue['id']:10} "
                                f"{issue['name'][:50]:50} → not fired (anchor)")
                            continue
                        result = evaluate_detection(issue, scoped)
                    except Exception as _exc:
                        _log(f"  ⚠  DSL engine error on {issue.get('id', '?')}: {_exc}")
                        continue
                    if not result.fired:
                        self._vprint(
                            f"[dsl] - {issue['id']:10} "
                            f"{issue['name'][:50]:50} → not fired")
                        continue
                    matched = result.matched_lines
                    _log(f"  [dsl] ✓ {issue['id']:10} "
                         f"{issue['name'][:50]:50} → {len(matched):,} hits")
                    finding = Finding(
                        issue, matched, source_lines=source_lines_index)
                    # Attach the engine's enrich_data on the finding so
                    # renderers can pick it up alongside the existing
                    # extractor-registry outputs.
                    try:
                        setattr(finding, "_dsl_enrich_data",
                                result.enrich_data)
                        # Recovery state — used by the renderer to show
                        # an active/recovered/intermittent pill.
                        setattr(finding, "_recovery_state",
                                result.recovery_state)
                        setattr(finding, "_recovery_at", result.recovery_at)
                        setattr(finding, "_recovery_label",
                                result.recovery_label)
                    except AttributeError:
                        pass
                    self.findings.append(finding)

        _log(f"  [RSS] after detection passes: {self._rss_watch() if hasattr(self,'_rss_watch') else '?'}")
        if getattr(self, '_diag', None):
            self._diag.phase("after_detection_passes")
        _log(f"  Building timelines for {len(self.findings)} finding(s)...")
        self.findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])

        # ── Temporal staleness detection ──
        # Compute the global log window by sampling timestamps from all lines,
        # then tag each finding's timeline with a staleness status.
        _log("  Computing global log window for staleness detection...")
        self._compute_staleness()

        return self.findings

    def _compute_staleness(self) -> None:
        """Determine the global log time window and tag each finding as ACTIVE/STALE/etc."""
        # Gather all timestamps from finding timelines (already extracted)
        all_ts: List[datetime.datetime] = []
        for f in self.findings:
            all_ts.extend(f.timeline.timestamps)

        # If findings don't cover enough, sample from raw lines (fast: every 500th line)
        if len(all_ts) < 50:
            step = max(1, len(self.lines) // 2000)
            for i in range(0, len(self.lines), step):
                ts = _extract_timestamp(self.lines[i][1])
                if ts:
                    all_ts.append(ts)

        if len(all_ts) < 2:
            _log("  Staleness: insufficient timestamps — skipping")
            return

        # Future-dated parses are now rejected inside `_extract_timestamp`
        # itself, so all_ts is already credible.
        log_window_start = min(all_ts)
        log_window_end = max(all_ts)
        window_hours = (log_window_end - log_window_start).total_seconds() / 3600

        _log(f"  Log window: {log_window_start.strftime('%Y-%m-%d %H:%M')} → "
             f"{log_window_end.strftime('%Y-%m-%d %H:%M')} ({window_hours:.1f}h)")

        stale_count = 0
        resolved_count = 0
        for f in self.findings:
            status = f.timeline.compute_staleness(log_window_end, log_window_start)
            if status == "STALE":
                stale_count += 1
                _log(f"    ⏰ {f.id} — STALE (last seen {f.timeline.last_seen.strftime('%Y-%m-%d %H:%M')})")
            elif status == "POSSIBLY_RESOLVED":
                resolved_count += 1
                _log(f"    🔄 {f.id} — POSSIBLY RESOLVED (last seen {f.timeline.last_seen.strftime('%Y-%m-%d %H:%M')})")

        if stale_count or resolved_count:
            _log(f"  Staleness: {stale_count} stale, {resolved_count} possibly resolved, "
                 f"{len(self.findings) - stale_count - resolved_count} active")
        else:
            _log("  Staleness: all findings are active")


# ──────────────────────────────────────────────────────────────────────────────
#  ROOT CAUSE CORRELATOR
# ──────────────────────────────────────────────────────────────────────────────

class RootCauseCorrelator:
    """
    Correlates multiple findings to identify likely root causes
    and distinguish primary causes from symptoms.
    """

    # Cause-effect pairs loaded from detections/cause_effects.yaml (YAML-only, no fallback)
    CAUSE_EFFECT_PAIRS: List[Tuple[str, str]] = _load_cause_effects_from_yaml()

    def __init__(self, findings: List[Finding]) -> None:
        self.findings = findings
        self.finding_ids: Set[str] = {f.id for f in findings}
        self._finding_map: Dict[str, Finding] = {f.id: f for f in findings}
        self.root_causes: List[Finding] = []
        self.secondary: Set[str] = set()
        self.correlation_confidence: Dict[Tuple[str, str], str] = {}

    def _get_first_seen(self, finding: Finding) -> Optional[datetime.datetime]:
        """Extract the earliest timestamp from a finding's matched lines."""
        if hasattr(finding, 'timeline') and finding.timeline and hasattr(finding.timeline, 'first_seen'):
            return finding.timeline.first_seen
        if hasattr(finding, 'first_seen') and finding.first_seen:
            return finding.first_seen
        return None

    def _check_temporal_order(self, cause_id: str, effect_id: str) -> str:
        """Check temporal ordering of cause vs effect. Returns confidence level."""
        cause = self._finding_map.get(cause_id)
        effect = self._finding_map.get(effect_id)
        if not cause or not effect:
            return "UNKNOWN"
        cause_ts = self._get_first_seen(cause)
        effect_ts = self._get_first_seen(effect)
        if cause_ts is None or effect_ts is None:
            return "UNKNOWN"
        delta = (effect_ts - cause_ts).total_seconds()
        if delta >= 60:
            return "HIGH"       # cause clearly precedes effect by >60s
        elif delta >= 0:
            return "MEDIUM"     # cause precedes effect within 60s
        elif delta >= -30:
            return "LOW"        # effect slightly before cause (within 30s tolerance)
        else:
            return "INVERTED"   # effect clearly precedes cause — correlation may be wrong

    def correlate(self) -> Tuple[List[Finding], Set[str]]:
        _log(f"  Checking {len(self.CAUSE_EFFECT_PAIRS)} cause→effect rules against {len(self.findings)} findings...")
        matched_rules = 0
        inverted_rules = 0
        for cause_id, symptom_id in self.CAUSE_EFFECT_PAIRS:
            if cause_id in self.finding_ids and symptom_id in self.finding_ids:
                confidence = self._check_temporal_order(cause_id, symptom_id)
                self.correlation_confidence[(cause_id, symptom_id)] = confidence
                if confidence == "INVERTED":
                    # Don't mark as secondary when temporal order is clearly wrong
                    _log(f"    {cause_id} → {symptom_id}  INVERTED temporal order — skipping (effect precedes cause)")
                    inverted_rules += 1
                else:
                    self.secondary.add(symptom_id)
                    conf_label = f" [{confidence}]" if confidence != "UNKNOWN" else ""
                    _log(f"    {cause_id} → {symptom_id}  (cause → symptom{conf_label}, marking {symptom_id} as secondary)")
                    matched_rules += 1

        for f in self.findings:
            if f.id not in self.secondary:
                self.root_causes.append(f)

        _log(f"  {matched_rules} correlation rule(s) matched, {inverted_rules} inverted (skipped)")
        for rc in self.root_causes:
            _log(f"    ROOT CAUSE: [{rc.severity}] {rc.id} — {rc.name}")
        for sid in sorted(self.secondary):
            _log(f"    SECONDARY:  {sid}")

        return self.root_causes, self.secondary


# ──────────────────────────────────────────────────────────────────────────────
#  STATISTICS
# ──────────────────────────────────────────────────────────────────────────────

class Statistics:
    def __init__(self, collector: LogCollector, findings: List[Finding]) -> None:
        self.collector = collector
        self.findings = findings
        self.by_category: collections.Counter = collections.Counter()
        self.by_severity: collections.Counter = collections.Counter()
        self._build()

    def _build(self) -> None:
        for f in self.findings:
            self.by_category[f.category] += 1
            # Count findings per severity (not raw hit_count) so the counter
            # represents "how many distinct issues" per severity level.
            self.by_severity[f.severity] += 1

    # Total events matched across all findings (sum of hit_count)
    @property
    def total_events(self) -> int:
        return sum(f.hit_count for f in self.findings)

    @property
    def total_log_lines(self) -> int:   return len(self.collector.lines) + len(self.collector.unified_lines)
    @property
    def total_file_lines(self) -> int:  return len(self.collector.lines)
    @property
    def total_syslog_lines(self) -> int: return len(self.collector.unified_lines)
    @property
    def total_findings(self) -> int:    return len(self.findings)
    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == SEV_CRITICAL)
    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == SEV_HIGH)
    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == SEV_MEDIUM)
    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == SEV_LOW)
    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == SEV_INFO)

