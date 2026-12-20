"""
Connectivity Timeline renderer for Sift — product-agnostic.

Single-purpose report answering: "Is the client connected, and when did
state change?" All connection-state patterns are driven by product.yaml
under the `connectivity` key. If a product doesn't define them, sensible
generic fallbacks apply (Zscaler-style state lines, generic VPN/network
keywords).

Components shown (all configurable per product):

    ZIA / primary tunnel     — primary cloud security tunnel
    ZPA / secondary tunnel   — secondary tunnel (Zscaler Private Access etc.)
    VPN client               — third-party VPN overlay (Cisco AnyConnect,
                               GlobalProtect, OpenVPN, etc.)
    Network                  — underlying Wi-Fi / Ethernet interface

Each component's UP/DOWN states, detection regexes, and display label come
from product.yaml. See `_DEFAULT_CONFIG` at the bottom for the built-in
schema (used when product.yaml has no `connectivity` section).

CRITICAL EVENTS surfaced:
    - Outages >= 60 seconds
    - Clusters of >= 3 drops in a 5-minute window (flapping)
    - Coincident drops across 2+ components within 5 seconds (common cause)

Output: single self-contained HTML file, no external deps, no AI.
"""

from __future__ import annotations

import os
import sys
import re
import html as _html_mod
import datetime
import collections
from typing import Any, Dict, List, Optional, Tuple

from .timeline_events import (
    extract_events, TimelineEvent as _PathEvent,
    ALL_CATEGORIES as _EVENT_CATEGORIES,
    CATEGORY_LABEL as _EVENT_LABEL,
    CATEGORY_COLOR as _EVENT_COLOR,
    CATEGORY_ICON  as _EVENT_ICON,
    OUTCOME_OK, OUTCOME_WARN, OUTCOME_ERROR, OUTCOME_NEUTRAL,
    IMPORTANCE_CRITICAL, IMPORTANCE_HIGH, IMPORTANCE_MEDIUM, IMPORTANCE_LOW,
    IMPORTANCE_LABEL as _IMPORTANCE_LABEL,
)
from .product_config import (
    timeline_importance_threshold as _cfg_imp_threshold,
    timeline_raw_lines_per_event_cap as _cfg_raw_lines_cap,
    analyzer_name as _cfg_analyzer_name,
    product_full_name as _cfg_product_full_name,
    product_name as _cfg_product_name,
    author as _cfg_author,
    report_title as _cfg_report_title,
)
from .power_model import finding_html as _power_finding_html


# =============================================================================
#  Product-agnostic configuration loader
# =============================================================================

# Component keys used internally (stable — don't change without data migration)
COMPONENT_KEYS = ("primary", "secondary", "vpn", "network")


def _load_connectivity_config() -> Dict[str, Any]:
    """
    Load connectivity config from product.yaml's `connectivity` section,
    with fallbacks to generic defaults.

    Expected schema in product.yaml:

        connectivity:
          primary:
            label: "ZIA (Internet Access)"
            color: "#2563eb"
            state_transition_pattern: 'ZIA state changed\\s+From:\\s*(\\w+)\\s+To:\\s*(\\w+)'
            up_states: [CONNECTED, AUTHENTICATING, ...]
            down_states: [DISCONNECTED, SERVER_DOWN_ERROR, ...]
          secondary:
            ...
          vpn:
            label: "VPN Client"
            color: "#d4537e"
            # Alternative format: keyword-based detection (no state transitions)
            up_keywords: ['anyconnect.*connected', 'vpn.*established']
            down_keywords: ['anyconnect.*disconnect', 'vpn.*tunnel.down']
            state_keyword_pattern: 'AnyConnect[^\\n]*?state[\\s:]+(\\w+)'
            up_tokens: [CONNECTED, ESTABLISHED]
            down_tokens: [DISCONNECTED, TERMINATED]
          network:
            ...
    """
    try:
        from .product_config import get_product_config
        cfg = get_product_config().get("connectivity", {})
    except Exception:
        cfg = {}

    # Merge with defaults — user config takes precedence
    result = {}
    for key in COMPONENT_KEYS:
        merged = dict(_DEFAULT_CONFIG.get(key, {}))
        merged.update(cfg.get(key, {}))
        result[key] = merged
    return result


# =============================================================================
#  State constants
# =============================================================================

STATE_UP      = "UP"
STATE_DOWN    = "DOWN"
STATE_UNKNOWN = "UNKNOWN"


# =============================================================================
#  Default configuration (fallback when product.yaml has no `connectivity`)
#
#  Works for: Zscaler (ZIA/ZPA primary/secondary), Cisco AnyConnect VPN,
#  macOS unified log, Windows event log, Linux syslog, ZSATunnel Connected:
#  format.
# =============================================================================

_DEFAULT_CONFIG: Dict[str, Dict[str, Any]] = {
    # Patterns live in product.yaml under the `connectivity:` key.
    # Engine-level defaults intentionally contain no product-specific
    # patterns — if product.yaml is missing or has no `connectivity:`
    # section, no state changes will be detected for that component.
    # The component keys below preserve the display order.
    "primary":   {},
    "secondary": {},
    "vpn":       {},
    "network":   {},
}


# =============================================================================
#  Timestamp extraction (same patterns as collectors.py / timeline module)
# =============================================================================

_TS_PATTERNS: List[Tuple[re.Pattern, Optional[str]]] = [
    (re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\.\d+\([+-]\d{4}\)"), "%Y-%m-%d %H:%M:%S"),
    (re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\.\d+ [+-]\d{4}"),    "%Y-%m-%d %H:%M:%S"),
    (re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"),                 "%Y-%m-%d %H:%M:%S"),
    (re.compile(r"(\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}:\d{2} [AP]M)"),        "%m/%d/%Y %I:%M:%S %p"),
    (re.compile(r"([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})"),              None),
]


def _extract_ts(line: str) -> Optional[datetime.datetime]:
    """Delegate to ``timeline._extract_timestamp`` so ISO-8601 ``T``, custom
    ``product.yaml`` formats, UTC+14 future cutoff, and yearless syslog work
    identically in the connectivity timeline."""
    from .timeline import _extract_timestamp as _tl_extract_ts
    return _tl_extract_ts(line)


# =============================================================================
#  Data model
# =============================================================================

class StateChange:
    __slots__ = ("timestamp", "component", "from_state", "to_state",
                 "raw_line", "duration_sec", "is_critical", "critical_reason")

    def __init__(self, timestamp, component, from_state, to_state, raw_line):
        self.timestamp       = timestamp
        self.component       = component
        self.from_state      = from_state
        self.to_state        = to_state
        self.raw_line        = raw_line
        self.duration_sec    = 0.0
        self.is_critical     = False
        self.critical_reason = ""


class CriticalEvent:
    """A disconnect or sequence of disconnects flagged as critical."""
    __slots__ = ("kind", "timestamp", "component", "duration_sec",
                 "change_count", "components", "description", "related_changes")

    def __init__(self, kind, timestamp, description,
                 component=None, duration_sec=0.0, change_count=0,
                 components=None, related_changes=None):
        self.kind            = kind    # "long_outage" | "flap" | "coincident"
        self.timestamp       = timestamp
        self.description     = description
        self.component       = component
        self.duration_sec    = duration_sec
        self.change_count    = change_count
        self.components      = components or []
        self.related_changes = related_changes or []


class ComponentSummary:
    __slots__ = ("component", "label", "color",
                 "up_sec", "down_sec", "unknown_sec", "down_events",
                 "first_state", "last_state", "segments",
                 "longest_outage_sec", "longest_outage_start")

    def __init__(self, component, label, color):
        self.component             = component
        self.label                 = label
        self.color                 = color
        self.up_sec                = 0.0
        self.down_sec              = 0.0
        self.unknown_sec           = 0.0
        self.down_events           = 0
        self.first_state           = STATE_UNKNOWN
        self.last_state            = STATE_UNKNOWN
        self.segments: List[Tuple[datetime.datetime, datetime.datetime, str]] = []
        self.longest_outage_sec    = 0.0
        self.longest_outage_start: Optional[datetime.datetime] = None

    @property
    def uptime_pct(self) -> float:
        known = self.up_sec + self.down_sec
        if known <= 0:
            return 0.0
        return self.up_sec / known * 100.0


class ConnectivityTimeline:
    def __init__(self, changes, summaries, first_ts, last_ts,
                 critical_events, config, path_events=None,
                 render_start=None, render_end=None):
        self.changes         = changes
        self.summaries       = summaries
        self.first_ts        = first_ts   # earliest STATE-CHANGE timestamp
        self.last_ts         = last_ts    # latest STATE-CHANGE timestamp
        self.critical_events = critical_events
        self.config          = config
        self.path_events     = path_events or []   # list of TimelineEvent
        # `render_start` / `render_end` define the SVG x-axis. Usually wider
        # than [first_ts, last_ts] — we want the timeline to fill the user's
        # chosen analysis window even if only a single state change happened
        # inside it. Falls back to first_ts/last_ts when not explicitly set.
        self.render_start    = render_start or first_ts
        self.render_end      = render_end or last_ts

    @property
    def duration_hours(self) -> float:
        if self.first_ts and self.last_ts:
            return (self.last_ts - self.first_ts).total_seconds() / 3600
        return 0.0

    @property
    def total_changes(self) -> int:
        return len(self.changes)

    @property
    def total_drops(self) -> int:
        return sum(s.down_events for s in self.summaries.values())


# =============================================================================
#  Classifier factories — build component-specific classifiers from config
# =============================================================================

def _build_classifier(component_key: str, cfg: Dict[str, Any]):
    """
    Return a classifier function for a component, built from config.
    The classifier takes (line, timestamp) and returns a StateChange or None.
    """
    up_states   = set((s or "").upper() for s in cfg.get("up_states", []))
    down_states = set((s or "").upper() for s in cfg.get("down_states", []))
    up_tokens   = set((t or "").upper() for t in cfg.get("up_tokens", []))
    down_tokens = set((t or "").upper() for t in cfg.get("down_tokens", []))

    # Compile state-transition regex (ZIA/ZPA style: "... From: X To: Y")
    trans_re = None
    pat = cfg.get("state_transition_pattern")
    if pat:
        try:
            trans_re = re.compile(pat, re.IGNORECASE)
        except re.error:
            trans_re = None

    # Compile single-state keyword regex ("... state CONNECTED")
    state_kw_re = None
    pat = cfg.get("state_keyword_pattern")
    if pat:
        try:
            state_kw_re = re.compile(pat, re.IGNORECASE)
        except re.error:
            state_kw_re = None

    # Compile free-form UP/DOWN keyword regexes
    up_kws = []
    for k in cfg.get("up_keywords", []):
        try:
            up_kws.append(re.compile(k, re.IGNORECASE))
        except re.error:
            pass
    down_kws = []
    for k in cfg.get("down_keywords", []):
        try:
            down_kws.append(re.compile(k, re.IGNORECASE))
        except re.error:
            pass

    # Prefilter: cheap substring checks to avoid running regex on every line.
    # Honour explicit `prefilter_keywords` in product.yaml / timeline.yaml first;
    # otherwise derive literal anchors automatically from the configured patterns
    # via AST analysis so non-Zscaler products are never silently filtered out.
    explicit_pf = cfg.get("prefilter_keywords")
    if isinstance(explicit_pf, list) and explicit_pf:
        prefilter: Optional[Tuple[str, ...]] = tuple(
            str(k).lower() for k in explicit_pf if k
        )
    else:
        from .utils import _extract_pattern_anchors
        raw_pats: List[str] = []
        if cfg.get("state_pattern"):
            raw_pats.append(str(cfg["state_pattern"]))
        if cfg.get("state_keyword_pattern"):
            raw_pats.append(str(cfg["state_keyword_pattern"]))
        for k in cfg.get("up_keywords", []) or []:
            if k:
                raw_pats.append(str(k))
        for k in cfg.get("down_keywords", []) or []:
            if k:
                raw_pats.append(str(k))
        derived_anchors: List[str] = []
        can_prefilter = bool(raw_pats)
        for rp in raw_pats:
            anc = _extract_pattern_anchors(rp)
            if not anc:
                can_prefilter = False
                break
            for a in anc:
                al = a.lower()
                if al not in derived_anchors:
                    derived_anchors.append(al)
        prefilter = tuple(derived_anchors) if (can_prefilter and derived_anchors) else None

    def classify(line: str, ts: Optional[datetime.datetime]) -> Optional[StateChange]:
        # Fast-path prefilter — skip if the line couldn't possibly match.
        if prefilter is not None:
            line_lower = line.lower()
            if not any(kw in line_lower for kw in prefilter):
                return None

        # 1. Try explicit state transition pattern (From: X To: Y)
        if trans_re is not None:
            m = trans_re.search(line)
            if m and len(m.groups()) >= 2:
                from_raw = m.group(1).upper()
                to_raw   = m.group(2).upper()
                from_s = (STATE_UP if from_raw in up_states
                          else STATE_DOWN if from_raw in down_states
                          else STATE_UNKNOWN)
                to_s   = (STATE_UP if to_raw in up_states
                          else STATE_DOWN if to_raw in down_states
                          else STATE_UNKNOWN)
                if from_s == to_s and to_s != STATE_UNKNOWN:
                    return None
                return StateChange(ts, component_key, from_s, to_s, line)

        # 2. Try single-state keyword pattern ("state CONNECTED")
        if state_kw_re is not None:
            m = state_kw_re.search(line)
            if m:
                tok = m.group(1).upper()
                if tok in up_tokens:
                    return StateChange(ts, component_key, STATE_UNKNOWN, STATE_UP, line)
                if tok in down_tokens:
                    return StateChange(ts, component_key, STATE_UNKNOWN, STATE_DOWN, line)

        # 3. DOWN keywords first (more specific than UP for phrases like "not connected")
        for r in down_kws:
            if r.search(line):
                return StateChange(ts, component_key, STATE_UNKNOWN, STATE_DOWN, line)

        # 4. UP keywords
        for r in up_kws:
            if r.search(line):
                return StateChange(ts, component_key, STATE_UNKNOWN, STATE_UP, line)

        return None

    return classify


# =============================================================================
#  Builder
# =============================================================================

COINCIDENT_WINDOW_SEC = 5     # cross-component events within this = coincident
LONG_OUTAGE_SEC       = 60    # outage >= this = critical
FLAP_WINDOW_SEC       = 300   # 5 minutes
FLAP_MIN_DROPS        = 3     # >= N drops in window = flap

# Shutdown / sleep / hibernate detection
# DOWN periods are reclassified away from "long_outage" when:
#   1. Power-event logs (sleep/hibernate/wake) bracket the DOWN period, OR
#   2. Duration >= SHUTDOWN_THRESHOLD_SEC (machine almost certainly powered off), OR
#   3. >= SHUTDOWN_COINCIDENT_COMPS components drop simultaneously
#
# Classification priority (highest wins):
#   hibernate > sleep > shutdown > long_outage
#
# All three are shown greyed-out in Critical Events — not operational failures.
SHUTDOWN_THRESHOLD_SEC    = 7_200   # 2 h — virtually never a genuine outage
SHUTDOWN_COINCIDENT_COMPS = 3       # simultaneous N-component drop = offline event

# How close a power-event log line must be to a DOWN transition to be linked (sec)
POWER_EVENT_LINK_SEC = 120

# ── Power-event log patterns ──────────────────────────────────────────────────
import re as _re

_POWER_SLEEP_RE = _re.compile(
    r"systemWillSleep"
    r"|IOPMrootDomain.*\bSleep\b"
    r"|powerd.*\b(?:Sleep|Idle Sleep|Dark Wake|clamshell sleep)\b"
    r"|Kernel-Power.*\b(?:sleep|standby)\b"
    r"|ZSA.*\b(?:sleep|suspend)\b"
    r"|entering sleep"
    r"|system going to sleep"
    r"|sleep reason:",
    _re.IGNORECASE,
)
_POWER_HIBERNATE_RE = _re.compile(
    r"IOPMrootDomain.*[Hh]ibernate"
    r"|Kernel-Power.*hibernate"
    r"|entering hibernat"
    r"|hibernate image"
    r"|hibernateMode"
    r"|Safe Sleep",
    _re.IGNORECASE,
)
_POWER_WAKE_RE = _re.compile(
    r"systemDidWake"
    r"|IOPMrootDomain.*\bWake\b"
    r"|powerd.*\bWake\b"
    r"|Power-Troubleshooter.*(?:wake|resume)"
    r"|Kernel-Power.*\b(?:wake|resume)\b"
    r"|ZSA.*\bwake\b"
    r"|system woke"
    r"|Wake reason:",
    _re.IGNORECASE,
)

_TS_FORMATS = [
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
]

def _parse_ts_from_line(line: str) -> Optional[datetime.datetime]:
    """Extract a datetime from a log line using common timestamp formats."""
    m = _re.search(r'\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}', line)
    if not m:
        return None
    raw = m.group(0).replace("T", " ")
    for fmt in _TS_FORMATS:
        try:
            return datetime.datetime.strptime(raw[:19], fmt)
        except ValueError:
            continue
    return None


def _scan_power_events(collector) -> List[Tuple[datetime.datetime, str]]:
    """
    Scan collector lines (both file logs and OS unified/system logs) for OS
    sleep/hibernate/wake events. Returns list of (timestamp, kind) tuples
    sorted by timestamp.
    """
    events: List[Tuple[datetime.datetime, str]] = []
    lines = (getattr(collector, "lines", None) or []) + (
        getattr(collector, "unified_lines", None) or []
    )
    for _source, line in lines:
        ts = _extract_ts(line)
        if ts is None:
            continue
        if _POWER_HIBERNATE_RE.search(line):
            events.append((ts, "hibernate"))
        elif _POWER_SLEEP_RE.search(line):
            events.append((ts, "sleep"))
        elif _POWER_WAKE_RE.search(line):
            events.append((ts, "wake"))
    events.sort(key=lambda x: x[0])
    return events


def build_connectivity_timeline(collector) -> ConnectivityTimeline:
    """
    Scan collected log lines for connectivity state changes.

    Parameters
    ----------
    collector : LogCollector — uses .lines + .unified_lines
    """
    config = _load_connectivity_config()
    classifiers = [(k, _build_classifier(k, config[k])) for k in COMPONENT_KEYS]

    # Collect raw changes
    raw_changes: List[StateChange] = []
    all_lines = (collector.lines + collector.unified_lines) if collector is not None else []

    for _src, line in all_lines:
        ts = _extract_ts(line)
        for _comp, classifier in classifiers:
            change = classifier(line, ts)
            if change is not None:
                raw_changes.append(change)
                break  # one classification per line

    # Keep only timestamped, sort chronologically
    timed = [c for c in raw_changes if c.timestamp is not None]
    timed.sort(key=lambda c: c.timestamp)

    # Dedupe (same second + same component + same to_state)
    deduped: List[StateChange] = []
    seen: set = set()
    for c in timed:
        key = (c.timestamp.replace(microsecond=0), c.component, c.to_state)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(c)

    # Thread state per component (fills UNKNOWN from_state for keyword classifiers)
    current_state: Dict[str, str] = {k: STATE_UNKNOWN for k in COMPONENT_KEYS}
    threaded: List[StateChange] = []
    for c in deduped:
        if c.from_state == STATE_UNKNOWN:
            c.from_state = current_state[c.component]
        # Drop no-op transitions (UP→UP, DOWN→DOWN, and UNKNOWN→UNKNOWN)
        if c.from_state == c.to_state:
            continue
        current_state[c.component] = c.to_state
        threaded.append(c)

    # Per-component duration (time in state until next same-component change)
    by_comp: Dict[str, List[StateChange]] = {k: [] for k in COMPONENT_KEYS}
    for c in threaded:
        by_comp[c.component].append(c)

    first_ts = min((c.timestamp for c in threaded), default=None)
    last_ts  = max((c.timestamp for c in threaded), default=None)

    for comp, comp_changes in by_comp.items():
        for i, c in enumerate(comp_changes):
            if i + 1 < len(comp_changes):
                c.duration_sec = (comp_changes[i + 1].timestamp - c.timestamp).total_seconds()
            elif last_ts is not None:
                c.duration_sec = (last_ts - c.timestamp).total_seconds()

    # Build summaries
    summaries: Dict[str, ComponentSummary] = {}
    for comp in COMPONENT_KEYS:
        cfg = config[comp]
        summary = ComponentSummary(
            component=comp,
            label=cfg.get("label", comp),
            color=cfg.get("color", "#64748b"),
        )
        comp_changes = by_comp[comp]
        if not comp_changes:
            summaries[comp] = summary
            continue

        summary.first_state = comp_changes[0].to_state
        summary.last_state  = comp_changes[-1].to_state

        # Initial UNKNOWN segment before first change — count its duration once here
        initial_unknown_sec = 0.0
        if first_ts and comp_changes[0].timestamp > first_ts:
            initial_unknown_sec = (comp_changes[0].timestamp - first_ts).total_seconds()
            summary.segments.append(
                (first_ts, comp_changes[0].timestamp, STATE_UNKNOWN)
            )
        summary.unknown_sec += initial_unknown_sec

        for i, c in enumerate(comp_changes):
            seg_start = c.timestamp
            if i + 1 < len(comp_changes):
                seg_end = comp_changes[i + 1].timestamp
            elif last_ts is not None:
                seg_end = last_ts
            else:
                continue
            summary.segments.append((seg_start, seg_end, c.to_state))
            dur = (seg_end - seg_start).total_seconds()
            if c.to_state == STATE_UP:
                summary.up_sec += dur
            elif c.to_state == STATE_DOWN:
                summary.down_sec += dur
                summary.down_events += 1
                if dur > summary.longest_outage_sec:
                    summary.longest_outage_sec   = dur
                    summary.longest_outage_start = seg_start
            else:
                summary.unknown_sec += dur

        summaries[comp] = summary

    # ── Critical event detection ──────────────────────────────────────────────
    critical: List[CriticalEvent] = []

    # ── Power-event signals (sleep / hibernate / wake from OS logs) ──────────
    _power_events = _scan_power_events(collector)

    # ── Simultaneous-drop timestamps (coincident multi-component offline) ─────
    _all_down = sorted(
        [c for changes in by_comp.values() for c in changes if c.to_state == STATE_DOWN],
        key=lambda x: x.timestamp,
    )
    _coincident_offline_ts: List[datetime.datetime] = []
    _i = 0
    while _i < len(_all_down):
        _window_end = _all_down[_i].timestamp + datetime.timedelta(seconds=COINCIDENT_WINDOW_SEC)
        _cluster = [_all_down[_i]]
        _j = _i + 1
        while _j < len(_all_down) and _all_down[_j].timestamp <= _window_end:
            _cluster.append(_all_down[_j])
            _j += 1
        if len({c.component for c in _cluster}) >= SHUTDOWN_COINCIDENT_COMPS:
            _coincident_offline_ts.append(_all_down[_i].timestamp)
            _i = _j
        else:
            _i += 1

    def _classify_offline(c) -> str:
        """
        Classify a DOWN change as 'sleep', 'hibernate', 'shutdown', or
        'long_outage'. Priority: hibernate > sleep > shutdown > long_outage.
        """
        # Search for power events within POWER_EVENT_LINK_SEC of the DOWN start
        nearby_power = [
            kind for (ts, kind) in _power_events
            if abs((c.timestamp - ts).total_seconds()) <= POWER_EVENT_LINK_SEC
        ]
        if "hibernate" in nearby_power:
            return "hibernate"
        if "sleep" in nearby_power:
            return "sleep"
        # Fallback: duration or coincident-drop heuristics
        if c.duration_sec >= SHUTDOWN_THRESHOLD_SEC:
            return "shutdown"
        for ts in _coincident_offline_ts:
            if abs((c.timestamp - ts).total_seconds()) <= COINCIDENT_WINDOW_SEC:
                return "shutdown"
        return "long_outage"

    _OFFLINE_DESCRIPTIONS = {
        "sleep":     "device went to sleep",
        "hibernate": "device hibernated",
        "shutdown":  "device offline / shutdown",
    }

    # 1. Long outages per component
    for comp, comp_changes in by_comp.items():
        for c in comp_changes:
            if c.to_state == STATE_DOWN and c.duration_sec >= LONG_OUTAGE_SEC:
                c.is_critical = True
                label = config[comp].get("label", comp)
                kind  = _classify_offline(c)
                if kind in _OFFLINE_DESCRIPTIONS:
                    c.critical_reason = f"{kind} {int(c.duration_sec)}s"
                    suffix = _OFFLINE_DESCRIPTIONS[kind]
                    critical.append(CriticalEvent(
                        kind=kind,
                        timestamp=c.timestamp,
                        description=f"{label} was DOWN for {_fmt_duration(c.duration_sec)} — {suffix}",
                        component=comp,
                        duration_sec=c.duration_sec,
                        related_changes=[c],
                    ))
                else:
                    c.critical_reason = f"outage {int(c.duration_sec)}s"
                    critical.append(CriticalEvent(
                        kind="long_outage",
                        timestamp=c.timestamp,
                        description=f"{label} was DOWN for {_fmt_duration(c.duration_sec)}",
                        component=comp,
                        duration_sec=c.duration_sec,
                        related_changes=[c],
                    ))

    # 2. Flapping (rapid drop sequences per component)
    for comp, comp_changes in by_comp.items():
        drops = [c for c in comp_changes if c.to_state == STATE_DOWN]
        if len(drops) < FLAP_MIN_DROPS:
            continue
        # Sliding window
        i = 0
        while i < len(drops):
            window_end = drops[i].timestamp + datetime.timedelta(seconds=FLAP_WINDOW_SEC)
            cluster = [drops[i]]
            j = i + 1
            while j < len(drops) and drops[j].timestamp <= window_end:
                cluster.append(drops[j])
                j += 1
            if len(cluster) >= FLAP_MIN_DROPS:
                for c in cluster:
                    c.is_critical = True
                    c.critical_reason = f"flap ({len(cluster)}×)"
                label = config[comp].get("label", comp)
                span = (cluster[-1].timestamp - cluster[0].timestamp).total_seconds()
                critical.append(CriticalEvent(
                    kind="flap",
                    timestamp=cluster[0].timestamp,
                    description=(f"{label} flapped — {len(cluster)} drops in "
                                 f"{_fmt_duration(span)}"),
                    component=comp,
                    change_count=len(cluster),
                    related_changes=cluster,
                ))
                i = j
            else:
                i += 1

    # 3. Coincident drops (multi-component within window)
    down_changes = [c for c in threaded if c.to_state == STATE_DOWN]
    i = 0
    while i < len(down_changes):
        cluster = [down_changes[i]]
        j = i + 1
        while (j < len(down_changes)
               and (down_changes[j].timestamp - down_changes[i].timestamp).total_seconds()
                   <= COINCIDENT_WINDOW_SEC):
            cluster.append(down_changes[j])
            j += 1
        comps = sorted({c.component for c in cluster})
        if len(cluster) >= 2 and len(comps) >= 2:
            for c in cluster:
                c.is_critical = True
                if not c.critical_reason:
                    c.critical_reason = "coincident"
            labels = [config[k].get("label", k) for k in comps]
            span_s = (cluster[-1].timestamp - cluster[0].timestamp).total_seconds()
            critical.append(CriticalEvent(
                kind="coincident",
                timestamp=cluster[0].timestamp,
                description=(f"{len(comps)} components dropped within "
                             f"{span_s:.1f}s — likely common root cause"),
                components=comps,
                change_count=len(cluster),
                related_changes=cluster,
            ))
            i = j
        else:
            i += 1

    # Sort critical events chronologically
    critical.sort(key=lambda e: e.timestamp)

    # ── Extract path events (DNS, URL, ZPA apps, VPN, Auth, etc.) ─────────
    path_events = extract_events(collector)
    # Expand the timeline window to include ALL events too — we want the full
    # picture (state changes + events), not just the state-change window.
    if path_events:
        event_ts = [e.timestamp for e in path_events if e.timestamp]
        if event_ts:
            ev_min, ev_max = min(event_ts), max(event_ts)
            first_ts = min(first_ts, ev_min) if first_ts else ev_min
            last_ts  = max(last_ts,  ev_max) if last_ts  else ev_max

    # Render window — prefer the analysis window the user chose (set by
    # collector.filter_lines_by_timestamp). This is what makes the bar chart
    # span the user's "last 6 hours" even if only one state change happened
    # inside it. Fall back to the actual state-change span when no window
    # was applied (live mode + hours, no time_start, etc.).
    applied_start = getattr(collector, "applied_window_start", None)
    applied_end   = getattr(collector, "applied_window_end", None)
    render_start  = applied_start or first_ts
    render_end    = applied_end   or last_ts

    return ConnectivityTimeline(
        changes=threaded,
        summaries=summaries,
        first_ts=first_ts,
        last_ts=last_ts,
        critical_events=critical,
        config=config,
        path_events=path_events,
        render_start=render_start,
        render_end=render_end,
    )


# =============================================================================
#  HTML rendering helpers
# =============================================================================

_COLOR_UP      = "#22c55e"
_COLOR_DOWN    = "#ef4444"
_COLOR_UNKNOWN = "#cbd5e1"
_COLOR_CRIT    = "#dc2626"


def _fmt_duration(sec: float) -> str:
    if sec < 1:
        return "<1s"
    if sec < 60:
        return f"{int(sec)}s"
    if sec < 3600:
        m = int(sec // 60)
        s = int(sec % 60)
        return f"{m}m {s}s" if s else f"{m}m"
    h = int(sec // 3600)
    m = int((sec % 3600) // 60)
    return f"{h}h {m}m" if m else f"{h}h"


def _e(s: Any) -> str:
    return _html_mod.escape(str(s), quote=True)


def _fmt_ts(dt: Optional[datetime.datetime]) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else ""


def _state_color(state: str) -> str:
    return {STATE_UP: _COLOR_UP, STATE_DOWN: _COLOR_DOWN}.get(state, _COLOR_UNKNOWN)


_CRIT_ICON = {
    "long_outage": "⏱",
    "flap":        "⚡",
    "coincident":  "⇅",
    "shutdown":    "⏻",
    "sleep":       "💤",
    "hibernate":   "🌙",
}
_CRIT_LABEL = {
    "long_outage": "Long outage",
    "flap":        "Flapping",
    "coincident":  "Coincident drops",
    "shutdown":    "Shutdown / device offline",
    "sleep":       "Sleep",
    "hibernate":   "Hibernate",
}
# These are informational / expected — shown greyed-out, not red
_CRIT_MUTED = {"shutdown", "sleep", "hibernate"}


# =============================================================================
#  SVG timeline chart
# =============================================================================

def _build_status_panel(tl: ConnectivityTimeline, reason: str) -> str:
    """Fallback when there isn't enough state-change data to plot a temporal
    bar chart (e.g. only one state change in the window — first_ts == last_ts).

    Renders a per-component status panel so the user still sees the meaningful
    information: current state, when each component was last observed, total
    UP/DOWN time, and longest outage if any. Beats an empty 'Log window too
    short' message that gives no signal."""
    rows: List[str] = []
    for comp in COMPONENT_KEYS:
        s = tl.summaries.get(comp)
        if s is None:
            continue
        state = s.last_state or STATE_UNKNOWN
        color = _state_color(state)
        # Pill: current state
        pill = (
            f'<span style="display:inline-block;padding:2px 10px;'
            f'border-radius:10px;background:{color};color:white;'
            f'font-size:12px;font-weight:600">{_e(state)}</span>'
        )
        # Up/down summary text
        known_sec = s.up_sec + s.down_sec
        if known_sec > 0:
            up_pct = s.up_sec / known_sec * 100.0
            uptime_text = (
                f"{up_pct:.1f}% UP "
                f"({_fmt_duration(s.up_sec)} up / {_fmt_duration(s.down_sec)} down)"
            )
        else:
            uptime_text = "no time-bounded data"
        # Outage text
        outage_text = ""
        if s.longest_outage_sec > 0:
            outage_text = (
                f'<div style="font-size:12px;color:#475569;margin-top:2px">'
                f'longest outage: {_fmt_duration(s.longest_outage_sec)}'
            )
            if s.longest_outage_start:
                outage_text += f' @ {_fmt_ts(s.longest_outage_start)}'
            outage_text += '</div>'
        # Drop-count text
        drops_text = ""
        if s.down_events:
            drops_text = (
                f'<div style="font-size:12px;color:#475569">'
                f'{s.down_events} drop{"s" if s.down_events != 1 else ""} observed</div>'
            )
        rows.append(
            f'<tr>'
            f'<td style="padding:8px 12px;border-bottom:1px solid #e2e8f0;'
            f'vertical-align:top;font-weight:600;color:#1e293b">'
            f'{_e(s.label)}</td>'
            f'<td style="padding:8px 12px;border-bottom:1px solid #e2e8f0">'
            f'{pill}</td>'
            f'<td style="padding:8px 12px;border-bottom:1px solid #e2e8f0;'
            f'color:#475569;font-size:13px">'
            f'{uptime_text}{drops_text}{outage_text}</td>'
            f'</tr>'
        )

    # Window summary: when first / last timestamp seen across all components
    window_summary = ""
    if tl.first_ts and tl.last_ts:
        if tl.first_ts == tl.last_ts:
            window_summary = (
                f'Only one timestamped state event observed '
                f'(at {_fmt_ts(tl.first_ts)}) — not enough span to plot a bar chart.'
            )
        else:
            window_summary = (
                f'{tl.total_changes} state change(s) between '
                f'{_fmt_ts(tl.first_ts)} and {_fmt_ts(tl.last_ts)}.'
            )
    else:
        window_summary = (
            'No timestamped state-change events parsed in the active window. '
            'Components below show last known state from log content.'
        )

    return (
        f'<div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;'
        f'padding:14px 16px;margin:8px 0">'
        f'<div style="font-size:13px;color:#64748b;margin-bottom:8px">'
        f'<strong>{_e(reason)}</strong> — {_e(window_summary)}</div>'
        f'<table style="width:100%;border-collapse:collapse;font-size:14px">'
        f'<thead><tr>'
        f'<th style="text-align:left;padding:6px 12px;color:#64748b;'
        f'font-weight:600;font-size:12px;text-transform:uppercase;'
        f'border-bottom:2px solid #cbd5e1">Component</th>'
        f'<th style="text-align:left;padding:6px 12px;color:#64748b;'
        f'font-weight:600;font-size:12px;text-transform:uppercase;'
        f'border-bottom:2px solid #cbd5e1">Last state</th>'
        f'<th style="text-align:left;padding:6px 12px;color:#64748b;'
        f'font-weight:600;font-size:12px;text-transform:uppercase;'
        f'border-bottom:2px solid #cbd5e1">Window stats</th>'
        f'</tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table></div>'
    )


def _segments_for_render(summary: ComponentSummary,
                         render_start: datetime.datetime,
                         render_end: datetime.datetime
                         ) -> List[Tuple[datetime.datetime, datetime.datetime, str]]:
    """Return the list of (start, end, state) tuples that fully cover the
    render window for one component. Implements Grafana's "last value sticks"
    semantics: the most recent known state extends forward to render_end,
    and any gap before the first observed change is filled with UNKNOWN.

    With this, a component that had a single state change in the window
    still gets a full-width bar — UNKNOWN before the change, the new state
    after (and out to render_end). A component with no state changes gets
    a single UNKNOWN bar across the whole window."""
    out: List[Tuple[datetime.datetime, datetime.datetime, str]] = []
    cursor = render_start

    for seg_start, seg_end, state in summary.segments:
        s = max(seg_start, render_start)
        e = min(seg_end,   render_end)
        if s >= e:
            continue
        if s > cursor:
            out.append((cursor, s, STATE_UNKNOWN))
        out.append((s, e, state))
        cursor = e

    if cursor < render_end:
        # Sticky: extend last known state to the end of the window.
        # If no segments at all, last_state is UNKNOWN — we still draw it,
        # which renders as a grey "no data" band like Grafana shows.
        trailing = summary.last_state or STATE_UNKNOWN
        out.append((cursor, render_end, trailing))

    return out


def _build_timeline_svg(tl: ConnectivityTimeline) -> str:
    rs = tl.render_start
    re_ = tl.render_end
    # If there's truly no window at all (no state changes parsed AND the
    # collector didn't apply a window), pad around `now` so we still show
    # the row layout instead of a useless empty box.
    if rs is None or re_ is None:
        now = datetime.datetime.now()
        rs = rs or now - datetime.timedelta(hours=1)
        re_ = re_ or now
    # If the window collapses to a point (or inverts), pad it symmetrically
    # so the SVG has a positive span and bars are visible.
    window_sec = (re_ - rs).total_seconds()
    if window_sec <= 0:
        pad = datetime.timedelta(minutes=15)
        rs, re_ = rs - pad, re_ + pad
        window_sec = (re_ - rs).total_seconds()

    # Which event categories have data? Only render lanes for those
    events_by_cat: Dict[str, List[Any]] = {cat: [] for cat in _EVENT_CATEGORIES}
    for ev in tl.path_events:
        events_by_cat[ev.category].append(ev)
    active_event_cats = [c for c in _EVENT_CATEGORIES if events_by_cat[c]]

    # Layout
    W, LABEL_W   = 1100, 220
    ROW_H, ROW_GAP, AXIS_H = 44, 10, 34
    EVENT_LANE_H = 22   # shorter lanes for event categories
    EVENT_GAP    = 4
    PAD_T, PAD_B = 12, 20
    bar_w  = W - LABEL_W - 20

    state_rows_h = len(COMPONENT_KEYS) * (ROW_H + ROW_GAP)
    event_rows_h = len(active_event_cats) * (EVENT_LANE_H + EVENT_GAP)
    divider_h    = 10 if active_event_cats else 0
    H = PAD_T + state_rows_h + divider_h + event_rows_h + AXIS_H + PAD_B

    def x_for(ts: datetime.datetime) -> float:
        # Clip to render window so out-of-range tooltips/path-events don't
        # overflow the bar area.
        if ts < rs:
            return LABEL_W
        if ts > re_:
            return LABEL_W + bar_w
        return LABEL_W + ((ts - rs).total_seconds() / window_sec) * bar_w

    parts: List[str] = []
    parts.append(
        f'<svg viewBox="0 0 {W} {H}" width="100%" '
        f'style="display:block;font-family:-apple-system,BlinkMacSystemFont,sans-serif">'
    )

    # Component rows
    for i, comp in enumerate(COMPONENT_KEYS):
        y = PAD_T + i * (ROW_H + ROW_GAP)
        summary = tl.summaries[comp]

        # Label
        parts.append(
            f'<text x="{LABEL_W - 14}" y="{y + ROW_H/2 + 2}" '
            f'font-size="13" font-weight="600" fill="#1e293b" '
            f'text-anchor="end">{_e(summary.label)}</text>'
        )
        up_pct = summary.uptime_pct
        pct_color = _COLOR_UP if up_pct >= 99 else (
            "#f59e0b" if up_pct >= 95 else _COLOR_DOWN
        )
        sub = f"{up_pct:.1f}% up · {summary.down_events} drop(s)"
        parts.append(
            f'<text x="{LABEL_W - 14}" y="{y + ROW_H/2 + 18}" '
            f'font-size="11" fill="{pct_color}" text-anchor="end">{_e(sub)}</text>'
        )

        # Row base
        parts.append(
            f'<rect x="{LABEL_W}" y="{y}" width="{bar_w}" height="{ROW_H}" '
            f'fill="{_COLOR_UNKNOWN}" opacity="0.25" rx="4"/>'
        )

        # Segments — extended to fill the entire render window with sticky-
        # last-state semantics (matches Grafana's state-timeline panel).
        for seg_start, seg_end, state in _segments_for_render(summary, rs, re_):
            x1 = x_for(seg_start)
            x2 = x_for(seg_end)
            sw = max(1.0, x2 - x1)
            color = _state_color(state)
            opacity = "0.35" if state == STATE_UNKNOWN else "1.0"
            seg_dur = (seg_end - seg_start).total_seconds()
            tooltip = (f"{summary.label}  —  {state}\n"
                       f"{_fmt_ts(seg_start)}  →  {_fmt_ts(seg_end)}\n"
                       f"Duration: {_fmt_duration(seg_dur)}")
            parts.append(
                f'<rect x="{x1:.1f}" y="{y}" width="{sw:.1f}" height="{ROW_H}" '
                f'fill="{color}" opacity="{opacity}" rx="2">'
                f'<title>{_e(tooltip)}</title></rect>'
            )

        # Critical outage hatched overlay
        for c in [ch for ch in tl.changes
                  if ch.component == comp and ch.is_critical and ch.to_state == STATE_DOWN]:
            x1 = x_for(c.timestamp)
            end_ts = (c.timestamp + datetime.timedelta(seconds=c.duration_sec)
                      if c.duration_sec > 0 else c.timestamp + datetime.timedelta(seconds=1))
            x2 = x_for(min(end_ts, re_))
            sw = max(2.0, x2 - x1)
            tooltip = (f"⚠ CRITICAL  —  {summary.label}\n"
                       f"DOWN for {_fmt_duration(c.duration_sec)}\n"
                       f"Started: {_fmt_ts(c.timestamp)}\n"
                       f"Reason: {c.critical_reason or 'long outage'}")
            parts.append(
                f'<rect x="{x1:.1f}" y="{y}" width="{sw:.1f}" height="{ROW_H}" '
                f'fill="none" stroke="{_COLOR_CRIT}" stroke-width="2" '
                f'stroke-dasharray="4,2" rx="2" class="crit-outage-marker" '
                f'data-comp="{c.component}" data-ts="{c.timestamp.isoformat()}" '
                f'data-dur="{c.duration_sec:.0f}" style="cursor:pointer">'
                f'<title>{_e(tooltip)}  (click to filter events to this window)</title></rect>'
            )

        # Row border
        parts.append(
            f'<rect x="{LABEL_W}" y="{y}" width="{bar_w}" height="{ROW_H}" '
            f'fill="none" stroke="#e2e8f0" stroke-width="1" rx="4"/>'
        )

    # ── Event lanes (DNS, URL, ZPA_APP, etc.) ──────────────────────────────
    event_lanes_start_y = PAD_T + state_rows_h + divider_h
    if active_event_cats:
        # Divider line between state bars and event lanes
        div_y = PAD_T + state_rows_h + 4
        parts.append(
            f'<line x1="{LABEL_W - 10}" y1="{div_y}" x2="{LABEL_W + bar_w}" y2="{div_y}" '
            f'stroke="#e2e8f0" stroke-width="1" stroke-dasharray="2,2"/>'
        )
        # Section label
        parts.append(
            f'<text x="{LABEL_W - 14}" y="{div_y - 2}" font-size="10" '
            f'font-weight="700" fill="#94a3b8" text-anchor="end" '
            f'letter-spacing="0.1em">PATH EVENTS</text>'
        )

    for i, cat in enumerate(active_event_cats):
        lane_y = event_lanes_start_y + i * (EVENT_LANE_H + EVENT_GAP)
        cat_label = _EVENT_LABEL[cat]
        cat_color = _EVENT_COLOR[cat]

        # Lane label
        parts.append(
            f'<text x="{LABEL_W - 14}" y="{lane_y + EVENT_LANE_H/2 + 4}" '
            f'font-size="11" font-weight="600" fill="{cat_color}" '
            f'text-anchor="end">{_e(cat_label)}</text>'
        )

        # Lane background
        parts.append(
            f'<rect x="{LABEL_W}" y="{lane_y}" width="{bar_w}" height="{EVENT_LANE_H}" '
            f'fill="#f8fafc" stroke="#e2e8f0" stroke-width="0.5" rx="3"/>'
        )

        # Plot events as markers
        for ev in events_by_cat[cat]:
            x = x_for(ev.timestamp)
            # Color by outcome
            marker_color = {
                OUTCOME_OK:      "#22c55e",
                OUTCOME_WARN:    "#f59e0b",
                OUTCOME_ERROR:   "#ef4444",
                OUTCOME_NEUTRAL: cat_color,
            }.get(ev.outcome_class, cat_color)

            if ev.count > 1:
                # Deduped cluster — render as a small bar spanning the time range
                x_end = x_for(ev.last_timestamp) if ev.last_timestamp else x + 3
                w = max(3.0, x_end - x)
                subj_snip = (ev.subject[:60] + "…") if len(ev.subject) > 60 else ev.subject
                span_str = _fmt_duration(ev.span_sec) if ev.span_sec >= 1 else "<1s"
                tooltip = (f"{cat_label}  —  {ev.importance_label}\n"
                           f"{_fmt_ts(ev.timestamp)}\n"
                           f"{ev.description}\n"
                           f"Subject: {subj_snip or '—'}\n"
                           f"Count: {ev.count}× over {span_str}")
                parts.append(
                    f'<rect x="{x:.1f}" y="{lane_y + 4}" width="{w:.1f}" '
                    f'height="{EVENT_LANE_H - 8}" fill="{marker_color}" '
                    f'opacity="0.8" rx="1.5">'
                    f'<title>{_e(tooltip)}</title></rect>'
                )
                # Count badge if >= 10
                if ev.count >= 10 and w > 20:
                    parts.append(
                        f'<text x="{x + w/2:.1f}" y="{lane_y + EVENT_LANE_H/2 + 3}" '
                        f'font-size="9" font-weight="700" fill="#fff" '
                        f'text-anchor="middle" pointer-events="none">{ev.count}×</text>'
                    )
            else:
                # Single event — circle marker
                subj_snip = (ev.subject[:60] + "…") if len(ev.subject) > 60 else ev.subject
                tooltip = (f"{cat_label}  —  {ev.importance_label}\n"
                           f"{_fmt_ts(ev.timestamp)}\n"
                           f"{ev.description}\n"
                           f"Subject: {subj_snip or '—'}")
                parts.append(
                    f'<circle cx="{x:.1f}" cy="{lane_y + EVENT_LANE_H/2}" '
                    f'r="3" fill="{marker_color}" opacity="0.9">'
                    f'<title>{_e(tooltip)}</title></circle>'
                )

    # Time axis (positioned after event lanes)
    axis_y = event_lanes_start_y + event_rows_h + 4
    parts.append(
        f'<line x1="{LABEL_W}" y1="{axis_y}" x2="{LABEL_W + bar_w}" y2="{axis_y}" '
        f'stroke="#94a3b8" stroke-width="1"/>'
    )
    n_ticks = 7
    for k in range(n_ticks):
        frac = k / (n_ticks - 1)
        ts   = rs + datetime.timedelta(seconds=window_sec * frac)
        x    = LABEL_W + frac * bar_w
        parts.append(
            f'<line x1="{x:.1f}" y1="{axis_y}" x2="{x:.1f}" y2="{axis_y + 4}" '
            f'stroke="#94a3b8" stroke-width="1"/>'
        )
        label = (ts.strftime("%m-%d %H:%M") if k in (0, n_ticks - 1)
                 else ts.strftime("%H:%M"))
        anchor = "start" if k == 0 else ("end" if k == n_ticks - 1 else "middle")
        parts.append(
            f'<text x="{x:.1f}" y="{axis_y + 18}" font-size="11" '
            f'fill="#64748b" text-anchor="{anchor}">{_e(label)}</text>'
        )

    # Coincident event marker lines (purple dashed, spanning full height)
    for ev in tl.critical_events:
        if ev.kind != "coincident":
            continue
        x = x_for(ev.timestamp)
        comp_labels = ", ".join(tl.config[k].get("label", k) for k in ev.components)
        tooltip = (f"⇅ COINCIDENT DROPS\n"
                   f"{_fmt_ts(ev.timestamp)}\n"
                   f"{ev.description}\n"
                   f"Components: {comp_labels}")
        parts.append(
            f'<line x1="{x:.1f}" y1="{PAD_T - 8}" x2="{x:.1f}" y2="{axis_y}" '
            f'stroke="#7c3aed" stroke-width="1.5" stroke-dasharray="3,2" opacity="0.7">'
            f'<title>{_e(tooltip)}</title></line>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


# =============================================================================
#  Tier 2: Investigations section — one narrative per root-cause finding
# =============================================================================

_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_SEV_COLORS = {"CRITICAL": "#dc2626", "HIGH": "#ea580c",
               "MEDIUM": "#2563eb", "LOW": "#64748b", "INFO": "#94a3b8"}


def _render_dsl_enrich_html(finding) -> str:
    """Render `_dsl_enrich_data` (produced by the DSL engine) as HTML.

    Generates a card-style block matching the look of the existing
    `*_summary_html` extractor outputs, so DSL-driven detections display
    the same kind of structured data (counters, stats, top-N aggregates,
    state-machine durations, distinct error lists, rate aggregations)
    that hand-coded Python extractors do.

    Returns "" if the finding has no DSL enrich data.
    """
    data = getattr(finding, "_dsl_enrich_data", None)
    if not isinstance(data, dict) or not data:
        return ""
    parts: List[str] = ['<div class="dsl-enrich-block">']

    def _row(label: str, value: Any) -> str:
        return (f'<tr><th>{_e(label)}</th>'
                f'<td>{_e(value)}</td></tr>')

    # ── counters: simple {name: int} mapping ──────────────────────────
    counters = data.get("counters") or {}
    if counters:
        parts.append('<div class="dsl-section">')
        parts.append('<div class="dsl-h">Counters</div>')
        parts.append('<table class="dsl-tbl">')
        for k, v in counters.items():
            parts.append(_row(k, f"{v:,}" if isinstance(v, int) else v))
        parts.append('</table></div>')

    # ── stats: built-in aggregations ──────────────────────────────────
    stats = data.get("stats") or {}
    if stats:
        parts.append('<div class="dsl-section">')
        parts.append('<div class="dsl-h">Statistics</div>')
        parts.append('<table class="dsl-tbl">')
        for k, v in stats.items():
            disp = v
            # Format gap-style numerics with units
            if isinstance(v, float) and "gap" in k:
                disp = f"{v:.2f} s"
            elif isinstance(v, float) and ("rate" in k or "per_minute" in k
                                            or "per_second" in k):
                disp = f"{v:.2f}"
            parts.append(_row(k, disp))
        parts.append('</table></div>')

    # ── aggregate: nested {name: {key: count}} ───────────────────────
    agg = data.get("aggregate") or {}
    for agg_name, buckets in agg.items():
        if not buckets:
            continue
        parts.append('<div class="dsl-section">')
        parts.append(f'<div class="dsl-h">Top — {_e(agg_name)}</div>')
        parts.append('<table class="dsl-tbl">')
        # buckets is dict ordered by count desc (engine guarantees this)
        for k, v in buckets.items():
            parts.append(_row(k, f"{v:,}" if isinstance(v, int) else v))
        parts.append('</table></div>')

    # ── state_machine: per-state durations + outage tracking ─────────
    sm = data.get("state_machine") or {}
    if sm:
        parts.append('<div class="dsl-section">')
        parts.append('<div class="dsl-h">State machine</div>')
        parts.append('<table class="dsl-tbl">')
        if "transition_count" in sm:
            parts.append(_row("Transitions", f"{sm['transition_count']:,}"))
        if "total_time_in_bad_states" in sm:
            parts.append(_row("Total bad-state time",
                              f"{sm['total_time_in_bad_states']:.1f} s"))
        if "longest_period_in_bad_states" in sm:
            parts.append(_row("Longest outage",
                              f"{sm['longest_period_in_bad_states']:.1f} s"))
        durations = sm.get("state_durations") or {}
        for state, sec in durations.items():
            parts.append(_row(f"  in {state}", f"{sec:.1f} s"))
        parts.append('</table></div>')

    # ── collect_unique: distinct strings ─────────────────────────────
    cu = data.get("collect_unique") or {}
    for cu_name, items in cu.items():
        if not items:
            continue
        parts.append('<div class="dsl-section">')
        parts.append(f'<div class="dsl-h">Distinct — {_e(cu_name)}</div>')
        parts.append('<ul class="dsl-list">')
        for item in items:
            parts.append(f'<li>{_e(item)}</li>')
        parts.append('</ul></div>')

    # ── rate: time-bucketed counts ────────────────────────────────────
    rate = data.get("rate") or {}
    if rate:
        parts.append('<div class="dsl-section">')
        parts.append('<div class="dsl-h">Rate</div>')
        parts.append('<table class="dsl-tbl">')
        for k, v in rate.items():
            parts.append(_row(k, v))
        parts.append('</table></div>')

    # ── extract_first: name → {field: value} ─────────────────────────
    ef = data.get("extract_first") or {}
    for name, fields in ef.items():
        if not fields:
            continue
        parts.append('<div class="dsl-section">')
        parts.append(f'<div class="dsl-h">{_e(name)}</div>')
        parts.append('<table class="dsl-tbl">')
        for k, v in fields.items():
            parts.append(_row(k, v))
        parts.append('</table></div>')

    if len(parts) == 1:    # nothing was added
        return ""

    parts.append("""<style>
.dsl-enrich-block{margin:8px 0;padding:8px 0;border-top:1px solid #e2e8f0}
.dsl-section{margin:8px 0}
.dsl-h{font-size:0.78rem;color:#475569;text-transform:uppercase;letter-spacing:0.04em;margin-bottom:4px}
.dsl-tbl{width:100%;border-collapse:collapse;font-size:0.78rem}
.dsl-tbl th{text-align:left;color:#64748b;font-weight:500;padding:2px 6px 2px 0;width:200px;vertical-align:top}
.dsl-tbl td{color:#0f172a;padding:2px 0;font-family:ui-monospace,monospace;word-break:break-word}
.dsl-list{font-size:0.78rem;margin:4px 0;padding-left:18px;font-family:ui-monospace,monospace;color:#0f172a}
.dsl-list li{padding:2px 0}
</style>""")
    parts.append('</div>')
    return "".join(parts)


def _render_references_html(finding) -> str:
    """Render the detection's `references:` field as a "See also" block.

    Each reference is either a bare URL string or a {title, url, note}
    mapping. URLs render as clickable links opening in a new tab.
    Rendered inside the finding card alongside fixes / evidence / DSL
    enrich data.
    """
    issue = getattr(finding, "issue_def", None) or {}
    refs = issue.get("references") or []
    if not refs:
        return ""
    items = []
    for r in refs:
        if isinstance(r, str):
            url = r
            # Default title: the URL's host + path tail
            title = url.replace("https://", "").replace("http://", "")
        elif isinstance(r, dict):
            url = r.get("url", "")
            title = r.get("title") or url.replace(
                "https://", "").replace("http://", "")
            note = r.get("note", "")
            if note:
                title += f" — {note}"
        else:
            continue
        if not url:
            continue
        url_stripped = str(url).strip()
        if not url_stripped.lower().startswith(("https://", "http://")):
            continue
        items.append(
            f'<li><a href="{_e(url_stripped)}" target="_blank" rel="noopener noreferrer" '
            f'class="ref-link">{_e(title)}</a></li>'
        )
    if not items:
        return ""
    return (
        '<div class="finding-refs">'
        '<div class="ref-head">📎 See also (vendor docs)</div>'
        f'<ul class="ref-list">{"".join(items)}</ul>'
        '</div>'
        '<style>'
        '.finding-refs{margin-top:8px;padding-top:8px;'
        'border-top:1px solid #e2e8f0}'
        '.ref-head{font-size:0.78rem;color:#475569;text-transform:uppercase;'
        'letter-spacing:0.04em;margin-bottom:4px;font-weight:600}'
        '.ref-list{margin:0;padding-left:18px;font-size:0.82rem}'
        '.ref-list li{padding:2px 0}'
        '.ref-link{color:#2563eb;text-decoration:none}'
        '.ref-link:hover{text-decoration:underline}'
        '</style>'
    )


def _build_investigations_section(findings, root_cause_ids, secondary_ids,
                                   cause_effect_pairs, detected_os, esc) -> str:
    """Render one investigation panel per root-cause finding.

    Each panel stitches together:
      - severity + id + name headline
      - the full description
      - any extractor output (CSC-009 cadence, ZIA-003 state machine, ...)
      - upstream causes that chain INTO this root (via cause_effect_pairs)
      - downstream effects that cascade FROM it
      - corroborating system-state snippets (from evidence.collected_state)
      - prioritized fixes (top 5)
      - verification commands (compact inline block)
    """
    if not findings:
        return ""

    by_id = {f.id: f for f in findings}
    findings_ids = set(by_id.keys())

    # Effective root causes: passed-in root_cause_ids, else infer from the
    # cause-effect graph: a finding is a root if no edge ends at it. We also
    # ALWAYS promote CRITICAL-severity findings to "investigation" status even
    # if the cause-effect correlator demoted them to SECONDARY — a critical
    # finding's narrative is worth its own panel regardless of whether something
    # upstream also fired. This matters for cases like CSC-009 (the reconnect
    # loop) where an "amplifier" detection (CSC-008 dynamic-split-tun churn)
    # shares a cause-effect edge but isn't the primary story.
    if root_cause_ids:
        roots = [by_id[i] for i in root_cause_ids if i in by_id]
    else:
        downstream = {e for _, e in cause_effect_pairs}
        roots = [f for f in findings if f.id not in downstream]

    root_ids = {r.id for r in roots}
    critical_findings = [f for f in findings if f.severity == "CRITICAL"
                         and f.id not in root_ids
                         and not getattr(f, "sleep_time", False)]
    roots.extend(critical_findings)

    # Show investigations for CRITICAL + HIGH severity roots only — keep the
    # top-of-report compact.
    roots = [r for r in roots if r.severity in ("CRITICAL", "HIGH")]
    roots.sort(key=lambda r: (_SEV_RANK.get(r.severity, 9),
                              -(r.hit_count or 0)))

    if not roots:
        return ""

    # Pre-index cause-effect for fast lookup
    upstream_of: Dict[str, List[str]] = {}
    downstream_of: Dict[str, List[str]] = {}
    for c, e in cause_effect_pairs or []:
        downstream_of.setdefault(c, []).append(e)
        upstream_of.setdefault(e, []).append(c)

    panels: List[str] = []
    for idx, rc in enumerate(roots, 1):
        sev_color = _SEV_COLORS.get(rc.severity, "#64748b")

        # Compute upstream / downstream finding IDs that actually fired
        ups = [i for i in upstream_of.get(rc.id, []) if i in findings_ids]
        dns = [i for i in downstream_of.get(rc.id, []) if i in findings_ids]

        # Timing info — cap the scan for the same reason as
        # _finding_ts_range above (a 225K-hit root cause shouldn't burn
        # 225K regex calls just for first/last timestamps).
        matched = getattr(rc, "matched_lines", None) or []
        if len(matched) > 2000:
            matched = list(matched[:1000]) + list(matched[-1000:])
        ts_list = [_extract_ts(line) for _, line in matched]
        ts_list = [t for t in ts_list if t]
        first_ts = min(ts_list) if ts_list else None
        last_ts  = max(ts_list) if ts_list else None
        time_blurb = ""
        if first_ts and last_ts:
            dur = (last_ts - first_ts).total_seconds()
            time_blurb = (f'<span class="inv-time">'
                          f'{esc(first_ts.strftime("%Y-%m-%d %H:%M:%S"))}'
                          f' → {esc(last_ts.strftime("%H:%M:%S"))}'
                          f' &nbsp;·&nbsp; {_fmt_duration(dur)}</span>')

        # Description (1st paragraph)
        desc_short = (rc.description or "").split("\n\n")[0][:600]

        # Extractor block — call any *_summary_html method if the finding has
        # one of the known config dicts populated.
        extractor_html = ""
        for method_name in (
            "csc009_summary_html", "vpn004_summary_html",
            "zia003_summary_html", "pac001_summary_html",
            "storm001_summary_html", "mdm001_summary_html",
            "net004_summary_html", "ncsi001_summary_html",
        ):
            m = getattr(rc, method_name, None)
            if m:
                try:
                    chunk = m()
                except Exception:
                    chunk = ""
                if chunk:
                    extractor_html = chunk
                    break

        # Upstream causes list
        ups_html = ""
        if ups:
            items = []
            for uid in ups[:8]:
                uf = by_id[uid]
                items.append(
                    f'<li><a href="#finding-{esc(uf.id)}" class="inv-link">'
                    f'<span class="inv-sev inv-sev-{uf.severity.lower()}">{esc(uf.severity)}</span> '
                    f'<strong>{esc(uf.id)}</strong> {esc(uf.name)} '
                    f'<span class="inv-hits">({uf.hit_count:,} hits)</span>'
                    f'</a></li>'
                )
            ups_html = (f'<div class="inv-sub">'
                        f'<h5>⬆ Upstream causes ({len(ups)})</h5>'
                        f'<ul class="inv-list">{"".join(items)}</ul>'
                        + (f'<div class="inv-more">+{len(ups)-8} more</div>'
                           if len(ups) > 8 else "")
                        + '</div>')

        # Downstream effects
        dns_html = ""
        if dns:
            items = []
            for did in dns[:8]:
                df = by_id[did]
                items.append(
                    f'<li><a href="#finding-{esc(df.id)}" class="inv-link">'
                    f'<span class="inv-sev inv-sev-{df.severity.lower()}">{esc(df.severity)}</span> '
                    f'<strong>{esc(df.id)}</strong> {esc(df.name)} '
                    f'<span class="inv-hits">({df.hit_count:,} hits)</span>'
                    f'</a></li>'
                )
            dns_html = (f'<div class="inv-sub">'
                        f'<h5>⬇ Downstream effects ({len(dns)})</h5>'
                        f'<ul class="inv-list">{"".join(items)}</ul>'
                        + (f'<div class="inv-more">+{len(dns)-8} more</div>'
                           if len(dns) > 8 else "")
                        + '</div>')

        # Corroborating state — pull from evidence.collected_state
        state_html = ""
        state_method = getattr(rc, "_evidence_state_snippets", None)
        if state_method:
            try:
                state_blocks = state_method()
            except Exception:
                state_blocks = []
            if state_blocks:
                pieces = []
                for blk in state_blocks[:3]:
                    body = "\n".join(blk.get("matches", []))[:800]
                    pieces.append(
                        f'<div class="inv-state-block">'
                        f'<div class="inv-state-cap">{esc(blk.get("caption") or "")}</div>'
                        f'<pre class="inv-state-pre">{esc(body)}</pre>'
                        f'</div>'
                    )
                state_html = (f'<div class="inv-sub">'
                              f'<h5>🗺️ Corroborating system state</h5>'
                              f'{"".join(pieces)}'
                              f'</div>')

        # Fixes (top 5, compact)
        fixes = getattr(rc, "fixes", None) or []
        fixes_html = ""
        if fixes:
            # Coerce each fix to str so a YAML mistake (e.g. an unquoted "key: value"
            # parsed as a dict) doesn't crash the entire report on a slice operation.
            items = "".join(f'<li>{esc(str(fx)[:280])}</li>' for fx in fixes[:5])
            fixes_html = (f'<div class="inv-sub">'
                          f'<h5>🛠️ Prioritized fixes</h5>'
                          f'<ol class="inv-fixes">{items}</ol>'
                          + (f'<div class="inv-more">+{len(fixes)-5} more — '
                             f'see finding card</div>'
                             if len(fixes) > 5 else "")
                          + '</div>')

        # Verification — compact reuse of the finding's own verification_html
        verify_html = ""
        verify_method = getattr(rc, "verification_html", None)
        if verify_method:
            try:
                verify_html = verify_method(detected_os or "")
            except Exception:
                verify_html = ""

        panels.append(f"""
<div class="investigation" id="investigation-{esc(rc.id)}">
  <div class="inv-head">
    <span class="inv-num">#{idx}</span>
    <span class="inv-sev inv-sev-{rc.severity.lower()}"
          style="background:{sev_color}22;color:{sev_color}">{esc(rc.severity)}</span>
    <strong class="inv-id">{esc(rc.id)}</strong>
    <span class="inv-name">{esc(rc.name)}</span>
    <span class="inv-hits-large">{rc.hit_count:,} hits</span>
    {time_blurb}
    <a class="inv-jump" href="#finding-{esc(rc.id)}">full finding ↓</a>
    <button class="ev-br-trigger-btn" type="button"
            data-fid="{esc(rc.id)}"
            onclick="openEvidenceBrowser(this.dataset.fid)">
      🧩 Browse evidence
    </button>
  </div>
  <div class="inv-desc">{esc(desc_short)}</div>
  {extractor_html}
  {ups_html}
  {dns_html}
  {state_html}
  {fixes_html}
  {verify_html}
</div>""")

    return f"""
<div class="section" id="investigations-section">
  <h2>🔎 Investigations — {len(panels)} root cause{"s" if len(panels) != 1 else ""}</h2>
  <p class="section-sub">
    One panel per root-cause finding, stitching together the extractor output,
    upstream causes, downstream effects, corroborating system state, and
    prioritized fixes. Click any ID to jump to its full finding card.
  </p>
  {"".join(panels)}
</div>
"""


# =============================================================================
#  Main renderer
# =============================================================================

def render_html(tl: ConnectivityTimeline, sysinfo=None,
                findings=None, trace_html="",
                stats=None, detected_os: str = "",
                root_cause_ids=None, secondary_ids=None,
                cause_effect_pairs=None,
                net_state_html: str = "",
                master_timeline_html: str = "",
                bypass_intel_html: str = "",
                power_html: str = "") -> "tuple[str, dict]":
    """
    Render the unified connectivity timeline report.

    When `findings`, `trace_html`, or `stats` are provided, they
    are rendered as additional sections below the unified timeline detail table.
    When omitted, this renders a timeline-only report (backward compatible).

    Returns:
        (html, raw_samples_by_row) — `raw_samples_by_row` is a dict keyed by
        stringified row index mapping to a list of raw log line samples. The
        dict is also embedded inline in the HTML as a
        <script type="application/json" id="raws-data"> block, so the in-page
        "⧉ raw" button works without any sidecar file or network fetch (report
        is self-contained and works when opened via file://). The dict is
        still returned for callers that want to post-process it.
    """
    esc = _e
    findings = findings or []

    window_str = (f"{_fmt_ts(tl.first_ts)}  →  {_fmt_ts(tl.last_ts)}"
                  if tl.first_ts and tl.last_ts
                  else "No timestamped state changes found")

    meta_html = ""
    if sysinfo is not None:
        meta_html = (
            f'<p class="meta">Host: <strong>{esc(getattr(sysinfo, "hostname", ""))}</strong>'
            f' &nbsp;|&nbsp; OS: <strong>{esc(getattr(sysinfo, "os_name", ""))} '
            f'{esc(getattr(sysinfo, "os_version", ""))}</strong>'
            f' &nbsp;|&nbsp; Generated: {esc(getattr(sysinfo, "generated_at", ""))}</p>'
        )

    # ── Top stats
    total_changes = tl.total_changes
    total_drops   = tl.total_drops
    total_crits   = len(tl.critical_events)
    top_stats = (
        f'<div class="big-stat"><div class="big-stat-val">{total_changes}</div>'
        f'<div class="big-stat-lbl">State changes</div></div>'
        f'<div class="big-stat"><div class="big-stat-val" '
        f'style="color:{_COLOR_DOWN if total_drops else _COLOR_UP}">{total_drops}</div>'
        f'<div class="big-stat-lbl">Total drops</div></div>'
        f'<div class="big-stat"><div class="big-stat-val" '
        f'style="color:{_COLOR_CRIT if total_crits else _COLOR_UP}">{total_crits}</div>'
        f'<div class="big-stat-lbl">Critical events</div></div>'
        f'<div class="big-stat"><div class="big-stat-val">{len(tl.path_events):,}</div>'
        f'<div class="big-stat-lbl">Path events</div></div>'
        f'<div class="big-stat"><div class="big-stat-val">{tl.duration_hours:.1f}h</div>'
        f'<div class="big-stat-lbl">Window</div></div>'
    )

    # ── Summary cards
    cards: List[str] = []
    for comp in COMPONENT_KEYS:
        s = tl.summaries[comp]
        up_pct = s.uptime_pct
        color = _COLOR_UP if up_pct >= 99 else ("#f59e0b" if up_pct >= 95 else _COLOR_DOWN)
        last_map = {STATE_UP: "UP", STATE_DOWN: "DOWN", STATE_UNKNOWN: "UNKNOWN"}
        last_label = last_map.get(s.last_state, "?")
        last_color = _state_color(s.last_state)
        longest = ""
        if s.longest_outage_sec >= LONG_OUTAGE_SEC:
            longest = (
                f'<div class="sc-worst">⏱ Worst outage: '
                f'<strong>{_fmt_duration(s.longest_outage_sec)}</strong> '
                f'at {_fmt_ts(s.longest_outage_start)}</div>'
            )
        cards.append(
            f'<div class="summary-card">'
            f'<div class="sc-label">{esc(s.label)}</div>'
            f'<div class="sc-row">'
            f'<div class="sc-pct" style="color:{color}">{up_pct:.1f}%</div>'
            f'<div class="sc-last" style="background:{last_color}20;color:{last_color};'
            f'border:1px solid {last_color}60">{last_label}</div>'
            f'</div>'
            f'<div class="sc-detail">'
            f'<span>Up: {_fmt_duration(s.up_sec)}</span>'
            f'<span>Down: {_fmt_duration(s.down_sec)}</span>'
            f'<span>{s.down_events} drop(s)</span>'
            f'</div>{longest}</div>'
        )

    # ── Critical events panel (top-prominent)
    crit_html = ""
    if tl.critical_events:
        crit_items = []
        for ev in tl.critical_events[:50]:
            icon   = _CRIT_ICON.get(ev.kind, "!")
            label  = _CRIT_LABEL.get(ev.kind, ev.kind)
            muted  = ev.kind in _CRIT_MUTED
            extra  = ""
            if ev.component:
                comp_label = tl.config[ev.component].get("label", ev.component)
                extra = f'<span class="crit-chip">{esc(comp_label)}</span>'
            elif ev.components:
                comp_labels = [tl.config[k].get("label", k) for k in ev.components]
                extra = "".join(f'<span class="crit-chip">{esc(l)}</span>'
                                for l in comp_labels)
            # Duration: for long_outage use event duration; for flap use span; for coincident short window
            ev_dur = max(ev.duration_sec or 0, 10)   # min 10s window for filtering
            muted_cls = " crit-muted" if muted else ""
            crit_items.append(
                f'<div class="crit-item crit-{ev.kind}{muted_cls}" '
                f'data-ts="{ev.timestamp.isoformat()}" '
                f'data-dur="{int(ev_dur)}" '
                f'onclick="filterToWindow(this)" '
                f'title="Click to filter events to this time window">'
                f'<div class="crit-icon">{icon}</div>'
                f'<div class="crit-body">'
                f'<div class="crit-head">'
                f'<span class="crit-ts">{_fmt_ts(ev.timestamp)}</span>'
                f'<span class="crit-kind">{esc(label)}</span>'
                f'{extra}'
                f'<span class="crit-link-hint">→ events</span></div>'
                f'<div class="crit-desc">{esc(ev.description)}</div>'
                f'</div></div>'
            )
        crit_html = (
            '<div class="section crit-section">'
            '<h3>⚠ Critical events</h3>'
            '<p class="section-sub">Long outages, rapid flapping, and coincident multi-component drops — likely root-cause candidates. '
            'Sleep 💤, hibernate 🌙, and shutdown ⏻ periods are shown greyed-out for context — they are expected offline events, not failures. '
            'Click any event to filter the path events below to that time window.</p>'
            f'<div class="crit-list">{"".join(crit_items)}</div></div>'
        )
    else:
        crit_html = (
            '<div class="section crit-section crit-none">'
            '<h3>✓ No critical connectivity events detected</h3>'
            '<p class="section-sub">No outages ≥ 60s, no flapping, no coincident multi-component drops.</p>'
            '</div>'
        )

    # ── SVG timeline
    svg_html = _build_timeline_svg(tl)

    # ── State-change table rows (consolidated into unified rows below)
    # Filter buttons (per component — for state-change filtering in unified table)
    comp_btns = "".join(
        f'<button class="filter-btn active" data-filter="comp:{k}" onclick="toggleFilter(this)">'
        f'{esc(tl.config[k].get("label", k))}</button>'
        for k in COMPONENT_KEYS
    )

    # ── Event category counts & importance tallies (needed up front) ──────────
    events_by_cat: Dict[str, int] = {cat: 0 for cat in _EVENT_CATEGORIES}
    outcome_colors = {
        OUTCOME_OK:      "#22c55e",
        OUTCOME_WARN:    "#f59e0b",
        OUTCOME_ERROR:   "#ef4444",
        OUTCOME_NEUTRAL: "#64748b",
    }
    imp_colors = {
        IMPORTANCE_CRITICAL: "#dc2626",
        IMPORTANCE_HIGH:     "#ea580c",
        IMPORTANCE_MEDIUM:   "#2563eb",
        IMPORTANCE_LOW:      "#94a3b8",
    }
    imp_counts: Dict[int, int] = {IMPORTANCE_CRITICAL: 0, IMPORTANCE_HIGH: 0,
                                   IMPORTANCE_MEDIUM: 0, IMPORTANCE_LOW: 0}
    for ev in tl.path_events:
        events_by_cat[ev.category] += 1
        imp_counts[ev.importance] = imp_counts.get(ev.importance, 0) + 1

    # ── Build CSS rules for pill classes (avoids per-row inline style=) ──
    # Previously each of 44K rows embedded ~240 bytes of inline style= for
    # category + importance pills. Moving to CSS classes shrinks each row
    # significantly and lets the browser cache/reuse the styles.
    _pill_css_parts = []
    # Category pills: .cat-<NAME> { background/color/border tinted from _EVENT_COLOR }
    for _cat, _col in _EVENT_COLOR.items():
        _pill_css_parts.append(
            f".type-pill.cat-{_cat}{{background:{_col}15;color:{_col};"
            f"border:1px solid {_col}40}}"
        )
    # Importance pills: .imp-<N>
    for _tier, _col in imp_colors.items():
        _pill_css_parts.append(
            f".imp-pill.imp-{_tier}{{background:{_col}15;color:{_col};"
            f"border:1px solid {_col}60}}"
        )
    # Outcome pills: .outcome-<class>
    for _oc, _col in outcome_colors.items():
        _pill_css_parts.append(
            f".outcome-pill.outcome-{_oc}{{background:{_col}20;color:{_col};"
            f"border:1px solid {_col}40}}"
        )
    # Raw-expand button + the injected raw-detail-row when the user clicks it.
    _pill_css_parts.append(
        ".raw-expand-btn{font-size:0.72rem;padding:2px 8px;border-radius:4px;"
        "border:1px solid #cbd5e1;background:#f8fafc;color:#475569;"
        "cursor:pointer;font-family:inherit}"
        ".raw-expand-btn:hover{background:#e2e8f0;border-color:#94a3b8}"
        ".raw-detail-row td.raw-detail-cell{background:#0f172a;color:#e2e8f0;"
        "padding:12px 16px;border-top:2px solid #1e293b}"
        ".raw-detail-row .raw-full code{font-family:ui-monospace,monospace;"
        "font-size:0.78rem;color:#e2e8f0;white-space:pre-wrap;word-break:break-all}"
        ".raw-detail-row .raw-extras-label{font-size:0.72rem;color:#94a3b8;"
        "margin-top:8px;text-transform:uppercase;letter-spacing:0.06em}"
    )
    pill_classes_css = "".join(_pill_css_parts)

    # ── Helper: 4-cell subject splitter ───────────────────────────────────────
    # Shared empty-cell marker — referenced both inside and outside _format_subject_cells,
    # pulled out so f-strings that compare against it don't have to embed escaped quotes
    # (which older Python versions reject inside f-string expressions).
    _EMPTY_SPAN = '<span class="subj-empty">—</span>'

    def _format_subject_cells(subj: str) -> Tuple[str, str, str, str]:
        """
        Split the subject into 4 typed cells: (url_cell, host_cell, ip_cell, other_cell).
        Exactly one cell is populated; the other three return an empty placeholder.
        """
        empty = _EMPTY_SPAN
        if not subj:
            return (empty, empty, empty, empty)

        # URL (full scheme://host/path)
        if subj.startswith("http://") or subj.startswith("https://"):
            import urllib.parse as _urlparse
            try:
                p = _urlparse.urlparse(subj)
                host_part = p.netloc
                path_part = p.path or ""
                display_path = path_part if len(path_part) <= 40 else path_part[:37] + "…"
                url_display = (
                    f'<span class="subj-url" title="{esc(subj)}">'
                    f'<span class="subj-icon">🔗</span>'
                    f'<span class="subj-url-host">{esc(p.scheme)}://{esc(host_part)}</span>'
                    f'<span class="subj-url-path">{esc(display_path)}</span></span>'
                )
                return (url_display, empty, empty, empty)
            except Exception:
                return (f'<code class="subj-url-raw">{esc(subj[:80])}</code>', empty, empty, empty)

        # IP / IP:port / CIDR / multi-IP
        if (re.match(r"^\d+\.\d+\.\d+\.\d+(?::\d+)?$", subj)
                or re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", subj)
                or re.match(r"^\d+\.\d+\.\d+\.\d+(?:,\s*\d+\.\d+\.\d+\.\d+)+$", subj)):
            return (empty, empty, f'<code class="subj-ip">{esc(subj)}</code>', empty)

        # Domain / hostname
        if re.match(r"^[\w.-]+\.[a-z]{2,}(?::\d+)?$", subj, re.I):
            return (empty, f'<code class="subj-host">{esc(subj)}</code>', empty, empty)

        # Email
        if "@" in subj and re.match(r"^[\w.+-]+@[\w.-]+\.[a-z]{2,}$", subj, re.I):
            return (empty, empty, empty,
                    f'<span class="subj-other subj-email">✉ {esc(subj)}</span>')

        # Free text / app names / interface names
        truncated = subj if len(subj) <= 80 else subj[:77] + "…"
        return (empty, empty, empty,
                f'<span class="subj-other" title="{esc(subj)}">{esc(truncated)}</span>')

    # ── Build UNIFIED rows (state changes + events, chronologically sorted) ───
    # Each row entry is a tuple (timestamp, html_row).
    unified_entries: List[Tuple[datetime.datetime, str]] = []

    # --- STATE CHANGE rows (distinct visual: large badge + colored row) ---
    for c in tl.changes:
        comp_label = tl.config[c.component].get("label", c.component)
        comp_color = tl.config[c.component].get("color", "#64748b")
        from_color = _state_color(c.from_state)
        to_color   = _state_color(c.to_state)
        dur_str = _fmt_duration(c.duration_sec) if c.duration_sec > 0 else ""
        dur_color = _COLOR_DOWN if (c.to_state == STATE_DOWN and c.duration_sec >= LONG_OUTAGE_SEC) else "#64748b"

        # State-change row classes: always "change-row" (for styling) + optional critical
        row_class = "change-row"
        if c.is_critical:
            row_class += " crit-row"
        if c.to_state == STATE_DOWN:
            row_class += " change-row-down"
        elif c.to_state == STATE_UP:
            row_class += " change-row-up"

        # Clickable if DOWN (to filter events to this outage window)
        click_attrs = ""
        if c.to_state == STATE_DOWN:
            filter_dur = max(int(c.duration_sec), 30) if c.duration_sec > 0 else 120
            click_attrs = (f' data-ts="{c.timestamp.isoformat()}" '
                           f'data-dur="{filter_dur}" '
                           f'onclick="filterToWindow(this)" '
                           f'title="Click to filter events to this outage window" '
                           f'style="cursor:pointer"')

        crit_badge = ""
        if c.is_critical:
            crit_badge = f' <span class="crit-pill">⚠ {esc(c.critical_reason)}</span>'

        # STATE CHANGE uses columns: TS | [large TYPE badge spans multiple] | RAW
        # To stay compatible with the events layout (7 data cols), we span
        # col 2-6 for the state-change content. This is the "distinct visual"
        # treatment — stronger bar, wider badge.
        state_cell = (
            f'<td class="state-change-combined" colspan="6">'
            f'<div class="state-change-box">'
            f'<span class="state-big-badge" style="background:{comp_color};color:#fff">'
            f'{esc(comp_label)}</span>'
            f'<span class="state-transition">'
            f'<span class="state-pill" style="background:{from_color}20;color:{from_color}">'
            f'{esc(c.from_state)}</span> → '
            f'<span class="state-pill" style="background:{to_color}20;color:{to_color};'
            f'font-weight:800">{esc(c.to_state)}</span></span>'
            f'<span class="state-dur" style="color:{dur_color}">{esc(dur_str)}</span>'
            f'{crit_badge}'
            f'<details class="raw-detail" style="margin-left:auto">'
            f'<summary><code class="raw-preview">{esc(c.raw_line[:100] + ("..." if len(c.raw_line) > 100 else ""))}</code></summary>'
            f'<div class="raw-full"><code>{esc(c.raw_line)}</code></div></details>'
            f'</div></td>'
        )

        row_html = (
            f'<tr class="unified-row {row_class}" data-kind="state" '
            f'data-comp="{c.component}" data-to="{c.to_state}" '
            f'data-crit="{"1" if c.is_critical else "0"}" '
            f'data-ts="{c.timestamp.isoformat()}"{click_attrs}>'
            f'<td class="ts">{_fmt_ts(c.timestamp)}</td>'
            f'{state_cell}</tr>'
        )
        unified_entries.append((c.timestamp, row_html))

    # --- AGGREGATE path events by (category, normalized subject, outcome) ---
    # Extractors already dedupe by exact (cat, subj, outcome) — but "subject"
    # for URL events is the full URL, so https://example.com/a and /b become
    # separate rows even though they're the same host. Collapse them further.
    # Result: one row per (category, host-or-domain-or-first-token, outcome).
    def _normalize_subject_for_agg(cat: str, subj: str) -> str:
        """Normalize subject for aggregation. URL -> scheme+host, else first 60 chars."""
        if not subj:
            return ""
        if subj.startswith("http://") or subj.startswith("https://"):
            import urllib.parse as _up
            try:
                p = _up.urlparse(subj)
                return f"{p.scheme}://{p.netloc}"
            except Exception:
                return subj[:60]
        # Already a bare host/domain/IP — keep as-is (already a good grouping key)
        return subj[:60] if len(subj) > 60 else subj

    # Group events: key -> list of PathEvent
    _agg_groups: "dict[tuple, list]" = {}
    _agg_order: "list[tuple]" = []  # preserve first-seen order for stability
    for ev in tl.path_events:
        key = (ev.category, _normalize_subject_for_agg(ev.category, ev.subject or ""), ev.outcome_class)
        if key not in _agg_groups:
            _agg_groups[key] = []
            _agg_order.append(key)
        _agg_groups[key].append(ev)

    # Build aggregated events by merging each group into a synthetic PathEvent-shape
    class _AggEvent:
        """Lightweight wrapper mimicking PathEvent for the renderer."""
        __slots__ = ("category", "subject", "outcome", "outcome_class", "importance",
                     "importance_label", "description", "count", "span_sec",
                     "timestamp", "last_timestamp", "raw_line", "raw_lines_sample",
                     "raw_lines_truncated", "_raw_total",
                     "_raw_event_count", "_distinct_subjects")

    aggregated_events = []
    for key in _agg_order:
        grp = _agg_groups[key]
        first = grp[0]
        # Merge
        agg = _AggEvent()
        agg.category = first.category
        agg.subject = key[1]  # normalized subject
        agg.outcome = first.outcome
        agg.outcome_class = first.outcome_class
        # Use highest importance across group
        agg.importance = max(e.importance for e in grp)
        agg.importance_label = next(
            (e.importance_label for e in grp if e.importance == agg.importance),
            first.importance_label,
        )
        agg.description = first.description
        # Total count = sum of per-event counts
        agg.count = sum(e.count for e in grp)
        # Distinct sub-subjects within the group (e.g. distinct URL paths under the same host)
        agg._distinct_subjects = len({e.subject for e in grp if e.subject})
        agg._raw_event_count = len(grp)
        # Time window
        ts_list = [e.timestamp for e in grp if e.timestamp]
        last_ts_list = [e.last_timestamp for e in grp if e.last_timestamp]
        agg.timestamp = min(ts_list) if ts_list else None
        agg.last_timestamp = max(last_ts_list) if last_ts_list else agg.timestamp
        if agg.timestamp and agg.last_timestamp:
            agg.span_sec = max(0.0, (agg.last_timestamp - agg.timestamp).total_seconds())
        else:
            agg.span_sec = 0.0
        # Representative raw line = first raw from any event in the group
        agg.raw_line = first.raw_line or ""
        # Collect EVERY raw log line that collapsed into this aggregate row, up
        # to the configured cap. The user explicitly asked that expanding an
        # event show all associated logs (not just a 1-2 line sample).
        _raw_cap = _cfg_raw_lines_cap()
        full_raws: List[str] = []
        _truncated = False
        for e in grp:
            for rl in (getattr(e, "raw_lines", None) or ([e.raw_line] if e.raw_line else [])):
                if not rl:
                    continue
                if len(full_raws) < _raw_cap:
                    full_raws.append(rl)
                else:
                    _truncated = True
                    break
            if getattr(e, "raw_lines_truncated", False):
                _truncated = True
            if _truncated:
                break
        agg.raw_lines_sample = full_raws
        agg.raw_lines_truncated = _truncated
        agg._raw_total = sum(
            len(getattr(e, "raw_lines", None) or ([e.raw_line] if e.raw_line else []))
            for e in grp
        )
        aggregated_events.append(agg)

    # Raw log samples — collected during row rendering, written to side-car
    # .json file at the end so the main HTML doesn't balloon with embedded
    # raw lines. Keyed by stringified row index.
    _raw_samples_by_row: "dict[str, list]" = {}

    # --- PATH EVENT rows (structured columns) ---
    for ev in aggregated_events:
        cat_color = _EVENT_COLOR.get(ev.category, "#64748b")
        cat_label = _EVENT_LABEL.get(ev.category, ev.category)
        cat_icon  = _EVENT_ICON.get(ev.category, "•")
        outcome_color = outcome_colors.get(ev.outcome_class, "#64748b")
        imp_color = imp_colors.get(ev.importance, "#64748b")
        imp_label = ev.importance_label

        # count_label is now computed below (with aggregation info); skip.
        outcome_badge = ""
        if ev.outcome:
            outcome_badge = (
                f'<span class="outcome-pill outcome-{ev.outcome_class}">'
                f'{esc(ev.outcome)}</span>'
            )

        # 4-cell subject split
        url_c, host_c, ip_c, other_c = _format_subject_cells(ev.subject)

        # Strip subject from description to avoid duplication
        description = ev.description
        if ev.subject:
            description = description.replace(ev.subject, "").replace(": ", "").replace(" — ", "").strip()
            description = re.sub(r"\s+", " ", description)
            description = re.sub(r"[:\-—,\s]+$", "", description)
        if not description or description == "—":
            description = "(see raw)"

        # Raw lines — collect every line that collapsed into this aggregated
        # row (up to the cap configured in timeline.yaml / product.yaml
        # `timeline_raw_lines_per_event_cap`). The expand button renders them
        # all at once. Truncation is indicated in the UI.
        row_idx = len(unified_entries)  # stable 0-based row index
        raw_samples_for_row = list(ev.raw_lines_sample or [])
        if raw_samples_for_row:
            # Embed a header record so the UI can display totals / truncation
            # without needing another side-car. Stored as a sentinel tuple
            # (total_count, truncated_bool) on a reserved "_meta" key.
            _meta = {
                "total": int(getattr(ev, "_raw_total", len(raw_samples_for_row))),
                "shown": len(raw_samples_for_row),
                "truncated": bool(getattr(ev, "raw_lines_truncated", False)),
            }
            _raw_samples_by_row[str(row_idx)] = {
                "meta": _meta,
                "lines": raw_samples_for_row,
            }

        # Count/aggregation badge — show both how many raw log events fell into
        # this group AND how many distinct sub-subjects (e.g. URL paths) when
        # aggregation collapsed multiple subjects into one row.
        count_label = ""
        if ev.count > 1:
            span_str = _fmt_duration(ev.span_sec) if ev.span_sec >= 1 else ""
            bits = [f"{ev.count:,}×"]
            if span_str:
                bits.append(f"over {span_str}")
            if getattr(ev, "_distinct_subjects", 0) > 1:
                bits.append(f"{ev._distinct_subjects} variants")
            count_label = f'<span class="count-pill">{" ".join(bits)}</span>'

        row_html = (
            f'<tr class="unified-row evt-row" data-kind="event" '
            f'data-cat="{ev.category}" data-outcome="{ev.outcome_class}" '
            f'data-imp="{ev.importance}" data-row="{row_idx}" '
            f'data-ts="{ev.timestamp.isoformat() if ev.timestamp else ""}" '
            f'data-ts-end="{ev.last_timestamp.isoformat() if ev.last_timestamp else ""}">'
            f'<td class="ts">{_fmt_ts(ev.timestamp)}</td>'
            f'<td class="type-cell">'
            f'<span class="type-pill type-event cat-{ev.category}">{cat_icon} {esc(cat_label)}</span> '
            f'<span class="imp-pill imp-{ev.importance}">{esc(imp_label)}</span>'
            f'</td>'
            f'<td class="subj-url-cell">{url_c}</td>'
            f'<td class="subj-host-cell">{host_c}</td>'
            f'<td class="subj-ip-cell">{ip_c}</td>'
            f'<td class="desc-cell">'
            f'<span class="subj-other-inline">{other_c if other_c != _EMPTY_SPAN else ""}</span>'
            f'<span class="desc-text">{esc(description)}</span>'
            f'{" " + outcome_badge if outcome_badge else ""}'
            f'{" " + count_label if count_label else ""}</td>'
            f'<td class="raw-cell">'
            + (f'<button class="raw-expand-btn" onclick="showRaw(this,{row_idx})" title="Show raw log line(s)">⧉ raw</button>' if raw_samples_for_row else '<span class="subj-empty">—</span>')
            + f'</td>'
            f'</tr>'
        )
        unified_entries.append((ev.timestamp or datetime.datetime.max, row_html))

    # Sort the combined set chronologically
    unified_entries.sort(key=lambda t: t[0])
    unified_rows_html = "\n".join(row for _, row in unified_entries)

    # Event category filter buttons (only show categories with data)
    event_btns = "".join(
        f'<button class="filter-btn evt-btn active" data-evtfilter="cat:{c}" '
        f'onclick="toggleEventFilter(this)">'
        f'{_EVENT_ICON.get(c, "")} {esc(_EVENT_LABEL.get(c, c))} '
        f'<span class="evt-count">{events_by_cat[c]}</span></button>'
        for c in _EVENT_CATEGORIES if events_by_cat[c] > 0
    )

    # ── Export: we DO NOT embed a separate JSON payload anymore. ─────────────
    # The previous implementation serialized all events a second time (on top
    # of the HTML rendering), which for large bundles doubled the file size.
    # Instead, the "Export JSON" button in the UI now walks the DOM and rebuilds
    # the JSON on-the-fly. The raw log lines (if needed in the export) are
    # fetched from the side-car .json file that the analyzer writes alongside
    # the HTML report.
    import json as _json
    events_json_blob = ""  # intentionally empty; kept only to preserve template variable

    # ── URL Access Summary — successful URL events grouped by host ──────────
    # Collapses noisy per-URL success rows into a single "4,217 accesses across
    # 142 hosts" view. Failures/blocks continue to render in the main path
    # events table so they remain visible. Category key is fixed to "URL"
    # because that's the conventional key; if a product renames it, this
    # section just shows nothing (harmless fallback).
    url_summary_section = ""
    try:
        from urllib.parse import urlparse as _urlparse
    except Exception:
        _urlparse = None

    def _host_of(subject: str) -> str:
        if not subject:
            return ""
        s = subject.strip()
        if _urlparse and (s.startswith("http://") or s.startswith("https://")):
            try:
                return (_urlparse(s).hostname or "").lower()
            except Exception:
                pass
        # Fallback: treat the subject as a host-ish token
        # (strip any path / query / port)
        for sep in ("/", "?", "#"):
            if sep in s:
                s = s.split(sep, 1)[0]
        if ":" in s and not s.startswith("["):
            s = s.split(":", 1)[0]
        return s.lower()

    _url_success_events = [
        ev for ev in tl.path_events
        if ev.category == "URL" and ev.outcome_class in (OUTCOME_OK, OUTCOME_NEUTRAL)
    ]
    _url_failure_count = sum(
        1 for ev in tl.path_events
        if ev.category == "URL" and ev.outcome_class not in (OUTCOME_OK, OUTCOME_NEUTRAL)
    )
    if _url_success_events:
        # Group by host, aggregating count (use event.count since events may be
        # pre-deduped) and tracking a sample URL plus outcome breakdown.
        _host_agg: Dict[str, Dict[str, Any]] = {}
        for ev in _url_success_events:
            host = _host_of(ev.subject) or "(unknown)"
            a = _host_agg.setdefault(host, {"count": 0, "sample": ev.subject or "",
                                            "first_ts": ev.timestamp,
                                            "last_ts": ev.last_timestamp})
            a["count"] += int(getattr(ev, "count", 1) or 1)
            if ev.timestamp and (a["first_ts"] is None or ev.timestamp < a["first_ts"]):
                a["first_ts"] = ev.timestamp
            if ev.last_timestamp and (a["last_ts"] is None or ev.last_timestamp > a["last_ts"]):
                a["last_ts"] = ev.last_timestamp

        _total_success = sum(a["count"] for a in _host_agg.values())
        _top_hosts = sorted(_host_agg.items(), key=lambda kv: -kv[1]["count"])[:20]

        _url_rows_html = ""
        for host, a in _top_hosts:
            pct = (a["count"] * 100.0 / _total_success) if _total_success else 0
            ts_range = ""
            if a["first_ts"] and a["last_ts"]:
                ts_range = (
                    f'{a["first_ts"].strftime("%Y-%m-%d %H:%M")}'
                    f' → {a["last_ts"].strftime("%H:%M")}'
                )
            _url_rows_html += (
                f'<tr><td class="url-host"><code>{esc(host)}</code></td>'
                f'<td class="url-count">{a["count"]:,}</td>'
                f'<td class="url-pct">{pct:.1f}%</td>'
                f'<td class="url-ts">{esc(ts_range)}</td>'
                f'<td class="url-sample"><code>{esc(a["sample"][:120])}'
                f'{"…" if len(a["sample"]) > 120 else ""}</code></td></tr>'
            )
        _more_hosts = len(_host_agg) - len(_top_hosts)
        _more_hosts_note = (
            f'<p class="section-sub">+ {_more_hosts:,} additional host'
            f'{"s" if _more_hosts != 1 else ""} with fewer accesses '
            f'(collapsed).</p>' if _more_hosts > 0 else ""
        )
        _failures_note = (
            f'<p class="section-sub"><strong>{_url_failure_count:,}</strong> '
            f'failed / blocked / redirected URL access'
            f'{"es" if _url_failure_count != 1 else ""} are shown individually '
            f'in the Timeline detail table below.</p>'
        ) if _url_failure_count > 0 else ""

        url_summary_section = f"""
<div class="section">
<details class="url-access-summary" open>
<summary><h3 style="display:inline">🌐 URL Access Summary</h3>
<span class="section-sub" style="margin-left:10px">
{_total_success:,} successful URL access{"es" if _total_success != 1 else ""}
across {len(_host_agg):,} host{"s" if len(_host_agg) != 1 else ""}
(top 20 by hit count shown)
</span></summary>
{_failures_note}
<table class="url-summary-table">
<thead><tr>
<th style="text-align:left">Host</th>
<th style="text-align:right">Accesses</th>
<th style="text-align:right">% of total</th>
<th>Time range</th>
<th>Sample URL</th>
</tr></thead>
<tbody>{_url_rows_html}</tbody>
</table>
{_more_hosts_note}
</details>
</div>"""

    # Path events section HTML (omit entirely if no events found)
    path_events_section = ""
    if tl.path_events:
        active_cats_js = ",".join(
            f'"cat:{c}"' for c in _EVENT_CATEGORIES if events_by_cat[c] > 0
        )

        # Importance threshold from product.yaml — tiers below this are hidden
        # by default (user can click "Show all" or click a lower-tier button to
        # reveal them).
        _default_min_imp = _cfg_imp_threshold()

        # Importance filter buttons (only show tiers with data)
        imp_btns_html = ""
        for tier in (IMPORTANCE_CRITICAL, IMPORTANCE_HIGH, IMPORTANCE_MEDIUM, IMPORTANCE_LOW):
            cnt = imp_counts.get(tier, 0)
            if cnt == 0:
                continue
            lbl = _IMPORTANCE_LABEL.get(tier, str(tier))
            col = imp_colors[tier]
            # Tiers at or above the configured threshold start active (visible);
            # tiers below start inactive (hidden).
            active_class = "active" if tier >= _default_min_imp else ""
            imp_btns_html += (
                f'<button class="imp-btn imp-btn-{tier} {active_class}" data-impfilter="{tier}" '
                f'onclick="toggleImpFilter(this)" '
                f'style="--imp-col:{col}">{esc(lbl)} '
                f'<span class="imp-count">{cnt}</span></button>'
            )
        # "Show all" quick-reset (shows every tier including LOW informational)
        imp_btns_html += (
            '<button class="imp-btn imp-show-all" '
            'onclick="resetImpFilter()" title="Show events of every importance '
            '(including low/informational)">Show all</button>'
        )

        # Row-kind toggles (show state changes, show events)
        kind_btns_html = (
            '<button class="filter-btn kind-btn active" data-kindfilter="state" '
            'onclick="toggleKindFilter(this)">State changes '
            f'<span class="evt-count">{len(tl.changes)}</span></button>'
            '<button class="filter-btn kind-btn active" data-kindfilter="event" '
            'onclick="toggleKindFilter(this)">Path events '
            f'<span class="evt-count">{len(tl.path_events)}</span></button>'
        )

        total_rows = len(tl.changes) + len(tl.path_events)
        path_events_section = f"""
<div class="section">
<div class="section-head">
<div>
<h3>Timeline detail ({total_rows:,} rows)</h3>
<p class="section-sub">State changes and path events merged chronologically. State-change rows are visually distinct — full-width colored bar per component showing UP/DOWN transitions. Path-event rows show typed subjects across dedicated columns.</p>
</div>
<div class="export-group">
<button class="export-btn" onclick="exportEvents('json')">⬇ JSON</button>
<button class="export-btn" onclick="exportEvents('csv')">⬇ CSV</button>
</div>
</div>
<div class="filters">
<span class="filters-label">Show:</span>{kind_btns_html}
<span class="filter-sep"></span>
<span class="filters-label">Component:</span>{comp_btns}
<button class="filter-btn crit-only" data-filter="crit-only" onclick="toggleCrit(this)">⚠ Critical only</button>
</div>
<div class="filters" style="margin-top:-6px;padding-top:8px">
<span class="filters-label">Min severity:</span>{imp_btns_html}
<span class="filter-sep"></span>
<span class="filters-label">Category:</span>{event_btns}
</div>
<div class="filters" style="margin-top:-6px;padding-top:8px">
<input class="filter-search" id="evt-search" placeholder="Search URL/host/event/raw…" oninput="applyEventFilters()" type="search">
<button class="filter-btn" id="clear-window-btn" onclick="clearWindowFilter()" style="display:none">✕ Clear outage window</button>
<span id="evt-count"></span>
</div>
<table class="unified-table"><thead><tr>
<th style="width:130px">Time</th>
<th style="width:220px">Type / Severity</th>
<th style="width:220px">URL</th>
<th style="width:160px">Host</th>
<th style="width:130px">IP:Port</th>
<th>Event</th>
<th style="width:200px">Raw</th>
</tr></thead>
<tbody id="evt-tbl">{unified_rows_html}</tbody></table>
</div>"""

    # ── Build INVESTIGATIONS section (Tier 2) ──────────────────────────────
    # One collapsible panel per root-cause finding, stitching together:
    #   - extractor output (e.g. CSC-009 cadence table)
    #   - upstream causes that chain into this root
    #   - downstream effects that cascade from it
    #   - corroborating system-state from evidence.collected_state
    #   - fixes + compact verification
    # Renders at the very top of the body so a reader sees the stories first.
    investigations_section = _build_investigations_section(
        findings or [],
        root_cause_ids=set(root_cause_ids or set()),
        secondary_ids=set(secondary_ids or set()),
        cause_effect_pairs=list(cause_effect_pairs or []),
        detected_os=detected_os or "",
        esc=esc,
    )

    # ── Build FINDINGS section (chronological, with cross-linking anchors) ──
    findings_section = ""
    if findings:
        # Annotate each finding with first/last timestamp extracted from its
        # matched_lines. Findings without a parseable timestamp go to the end.
        # Cap the scan to first 1000 + last 1000 samples so a finding with
        # 225K hits (NET-018 has been observed at this scale) doesn't burn
        # 200K _extract_ts calls just to compute min/max. matched_lines is
        # generally chronologically ordered, so first/last samples bracket
        # the true range; if there's any out-of-order tail we still see it.
        _TS_SAMPLE = 1000
        def _finding_ts_range(f):
            first_ts = None
            last_ts = None
            matched = getattr(f, "matched_lines", None) or []
            if len(matched) > 2 * _TS_SAMPLE:
                matched = list(matched[:_TS_SAMPLE]) + list(matched[-_TS_SAMPLE:])
            for src, line in matched:
                t = _extract_ts(line)
                if t:
                    if first_ts is None or t < first_ts: first_ts = t
                    if last_ts  is None or t > last_ts:  last_ts  = t
            return first_ts, last_ts

        fs_with_ts = []
        for f in findings:
            first_ts, last_ts = _finding_ts_range(f)
            fs_with_ts.append((first_ts, last_ts, f))
        # Sort: timestamped findings first (by first_ts ascending), untimed last
        fs_with_ts.sort(key=lambda t: (t[0] is None, t[0] or datetime.datetime.max))

        # ── Pre-compute which findings actually have browseable evidence ──
        # The "Browse evidence" button should only appear when clicking it
        # will surface something useful. A finding has evidence if
        # evidence_window() returns a non-empty `lines` list. We run it once
        # here and cache the result on the finding so the later payload-
        # building step can reuse it without recomputing.
        evidence_available_ids: Set[str] = set()
        for _, _, f in fs_with_ts:
            fsev = (getattr(f, "severity", "") or "").upper()
            if fsev not in ("CRITICAL", "HIGH"):
                continue
            try:
                # 150 lines is enough forensic context (~2 minutes of
                # surrounding traffic at typical log rates) and halves
                # the JSON-blob bytes vs. the previous 400-line default.
                ev = f.evidence_window(window_seconds=120, max_lines=150)
            except Exception:
                ev = None
            if ev and ev.get("lines"):
                evidence_available_ids.add(getattr(f, "id", ""))
                # Cache so the later embed step reuses it
                try:
                    setattr(f, "_cached_evidence_window", ev)
                except AttributeError:
                    pass

        # Severity colors (match main report conventions)
        sev_colors = {
            "CRITICAL": "#dc2626",
            "HIGH":     "#ea580c",
            "MEDIUM":   "#2563eb",
            "LOW":      "#64748b",
            "INFO":     "#94a3b8",
        }

        finding_cards: List[str] = []
        for idx, (first_ts, last_ts, f) in enumerate(fs_with_ts):
            fid        = getattr(f, "id", f"F{idx:03d}")
            fname      = getattr(f, "name", "")
            fsev       = (getattr(f, "severity", "") or "").upper() or "INFO"
            fcat       = getattr(f, "category", "")
            fbcat      = getattr(f, "broad_category", "")
            fdesc      = getattr(f, "description", "") or ""
            fhits      = getattr(f, "hit_count", 0)
            ffixes     = getattr(f, "fixes", None) or []
            sev_color  = sev_colors.get(fsev, "#64748b")

            # First paragraph of description (short summary)
            desc_short = (fdesc.split("\n\n")[0] if fdesc else "")[:500]

            # Time info
            if first_ts:
                if last_ts and last_ts != first_ts:
                    dur_sec = (last_ts - first_ts).total_seconds()
                    time_str = (f'<span class="finding-time">{_fmt_ts(first_ts)} → '
                                f'{_fmt_ts(last_ts)} <span class="finding-dur">'
                                f'({_fmt_duration(dur_sec)})</span></span>')
                    click_ts = first_ts.isoformat()
                    click_dur = max(int(dur_sec), 60)
                else:
                    time_str = f'<span class="finding-time">{_fmt_ts(first_ts)}</span>'
                    click_ts = first_ts.isoformat()
                    click_dur = 120
                click_attrs = (f' data-ts="{click_ts}" data-dur="{click_dur}" '
                               f'onclick="filterToWindow(this)" '
                               f'title="Click to filter timeline detail to this finding\'s time window" '
                               f'style="cursor:pointer"')
            else:
                time_str = '<span class="finding-time finding-time-none">No timestamp</span>'
                click_attrs = ""

            # Fix list (collapsed)
            fixes_html = ""
            if ffixes:
                fixes_items = "".join(f'<li>{esc(fx)}</li>' for fx in ffixes[:8])
                fixes_html = (
                    f'<details class="finding-fixes">'
                    f'<summary>Suggested fixes ({len(ffixes)})</summary>'
                    f'<ol>{fixes_items}</ol></details>'
                )

            # Per-finding custom-extraction summaries (VPN-004 IPv6 chain,
            # ZIA-003 state machine, STORM-001 connection storm metrics,
            # CSC-009 reconnect-loop cadence, etc.). Each one is a thin HTML
            # block produced by the extractor registered for that issue ID.
            # We call the *_summary_html() methods that exist and render their
            # output inline on the card.
            custom_html_parts: List[str] = []
            for method_name in (
                "vpn004_summary_html", "win005_summary_html",
                "zia003_summary_html", "pac001_summary_html",
                "storm001_summary_html", "mdm001_summary_html",
                "net004_summary_html", "ncsi001_summary_html",
                "csc009_summary_html",
            ):
                method = getattr(f, method_name, None)
                if not method:
                    continue
                try:
                    chunk = method()
                except Exception:
                    chunk = ""
                if chunk:
                    custom_html_parts.append(chunk)

            # DSL-engine enrichment data — render counters, stats, aggregates,
            # state_machine, collect_unique, rate from `_dsl_enrich_data` if
            # the engine produced it. Plug-compatible with the existing
            # extractor-summary slot.
            dsl_chunk = _render_dsl_enrich_html(f)
            if dsl_chunk:
                custom_html_parts.append(dsl_chunk)

            # External documentation references — link out to the
            # vendor's docs so users can cross-check Sift's diagnosis.
            ref_chunk = _render_references_html(f)
            if ref_chunk:
                custom_html_parts.append(ref_chunk)

            # Power state — how many of this finding's hits fell while the
            # machine was asleep (power_model.annotate_findings).
            power_chunk = _power_finding_html(f)
            if power_chunk:
                custom_html_parts.append(power_chunk)

            # Per-detection evidence panel (Tier 1) — cross-source snippets,
            # system-state snapshots, related-findings pills. Pulled from the
            # detection YAML's `evidence:` block.
            evidence_method = getattr(f, "evidence_html", None)
            if evidence_method:
                try:
                    custom_html_parts.append(
                        evidence_method(findings)
                    )
                except Exception:
                    pass

            # Per-detection verification panel — added from the detection
            # YAML's `verification:` block. Picks the detected-OS platform
            # automatically; if the detection has commands for multiple
            # platforms, they're all rendered (tabbed by platform header).
            verify_method = getattr(f, "verification_html", None)
            if verify_method:
                try:
                    custom_html_parts.append(verify_method(detected_os or ""))
                except Exception:
                    pass
            custom_html = "".join(custom_html_parts)

            # "Browse evidence" button — shown only when an evidence window
            # was successfully built for this finding. We precomputed this
            # above so the button no longer renders on CRITICAL/HIGH findings
            # that ultimately had no browseable content.
            evidence_btn = ""
            if fid in evidence_available_ids:
                evidence_btn = (
                    f'<button class="ev-br-trigger-btn" type="button" '
                    f'data-fid="{esc(fid)}" '
                    f'onclick="event.stopPropagation();openEvidenceBrowser(this.dataset.fid)">'
                    f'🧩 Browse evidence</button>'
                )

            # Recovery-state pill — surfaces "Active / Recovered /
            # Intermittent" classification when the detection declared a
            # `recovery:` block. Shows nothing if the detection is binary.
            recovery_pill = ""
            rec_state = getattr(f, "_recovery_state", "unknown")
            rec_label = getattr(f, "_recovery_label", "") or rec_state.title()
            rec_at = getattr(f, "_recovery_at", None)
            if rec_state in ("active", "recovered", "intermittent"):
                _at_str = ""
                if rec_at is not None and rec_state in ("recovered", "intermittent"):
                    try:
                        _at_str = (f' at {rec_at.strftime("%H:%M:%S")}'
                                   if hasattr(rec_at, "strftime") else "")
                    except Exception:
                        _at_str = ""
                recovery_pill = (
                    f'<span class="recovery-pill rec-{rec_state}" '
                    f'title="Recovery state: {esc(rec_state)}">'
                    f'{esc(rec_label)}{_at_str}</span>')

            finding_cards.append(
                f'<div class="finding-card sev-{fsev.lower()}" id="finding-{esc(fid)}" '
                f'data-severity="{fsev}" data-recovery="{esc(rec_state)}" '
                f'data-cat="{esc(fbcat)}"{click_attrs}>'
                f'<div class="finding-head">'
                f'<span class="sev-badge" style="background:{sev_color}">{fsev}</span>'
                f'{recovery_pill}'
                f'<span class="finding-id">{esc(fid)}</span>'
                f'<span class="finding-name">{esc(fname)}</span>'
                f'<span class="finding-hits">{fhits:,} hits</span>'
                f'{time_str}'
                f'{evidence_btn}'
                f'</div>'
                f'<div class="finding-desc">{esc(desc_short)}</div>'
                f'{custom_html}'
                f'{fixes_html}'
                f'</div>'
            )

        # Severity summary pills
        sev_tally = {}
        for _, _, f in fs_with_ts:
            s = (getattr(f, "severity", "") or "INFO").upper()
            sev_tally[s] = sev_tally.get(s, 0) + 1
        sev_summary_html = "".join(
            f'<span class="sev-badge" style="background:{sev_colors.get(s, "#64748b")}">'
            f'{s}: {c}</span>'
            for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
            if (c := sev_tally.get(s, 0)) > 0
        )

        findings_section = f"""
<div class="section">
<div class="section-head">
<div>
<h3>Findings ({len(findings):,})</h3>
<p class="section-sub">Detection engine results, sorted chronologically by first occurrence. Click any finding to filter the timeline detail table to that finding's time window.</p>
<div class="sev-summary">{sev_summary_html}</div>
</div>
</div>
<div class="findings-list">{"".join(finding_cards)}</div>
</div>"""

    # ── Stats section (log source coverage, detection summary) ──
    stats_section = ""
    if stats is not None:
        try:
            total_lines = (
                getattr(stats, "total_log_lines", None)
                if getattr(stats, "total_log_lines", None) is not None
                else (getattr(stats, "total_lines", 0) or 0)
            )
            _col = getattr(stats, "collector", None)
            total_files = (
                len(_col.log_files)
                if _col is not None and hasattr(_col, "log_files")
                else (getattr(stats, "total_files", 0) or 0)
            )
            issues_detected = (
                getattr(stats, "total_findings", None)
                if getattr(stats, "total_findings", None) is not None
                else (getattr(stats, "issues_detected", 0) or 0)
            )
            stats_section = (
                '<div class="section stats-section">'
                '<h3>Analysis statistics</h3>'
                '<div class="stats-grid">'
                f'<div class="stat-card"><div class="stat-num">{total_lines:,}</div>'
                '<div class="stat-label">log lines</div></div>'
                f'<div class="stat-card"><div class="stat-num">{total_files:,}</div>'
                '<div class="stat-label">files analyzed</div></div>'
                f'<div class="stat-card"><div class="stat-num">{issues_detected:,}</div>'
                '<div class="stat-label">issues detected</div></div>'
                '</div></div>'
            )
        except Exception:
            pass

    # ── Assemble extra sections at the bottom (collapsible) ──
    extras_html = ""
    if trace_html:
        extras_html += (
            '<details class="extra-section" open>'
            '<summary><h3 style="display:inline">📦 Trace analysis</h3></summary>'
            f'<div class="extra-body">{trace_html}</div></details>'
        )


    _html_out = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(_cfg_analyzer_name())} — {esc(_cfg_report_title())} — {esc(window_str)}</title>
<style>
*,*::before,*::after{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;
  font-size:14px;line-height:1.55;color:#1e293b;background:#f1f5f9}}
.page{{max-width:1200px;margin:0 auto;padding:20px}}
.header{{background:#1e293b;color:#f1f5f9;padding:22px 26px;border-radius:10px;margin-bottom:16px}}
.header h1{{font-size:1.5rem;font-weight:700;letter-spacing:-0.02em}}
.header .subtitle{{font-size:0.9rem;color:#94a3b8;margin-top:6px}}
.meta{{font-size:0.82rem;color:#cbd5e1;margin-top:8px}}

.top-stats{{display:flex;gap:14px;margin-bottom:16px;flex-wrap:wrap}}
.big-stat{{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:14px 20px;min-width:130px}}
.big-stat-val{{font-size:1.7rem;font-weight:700;line-height:1.1}}
.big-stat-lbl{{font-size:0.72rem;color:#64748b;text-transform:uppercase;letter-spacing:0.08em;margin-top:4px}}

.summary-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));
  gap:12px;margin-bottom:16px}}
.summary-card{{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:14px 18px}}
.sc-label{{font-size:0.75rem;font-weight:600;color:#64748b;text-transform:uppercase;letter-spacing:0.06em;margin-bottom:8px}}
.sc-row{{display:flex;align-items:baseline;gap:10px;margin-bottom:6px}}
.sc-pct{{font-size:1.8rem;font-weight:700;line-height:1}}
.sc-last{{font-size:0.68rem;font-weight:700;padding:2px 8px;border-radius:10px;letter-spacing:0.08em}}
.sc-detail{{display:flex;gap:10px;font-size:0.76rem;color:#64748b;flex-wrap:wrap}}
.sc-worst{{margin-top:6px;font-size:0.76rem;color:{_COLOR_CRIT}}}

.section{{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:16px 20px;margin-bottom:16px}}
.section h3{{font-size:1rem;font-weight:700;margin-bottom:4px;color:#1e293b}}
.section-sub{{font-size:0.8rem;color:#64748b;margin-bottom:12px}}

.crit-section{{border-left:4px solid {_COLOR_CRIT}}}
.crit-section.crit-none{{border-left-color:{_COLOR_UP}}}
.crit-list{{display:flex;flex-direction:column;gap:8px}}
.crit-item{{display:grid;grid-template-columns:44px 1fr;gap:10px;
  background:#fef2f2;border:1px solid #fecaca;border-radius:8px;padding:10px 14px}}
.crit-item.crit-flap{{background:#fffbeb;border-color:#fde68a}}
.crit-item.crit-coincident{{background:#f5f3ff;border-color:#ddd6fe}}
.crit-item.crit-muted{{background:#f8fafc;border-color:#cbd5e1;opacity:0.7}}
.crit-item.crit-muted .crit-kind{{color:#64748b}}
.crit-item.crit-muted .crit-desc{{color:#94a3b8}}
.crit-item.crit-sleep{{background:#f0f4ff;border-color:#c7d2fe}}
.crit-item.crit-hibernate{{background:#faf0ff;border-color:#e9d5ff}}
.crit-icon{{width:36px;height:36px;border-radius:50%;background:#fff;
  border:1.5px solid {_COLOR_CRIT};color:{_COLOR_CRIT};
  display:flex;align-items:center;justify-content:center;font-size:1rem;font-weight:700}}
.crit-flap .crit-icon{{border-color:#f59e0b;color:#d97706}}
.crit-coincident .crit-icon{{border-color:#7c3aed;color:#7c3aed}}
.crit-body{{min-width:0}}
.crit-head{{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:4px}}
.crit-ts{{font-family:ui-monospace,monospace;font-size:0.78rem;color:#475569;font-weight:600}}
.crit-kind{{font-size:0.7rem;font-weight:700;padding:2px 8px;border-radius:4px;
  background:{_COLOR_CRIT};color:#fff;letter-spacing:0.04em;text-transform:uppercase}}
.crit-flap .crit-kind{{background:#d97706}}
.crit-coincident .crit-kind{{background:#7c3aed}}
.crit-chip{{font-size:0.7rem;background:#fff;border:1px solid #e2e8f0;color:#475569;
  padding:1px 6px;border-radius:4px;font-weight:500}}
.crit-desc{{font-size:0.88rem;color:#1e293b;line-height:1.5}}

.svg-wrap{{overflow-x:auto}}
.legend{{display:flex;gap:16px;flex-wrap:wrap;margin-top:8px;font-size:0.78rem;color:#64748b}}
.legend-item{{display:flex;align-items:center;gap:5px}}
.legend-swatch{{width:16px;height:12px;border-radius:3px}}
.legend-swatch.dashed{{width:16px;height:12px;border:1.5px dashed {_COLOR_CRIT};background:transparent;border-radius:2px}}

.filters{{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px}}
.filters-label{{font-size:0.78rem;font-weight:600;color:#64748b}}
.filter-btn{{padding:4px 12px;border-radius:14px;border:1px solid #cbd5e1;background:#fff;
  color:#475569;cursor:pointer;font-size:0.76rem;font-weight:600}}
.filter-btn.active{{background:#1e293b;color:#fff;border-color:#1e293b}}
.filter-btn.crit-only{{border-color:{_COLOR_CRIT};color:{_COLOR_CRIT}}}
.filter-btn.crit-only.active{{background:{_COLOR_CRIT};color:#fff}}
#ch-count{{font-size:0.76rem;color:#64748b;margin-left:auto}}

table{{width:100%;border-collapse:collapse;font-size:0.85rem}}
thead th{{background:#f8fafc;font-size:0.72rem;font-weight:600;text-transform:uppercase;
  letter-spacing:0.06em;color:#64748b;padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:left}}
tbody td{{padding:6px 10px;border-bottom:0.5px solid #f1f5f9;vertical-align:top}}
tbody tr:hover{{background:#f8fafc}}
tbody tr.hidden{{display:none}}
tbody tr.crit-row{{background:#fef2f2}}
tbody tr.crit-row:hover{{background:#fee2e2}}
.ts{{font-family:ui-monospace,monospace;font-size:0.78rem;color:#475569;white-space:nowrap;width:160px}}
.comp-pill,.state-pill{{display:inline-block;font-size:0.7rem;padding:2px 8px;
  border-radius:10px;font-weight:600;letter-spacing:0.04em}}
.crit-pill{{display:inline-block;margin-left:8px;font-size:0.68rem;padding:1px 6px;
  border-radius:4px;background:{_COLOR_CRIT};color:#fff;font-weight:700;letter-spacing:0.04em}}
.dur{{font-size:0.78rem;font-weight:500;white-space:nowrap;width:90px}}
.raw{{max-width:0;width:auto;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.raw code{{font-family:ui-monospace,monospace;font-size:0.74rem;color:#475569}}

.cat-pill{{display:inline-block;font-size:0.7rem;padding:2px 8px;border-radius:10px;
  font-weight:600;letter-spacing:0.04em;white-space:nowrap}}
.outcome-pill{{display:inline-block;font-size:0.66rem;padding:1px 7px;border-radius:10px;
  font-weight:700;letter-spacing:0.06em;margin-left:6px}}
.count-pill{{display:inline-block;font-size:0.68rem;padding:1px 7px;border-radius:10px;
  background:#1e293b;color:#fff;font-weight:600;margin-left:6px}}
/* Category / importance / outcome pill classes — injected dynamically
   to avoid per-row inline style= (saves ~9 MB on large reports) */
{pill_classes_css}
.filter-btn.evt-btn{{font-size:0.72rem;padding:3px 10px}}
.filter-btn.evt-btn.active{{background:#475569}}
.evt-count{{background:rgba(255,255,255,0.25);border-radius:8px;padding:0 5px;
  font-size:0.65rem;margin-left:3px}}
.filter-btn.evt-btn:not(.active) .evt-count{{background:#e2e8f0;color:#64748b}}
#evt-tbl tr.hidden{{display:none}}
#evt-count{{font-size:0.76rem;color:#64748b;margin-left:auto}}

/* Event table — new column layout */
.evt-table{{table-layout:fixed}}
.evt-table .subj-cell{{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
  font-size:0.82rem}}
.evt-table .desc-cell{{font-size:0.84rem;color:#1e293b;line-height:1.45;
  word-break:break-word;white-space:normal}}
.evt-table .raw-cell{{overflow:hidden;font-size:0.76rem}}
.evt-table .cat-cell{{white-space:nowrap}}
.subj-url{{display:inline-flex;align-items:center;gap:4px;background:#f0f9ff;
  color:#0369a1;padding:3px 8px;border-radius:4px;font-size:0.8rem;
  font-family:ui-monospace,monospace;max-width:100%;overflow:hidden;
  text-overflow:ellipsis;white-space:nowrap}}
.subj-url:hover{{background:#e0f2fe}}
.subj-icon{{font-size:0.72rem;flex-shrink:0}}
.subj-host{{font-family:ui-monospace,monospace;font-size:0.8rem;color:#334155;
  background:#f1f5f9;padding:2px 7px;border-radius:4px}}
.subj-ip{{font-family:ui-monospace,monospace;font-size:0.78rem;color:#475569;
  background:#fef3c7;padding:2px 7px;border-radius:4px}}
.subj-empty{{color:#cbd5e1;font-style:italic;font-size:0.8rem}}

/* Expandable raw log */
.raw-detail{{margin:0}}
.raw-detail summary{{cursor:pointer;list-style:none;font-family:ui-monospace,monospace;
  color:#64748b;font-size:0.74rem;padding:2px 0}}
.raw-detail summary::-webkit-details-marker{{display:none}}
.raw-detail summary::before{{content:"▸ ";color:#94a3b8;font-size:0.7rem;
  display:inline-block;transition:transform 0.15s}}
.raw-detail[open] summary::before{{transform:rotate(90deg)}}
.raw-preview{{color:#64748b;overflow:hidden;text-overflow:ellipsis;
  white-space:nowrap;display:inline-block;max-width:230px;vertical-align:middle}}
.raw-full{{margin-top:6px;padding:8px 12px;background:#0f172a;border-radius:4px;
  color:#e2e8f0;font-family:ui-monospace,monospace;font-size:0.74rem;
  line-height:1.5;word-break:break-all;white-space:pre-wrap;max-height:300px;
  overflow-y:auto}}
.raw-full code{{color:inherit;font-family:inherit;background:transparent}}
.raw-extras-label{{margin-top:8px;font-size:0.7rem;color:#64748b;font-weight:600;
  text-transform:uppercase;letter-spacing:0.06em}}
.raw-extra{{margin-top:4px;padding:6px 10px;background:#1e293b;color:#cbd5e1;
  border-radius:3px;font-family:ui-monospace,monospace;font-size:0.72rem;
  word-break:break-all;white-space:pre-wrap}}
.raw-extra code{{color:inherit;background:transparent}}
.raw-detail-header{{font-size:0.78rem;color:#64748b;padding:6px 10px 4px;
  border-bottom:1px solid #e2e8f0;margin-bottom:4px;font-weight:500}}
.raw-lines-list{{max-height:560px;overflow-y:auto;border:1px solid #e2e8f0;
  border-radius:4px;background:#0f172a}}
.raw-lines-list .raw-full{{display:flex;gap:8px;padding:3px 10px;
  border-bottom:0.5px solid rgba(148,163,184,0.15);
  font-family:ui-monospace,monospace;font-size:0.72rem;color:#e2e8f0;
  word-break:break-all;white-space:pre-wrap}}
.raw-lines-list .raw-full:last-child{{border-bottom:none}}
.raw-lines-list .raw-idx{{color:#64748b;flex-shrink:0;min-width:40px;
  text-align:right;user-select:none}}
.raw-lines-list .raw-full code{{color:inherit;background:transparent;flex:1}}

/* ── URL Access Summary ─────────────────────────────────────────────────── */
.url-access-summary summary{{cursor:pointer;list-style:none;padding:4px 0}}
.url-access-summary summary::-webkit-details-marker{{display:none}}
.url-access-summary summary::before{{content:"▸ ";color:#64748b;font-size:0.9em}}
.url-access-summary[open] summary::before{{content:"▾ "}}
.url-summary-table{{width:100%;border-collapse:collapse;margin-top:8px;font-size:0.85rem}}
.url-summary-table th{{background:#f8fafc;font-size:0.72rem;font-weight:600;
  text-transform:uppercase;letter-spacing:0.06em;color:#64748b;
  padding:8px 10px;border-bottom:1px solid #e2e8f0}}
.url-summary-table td{{padding:6px 10px;border-bottom:0.5px solid #f1f5f9;vertical-align:top}}
.url-summary-table td.url-count{{text-align:right;font-variant-numeric:tabular-nums;
  font-weight:600;color:#10b981}}
.url-summary-table td.url-pct{{text-align:right;font-variant-numeric:tabular-nums;color:#64748b}}
.url-summary-table td.url-ts{{white-space:nowrap;font-family:ui-monospace,monospace;
  font-size:0.72rem;color:#64748b}}
.url-summary-table td.url-host code{{font-weight:600}}
.url-summary-table td.url-sample{{color:#64748b;font-size:0.76rem;
  max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}

/* ── Importance "Show all" button ───────────────────────────────────────── */
.imp-btn.imp-show-all{{background:#f8fafc;border:1px solid #e2e8f0;
  color:#64748b;padding:4px 12px;font-size:0.75rem;border-radius:4px;
  cursor:pointer;margin-left:6px}}
.imp-btn.imp-show-all:hover{{background:#e2e8f0;color:#0f172a}}

/* ── Unified table ─────────────────────────────────────────────────────── */
.unified-table{{table-layout:fixed;width:100%}}
.unified-table th{{background:#f8fafc;font-size:0.72rem;font-weight:600;
  text-transform:uppercase;letter-spacing:0.06em;color:#64748b;
  padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:left}}
.unified-table td{{padding:6px 10px;border-bottom:0.5px solid #f1f5f9;vertical-align:top}}
.unified-row.hidden{{display:none}}

/* State-change row — distinct visual: full-width colored bar, spans 6 cols */
.unified-row[data-kind="state"]{{background:#f8fafc}}
.unified-row[data-kind="state"]:hover{{background:#f1f5f9}}
.unified-row[data-kind="state"].change-row-down{{background:#fef2f2}}
.unified-row[data-kind="state"].change-row-down:hover{{background:#fee2e2}}
.unified-row[data-kind="state"].change-row-up{{background:#f0fdf4}}
.unified-row[data-kind="state"].change-row-up:hover{{background:#dcfce7}}
.unified-row[data-kind="state"].crit-row{{background:#fef2f2;border-left:4px solid #dc2626}}
.unified-row[data-kind="state"].crit-row:hover{{background:#fee2e2}}
.unified-row[data-kind="state"][onclick]{{cursor:pointer}}

.state-change-combined{{padding:8px 10px !important}}
.state-change-box{{display:flex;align-items:center;gap:10px;flex-wrap:wrap}}
.state-big-badge{{display:inline-block;padding:4px 12px;border-radius:6px;
  font-size:0.78rem;font-weight:700;letter-spacing:0.04em;text-transform:uppercase;
  white-space:nowrap;box-shadow:0 1px 2px rgba(0,0,0,0.1)}}
.state-transition{{display:inline-flex;align-items:center;gap:4px;font-size:0.85rem;font-weight:600}}
.state-dur{{font-size:0.8rem;font-weight:600;margin-left:4px}}

/* Event row — structured columns */
.unified-row[data-kind="event"] td{{font-size:0.82rem}}
.unified-row[data-kind="event"] .type-cell{{white-space:nowrap}}
.unified-row[data-kind="event"] .subj-url-cell,
.unified-row[data-kind="event"] .subj-host-cell,
.unified-row[data-kind="event"] .subj-ip-cell{{
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap
}}
.unified-row[data-kind="event"] .desc-cell{{font-size:0.84rem;color:#1e293b;
  line-height:1.45;word-break:break-word;white-space:normal}}
.unified-row[data-kind="event"] .raw-cell{{overflow:hidden;font-size:0.76rem}}
.unified-row[data-kind="event"]:hover{{background:#fafbfd}}

/* Subject pills (inside cells) */
.subj-url{{display:inline-flex;align-items:center;gap:4px;background:#f0f9ff;
  color:#0369a1;padding:3px 8px;border-radius:4px;font-size:0.78rem;
  font-family:ui-monospace,monospace;max-width:100%;overflow:hidden;
  text-overflow:ellipsis;white-space:nowrap}}
.subj-url:hover{{background:#e0f2fe}}
.subj-url-host{{font-weight:600}}
.subj-url-path{{opacity:0.75;margin-left:2px}}
.subj-icon{{font-size:0.72rem;flex-shrink:0}}
.subj-host{{font-family:ui-monospace,monospace;font-size:0.78rem;color:#334155;
  background:#f1f5f9;padding:2px 7px;border-radius:4px;word-break:break-all}}
.subj-ip{{font-family:ui-monospace,monospace;font-size:0.76rem;color:#475569;
  background:#fef3c7;padding:2px 7px;border-radius:4px;white-space:nowrap}}
.subj-empty{{color:#cbd5e1;font-style:italic;font-size:0.78rem}}
.subj-other{{display:inline-block;font-size:0.8rem;color:#475569;
  background:#f1f5f9;padding:2px 7px;border-radius:4px;
  max-width:100%;overflow:hidden;text-overflow:ellipsis;vertical-align:middle}}
.subj-other-inline:empty{{display:none}}
.subj-other-inline .subj-other{{margin-right:8px}}
.subj-email{{background:#fef3c7;color:#92400e}}
.subj-url-raw{{font-family:ui-monospace,monospace;font-size:0.74rem;color:#334155}}

/* Kind filter buttons */
.kind-btn{{border-color:#475569;color:#475569}}
.kind-btn.active{{background:#475569;color:#fff;border-color:#475569}}

/* ── Findings section ────────────────────────────────────────────────── */
.sev-summary{{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}}
.recovery-pill{{display:inline-block;padding:2px 9px;border-radius:10px;
  font-size:0.68rem;font-weight:600;color:#fff;letter-spacing:0.02em}}
.rec-active{{background:#dc2626}}
.rec-recovered{{background:#16a34a}}
.rec-intermittent{{background:#d97706}}
.sev-badge{{display:inline-block;padding:3px 10px;border-radius:12px;
  color:#fff;font-size:0.72rem;font-weight:700;letter-spacing:0.04em;
  text-transform:uppercase;white-space:nowrap}}
.findings-list{{display:flex;flex-direction:column;gap:10px}}
.finding-card{{background:#fff;border:1px solid #e2e8f0;border-left:4px solid #94a3b8;
  border-radius:6px;padding:12px 16px;transition:transform 0.1s, box-shadow 0.1s}}
.finding-card[onclick]{{cursor:pointer}}
.finding-card[onclick]:hover{{transform:translateX(2px);box-shadow:0 2px 6px rgba(0,0,0,0.08)}}
.finding-card.sev-critical{{border-left-color:#dc2626;background:#fef2f2}}
.finding-card.sev-high{{border-left-color:#ea580c;background:#fff7ed}}
.finding-card.sev-medium{{border-left-color:#2563eb;background:#eff6ff}}
.finding-card.sev-low{{border-left-color:#64748b}}
.finding-card.sev-info{{border-left-color:#94a3b8}}
.finding-card.window-selected{{box-shadow:0 0 0 2px #7c3aed;background:#f5f3ff}}
.finding-head{{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:6px}}
.finding-id{{font-family:ui-monospace,monospace;font-size:0.75rem;color:#64748b;
  background:#f1f5f9;padding:2px 7px;border-radius:4px}}
.finding-name{{font-size:0.95rem;font-weight:600;color:#1e293b}}
.finding-hits{{font-size:0.72rem;color:#475569;background:#f1f5f9;
  padding:2px 7px;border-radius:4px;font-weight:600}}
.finding-time{{margin-left:auto;font-size:0.75rem;color:#475569;
  font-family:ui-monospace,monospace}}
.finding-time-none{{color:#94a3b8;font-style:italic}}
.finding-dur{{color:#94a3b8;margin-left:4px}}
.finding-desc{{font-size:0.85rem;color:#334155;line-height:1.5}}
.finding-fixes{{margin-top:8px;font-size:0.82rem}}
.finding-fixes summary{{cursor:pointer;color:#2563eb;font-weight:600;
  padding:3px 0;font-size:0.8rem}}
.finding-fixes ol{{margin:6px 0 0 24px;color:#334155}}
.finding-fixes ol li{{margin-bottom:3px}}

/* ── Stats section ───────────────────────────────────────────────────── */
.stats-section h3{{margin-bottom:10px}}
.stats-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
  gap:12px}}
.stat-card{{background:#fff;border:1px solid #e2e8f0;border-radius:8px;
  padding:14px;text-align:center}}
.stat-num{{font-size:1.8rem;font-weight:700;color:#1e293b;line-height:1.1}}
.stat-label{{font-size:0.72rem;color:#64748b;text-transform:uppercase;
  font-weight:600;letter-spacing:0.04em;margin-top:4px}}

/* ── Extra sections (trace / bypass dashboards) ──────────────────────── */
.extra-section{{background:#fff;border:1px solid #e2e8f0;border-radius:10px;
  padding:14px 18px;margin-bottom:16px}}
.extra-section summary{{cursor:pointer;list-style:none;padding:4px 0;
  display:flex;align-items:center;gap:10px;font-weight:600}}
.extra-section summary::-webkit-details-marker{{display:none}}
.extra-section summary::before{{content:"▸";color:#94a3b8;font-size:0.9rem;
  transition:transform 0.15s}}
.extra-section[open] summary::before{{transform:rotate(90deg)}}
.extra-section h3{{font-size:1.05rem;color:#1e293b;margin:0}}
.extra-body{{margin-top:14px;padding-top:14px;border-top:1px solid #f1f5f9}}

/* Make sure type-pill visible inside event row */
.unified-row .type-pill{{display:inline-block;padding:2px 7px;border-radius:4px;
  font-size:0.7rem;font-weight:600;letter-spacing:0.04em;white-space:nowrap;
  margin-right:4px}}

.desc-text{{display:inline}}

/* Event table — new column layout (legacy support for existing styles) */
.imp-pill{{display:inline-block;font-size:0.66rem;padding:2px 7px;border-radius:4px;
  font-weight:700;letter-spacing:0.06em;text-transform:uppercase;white-space:nowrap}}
.imp-cell{{white-space:nowrap}}

/* Importance filter buttons (min-severity) */
.imp-btn{{padding:4px 12px;border-radius:14px;border:1.5px solid var(--imp-col);
  background:#fff;color:var(--imp-col);cursor:pointer;font-size:0.72rem;
  font-weight:700;letter-spacing:0.04em;text-transform:uppercase}}
.imp-btn.active{{background:var(--imp-col);color:#fff}}
.imp-btn:not(.active){{opacity:0.45}}
.imp-btn .imp-count{{display:inline-block;margin-left:4px;background:rgba(255,255,255,0.3);
  border-radius:8px;padding:0 5px;font-size:0.68rem}}
.imp-btn:not(.active) .imp-count{{background:var(--imp-col);color:#fff;opacity:0.75}}

/* Export buttons */
.section-head{{display:flex;justify-content:space-between;align-items:flex-start;
  gap:16px;flex-wrap:wrap;margin-bottom:4px}}
.export-group{{display:flex;gap:6px;flex-shrink:0}}
.export-btn{{padding:5px 12px;border-radius:6px;border:1px solid #cbd5e1;
  background:#fff;color:#334155;cursor:pointer;font-size:0.78rem;font-weight:600;
  font-family:inherit;transition:all 0.12s}}
.export-btn:hover{{background:#f1f5f9;border-color:#94a3b8;color:#1e293b}}
.export-btn:active{{background:#e2e8f0}}

/* Filter separator */
.filter-sep{{display:inline-block;width:1px;background:#e2e8f0;height:24px;margin:0 4px;
  align-self:center}}

/* Clear window filter button */
#clear-window-btn{{background:#fef3c7;border-color:#f59e0b;color:#92400e;font-weight:600}}
#clear-window-btn:hover{{background:#fde68a}}

/* Cross-link hints */
.crit-link-hint{{margin-left:auto;font-size:0.7rem;color:#7c3aed;font-weight:600;
  opacity:0;transition:opacity 0.15s}}
.crit-item:hover .crit-link-hint{{opacity:1}}
.crit-item{{cursor:pointer;transition:transform 0.1s, box-shadow 0.1s}}
.crit-item:hover{{transform:translateX(2px);box-shadow:0 2px 6px rgba(0,0,0,0.08)}}
.crit-item.selected{{box-shadow:0 0 0 2px #7c3aed;transform:translateX(2px)}}

.row-link-hint{{display:inline-block;margin-left:8px;color:#7c3aed;font-weight:700;
  opacity:0;transition:opacity 0.15s}}
.change-row[onclick]:hover .row-link-hint{{opacity:1}}
.change-row[onclick]:hover{{background:#fef3c7 !important}}
tr.window-selected{{background:#ede9fe !important;box-shadow:inset 3px 0 0 #7c3aed}}

/* SVG — clickable critical outage markers */
.crit-outage-marker:hover{{stroke-width:3}}
svg rect, svg circle, svg line{{pointer-events:auto}}

/* Compact the event row for the new column */
.evt-table{{table-layout:fixed}}
.evt-table td{{vertical-align:top}}
.evt-table .imp-cell{{padding-top:8px}}

/* ── Verification panel (from per-detection verification: YAML blocks) ──── */
.verify-panel{{margin-top:12px;border:1px solid #e2e8f0;border-radius:6px;background:#f8fafc}}
.verify-panel > summary{{cursor:pointer;list-style:none;padding:8px 12px;font-weight:600;color:#0f172a;font-size:0.88rem;user-select:none}}
.verify-panel > summary::-webkit-details-marker{{display:none}}
.verify-panel > summary::before{{content:"▸ ";color:#64748b;font-size:0.9em}}
.verify-panel[open] > summary::before{{content:"▾ "}}
.verify-panel > summary:hover{{background:#f1f5f9}}
.verify-lead{{font-size:0.78rem;color:#64748b;margin:0 12px 8px;line-height:1.45}}
.verify-plat-block{{padding:6px 12px 10px;border-top:1px solid #e2e8f0}}
.verify-plat-head{{font-size:0.75rem;font-weight:700;color:#475569;margin:0 0 6px;text-transform:uppercase;letter-spacing:0.08em}}
.verify-step{{background:#fff;border:1px solid #e2e8f0;border-radius:4px;margin-bottom:8px;overflow:hidden}}
.verify-step-head{{display:flex;align-items:center;gap:8px;padding:6px 10px;background:#f1f5f9;font-size:0.78rem;border-bottom:1px solid #e2e8f0}}
.verify-step-num{{font-weight:700;color:#64748b;min-width:18px}}
.verify-step-label{{flex:1;font-weight:600;color:#0f172a}}
.verify-step-shell{{background:#0f172a;color:#cbd5e1;padding:2px 6px;border-radius:3px;font-family:ui-monospace,monospace;font-size:0.68rem}}
.verify-admin{{background:#fee2e2;color:#991b1b;padding:1px 6px;border-radius:3px;font-size:0.66rem;font-weight:700;text-transform:uppercase;letter-spacing:0.05em}}
.verify-cmd{{margin:0;padding:8px 10px;background:#0f172a;color:#e2e8f0;font-family:ui-monospace,monospace;font-size:0.74rem;white-space:pre-wrap;word-break:break-word;line-height:1.45;overflow-x:auto;max-height:200px;overflow-y:auto}}
.verify-cmd code{{color:inherit;background:transparent;padding:0}}
.verify-step-foot{{display:flex;align-items:flex-start;gap:10px;padding:6px 10px;background:#f8fafc}}
.verify-copy-btn{{background:#e2e8f0;border:0;padding:4px 12px;font-size:0.72rem;border-radius:3px;cursor:pointer;color:#0f172a;font-weight:500;flex-shrink:0}}
.verify-copy-btn:hover{{background:#cbd5e1}}
.verify-copy-btn.copied{{background:#d1fae5;color:#065f46}}
.verify-interpret{{flex:1;font-size:0.75rem;color:#475569;font-style:italic;line-height:1.5}}

/* ── Connected evidence panel (Tier 1) ────────────────────────────────────── */
.evidence-panel{{margin-top:12px;border:1px solid #e2e8f0;border-radius:6px;background:#fdfbf5}}
.evidence-panel > summary{{cursor:pointer;list-style:none;padding:8px 12px;font-weight:600;color:#0f172a;font-size:0.88rem}}
.evidence-panel > summary::-webkit-details-marker{{display:none}}
.evidence-panel > summary::before{{content:"▸ ";color:#64748b}}
.evidence-panel[open] > summary::before{{content:"▾ "}}
.evidence-panel > summary:hover{{background:#fef3c7}}
.evidence-sub{{padding:8px 14px;border-top:1px solid #f3e8d2}}
.evidence-sub h5{{font-size:0.8rem;margin:0 0 6px;color:#713f12;letter-spacing:0.02em}}
.ev-caption{{font-size:0.76rem;color:#64748b;font-style:italic;margin-bottom:6px}}
.related-pills{{display:flex;flex-wrap:wrap;gap:6px}}
.related-pill{{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;background:#fff;border:1px solid #e2e8f0;border-radius:12px;font-size:0.76rem;text-decoration:none;color:#0f172a;transition:background 0.15s}}
.related-pill:hover{{background:#f1f5f9;border-color:#94a3b8}}
.related-pill-sev{{font-weight:700;padding:0 5px;border-radius:3px;font-size:0.66rem;letter-spacing:0.04em}}
.related-pill-sev-critical .related-pill-sev{{background:#fee2e2;color:#991b1b}}
.related-pill-sev-high .related-pill-sev{{background:#ffedd5;color:#9a3412}}
.related-pill-sev-medium .related-pill-sev{{background:#e0e7ff;color:#3730a3}}
.related-pill-sev-low .related-pill-sev{{background:#e2e8f0;color:#334155}}
.related-pill-id{{font-family:ui-monospace,monospace;font-weight:600}}
.related-pill-hits{{color:#64748b;font-size:0.72rem}}
.related-pill-dim{{opacity:0.55;font-style:italic}}
.ev-log-table{{width:100%;border-collapse:collapse;font-size:0.78rem;margin-top:4px}}
.ev-log-table th{{text-align:left;padding:4px 8px;background:#fef3c7;color:#713f12;font-size:0.7rem;text-transform:uppercase;letter-spacing:0.06em;border-bottom:1px solid #f3e8d2}}
.ev-log-table td{{padding:4px 8px;border-bottom:0.5px solid #f3e8d2;vertical-align:top}}
.ev-log-table .ev-ts{{white-space:nowrap;color:#6b7280;font-size:0.72rem}}
.ev-log-table .ev-src{{font-size:0.72rem;color:#6b7280;max-width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.ev-log-table .ev-line code{{font-size:0.74rem;word-break:break-all;white-space:pre-wrap;color:#0f172a}}
.ev-state-src{{font-size:0.72rem;color:#6b7280;margin-bottom:4px}}
.ev-state{{margin:0;padding:8px 10px;background:#0f172a;color:#e2e8f0;border-radius:3px;font-family:ui-monospace,monospace;font-size:0.72rem;white-space:pre-wrap;word-break:break-word;max-height:240px;overflow-y:auto;line-height:1.45}}

/* ── Investigations section (Tier 2) ─────────────────────────────────────── */
#investigations-section{{background:linear-gradient(to bottom,#fff 0%,#fafbfc 100%);border:2px solid #cbd5e1;border-radius:10px;padding:18px 22px;margin-bottom:16px}}
#investigations-section h2{{margin:0 0 6px;font-size:1.15rem;color:#0f172a}}
.investigation{{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:14px 18px;margin-top:14px;box-shadow:0 1px 3px rgba(15,23,42,0.04)}}
.inv-head{{display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding-bottom:10px;border-bottom:1px solid #f1f5f9;margin-bottom:10px}}
.inv-num{{font-weight:700;color:#94a3b8;font-size:0.9rem;min-width:28px}}
.inv-sev{{padding:3px 8px;border-radius:3px;font-size:0.7rem;font-weight:700;letter-spacing:0.04em}}
.inv-sev-critical{{background:#fee2e2;color:#991b1b}}
.inv-sev-high{{background:#ffedd5;color:#9a3412}}
.inv-sev-medium{{background:#e0e7ff;color:#3730a3}}
.inv-sev-low{{background:#e2e8f0;color:#334155}}
.inv-sev-info{{background:#f1f5f9;color:#64748b}}
.inv-id{{font-family:ui-monospace,monospace;font-size:0.92rem;color:#0f172a;min-width:75px}}
.inv-name{{flex:1;font-size:0.95rem;color:#0f172a;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.inv-hits-large{{color:#64748b;font-size:0.85rem;font-weight:500;white-space:nowrap}}
.inv-time{{color:#64748b;font-size:0.78rem;font-family:ui-monospace,monospace;white-space:nowrap}}
.inv-jump{{color:#2563eb;text-decoration:none;font-size:0.78rem;padding:2px 8px;border:1px solid #e2e8f0;border-radius:3px;white-space:nowrap}}
.inv-jump:hover{{background:#f1f5f9;border-color:#94a3b8}}
.inv-desc{{color:#334155;font-size:0.85rem;margin-bottom:10px;line-height:1.55}}
.inv-sub{{margin-top:10px;padding-top:10px;border-top:1px dashed #e2e8f0}}
.inv-sub h5{{margin:0 0 6px;font-size:0.82rem;color:#0f172a;font-weight:600}}
.inv-list,.inv-fixes{{margin:0;padding-left:20px;font-size:0.85rem;line-height:1.7;color:#1e293b}}
.inv-list li,.inv-fixes li{{margin-bottom:2px}}
.inv-link{{text-decoration:none;color:inherit}}
.inv-link:hover{{color:#2563eb}}
.inv-link .inv-sev{{font-size:0.65rem;margin-right:4px}}
.inv-hits{{color:#94a3b8;font-size:0.78rem}}
.inv-more{{font-size:0.75rem;color:#94a3b8;font-style:italic;margin-top:3px}}
.inv-state-block{{margin-top:6px}}
.inv-state-cap{{font-size:0.75rem;color:#64748b;font-style:italic;margin-bottom:3px}}
.inv-state-pre{{margin:0;padding:7px 10px;background:#0f172a;color:#e2e8f0;border-radius:3px;font-family:ui-monospace,monospace;font-size:0.72rem;white-space:pre-wrap;max-height:200px;overflow-y:auto}}

/* ── Tier 3: Evidence browser side-pane ──────────────────────────────────── */
#ev-browser{{position:fixed;top:0;right:-720px;width:720px;max-width:95vw;height:100vh;background:#fff;box-shadow:-4px 0 20px rgba(15,23,42,0.25);z-index:9999;transition:right 0.25s ease-out;display:flex;flex-direction:column;border-left:2px solid #0f172a}}
#ev-browser.open{{right:0}}
#ev-browser-backdrop{{position:fixed;inset:0;background:rgba(15,23,42,0.45);z-index:9998;opacity:0;pointer-events:none;transition:opacity 0.2s}}
#ev-browser-backdrop.open{{opacity:1;pointer-events:auto}}
.ev-br-head{{padding:12px 18px;background:#0f172a;color:#fff;display:flex;align-items:center;gap:10px;flex-wrap:wrap}}
.ev-br-head h3{{margin:0;font-size:1rem;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.ev-br-close{{background:none;border:1px solid #475569;color:#fff;font-size:1.1rem;padding:2px 10px;border-radius:3px;cursor:pointer}}
.ev-br-close:hover{{background:#1e293b}}
.ev-br-meta{{padding:8px 18px;background:#f1f5f9;font-size:0.78rem;color:#475569;border-bottom:1px solid #e2e8f0;display:flex;gap:16px;flex-wrap:wrap}}
.ev-br-filter-bar{{padding:10px 18px;background:#fafbfc;border-bottom:1px solid #e2e8f0}}
.ev-br-search{{width:100%;padding:6px 10px;border:1px solid #cbd5e1;border-radius:4px;font-size:0.82rem;box-sizing:border-box;margin-bottom:6px}}
.ev-br-src-filter{{display:flex;flex-wrap:wrap;gap:4px;max-height:88px;overflow-y:auto;padding:2px;border:1px solid #e2e8f0;border-radius:4px;background:#fff}}
.ev-br-src-filter-controls{{display:flex;gap:6px;margin-top:4px;font-size:0.7rem}}
.ev-br-src-ctl{{background:#f1f5f9;border:1px solid #cbd5e1;border-radius:10px;padding:1px 8px;cursor:pointer;color:#475569}}
.ev-br-src-ctl:hover{{background:#e2e8f0}}
.ev-br-src-btn{{background:#fff;border:1px solid #cbd5e1;padding:3px 10px;font-size:0.72rem;border-radius:12px;cursor:pointer;color:#475569}}
.ev-br-src-btn.active{{background:#2563eb;color:#fff;border-color:#2563eb}}
.ev-br-src-btn:hover{{background:#e2e8f0}}
.ev-br-src-btn.active:hover{{background:#1d4ed8}}
.ev-br-body{{flex:1;overflow-y:auto;background:#0f172a;padding:6px 0}}
.ev-br-line{{padding:3px 18px;font-family:ui-monospace,monospace;font-size:0.72rem;color:#cbd5e1;border-bottom:0.5px solid rgba(71,85,105,0.3);display:flex;gap:10px;align-items:baseline;white-space:pre-wrap;word-break:break-word;line-height:1.45}}
.ev-br-line.matched{{background:rgba(251,191,36,0.15);color:#fef3c7;border-left:3px solid #f59e0b}}
.ev-br-line .ev-br-ts{{color:#64748b;flex-shrink:0;min-width:72px;font-size:0.68rem}}
.ev-br-line .ev-br-src{{color:#a78bfa;flex-shrink:0;min-width:130px;max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:0.68rem}}
.ev-br-line .ev-br-content{{flex:1;min-width:0}}
.ev-br-empty{{padding:30px;text-align:center;color:#94a3b8;font-style:italic}}
.ev-br-trigger-btn{{background:#e2e8f0;border:0;padding:4px 10px;font-size:0.72rem;border-radius:3px;cursor:pointer;color:#0f172a;font-weight:500;margin-left:6px}}
.ev-br-trigger-btn:hover{{background:#cbd5e1}}
</style></head><body><div class="page">

<div class="header">
<h1>🔍 {esc(_cfg_analyzer_name())}<span class="header-sep"> — </span><span class="header-sub">{esc(_cfg_report_title())}</span></h1>
<div class="subtitle">{"<strong>" + esc(_cfg_product_full_name()) + "</strong> &nbsp;·&nbsp; " if _cfg_product_full_name() else ""}{esc(window_str)} &nbsp;·&nbsp; {tl.duration_hours:.1f}h window</div>
{meta_html}
</div>

<div class="top-stats">{top_stats}</div>

<div class="summary-grid">{"".join(cards)}</div>

{crit_html}

{power_html}

{investigations_section}

{net_state_html}

{findings_section}

<div class="section">
<h3>State timeline</h3>
<p class="section-sub">Horizontal bars per component. Red dashed outlines mark long outages (≥{LONG_OUTAGE_SEC}s). Purple dashed verticals mark coincident cross-component drops.</p>
<div class="svg-wrap">{svg_html}</div>
<div class="legend">
<div class="legend-item"><div class="legend-swatch" style="background:{_COLOR_UP}"></div>UP</div>
<div class="legend-item"><div class="legend-swatch" style="background:{_COLOR_DOWN}"></div>DOWN</div>
<div class="legend-item"><div class="legend-swatch" style="background:{_COLOR_UNKNOWN};opacity:0.5"></div>UNKNOWN</div>
<div class="legend-item"><div class="legend-swatch dashed"></div>Critical outage</div>
<div class="legend-item"><div class="legend-swatch" style="background:#7c3aed;width:2px"></div>Coincident drops</div>
</div>
</div>

{master_timeline_html}

{bypass_intel_html}

{url_summary_section}

{path_events_section}

{stats_section}

{extras_html}

</div>

<!-- Tier 3: Evidence browser side-pane (singleton; populated by JS) -->
<div id="ev-browser-backdrop" onclick="closeEvidenceBrowser()"></div>
<aside id="ev-browser" aria-hidden="true">
  <div class="ev-br-head">
    <h3 id="ev-br-head-title">Evidence</h3>
    <button class="ev-br-close" onclick="closeEvidenceBrowser()">✕ Close</button>
  </div>
  <div id="ev-br-meta" class="ev-br-meta"></div>
  <div class="ev-br-filter-bar">
    <input id="ev-br-search" class="ev-br-search" type="search"
           placeholder="Filter lines — source or content substring...">
    <div id="ev-br-src-filter" class="ev-br-src-filter"></div>
    <div class="ev-br-src-filter-controls">
      <button class="ev-br-src-ctl" type="button" onclick="_evidenceToggleAllSources(true)">Select all</button>
      <button class="ev-br-src-ctl" type="button" onclick="_evidenceToggleAllSources(false)">Clear</button>
      <button class="ev-br-src-ctl" type="button" onclick="_evidenceSelectMatchedOnly()">Only matched</button>
    </div>
    <div id="ev-br-count" style="font-size:0.72rem;color:#64748b;margin-top:4px"></div>
  </div>
  <div id="ev-br-body" class="ev-br-body"></div>
</aside>

<script>
// ── Tier 3: Evidence browser side-pane ─────────────────────────────────────
// Opens when a user clicks any "Open evidence" button / finding bar. Reads
// the pre-extracted time-window data from the <script type="application/json"
// id="evidence-windows"> block. Lets the user filter by source file and
// search by substring. Matched lines from the original detection are
// highlighted in amber.
var _evidenceCache = null;
var _evidenceCurrentId = null;
var _evidenceActiveSources = new Set();  // empty = show all

function _loadEvidenceData(){{
  if (_evidenceCache !== null) return _evidenceCache;
  var el = document.getElementById("evidence-windows");
  if (!el) {{ _evidenceCache = {{}}; return _evidenceCache; }}
  try {{ _evidenceCache = JSON.parse(el.textContent) || {{}}; }}
  catch (e) {{ console.warn("evidence-windows JSON parse:", e); _evidenceCache = {{}}; }}
  return _evidenceCache;
}}

function openEvidenceBrowser(findingId){{
  var data = _loadEvidenceData();
  var ev = data[findingId];
  if (!ev) {{
    alert("No pre-extracted evidence for " + findingId + " (only CRITICAL/HIGH findings have evidence windows).");
    return;
  }}
  _evidenceCurrentId = findingId;
  _evidenceActiveSources = new Set(ev.sources);  // all on by default

  // Head
  var head = document.getElementById("ev-br-head-title");
  head.textContent = "🧩  " + ev.severity + "  " + findingId + " — " + ev.name;

  var meta = document.getElementById("ev-br-meta");
  if (ev.static) {{
    // Static-file finding (PAC, WLAN config, cert store) — no time window,
    // just show matched-line count and a note.
    meta.textContent = "Static-file match · " + ev.lines.length +
                       " matched line" + (ev.lines.length === 1 ? "" : "s") +
                       (ev.truncated ? " (truncated)" : "");
  }} else {{
    var durTxt = "";
    if (ev.window_start && ev.window_end) {{
      durTxt = ev.window_start.replace("T", " ").substring(0, 19) +
               " → " + ev.window_end.replace("T", " ").substring(0, 19);
    }}
    var clusterTxt = "";
    if (ev.cluster_count && ev.cluster_count > 1) {{
      clusterTxt = " · " + ev.cluster_count + " cluster" +
                   (ev.cluster_count === 1 ? "" : "s") + " (±60s each)";
    }} else {{
      clusterTxt = " (±" + ev.window_expand_sec + "s)";
    }}
    meta.textContent = "Matches " + durTxt + clusterTxt + " · " +
                       ev.lines.length + " lines (of " + ev.total_considered +
                       " in window)" + (ev.truncated ? " — truncated" : "");
  }}

  // Source filter pills
  var srcBar = document.getElementById("ev-br-src-filter");
  srcBar.innerHTML = "";
  ev.sources.forEach(function(src){{
    var btn = document.createElement("button");
    btn.className = "ev-br-src-btn active";
    btn.textContent = src;
    btn.dataset.src = src;
    btn.onclick = function(){{
      if (_evidenceActiveSources.has(src)) {{
        _evidenceActiveSources.delete(src);
        btn.classList.remove("active");
      }} else {{
        _evidenceActiveSources.add(src);
        btn.classList.add("active");
      }}
      _renderEvidenceBody();
    }};
    srcBar.appendChild(btn);
  }});

  // Search
  var search = document.getElementById("ev-br-search");
  search.value = "";
  search.oninput = _renderEvidenceBody;

  _renderEvidenceBody();

  document.getElementById("ev-browser").classList.add("open");
  document.getElementById("ev-browser-backdrop").classList.add("open");
}}

function _renderEvidenceBody(){{
  var data = _loadEvidenceData();
  if (!_evidenceCurrentId) return;
  var ev = data[_evidenceCurrentId];
  var q = (document.getElementById("ev-br-search") || {{}}).value || "";
  q = q.toLowerCase().trim();
  var body = document.getElementById("ev-br-body");
  var out = [];
  var shown = 0;
  for (var i = 0; i < ev.lines.length; i++) {{
    var row = ev.lines[i];
    if (!_evidenceActiveSources.has(row.src)) continue;
    if (q && row.line.toLowerCase().indexOf(q) < 0 &&
            row.src.toLowerCase().indexOf(q) < 0) continue;
    var cls = "ev-br-line" + (row.matched ? " matched" : "");
    var tsShort = row.ts.substring(11, 19);  // HH:MM:SS
    out.push(
      '<div class="' + cls + '">' +
        '<span class="ev-br-ts">' + tsShort + '</span>' +
        '<span class="ev-br-src" title="' + _escAttr(row.src) + '">' + _escAttr(row.src) + '</span>' +
        '<span class="ev-br-content">' + _escText(row.line) + '</span>' +
      '</div>'
    );
    shown++;
  }}
  if (!out.length) {{
    body.innerHTML = '<div class="ev-br-empty">No lines match the current filter.</div>';
  }} else {{
    body.innerHTML = out.join("");
  }}
  document.getElementById("ev-br-count").textContent = shown + " line(s) shown";
}}

function closeEvidenceBrowser(){{
  document.getElementById("ev-browser").classList.remove("open");
  document.getElementById("ev-browser-backdrop").classList.remove("open");
  _evidenceCurrentId = null;
}}

function _evidenceToggleAllSources(on){{
  var data = _loadEvidenceData();
  if (!_evidenceCurrentId) return;
  var ev = data[_evidenceCurrentId];
  _evidenceActiveSources = on ? new Set(ev.sources) : new Set();
  var btns = document.querySelectorAll("#ev-br-src-filter .ev-br-src-btn");
  btns.forEach(function(b){{
    if (on) b.classList.add("active"); else b.classList.remove("active");
  }});
  _renderEvidenceBody();
}}

function _evidenceSelectMatchedOnly(){{
  // Enable only the sources that have at least one matched line. Useful when
  // a wide bundle-wide index dropped dozens of context-only logs into the
  // pill bar and the user only wants the primary evidence sources.
  var data = _loadEvidenceData();
  if (!_evidenceCurrentId) return;
  var ev = data[_evidenceCurrentId];
  var matchedSources = new Set();
  ev.lines.forEach(function(row){{ if (row.matched) matchedSources.add(row.src); }});
  _evidenceActiveSources = matchedSources.size ? matchedSources : new Set(ev.sources);
  var btns = document.querySelectorAll("#ev-br-src-filter .ev-br-src-btn");
  btns.forEach(function(b){{
    if (_evidenceActiveSources.has(b.dataset.src)) {{
      b.classList.add("active");
    }} else {{
      b.classList.remove("active");
    }}
  }});
  _renderEvidenceBody();
}}

function _escText(s){{
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}}
function _escAttr(s){{
  return _escText(s).replace(/"/g, "&quot;");
}}

// Keyboard: Escape closes the pane
document.addEventListener("keydown", function(e){{
  if (e.key === "Escape") closeEvidenceBrowser();
}});

// ── Copy-to-clipboard helper used by verification panels + decoder panels ──
function _siftCopy(id, btn){{
  var el = document.getElementById(id);
  if(!el) return;
  var text = el.innerText || el.textContent || "";
  if(navigator.clipboard && navigator.clipboard.writeText){{
    navigator.clipboard.writeText(text).then(function(){{
      btn.textContent = "Copied!";
      btn.classList.add("copied");
      setTimeout(function(){{
        btn.textContent = "Copy";
        btn.classList.remove("copied");
      }}, 1500);
    }});
  }} else {{
    var r = document.createRange(); r.selectNode(el);
    var s = window.getSelection(); s.removeAllRanges(); s.addRange(r);
    try {{ document.execCommand("copy"); btn.textContent = "Copied!"; }}
    catch(e){{ btn.textContent = "Copy failed"; }}
    s.removeAllRanges();
    setTimeout(function(){{ btn.textContent = "Copy"; btn.classList.remove("copied"); }}, 1500);
  }}
}}

// ── Rebuild event data from DOM (no embedded JSON blob) ──────────────────
// Previously we embedded a duplicate JSON payload of every event (~40 MB for
// large bundles). Now we walk the rendered table on demand when the user
// clicks Export, which costs one pass over the DOM at click time and zero
// bytes in the file.
function collectEventsFromDom(){{
  var out = [];
  document.querySelectorAll("#evt-tbl tr.unified-row.evt-row").forEach(function(tr){{
    var tds = tr.children;
    var getTxt = function(el){{ return el ? (el.innerText || el.textContent || "").trim() : ""; }};
    out.push({{
      timestamp:    tr.dataset.ts || null,
      last_timestamp: tr.dataset.tsEnd || tr.dataset["ts-end"] || null,
      category:     tr.dataset.cat || null,
      outcome_class: tr.dataset.outcome || null,
      importance:   parseInt(tr.dataset.imp || "0", 10),
      ts_display:   getTxt(tds[0]),
      type_display: getTxt(tds[1]),
      url:          getTxt(tds[2]),
      host:         getTxt(tds[3]),
      ip:           getTxt(tds[4]),
      description:  getTxt(tds[5]),
      row_index:    parseInt(tr.dataset.row || "-1", 10),
    }});
  }});
  return out;
}}

// ── Raw log samples — embedded inline so the report works on file:// ─────
// The analyzer injects the raw-samples dict as a <script type="application/json">
// block at the end of <body>. Parse it lazily on first ⧉ raw click. No fetch,
// no sidecar, single self-contained file.
var _rawCache = null;
function loadRawSamples(){{
  if (_rawCache) return Promise.resolve(_rawCache);
  var el = document.getElementById("raws-data");
  if (!el) {{ _rawCache = {{}}; return Promise.resolve(_rawCache); }}
  try {{ _rawCache = JSON.parse(el.textContent) || {{}}; }}
  catch (e) {{ console.warn("Failed to parse raws-data JSON:", e); _rawCache = {{}}; }}
  return Promise.resolve(_rawCache);
}}
function showRaw(btn, rowIdx){{
  var row = btn.closest("tr");
  var existing = row.nextElementSibling;
  if (existing && existing.classList.contains("raw-detail-row")) {{
    existing.remove();
    return;
  }}
  loadRawSamples().then(function(cache){{
    var entry = cache[String(rowIdx)];
    // Backward-compat: older reports stored a plain list, newer ones store
    // {{meta: {{total, shown, truncated}}, lines: [...]}}.
    var lines = [];
    var meta = null;
    if (Array.isArray(entry)) {{
      lines = entry;
    }} else if (entry && typeof entry === "object") {{
      lines = entry.lines || [];
      meta = entry.meta || null;
    }}
    var detail = document.createElement("tr");
    detail.className = "raw-detail-row";
    var td = document.createElement("td");
    td.colSpan = row.children.length;
    td.className = "raw-detail-cell";
    if (lines.length === 0) {{
      td.innerHTML = "<em>No raw log samples available for this row.</em>";
    }} else {{
      // Header: show total count / truncation status
      var headerHtml = '';
      if (meta) {{
        var headerTxt = 'Showing ' + meta.shown.toLocaleString() +
                        ' of ' + meta.total.toLocaleString() + ' raw log line' +
                        (meta.total === 1 ? '' : 's') + ' for this event';
        if (meta.truncated) {{
          headerTxt += '  —  truncated at cap (raise timeline_raw_lines_per_event_cap to see more)';
        }}
        headerHtml = '<div class="raw-detail-header">' + headerTxt + '</div>';
      }}
      var listHtml = '<div class="raw-lines-list">';
      for (var i = 0; i < lines.length; i++) {{
        listHtml += '<div class="raw-full"><span class="raw-idx">' +
                     (i + 1) + '.</span> <code></code></div>';
      }}
      listHtml += '</div>';
      td.innerHTML = headerHtml + listHtml;
      // Set text content via JS to avoid HTML-escaping concerns
      td.querySelectorAll(".raw-full code").forEach(function(codeEl, i){{
        codeEl.textContent = lines[i];
      }});
    }}
    detail.appendChild(td);
    row.parentNode.insertBefore(detail, row.nextSibling);
  }});
}}

// ── Unified filter state ──────────────────────────────────────────────────
var activeKind = new Set(["state","event"]);               // both row kinds on
var activeComp = new Set([{",".join(f'"comp:{k}"' for k in COMPONENT_KEYS)}]);  // state-row component filter
var critOnly = false;
var activeEvt = new Set([{",".join(f'"cat:{c}"' for c in _EVENT_CATEGORIES)}]); // event-row category filter
var minImportance = {_cfg_imp_threshold()};    // from product.yaml timeline_importance_threshold
var windowFilter = null;     // {{startMs, endMs, label}} when set

function toggleKindFilter(btn){{
  var k=btn.dataset.kindfilter;
  if(activeKind.has(k)){{activeKind.delete(k);btn.classList.remove("active");}}
  else{{activeKind.add(k);btn.classList.add("active");}}
  applyEventFilters();
}}
function toggleFilter(btn){{
  var k=btn.dataset.filter;
  if(activeComp.has(k)){{activeComp.delete(k);btn.classList.remove("active");}}
  else{{activeComp.add(k);btn.classList.add("active");}}
  applyEventFilters();
}}
function toggleCrit(btn){{
  critOnly=!critOnly;
  btn.classList.toggle("active",critOnly);
  applyEventFilters();
}}
function toggleEventFilter(btn){{
  var k=btn.dataset.evtfilter;
  if(activeEvt.has(k)){{activeEvt.delete(k);btn.classList.remove("active");}}
  else{{activeEvt.add(k);btn.classList.add("active");}}
  applyEventFilters();
}}
function toggleImpFilter(btn){{
  var tier=parseInt(btn.dataset.impfilter,10);
  if(minImportance===tier){{
    minImportance=1;
  }} else {{
    minImportance=tier;
  }}
  document.querySelectorAll(".imp-btn[data-impfilter]").forEach(function(b){{
    var t=parseInt(b.dataset.impfilter,10);
    b.classList.toggle("active",t>=minImportance);
  }});
  applyEventFilters();
}}
// Show every importance tier (resets to "1" = LOW, meaning no minimum).
function resetImpFilter(){{
  minImportance=1;
  document.querySelectorAll(".imp-btn[data-impfilter]").forEach(function(b){{
    b.classList.add("active");
  }});
  applyEventFilters();
}}
function filterToWindow(el){{
  var tsStr=el.dataset.ts;
  var dur=parseInt(el.dataset.dur||"120",10);
  if(!tsStr) return;
  var start=new Date(tsStr).getTime();
  var padBefore=10000;
  var padAfter=Math.min(dur*1000,600000)+10000;
  windowFilter={{
    startMs: start - padBefore,
    endMs:   start + padAfter,
    label:   new Date(tsStr).toISOString().replace("T"," ").substring(0,19)
  }};
  var btn=document.getElementById("clear-window-btn");
  if(btn){{
    btn.style.display="inline-block";
    btn.textContent="✕ Clear outage window: "+windowFilter.label;
  }}
  document.querySelectorAll(".crit-item.selected,tr.window-selected").forEach(function(e){{e.classList.remove("selected","window-selected");}});
  if(el.classList.contains("crit-item")) el.classList.add("selected");
  else el.classList.add("window-selected");
  applyEventFilters();
  var tbl=document.getElementById("evt-tbl");
  if(tbl) tbl.closest(".section").scrollIntoView({{behavior:"smooth",block:"start"}});
}}
function clearWindowFilter(){{
  windowFilter=null;
  var btn=document.getElementById("clear-window-btn");
  if(btn) btn.style.display="none";
  document.querySelectorAll(".crit-item.selected,tr.window-selected").forEach(function(e){{e.classList.remove("selected","window-selected");}});
  applyEventFilters();
}}

// Unified filter — handles both kinds of rows
function applyEventFilters(){{
  var q=(document.getElementById("evt-search")||{{value:""}}).value.toLowerCase().trim();
  var rows=document.querySelectorAll("#evt-tbl tr.unified-row");
  var shown=0, stateShown=0, eventShown=0;
  rows.forEach(function(r){{
    var kind=r.dataset.kind;
    var kindOk=activeKind.has(kind);
    var show=false;
    if(kindOk){{
      if(kind==="state"){{
        var comp=r.dataset.comp;
        var isCrit=r.dataset.crit==="1";
        var compOk=activeComp.has("comp:"+comp);
        var critOk=(!critOnly||isCrit);
        // Search applies to raw line + state transition
        var textOk=true;
        if(q){{
          textOk=r.textContent.toLowerCase().indexOf(q)>=0;
        }}
        // Window filter on state rows: show change if it falls in window
        var windowOk=true;
        if(windowFilter){{
          var ts=r.dataset.ts;
          if(!ts){{windowOk=false;}}
          else{{
            var t=new Date(ts).getTime();
            windowOk=(t>=windowFilter.startMs&&t<=windowFilter.endMs);
          }}
        }}
        show=compOk&&critOk&&textOk&&windowOk;
        if(show) stateShown++;
      }} else {{
        var cat=r.dataset.cat;
        var imp=parseInt(r.dataset.imp||"1",10);
        var catOk=activeEvt.has("cat:"+cat);
        var impOk=imp>=minImportance;
        var textOk=true;
        if(q){{
          textOk=r.textContent.toLowerCase().indexOf(q)>=0;
        }}
        var windowOk=true;
        if(windowFilter){{
          var ts=r.dataset.ts;
          var tsEnd=r.dataset.tsEnd||ts;
          if(!ts){{windowOk=false;}}
          else{{
            var evStart=new Date(ts).getTime();
            var evEnd=tsEnd?new Date(tsEnd).getTime():evStart;
            windowOk=(evEnd>=windowFilter.startMs&&evStart<=windowFilter.endMs);
          }}
        }}
        show=catOk&&impOk&&textOk&&windowOk;
        if(show) eventShown++;
      }}
    }}
    r.classList.toggle("hidden",!show);
    if(show) shown++;
  }});
  var el=document.getElementById("evt-count");
  if(el) el.textContent=shown.toLocaleString()+" rows shown  ("+
    stateShown+" state changes, "+eventShown+" events)";
}}
// Compatibility alias — anything that still calls applyFilters() just re-runs the unified filter
function applyFilters(){{ applyEventFilters(); }}

// ── Export (reads visible rows from the unified table) ────────────────────
function exportEvents(fmt){{
  var rows=document.querySelectorAll("#evt-tbl tr.unified-row");
  var visible=[];
  rows.forEach(function(r){{
    if(r.classList.contains("hidden")) return;
    var kind=r.dataset.kind;
    var entry;
    if(kind==="state"){{
      entry={{
        kind:"state_change",
        timestamp:r.dataset.ts||"",
        component:r.dataset.comp||"",
        to_state:r.dataset.to||"",
        is_critical:r.dataset.crit==="1",
        text:(r.querySelector(".state-change-box")||{{textContent:""}}).textContent.trim().replace(/\\s+/g," ")
      }};
    }} else {{
      entry={{
        kind:"path_event",
        timestamp:r.dataset.ts||"",
        timestamp_end:r.dataset.tsEnd||"",
        category:r.dataset.cat||"",
        outcome_class:r.dataset.outcome||"",
        importance:parseInt(r.dataset.imp||"2",10),
        url:(r.querySelector(".subj-url-cell")||{{textContent:""}}).textContent.trim(),
        host:(r.querySelector(".subj-host-cell")||{{textContent:""}}).textContent.trim(),
        ip:(r.querySelector(".subj-ip-cell")||{{textContent:""}}).textContent.trim(),
        event:(r.querySelector(".desc-cell")||{{textContent:""}}).textContent.trim().replace(/\\s+/g," "),
        raw:(r.querySelector(".raw-full code")||r.querySelector(".raw-preview")||{{textContent:""}}).textContent.trim()
      }};
      // Normalize empty "—" placeholders to empty strings
      ["url","host","ip"].forEach(function(k){{if(entry[k]==="—")entry[k]="";}});
    }}
    visible.push(entry);
  }});
  var fname="timeline-"+new Date().toISOString().replace(/[:.]/g,"-").substring(0,19);
  var blob, url;
  if(fmt==="json"){{
    blob=new Blob([JSON.stringify(visible,null,2)],{{type:"application/json"}});
    fname+=".json";
  }} else {{
    // CSV — one unified schema with kind-specific fields populated as applicable
    var cols=["kind","timestamp","component","to_state","is_critical",
              "category","importance","outcome_class","url","host","ip","event","raw"];
    var lines=[cols.join(",")];
    visible.forEach(function(row){{
      var vals=cols.map(function(k){{
        var v=row[k];
        if(v==null) v="";
        v=String(v);
        if(v.indexOf(",")>=0||v.indexOf('"')>=0||v.indexOf("\\n")>=0){{
          v='"'+v.replace(/"/g,'""')+'"';
        }}
        return v;
      }});
      lines.push(vals.join(","));
    }});
    blob=new Blob([lines.join("\\n")],{{type:"text/csv"}});
    fname+=".csv";
  }}
  url=URL.createObjectURL(blob);
  var a=document.createElement("a");
  a.href=url;a.download=fname;a.style.display="none";
  document.body.appendChild(a);a.click();
  setTimeout(function(){{document.body.removeChild(a);URL.revokeObjectURL(url);}},100);
}}

applyEventFilters();
</script></body></html>"""

    # Embed raw-samples JSON inline so the report works on file:// without any
    # fetch. Escape "</" → "<\/" so a log line containing "</script>" can't
    # terminate our data block early.
    import json as _json_inline
    _raws_payload = _json_inline.dumps(
        _raw_samples_by_row or {}, ensure_ascii=False
    ).replace("</", "<\\/")
    _html_out = _html_out.replace(
        "</body></html>",
        f'<script type="application/json" id="raws-data">{_raws_payload}</script></body></html>',
        1,
    )

    # Tier 3: build + embed the per-finding evidence-window payload. Limit to
    # CRITICAL/HIGH findings to keep the payload size reasonable (LOW/INFO
    # findings don't warrant a side-pane). Reuses any pre-computed windows
    # cached on the finding during the card-rendering pass.
    evidence_windows: Dict[str, Dict] = {}
    if findings:
        for f in findings:
            if getattr(f, "severity", "") not in ("CRITICAL", "HIGH"):
                continue
            ev = getattr(f, "_cached_evidence_window", None)
            if ev is None:
                try:
                    ev = f.evidence_window(window_seconds=120, max_lines=150)
                except Exception:
                    continue
            if ev and ev.get("lines"):
                evidence_windows[f.id] = ev
    _evidence_payload = _json_inline.dumps(
        evidence_windows, ensure_ascii=False
    ).replace("</", "<\\/")
    _html_out = _html_out.replace(
        "</body></html>",
        f'<script type="application/json" id="evidence-windows">'
        f'{_evidence_payload}</script></body></html>',
        1,
    )

    return (_html_out, _raw_samples_by_row)


# =============================================================================
#  Top-level entry point — full unified report (replaces generate_html_report)
# =============================================================================

def _collection_warnings_html(collector) -> str:
    """Files Sift could not read properly. Without this the reader of the
    report cannot tell that part of the evidence was missing or mangled."""
    errors = list(getattr(collector, "errors", None) or [])
    if not errors:
        return ""
    items = "".join(f"<li>{_html_mod.escape(str(e))}</li>" for e in errors[:50])
    more = f"<li>… and {len(errors) - 50} more</li>" if len(errors) > 50 else ""
    return ('<div class="section" id="collection-warnings"><h2>⚠ Collection warnings</h2>'
            f'<details class="finding-fixes"><summary>{len(errors)} file(s) could not be '
            f'read as expected</summary><ol>{items}{more}</ol></details></div>\n')


def generate_unified_report(
    stats,
    findings,
    root_causes,
    secondary_ids,
    collector,
    hours: int,
    report_path: str,
    sysinfo,
    detected_os: str = "unknown",
    trace_analyses=None,
    deep_results=None,
    enterprise_config=None,
    zia_policy=None,
    power_html: str = "",
) -> None:
    """
    Generate the unified HTML report: connectivity timeline + findings + trace
    sections — the single deliverable that replaces both the old analysis report
    and the standalone timeline report.

    Signature mirrors `reporters.generate_html_report` for drop-in replacement
    from the CLI. `detected_os`, `root_causes`, and `secondary_ids` are accepted
    for API compatibility; root_cause status is read off `findings` directly.
    """
    # 1. Build connectivity timeline
    tl = build_connectivity_timeline(collector)

    # 2. Build embedded sections from sibling reporter modules (best effort —
    #    missing modules or runtime errors must not block the core report)
    trace_html = ""
    if trace_analyses:
        try:
            from .reporters_trace import _build_trace_analysis_html
            trace_html = _build_trace_analysis_html(trace_analyses, deep_results) or ""
        except Exception as _trace_exc:
            # Keep the warning visible — silently-swallowed rendering errors
            # are what let the trace section disappear from reports invisibly.
            import traceback as _tb
            print(f"WARNING: trace analysis rendering failed: {_trace_exc}",
                  file=__import__("sys").stderr)
            _tb.print_exc(file=__import__("sys").stderr)
            trace_html = ""

    # 3. Render full HTML (now returns html + raw-samples dict for side-car)
    # Pull cause-effect pairs from the correlator (already loaded globally) so
    # render_html can build the investigations narrative.
    try:
        from .analysis import RootCauseCorrelator as _RCC
        _ce_pairs = list(_RCC.CAUSE_EFFECT_PAIRS)
    except Exception:
        _ce_pairs = []

    # Build the holistic Network State Snapshot section. It aggregates
    # PowerShell snapshots, EVTX-CSV exports, and ZScaler service-log
    # network events into a single view answering "what does this device's
    # networking look like at the time of capture?".
    net_state_html = ""
    if trace_analyses:
        try:
            from .network_state_summary import (
                collect_network_state, render_html as _render_net_state)
            _state = collect_network_state(trace_analyses)
            net_state_html = _render_net_state(_state) or ""
        except Exception as _ns_exc:
            import traceback as _tb, sys as _sys
            print(f"WARNING: network state summary failed: {_ns_exc}",
                  file=_sys.stderr)
            _tb.print_exc(file=_sys.stderr)

    # Build the Master event timeline — chronological merge of trace
    # events, finding-matched log lines, and connectivity state changes
    # so the user sees ONE narrative across all evidence sources.
    master_timeline_html = ""
    if trace_analyses or findings:
        try:
            from .master_timeline import render_master_timeline
            # Forward the collector's applied time window so trace events
            # (which arrive through a parallel pipeline that bypasses the
            # log-line filter) get clipped to the same range. None / None
            # means "no clip" — preserves the unfiltered behavior when no
            # window is in effect.
            _ws = getattr(collector, "applied_window_start", None)
            _we = getattr(collector, "applied_window_end", None)
            master_timeline_html = render_master_timeline(
                trace_analyses=trace_analyses or [],
                findings=findings or [],
                connectivity_timeline=tl,
                window_start=_ws,
                window_end=_we,
            ) or ""
        except Exception as _mt_exc:
            import traceback as _tb, sys as _sys
            print(f"WARNING: master timeline failed: {_mt_exc}",
                  file=_sys.stderr)
            _tb.print_exc(file=_sys.stderr)

    bypass_intel_html = ""
    try:
        from .reporters_bypass_intel import build_traffic_routing_html as _build_routing
        bypass_intel_html = _build_routing(collector, zia_policy=zia_policy) or ""
    except Exception as _bp_exc:
        import sys as _sys, traceback as _tb
        print(f"WARNING: bypass intel rendering failed: {_bp_exc}", file=_sys.stderr)
        _tb.print_exc(file=_sys.stderr)

    html, raw_samples = render_html(
        tl,
        sysinfo=sysinfo,
        findings=findings,
        trace_html=trace_html,
        stats=stats,
        detected_os=detected_os or "",
        root_cause_ids={getattr(r, "id", r) for r in (root_causes or [])},
        secondary_ids=set(secondary_ids or set()),
        cause_effect_pairs=_ce_pairs,
        net_state_html=net_state_html,
        master_timeline_html=master_timeline_html,
        bypass_intel_html=bypass_intel_html,
        power_html=_collection_warnings_html(collector) + power_html,
    )

    # 3.5 Offload heavy embedded blocks to sidecar .js files so the main
    # report stays small and loads instantly. The browser keeps the heavy
    # bytes on disk and only fetches them when the user explicitly clicks
    # "Load …" — works on file:// because <script> injection isn't subject
    # to fetch CORS rules. See _offload_to_sidecars below.
    html = _offload_to_sidecars(html, report_path)

    # 4. Write main HTML report.
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write(html)


# ──────────────────────────────────────────────────────────────────────────────
#  Sidecar offload — keeps the main report small on bundles with high-hit
#  detections (e.g. NET-018 with 225K hits → 40 MB inline event table).
# ──────────────────────────────────────────────────────────────────────────────

# Anything below this size stays inline. Above it, the block moves to a
# sibling .js file and the inline copy becomes a Load button. Threshold
# chosen so small reports don't fragment into many tiny files.
_SIDECAR_MIN_BYTES = 256 * 1024  # 256 KB


def _offload_to_sidecars(html: str, report_path: str) -> str:
    """Extract heavy inline blocks into ``<report>_<name>.js`` sidecar files.

    Two blocks are eligible:
      1. The unified forensic-event tbody — biggest single offender on
         high-hit bundles.
      2. The ``<script id="raws-data">`` JSON payload — already structured
         JSON, easy to wrap in a script-tag assignment.

    Each replacement leaves a placeholder + a Load button. Clicking the
    button injects ``<script src="report_<name>.js">``; the script
    populates the placeholder element. No fetch(), so file:// works in
    every browser.
    """
    import re
    import json as _json

    base = re.sub(r"\.html?$", "", os.path.basename(report_path), flags=re.I)
    out_dir = os.path.dirname(report_path) or "."

    def _emit_sidecar(suffix: str, js_body: str) -> str:
        fname = f"{base}_{suffix}.js"
        with open(os.path.join(out_dir, fname), "w", encoding="utf-8") as fh:
            fh.write(js_body)
        return fname

    def _btn(target_id: str, label: str, fname: str, size_mb: float) -> str:
        # Use a data-attribute + a single delegated event listener (added
        # once at the end of _offload_to_sidecars) instead of inline
        # onclick. Inline-onclick was broken by quote-collision: the
        # filename JSON contained " which terminated the onclick attribute
        # and silently truncated the handler.
        from html import escape as _h
        return (
            f'<div class="sift-sidecar-loader" id="loader-{target_id}" '
            f'data-sidecar-src="{_h(fname, quote=True)}">'
            f'<button class="sift-sidecar-btn">'
            f'📂 Load {_h(label)} ({size_mb:.1f} MB)</button>'
            f'<div class="sift-sidecar-hint">Heavy section moved to '
            f'<code>{_h(fname)}</code> so the report opens instantly. '
            f'Click to render in-place; the file must remain alongside '
            f'the report.</div>'
            f'</div>'
        )

    # ── Block 1: forensic event tbody ────────────────────────────────────
    # Pattern: <tbody id="evt-tbl">…</tbody>
    m = re.search(
        r'(<tbody[^>]*\bid="evt-tbl"[^>]*>)(.*?)(</tbody>)',
        html, re.S,
    )
    if m and len(m.group(2)) >= _SIDECAR_MIN_BYTES:
        body = m.group(2)
        # Wrap rows in a JS string assignment. JSON.stringify handles
        # escaping of </script>, quotes, newlines, unicode safely.
        js = (
            "(function(){\n"
            "  var t = document.getElementById('evt-tbl');\n"
            f"  if (t) t.innerHTML = {_json.dumps(body)};\n"
            "  if (typeof applyEventFilters === 'function') applyEventFilters();\n"
            "})();\n"
        )
        fname = _emit_sidecar("events", js)
        size_mb = len(body) / 1e6
        # Count rows for the user-facing label.
        n_rows = body.count("<tr")
        placeholder = _btn(
            "evt-tbl",
            f"forensic event table ({n_rows:,} rows)",
            fname,
            size_mb,
        )
        html = html[:m.start(2)] + placeholder + html[m.end(2):]

    # ── Block 2: per-trace forensic event tables (te-table) ─────────────
    # The trace-analysis section emits one ``<table class="te-table">`` per
    # imported trace file. With several .evtx files at 3000 rows each
    # (after the per-trace cap) this is the dominant contributor to bundle
    # report size — observed at ~80 MB on real bundles. Offload each
    # individually with a numbered suffix.
    te_idx = 0
    def _offload_te_table(match):
        nonlocal te_idx
        opening_table = match.group(1)        # <table class="te-table">
        thead = match.group(2)
        tbody_open = match.group(3)           # <tbody>
        tbody_inner = match.group(4)
        tbody_close = match.group(5)          # </tbody>
        closing_table = match.group(6)        # </table>
        if len(tbody_inner) < _SIDECAR_MIN_BYTES:
            return match.group(0)             # leave small tables inline
        te_idx += 1
        target_id = f"te-tbl-{te_idx}"
        # Inject the synthetic id onto the existing <tbody> tag so the
        # sidecar JS can find it. Preserve any attributes already there.
        tbody_open_with_id = re.sub(
            r"<tbody\b", f'<tbody id="{target_id}"', tbody_open, count=1)
        js = (
            "(function(){\n"
            f"  var t = document.getElementById({_json.dumps(target_id)});\n"
            f"  if (t) t.innerHTML = {_json.dumps(tbody_inner)};\n"
            "})();\n"
        )
        fname = _emit_sidecar(f"te_{te_idx}", js)
        size_mb = len(tbody_inner) / 1e6
        n_rows = tbody_inner.count("<tr")
        return (
            opening_table + thead + tbody_open_with_id + tbody_close
            + closing_table
            + _btn(target_id,
                   f"forensic event table #{te_idx} ({n_rows:,} rows)",
                   fname, size_mb)
        )

    # Pattern groups: (1) <table class="te-table">  (2) <thead>...</thead>
    # (3) <tbody>  (4) tbody contents  (5) </tbody>  (6) </table>
    html = re.sub(
        r'(<table class="te-table">)\s*'
        r'(<thead>.*?</thead>)\s*'
        r'(<tbody>)(.*?)(</tbody>)\s*'
        r'(</table>)',
        _offload_te_table,
        html,
        flags=re.S,
    )

    # ── Block 3: raws-data JSON payload ──────────────────────────────────
    m = re.search(
        r'(<script[^>]*\bid="raws-data"[^>]*>)(.*?)(</script>)',
        html, re.S,
    )
    if m and len(m.group(2)) >= _SIDECAR_MIN_BYTES:
        payload = m.group(2)
        js = (
            "(function(){\n"
            "  var s = document.getElementById('raws-data');\n"
            "  if (!s) {\n"
            "    s = document.createElement('script');\n"
            "    s.type = 'application/json';\n"
            "    s.id = 'raws-data';\n"
            "    document.body.appendChild(s);\n"
            "  }\n"
            f"  s.textContent = {_json.dumps(payload)};\n"
            "  if (typeof _rawCache !== 'undefined') _rawCache = null;\n"
            "})();\n"
        )
        fname = _emit_sidecar("raws", js)
        size_mb = len(payload) / 1e6
        # Replace the entire <script>…</script> block with the loader UI
        # plus an empty <script id="raws-data"> the loader will populate.
        placeholder = (
            _btn("raws-data", "raw log samples", fname, size_mb)
            + '<script type="application/json" id="raws-data">{}</script>'
        )
        html = html[:m.start()] + placeholder + html[m.end():]

    # CSS + JS for the loader UI — appended once, idempotent. The JS uses
    # addEventListener (not inline onclick) so we can keep the filename in
    # a data- attribute without quote-escaping gymnastics. onerror surfaces
    # missing-sidecar problems instead of letting clicks fail silently.
    if "sift-sidecar-btn" in html and "sift-sidecar-css-injected" not in html:
        css = (
            '<style id="sift-sidecar-css-injected">'
            '.sift-sidecar-loader{margin:24px 0;padding:18px;'
            'border:1px dashed #cbd5e1;border-radius:8px;background:#f8fafc;'
            'text-align:center}'
            '.sift-sidecar-btn{font-size:0.95rem;padding:10px 22px;'
            'background:#2563eb;color:#fff;border:none;border-radius:6px;'
            'cursor:pointer;font-weight:600}'
            '.sift-sidecar-btn:hover{background:#1d4ed8}'
            '.sift-sidecar-btn:disabled{background:#94a3b8;cursor:wait}'
            '.sift-sidecar-btn.error{background:#dc2626;cursor:not-allowed}'
            '.sift-sidecar-hint{margin-top:8px;font-size:0.78rem;'
            'color:#64748b}'
            '.sift-sidecar-hint code{background:#e2e8f0;padding:1px 6px;'
            'border-radius:3px;font-family:monospace}'
            '</style>'
        )
        js = (
            '<script id="sift-sidecar-js-injected">'
            '(function(){'
            'function bind(loader){'
            'var btn=loader.querySelector(".sift-sidecar-btn");'
            'var src=loader.getAttribute("data-sidecar-src");'
            'if(!btn||!src||btn.dataset.bound)return;'
            'btn.dataset.bound="1";'
            'btn.addEventListener("click",function(){'
            'btn.disabled=true;'
            'btn.textContent="Loading "+src+" …";'
            'var s=document.createElement("script");'
            's.src=src;'
            's.onload=function(){loader.style.display="none";};'
            's.onerror=function(){'
            'btn.classList.add("error");'
            'btn.disabled=false;'
            'btn.textContent="⚠ Could not load "+src+" — file must be in the same folder as this report";'
            '};'
            'document.body.appendChild(s);'
            '});'
            '}'
            'function bindAll(){'
            'document.querySelectorAll(".sift-sidecar-loader").forEach(bind);'
            '}'
            'if(document.readyState==="loading"){'
            'document.addEventListener("DOMContentLoaded",bindAll);'
            '}else{bindAll();}'
            '})();'
            '</script>'
        )
        html = html.replace("</head>", css + "</head>", 1)
        # JS goes just before </body> so loader divs already exist when
        # the binder runs (and DOMContentLoaded handles the edge case).
        if "</body>" in html:
            html = html.replace("</body>", js + "</body>", 1)
        else:
            html += js
    return html
