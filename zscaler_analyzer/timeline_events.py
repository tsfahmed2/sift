"""
Event extraction for the Connectivity Timeline (product-agnostic).

Pattern-driven extraction of an arbitrary set of event categories from raw
log lines. Categories, display metadata, prefilter keywords, and default
importance all live in product.yaml under `timeline_event_categories:` — the
engine itself knows no specific product.

Each category is a row in `timeline_event_categories` with:
    key                — string identifier (matches timeline_events:<KEY>)
    label              — display name
    color              — hex color for chart lanes
    icon               — emoji/glyph
    priority           — render order (ascending)
    prefilter_keywords — cheap lowercase substring keywords (any-match = candidate)
    default_importance — {error|warn|ok|neutral: LOW|MEDIUM|HIGH|CRITICAL}

Patterns per category live in product.yaml under `timeline_events:<KEY>:` as
a list of {pattern, description, default_outcome, importance?} dicts, using
named-capture regexes so the event "subject" (domain, URL, app name) and
"outcome" token can be pulled out for display and dedup.

Dedup strategy:
    Events are grouped by (category, subject, outcome). Within each group,
    consecutive occurrences within DEDUP_WINDOW_SEC are collapsed into a
    single TimelineEvent with count and time range. Isolated events
    (>DEDUP_WINDOW_SEC from neighbors) render as singletons.

Backward-compat: if a product.yaml has no `timeline_event_categories:` block,
the engine falls back to a built-in Zscaler-flavored default set so older
configs keep working.
"""

from __future__ import annotations

import re
import datetime
from typing import Any, Dict, List, Optional, Tuple


# =============================================================================
#  Category metadata — loaded from product.yaml with fallback defaults
# =============================================================================

# Hardcoded fallback used when product.yaml doesn't declare
# `timeline_event_categories:`. Edit product.yaml to change categories —
# don't edit this. Kept here so a bare engine with a stripped product.yaml
# still produces a meaningful report for legacy deployments.
_FALLBACK_CATEGORIES: List[Dict] = [
    {"key": "DNS", "label": "DNS", "color": "#0ea5e9", "icon": "🔍", "priority": 10,
     "prefilter_keywords": ["dns", "resolvedns", "domain:", "nxdomain", "servfail", "resolver"],
     "default_importance": {"error": "HIGH", "ok": "LOW", "neutral": "LOW"}},
    {"key": "URL", "label": "URL / App access", "color": "#10b981", "icon": "🌐", "priority": 20,
     "prefilter_keywords": ["http://", "https://", "url=", "host=", "url:"],
     "default_importance": {"error": "HIGH", "ok": "MEDIUM", "warn": "MEDIUM", "neutral": "LOW"}},
    {"key": "ZIA", "label": "ZIA policy", "color": "#2563eb", "icon": "🛡", "priority": 30,
     "prefilter_keywords": ["zia", "zscaler", "tunnel api", "getTunnelRequestTypeJson", "t2decision"],
     "default_importance": {"error": "CRITICAL", "warn": "HIGH", "ok": "MEDIUM", "neutral": "MEDIUM"}},
    {"key": "ZPA_APP", "label": "ZPA app broker", "color": "#8b5cf6", "icon": "🧩", "priority": 40,
     "prefilter_keywords": ["zpa", "zpn_app_client", "send app request", "zpn:", "broker"],
     "default_importance": {"error": "HIGH", "ok": "MEDIUM", "neutral": "LOW"}},
    {"key": "FIREWALL", "label": "Firewall / Flow", "color": "#b91c1c", "icon": "🧱", "priority": 50,
     "prefilter_keywords": ["firewall", "cfw", "connection failed", "connection refused",
                            "connection reset", "connection dropped", "connection blocked",
                            "client read failed", "server read failed", "client write failed",
                            "server write failed", "blocked", "denied", "drop", "reject",
                            "iptables", "wfp"],
     "default_importance": {"error": "CRITICAL", "warn": "HIGH", "ok": "LOW", "neutral": "LOW"}},
    {"key": "TRACE", "label": "Packet trace", "color": "#475569", "icon": "📦", "priority": 60,
     "prefilter_keywords": ["->", "tcp ", "udp ", "syn", "rst", "sni=", "icmp"],
     "default_importance": {"error": "HIGH", "warn": "MEDIUM", "ok": "LOW", "neutral": "LOW"}},
    {"key": "VPN", "label": "VPN client", "color": "#ec4899", "icon": "🔐", "priority": 70,
     "prefilter_keywords": ["vpn", "anyconnect", "secureclient", "globalprotect", "openvpn"],
     "default_importance": {"error": "CRITICAL", "ok": "MEDIUM", "neutral": "LOW"}},
    {"key": "AUTH", "label": "Auth / SSO", "color": "#f59e0b", "icon": "🔑", "priority": 80,
     "prefilter_keywords": ["auth", "saml", "token", "reauth", "re-auth", "oauth", "credential",
                            "login", "oidc", "kerberos", "cert", "signin", "signed in", "digest",
                            "zphm:", "407 ", "401 ", "403 "],
     "default_importance": {"error": "HIGH", "ok": "MEDIUM", "neutral": "MEDIUM"}},
    {"key": "NET_TRANSITION", "label": "Network transition", "color": "#64748b", "icon": "📡",
     "priority": 90,
     "prefilter_keywords": ["network", "wifi", "wi-fi", "wlan", "ethernet", "adapter",
                            "connected:", "ncsi", "trusted", "ipchange"],
     "default_importance": {"error": "HIGH", "warn": "HIGH", "ok": "MEDIUM", "neutral": "LOW"}},
    {"key": "FORWARDING", "label": "Forwarding / PAC", "color": "#14b8a6", "icon": "↪",
     "priority": 100,
     "prefilter_keywords": ["forward", "pac", "proxy", "sme", "zpn", "route", "gateway"],
     "default_importance": {"error": "HIGH", "warn": "MEDIUM", "ok": "LOW", "neutral": "LOW"}},
    {"key": "TLS", "label": "TLS / Cert", "color": "#ef4444", "icon": "🔒", "priority": 110,
     "prefilter_keywords": ["tls", "ssl", "certificate", "cert ", "handshake", "cipher",
                            "x509", "ca bundle"],
     "default_importance": {"error": "CRITICAL", "ok": "LOW", "neutral": "LOW"}},
]


def _load_category_metadata() -> List[Dict]:
    """Return category metadata list from product.yaml; fall back to built-in."""
    try:
        from .product_config import timeline_event_categories as _cfg_cats
        cats = _cfg_cats()
    except Exception:
        cats = []
    return cats if cats else _FALLBACK_CATEGORIES


_IMPORTANCE_NAME_TO_INT = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _build_category_tables() -> Tuple[Tuple[str, ...], Dict[str, str], Dict[str, str],
                                       Dict[str, str], Dict[str, Tuple[str, ...]],
                                       Dict[Tuple[str, str], int]]:
    """Compute (ALL_CATEGORIES, labels, colors, icons, prefilters, importance)."""
    cats = _load_category_metadata()
    # Sort by priority ascending, then by original index for stability
    indexed = list(enumerate(cats))
    indexed.sort(key=lambda t: (t[1].get("priority", 999), t[0]))

    keys: List[str] = []
    labels: Dict[str, str] = {}
    colors: Dict[str, str] = {}
    icons: Dict[str, str] = {}
    prefilters: Dict[str, Tuple[str, ...]] = {}
    importance: Dict[Tuple[str, str], int] = {}

    for _, c in indexed:
        k = c.get("key")
        if not k:
            continue
        keys.append(k)
        labels[k] = c.get("label") or k
        colors[k] = c.get("color") or "#64748b"
        icons[k] = c.get("icon") or "•"
        raw_pfs = c.get("prefilter_keywords") or []
        if isinstance(raw_pfs, str):
            raw_pfs = [raw_pfs]
        prefilters[k] = tuple(str(kw).lower() for kw in raw_pfs if kw)
        di = c.get("default_importance") or {}
        if isinstance(di, dict):
            for outcome_cls, label in di.items():
                imp = _IMPORTANCE_NAME_TO_INT.get(str(label).upper().strip())
                if imp is not None:
                    importance[(k, str(outcome_cls).lower().strip())] = imp

    return tuple(keys), labels, colors, icons, prefilters, importance


(ALL_CATEGORIES, CATEGORY_LABEL, CATEGORY_COLOR, CATEGORY_ICON,
 _PREFILTER_KEYWORDS, _DEFAULT_IMPORTANCE) = _build_category_tables()

# Legacy CAT_* string aliases — point at the canonical string keys. These are
# preserved so existing imports (`from .timeline_events import CAT_DNS`) keep
# working. If a downstream product renames a key in product.yaml, the alias
# still holds the old value; code that uses `CAT_DNS` would then refer to a
# category that no longer exists (by design — the symbol can't auto-rename).
# New code should iterate `ALL_CATEGORIES` instead.
CAT_DNS            = "DNS"
CAT_URL            = "URL"
CAT_ZPA_APP        = "ZPA_APP"
CAT_ZIA            = "ZIA"
CAT_FIREWALL       = "FIREWALL"
CAT_TRACE          = "TRACE"
CAT_VPN            = "VPN"
CAT_AUTH           = "AUTH"
CAT_NET_TRANSITION = "NET_TRANSITION"
CAT_FORWARDING     = "FORWARDING"
CAT_TLS            = "TLS"


# =============================================================================
#  Outcome severity (used to color-code individual events)
# =============================================================================

OUTCOME_OK      = "ok"       # successful — green tint
OUTCOME_WARN    = "warn"     # suspicious — amber tint
OUTCOME_ERROR   = "error"    # failed — red tint
OUTCOME_NEUTRAL = "neutral"  # informational — default color

_DEFAULT_OUTCOME_MAP = {
    # DNS outcomes
    "NOERROR":         OUTCOME_OK,
    "RESOLVED":        OUTCOME_OK,
    "NXDOMAIN":        OUTCOME_ERROR,
    "SERVFAIL":        OUTCOME_ERROR,
    "TIMEOUT":         OUTCOME_ERROR,
    "REFUSED":         OUTCOME_ERROR,
    # URL / access outcomes
    "ALLOWED":         OUTCOME_OK,
    "ALLOW":           OUTCOME_OK,
    "BLOCKED":         OUTCOME_ERROR,
    "BLOCK":           OUTCOME_ERROR,
    "DENIED":          OUTCOME_ERROR,
    "DENY":            OUTCOME_ERROR,
    "BYPASS":          OUTCOME_WARN,
    "BYPASSED":        OUTCOME_WARN,
    # ZPA app outcomes
    "REQUESTED":       OUTCOME_NEUTRAL,
    "RETURNED":        OUTCOME_OK,
    "UNREACHABLE":     OUTCOME_ERROR,
    "NOT_FOUND":       OUTCOME_ERROR,
    "NOT_AUTHORIZED":  OUTCOME_ERROR,
    # VPN outcomes
    "AUTHENTICATED":   OUTCOME_OK,
    "ASSIGNED":        OUTCOME_OK,
    "FAILED":          OUTCOME_ERROR,
    "REJECTED":        OUTCOME_ERROR,
    # Auth outcomes
    "SUCCESS":         OUTCOME_OK,
    "401":             OUTCOME_ERROR,
    "403":             OUTCOME_ERROR,
    "REDIRECT":        OUTCOME_NEUTRAL,
    # Net transition
    "CONNECTED":       OUTCOME_OK,
    "DISCONNECTED":    OUTCOME_ERROR,
    "CAPTIVE":         OUTCOME_WARN,
    "DHCP_LEASE":      OUTCOME_OK,
    # TLS
    "HANDSHAKE_FAIL":  OUTCOME_ERROR,
    "CERT_EXPIRED":    OUTCOME_ERROR,
    "CERT_INVALID":    OUTCOME_ERROR,
    "HANDSHAKE_OK":    OUTCOME_OK,
    # Firewall / flow outcomes
    "DROP":            OUTCOME_ERROR,
    "DROPPED":         OUTCOME_ERROR,
    "PERMIT":          OUTCOME_OK,
    "ACCEPT":          OUTCOME_OK,
    "ACCEPTED":        OUTCOME_OK,
    # ZIA / URL filter outcomes
    "QUARANTINE":      OUTCOME_ERROR,
    "SANDBOX":         OUTCOME_WARN,
    "MALWARE":         OUTCOME_ERROR,
    "THREAT":          OUTCOME_ERROR,
    "PHISHING":        OUTCOME_ERROR,
    "EXPLOIT":         OUTCOME_ERROR,
    "VIRUS":           OUTCOME_ERROR,
    "VIOLATION":       OUTCOME_ERROR,
    # TCP / packet trace outcomes
    "RST":             OUTCOME_WARN,
    "SYN":             OUTCOME_NEUTRAL,
    "FIN":             OUTCOME_NEUTRAL,
    "WARN":            OUTCOME_WARN,
}


def _classify_outcome(outcome: str) -> str:
    """Classify raw outcome token to ok/warn/error/neutral."""
    if not outcome:
        return OUTCOME_NEUTRAL
    up = outcome.upper().strip()
    if up in _DEFAULT_OUTCOME_MAP:
        return _DEFAULT_OUTCOME_MAP[up]
    # Heuristics for unknown outcomes
    if any(k in up for k in ("FAIL", "ERROR", "BLOCK", "DENY", "REJECT", "UNAVAIL",
                              "UNREACHABLE", "REFUSED", "DROPPED", "DROP",
                              "NOT FOUND", "NOT_FOUND", "EXPIRED", "INVALID")):
        return OUTCOME_ERROR
    if any(k in up for k in ("CAPTIVE", "BYPASS", "WARN", "RETRY", "TIMEOUT")):
        return OUTCOME_WARN
    if any(k in up for k in ("OK", "SUCCESS", "CONNECT", "RESOLV", "ESTABLISH",
                              "ASSIGNED", "ALLOW", "PERMIT", "ACCEPT")):
        return OUTCOME_OK
    return OUTCOME_NEUTRAL


# =============================================================================
#  Importance tiers — signal vs noise ranking for each event
#
#  Independent of outcome (outcome = what happened; importance = how much to
#  care if it fires). Lets the UI filter to "only the stuff that matters".
#
#     4 = CRITICAL — definitive failure/block, needs investigation
#     3 = HIGH     — significant event shaping behavior
#     2 = MEDIUM   — useful context
#     1 = LOW      — informational chatter
# =============================================================================

IMPORTANCE_CRITICAL = 4
IMPORTANCE_HIGH     = 3
IMPORTANCE_MEDIUM   = 2
IMPORTANCE_LOW      = 1

IMPORTANCE_LABEL = {
    IMPORTANCE_CRITICAL: "CRITICAL",
    IMPORTANCE_HIGH:     "HIGH",
    IMPORTANCE_MEDIUM:   "MEDIUM",
    IMPORTANCE_LOW:      "LOW",
}

# Default importance by (category, outcome_class) now comes from product.yaml.
# `_DEFAULT_IMPORTANCE` is populated at module import by _build_category_tables()
# above. An explicit `importance` field on a pattern still overrides this.


def _classify_importance(category: str, outcome_class: str,
                         explicit: Optional[int] = None) -> int:
    """Return importance tier for an event; `explicit` overrides heuristics."""
    if explicit is not None and 1 <= explicit <= 4:
        return explicit
    return _DEFAULT_IMPORTANCE.get((category, outcome_class), IMPORTANCE_MEDIUM)


# =============================================================================
#  Default event patterns
#
#  Each pattern:
#    - pattern:  regex, case-insensitive, must have named group 'subject',
#                optional 'outcome' named group
#    - description: short template for rendering (may reference {subject}/{outcome})
#
#  Order matters within a category — first match wins per line.
# =============================================================================

_DEFAULT_EVENT_PATTERNS: Dict[str, List[Dict[str, str]]] = {
    # Patterns live in product.yaml under the `timeline_events:` key.
    # Engine-level defaults intentionally contain no product-specific
    # patterns — if product.yaml has no `timeline_events:` block, no
    # path events are extracted. Populated with empty lists for every
    # declared category so `_load_event_config` can fall through safely.
    k: [] for k in ALL_CATEGORIES
}


# =============================================================================
#  Timestamp extraction (mirrors timeline_report.py)
# =============================================================================

_TS_PATTERNS = [
    (re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\.\d+\([+-]\d{4}\)"), "%Y-%m-%d %H:%M:%S"),
    (re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\.\d+ [+-]\d{4}"),    "%Y-%m-%d %H:%M:%S"),
    (re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"),                 "%Y-%m-%d %H:%M:%S"),
    (re.compile(r"(\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}:\d{2} [AP]M)"),        "%m/%d/%Y %I:%M:%S %p"),
    (re.compile(r"([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})"),              None),
]


def _extract_ts(line: str) -> Optional[datetime.datetime]:
    """Local timestamp parser. Same future-cutoff guard as
    timeline._extract_timestamp."""
    future_cutoff = datetime.datetime.now() + datetime.timedelta(hours=1)
    for pat, fmt in _TS_PATTERNS:
        m = pat.search(line)
        if m:
            try:
                if fmt:
                    ts = datetime.datetime.strptime(m.group(1), fmt)
                else:
                    ts = datetime.datetime.strptime(
                        f"{datetime.datetime.now().year} {m.group(1)}", "%Y %b %d %H:%M:%S",
                    )
            except ValueError:
                continue
            if ts > future_cutoff:
                continue
            return ts
    return None


# =============================================================================
#  Data model
# =============================================================================

class TimelineEvent:
    """A single or deduplicated event on the timeline."""
    __slots__ = ("category", "timestamp", "last_timestamp", "subject",
                 "outcome", "outcome_class", "description", "count",
                 "raw_line", "raw_lines", "raw_lines_truncated", "importance")

    # Hard upper bound on how many raw log lines we retain per event group.
    # Prevents a single noisy pattern from ballooning the HTML when matched
    # lines number in the millions. Override from product.yaml /
    # timeline.yaml via `timeline_raw_lines_per_event_cap`.
    _RAW_LINES_HARD_CAP = 2000

    def __init__(self, category, timestamp, subject, outcome, description,
                 raw_line, importance=None):
        self.category         = category
        self.timestamp        = timestamp
        self.last_timestamp   = timestamp
        self.subject          = subject
        self.outcome          = outcome or ""
        self.outcome_class    = _classify_outcome(outcome or "")
        self.description      = description
        self.count            = 1
        self.raw_line         = raw_line
        # FULL list of raw log lines that collapsed into this event. Previously
        # capped at 5; now bounded by _RAW_LINES_HARD_CAP so the user can see
        # every associated log on expand. Truncation beyond the cap sets
        # `raw_lines_truncated` so the UI can show a clear indicator.
        self.raw_lines: List[str] = [raw_line] if raw_line else []
        self.raw_lines_truncated: bool = False
        self.importance       = _classify_importance(
            category, self.outcome_class, explicit=importance,
        )

    # Backward-compat alias — existing callers read `raw_lines_sample`.
    @property
    def raw_lines_sample(self) -> List[str]:
        return self.raw_lines

    @raw_lines_sample.setter
    def raw_lines_sample(self, value: List[str]) -> None:
        self.raw_lines = list(value or [])

    @property
    def importance_label(self) -> str:
        return IMPORTANCE_LABEL.get(self.importance, "MEDIUM")

    @property
    def span_sec(self) -> float:
        if self.last_timestamp and self.timestamp:
            return (self.last_timestamp - self.timestamp).total_seconds()
        return 0.0

    def merge(self, other: "TimelineEvent") -> None:
        """Merge another event into this one (for dedup).

        Retains every raw log line from both sides up to `_RAW_LINES_HARD_CAP`;
        once that ceiling is hit, sets `raw_lines_truncated=True` and stops
        appending so the in-memory footprint stays bounded even for patterns
        that match millions of lines.
        """
        self.count += other.count
        if other.last_timestamp and (not self.last_timestamp or other.last_timestamp > self.last_timestamp):
            self.last_timestamp = other.last_timestamp
        # Merge every raw line from `other` until we hit the hard cap
        for rl in getattr(other, "raw_lines", None) or []:
            if not rl:
                continue
            if len(self.raw_lines) < self._RAW_LINES_HARD_CAP:
                self.raw_lines.append(rl)
            else:
                self.raw_lines_truncated = True
                break
        if getattr(other, "raw_lines_truncated", False):
            self.raw_lines_truncated = True


# =============================================================================
#  Pattern compilation
# =============================================================================

# Prefilter keywords are now loaded per-category from product.yaml and stored in
# `_PREFILTER_KEYWORDS` (populated at module import by _build_category_tables()
# above). `CATEGORY_PREFILTERS` is exposed as an alias for external code that
# still wants a dict view.
CATEGORY_PREFILTERS = _PREFILTER_KEYWORDS


# =============================================================================
#  Compiled-pattern helper class
# =============================================================================

class _CompiledPattern:
    __slots__ = ("regex", "description", "default_outcome", "has_subject", "importance")

    def __init__(self, regex, description, default_outcome, has_subject, importance=None):
        self.regex           = regex
        self.description     = description
        self.default_outcome = default_outcome
        self.has_subject     = has_subject
        self.importance      = importance


def _compile_patterns(config_by_category: Dict[str, List[Dict[str, str]]]) -> Dict[str, List[_CompiledPattern]]:
    compiled: Dict[str, List[_CompiledPattern]] = {}
    for category, patterns in config_by_category.items():
        compiled_list: List[_CompiledPattern] = []
        for p in patterns:
            try:
                regex = re.compile(p["pattern"], re.IGNORECASE)
            except re.error:
                continue
            has_subject = "subject" in regex.groupindex
            # Explicit importance: accept int 1-4 or string label
            imp = p.get("importance")
            if isinstance(imp, str):
                imp_upper = imp.upper().strip()
                imp_map = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
                imp = imp_map.get(imp_upper)
            if not isinstance(imp, int) or not (1 <= imp <= 4):
                imp = None
            compiled_list.append(_CompiledPattern(
                regex=regex,
                description=p.get("description", ""),
                default_outcome=p.get("default_outcome", ""),
                has_subject=has_subject,
                importance=imp,
            ))
        compiled[category] = compiled_list
    return compiled


# =============================================================================
#  Config loading
# =============================================================================

def _load_event_config() -> Dict[str, List[Dict[str, str]]]:
    """Load event patterns from product.yaml, fall back to defaults."""
    try:
        from .product_config import get_product_config
        cfg = get_product_config().get("timeline_events", {})
    except Exception:
        cfg = {}

    result: Dict[str, List[Dict[str, str]]] = {}
    for cat in ALL_CATEGORIES:
        # Product config can override *or* extend (append to defaults)
        user_patterns = cfg.get(cat, [])
        default_patterns = _DEFAULT_EVENT_PATTERNS.get(cat, [])
        if user_patterns and cfg.get("replace_defaults", False):
            result[cat] = user_patterns
        else:
            # Prepend user patterns so they take priority
            result[cat] = list(user_patterns) + list(default_patterns)
    return result


# =============================================================================
#  Extraction + dedup
# =============================================================================

DEDUP_WINDOW_SEC = 60    # merge repeats within this window


def _extract_event_from_line(
    line: str,
    ts: Optional[datetime.datetime],
    compiled: Dict[str, List[_CompiledPattern]],
) -> Optional[TimelineEvent]:
    """Try to match a line against all category patterns. First match wins.
    A cheap lowercase-substring prefilter rejects irrelevant lines per category
    before the expensive regex search — cuts regex calls by ~100x on noisy
    debug logs."""
    line_lower = line.lower()
    for category in ALL_CATEGORIES:
        # Prefilter: skip the category entirely if no keyword is in the line
        kws = _PREFILTER_KEYWORDS.get(category)
        if kws and not any(kw in line_lower for kw in kws):
            continue
        for pat in compiled.get(category, []):
            m = pat.regex.search(line)
            if not m:
                continue
            groups = m.groupdict()
            subject = (groups.get("subject") or "").strip()
            outcome = (groups.get("outcome") or pat.default_outcome or "").strip()

            # Truncate subject if absurdly long
            if len(subject) > 120:
                subject = subject[:117] + "..."

            # Format description — fill {subject} / {outcome} placeholders
            try:
                description = pat.description.format(
                    subject=subject or "—",
                    outcome=outcome or "—",
                )
            except (KeyError, IndexError):
                description = pat.description

            return TimelineEvent(
                category=category,
                timestamp=ts,
                subject=subject,
                outcome=outcome,
                description=description,
                raw_line=line,
                importance=pat.importance,
            )
    return None


def extract_events(collector) -> List[TimelineEvent]:
    """
    Scan all lines via collector, extract events, dedupe within windows.
    """
    if collector is None:
        return []

    compiled = _compile_patterns(_load_event_config())
    all_lines = collector.lines + collector.unified_lines

    raw_events: List[TimelineEvent] = []
    for _src, line in all_lines:
        ts = _extract_ts(line)
        if ts is None:
            continue  # untimed events useless for a timeline
        ev = _extract_event_from_line(line, ts, compiled)
        if ev is not None:
            raw_events.append(ev)

    # Sort chronologically
    raw_events.sort(key=lambda e: e.timestamp)

    # Dedup: group by (category, subject, outcome), merge within window
    deduped: List[TimelineEvent] = []
    # Key → most recent merged event
    open_bucket: Dict[Tuple[str, str, str], TimelineEvent] = {}

    for ev in raw_events:
        key = (ev.category, ev.subject, ev.outcome)
        existing = open_bucket.get(key)
        if existing is not None:
            gap = (ev.timestamp - existing.last_timestamp).total_seconds()
            if gap <= DEDUP_WINDOW_SEC:
                existing.merge(ev)
                continue
            # Gap too big — flush old bucket, start fresh
        deduped.append(ev)
        open_bucket[key] = ev

    return deduped
