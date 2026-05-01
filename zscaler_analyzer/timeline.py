"""
Timestamp extraction and timeline analysis (product-agnostic).

Provides _extract_timestamp() for parsing log line timestamps and the
IssueTimeline class for temporal analysis (first_seen, last_seen, hourly
distribution, burst detection, source file grouping).
"""

import os
import re
import datetime
from typing import Dict, List, Optional, Tuple

from .utils import _escape


# Pre-compiled timestamp patterns ordered by specificity (most precise first)
_TS_PATTERNS: List[Tuple[re.Pattern, str]] = [
    # Zscaler ZSATunnel format: 2026-03-30 14:14:04.342103(-0500)
    (re.compile(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\.\d+\([+-]\d{4}\)'), "%Y-%m-%d %H:%M:%S"),
    # ISO 8601 with T and Z/offset: 2026-03-30T14:14:04.342Z or 2026-03-30T14:14:04+00:00
    (re.compile(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})'), "%Y-%m-%dT%H:%M:%S"),
    # ISO-ish with space separator: 2026-03-30 14:14:04.342 or 2026-03-30 14:14:04
    (re.compile(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'), "%Y-%m-%d %H:%M:%S"),
    # Slash-separated date: 2026/03/30 14:14:04
    (re.compile(r'(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})'), "%Y/%m/%d %H:%M:%S"),
    # Windows Event CSV: 3/26/2026 10:40:02 AM
    (re.compile(r'(\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}:\d{2} [AP]M)'), "%m/%d/%Y %I:%M:%S %p"),
    # Syslog: Mar 30 14:14:04
    (re.compile(r'([A-Z][a-z]{2} \d{1,2} \d{2}:\d{2}:\d{2})'), None),  # needs year injection
    # Date/Time from .diag/.snapshot: 2026-03-29 03:16:34.570 -0500
    (re.compile(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\.\d+ [+-]\d{4}'), "%Y-%m-%d %H:%M:%S"),
    # Unix epoch seconds (10-digit): 1743350400
    (re.compile(r'\b(1[5-9]\d{8}|[2-9]\d{9})\b'), "unix"),
]


def _extract_timestamp(line: str) -> Optional[datetime.datetime]:
    """Try to extract a timestamp from a log line. Returns datetime or None.

    Rejects parses more than 1 hour in the future (allows for clock skew).
    A 10-digit PID, a sequence number, or a corrupted '2126-...' string can
    superficially match one of the patterns; treating them as legitimate
    timestamps poisons window math and staleness calculation downstream.
    Better to drop the parse and let consumers see None."""
    future_cutoff = datetime.datetime.now() + datetime.timedelta(hours=1)
    for pattern, fmt in _TS_PATTERNS:
        m = pattern.search(line)
        if m:
            try:
                if fmt == "unix":
                    ts = datetime.datetime.utcfromtimestamp(int(m.group(1)))
                elif fmt:
                    ts = datetime.datetime.strptime(m.group(1), fmt)
                else:
                    # Syslog format — inject current year
                    ts = datetime.datetime.strptime(
                        f"{datetime.datetime.now().year} {m.group(1)}",
                        "%Y %b %d %H:%M:%S"
                    )
            except (ValueError, OSError, OverflowError):
                continue
            if ts > future_cutoff:
                continue  # try next pattern; if none, return None
            return ts
    return None


class IssueTimeline:
    """Timeline analysis for a single finding — captures when the issue occurred."""

    def __init__(self, matched_lines: List[Tuple[str, str]]) -> None:
        self.timestamps: List[datetime.datetime] = []
        self.first_seen: Optional[datetime.datetime] = None
        self.last_seen: Optional[datetime.datetime] = None
        self.duration_str: str = ""
        self.peak_hour: Optional[str] = None
        self.peak_hour_count: int = 0
        self.hourly_distribution: Dict[str, int] = {}
        self.burst_periods: List[Dict[str, str]] = []  # [{start, end, count}]
        self.source_files: Dict[str, int] = {}  # source_file → count

        self._analyze(matched_lines)

    def _analyze(self, matched_lines: List[Tuple[str, str]]) -> None:
        # Extract timestamps and source file counts
        for src, line in matched_lines:
            basename = os.path.basename(src) if src else "unknown"
            self.source_files[basename] = self.source_files.get(basename, 0) + 1
            ts = _extract_timestamp(line)
            if ts:
                self.timestamps.append(ts)

        if not self.timestamps:
            return

        self.timestamps.sort()
        self.first_seen = self.timestamps[0]
        self.last_seen = self.timestamps[-1]

        # Duration
        delta = self.last_seen - self.first_seen
        total_secs = int(delta.total_seconds())
        if total_secs < 60:
            self.duration_str = f"{total_secs}s"
        elif total_secs < 3600:
            self.duration_str = f"{total_secs // 60}m {total_secs % 60}s"
        elif total_secs < 86400:
            h = total_secs // 3600
            m = (total_secs % 3600) // 60
            self.duration_str = f"{h}h {m}m"
        else:
            d = total_secs // 86400
            h = (total_secs % 86400) // 3600
            self.duration_str = f"{d}d {h}h"

        # Hourly distribution
        for ts in self.timestamps:
            hour_key = ts.strftime("%Y-%m-%d %H:00")
            self.hourly_distribution[hour_key] = self.hourly_distribution.get(hour_key, 0) + 1

        if self.hourly_distribution:
            self.peak_hour = max(self.hourly_distribution, key=self.hourly_distribution.get)
            self.peak_hour_count = self.hourly_distribution[self.peak_hour]

        # Detect burst periods (>= 10 events within a 5-minute window)
        self._detect_bursts()

    def _detect_bursts(self, window_minutes: int = 5, min_events: int = 10) -> None:
        """Identify time periods with concentrated event bursts."""
        if len(self.timestamps) < min_events:
            return
        window = datetime.timedelta(minutes=window_minutes)
        i = 0
        while i < len(self.timestamps):
            # Find how many events fall within the window starting at timestamps[i]
            j = i
            while j < len(self.timestamps) and (self.timestamps[j] - self.timestamps[i]) <= window:
                j += 1
            count = j - i
            if count >= min_events:
                self.burst_periods.append({
                    "start": self.timestamps[i].strftime("%Y-%m-%d %H:%M:%S"),
                    "end": self.timestamps[j - 1].strftime("%Y-%m-%d %H:%M:%S"),
                    "count": str(count),
                })
                i = j  # skip past this burst
            else:
                i += 1
        # Keep only top 10 biggest bursts
        self.burst_periods.sort(key=lambda b: int(b["count"]), reverse=True)
        self.burst_periods = self.burst_periods[:10]

    def summary_text(self) -> str:
        """Return a multi-line plain-text summary of the timeline."""
        if not self.timestamps:
            return "  (No timestamps could be extracted from matched log lines)"
        parts: List[str] = []
        # Staleness status
        status = self.staleness_status
        if status and status != self.UNKNOWN and status != self.ACTIVE:
            parts.append(f"  ⚠ Temporal Status: {self.staleness_label.upper()} — {self.staleness_description}")
        parts.append(f"  First seen:  {self.first_seen.strftime('%Y-%m-%d %H:%M:%S')}")
        parts.append(f"  Last seen:   {self.last_seen.strftime('%Y-%m-%d %H:%M:%S')}")
        parts.append(f"  Duration:    {self.duration_str}  ({len(self.timestamps)} events with timestamps)")
        if self.peak_hour:
            parts.append(f"  Peak hour:   {self.peak_hour} ({self.peak_hour_count} events)")
        if self.burst_periods:
            parts.append(f"  Burst periods ({len(self.burst_periods)}):")
            for b in self.burst_periods[:5]:
                parts.append(f"    • {b['start']} — {b['end']}  ({b['count']} events)")
        if len(self.source_files) > 1:
            parts.append(f"  Affected log files ({len(self.source_files)}):")
            for fname, cnt in sorted(self.source_files.items(), key=lambda x: -x[1])[:8]:
                parts.append(f"    • {fname}: {cnt} hits")
        return "\n".join(parts)

    def summary_html(self) -> str:
        """Return an HTML fragment summarizing the timeline."""
        if not self.timestamps:
            return '<p class="timeline-empty"><em>No timestamps could be extracted from matched log lines</em></p>'
        parts: List[str] = []
        parts.append('<div class="timeline-detail">')

        # Staleness badge
        status = self.staleness_status
        if status == self.STALE:
            parts.append(
                '<div class="staleness-banner staleness-stale">'
                '<span class="staleness-icon">⏰</span> '
                '<strong>STALE</strong> — '
                f'{_escape(self.staleness_description)}'
                '</div>'
            )
        elif status == self.POSSIBLY_RESOLVED:
            parts.append(
                '<div class="staleness-banner staleness-possibly-resolved">'
                '<span class="staleness-icon">🔄</span> '
                '<strong>POSSIBLY RESOLVED</strong> — '
                f'{_escape(self.staleness_description)}'
                '</div>'
            )

        parts.append(f'<div class="timeline-row"><strong>First seen:</strong> {self.first_seen.strftime("%Y-%m-%d %H:%M:%S")}</div>')
        parts.append(f'<div class="timeline-row"><strong>Last seen:</strong> {self.last_seen.strftime("%Y-%m-%d %H:%M:%S")}</div>')
        parts.append(f'<div class="timeline-row"><strong>Duration:</strong> {self.duration_str} &nbsp;({len(self.timestamps)} events with timestamps)</div>')
        if self.peak_hour:
            parts.append(f'<div class="timeline-row"><strong>Peak hour:</strong> {_escape(self.peak_hour)} ({self.peak_hour_count} events)</div>')

        # Hourly histogram (ASCII-art style, rendered as a table)
        if len(self.hourly_distribution) > 1:
            max_val = max(self.hourly_distribution.values())
            parts.append('<details><summary>Hourly distribution</summary><table class="timeline-hist">')
            for hour in sorted(self.hourly_distribution.keys()):
                cnt = self.hourly_distribution[hour]
                bar_width = int((cnt / max_val) * 200) if max_val else 0
                parts.append(
                    f'<tr><td class="hist-hour">{_escape(hour)}</td>'
                    f'<td><div class="hist-bar" style="width:{bar_width}px"></div></td>'
                    f'<td class="hist-count">{cnt}</td></tr>'
                )
            parts.append('</table></details>')

        if self.burst_periods:
            parts.append(f'<details><summary>Burst periods ({len(self.burst_periods)})</summary><ul>')
            for b in self.burst_periods[:5]:
                parts.append(f'<li>{_escape(b["start"])} — {_escape(b["end"])} &nbsp;<strong>({b["count"]} events)</strong></li>')
            parts.append('</ul></details>')

        if len(self.source_files) > 1:
            parts.append(f'<details><summary>Affected log files ({len(self.source_files)})</summary><ul>')
            for fname, cnt in sorted(self.source_files.items(), key=lambda x: -x[1])[:10]:
                parts.append(f'<li><code>{_escape(fname)}</code>: {cnt} hits</li>')
            parts.append('</ul></details>')

        parts.append('</div>')
        return "\n".join(parts)

    # ── Staleness detection ──

    # Staleness status constants
    ACTIVE = "ACTIVE"
    POSSIBLY_RESOLVED = "POSSIBLY_RESOLVED"
    STALE = "STALE"
    UNKNOWN = "UNKNOWN"

    # Human-readable labels and descriptions
    _STALENESS_LABELS = {
        "ACTIVE":            "Active",
        "POSSIBLY_RESOLVED": "Possibly Resolved",
        "STALE":             "Stale",
        "UNKNOWN":           "Unknown",
    }
    _STALENESS_DESCRIPTIONS = {
        "ACTIVE": "This issue is still occurring in the most recent logs.",
        "POSSIBLY_RESOLVED": (
            "This issue was last seen well before the end of the log window. "
            "It may have been resolved or is intermittent."
        ),
        "STALE": (
            "This issue only appears in the oldest portion of the log bundle "
            "and is absent from recent logs. Likely resolved."
        ),
        "UNKNOWN": "Could not determine temporal status (no extractable timestamps).",
    }

    def compute_staleness(
        self,
        log_window_end: datetime.datetime,
        log_window_start: Optional[datetime.datetime] = None,
    ) -> str:
        """Determine whether this finding is still active or stale.

        Args:
            log_window_end: The latest timestamp across ALL log lines in the bundle.
            log_window_start: The earliest timestamp across ALL log lines (optional,
                              used to compute the total log window span).

        Returns one of: ACTIVE, POSSIBLY_RESOLVED, STALE, UNKNOWN.

        Uses a dual-threshold approach — BOTH ratio-based AND absolute-time
        thresholds, whichever is more appropriate for the window size:

          - If log window spans < 6 hours: everything is ACTIVE (too short to judge)
          - gap = log_window_end - last_seen
          - gap_ratio = gap / window_span

        STALE (high confidence the issue is gone):
          - gap_ratio >= 0.75  (absent from last 75% of the window)  OR
          - gap >= 48 hours absolute (absent for 2+ full days)
          … AND gap >= 8 hours absolute minimum

        POSSIBLY_RESOLVED (likely gone but not certain):
          - gap_ratio >= 0.20  (absent from last 20% of the window)  OR
          - gap >= 18 hours absolute (absent for nearly a full day)
          … AND gap >= 4 hours absolute minimum
        """
        if not self.timestamps or not self.last_seen:
            self._staleness_status = self.UNKNOWN
            return self.UNKNOWN

        # Calculate log window span
        effective_start = log_window_start or log_window_end
        window_span = (log_window_end - effective_start).total_seconds()

        # If the log window is too short (< 6 hours), we can't judge staleness
        if window_span < 6 * 3600:
            self._staleness_status = self.ACTIVE
            return self.ACTIVE

        gap_seconds = (log_window_end - self.last_seen).total_seconds()
        gap_ratio = gap_seconds / window_span if window_span > 0 else 0

        # STALE: absent from last 75% of window OR absent for 48+ hours,
        # with minimum absolute gap of 8 hours
        if gap_seconds >= 8 * 3600 and (gap_ratio >= 0.75 or gap_seconds >= 48 * 3600):
            self._staleness_status = self.STALE
            return self.STALE

        # POSSIBLY_RESOLVED: absent from last 20% of window OR absent for 18+ hours,
        # with minimum absolute gap of 4 hours
        if gap_seconds >= 4 * 3600 and (gap_ratio >= 0.20 or gap_seconds >= 18 * 3600):
            self._staleness_status = self.POSSIBLY_RESOLVED
            return self.POSSIBLY_RESOLVED

        self._staleness_status = self.ACTIVE
        return self.ACTIVE

    @property
    def staleness_status(self) -> str:
        """Return the computed staleness status, or UNKNOWN if not yet computed."""
        return getattr(self, '_staleness_status', self.UNKNOWN)

    @property
    def staleness_label(self) -> str:
        return self._STALENESS_LABELS.get(self.staleness_status, "Unknown")

    @property
    def staleness_description(self) -> str:
        return self._STALENESS_DESCRIPTIONS.get(self.staleness_status, "")

    def to_dict(self) -> Dict:
        """Serializable dict for JSON reports."""
        return {
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "duration": self.duration_str,
            "total_timestamped_events": len(self.timestamps),
            "peak_hour": self.peak_hour,
            "peak_hour_count": self.peak_hour_count,
            "hourly_distribution": self.hourly_distribution,
            "burst_periods": self.burst_periods,
            "source_files": self.source_files,
            "staleness_status": self.staleness_status,
            "staleness_label": self.staleness_label,
        }


