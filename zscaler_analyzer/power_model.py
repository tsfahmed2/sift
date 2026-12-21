"""
power_model.py — which clock the client logs use, and when the machine was asleep.

Two facts from the 2026-06 dark-wake investigation that the rest of Sift
could not see:

  1. Client log timestamps carry a local-offset suffix, "(-0700)", but are
     written in UTC. Read as local time, a night of events lands in the
     working day. The clock is therefore *measured* per bundle
     (`calibrate`) against events the client records twice: as text in
     its logs and as Unix epochs in its event database (the ledger).

  2. A sleeping laptop still runs: typically for a few seconds every ~16
     minutes (dark wake), sometimes for hours with the screen locked. The
     client logs real failures in those windows, but nobody was at the
     machine. `PowerTimeline.state_at` says, for any client-log timestamp,
     whether the machine was suspended.

Everything here works in the client log's own clock — timestamps exactly
as written. No existing timestamp is shifted.

Product-specific strings (log names, notification lines, ledger schema)
come from `power_state:` in product.yaml.
"""
from __future__ import annotations

import bisect
import collections
import datetime
import html
import os
import re
import sqlite3
import statistics
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .product_config import power_state_config

# A silence longer than this in the client logs means the process was
# frozen (machine asleep), not merely idle: the client logs every few
# seconds while it runs.
ACTIVITY_GAP_S = 30
# Connections left over from the last wake window time out in the first
# seconds after a full wake. They belong to the sleep, not to the user.
WAKE_SETTLE_S = 10
# A ledger event and a log line within this many seconds (inclusive) are
# matched as the same sleep/wake transition during clock calibration.
ANCHOR_TOLERANCE_S = 5
# Adjacent or duplicate suspend intervals separated by at most this many
# seconds are merged into a single continuous suspend interval.
INTERVAL_MERGE_GAP_S = 5
# Activity starting within the final seconds before a full wake notification
# is treated as the full wake itself rather than an in-suspend wake window.
PRE_WAKE_GUARD_S = 5
# A finding is "sleep-time" when at least this share of its hits fall
# while the machine was suspended (or in the WAKE_SETTLE_S after).
SLEEP_SHARE = 0.9
# Ledger event names with fewer occurrences are left out of the summary.
MIN_LEDGER_EVENTS = 20

Interval = Tuple[datetime.datetime, datetime.datetime]

_OFFSET_RE = re.compile(
    r'^(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?'
    r'|(?:\((?:P\d+-)?T[0-9A-Fa-fx]+\)[^\n]{0,40}?)?\d{2}/\d{2}/\d{2,4}\s+\d{2}:\d{2}:\d{2}(?:[:.]\d+)?)'
    r'(?:\(([+-])(\d{2}):?(\d{2})\)|\s*([+-])(\d{2}):?(\d{2}))'
)

_GP_HEAD_TS_RE = re.compile(
    r'^(?:\((?:P\d+-)?T[0-9A-Fa-fx]+\)[^\n]{0,40}?)?(\d{2}/\d{2}/(\d{2,4})\s+\d{2}:\d{2}:\d{2})'
)


def _head_cache_key(line: str) -> str:
    """Fast prefix key covering the timestamp portion of a client log line."""
    if len(line) >= 19 and line[4] == '-':
        return line[:19]
    return line[:48]


def _head_ts(line: str) -> Optional[datetime.datetime]:
    """Timestamp at the start of a client log line, as written."""
    if len(line) >= 19 and line[4] == '-' and line[10] in (' ', 'T') and line[13] == ':':
        try:
            return datetime.datetime.strptime(
                line[:10] + " " + line[11:19], "%Y-%m-%d %H:%M:%S"
            )
        except ValueError:
            pass
    if line and (line[0] == '(' or (len(line) >= 17 and line[2] == '/')):
        m = _GP_HEAD_TS_RE.match(line)
        if m:
            raw_ts, yr = m.group(1), m.group(2)
            fmt = "%m/%d/%Y %H:%M:%S" if len(yr) == 4 else "%m/%d/%y %H:%M:%S"
            try:
                return datetime.datetime.strptime(raw_ts, fmt)
            except ValueError:
                return None
    return None


def _pair(marks: Iterable[Tuple[datetime.datetime, str]],
          open_end: Optional[datetime.datetime] = None) -> List[Interval]:
    """Turn ('sleep' | 'wake') marks into (sleep, wake) intervals.

    The last sleep before a wake starts the interval. A sleep that follows
    a sleep means a wake went unrecorded (the machine restarted while
    asleep, say), so nothing is known about the time between the two and
    it is not called sleep. Marks in the same second keep their log order.
    A sleep with no wake after it runs to `open_end`."""
    out: List[Interval] = []
    start = None
    for ts, kind in sorted(marks, key=lambda m: m[0]):
        if kind == 'sleep':
            start = ts
        elif start is not None:
            out.append((start, ts))
            start = None
    if start is not None and open_end is not None and open_end > start:
        out.append((start, open_end))
    return out


# ─────────────────────────────────────────────────────────────────────────────
#  Inputs: the ledger (epochs) and the client logs (text)
# ─────────────────────────────────────────────────────────────────────────────

def read_ledger(db_path: str) -> List[Tuple[datetime.datetime, str]]:
    """All (utc_time, event_name) rows from the client's event database."""
    import contextlib
    from .utils import open_sqlite_readonly
    cfg = power_state_config()["ledger"]
    _q = lambda ident: '"' + str(ident).replace('"', '""') + '"'
    try:
        with contextlib.closing(open_sqlite_readonly(db_path)) as con:
            rows = con.execute(
                f'SELECT {_q(cfg["time_column"])}, {_q(cfg["name_column"])} '
                f'FROM {_q(cfg["table"])} ORDER BY 1').fetchall()
    except sqlite3.Error:
        return []
    epoch = datetime.datetime(1970, 1, 1)
    return [(epoch + datetime.timedelta(milliseconds=t), str(n))
            for t, n in rows if isinstance(t, (int, float))]


def scan_client_logs(lines: Iterable[Tuple[str, str]]) -> Dict[str, Any]:
    """One pass over (source, line). Returns
        seconds — every distinct second in which a client log wrote a line
        marks   — (timestamp, 'sleep' | 'wake') notifications
        running — timestamps of lines that prove the machine was up
        offset  — the device's UTC offset from the "(-0700)" suffix
    """
    cfg = power_state_config()
    src_re = re.compile(cfg["client_logs"])
    groups = {"sleep": cfg["sleep_patterns"], "wake": cfg["wake_patterns"],
              "running": cfg.get("running_patterns")}
    mark_re = re.compile("|".join(
        f"(?P<{name}>{'|'.join(pats)})" for name, pats in groups.items() if pats))
    is_client: Dict[str, bool] = {}
    seconds = set()
    marks: List[Tuple[datetime.datetime, str]] = []
    running: List[datetime.datetime] = []
    timeline_marks: List[Tuple[datetime.datetime, str]] = []
    offset: Optional[datetime.timedelta] = None
    last_head = None
    last_ts = None
    for src, line in lines:
        ok = is_client.get(src)
        if ok is None:
            from .utils import normalize_archive_source_name
            base = os.path.basename(src)
            norm_base = normalize_archive_source_name(base)
            ok = is_client[src] = bool(
                src_re.search(base) or (norm_base != base and src_re.search(norm_base))
            )
        if not ok:
            continue
        head = _head_cache_key(line)
        if head != last_head:
            ts = _head_ts(line)
            if ts is None:
                continue                      # continuation line
            last_head, last_ts = head, ts
            seconds.add(ts)
            if offset is None:
                m = _OFFSET_RE.match(line)
                if m:
                    sign = m.group(1) or m.group(4)
                    hh = int(m.group(2) or m.group(5))
                    mm = int(m.group(3) or m.group(6))
                    offset = datetime.timedelta(hours=hh, minutes=mm)
                    if sign == '-':
                        offset = -offset
        m = mark_re.search(line)
        if m and m.lastgroup == "running":
            running.append(last_ts)
            timeline_marks.append((last_ts, "running"))
        elif m:
            marks.append((last_ts, m.lastgroup))
            timeline_marks.append((last_ts, m.lastgroup))
    return {"seconds": sorted(seconds), "marks": marks, "running": running,
            "timeline_marks": timeline_marks, "offset": offset}


def activity_windows(seconds: List[datetime.datetime]) -> List[Interval]:
    """Split sorted activity seconds into runs separated by silence."""
    wins: List[Interval] = []
    if not seconds:
        return wins
    start = prev = seconds[0]
    for ts in seconds[1:]:
        if (ts - prev).total_seconds() > ACTIVITY_GAP_S:
            wins.append((start, prev))
            start = ts
        prev = ts
    wins.append((start, prev))
    return wins


# ─────────────────────────────────────────────────────────────────────────────
#  Clock calibration
# ─────────────────────────────────────────────────────────────────────────────

def _estimate_drift_ppm(pairs: List[Tuple[datetime.datetime, float]]) -> Optional[float]:
    """Ordinary-least-squares clock-drift slope in parts-per-million (ppm) across
    at least two matched (ledger_utc, signed_residual_s) anchors spanning >= 600 s.

    Note: Drift estimation is diagnostic reporting only; Sift never rewrites or
    drift-corrects raw log timestamps.
    """
    if len(pairs) < 2:
        return None
    t0 = pairs[0][0]
    xs = [(t - t0).total_seconds() for t, _ in pairs]
    span = max(xs) - min(xs)
    if span < 600.0:
        return None
    ys = [r for _, r in pairs]
    mx = sum(xs) / len(xs)
    my = sum(ys) / len(ys)
    var_x = sum((x - mx) ** 2 for x in xs)
    if var_x <= 0.0:
        return None
    cov_xy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    return round((cov_xy / var_x) * 1_000_000.0, 3)


def calibrate(marks: List[Tuple[datetime.datetime, str]],
              ledger_marks: List[Tuple[datetime.datetime, str]],
              offset: Optional[datetime.timedelta]) -> Dict[str, Any]:
    """Decide whether client log timestamps are UTC or device-local time.

    Each sleep/wake line in the logs is looked up in the ledger twice:
    once reading the log time as UTC, once as local. Whichever reading
    lands within ANCHOR_TOLERANCE_S of a ledger event of the same kind
    scores an anchor. No anchors means the clock is not verified, and
    nothing downstream assumes one. Also computes anchor support ratio,
    median/max absolute residuals (s), and linear clock-drift slope (ppm).
    """
    result: Dict[str, Any] = {
        "clock": None,
        "anchors_utc": 0,
        "anchors_local": 0,
        "total_marks": len(marks),
        "support_ratio": 0.0,
        "median_residual_s": None,
        "max_residual_s": None,
        "drift_ppm": None,
        "offset": offset,
    }
    if offset is None or not marks or not ledger_marks:
        return result
    led = {k: sorted(t for t, kk in ledger_marks if kk == k)
           for k in ('sleep', 'wake')}

    def match_anchor(ts: datetime.datetime, kind: str) -> Optional[Tuple[datetime.datetime, float]]:
        arr = led[kind]
        i = bisect.bisect_left(arr, ts)
        best: Optional[Tuple[datetime.datetime, float]] = None
        for j in (i - 1, i):
            if 0 <= j < len(arr):
                res = (ts - arr[j]).total_seconds()
                if abs(res) <= ANCHOR_TOLERANCE_S:
                    if best is None or abs(res) < abs(best[1]):
                        best = (arr[j], res)
        return best

    utc_pairs = [m for ts, k in marks if (m := match_anchor(ts, k)) is not None]
    loc_pairs = [m for ts, k in marks if (m := match_anchor(ts - offset, k)) is not None]
    n_utc, n_local = len(utc_pairs), len(loc_pairs)
    result["anchors_utc"], result["anchors_local"] = n_utc, n_local
    min_anchors = 1 if len(marks) == 1 else 2
    chosen_pairs: List[Tuple[datetime.datetime, float]] = []
    if not offset:                    # device is on UTC: the two readings agree
        if n_utc >= min_anchors:
            result["clock"] = "utc"
            chosen_pairs = utc_pairs
    elif n_utc >= min_anchors and n_utc > 5 * n_local:
        result["clock"] = "utc"
        chosen_pairs = utc_pairs
    elif n_local >= min_anchors and n_local > 5 * n_utc:
        result["clock"] = "local"
        chosen_pairs = loc_pairs

    if chosen_pairs:
        abs_res = sorted(abs(r) for _, r in chosen_pairs)
        mid = len(abs_res) // 2
        median_r = (
            abs_res[mid]
            if len(abs_res) % 2 == 1
            else 0.5 * (abs_res[mid - 1] + abs_res[mid])
        )
        result["support_ratio"] = round(len(chosen_pairs) / max(1, len(marks)), 4)
        result["median_residual_s"] = round(median_r, 3)
        result["max_residual_s"] = round(max(abs_res), 3)
        result["drift_ppm"] = _estimate_drift_ppm(sorted(chosen_pairs, key=lambda p: p[0]))
    return result


# ─────────────────────────────────────────────────────────────────────────────
#  Power timeline
# ─────────────────────────────────────────────────────────────────────────────

class PowerTimeline:
    """Suspend intervals and the wake windows inside them, in the client
    log's clock."""

    def __init__(self, intervals: List[Interval], windows: List[Interval]):
        merged: List[Interval] = []
        for s, e in sorted(intervals):
            if merged and (s - merged[-1][1]).total_seconds() <= INTERVAL_MERGE_GAP_S:
                merged[-1] = (merged[-1][0], max(merged[-1][1], e))
            else:
                merged.append((s, e))
        self.intervals = merged
        self._starts = [s for s, _ in merged]
        # Activity that STARTS inside a suspend = the machine woke while
        # asleep. (Activity already running when sleep was announced is the
        # tail of normal use; activity that starts in the last PRE_WAKE_GUARD_S
        # seconds before the wake notification is the full wake itself.) A window
        # that runs into the full wake is clipped there.
        self.wake_windows: List[Interval] = []
        for ws, we in windows:
            i = bisect.bisect_right(self._starts, ws) - 1
            if i >= 0 and (merged[i][1] - ws).total_seconds() > PRE_WAKE_GUARD_S:
                self.wake_windows.append((ws, min(we, merged[i][1])))

    def state_at(self, ts: datetime.datetime) -> str:
        """'asleep' | 'waking' | 'awake' for a client-log timestamp."""
        i = bisect.bisect_right(self._starts, ts) - 1
        if i >= 0:
            end = self.intervals[i][1]
            if ts <= end:
                return "asleep"
            if (ts - end).total_seconds() <= WAKE_SETTLE_S:
                return "waking"
        return "awake"

    def stats(self) -> Dict[str, Any]:
        """Duty cycle of the suspends that the client logs cover."""
        lens = [max(1.0, (e - s).total_seconds()) for s, e in self.wake_windows]
        gaps = [(b[0] - a[1]).total_seconds()
                for a, b in zip(self.wake_windows, self.wake_windows[1:])
                if self.state_at(a[1] + (b[0] - a[1]) / 2) == "asleep"]
        covered = [iv for iv in self.intervals
                   if any(iv[0] <= w[0] <= iv[1] for w in self.wake_windows)]
        suspended = sum((e - s).total_seconds() for s, e in covered)
        return {
            "suspends": len(self.intervals),
            "suspended_seconds": suspended,
            "wake_windows": len(self.wake_windows),
            "run_seconds": sum(lens),
            "run_fraction": (sum(lens) / suspended) if suspended else None,
            "window_median_s": statistics.median(lens) if lens else None,
            "window_max_s": max(lens) if lens else None,
            "gap_median_s": statistics.median(gaps) if gaps else None,
        }


def build(lines: Iterable[Tuple[str, str]],
          log_files: Iterable[str]) -> Optional[Dict[str, Any]]:
    """Calibrate the clock and build the power timeline for one bundle.
    Returns None when the bundle has neither client logs nor a ledger."""
    cfg = power_state_config()
    if not cfg:                       # product.yaml without a power_state block
        return None
    scan = scan_client_logs(lines)
    ledger: List[Tuple[datetime.datetime, str]] = []
    led_cfg = cfg.get("ledger") or {}
    led_file = led_cfg.get("file")
    led_glob = led_cfg.get("file_glob")
    if led_file or led_glob:
        import fnmatch
        for path in log_files:
            bname = os.path.basename(path)
            if (led_file and bname == led_file) or (led_glob and fnmatch.fnmatch(bname, led_glob)):
                ledger = read_ledger(path)
                break
    if not scan["seconds"] and not ledger:
        return None
    kinds: Dict[str, str] = {}
    if led_cfg.get("suspend_event"):
        kinds[str(led_cfg["suspend_event"])] = "sleep"
    for ev_name in led_cfg.get("sleep_events") or []:
        kinds[str(ev_name)] = "sleep"
    if led_cfg.get("resume_event"):
        kinds[str(led_cfg["resume_event"])] = "wake"
    for ev_name in led_cfg.get("wake_events") or []:
        kinds[str(ev_name)] = "wake"
    ledger_marks = [(t, kinds[n]) for t, n in ledger if n in kinds]
    clock = calibrate(scan["marks"], ledger_marks, scan["offset"])

    last = scan["seconds"][-1] if scan["seconds"] else None
    # A line that proves the machine was up ends a suspend like a wake does:
    # the wake notification itself is missing when the machine restarted
    # while asleep. `timeline_marks` preserves true log-line order within the
    # same second between sleep/wake notifications and running indicators.
    ordered_marks = [
        (t, "wake" if k == "running" else k)
        for t, k in scan.get("timeline_marks", scan["marks"] + [(t, "wake") for t in scan["running"]])
    ]
    intervals = _pair(ordered_marks, open_end=last)
    # The ledger can fill in suspends whose log lines were rotated away —
    # but only once we know how its epochs map onto the log clock.
    if clock["clock"] and scan["seconds"] and last is not None:
        shift = clock["offset"] if clock["clock"] == "local" else datetime.timedelta(0)
        first = scan["seconds"][0]
        intervals += [
            (max(s + shift, first), min(e + shift, last))
            for s, e in _pair(ledger_marks)
            if e + shift >= first and s + shift <= last and max(s + shift, first) < min(e + shift, last)
        ]
    timeline = PowerTimeline(intervals, activity_windows(scan["seconds"]))
    return {"clock": clock, "timeline": timeline,
            "ledger": _ledger_summary(ledger, ledger_marks, kinds)}


def _ledger_summary(ledger, ledger_marks, kinds) -> Optional[Dict[str, Any]]:
    """How the client's own recorded events split between suspended and
    awake time. Entirely in the ledger's clock — needs no log at all."""
    suspends = _pair(ledger_marks)
    if not ledger or not suspends:
        return None
    starts = [s for s, _ in suspends]

    def inside(ts):
        i = bisect.bisect_right(starts, ts) - 1
        return i >= 0 and ts <= suspends[i][1]

    counts: Dict[str, List[int]] = collections.defaultdict(lambda: [0, 0])
    for ts, name in ledger:
        if name not in kinds:
            counts[name][0] += 1
            counts[name][1] += inside(ts)
    rows = sorted(((n, c[0], c[1]) for n, c in counts.items()
                   if c[0] >= MIN_LEDGER_EVENTS), key=lambda r: -r[1])
    return {
        "span_hours": (ledger[-1][0] - ledger[0][0]).total_seconds() / 3600,
        "suspended_hours": sum((e - s).total_seconds() for s, e in suspends) / 3600,
        "events": [{"name": n, "total": t, "in_suspend": k} for n, t, k in rows],
    }


# ─────────────────────────────────────────────────────────────────────────────
#  Findings
# ─────────────────────────────────────────────────────────────────────────────

def annotate_findings(findings: List[Any], timeline: PowerTimeline) -> None:
    """Set `power_context` (hits per power state) and `sleep_time` on every
    finding that has at least one hit in the client logs.

    A hit that cannot be placed in time (another source, or a line with no
    timestamp) is counted as 'untimed' and against the sleep share: a
    finding is sleep-time only when its evidence says so."""
    if not timeline.intervals:
        return
    src_re = re.compile(power_state_config()["client_logs"])
    is_client: Dict[str, bool] = {}
    for f in findings:
        ctx: collections.Counter = collections.Counter()
        last_head = last_state = None
        for src, line in getattr(f, "matched_lines", None) or []:
            ok = is_client.get(src)
            if ok is None:
                from .utils import normalize_archive_source_name
                base = os.path.basename(src)
                norm_base = normalize_archive_source_name(base)
                ok = is_client[src] = bool(
                    src_re.search(base) or (norm_base != base and src_re.search(norm_base))
                )
            state = "untimed"
            if ok:
                head = _head_cache_key(line)
                if head != last_head:
                    ts = _head_ts(line)
                    last_head = head
                    last_state = timeline.state_at(ts) if ts else "untimed"
                state = last_state
            ctx[state] += 1
        if set(ctx) - {"untimed"}:                # at least one hit was placed
            f.power_context = dict(ctx)
            f.sleep_time = ((ctx["asleep"] + ctx["waking"])
                            / sum(ctx.values()) >= SLEEP_SHARE)


# ─────────────────────────────────────────────────────────────────────────────
#  Report output
# ─────────────────────────────────────────────────────────────────────────────

def to_dict(model: Dict[str, Any]) -> Dict[str, Any]:
    """JSON-serializable summary for the report payload."""
    clock, tl = model["clock"], model["timeline"]
    off = clock["offset"]
    return {
        "clock": {
            "client_log_clock": clock["clock"] or "unverified",
            "device_utc_offset_minutes":
                int(off.total_seconds() // 60) if off is not None else None,
            "anchors_utc": clock["anchors_utc"],
            "anchors_local": clock["anchors_local"],
            "total_marks": clock.get("total_marks", 0),
            "support_ratio": clock.get("support_ratio", 0.0),
            "median_residual_s": clock.get("median_residual_s"),
            "max_residual_s": clock.get("max_residual_s"),
            "drift_ppm": clock.get("drift_ppm"),
        },
        "power": {
            **tl.stats(),
            "intervals": [{"sleep": s.isoformat(), "wake": e.isoformat()}
                          for s, e in tl.intervals],
        },
        "ledger": model["ledger"],
    }


def _fmt_hm(seconds: float) -> str:
    h, m = divmod(int(seconds) // 60, 60)
    return f"{h}h {m:02d}m" if h else f"{m}m {int(seconds) % 60:02d}s"


def render_html(model: Dict[str, Any], findings: List[Any]) -> str:
    """The 'Clock and power state' section of the report."""
    e = html.escape
    clock, tl = model["clock"], model["timeline"]
    st = tl.stats()
    off = clock["offset"]
    parts = ['<div class="section" id="power-section">',
             '<h2>🌙 Clock and power state</h2>']

    # ── clock ────────────────────────────────────────────────────────────
    if off is not None:
        sign = "-" if off < datetime.timedelta(0) else "+"
        hh, mm = divmod(int(abs(off.total_seconds())) // 60, 60)
        off_txt = f"UTC{sign}{hh:02d}:{mm:02d}"
    else:
        off_txt = "unknown"
    if clock["clock"] == "utc":
        clock_txt = (f"Client log timestamps are <strong>UTC</strong> "
                     f"(verified against {clock['anchors_utc']} sleep/wake events "
                     f"in the client's event database). Each line is labelled "
                     f"with the device's offset, {e(off_txt)}, but the time in "
                     f"front of the label is not local time.")
    elif clock["clock"] == "local":
        clock_txt = (f"Client log timestamps are <strong>device local time</strong> "
                     f"({e(off_txt)}; verified against {clock['anchors_local']} "
                     f"sleep/wake events in the client's event database).")
    else:
        clock_txt = ("The clock of the client logs could <strong>not be verified"
                     "</strong> (no sleep/wake event appears in both the logs and "
                     "the event database). Do not line these timestamps up against "
                     "other sources without checking.")
    parts.append(f'<p class="section-sub">{clock_txt} '
                 f'Times in this report are shown as written in the logs.</p>')

    # ── power ────────────────────────────────────────────────────────────
    if tl.intervals:
        to_local = off if clock["clock"] == "utc" else None
        rows = []
        if len(tl.intervals) > 5:
            rows.append(("Suspends in this window",
                         f"{len(tl.intervals)} (the last 5 are listed)"))
        for s, w in tl.intervals[-5:]:
            end = f"{w:%H:%M:%S}" if w.date() == s.date() else f"{w:%Y-%m-%d %H:%M:%S}"
            txt = f"{s:%Y-%m-%d %H:%M:%S} → {end} ({_fmt_hm((w - s).total_seconds())})"
            if to_local is not None:
                txt += f" · local {s + to_local:%a %H:%M} → {w + to_local:%a %H:%M}"
            rows.append(("Suspended", txt))
        if st["wake_windows"]:
            rows += [
                ("Wake windows while suspended", st["wake_windows"]),
                ("Typical window / gap",
                 f"{st['window_median_s']:.0f} s"
                 + (f" every {_fmt_hm(st['gap_median_s'])}"
                    if st["gap_median_s"] else "")
                 + f" (longest {_fmt_hm(st['window_max_s'])})"),
                ("Client activity while suspended",
                 f"{_fmt_hm(st['run_seconds'])} of {_fmt_hm(st['suspended_seconds'])}"
                 f" ({100 * st['run_fraction']:.1f}%)"),
            ]
        parts.append("<table><tbody>" + "".join(
            f'<tr><td style="width:240px">{e(str(k))}</td><td>{e(str(v))}</td></tr>'
            for k, v in rows) + "</tbody></table>")
        asleep = [f for f in findings if getattr(f, "sleep_time", False)]
        if asleep:
            n = len(asleep)
            items = "".join(
                f'<li><a href="#finding-{e(f.id)}">{e(f.id)}</a> {e(f.name)} — '
                f'{f.power_context.get("asleep", 0) + f.power_context.get("waking", 0):,}'
                f' of {sum(f.power_context.values()):,} hits</li>'
                for f in asleep)
            parts.append(
                f'<p class="section-sub" style="margin:12px 0 0"><strong>{n} '
                f'finding{"s" if n != 1 else ""} belong{"s" if n == 1 else ""} to '
                f'the sleep cycle.</strong> At least {SLEEP_SHARE:.0%} of their '
                f'hits were logged while the machine was suspended or in the '
                f'{WAKE_SETTLE_S} s after it woke. Nobody is using a suspended '
                f'machine, but the client still runs in wake windows and logs '
                f'failures, so these findings are not listed as root causes. A '
                f'finding about configuration, not a failure, still applies when '
                f'the machine is awake.</p>'
                f'<details class="finding-fixes"><summary>Sleep-cycle findings '
                f'({n})</summary><ol>{items}</ol></details>')
    else:
        parts.append('<p class="section-sub">No suspend was found in the client '
                     'logs for this window.</p>')

    # ── ledger ───────────────────────────────────────────────────────────
    led = model["ledger"]
    if led and led["events"]:
        base = (100 * led["suspended_hours"] / led["span_hours"]) if led["span_hours"] > 0 else 0.0
        note = (f"The client's event database covers {led['span_hours'] / 24:.0f} "
                f"days; the machine was suspended for {base:.0f}% of that time.")
        if st["run_fraction"]:
            note += (f" In the suspends the logs cover, the client was active "
                     f"for {100 * st['run_fraction']:.1f}% of the suspended time.")
        body = "".join(
            f"<tr><td>{e(r['name'])}</td><td>{r['in_suspend']:,}</td>"
            f"<td>{r['total'] - r['in_suspend']:,}</td>"
            f"<td>{100 * r['in_suspend'] / r['total']:.0f}%</td></tr>"
            for r in led["events"])
        parts.append(
            f'<p class="section-sub" style="margin:12px 0 0">{note}</p>'
            f'<details class="finding-fixes"><summary>Recorded events by power '
            f'state ({len(led["events"])})</summary><table><thead><tr><th>Event'
            f'</th><th>While suspended</th><th>While awake</th><th>Suspended '
            f'share</th></tr></thead><tbody>{body}</tbody></table></details>')
    parts.append("</div>")
    return "\n".join(parts)


def finding_html(finding: Any) -> str:
    """One line for a finding card: where its hits fall by power state."""
    ctx = getattr(finding, "power_context", None)
    if not ctx:
        return ""
    text = (f'{ctx.get("asleep", 0):,} of {sum(ctx.values()):,} hits fell '
            f'while the machine was suspended')
    if ctx.get("waking"):
        text += f' and {ctx["waking"]:,} in the {WAKE_SETTLE_S} s after it woke'
    text += "."
    if ctx.get("untimed"):
        text += f' {ctx["untimed"]:,} could not be placed in time.'
    if getattr(finding, "sleep_time", False):
        text += " Sleep-cycle finding, not counted as a root cause."
    return f'<div class="finding-desc">🌙 {text}</div>'
