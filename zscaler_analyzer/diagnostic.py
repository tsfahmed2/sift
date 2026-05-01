"""
Sift diagnostic-trace mode.

When enabled (--diagnostic flag or GUI checkbox), captures detailed
runtime telemetry sufficient to pinpoint which phase / which source /
which allocator caused a memory event. Output is a timestamped folder
that the user can attach to a support ticket.

Files emitted:
  rss_timeline.csv      — wall-clock, RSS_MB, current_phase (sampled 1 Hz)
  tracemalloc_top.txt   — top-10 Python allocators at each phase boundary
  phase_log.txt         — phase entry timestamps + RSS at entry
  source_stats.csv      — per-source line count, total bytes, max line len
  detection_stats.csv   — per-detection hit count + scan time
  summary.txt           — peak RSS, peak phase, suspect, runtime
  rss_timeline.html     — quick-look RSS chart (rendered offline by user)

Cost when enabled: ~1-3% CPU overhead from the sampler thread, plus
tracemalloc tracking that adds ~10-20% to allocator-heavy phases.
Cost when DISABLED (the default): zero — the tracer object isn't
constructed and no instrumentation runs.

Usage from analysis.py / collectors.py:

    from .diagnostic import get_tracer
    tr = get_tracer()  # returns None when disabled
    if tr: tr.phase('scan_start')
    if tr: tr.add_source_stats(sources_dict)

The `if tr:` guard makes the calls free when diagnostic mode is off.
"""
from __future__ import annotations

import csv
import datetime
import os
import sys
import threading
from typing import Any, Dict, List, Optional, Tuple


# Module-level singleton. Set by enable() once; read by get_tracer().
_GLOBAL_TRACER: Optional["DiagnosticTracer"] = None


def enable(out_dir: str) -> "DiagnosticTracer":
    """Turn on diagnostic tracing and return the tracer. Idempotent."""
    global _GLOBAL_TRACER
    if _GLOBAL_TRACER is None:
        _GLOBAL_TRACER = DiagnosticTracer(out_dir)
    return _GLOBAL_TRACER


def get_tracer() -> Optional["DiagnosticTracer"]:
    """Return the active tracer, or None if diagnostic mode is off."""
    return _GLOBAL_TRACER


def _rss_mb() -> float:
    """Resident set size in MB. Cross-platform best-effort."""
    try:
        import psutil  # type: ignore
        return psutil.Process().memory_info().rss / 1024 / 1024
    except Exception:
        try:
            import resource
            rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            # macOS: bytes. Linux: KB.
            if sys.platform == "darwin":
                return rss / 1024 / 1024
            return rss / 1024
        except Exception:
            return 0.0


class DiagnosticTracer:
    """Captures memory + performance telemetry while the analyzer runs."""

    def __init__(self, out_dir: str) -> None:
        self.out_dir = out_dir
        os.makedirs(out_dir, exist_ok=True)

        self._rss_csv_path = os.path.join(out_dir, "rss_timeline.csv")
        self._tracemalloc_path = os.path.join(out_dir, "tracemalloc_top.txt")
        self._phase_log_path = os.path.join(out_dir, "phase_log.txt")
        self._summary_path = os.path.join(out_dir, "summary.txt")
        self._source_stats_path = os.path.join(out_dir, "source_stats.csv")
        self._detection_stats_path = os.path.join(out_dir, "detection_stats.csv")
        self._chart_path = os.path.join(out_dir, "rss_timeline.html")

        self._cur_phase: str = "init"
        self._peak_rss: float = 0.0
        self._peak_phase: str = "init"
        self._start_ts = datetime.datetime.now()
        self._sampler_stop = threading.Event()
        self._sampler_thread: Optional[threading.Thread] = None
        # Periodic-snapshot bookkeeping. The 1 Hz RSS sampler doubles as a
        # tracemalloc trigger so we don't lose visibility between named
        # phase boundaries. Two triggers:
        #   1. Time-based: every PERIODIC_SECONDS regardless of RSS shape.
        #   2. RSS-jump:   whenever RSS has climbed >= JUMP_MB since the
        #      last snapshot. Catches sudden allocations that would
        #      otherwise hide between time-based intervals.
        # Both write into the same tracemalloc_top.txt with a synthetic
        # phase name (e.g. "periodic_t+30s" or "rss_jump_+150MB") so the
        # existing reader tooling needs no changes.
        self._PERIODIC_SECONDS = 15
        self._JUMP_MB = 100
        self._last_snapshot_ts = self._start_ts
        # Seed with current RSS so the sampler's jump detector can't
        # fire a spurious "+NNN MB" at startup before phase("init") runs.
        self._last_snapshot_rss = _rss_mb()

        # tracemalloc — track top allocators. Catches Python-side bloat
        # (line list, Event list, intermediate result lists). Doesn't
        # see C-side allocations (Python's int cache, regex compiled
        # bytecode), but those are bounded.
        self._tracemalloc_started = False
        try:
            import tracemalloc
            tracemalloc.start(15)  # capture 15 stack frames per allocation
            self._tracemalloc_started = True
        except Exception:
            pass

        # Init RSS CSV with a header
        with open(self._rss_csv_path, "w", encoding="utf-8") as f:
            f.write("timestamp,rss_mb,phase\n")

        with open(self._phase_log_path, "w", encoding="utf-8") as f:
            f.write(f"# Sift diagnostic phase log — started {self._start_ts.isoformat()}\n")
            f.write(f"# Format: timestamp | rss_mb | phase\n")

        with open(self._tracemalloc_path, "w", encoding="utf-8") as f:
            f.write(f"# Sift diagnostic tracemalloc snapshots — top 10 allocators per phase\n")

        # Start the RSS sampler thread (1 Hz background)
        self._sampler_thread = threading.Thread(
            target=self._rss_sampler_loop, daemon=True, name="sift-rss-sampler"
        )
        self._sampler_thread.start()

        self.phase("init")

    # ── Public API ─────────────────────────────────────────────────────────

    def phase(self, name: str) -> None:
        """Record entry into a named phase. Triggers a tracemalloc snapshot."""
        self._cur_phase = name
        ts = datetime.datetime.now()
        rss = _rss_mb()
        if rss > self._peak_rss:
            self._peak_rss = rss
            self._peak_phase = name

        # Phase log entry
        with open(self._phase_log_path, "a", encoding="utf-8") as f:
            f.write(f"{ts.isoformat()} | {rss:>8.0f} MB | {name}\n")

        self._dump_tracemalloc(name, ts, rss)

    def _dump_tracemalloc(self, label: str, ts: datetime.datetime, rss: float) -> None:
        """Write the top-10 tracemalloc allocators to disk under ``label``.

        Shared by phase() and the 1 Hz sampler thread (periodic + RSS-jump
        snapshots). Updates _last_snapshot_ts / _last_snapshot_rss so the
        sampler's trigger logic can compute deltas against the prior dump
        rather than against init.
        """
        if not self._tracemalloc_started:
            self._last_snapshot_ts = ts
            self._last_snapshot_rss = rss
            return
        try:
            import tracemalloc
            snap = tracemalloc.take_snapshot()
            top = snap.statistics("lineno")[:10]
            with open(self._tracemalloc_path, "a", encoding="utf-8") as f:
                f.write(f"\n=== phase={label} rss_mb={rss:.0f} ts={ts.isoformat()} ===\n")
                for stat in top:
                    try:
                        frame = stat.traceback.format()[0].strip()
                    except Exception:
                        frame = "?"
                    f.write(
                        f"  {stat.size / 1024 / 1024:>7.1f} MB"
                        f"  {stat.count:>8} blocks"
                        f"  {frame}\n"
                    )
        except Exception:
            pass
        self._last_snapshot_ts = ts
        self._last_snapshot_rss = rss

    def add_source_stats(self, source_to_lines: Dict[str, List[Any]]) -> None:
        """Record per-source line counts + size. Call after collection finishes."""
        try:
            with open(self._source_stats_path, "w", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["source", "line_count", "total_bytes", "max_line_len_bytes"])
                # source_to_lines is the list of (source, line) tuples — not a dict.
                # Allow either shape.
                if isinstance(source_to_lines, dict):
                    iter_lines = source_to_lines.items()
                else:
                    # list of (source, line) — bucket
                    buckets: Dict[str, List[str]] = {}
                    for src, ln in source_to_lines:
                        buckets.setdefault(src, []).append(ln)
                    iter_lines = buckets.items()
                rows = []
                for src, lines in iter_lines:
                    if not lines:
                        rows.append((src, 0, 0, 0))
                        continue
                    total = sum(len(l) for l in lines)
                    mx = max(len(l) for l in lines)
                    rows.append((src, len(lines), total, mx))
                rows.sort(key=lambda r: -r[1])  # largest first
                for r in rows:
                    w.writerow(r)
        except Exception:
            pass

    def add_detection_stat(
        self, detection_id: str, hits: int, elapsed_ms: float
    ) -> None:
        """Record per-detection hit count + elapsed time."""
        try:
            new = not os.path.exists(self._detection_stats_path)
            with open(self._detection_stats_path, "a", encoding="utf-8") as f:
                w = csv.writer(f)
                if new:
                    w.writerow(["detection_id", "hits", "elapsed_ms"])
                w.writerow([detection_id, hits, f"{elapsed_ms:.1f}"])
        except Exception:
            pass

    def note(self, msg: str) -> None:
        """Free-form annotation in phase log (e.g. configuration values)."""
        ts = datetime.datetime.now().isoformat()
        try:
            with open(self._phase_log_path, "a", encoding="utf-8") as f:
                f.write(f"{ts} | NOTE   | {msg}\n")
        except Exception:
            pass

    def finish(self) -> str:
        """Stop sampling, write summary + chart, return summary path."""
        self._sampler_stop.set()
        if self._sampler_thread:
            self._sampler_thread.join(timeout=2.0)

        end_ts = datetime.datetime.now()
        runtime_sec = (end_ts - self._start_ts).total_seconds()
        final_rss = _rss_mb()

        # Stop tracemalloc to free its tracking memory
        if self._tracemalloc_started:
            try:
                import tracemalloc
                tracemalloc.stop()
            except Exception:
                pass

        # Compute peak from CSV (in case the sampler caught a higher peak
        # than what we saw at phase boundaries)
        try:
            with open(self._rss_csv_path, "r", encoding="utf-8") as f:
                next(f, None)  # skip header
                for line in f:
                    parts = line.strip().split(",")
                    if len(parts) >= 3:
                        try:
                            v = float(parts[1])
                            if v > self._peak_rss:
                                self._peak_rss = v
                                self._peak_phase = parts[2]
                        except ValueError:
                            pass
        except Exception:
            pass

        # Write summary
        try:
            with open(self._summary_path, "w", encoding="utf-8") as f:
                f.write("Sift diagnostic trace summary\n")
                f.write("=" * 60 + "\n")
                f.write(f"Output dir:     {self.out_dir}\n")
                f.write(f"Started:        {self._start_ts.isoformat()}\n")
                f.write(f"Finished:       {end_ts.isoformat()}\n")
                f.write(f"Runtime:        {runtime_sec:.1f} s\n")
                f.write(f"Final RSS:      {final_rss:>8.0f} MB\n")
                f.write(f"Peak RSS:       {self._peak_rss:>8.0f} MB\n")
                f.write(f"Peak phase:     {self._peak_phase}\n")
                f.write("\n")
                f.write("Files in this trace:\n")
                f.write("  rss_timeline.csv       — wall-clock RSS samples (1 Hz)\n")
                f.write("  rss_timeline.html      — quick-look chart, open in browser\n")
                f.write("  phase_log.txt          — phase entry timestamps + RSS\n")
                f.write("  tracemalloc_top.txt    — top Python allocators per phase\n")
                f.write("  source_stats.csv       — per-source line counts\n")
                f.write("  detection_stats.csv    — per-detection hits + scan time\n")
                f.write("  summary.txt            — this file\n")
                f.write("\n")
                f.write("Verdict guidance:\n")
                if self._peak_rss < 1000:
                    f.write(
                        "  Peak RSS < 1 GB — healthy run. No memory issues.\n"
                    )
                elif self._peak_rss < 4000:
                    f.write(
                        "  Peak RSS 1-4 GB — typical for medium-large bundles. Acceptable.\n"
                    )
                elif self._peak_rss < 16000:
                    f.write(
                        "  Peak RSS 4-16 GB — large bundle or partial runaway.\n"
                        "  Inspect tracemalloc_top.txt at the peak phase.\n"
                        "  Likely candidates: collector self.lines, source_lines_index,\n"
                        "  or the DSL engine's combined event stream.\n"
                    )
                else:
                    f.write(
                        "  Peak RSS > 16 GB — RUNAWAY. Inspect tracemalloc_top.txt at\n"
                        "  the peak phase. Look for the top allocator with millions of\n"
                        "  blocks (each block = one Python object). Match its file path\n"
                        "  against analysis.py / collectors.py / engine.py to find the\n"
                        "  list that's growing unboundedly.\n"
                    )
        except Exception:
            pass

        # Write a self-contained HTML chart of the RSS timeline
        try:
            self._write_rss_chart()
        except Exception:
            pass

        return self._summary_path

    # ── Internals ──────────────────────────────────────────────────────────

    def _rss_sampler_loop(self) -> None:
        """Background thread: write RSS to CSV every 1 second + fire
        tracemalloc snapshots periodically and on RSS jumps."""
        while not self._sampler_stop.is_set():
            try:
                rss = _rss_mb()
                now = datetime.datetime.now()
                with open(self._rss_csv_path, "a", encoding="utf-8") as f:
                    f.write(f"{now.isoformat()},{rss:.0f},{self._cur_phase}\n")
                if rss > self._peak_rss:
                    self._peak_rss = rss
                    self._peak_phase = self._cur_phase

                # Periodic snapshot: every PERIODIC_SECONDS since last dump.
                # Skipped when phase() just fired (it updates _last_snapshot_ts
                # so we don't double-snapshot at phase boundaries).
                elapsed = (now - self._last_snapshot_ts).total_seconds()
                if elapsed >= self._PERIODIC_SECONDS:
                    secs_since_start = int((now - self._start_ts).total_seconds())
                    self._dump_tracemalloc(
                        f"periodic_t+{secs_since_start}s", now, rss)
                    continue  # _dump_tracemalloc updated bookkeeping; next tick

                # RSS-jump snapshot: catches sudden allocations between the
                # PERIODIC_SECONDS time windows. Threshold is JUMP_MB above
                # the RSS at the prior snapshot.
                if rss - self._last_snapshot_rss >= self._JUMP_MB:
                    delta = int(rss - self._last_snapshot_rss)
                    self._dump_tracemalloc(
                        f"rss_jump_+{delta}MB", now, rss)
            except Exception:
                pass
            # 1 Hz sampling. Use Event.wait so we can exit cleanly on stop.
            self._sampler_stop.wait(timeout=1.0)

    def _write_rss_chart(self) -> None:
        """Emit a self-contained HTML chart of the RSS timeline."""
        rows: List[Tuple[str, float, str]] = []
        try:
            with open(self._rss_csv_path, "r", encoding="utf-8") as f:
                next(f, None)
                for line in f:
                    parts = line.rstrip("\n").split(",", 2)
                    if len(parts) == 3:
                        try:
                            rows.append((parts[0], float(parts[1]), parts[2]))
                        except ValueError:
                            pass
        except Exception:
            return

        if not rows:
            return

        # Build a sparse sampling for very long traces (max 600 points)
        if len(rows) > 600:
            step = len(rows) // 600
            rows = rows[::step]

        max_rss = max(r[1] for r in rows) or 1.0
        # Build SVG-style polyline
        width = 1100
        height = 280
        padding_left = 60
        padding_bottom = 30
        plot_w = width - padding_left - 20
        plot_h = height - padding_bottom - 20

        pts = []
        for i, (_, rss, _phase) in enumerate(rows):
            x = padding_left + (i / max(1, len(rows) - 1)) * plot_w
            y = (height - padding_bottom) - (rss / max_rss) * plot_h
            pts.append(f"{x:.1f},{y:.1f}")

        polyline = " ".join(pts)

        # Phase boundaries — look at where _cur_phase changes
        boundaries = []
        last_phase = None
        for i, (_, _, phase) in enumerate(rows):
            if phase != last_phase:
                x = padding_left + (i / max(1, len(rows) - 1)) * plot_w
                boundaries.append((x, phase))
                last_phase = phase

        boundary_lines = "\n".join(
            f'  <line x1="{b[0]:.1f}" y1="20" x2="{b[0]:.1f}" y2="{height - padding_bottom}" '
            f'stroke="#cbd5e1" stroke-dasharray="3,3" stroke-width="0.5" />'
            f'<text x="{b[0]:.1f}" y="14" font-size="9" fill="#64748b" '
            f'text-anchor="start" transform="rotate(-30 {b[0]:.1f} 14)">{b[1]}</text>'
            for b in boundaries
        )

        html = f"""<!DOCTYPE html>
<html><head><title>Sift RSS timeline</title>
<style>
body {{ font-family: -apple-system, system-ui, sans-serif; padding: 20px; background: #f8fafc; color: #0f172a; }}
.summary {{ margin-bottom: 16px; font-size: 0.9rem; }}
.summary span {{ display: inline-block; margin-right: 24px; }}
.summary b {{ color: #0f172a; }}
svg {{ background: white; border: 1px solid #e2e8f0; border-radius: 6px; }}
</style></head><body>
<h2>Sift RSS Timeline — {self.out_dir}</h2>
<div class="summary">
  <span>Peak RSS: <b>{self._peak_rss:.0f} MB</b></span>
  <span>Peak phase: <b>{self._peak_phase}</b></span>
  <span>Samples: <b>{len(rows)}</b></span>
</div>
<svg width="{width}" height="{height}" xmlns="http://www.w3.org/2000/svg">
  <line x1="{padding_left}" y1="20" x2="{padding_left}" y2="{height - padding_bottom}" stroke="#94a3b8" />
  <line x1="{padding_left}" y1="{height - padding_bottom}" x2="{width - 20}" y2="{height - padding_bottom}" stroke="#94a3b8" />
  <text x="10" y="20" font-size="10" fill="#64748b">{max_rss:.0f} MB</text>
  <text x="10" y="{height - padding_bottom}" font-size="10" fill="#64748b">0</text>
{boundary_lines}
  <polyline points="{polyline}" fill="none" stroke="#2563eb" stroke-width="1.5" />
</svg>
<p style="font-size:0.85rem;color:#64748b;margin-top:12px;">
Each vertical dotted line is a phase boundary. The blue trace is the resident memory over time.
Look for sharp climbs that don't return — that's your runaway.
</p>
</body></html>
"""
        try:
            with open(self._chart_path, "w", encoding="utf-8") as f:
                f.write(html)
        except Exception:
            pass
