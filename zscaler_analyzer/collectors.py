"""
System information and log collection for the Log Analyzer.

Provides SystemInfo (OS/hostname/username/product version detection),
LogCollector (discovers, decompresses, and routes log files to decoders),
and _get_product_version() for cross-platform product version detection.
"""

import os
import re
import sys
import glob
import gzip
import datetime
import subprocess
import multiprocessing
import concurrent.futures
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .constants import get_log_dirs_for_platform, LOG_FILE_PATTERNS
from .product_config import (
    version_detection_config, process_names as _cfg_process_names,
    log_file_patterns as _cfg_log_file_patterns,
    log_dirs_for_platform as _cfg_log_dirs_for_platform,
    product_name as _cfg_product_name,
    system_log_queries as _cfg_system_log_queries,
    macos_unified_log_generic_predicates as _cfg_macos_generic_predicates,
    windows_event_log_system_providers as _cfg_win_system_providers,
    windows_event_log_application_providers_generic as _cfg_win_app_generic_providers,
    windows_event_log_channels as _cfg_win_channels,
)
from .utils import _log, _debug
from .decoders import (
    _BINARY_EXTENSIONS, _sanitize_binary_line,
    _decode_pcap_pure_python, _decode_pcap_via_tshark, _tshark_available,
    _decode_etl_trace, _decode_evtx_file,
    _is_windows_eventlog_csv, _decode_eventlog_csv,
    _decode_logarchive, _decode_sqlite_rows, _decompress_log_zip,
)


# ──────────────────────────────────────────────────────────────────────────────
#  Sift's own output detection — keep us from re-analyzing previous reports
# ──────────────────────────────────────────────────────────────────────────────
#
# When the user runs Sift inside a folder that already contains a previous
# Sift run's `analysis_output/` (the GUI's default output location), every
# detection regex matches against quoted evidence in the report.txt, the
# PAC extractor matches the URLs the previous report quoted, and the
# diagnostic CSVs/HTMLs add multi-MB lines that aren't real device logs.
# The two helpers below let collect_file_logs prune both the directories
# and any loose Sift-output files at the bundle root.

_SIFT_OUTPUT_FILE_PATTERNS: Tuple[re.Pattern, ...] = tuple(
    re.compile(p, re.IGNORECASE) for p in (
        # Main reports (HTML / text / debug / trace) — the timestamp suffix
        # makes the pattern specific enough that a user's `report.html`
        # in the bundle wouldn't match.
        r"^report_.+_\d{8}_\d{6}\.html$",
        r"^report_.+_\d{8}_\d{6}\.txt$",
        r"^report_.+_\d{8}_\d{6}_debug\.log$",
        r"^report_.+_\d{8}_\d{6}_trace\.txt$",
        # Diagnostic-dir artifacts. Hash suffix is optional so both the
        # current-run versions and the snapshot copies match.
        r"^phase_log(?:-[a-f0-9]+)?\.txt$",
        r"^tracemalloc_top(?:-[a-f0-9]+)?\.txt$",
        r"^rss_timeline(?:-[a-f0-9]+)?\.csv$",
        r"^rss_timeline(?:-[a-f0-9]+)?\.html$",
        r"^source_stats(?:-[a-f0-9]+)?\.csv$",
    )
)


def _is_sift_output_dir(name: str) -> bool:
    """True if a directory name is one of Sift's own output containers
    (`analysis_output/`, `*_diagnostic/`, `*_diagnostic_gui/`). Pruning
    these from the walk prevents re-analyzing previous report content."""
    if name == "analysis_output":
        return True
    if name.endswith("_diagnostic") or name.endswith("_diagnostic_gui"):
        return True
    return False


def _is_sift_output_file(basename: str) -> bool:
    """True if a filename matches any of Sift's own output naming patterns
    (main reports, debug / trace logs, diagnostic CSVs, etc.)."""
    return any(p.match(basename) for p in _SIFT_OUTPUT_FILE_PATTERNS)


# Recognized timestamp prefixes — used by _join_wrapped_lines to detect
# whether a physical line is the start of a new logical event (carries a
# timestamp) or a continuation of the previous one (no timestamp).
_LINE_TIMESTAMP_RE = re.compile(
    r"^\s*(?:"
    r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}"     # 2026-04-27 12:44:24
    r"|\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}" # 04/27/2026 12:44:24
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}" # Apr 27 12:44:24 (syslog)
    r"|\[[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}" # [Apr 27 12:44:24]
    r"|\d{2}:\d{2}:\d{2}\.\d+"                     # bare HH:MM:SS.ffffff
    r"|<\d+>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"  # RFC 5424 syslog: <pri>ISO
    r")"
)


# ──────────────────────────────────────────────────────────────────────────────
#  PRODUCT VERSION DETECTION
# ──────────────────────────────────────────────────────────────────────────────

def _get_product_version() -> str:
    """Detect the installed product version using product.yaml config (cross-platform)."""
    ver_cfg = version_detection_config()
    product = _cfg_product_name()
    plat = sys.platform.lower()

    # macOS detection
    if plat == "darwin":
        mac_cfg = ver_cfg.get("macos", {})
        for path in mac_cfg.get("plist_paths", []):
            if os.path.exists(path):
                plist_key = mac_cfg.get("plist_key", "CFBundleShortVersionString")
                try:
                    r = subprocess.run(
                        ["/usr/libexec/PlistBuddy", "-c",
                         f"Print {plist_key}", path],
                        capture_output=True, text=True, timeout=5,
                    )
                    if r.returncode == 0 and r.stdout.strip():
                        return r.stdout.strip()
                except Exception:
                    pass
                try:
                    r = subprocess.run(
                        ["defaults", "read", path, plist_key],
                        capture_output=True, text=True, timeout=5,
                    )
                    if r.returncode == 0 and r.stdout.strip():
                        return r.stdout.strip()
                except Exception:
                    pass

    # Windows detection
    elif plat == "win32" or plat.startswith("win"):
        win_cfg = ver_cfg.get("windows", {})
        reg_value = win_cfg.get("registry_value", "version")
        for reg_path in win_cfg.get("registry_paths", []):
            try:
                import winreg
                hive_str, subkey = reg_path.split("\\", 1)
                hive = getattr(winreg, hive_str, winreg.HKEY_LOCAL_MACHINE)
                key = winreg.OpenKey(hive, subkey)
                ver, _ = winreg.QueryValueEx(key, reg_value)
                if ver:
                    return str(ver)
            except Exception:
                pass

    # Linux detection
    else:
        linux_cfg = ver_cfg.get("linux", {})
        # Check version file first
        ver_file = linux_cfg.get("version_file", "")
        if ver_file and os.path.isfile(ver_file):
            try:
                with open(ver_file) as f:
                    return f.read().strip()
            except Exception:
                pass
        # Try dpkg/rpm
        for pkg_name in linux_cfg.get("package_names", []):
            try:
                r = subprocess.run(
                    ["dpkg", "-l"],
                    capture_output=True, text=True, timeout=5,
                )
                if r.returncode == 0:
                    for line in r.stdout.splitlines():
                        if pkg_name.lower() in line.lower():
                            parts = line.split()
                            if len(parts) >= 3:
                                return parts[2]
            except Exception:
                pass
            try:
                r = subprocess.run(
                    ["rpm", "-qa"],
                    capture_output=True, text=True, timeout=5,
                )
                if r.returncode == 0:
                    for line in r.stdout.splitlines():
                        if pkg_name.lower() in line.lower():
                            return line
            except Exception:
                pass

    return f"Unknown ({product} not installed or version undetectable)"


# Backward-compatible alias
def _get_zscaler_version() -> str:
    return _get_product_version()


# ──────────────────────────────────────────────────────────────────────────────
#  SYSTEM INFORMATION
# ──────────────────────────────────────────────────────────────────────────────

class SystemInfo:
    """Cached OS / target-product system metadata (cross-platform).

    `zscaler_ver` is kept as the attribute name for backward compatibility with
    templates and other code paths; it holds the installed version of whatever
    product.yaml points at (detected via `version_detection_config()`).
    """

    def __init__(self, offline: bool = False, analyze_dir: Optional[str] = None) -> None:
        self.offline = offline
        self.hostname: str = self._run("hostname") or "unknown"
        self.os_name: str = ""
        self.os_version: str = ""
        self.zscaler_ver: str = ""
        self.generated_at: str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._detect_os()
        self.zscaler_ver = _get_zscaler_version()

    # Backward compat
    @property
    def macos_ver(self) -> str: return self.os_version
    @property
    def macos_name(self) -> str: return self.os_name

    def _detect_os(self) -> None:
        plat = sys.platform.lower()
        if plat == "darwin":
            self.os_name = self._run("sw_vers", "-productName") or "macOS"
            self.os_version = self._run("sw_vers", "-productVersion") or "unknown"
        elif plat == "win32" or plat.startswith("win"):
            import platform as _plat
            self.os_name = "Windows"
            self.os_version = _plat.version()
        else:
            self.os_name = "Linux"
            ver = self._run("lsb_release", "-ds")
            if not ver:
                try:
                    with open("/etc/os-release", "r") as f:
                        for line in f:
                            if line.startswith("PRETTY_NAME="):
                                ver = line.split("=", 1)[1].strip().strip('"')
                                break
                except Exception:
                    pass
            self.os_version = ver or "unknown"

    @staticmethod
    def _run(*args: str) -> str:
        try:
            r = subprocess.run(list(args), capture_output=True, text=True, timeout=10)
            return r.stdout.strip() if r.returncode == 0 else ""
        except Exception:
            return ""


# ──────────────────────────────────────────────────────────────────────────────
#  LOG COLLECTION
# ──────────────────────────────────────────────────────────────────────────────

class LogCollector:
    def __init__(
        self,
        log_dir: Optional[str] = None,
        hours: float = 24,
        verbose: bool = False,
        include_debug: bool = False,
        unified_timeout: int = 60,
        skip_mtime_filter: bool = False,
        max_lines: Optional[int] = None,
        time_start: Optional[datetime.datetime] = None,
        time_end: Optional[datetime.datetime] = None,
    ) -> None:
        self.log_dir = log_dir
        self.hours = hours
        self.verbose = verbose
        self.include_debug = include_debug
        self.unified_timeout = unified_timeout
        self.skip_mtime_filter = skip_mtime_filter
        self.max_lines: Optional[int] = max_lines if max_lines and max_lines > 0 else None
        # Absolute time range (overrides hours-based relative window)
        self.time_start: Optional[datetime.datetime] = time_start
        self.time_end: Optional[datetime.datetime] = time_end
        self.found_log_dir: Optional[str] = None
        self.log_files: List[str] = []
        self.lines: List[Tuple[str, str]] = []          # (source_path, line) from files
        self.unified_lines: List[Tuple[str, str]] = []  # (source_label, line) from syslog
        self.errors: List[str] = []
        # Window actually applied during filter_lines_by_timestamp(). Other
        # consumers (master timeline, trace-event filter) read these to clip
        # their own data to the same range. Both None = no window applied.
        self.applied_window_start: Optional[datetime.datetime] = None
        self.applied_window_end: Optional[datetime.datetime] = None

    @property
    def effective_cutoff(self) -> datetime.datetime:
        """Return the effective start-of-window timestamp for mtime filtering."""
        if self.time_start:
            return self.time_start
        return datetime.datetime.now() - datetime.timedelta(hours=self.hours)

    @property
    def effective_end(self) -> Optional[datetime.datetime]:
        """Return the effective end-of-window timestamp, or None for 'now'."""
        return self.time_end

    @property
    def cutoff_str_for_syslog(self) -> str:
        """Return the start timestamp formatted for macOS 'log show --start' / journalctl."""
        return self.effective_cutoff.strftime("%Y-%m-%d %H:%M:%S")

    @property
    def end_str_for_syslog(self) -> Optional[str]:
        """Return the end timestamp formatted for syslog queries, or None."""
        if self.time_end:
            return self.time_end.strftime("%Y-%m-%d %H:%M:%S")
        return None

    def _vprint(self, msg: str) -> None:
        if self.verbose:
            _log(f"  [collector] {msg}")

    @staticmethod
    def _resolve_log_path(path: str) -> str:
        """Normalize user home, symlinks, and redundant path segments."""
        expanded = os.path.expanduser(path.strip())
        try:
            return os.path.realpath(expanded)
        except OSError:
            return expanded

    def find_log_dir(self) -> bool:
        if self.log_dir:
            resolved = self._resolve_log_path(self.log_dir)
            if not os.path.exists(resolved):
                self.errors.append(
                    f"Log directory does not exist: {resolved!r} (from --log-dir)"
                )
                return False
            if not os.path.isdir(resolved):
                self.errors.append(
                    f"Log path is not a directory: {resolved!r} (from --log-dir)"
                )
                return False
            if not os.access(resolved, os.R_OK | os.X_OK):
                self.errors.append(
                    f"Log directory is not readable/traversable: {resolved!r} "
                    "(try running with sudo or granting Full Disk Access)"
                )
                return False
            self.found_log_dir = resolved
            self._vprint(f"Using {_cfg_product_name()} log directory (--log-dir): {resolved}")
            return True

        # Auto-detect: first standard path that exists and is readable
        for d in get_log_dirs_for_platform():
            candidate = self._resolve_log_path(d)
            if os.path.isdir(candidate) and os.access(candidate, os.R_OK | os.X_OK):
                self.found_log_dir = candidate
                self._vprint(f"Found {_cfg_product_name()} log directory (auto-detect): {candidate}")
                return True
        return False

    @staticmethod
    @staticmethod
    def _join_wrapped_lines(raw_lines: List[str],
                             max_join_len: int = 32768) -> List[str]:
        """Merge continuation lines (no timestamp prefix) into their parent.

        ZScaler / DART / netsh logs often emit a single logical event as one
        very long line that gets wrapped across many physical newlines when
        written to disk. The wrapped continuations have no timestamp prefix
        — only the FIRST physical line carries it. Without merging, the
        continuations become orphan events with no temporal context, and
        downstream operators (evidence_window, the `unresolved` operator,
        the master timeline) can't reason about them.

        Heuristic: a line is a continuation if it doesn't start with one of
        the recognized timestamp shapes:
          • 2026-04-27 12:44:24[.123456][(±HH:MM)]   ZScaler / ISO 8601
          • 04/27/2026 12:44:24                       Windows
          • Apr 27 12:44:24                           syslog
          • [Apr 27 12:44:24]                         bracketed syslog

        Continuations are appended to the previous line with a space
        separator. Capped at `max_join_len` to avoid pathological cases.
        Idempotent: lines that already have timestamps pass through.
        """
        out: List[str] = []
        for line in raw_lines:
            if not line:
                continue
            stripped = line.lstrip()
            if (out and not _LINE_TIMESTAMP_RE.match(stripped)
                    and len(out[-1]) + len(stripped) + 1 < max_join_len):
                # Continuation — append to previous line. Keep a single
                # space separator so the joined text reads cleanly.
                out[-1] = out[-1].rstrip() + " " + stripped
            else:
                out.append(line)
        return out

    def _process_single_file(
        filepath: str, include_debug: bool
    ) -> Tuple[str, List[Tuple[str, str]], Optional[str]]:
        """Process a single log file and return (filepath, lines, error_or_None).

        This is a static method so it can be dispatched to a thread/process pool
        without pickling the entire LogCollector instance.
        """
        result_lines: List[Tuple[str, str]] = []
        fname = os.path.basename(filepath)
        _ext = os.path.splitext(filepath)[1].lower()

        try:
            # Packet captures (not .etl — those go through ETL decoder below)
            if _ext in (".pcap", ".pcapng", ".cap"):
                decoded = _decode_pcap_via_tshark(filepath)
                for line in decoded:
                    result_lines.append((filepath, line))
                return filepath, result_lines, None

            # Windows ETW trace (.etl) — netsh trace, WLAN diagnostic, etc.
            if _ext == ".etl":
                decoded = _decode_etl_trace(filepath)
                for line in decoded:
                    result_lines.append((filepath, line))
                return filepath, result_lines, None

            # Windows Event Log binary
            if _ext == ".evtx":
                decoded = _decode_evtx_file(filepath)
                for line in decoded:
                    result_lines.append((filepath, line))
                return filepath, result_lines, None

            # CSV Event Log exports
            if _ext == ".csv" and _is_windows_eventlog_csv(filepath):
                decoded = _decode_eventlog_csv(filepath)
                for line in decoded:
                    result_lines.append((filepath, line))
                return filepath, result_lines, None

            # macOS log archive
            if _ext == ".logarchive":
                decoded = _decode_logarchive(filepath)
                for line in decoded:
                    result_lines.append((filepath, line))
                return filepath, result_lines, None

            # SQLite databases
            if _ext in (".db", ".sqlite", ".sqlite3"):
                decoded = _decode_sqlite_rows(filepath)
                for line in decoded:
                    result_lines.append((filepath, line))
                return filepath, result_lines, None

            # Compressed log archives (.log.zip and _log.zip)
            # ZSA uses *_log.zip naming (underscore), not *.log.zip (dot)
            if filepath.endswith(".log.zip") or filepath.endswith("_log.zip") or (
                _ext == ".zip" and "log" in fname.lower()
            ):
                decoded = _decompress_log_zip(filepath, include_debug)
                # Join wrapped continuations into their timestamped parent
                # so multi-line events (TrayPolicy JSON dumps, large payload
                # logs) keep their context.
                decoded = LogCollector._join_wrapped_lines(decoded)
                for line in decoded:
                    result_lines.append((filepath, line))
                return filepath, result_lines, None

            # macOS .snapshot files
            if _ext == ".snapshot":
                with open(filepath, "r", errors="replace") as f:
                    for line in f:
                        line = line.rstrip()
                        if not line:
                            continue
                        line = _sanitize_binary_line(line)
                        if line:
                            result_lines.append((filepath, line))
                return filepath, result_lines, None

            # macOS .diag files
            if _ext == ".diag":
                with open(filepath, "r", errors="replace") as f:
                    for line in f:
                        line = line.rstrip()
                        if not line:
                            continue
                        line = _sanitize_binary_line(line)
                        if line:
                            result_lines.append((filepath, line))
                return filepath, result_lines, None

            # Encrypted Zscaler config files — skip
            if _ext in (".ztc",):
                return filepath, [], None

            # Other archives - skip
            if _ext in (".zip", ".tar", ".plist", ".bin", ".dat"):
                return filepath, [], None

            # Text file processing
            opener = (
                gzip.open(filepath, "rt", errors="replace")
                if filepath.endswith(".gz")
                else open(filepath, "r", errors="replace")
            )
            # First pass: collect raw lines so the wrapped-line joiner can
            # merge continuations into their timestamped parent. Second
            # pass: filter (DEBUG / blank / sanitize) and emit.
            raw: List[str] = []
            with opener as f:
                for line in f:
                    line = line.rstrip()
                    if not line:
                        continue
                    line = _sanitize_binary_line(line)
                    if line:
                        raw.append(line)
            # Join wrapped continuations into their parent (preserves
            # timestamp + multi-line event context for downstream operators)
            raw = LogCollector._join_wrapped_lines(raw)
            for line in raw:
                if not include_debug and re.search(r'\bDEBUG\b', line):
                    continue
                result_lines.append((filepath, line))
            return filepath, result_lines, None

        except PermissionError:
            return filepath, result_lines, (
                f"Permission denied reading {filepath} "
                "(grant Full Disk Access or run with sudo)"
            )
        except Exception as e:
            return filepath, result_lines, f"Could not process {filepath}: {e}"

    def collect_file_logs(self) -> None:
        if not self.found_log_dir:
            return
        cutoff = self.effective_cutoff
        end_time = self.effective_end
        seen_paths: Set[str] = set()
        # Content-identity dedupe: catches sibling-directory copies like
        # "Zscaler-2026-04-28-14-32-40/" + "Zscaler-2026-04-28-14-32-40 copy/"
        # which realpath sees as two distinct paths but contain identical
        # files. Key is (basename, size, int(mtime)) — cheap to compute,
        # collisions virtually impossible for log archives.
        seen_content: Set[tuple] = set()
        skipped_mtime = 0
        skipped_dup = 0
        skipped_dup_content = 0
        skipped_binary = 0

        # First pass: discover all candidate files
        _log(f"  Scanning directory: {self.found_log_dir}")
        _log(f"  Matching {len(LOG_FILE_PATTERNS)} glob patterns...")

        # Build list of directories to scan: full recursive tree under the
        # log root on all OSes. Prune Sift's own output directories so a
        # re-run inside the bundle folder doesn't re-analyze the previous
        # report's `analysis_output/` or `*_diagnostic*/` artifacts (those
        # contain quoted log evidence that pollutes detection results,
        # and their per-line files like rss_timeline.csv aren't real
        # device logs anyway).
        scan_dirs: List[str] = []
        skipped_self_dirs: List[str] = []
        try:
            for root, dirs, _ in os.walk(self.found_log_dir, followlinks=False):
                # Mutate `dirs` in place to prune the walk.
                pruned: List[str] = []
                kept: List[str] = []
                for d in dirs:
                    if _is_sift_output_dir(d):
                        pruned.append(os.path.join(root, d))
                    else:
                        kept.append(d)
                dirs[:] = kept
                if pruned:
                    skipped_self_dirs.extend(pruned)
                scan_dirs.append(root)
        except OSError as e:
            self.errors.append(f"Could not scan subdirectories of {self.found_log_dir}: {e}")

        if skipped_self_dirs:
            _log(f"  Skipping {len(skipped_self_dirs)} previous-Sift-output director"
                 f"{'y' if len(skipped_self_dirs) == 1 else 'ies'} "
                 f"(analysis_output/, *_diagnostic*/)")
            for d in skipped_self_dirs[:5]:
                self._vprint(f"  pruned: {d}")
        _log(f"  Scanning {len(scan_dirs)} director{'y' if len(scan_dirs) == 1 else 'ies'} (including subdirectories)...")

        for scan_dir in scan_dirs:
            for pattern in LOG_FILE_PATTERNS:
                full_pattern = os.path.join(scan_dir, pattern)
                for filepath in glob.glob(full_pattern):
                    real = os.path.realpath(filepath)
                    if real in seen_paths:
                        skipped_dup += 1
                        continue
                    seen_paths.add(real)

                    # Content-identity dedupe (handles sibling "X copy/"
                    # directories that contain the same files as "X/").
                    try:
                        st = os.stat(filepath)
                        content_key = (
                            os.path.basename(filepath),
                            st.st_size,
                            int(st.st_mtime),
                        )
                    except OSError:
                        content_key = None
                    if content_key is not None:
                        if content_key in seen_content:
                            skipped_dup_content += 1
                            self._vprint(
                                f"Skipped (content dup): {filepath} "
                                f"(same basename+size+mtime as a previously-seen file)"
                            )
                            continue
                        seen_content.add(content_key)

                    if not self.skip_mtime_filter:
                        try:
                            mtime = datetime.datetime.fromtimestamp(os.path.getmtime(filepath))
                        except OSError:
                            continue
                        if mtime < cutoff:
                            skipped_mtime += 1
                            self._vprint(f"Skipped (too old): {os.path.basename(filepath)}")
                            continue
                        if end_time and mtime > end_time:
                            skipped_mtime += 1
                            self._vprint(f"Skipped (after end): {os.path.basename(filepath)}")
                            continue

                    # Skip Sift's own output files (left loose at the bundle
                    # root rather than inside an analysis_output/ folder).
                    if _is_sift_output_file(os.path.basename(filepath)):
                        self._vprint(
                            f"Skipped (sift output): {os.path.basename(filepath)}")
                        continue

                    self.log_files.append(filepath)

        total_files = len(self.log_files)
        _log(f"  Found {total_files} file(s) to process"
             f" (skipped {skipped_mtime} old, {skipped_dup} duplicate"
             + (f", {skipped_dup_content} content-duplicate" if skipped_dup_content else "")
             + ")")

        if total_files == 0:
            if self.found_log_dir and not self.log_files:
                if self.time_start:
                    range_desc = (
                        f"time range {self.time_start.strftime('%Y-%m-%d %H:%M')}"
                        f" → {self.time_end.strftime('%Y-%m-%d %H:%M') if self.time_end else 'now'}"
                    )
                else:
                    range_desc = f"last {self.hours}h mtime filter"
                self.errors.append(
                    f"No {_cfg_product_name()} log files matched patterns in {self.found_log_dir!r} "
                    f"({range_desc} may exclude older rotated logs)."
                )
            return

        # Determine optimal worker count
        max_workers = min(total_files, max(1, multiprocessing.cpu_count() or 4))
        _log(f"  Processing {total_files} file(s) with {max_workers} parallel worker(s)...")

        # Classify files for logging (quick pass, no I/O).
        # .plist, .reg, .ips, .crash, .har, .wer, .dmp/.mdmp, .nettrace,
        # .tracev3 are NOT skipped — they go through the trace parser
        # pipeline via _EXT_PARSERS. .ztc remains skipped (encrypted
        # config); generic .zip/.tar continue to skip (only .log.zip /
        # _log.zip are special-cased above).
        skip_exts = {".ztc", ".zip", ".tar", ".bin", ".dat"}
        processable = []
        for fp in self.log_files:
            ext = os.path.splitext(fp)[1].lower()
            fname = os.path.basename(fp)
            if ext in (".ztc",):
                _log(f"  Skipping encrypted config: {fname}")
                skipped_binary += 1
            elif ext in skip_exts and not fp.endswith(".log.zip") and not fp.endswith("_log.zip"):
                _log(f"  Skipping binary: {fname}")
                skipped_binary += 1
            else:
                processable.append(fp)

        # Parallel file processing via thread pool
        completed = 0
        reached_limit = False
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            future_map = {
                pool.submit(
                    LogCollector._process_single_file,
                    fp,
                    self.include_debug,
                ): fp
                for fp in processable
            }
            for future in concurrent.futures.as_completed(future_map):
                fp = future_map[future]
                completed += 1
                fname = os.path.basename(fp)
                fsize = 0
                try:
                    fsize = os.path.getsize(fp)
                except OSError:
                    pass
                size_str = (
                    f"{fsize / 1048576:.1f}MB" if fsize > 1048576
                    else f"{fsize / 1024:.0f}KB" if fsize > 1024
                    else f"{fsize}B"
                )
                if self.max_lines is not None and len(self.lines) + len(self.unified_lines) >= self.max_lines:
                    # Hard cap reached; ignore further results but let workers finish.
                    if not reached_limit:
                        reached_limit = True
                        self.errors.append(
                            f"Max line limit reached (max_lines={self.max_lines}); "
                            "additional log lines were not scanned."
                        )
                        _log(
                            f"  ⚠  Max line limit reached at {self.max_lines:,} lines — "
                            "remaining files will be skipped from analysis."
                        )
                    _log(f"  [{completed}/{len(processable)}] - {fname} ({size_str}) → skipped (line cap)")
                    continue
                try:
                    _filepath, file_lines, error = future.result()
                    if error:
                        self.errors.append(error)
                        _log(f"  [{completed}/{len(processable)}] ✗ {fname} ({size_str}) — {error[:80]}")
                    elif file_lines:
                        # Respect global max_lines cap when aggregating results.
                        if self.max_lines is not None:
                            remaining = self.max_lines - (len(self.lines) + len(self.unified_lines))
                            if remaining <= 0:
                                if not reached_limit:
                                    reached_limit = True
                                    self.errors.append(
                                        f"Max line limit reached (max_lines={self.max_lines}); "
                                        "additional log lines were not scanned."
                                    )
                                    _log(
                                        f"  ⚠  Max line limit reached at {self.max_lines:,} lines — "
                                        "remaining files will be skipped from analysis."
                                    )
                                _log(f"  [{completed}/{len(processable)}] - {fname} ({size_str}) → skipped (line cap)")
                                continue
                            if len(file_lines) > remaining:
                                self.lines.extend(file_lines[:remaining])
                                if not reached_limit:
                                    reached_limit = True
                                    self.errors.append(
                                        f"Max line limit reached (max_lines={self.max_lines}); "
                                        "additional log lines were not scanned."
                                    )
                                    _log(
                                        f"  ⚠  Max line limit reached at {self.max_lines:,} lines — "
                                        "further lines will be truncated."
                                    )
                                _log(
                                    f"  [{completed}/{len(processable)}] ✓ {fname} ({size_str}) → "
                                    f"{remaining:,} lines (truncated at cap)"
                                )
                            else:
                                self.lines.extend(file_lines)
                                _log(
                                    f"  [{completed}/{len(processable)}] ✓ {fname} ({size_str}) → "
                                    f"{len(file_lines):,} lines"
                                )
                        else:
                            # No max_lines cap — add all lines
                            self.lines.extend(file_lines)
                            _log(
                                f"  [{completed}/{len(processable)}] ✓ {fname} ({size_str}) → "
                                f"{len(file_lines):,} lines"
                            )
                    else:
                        _log(f"  [{completed}/{len(processable)}] - {fname} ({size_str}) → 0 lines")
                except Exception as e:
                    self.errors.append(f"Worker error for {fp}: {e}")
                    _log(f"  [{completed}/{len(processable)}] ✗ {fname} — worker error: {e}")

        if skipped_binary:
            _log(f"  Skipped {skipped_binary} non-readable file(s) (encrypted/binary)")

        # Diagnostic trace hook (no-op when --diagnostic not in use).
        try:
            from .diagnostic import get_tracer as _get_tracer
            _tr = _get_tracer()
            if _tr:
                _tr.note(
                    f"collect_file_logs done: {len(self.lines):,} lines "
                    f"from {len(self.log_files)} files"
                )
                _tr.phase("collection_complete")
        except Exception:
            pass

    def collect_unified_logs(self) -> None:
        """Query system logs for product and network-related events (cross-platform).

        Predicates / provider names / journal units all come from
        `product.yaml:system_log_queries`.
        """
        plat = sys.platform.lower()
        if plat == "darwin":
            self._collect_macos_unified_logs()
        elif plat == "win32" or plat.startswith("win"):
            self._collect_windows_event_logs()
        else:
            self._collect_linux_journal_logs()

    def _collect_macos_unified_logs(self) -> None:
        """Query macOS unified log system for product and network-related events."""
        start_str = self.cutoff_str_for_syslog
        end_str = self.end_str_for_syslog

        # Build product-specific process query from config
        procs = _cfg_process_names()
        proc_predicates = " OR ".join(f'process == "{p}"' for p in procs) if procs else ""

        # Custom predicate from product.yaml (e.g. 'subsystem CONTAINS "com.zscaler"')
        sys_log_cfg = _cfg_system_log_queries()
        custom_predicate = sys_log_cfg.get("macos_unified", {}).get("predicate", "")

        queries = []
        if proc_predicates:
            queries.append(proc_predicates)
        if custom_predicate and custom_predicate != proc_predicates:
            queries.append(custom_predicate)
        # Generic OS queries (network/power/wifi/DNS) — sourced from
        # product.yaml with sensible defaults baked into product_config.
        queries.extend(_cfg_macos_generic_predicates())

        for query in queries:
            cmd = [
                "log", "show",
                "--start", start_str,
            ]
            if end_str:
                cmd.extend(["--end", end_str])
            cmd.extend([
                "--predicate", query,
                "--style", "syslog",
                "--info",
            ])
            self._vprint(f"Querying unified log: {query[:60]}...")
            try:
                result = subprocess.run(
                    cmd, capture_output=True, text=True,
                    timeout=self.unified_timeout
                )
                if result.returncode != 0:
                    stderr_msg = (result.stderr or "").strip()
                    if "requires" in stderr_msg.lower() or "denied" in stderr_msg.lower() or "authorization" in stderr_msg.lower():
                        self._vprint("  → access restricted; retrying without --info flag")
                        cmd_no_info = [c for c in cmd if c != "--info"]
                        try:
                            result = subprocess.run(
                                cmd_no_info, capture_output=True, text=True,
                                timeout=self.unified_timeout
                            )
                        except Exception:
                            pass

                if result.returncode != 0:
                    err = (result.stderr or "").strip() or "no stderr"
                    if result.stdout.strip():
                        pass
                    else:
                        self.errors.append(
                            f"Unified log query failed (exit {result.returncode}): "
                            f"{query[:48]}... — {err[:200]}"
                        )
                        continue

                if result.stdout:
                    for line in result.stdout.splitlines():
                        if not line.strip():
                            continue
                        if self.max_lines is not None and len(self.lines) + len(self.unified_lines) >= self.max_lines:
                            self.errors.append(
                                f"Max line limit reached (max_lines={self.max_lines}); "
                                "additional system log lines were not scanned."
                            )
                            _log(
                                f"  ⚠  Max line limit reached at {self.max_lines:,} lines — "
                                "remaining unified log entries will be skipped."
                            )
                            return
                        self.unified_lines.append(("unified_log", line))

            except subprocess.TimeoutExpired:
                self.errors.append(
                    f"Unified log query timed out ({self.unified_timeout}s) for: {query[:60]}"
                )
            except FileNotFoundError:
                self.errors.append("'log' command not found — is this macOS?")
                break
            except Exception as e:
                self.errors.append(f"Unified log query error: {e}")

    def _collect_windows_event_logs(self) -> None:
        """Query Windows Event Log via wevtutil, including WLAN-AutoConfig and DNS Client."""
        try:
            # Build time filter for the analysis window.
            # If an absolute time range is set, use ISO 8601 absolute timestamps;
            # otherwise fall back to the relative timediff approach.
            if self.time_start:
                # wevtutil XPath supports ISO 8601 timestamps in TimeCreated
                start_iso = self.effective_cutoff.strftime("%Y-%m-%dT%H:%M:%S")
                if self.time_end:
                    end_iso = self.time_end.strftime("%Y-%m-%dT%H:%M:%S")
                    t = (f"TimeCreated[@SystemTime >= '{start_iso}' "
                         f"and @SystemTime <= '{end_iso}']")
                else:
                    t = f"TimeCreated[@SystemTime >= '{start_iso}']"
            else:
                time_ms = int(self.hours * 3600 * 1000)
                t = f"TimeCreated[timediff(@SystemTime) <= {time_ms}]"

            # Build the query list from product.yaml (with product_config
            # defaults filling in OS-generic providers/channels). The two
            # provider-filtered queries — System and Application — get an
            # explicit provider list; the rest match all events in window.
            def _provider_query(providers: List[str]) -> str:
                if not providers:
                    return f"*[System[{t}]]"
                provs = " or ".join(f"@Name='{p}'" for p in providers)
                return f"*[System[(Provider[{provs}]) and {t}]]"

            wel_cfg = _cfg_system_log_queries().get("windows_event_log", {})
            app_product_providers = list(wel_cfg.get("provider_names", []))
            app_generic_providers = _cfg_win_app_generic_providers()

            logs_to_query = [
                # System: network/power/driver/service events filtered to the
                # provider list defined in product.yaml (defaults: generic
                # Windows networking and power providers).
                ("System", _provider_query(_cfg_win_system_providers())),
                # Application: product-specific providers + generic ones
                # (.NET Runtime, Application Error, Windows Error Reporting).
                ("Application", _provider_query(
                    app_product_providers + app_generic_providers
                )),
            ] + [
                # All other channels: every event in the time window.
                # Channel list (WLAN/NlaSvc/DNS/DHCP/NCSI/etc.) comes from
                # product.yaml; products with extra channels (e.g. Intune
                # MDM diagnostics) append to it there rather than editing
                # the engine.
                (channel, f"*[System[{t}]]")
                for channel in _cfg_win_channels()
            ]
            for log_name, query in logs_to_query:
                self._vprint(f"Querying {log_name} Event Log...")
                try:
                    result = subprocess.run(
                        ['wevtutil', 'qe', log_name, '/q:' + query,
                         '/f:text', '/c:2000'],
                        capture_output=True, text=True,
                        timeout=self.unified_timeout,
                        encoding="utf-8", errors="replace",
                    )
                    if result.returncode == 0 and result.stdout:
                        count = 0
                        for line in result.stdout.splitlines():
                            if not line.strip():
                                continue
                            if self.max_lines is not None and len(self.lines) + len(self.unified_lines) >= self.max_lines:
                                self.errors.append(
                                    f"Max line limit reached (max_lines={self.max_lines}); "
                                    "additional system log lines were not scanned."
                                )
                                _log(
                                    f"  ⚠  Max line limit reached at {self.max_lines:,} lines — "
                                    "remaining Event Log entries will be skipped."
                                )
                                return
                            self.unified_lines.append(("event_log", line))
                            count += 1
                        if count > 0:
                            self._vprint(f"  → {count:,} lines from {log_name}")
                    elif result.returncode != 0:
                        err = (result.stderr or "").strip()
                        if "not found" not in err.lower() and "access" not in err.lower():
                            self._vprint(f"  → {log_name}: exit {result.returncode}")
                except subprocess.TimeoutExpired:
                    self.errors.append(
                        f"Event Log query timed out ({self.unified_timeout}s) for: {log_name}"
                    )
                except FileNotFoundError:
                    self.errors.append("wevtutil not found — cannot query Windows Event Logs")
                    return
                except Exception as e:
                    self.errors.append(f"Windows Event Log query error for {log_name}: {e}")
        except Exception as e:
            self.errors.append(f"Windows Event Log collection error: {e}")

    def _collect_linux_journal_logs(self) -> None:
        """Query Linux systemd journal for product, network, and security events."""
        cutoff_str = self.cutoff_str_for_syslog
        end_str = self.end_str_for_syslog

        # Build base args: --since is always present; --until only if an end time is set
        base_time_args = ['--since', cutoff_str]
        if end_str:
            base_time_args.extend(['--until', end_str])

        # Build unit filters from product config
        linux_cfg = _cfg_system_log_queries().get("linux_journal", {})
        unit_filters = linux_cfg.get("units", ["zscaler*"])
        grep_pats = linux_cfg.get("grep_patterns", ["zscaler"])
        grep_str = "|".join(grep_pats) if grep_pats else "error"

        # Build unit args: -u unit1 -u unit2 ...
        unit_args = []
        for u in unit_filters:
            unit_args.extend(['-u', u])

        # Query journalctl with product and network-related unit filters
        journal_queries = [
            # General journal (product + network units, capped by max_lines)
            ['journalctl'] + base_time_args + ['--no-pager', '-a']
             + unit_args + ['-u', 'NetworkManager', '-u', 'systemd-resolved',
             '-u', 'systemd-networkd', '-u', 'wpa_supplicant'],
            # SELinux/AppArmor denials (AVC messages)
            ['journalctl'] + base_time_args + ['--no-pager', '-a',
             '-g', f'avc:|apparmor.*DENIED|{grep_str}'],
            # D-Bus / Polkit authorization failures
            ['journalctl'] + base_time_args + ['--no-pager', '-a',
             '-u', 'polkit', '-u', 'dbus', '-g', f'{grep_str}|authorization'],
            # Firewall-related (iptables/nftables)
            ['journalctl'] + base_time_args + ['--no-pager', '-a',
             '-t', 'kernel', '-g', f'iptables|nftables|DROP|REJECT|tun0|{grep_str}'],
        ]

        for query_cmd in journal_queries:
            label = "journal"
            if '-u' in query_cmd and 'zscaler*' in query_cmd:
                label = "journal_zscaler"
            elif '-g' in query_cmd and 'avc:' in str(query_cmd):
                label = "journal_security"
            elif '-u' in query_cmd and 'polkit' in query_cmd:
                label = "journal_dbus"
            elif '-t' in query_cmd and 'kernel' in query_cmd:
                label = "journal_firewall"

            try:
                self._vprint(f"Querying journal: {' '.join(query_cmd[4:7])}...")
                result = subprocess.run(
                    query_cmd, capture_output=True, text=True,
                    timeout=self.unified_timeout
                )
                if result.returncode == 0 and result.stdout:
                    for line in result.stdout.splitlines():
                        if not line.strip():
                            continue
                        if self.max_lines is not None and len(self.lines) + len(self.unified_lines) >= self.max_lines:
                            self.errors.append(
                                f"Max line limit reached (max_lines={self.max_lines}); "
                                "additional system log lines were not scanned."
                            )
                            _log(
                                f"  ⚠  Max line limit reached at {self.max_lines:,} lines — "
                                "remaining journal entries will be skipped."
                            )
                            return
                        self.unified_lines.append((label, line))
            except FileNotFoundError:
                self.errors.append("journalctl not found — systemd journal unavailable")
                break
            except subprocess.TimeoutExpired:
                self.errors.append(f"Journal query timed out ({self.unified_timeout}s)")
            except Exception as e:
                self.errors.append(f"Journal query error: {e}")

        # Also check /var/log/audit/audit.log directly for SELinux denials
        audit_log = "/var/log/audit/audit.log"
        if os.path.isfile(audit_log) and os.access(audit_log, os.R_OK):
            self._vprint("Reading SELinux audit log...")
            try:
                with open(audit_log, "r", errors="replace") as f:
                    for line in f:
                        line = line.rstrip()
                        if not line:
                            continue
                        if any(kw in line.lower() for kw in ("zscaler", "zsa", "denied")):
                            self.unified_lines.append(("audit_log", line))
            except Exception as e:
                self.errors.append(f"Audit log read error: {e}")

    def filter_lines_by_timestamp(self) -> int:
        """Filter collected lines by their embedded timestamp.

        Two modes:

        1. Absolute range — `time_start` set (and optionally `time_end`):
           Drop lines whose parsed timestamp falls outside [time_start, time_end].

        2. Relative hours — `time_start` not set, but we're running in offline
           mode (`skip_mtime_filter=True`, i.e. `--analyze-dir`). The
           file-mtime filter doesn't run in offline mode, so the only way
           hours-back filtering takes effect is at the line level. We anchor
           on the most-recent parseable timestamp in the bundle (call it
           `bundle_end`) and drop lines older than `bundle_end - hours`.
           Anchoring on bundle_end (rather than `now()`) is what the user
           actually means by "last 48 hours" when the bundle was captured
           weeks or months ago.

        Lines with no parseable timestamp are kept in both modes — we can't
        determine their age. Returns the number of lines dropped."""

        # Mode 1: absolute range
        if self.time_start:
            start = self.time_start
            end = self.time_end  # may be None → unbounded
        # Mode 2: hours-back, offline only.
        # `_extract_timestamp` rejects future-dated parses at the source
        # (see its docstring), so a corrupted "2126-..." string can no
        # longer anchor bundle_end a century out. We just take max() here.
        elif self.skip_mtime_filter and self.hours and self.hours < 8760:
            bundle_end: Optional[datetime.datetime] = None
            for src, line in self.lines:
                ts = _extract_timestamp(line)
                if ts and (bundle_end is None or ts > bundle_end):
                    bundle_end = ts
            for src, line in self.unified_lines:
                ts = _extract_timestamp(line)
                if ts and (bundle_end is None or ts > bundle_end):
                    bundle_end = ts
            if bundle_end is None:
                return 0  # no parseable timestamps anywhere — can't filter
            start = bundle_end - datetime.timedelta(hours=self.hours)
            end = bundle_end
        else:
            return 0  # live mode + hours: file-mtime filter already handled it

        # Cache the window for downstream consumers (master timeline, trace
        # events) so they apply the same clip without recomputing.
        self.applied_window_start = start
        self.applied_window_end = end

        def _in_window(line_tuple: Tuple[str, str]) -> bool:
            ts = _extract_timestamp(line_tuple[1])
            if ts is None:
                return True  # keep lines we can't date
            if ts < start:
                return False
            if end and ts > end:
                return False
            return True

        orig_file = len(self.lines)
        orig_unified = len(self.unified_lines)

        self.lines = [l for l in self.lines if _in_window(l)]
        self.unified_lines = [l for l in self.unified_lines if _in_window(l)]

        dropped = (orig_file - len(self.lines)) + (orig_unified - len(self.unified_lines))
        return dropped

    def all_lines(self) -> List[Tuple[str, str]]:
        return self.lines + self.unified_lines


# ──────────────────────────────────────────────────────────────────────────────
#  ISSUE DETECTOR
# ──────────────────────────────────────────────────────────────────────────────

# ──────────────────────────────────────────────────────────────────────────────
#  TIMESTAMP EXTRACTION  (multi-format parser for timeline analysis)
# ──────────────────────────────────────────────────────────────────────────────

# Pre-compiled timestamp patterns ordered by specificity
_TS_PATTERNS: List[Tuple[re.Pattern, str]] = [
    # ISO-ish with microseconds + tz offset: 2026-03-30 14:14:04.342103(-0500)
    (re.compile(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\.\d+\([+-]\d{4}\)'), "%Y-%m-%d %H:%M:%S"),
    # ISO-ish: 2026-03-30 14:14:04.342 or 2026-03-30 14:14:04
    (re.compile(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})'), "%Y-%m-%d %H:%M:%S"),
    # Windows Event CSV: 3/26/2026 10:40:02 AM
    (re.compile(r'(\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}:\d{2} [AP]M)'), "%m/%d/%Y %I:%M:%S %p"),
    # Syslog: Mar 30 14:14:04
    (re.compile(r'([A-Z][a-z]{2} \d{1,2} \d{2}:\d{2}:\d{2})'), None),  # needs year injection
    # Date/Time from .diag/.snapshot: 2026-03-29 03:16:34.570 -0500
    (re.compile(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\.\d+ [+-]\d{4}'), "%Y-%m-%d %H:%M:%S"),
]


def _extract_timestamp(line: str) -> Optional[datetime.datetime]:
    """Try to extract a timestamp from a log line. Returns datetime or None.

    Rejects parses more than 1 hour in the future. See `timeline._extract_timestamp`
    for rationale — corrupted log lines or PIDs that superficially match one of
    the patterns must not poison the bundle window calculation."""
    future_cutoff = datetime.datetime.now() + datetime.timedelta(hours=1)
    for pattern, fmt in _TS_PATTERNS:
        m = pattern.search(line)
        if m:
            try:
                if fmt:
                    ts = datetime.datetime.strptime(m.group(1), fmt)
                else:
                    # Syslog format — inject current year
                    ts = datetime.datetime.strptime(
                        f"{datetime.datetime.now().year} {m.group(1)}",
                        "%Y %b %d %H:%M:%S"
                    )
            except ValueError:
                continue
            if ts > future_cutoff:
                continue
            return ts
    return None


