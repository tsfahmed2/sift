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
import shutil
import tempfile
import zipfile
import datetime
import subprocess
import multiprocessing
import concurrent.futures
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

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
    r"\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}"  # 2026-04-27 or 2026/04/27 12:44:24
    r"|\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}" # 04/27/2026 12:44:24
    r"|\d{2}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}"       # 04/27/26 12:44:24(:123)
    r"|\((?:P\d+-)?T[0-9A-Fa-fx]+\)[^\n]{0,40}?\d{2}/\d{2}/\d{2,4}\s+\d{2}:\d{2}:\d{2}" # GlobalProtect (P123-T456)Info( 1): 04/27/26 12:44:24:123
    r"|(?:<\d+>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}" # [<pri>]Apr 27 12:44:24
    r"|\[[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}" # [Apr 27 12:44:24]
    r"|\d{2}:\d{2}:\d{2}\.\d+"                       # bare HH:MM:SS.ffffff
    r"|<\d+>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"     # RFC 5424 syslog: <pri>ISO
    r")"
)


def _line_starts_with_timestamp(line: str, extra_res: Tuple[re.Pattern, ...] = ()) -> bool:
    if _LINE_TIMESTAMP_RE.match(line):
        return True
    for rx in extra_res:
        if rx.match(line):
            return True
    return False


def _custom_line_start_res() -> Tuple[re.Pattern, ...]:
    try:
        from .product_config import timestamp_formats
        compiled = []
        for entry in timestamp_formats():
            pat = entry.get("line_start_regex") or entry.get("regex")
            if pat:
                try:
                    compiled.append(re.compile(pat))
                except re.error:
                    continue
        return tuple(compiled)
    except Exception:
        return ()


_MERGED_WARNING = "Lines merged: "
_TIME_OF_DAY_RE = re.compile(r"\d{1,2}:\d{2}:\d{2}")


def _merged_warning(filepath: str, before: List[str], n_after: int) -> Optional[str]:
    """A log whose lines carry a time but do not start with a recognised
    timestamp is merged into a few very long records, and every detection
    on it is then unreliable. Say so instead of analysing it silently.
    Multi-line records (JSON dumps, traceroute output) merge too, but their
    continuation lines carry no time and are left alone."""
    name = os.path.basename(filepath).lower()
    if not (".log" in name or name.endswith((".txt", ".csv"))):
        return None                   # crash reports, plists, JSON: merging is expected
    n_before = len(before)
    if n_before < 20 or n_after * 10 > n_before:
        return None
    extra_ts_res = _custom_line_start_res()
    n_odd = sum(1 for line in before
                if not _line_starts_with_timestamp(line, extra_ts_res) and _TIME_OF_DAY_RE.search(line[:80]))
    if n_odd * 2 < n_before:
        return None
    return (f"{_MERGED_WARNING}{os.path.basename(filepath)} has {n_before:,} lines; "
            f"{n_odd:,} carry a time but do not start with a timestamp Sift recognises, "
            f"so the file was joined into {n_after:,} record(s). Findings from this "
            "file are unreliable.")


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
                        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5,
                    )
                    if r.returncode == 0 and r.stdout.strip():
                        return r.stdout.strip()
                except Exception:
                    pass
                try:
                    r = subprocess.run(
                        ["defaults", "read", path, plist_key],
                        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5,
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
                with open(ver_file, "r", encoding="utf-8", errors="replace") as f:
                    return f.read().strip()
            except Exception:
                pass
        # Try dpkg/rpm
        for pkg_name in linux_cfg.get("package_names", []):
            try:
                r = subprocess.run(
                    ["dpkg", "-l"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5,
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
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5,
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
#  DART BUNDLE DETECTION
# ──────────────────────────────────────────────────────────────────────────────

def _is_dart_bundle(directory: str) -> bool:
    """Return True if *directory* looks like an extracted Cisco DART bundle.

    Cisco Secure Client's Diagnostic And Reporting Tool (DART) produces a ZIP
    that extracts to a directory containing two well-known sub-folders:

      macOS / Windows:
        • "Cisco Secure Client/"   — product logs (ZSA, AnyConnect, etc.)
        • "General Information/"   — OS diagnostics (unified_log.log, *.evtx,
                                      *_result.txt, etc.)

    When sift is pointed at such a directory we automatically enable offline
    analysis mode (skip mtime filter, skip live log-show/wevtutil queries).
    """
    try:
        names_lower = {n.lower() for n in os.listdir(directory)}
    except OSError:
        return False

    # Primary signal: both canonical DART sub-directories present
    if "cisco secure client" in names_lower and "general information" in names_lower:
        return True

    # Secondary signal: at least one canonical sub-directory present
    if "cisco secure client" in names_lower or "general information" in names_lower:
        return True

    # Tertiary fallback: look one level deep for the distinctive macOS unified
    # log export or Windows Event Log binary — these only appear in DART bundles.
    try:
        for entry in os.scandir(directory):
            if entry.is_dir(follow_symlinks=False):
                try:
                    for sub_entry in os.scandir(entry.path):
                        if sub_entry.is_file(follow_symlinks=False):
                            n = sub_entry.name.lower()
                            if n == "unified_log.log" or n.endswith(".evtx"):
                                return True
                except OSError:
                    continue
            else:
                n = entry.name.lower()
                if n == "unified_log.log" or n.endswith(".evtx"):
                    return True
    except OSError:
        pass

    return False


# Compiled filter patterns for the unified-log streaming reader.
# Kept at module level so they are compiled once regardless of how many
# LogCollector instances are created.

#: Lines matching this pattern are kept from the unified_log.log stream.
_UNIFIED_LOG_INCLUDE_RE: re.Pattern = re.compile(
    r'zscaler|anyconnect|acvpn|vpnagentd|com\.cisco|'
    r'launchd(?!d)|configd|IPMonitor|mDNSResponder|'
    r'powerd|networkd|networkextension|com\.apple\.network|'
    r'utun\d|ppp\d|'
    r'CiscoSecureClient|ZSATunnel|ZSAService|ZSATray|'
    r'socketfilter|pktfilter|kern.*utun|'
    r'symptomsd.*vpn|necp',
    re.IGNORECASE,
)

#: Lines matching the include pattern are STILL dropped if they also match
#: this noise pattern (high-volume per-flow records from acsockext).
#
#  Rule: drop any line that mentions the acsockext / Socket Filter driver
#  together with the word "flow" — these are individual TCP/UDP connection
#  records logged for *every* packet flow and can run to tens of millions of
#  lines in a long session. Tunnel-level events from the same driver (connect,
#  disconnect, error) do NOT contain the word "flow" and are therefore kept.
_UNIFIED_LOG_EXCLUDE_RE: re.Pattern = re.compile(
    r'(?:acsockext|Socket[\s\-]Filter).*?\bflow\b|'
    r'\bflow\b.*?(?:acsockext|Socket[\s\-]Filter)',
    re.IGNORECASE,
)

# Size threshold above which unified_log.log is processed via the streaming
# reader rather than being fully loaded into memory (50 MB).
_UNIFIED_LOG_STREAM_THRESHOLD_BYTES: int = 50 * 1024 * 1024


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
                    with open("/etc/os-release", "r", encoding="utf-8", errors="replace") as f:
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
            r = subprocess.run(
                list(args),
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=10,
            )
            return r.stdout.strip() if r.returncode == 0 else ""
        except Exception:
            return ""


# ──────────────────────────────────────────────────────────────────────────────
#  OPENTELEMETRY (OTLP JSON / JSONL) LOG & SPAN DECODER
# ──────────────────────────────────────────────────────────────────────────────

def _otlp_any_value(val: Any) -> str:
    """Unwrap an OTLP AnyValue dict or primitive into a compact string."""
    if not isinstance(val, dict):
        return str(val)
    for k in ("stringValue", "intValue", "doubleValue", "boolValue", "bytesValue"):
        if k in val:
            return str(val[k])
    if "arrayValue" in val and isinstance(val["arrayValue"], dict):
        items = val["arrayValue"].get("values") or []
        return "[" + ",".join(_otlp_any_value(x) for x in items[:10]) + "]"
    if "kvlistValue" in val and isinstance(val["kvlistValue"], dict):
        kvs = val["kvlistValue"].get("values") or []
        return "{" + ",".join(
            f"{kv.get('key')}={_otlp_any_value(kv.get('value'))}"
            for kv in kvs[:10] if isinstance(kv, dict)
        ) + "}"
    return str(val)


def _otlp_attrs_dict(attrs: Any) -> Dict[str, str]:
    """Normalize either an OTLP KeyValue list or a flat dict of attributes."""
    out: Dict[str, str] = {}
    if isinstance(attrs, dict):
        for k, v in attrs.items():
            out[str(k)] = _otlp_any_value(v)
    elif isinstance(attrs, list):
        for item in attrs:
            if isinstance(item, dict) and "key" in item:
                out[str(item["key"])] = _otlp_any_value(item.get("value", ""))
    return out


def _otlp_format_ts(raw_ts: Any) -> str:
    """Format OTLP Unix-nanosecond integers/strings or ISO strings into UTC prefix."""
    if raw_ts is None or raw_ts == "" or raw_ts == 0 or raw_ts == "0":
        return ""
    if isinstance(raw_ts, (int, float)) or (isinstance(raw_ts, str) and raw_ts.isdigit()):
        ns = int(raw_ts)
        if ns > 10**16:
            sec = ns / 1_000_000_000.0
        elif ns > 10**13:
            sec = ns / 1_000_000.0
        elif ns > 10**11:
            sec = ns / 1_000.0
        else:
            sec = float(ns)
        dt_utc = datetime.datetime.fromtimestamp(sec, datetime.timezone.utc)
        return dt_utc.strftime("%Y-%m-%d %H:%M:%S.%fZ")
    s = str(raw_ts).strip()
    return s


def _decode_otlp_payload(obj: Dict[str, Any], out: List[str]) -> None:
    """Extract normalized timestamped lines from one OTLP JSON / JSONL object."""
    # 1. Canonical OTLP Logs export: resourceLogs -> scopeLogs -> logRecords
    if isinstance(obj.get("resourceLogs"), list):
        for rl in obj["resourceLogs"]:
            if not isinstance(rl, dict):
                continue
            res_attrs = _otlp_attrs_dict((rl.get("resource") or {}).get("attributes"))
            svc = res_attrs.get("service.name") or res_attrs.get("host.name") or "unknown"
            for sl in rl.get("scopeLogs") or rl.get("instrumentationLibraryLogs") or []:
                if not isinstance(sl, dict):
                    continue
                for rec in sl.get("logRecords") or []:
                    if not isinstance(rec, dict):
                        continue
                    ts = _otlp_format_ts(rec.get("timeUnixNano") or rec.get("observedTimeUnixNano"))
                    sev = str(rec.get("severityText") or "INFO").upper()
                    body = _otlp_any_value(rec.get("body", ""))
                    rec_attrs = _otlp_attrs_dict(rec.get("attributes"))
                    tid = rec.get("traceId") or rec_attrs.get("trace_id") or ""
                    kv_tail = " ".join(f"{k}={v}" for k, v in list(rec_attrs.items())[:12])
                    prefix = f"{ts} " if ts else ""
                    tid_part = f" trace_id={tid}" if tid else ""
                    tail_part = f" {kv_tail}" if kv_tail else ""
                    out.append(f"{prefix}[OTLP] {sev} service={svc}{tid_part} {body}{tail_part}".strip())
        return

    # 2. Canonical OTLP Traces export: resourceSpans -> scopeSpans -> spans
    if isinstance(obj.get("resourceSpans"), list):
        for rs in obj["resourceSpans"]:
            if not isinstance(rs, dict):
                continue
            res_attrs = _otlp_attrs_dict((rs.get("resource") or {}).get("attributes"))
            svc = res_attrs.get("service.name") or "unknown"
            for ss in rs.get("scopeSpans") or rs.get("instrumentationLibrarySpans") or []:
                if not isinstance(ss, dict):
                    continue
                for sp in ss.get("spans") or []:
                    if not isinstance(sp, dict):
                        continue
                    st_ns = sp.get("startTimeUnixNano")
                    end_ns = sp.get("endTimeUnixNano")
                    ts = _otlp_format_ts(st_ns)
                    dur_ms = ""
                    if str(st_ns or "").isdigit() and str(end_ns or "").isdigit():
                        dur_ms = f" duration_ms={(int(end_ns) - int(st_ns)) / 1_000_000.0:.2f}"
                    status = sp.get("status") if isinstance(sp.get("status"), dict) else {}
                    code = str(status.get("code") or "UNSET")
                    sev = "ERROR" if "ERROR" in code.upper() or code == "2" else "INFO"
                    msg = status.get("message") or ""
                    sp_attrs = _otlp_attrs_dict(sp.get("attributes"))
                    kv_tail = " ".join(f"{k}={v}" for k, v in list(sp_attrs.items())[:12])
                    prefix = f"{ts} " if ts else ""
                    out.append(
                        f"{prefix}[OTLP_SPAN] {sev} service={svc} span={sp.get('name', '?')}"
                        f"{dur_ms} status={code} {msg} {kv_tail}".strip()
                    )
        return

    # 3. Flat OpenTelemetry JSONL record (Timestamp / SeverityText / Body / Attributes)
    ts = _otlp_format_ts(
        obj.get("Timestamp") or obj.get("timeUnixNano") or obj.get("timestamp") or obj.get("ts")
    )
    sev = str(obj.get("SeverityText") or obj.get("severity") or obj.get("level") or "INFO").upper()
    res = _otlp_attrs_dict(obj.get("Resource") or obj.get("resource") or {})
    svc = res.get("service.name") or obj.get("service") or ""
    body = _otlp_any_value(obj.get("Body") if "Body" in obj else obj.get("body", obj.get("message", "")))
    attrs = _otlp_attrs_dict(obj.get("Attributes") or obj.get("attributes") or {})
    kv_tail = " ".join(f"{k}={v}" for k, v in list(attrs.items())[:12])
    prefix = f"{ts} " if ts else ""
    svc_part = f" service={svc}" if svc else ""
    tail_part = f" {kv_tail}" if kv_tail else ""
    out.append(f"{prefix}[OTLP] {sev}{svc_part} {body}{tail_part}".strip())


def _decode_otlp_file(filepath: str) -> List[str]:
    """Decode an OpenTelemetry JSON or JSONL (.otlp.jsonl / .otel.jsonl / .otlp.json) file."""
    import json
    lines: List[str] = []
    _MAX_OTLP_BYTES = 64 * 1024 * 1024
    try:
        with open(filepath, "r", encoding="utf-8-sig", errors="replace") as fh:
            raw = fh.read(_MAX_OTLP_BYTES).strip()
    except OSError as exc:
        return [f"[OTLP] ERROR could not read {os.path.basename(filepath)}: {exc}"]
    if not raw:
        return []

    # Try full JSON object/array first, else line-delimited JSONL
    if raw.startswith("{") or raw.startswith("["):
        try:
            parsed = json.loads(raw)
            items = parsed if isinstance(parsed, list) else [parsed]
            for it in items:
                if isinstance(it, dict):
                    _decode_otlp_payload(it, lines)
            return lines
        except ValueError:
            pass

    for raw_ln in raw.splitlines():
        raw_ln = raw_ln.strip()
        if not raw_ln:
            continue
        try:
            obj = json.loads(raw_ln)
            if isinstance(obj, dict):
                _decode_otlp_payload(obj, lines)
        except ValueError:
            continue
    return lines


# ──────────────────────────────────────────────────────────────────────────────
#  HAR (HTTP Archive) DECODER
# ──────────────────────────────────────────────────────────────────────────────

def _decode_har_file(filepath: str) -> List[str]:  # noqa: C901
    """Parse a HAR (HTTP Archive) file and emit comprehensive, grep-matchable
    diagnostic lines for the Sift pattern engine.

    Output sections (all prefixed with [HAR]):

    1.  FILE header     — creator, browser, HAR version, entry/page count
    2.  SUMMARY         — status bucket distribution, error count, timing stats
    3.  DOMAIN_SUMMARY  — top domains by request count; domains with errors
    4.  SLOW_DIGEST     — all requests ≥5 s listed with timing (analyst shortcut)
    5.  PAGE lines      — title + onLoad / onContentLoad per page
    6.  Per-entry lines — method, URL, status, full timing breakdown, response
                         size, MIME, server IP + IP-class, TLS details, latency
                         flag, auth-flow tag, CORS preflight, redirect tag,
                         WebSocket upgrade, initiator, request body info,
                         security headers, cache status, network error → label,
                         Zscaler headers, ZPA/ZIA policy, Application Insights
                         telemetry body, response error body snippet

    All tags use [TAG:value] notation so Sift regexes can match on them.
    """
    import json
    import ipaddress

    lines: List[str] = []

    # ── 1. Parse ──────────────────────────────────────────────────────────────
    try:
        with open(filepath, "r", encoding="utf-8-sig", errors="replace") as fh:
            raw = fh.read()
        data = json.loads(raw)
    except Exception as exc:
        lines.append(f"[HAR] ERROR could not parse {os.path.basename(filepath)}: {exc}")
        return lines

    try:
        log_obj = data.get("log", data)
        entries = log_obj.get("entries", []) or []
        pages   = log_obj.get("pages", []) or []
        creator = log_obj.get("creator", {}) or {}
        browser = log_obj.get("browser", {}) or {}
        har_ver = log_obj.get("version", "?")
    except (AttributeError, TypeError):
        lines.append(f"[HAR] ERROR unexpected structure in {os.path.basename(filepath)}")
        return lines

    fname       = os.path.basename(filepath)
    creator_str = f"{creator.get('name', '')} {creator.get('version', '')}".strip()
    browser_str = f"{browser.get('name', '')} {browser.get('version', '')}".strip()

    # ── 2. FILE header ────────────────────────────────────────────────────────
    hdr_parts = [f"[HAR] FILE {fname}", f"har_version={har_ver}",
                 f"entries={len(entries)}", f"pages={len(pages)}"]
    if creator_str:
        hdr_parts.append(f"created-by={creator_str}")
    if browser_str:
        hdr_parts.append(f"browser={browser_str}")
    lines.append(" ".join(hdr_parts))

    if not entries:
        lines.append(
            f"[HAR] SUMMARY {fname} EMPTY_HAR — no entries recorded; "
            "capture may have been started after page load, or HAR export failed"
        )
        return lines

    # ── 3. SUMMARY pass ───────────────────────────────────────────────────────
    status_buckets: Dict[str, int] = {
        "1xx": 0, "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "0/err": 0
    }
    all_timings: List[float] = []
    error_count = 0
    # For domain summary
    domain_counts: Dict[str, int]        = {}
    domain_errors: Dict[str, int]        = {}
    slow_entries:  List[Tuple[float, str, str, int]] = []  # (ms, ts, url, status)

    for e in entries:
        try:
            st  = (e.get("response") or {}).get("status", 0)
            t   = float(e.get("time") or 0)
            err = e.get("_error") or e.get("error") or ""
            url = (e.get("request") or {}).get("url", "")
            ts  = e.get("startedDateTime") or ""

            # domain tally
            try:
                from urllib.parse import urlparse as _up
                dom = _up(url).netloc or url[:60]
            except Exception:
                dom = url[:60]
            domain_counts[dom] = domain_counts.get(dom, 0) + 1

            if t > 0:
                all_timings.append(t)
            if t >= 5_000:
                slow_entries.append((t, ts, url, int(st)))

            is_err = bool(st == 0 or err or st >= 500)
            if st == 0 or err:
                status_buckets["0/err"] += 1
                error_count += 1
                domain_errors[dom] = domain_errors.get(dom, 0) + 1
            elif 100 <= st < 200:
                status_buckets["1xx"] += 1
            elif 200 <= st < 300:
                status_buckets["2xx"] += 1
            elif 300 <= st < 400:
                status_buckets["3xx"] += 1
            elif 400 <= st < 500:
                status_buckets["4xx"] += 1
                error_count += 1
                domain_errors[dom] = domain_errors.get(dom, 0) + 1
            elif 500 <= st < 600:
                status_buckets["5xx"] += 1
                error_count += 1
                domain_errors[dom] = domain_errors.get(dom, 0) + 1
        except Exception:
            continue

    dist_str = " ".join(f"{k}={v}" for k, v in status_buckets.items() if v) or "no-status-data"
    if all_timings:
        timing_summary = (
            f"timing total={sum(all_timings)/1000:.1f}s "
            f"avg={sum(all_timings)/len(all_timings):.0f}ms "
            f"p50={sorted(all_timings)[len(all_timings)//2]:.0f}ms "
            f"max={max(all_timings):.0f}ms"
        )
    else:
        timing_summary = "timing=no-data"

    lines.append(
        f"[HAR] SUMMARY {fname} entries={len(entries)} errors={error_count} "
        f"status: {dist_str} {timing_summary}"
    )

    # ── 4. DOMAIN_SUMMARY ────────────────────────────────────────────────────
    top_domains = sorted(domain_counts.items(), key=lambda x: -x[1])[:15]
    dom_parts   = [f"{d}({n})" for d, n in top_domains]
    lines.append(f"[HAR] DOMAIN_SUMMARY top-domains: {' | '.join(dom_parts)}")
    if domain_errors:
        err_doms = sorted(domain_errors.items(), key=lambda x: -x[1])[:10]
        err_parts = [f"{d}({n}err)" for d, n in err_doms]
        lines.append(f"[HAR] DOMAIN_ERRORS {' | '.join(err_parts)}")

    # ── 5. SLOW_DIGEST ────────────────────────────────────────────────────────
    if slow_entries:
        slow_sorted = sorted(slow_entries, key=lambda x: -x[0])
        lines.append(
            f"[HAR] SLOW_DIGEST {len(slow_entries)} requests ≥5s "
            f"(worst: {slow_sorted[0][0]/1000:.1f}s {slow_sorted[0][2][:80]})"
        )
        for t_ms, ts, url, st in slow_sorted[:20]:
            flag = "CRITICAL_LATENCY" if t_ms >= 30_000 else "VERY_SLOW" if t_ms >= 15_000 else "SLOW"
            lines.append(f"[HAR] SLOW_REQ [{flag}] {t_ms/1000:.1f}s => {st} {url}")

    # ── 6. PAGE timings ───────────────────────────────────────────────────────
    for pg in pages:
        try:
            pt         = pg.get("pageTimings") or {}
            title      = pg.get("title") or pg.get("id") or "unknown-page"
            on_load    = pt.get("onLoad", -1)
            on_content = pt.get("onContentLoad", -1)
            load_str   = f"onLoad={on_load:.0f}ms" if on_load >= 0 else "onLoad=n/a"
            cont_str   = f"onContentLoad={on_content:.0f}ms" if on_content >= 0 else ""
            lines.append(
                f"[HAR] PAGE title={title!r} {load_str}"
                + (f" {cont_str}" if cont_str else "")
            )
        except Exception:
            continue

    # ── Static lookup tables (defined once, used in per-entry loop) ───────────

    _NET_ERR_LABELS: List[Tuple[str, str]] = [
        ("ERR_SSL_UNRECOGNIZED_NAME_ALERT",          "TLS SNI mismatch / ZIA SSL inspection"),
        ("ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS","Chrome private-network block (ZPA 100.64.x.x RFC-6598)"),
        ("ERR_BLOCKED_BY_RESPONSE",                  "response blocked by browser policy (CORP/COEP/COOP)"),
        ("ERR_TUNNEL_CONNECTION_FAILED",             "proxy CONNECT tunnel failure"),
        ("ERR_PROXY_CONNECTION_FAILED",              "proxy unreachable / ZIA gateway down"),
        ("ERR_CONNECTION_RESET",                     "connection reset — possible SSL inspection mid-session"),
        ("ERR_CONNECTION_REFUSED",                   "target refused connection"),
        ("ERR_CONNECTION_TIMED_OUT",                 "connection timed out"),
        ("ERR_NAME_NOT_RESOLVED",                    "DNS resolution failed"),
        ("ERR_CERT_AUTHORITY_INVALID",               "untrusted certificate — ZIA root CA not installed"),
        ("ERR_CERT_COMMON_NAME_INVALID",             "certificate hostname mismatch"),
        ("ERR_CERT_DATE_INVALID",                    "certificate date invalid"),
        ("ERR_SSL_PROTOCOL_ERROR",                   "SSL protocol error — TLS version/cipher mismatch"),
        ("ERR_EMPTY_RESPONSE",                       "server sent no response"),
        ("ERR_INTERNET_DISCONNECTED",                "no network connectivity"),
        ("ERR_NETWORK_CHANGED",                      "network changed mid-request (roaming/reconnect)"),
        ("ERR_ABORTED",                              "request aborted by browser"),
        ("ERR_FAILED",                               "generic network failure"),
        ("net::ERR_",                                "network error"),   # catch-all
    ]

    _AUTH_PATTERNS: List[Tuple[str, str]] = [
        (r"/oauth2/v2\.0/token",          "MSAL token request"),
        (r"/oauth2/v2\.0/authorize",      "MSAL authorize redirect"),
        (r"/common/oauth2/",              "AAD OAuth2"),
        (r"/organizations/oauth2/",       "AAD OAuth2 (org)"),
        (r"/blank\.html",                 "MSAL silent-renew iframe (blank)"),
        (r"monitorIframeForHash",          "MSAL iframe hash monitor"),
        (r"/ssoprobe",                     "SSO probe"),
        (r"/saml2?/",                     "SAML assertion"),
        (r"login\.microsoftonline\.com",  "AAD login endpoint"),
        (r"login\.windows\.net",          "AAD Windows login"),
        (r"sts\.windows\.net",            "AAD STS token service"),
        (r"/connect/token",               "OIDC token endpoint"),
        (r"/connect/authorize",           "OIDC authorize endpoint"),
        (r"\.okta\.com",                  "Okta auth"),
        (r"\.auth0\.com",                 "Auth0"),
        (r"\.pingidentity\.com|\.ping\.one|/pf/", "Ping Identity"),
        (r"\.duosecurity\.com|duo\.com",  "Duo MFA"),
        (r"\.cyberark\.com|/passwordvault/", "CyberArk PAM"),
        (r"/idp/",                        "Identity Provider"),
        (r"/adfs/",                       "ADFS"),
        (r"\.onelogin\.com",              "OneLogin"),
        (r"federatedidentity|federation", "Federated Identity"),
    ]
    _AUTH_RE = [(re.compile(p, re.IGNORECASE), lbl) for p, lbl in _AUTH_PATTERNS]

    _APPINSIGHTS_RE = re.compile(
        r"(dc|rt|live|eastus|westeurope|uksouth|centralus|australiaeast)\d*"
        r"\.services\.visualstudio\.com"
        r"|applicationinsights\.azure\.com"
        r"|\.applicationinsights\.io"
        r"|in\.applicationinsights\.azure\.com",
        re.IGNORECASE,
    )

    _ZPA_PRIVATE_RE = re.compile(
        r"^100\.6[4-9]\.|^100\.[7-9]\d\.|^100\.1[01]\d\.|^100\.12[0-7]\."  # 100.64/10
    )

    def _ip_class(ip_str: str) -> str:
        """Return 'ZPA-shared', 'private', 'loopback', or 'public'."""
        if not ip_str:
            return ""
        if _ZPA_PRIVATE_RE.match(ip_str):
            return "ZPA-shared(RFC-6598)"
        try:
            obj = ipaddress.ip_address(ip_str)
            if obj.is_loopback:   return "loopback"
            if obj.is_private:    return "private(RFC-1918)"
            if obj.is_link_local: return "link-local"
        except ValueError:
            pass
        return "public"

    def _fmt_size(n: int) -> str:
        if n <= 0:          return ""
        if n >= 1_048_576:  return f" {n/1_048_576:.1f}MB"
        if n >= 1_024:      return f" {n/1024:.0f}KB"
        return f" {n}B"

    # ── 7. Per-entry lines ────────────────────────────────────────────────────
    for entry in entries:
        try:
            req      = entry.get("request") or {}
            resp     = entry.get("response") or {}
            tim      = entry.get("timings") or {}
            time_ms  = entry.get("time") or 0
            ts       = entry.get("startedDateTime") or ""
            server_ip = entry.get("serverIPAddress") or ""
            conn_id  = entry.get("connection") or ""

            method      = req.get("method", "?").upper()
            url         = req.get("url", "")
            status      = resp.get("status", 0)
            status_text = resp.get("statusText", "")

            # ── Headers maps ─────────────────────────────────────────────────
            req_hdrs = {
                h["name"].lower(): h["value"]
                for h in req.get("headers", [])
                if isinstance(h, dict) and "name" in h and "value" in h
            }
            resp_hdrs = {
                h["name"].lower(): h["value"]
                for h in resp.get("headers", [])
                if isinstance(h, dict) and "name" in h and "value" in h
            }

            # ── Response body / size ──────────────────────────────────────────
            resp_content = resp.get("content") or {}
            resp_size    = resp.get("bodySize") or resp_content.get("size") or 0
            mime         = resp_content.get("mimeType") or ""
            mime_short   = mime.split(";")[0].strip() if mime else ""

            # ── Request body info ─────────────────────────────────────────────
            post_data    = req.get("postData") or {}
            req_body_size = req.get("bodySize") or 0
            req_mime     = post_data.get("mimeType") or req_hdrs.get("content-type", "")
            req_mime_short = req_mime.split(";")[0].strip() if req_mime else ""
            req_body_str = ""
            if req_body_size and req_body_size > 0:
                req_body_str = _fmt_size(req_body_size)
                if req_mime_short:
                    req_body_str += f"({req_mime_short})"

            # ── Timing breakdown (dns/connect/ssl/send/wait/receive) ──────────
            t_dns     = tim.get("dns", -1)
            t_connect = tim.get("connect", -1)
            t_ssl     = tim.get("ssl", -1)
            t_send    = tim.get("send", -1)
            t_wait    = tim.get("wait", -1)
            t_receive = tim.get("receive", -1)
            t_parts: List[str] = []
            if t_dns >= 0:     t_parts.append(f"dns={t_dns:.0f}ms")
            if t_connect >= 0: t_parts.append(f"connect={t_connect:.0f}ms")
            if t_ssl >= 0:     t_parts.append(f"ssl={t_ssl:.0f}ms")
            if t_send >= 0:    t_parts.append(f"send={t_send:.0f}ms")
            if t_wait >= 0:    t_parts.append(f"wait={t_wait:.0f}ms")
            if t_receive >= 0: t_parts.append(f"recv={t_receive:.0f}ms")
            timing_detail = (" [timing:" + " ".join(t_parts) + "]") if t_parts else ""

            timing_str = f"{int(time_ms)}ms" if time_ms else "?ms"

            # ── Latency flag ─────────────────────────────────────────────────
            lat_flag = ""
            if time_ms:
                ms = float(time_ms)
                if ms >= 30_000:   lat_flag = " [CRITICAL_LATENCY]"
                elif ms >= 15_000: lat_flag = " [VERY_SLOW]"
                elif ms >= 5_000:  lat_flag = " [SLOW]"

            # ── Server IP + classification ────────────────────────────────────
            ip_str = ""
            if server_ip:
                ip_cls = _ip_class(server_ip)
                ip_str = f" [server_ip:{server_ip}"
                if ip_cls:
                    ip_str += f"({ip_cls})"
                ip_str += "]"

            # ── TLS / Security details ────────────────────────────────────────
            sec     = entry.get("_securityDetails") or {}
            tls_str = ""
            if sec:
                proto   = sec.get("protocol", "")
                cipher  = sec.get("cipher", "")
                subject = sec.get("subjectName", "")
                issuer  = sec.get("issuer", "")
                san     = sec.get("sanList") or []
                tls_parts = []
                if proto:   tls_parts.append(f"proto={proto}")
                if cipher:  tls_parts.append(f"cipher={cipher}")
                if subject: tls_parts.append(f"subject={subject}")
                if issuer:  tls_parts.append(f"issuer={issuer}")
                if san:     tls_parts.append(f"san={','.join(san[:3])}")
                if tls_parts:
                    tls_str = " [TLS:" + " ".join(tls_parts) + "]"

            # ── Auth flow tag ─────────────────────────────────────────────────
            auth_tag = ""
            for pattern, label in _AUTH_RE:
                if pattern.search(url):
                    auth_tag = f" [AUTH:{label}]"
                    break

            # ── CORS preflight ────────────────────────────────────────────────
            cors_tag = ""
            if method == "OPTIONS" and (
                "access-control-request-method" in req_hdrs
                or "access-control-request-headers" in req_hdrs
                or "origin" in req_hdrs
            ):
                acpn  = resp_hdrs.get("access-control-allow-private-network", "")
                acao  = resp_hdrs.get("access-control-allow-origin", "")
                acam  = resp_hdrs.get("access-control-allow-methods", "")
                cors_tag = " [CORS_PREFLIGHT"
                if acao: cors_tag += f" allow-origin={acao}"
                if acam: cors_tag += f" allow-methods={acam}"
                if acpn: cors_tag += f" allow-private-network={acpn}"
                cors_tag += "]"
            elif "origin" in req_hdrs:
                # Cross-origin non-preflight (flag for visibility)
                cors_tag = f" [CROSS_ORIGIN origin={req_hdrs['origin']}]"

            # ── WebSocket upgrade ─────────────────────────────────────────────
            ws_tag = ""
            if status == 101 or req_hdrs.get("upgrade", "").lower() == "websocket":
                ws_tag = " [WEBSOCKET_UPGRADE]"

            # ── Redirect ─────────────────────────────────────────────────────
            redir_tag = ""
            if 300 <= status < 400:
                loc = resp_hdrs.get("location", "")
                redir_tag = f" [REDIRECT→{loc}]" if loc else " [REDIRECT]"

            # ── Initiator (Chrome extension) ─────────────────────────────────
            init_tag = ""
            initiator = entry.get("_initiator") or {}
            if initiator:
                itype = initiator.get("type", "")
                if itype == "script":
                    stack = initiator.get("stack") or {}
                    frames = (stack.get("callFrames") or [])
                    if frames:
                        f0 = frames[0]
                        init_tag = (f" [INITIATOR:script "
                                    f"{f0.get('url','?')[:60]}:{f0.get('lineNumber','')}]")
                    else:
                        init_tag = " [INITIATOR:script]"
                elif itype:
                    init_tag = f" [INITIATOR:{itype}]"

            # ── Security response headers ─────────────────────────────────────
            sec_hdrs: List[str] = []
            hsts = resp_hdrs.get("strict-transport-security", "")
            if hsts:
                sec_hdrs.append(f"HSTS={hsts[:40]}")
            csp = resp_hdrs.get("content-security-policy", "")
            if csp:
                sec_hdrs.append("CSP=present")
            xfo = resp_hdrs.get("x-frame-options", "")
            if xfo:
                sec_hdrs.append(f"X-Frame-Options={xfo}")
            corp = resp_hdrs.get("cross-origin-resource-policy", "")
            if corp:
                sec_hdrs.append(f"CORP={corp}")
            coep = resp_hdrs.get("cross-origin-embedder-policy", "")
            if coep:
                sec_hdrs.append(f"COEP={coep}")
            sec_hdr_str = (" [SEC-HEADERS:" + " ".join(sec_hdrs) + "]") if sec_hdrs else ""

            # ── Cache status ─────────────────────────────────────────────────
            cache_str = ""
            cc = resp_hdrs.get("cache-control", "")
            age = resp_hdrs.get("age", "")
            cf_cache = resp_hdrs.get("cf-cache-status", "")   # Cloudflare
            x_cache  = resp_hdrs.get("x-cache", "") or resp_hdrs.get("x-cache-status", "")
            if cf_cache:
                cache_str = f" [CACHE:CF={cf_cache}]"
            elif x_cache:
                cache_str = f" [CACHE:{x_cache}]"
            elif age:
                cache_str = f" [CACHE:age={age}s]"
            elif "no-store" in cc or "no-cache" in cc:
                cache_str = " [CACHE:no-cache]"

            # ── Network error classification ──────────────────────────────────
            raw_error = entry.get("_error") or entry.get("error") or ""
            err_tag   = ""
            if raw_error:
                err_label = ""
                for code, label in _NET_ERR_LABELS:
                    if code in str(raw_error):
                        err_label = label
                        break
                err_tag = f" [NET_ERR:{raw_error}"
                if err_label:
                    err_tag += f" => {err_label}"
                err_tag += "]"

            # ── Zscaler response headers ──────────────────────────────────────
            zscaler_hdrs: List[str] = []
            for hname, hval in resp_hdrs.items():
                if hname.startswith("x-zscaler") or (
                    hname == "via" and "zscaler" in hval.lower()
                ):
                    zscaler_hdrs.append(f"{hname}: {hval}")
            zs_str = (" [ZS:" + " | ".join(zscaler_hdrs) + "]") if zscaler_hdrs else ""

            # ── ZPA-specific classification (server IP in 100.64/10) ──────────
            zpa_str = ""
            if server_ip and _ZPA_PRIVATE_RE.match(server_ip):
                zpa_str = f" [ZPA_CONNECTOR_IP:{server_ip}]"

            # ── blockedReason ─────────────────────────────────────────────────
            blocked = entry.get("_blockedReason") or entry.get("blockedReason") or ""
            blk_str = f" [BLOCKED:{blocked}]" if blocked else ""

            # ── Status-0 / failed emphasis ────────────────────────────────────
            status_prefix = "FAILED " if (status == 0 or raw_error) else ""

            # ── Application Insights telemetry body parsing ───────────────────
            ai_tag = ""
            if method == "POST" and _APPINSIGHTS_RE.search(url):
                try:
                    post_text = post_data.get("text", "") or ""
                    if post_text:
                        ai_payload = (json.loads(post_text)
                                      if post_text.lstrip().startswith("[")
                                      else [json.loads(post_text)])
                        ai_snippets: List[str] = []
                        for item in ai_payload[:15]:
                            name  = item.get("name") or item.get("baseType") or ""
                            bd    = item.get("data") or item.get("baseData") or {}
                            evt   = bd.get("name") or bd.get("message") or bd.get("id") or ""
                            props = bd.get("properties") or {}
                            etype = (props.get("error") or props.get("errorType")
                                     or props.get("exception") or "")
                            url2  = bd.get("url") or ""
                            snip  = name
                            if evt:   snip += f"/{evt}"
                            if etype: snip += f" err={etype}"
                            if url2:  snip += f" url={url2[:40]}"
                            if snip.strip():
                                ai_snippets.append(snip.strip())
                        ai_tag = (f" [AI_TELEMETRY:{' | '.join(ai_snippets[:6])}]"
                                  if ai_snippets else " [AI_TELEMETRY]")
                except Exception:
                    ai_tag = " [AI_TELEMETRY]"

            # ── Response body snippet for error responses ─────────────────────
            body_snip = ""
            if status >= 400 or status == 0:
                raw_body = resp_content.get("text", "") or ""
                if raw_body:
                    snippet = raw_body[:200].replace("\n", " ").replace("\r", "")
                    body_snip = f" [RESP_BODY:{snippet}]"

            # ── Cookie counts ─────────────────────────────────────────────────
            n_req_cookies  = len(req.get("cookies") or [])
            n_resp_cookies = len(resp.get("cookies") or [])
            cookie_str = ""
            if n_req_cookies or n_resp_cookies:
                cookie_str = f" [cookies:req={n_req_cookies} resp={n_resp_cookies}]"

            # ── Assemble final line ───────────────────────────────────────────
            size_str = _fmt_size(resp_size)
            mime_str = f" [{mime_short}]" if mime_short else ""
            req_body_tag = f" [req-body:{req_body_str}]" if req_body_str else ""

            line = (
                f"[HAR] {ts} {status_prefix}{method} {url}"
                f" => {status} {status_text} ({timing_str}){size_str}{mime_str}"
                f"{req_body_tag}{timing_detail}"
                f"{lat_flag}{auth_tag}{cors_tag}{ws_tag}{redir_tag}"
                f"{ip_str}{zpa_str}{tls_str}{sec_hdr_str}{cache_str}"
                f"{err_tag}{blk_str}{zs_str}{init_tag}{cookie_str}{ai_tag}{body_snip}"
            )
            lines.append(line)

        except Exception:
            continue

    return lines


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
        # Set to True when the target directory is identified as a Cisco DART
        # bundle. Disables the mtime filter and live log-show/wevtutil queries.
        self.dart_bundle: bool = False
        # When sift extracts a DART bundle ZIP into a temp dir, this holds the
        # temp dir path so it can be cleaned up after analysis.
        self._dart_tmpdir: Optional[str] = None
        self.source_bundle_path: Optional[str] = None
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

            # ── ZIP / TAR archive bundle path ──────────────────────────────
            # When the user passes a path to a .zip, .tar.gz, .tgz, or .tar
            # archive, Sift extracts it to a temporary directory and proceeds
            # in offline bundle mode.
            low_res = resolved.lower()
            if os.path.isfile(resolved) and (
                low_res.endswith(".zip")
                or low_res.endswith(".tar.gz")
                or low_res.endswith(".tgz")
                or low_res.endswith(".tar")
            ):
                extracted = (
                    self._extract_zip_bundle(resolved)
                    if low_res.endswith(".zip")
                    else self._extract_tar_bundle(resolved)
                )
                if extracted is None:
                    return False
                if not self._dart_tmpdir:
                    self._dart_tmpdir = extracted
                self.source_bundle_path = resolved
                self.skip_mtime_filter = True
                self.found_log_dir = extracted
                self._vprint(f"Extracted archive bundle → {extracted}")
                self._check_dart_bundle(extracted)
                return True
            # ────────────────────────────────────────────────────────────────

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
            self._check_dart_bundle(resolved)
            return True

        # Auto-detect: first standard path that exists and is readable
        for d in get_log_dirs_for_platform():
            candidate = self._resolve_log_path(d)
            if os.path.isdir(candidate) and os.access(candidate, os.R_OK | os.X_OK):
                self.found_log_dir = candidate
                self._vprint(f"Found {_cfg_product_name()} log directory (auto-detect): {candidate}")
                # Auto-detected standard log dir is always live — no DART check needed.
                return True
        return False

    def _check_dart_bundle(self, directory: str) -> None:
        """Auto-configure for offline analysis when *directory* is a DART bundle."""
        if not _is_dart_bundle(directory):
            return
        self.dart_bundle = True
        if not self.skip_mtime_filter:
            self.skip_mtime_filter = True
            _log(
                "  📦 Cisco DART bundle detected — enabling offline analysis mode "
                "(mtime filter disabled; live log queries will be skipped)"
            )

    def _extract_zip_bundle(self, zip_path: str) -> Optional[str]:
        """Extract a ZIP archive to a temporary directory and return the path.

        Handles both flat ZIPs (all files at root) and ZIPs that contain a
        single top-level directory (the common DART bundle layout). In the
        latter case the top-level directory is returned so that sub-folder
        structure (``Cisco Secure Client/``, ``General Information/``) is
        preserved for DART bundle detection.

        Returns the extracted directory path, or *None* on failure (error is
        appended to ``self.errors``).
        """
        fname = os.path.basename(zip_path)
        _log(f"  📦 Extracting ZIP bundle: {fname} …")
        try:
            if not zipfile.is_zipfile(zip_path):
                self.errors.append(
                    f"Not a valid ZIP archive: {fname}"
                )
                return None

            tmpdir = tempfile.mkdtemp(prefix="sift_dart_")
            try:
                _MAX_ZIP_FILES = 10_000
                _MAX_ZIP_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB cap against zip bombs
                root_real = os.path.realpath(tmpdir)
                total_bytes = 0
                file_count = 0
                with zipfile.ZipFile(zip_path, "r") as zf:
                    for info in zf.infolist():
                        # Skip directories and symlinks
                        if info.is_dir():
                            continue
                        if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                            continue
                        dest = os.path.realpath(os.path.join(root_real, info.filename))
                        if not dest.startswith(root_real + os.sep):
                            continue  # path-traversal guard
                        file_count += 1
                        if file_count > _MAX_ZIP_FILES:
                            self.errors.append(
                                f"ZIP archive {fname} exceeded {_MAX_ZIP_FILES} files; remaining entries skipped"
                            )
                            break
                        os.makedirs(os.path.dirname(dest), exist_ok=True)
                        with zf.open(info, "r") as src_f, open(dest, "wb") as dst_f:
                            while True:
                                chunk = src_f.read(65536)
                                if not chunk:
                                    break
                                total_bytes += len(chunk)
                                if total_bytes > _MAX_ZIP_BYTES:
                                    raise ValueError(
                                        f"ZIP archive exceeded {_MAX_ZIP_BYTES // (1024 * 1024)} MB decompressed size limit"
                                    )
                                dst_f.write(chunk)
            except Exception as exc:
                shutil.rmtree(tmpdir, ignore_errors=True)
                self.errors.append(f"Failed to extract {fname}: {exc}")
                return None

            self._dart_tmpdir = tmpdir
            import atexit as _atexit
            _atexit.register(self.cleanup)

            # If the ZIP unpacks to a single top-level directory, descend
            # into it — this is the standard DART bundle layout.
            entries = [
                e for e in os.listdir(tmpdir)
                if not e.startswith("__MACOSX")
            ]
            if len(entries) == 1:
                candidate = os.path.join(tmpdir, entries[0])
                if os.path.isdir(candidate):
                    _log(f"  → single top-level directory: {entries[0]}/")
                    return candidate

            return tmpdir

        except Exception as exc:
            self.errors.append(f"Unexpected error extracting {fname}: {exc}")
            return None

    def _extract_tar_bundle(self, tar_path: str) -> Optional[str]:
        """Extract a .tar / .tar.gz / .tgz archive bundle with path-traversal,
        symlink, file-count, and 2 GiB streaming decompressed-byte guards."""
        import tarfile
        fname = os.path.basename(tar_path)
        _log(f"  📦 Extracting TAR bundle: {fname} …")
        try:
            if not tarfile.is_tarfile(tar_path):
                self.errors.append(f"Not a valid TAR archive: {fname}")
                return None

            tmpdir = tempfile.mkdtemp(prefix="sift_dart_")
            try:
                _MAX_TAR_FILES = 10_000
                _MAX_TAR_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB cap
                root_real = os.path.realpath(tmpdir)
                total_bytes = 0
                file_count = 0
                with tarfile.open(tar_path, "r:*") as tf:
                    for member in tf:
                        if not member.isfile():
                            continue  # skip directories, symlinks, hardlinks, FIFOs, devices
                        dest = os.path.realpath(os.path.join(root_real, member.name))
                        if not dest.startswith(root_real + os.sep):
                            continue  # path-traversal guard
                        file_count += 1
                        if file_count > _MAX_TAR_FILES:
                            self.errors.append(
                                f"TAR archive {fname} exceeded {_MAX_TAR_FILES} files; remaining entries skipped"
                            )
                            break
                        src_f = tf.extractfile(member)
                        if src_f is None:
                            continue
                        os.makedirs(os.path.dirname(dest), exist_ok=True)
                        with src_f, open(dest, "wb") as dst_f:
                            while True:
                                chunk = src_f.read(65536)
                                if not chunk:
                                    break
                                total_bytes += len(chunk)
                                if total_bytes > _MAX_TAR_BYTES:
                                    raise ValueError(
                                        f"TAR archive exceeded {_MAX_TAR_BYTES // (1024 * 1024)} MB decompressed size limit"
                                    )
                                dst_f.write(chunk)
            except Exception as exc:
                shutil.rmtree(tmpdir, ignore_errors=True)
                self.errors.append(f"Failed to extract {fname}: {exc}")
                return None

            self._dart_tmpdir = tmpdir
            import atexit as _atexit
            _atexit.register(self.cleanup)

            entries = [e for e in os.listdir(tmpdir) if not e.startswith("__MACOSX")]
            if len(entries) == 1:
                candidate = os.path.join(tmpdir, entries[0])
                if os.path.isdir(candidate):
                    _log(f"  → single top-level directory: {entries[0]}/")
                    return candidate
            return tmpdir
        except Exception as exc:
            self.errors.append(f"Unexpected error extracting {fname}: {exc}")
            return None

    def cleanup(self) -> None:
        """Remove any temporary directory created during ZIP extraction.

        Call this after analysis is complete to avoid leaving multi-GB
        extracted bundles in /tmp.
        """
        if self._dart_tmpdir and os.path.isdir(self._dart_tmpdir):
            try:
                shutil.rmtree(self._dart_tmpdir, ignore_errors=True)
                self._vprint(f"Cleaned up temp bundle dir: {self._dart_tmpdir}")
            except Exception:
                pass
            self._dart_tmpdir = None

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
        extra_ts_res = _custom_line_start_res()
        for line in raw_lines:
            if not line:
                continue
            stripped = line.lstrip()
            if (out and not _line_starts_with_timestamp(stripped, extra_ts_res)
                    and len(out[-1]) + len(stripped) + 1 < max_join_len):
                # Continuation — append to previous line. Keep a single
                # space separator so the joined text reads cleanly.
                out[-1] = out[-1].rstrip() + " " + stripped
            else:
                out.append(line)
        return out

    @staticmethod
    def _stream_unified_log_file(
        filepath: str,
        max_lines: int = 200_000,
    ) -> Tuple[str, List[Tuple[str, str]], Optional[str]]:
        """Stream a pre-exported macOS unified log file and return only lines
        relevant to Zscaler / Cisco / network stack events.

        The full export can be several GB; this reader avoids loading the entire
        file by applying a compiled keyword filter as each line is read. Lines
        from high-volume noise sources (acsockext per-flow records, Spotlight
        indexing, Bluetooth, WindowServer) are excluded even when they mention
        network terms.

        Accepts both plain-text and gzip-compressed files (unified_log.log.gz).

        Returns the same ``(filepath, lines, error_or_None)`` tuple that
        ``_process_single_file`` returns, so callers can treat both uniformly.
        """
        result_lines: List[Tuple[str, str]] = []
        fname = os.path.basename(filepath)
        try:
            opener = (
                gzip.open(filepath, "rt", encoding="utf-8", errors="replace")
                if filepath.endswith(".gz")
                else open(filepath, "r", encoding="utf-8", errors="replace")
            )
            kept = 0
            with opener as fh:
                for raw_line in fh:
                    line = raw_line.rstrip()
                    if not line:
                        continue
                    if not _UNIFIED_LOG_INCLUDE_RE.search(line):
                        continue
                    if _UNIFIED_LOG_EXCLUDE_RE.search(line):
                        continue
                    line = _sanitize_binary_line(line)
                    if not line:
                        continue
                    result_lines.append((filepath, line))
                    kept += 1
                    if kept >= max_lines:
                        result_lines.append((
                            filepath,
                            f"[INFO] unified_log streaming: reached {max_lines:,}-line cap; "
                            "remaining lines not scanned. Narrow the time window to see more.",
                        ))
                        break
            return filepath, result_lines, None
        except PermissionError:
            return filepath, [], (
                f"Permission denied reading {fname} "
                "(grant Full Disk Access or run with sudo)"
            )
        except Exception as exc:
            return filepath, [], f"Could not stream {fname}: {exc}"

    @staticmethod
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
                decoded = _decompress_log_zip(filepath, include_debug=True)
                # Join wrapped continuations into their timestamped parent BEFORE
                # filtering DBG/DEBUG lines so orphan DBG continuations don't
                # merge onto preceding INF/ERR records.
                before = decoded
                decoded = LogCollector._join_wrapped_lines(decoded)
                for line in decoded:
                    if not include_debug and re.search(r'\bDBG\b|\bDEBUG\b', line):
                        continue
                    result_lines.append((filepath, line))
                return filepath, result_lines, _merged_warning(filepath, before, len(decoded))

            # .snapshot files come in two flavors:
            #   - macOS: ASCII text — `sample` command output (stack traces)
            #   - Windows: Mini DuMP crash report (binary, starts with `MDMP`)
            # Reading a Windows minidump as text-with-replace produces garbage
            # that happens to satisfy random regexes (real seen case:
            # PAC-001-DSL's `\$\{[^}]+\}` matched a byte sequence in a
            # minidump and surfaced a CRITICAL false-positive). Sniff the
            # 4-byte magic header and skip known binary minidump formats.
            if _ext == ".snapshot":
                try:
                    with open(filepath, "rb") as bf:
                        magic = bf.read(4)
                except OSError:
                    magic = b""
                # Known binary minidump / crash-dump magics:
                #   MDMP  — Windows User-mode minidump (Win 10/11)
                #   PAGE  — Windows kernel-mode minidump (legacy)
                #   \x7fELF — Linux core dump
                #   \xca\xfe\xba\xbe — Mach-O fat (macOS, exotic)
                if magic.startswith((b"MDMP", b"PAGE", b"\x7fELF",
                                     b"\xca\xfe\xba\xbe")):
                    # Binary crash dump — never useful for text regex
                    # matching, and produces false positives if read.
                    return filepath, [], None
                with open(filepath, "r", encoding="utf-8", errors="replace") as f:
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
                with open(filepath, "r", encoding="utf-8", errors="replace") as f:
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

            # OpenTelemetry (OTLP JSON / JSONL) logs and spans
            low_fname = fname.lower()
            if low_fname.endswith((".otlp.jsonl", ".otel.jsonl", ".otlp.json", ".otel.json")):
                result_lines.extend(
                    (filepath, line)
                    for line in _decode_otlp_file(filepath)
                )
                return filepath, result_lines, None

            # HAR (HTTP Archive) — browser network capture exported from DevTools
            # or proxy tools. JSON-based; each entry becomes a searchable line
            # formatted as:
            #   [HAR] <ts> <method> <url> => <status> (<timingMs>ms) [<zscaler-headers>]
            if _ext == ".har":
                result_lines.extend(
                    (filepath, line)
                    for line in _decode_har_file(filepath)
                )
                return filepath, result_lines, None

            # macOS property lists — read via plistlib (handles both binary
            # and XML plist formats). Common in DART bundles: InstallHistory.plist,
            # Info.plist, etc. Each top-level item is emitted as a single line.
            if _ext == ".plist":
                try:
                    import plistlib
                    with open(filepath, "rb") as pf:
                        data = plistlib.load(pf)
                    # Flatten top-level list or dict entries to lines
                    items = data if isinstance(data, list) else (
                        [data] if isinstance(data, dict) else []
                    )
                    for item in items:
                        if isinstance(item, dict):
                            line = "  ".join(
                                f"{k}={v}" for k, v in item.items()
                                if not isinstance(v, (bytes, bytearray))
                            )
                        else:
                            line = str(item)
                        line = _sanitize_binary_line(line)
                        if line:
                            result_lines.append((filepath, line))
                    return filepath, result_lines, None
                except Exception:
                    # Binary plist unreadable (e.g. encrypted) — skip silently
                    return filepath, [], None

            # Other archives - skip
            if _ext in (".zip", ".tar", ".bin", ".dat"):
                return filepath, [], None

            # Text file processing (auto-detect UTF-16LE/BE vs UTF-8 and cap .gz decompression)
            _MAX_GZ_BYTES = 512 * 1024 * 1024
            if filepath.endswith(".gz"):
                opener = gzip.open(filepath, "rt", encoding="utf-8", errors="replace")
            else:
                text_enc = "utf-8"
                try:
                    with open(filepath, "rb") as _bf:
                        _head = _bf.read(512)
                    if _head.startswith(b"\xff\xfe"):
                        text_enc = "utf-16-le"
                    elif _head.startswith(b"\xfe\xff"):
                        text_enc = "utf-16-be"
                    elif _head.startswith(b"\xef\xbb\xbf"):
                        text_enc = "utf-8-sig"
                    elif len(_head) >= 4 and b"\x00" in _head:
                        _even = sum(1 for _b in _head[0::2] if _b == 0)
                        _odd = sum(1 for _b in _head[1::2] if _b == 0)
                        _half = max(1, len(_head) // 2)
                        if _odd / _half >= 0.30 and _even / _half < 0.10:
                            text_enc = "utf-16-le"
                        elif _even / _half >= 0.30 and _odd / _half < 0.10:
                            text_enc = "utf-16-be"
                except OSError:
                    pass
                opener = open(filepath, "r", encoding=text_enc, errors="replace")
            raw: List[str] = []
            bytes_seen = 0
            is_gz = filepath.endswith(".gz")
            with opener as f:
                for line in f:
                    if is_gz:
                        bytes_seen += len(line)
                        if bytes_seen > _MAX_GZ_BYTES:
                            raw.append(
                                f"[INFO] Truncated {os.path.basename(filepath)} "
                                f"at {_MAX_GZ_BYTES // (1024 * 1024)} MB decompressed limit"
                            )
                            break
                    line = line.lstrip("\ufeff").rstrip()
                    if not line:
                        continue
                    line = _sanitize_binary_line(line)
                    if line:
                        raw.append(line)
            # Join wrapped continuations into their parent (preserves
            # timestamp + multi-line event context for downstream operators)
            before = raw
            raw = LogCollector._join_wrapped_lines(raw)
            for line in raw:
                if not include_debug and re.search(r'\bDBG\b|\bDEBUG\b', line):
                    continue
                result_lines.append((filepath, line))
            return filepath, result_lines, _merged_warning(filepath, before, len(raw))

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
                if skipped_mtime > 0 and not self.skip_mtime_filter:
                    hint = (
                        f" Skipped {skipped_mtime} file(s) older than {range_desc}. "
                        f"If analyzing an exported bundle, use --analyze-dir (or pass the folder path directly)."
                    )
                else:
                    hint = f" ({range_desc} may exclude older rotated logs)."
                self.errors.append(
                    f"No {_cfg_product_name()} log files matched patterns in {self.found_log_dir!r}{hint}"
                )
            return

        # Determine optimal worker count
        max_workers = min(total_files, max(1, multiprocessing.cpu_count() or 4))
        _log(f"  Processing {total_files} file(s) with {max_workers} parallel worker(s)...")

        # ── Pre-pass: stream large unified_log.log files in-line ────────────
        # A DART-bundle unified_log.log can be several GB. Loading it into
        # memory wholesale would OOM the process. We detect it here by name
        # and size, process it synchronously with the streaming keyword filter,
        # then remove it from the normal parallel-dispatch queue.
        _UNIFIED_LOG_NAME_RE = re.compile(
            r'^(?:unified_log|log_show).*\.log(?:\.gz)?$', re.IGNORECASE
        )
        unified_log_files: List[str] = []
        normal_files: List[str] = []
        for fp in self.log_files:
            fn = os.path.basename(fp)
            if _UNIFIED_LOG_NAME_RE.match(fn):
                try:
                    size = os.path.getsize(fp)
                except OSError:
                    size = 0
                if size >= _UNIFIED_LOG_STREAM_THRESHOLD_BYTES:
                    unified_log_files.append(fp)
                    continue
            normal_files.append(fp)

        if unified_log_files:
            _log(f"  {len(unified_log_files)} large unified_log file(s) → streaming mode "
                 f"(keyword-filtered, ≤200K lines each)")
        for fp in unified_log_files:
            fname_u = os.path.basename(fp)
            try:
                fsize = os.path.getsize(fp)
            except OSError:
                fsize = 0
            size_str = (
                f"{fsize / 1073741824:.2f}GB" if fsize > 1073741824
                else f"{fsize / 1048576:.1f}MB" if fsize > 1048576
                else f"{fsize / 1024:.0f}KB"
            )
            _log(f"  Streaming {fname_u} ({size_str})...")
            _fp, streamed_lines, err = LogCollector._stream_unified_log_file(fp)
            if err:
                self.errors.append(err)
                _log(f"    ✗ {fname_u} — {err[:80]}")
            elif streamed_lines:
                self.lines.extend(streamed_lines)
                _log(f"    ✓ {fname_u} → {len(streamed_lines):,} lines (filtered)")
            else:
                _log(f"    - {fname_u} → 0 lines after keyword filter")

        # Classify files for logging (quick pass, no I/O).
        # .plist, .reg, .ips, .crash, .har, .wer, .dmp/.mdmp, .nettrace,
        # .tracev3 are NOT skipped — they go through the trace parser
        # pipeline via _EXT_PARSERS. .ztc remains skipped (encrypted
        # config); generic .zip/.tar continue to skip (only .log.zip /
        # _log.zip are special-cased above).
        skip_exts = {".ztc", ".zip", ".tar", ".bin", ".dat"}
        processable = []
        for fp in normal_files:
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
                    if error and error.startswith(_MERGED_WARNING):
                        self.errors.append(error)       # a warning: keep the lines
                        _log(f"  ⚠  {error}")
                        error = None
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
        # When analysing an offline DART bundle the pre-exported unified_log.log
        # has already been read (and keyword-filtered) by collect_file_logs().
        # Skip the live 'log show' query — it would query the *analyst's* machine,
        # not the target user's device, producing irrelevant results.
        if self.dart_bundle:
            _log(
                "  📦 DART bundle mode: skipping live 'log show' query "
                "(pre-exported unified_log.log was read from the bundle)"
            )
            return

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
                    cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                    timeout=self.unified_timeout
                )
                if result.returncode != 0:
                    stderr_msg = (result.stderr or "").strip()
                    if "requires" in stderr_msg.lower() or "denied" in stderr_msg.lower() or "authorization" in stderr_msg.lower():
                        self._vprint("  → access restricted; retrying without --info flag")
                        cmd_no_info = [c for c in cmd if c != "--info"]
                        try:
                            result = subprocess.run(
                                cmd_no_info, capture_output=True, text=True, encoding="utf-8", errors="replace",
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
        # In DART bundle mode the .evtx files from the bundle have already been
        # decoded by _process_single_file → _decode_evtx_file. Skip the live
        # wevtutil query to avoid mixing in events from the analyst's machine.
        if self.dart_bundle:
            _log(
                "  📦 DART bundle mode: skipping live wevtutil query "
                "(*.evtx files were decoded from the bundle)"
            )
            return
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
                    query_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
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
                with open(audit_log, "r", encoding="utf-8", errors="replace") as f:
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
    """Delegate to the unified timestamp parser in ``timeline`` (supports ISO-8601,
    custom ``product.yaml`` timestamp_formats, UTC+14 future cutoff, and year rollover)."""
    from .timeline import _extract_timestamp as _tl_extract_ts
    return _tl_extract_ts(line)


