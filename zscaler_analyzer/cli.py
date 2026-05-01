"""
Sift — YAML-driven log diagnostics engine (CLI entry point).

Usage:
    python3 -m zscaler_analyzer [OPTIONS]

Options:
    --hours N           Analyze logs from the last N hours (default: 24)
    --output PATH       Path to save HTML report (default: auto in --report-dir)
    --report-dir PATH   Directory for auto-timestamped reports (default: ~/Desktop)
    --text              Also save a plain-text version of the report
    --json-output PATH  Export findings as JSON (useful for SIEM / automation)
    --log-dir PATH      Log directory (default: auto-detect on this device)
    --analyze-dir PATH  Offline analysis of a log bundle directory
    --verbose           Enable verbose output during analysis
    --silent            Suppress all console output (for LaunchDaemon / MDM use)
    --validate-detections   Validate all YAML files and exit
    --auto-open         Auto-open HTML report in browser when done

Example:
    python3 -m zscaler_analyzer --hours 48 --output ~/Desktop/sift_report.html
    python3 -m zscaler_analyzer --analyze-dir /tmp/device_logs --text --verbose

Sift is product-agnostic — product-specific behavior (log paths, process
names, branding, detection categories, etc.) comes from product.yaml and
detections/*.yaml.
"""

import os
import re
import sys
import argparse
import datetime
import multiprocessing
import cProfile
import pstats
from pathlib import Path
from typing import Dict, List, Optional, Set

from .constants import (
    VERSION, SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SEV_LOW, SEV_INFO, SEVERITY_ORDER,
)
from .paths import _get_active_detections_dir
from .loaders import ISSUE_DEFINITIONS, _load_cause_effects_from_yaml
from .product_config import (
    cli_banner_text, report_filename_prefix as _cfg_report_prefix,
    product_name as _cfg_product_name,
)
from .utils import _setup_logging, _log, _debug
from .collectors import SystemInfo, LogCollector, _get_zscaler_version
from .analysis import IssueDetector, RootCauseCorrelator, Statistics
from .reporters import generate_html_report, generate_text_report, generate_json_report, _infer_os_from_lines
from .trace_parsers import parse_trace_file, format_trace_summary, TraceAnalysis, SUPPORTED_EXTENSIONS
from .deep_analysis import (
    run_deep_analysis, format_deep_analysis_text, DeepAnalysisResult,
    trace_findings_to_findings,
)
from .timeline_report import (
    build_connectivity_timeline,
    render_html as render_timeline_html,
    generate_unified_report,
)


def _auto_report_path(report_dir: str, extension: str = ".html") -> str:
    """Generate a timestamped report filename inside report_dir."""
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    prefix = _cfg_report_prefix()
    filename = f"{prefix}_{ts}{extension}"
    return os.path.join(os.path.expanduser(report_dir), filename)


def print_banner() -> None:
    banner_text = cli_banner_text().strip()
    lines = banner_text.splitlines()
    # Build a dynamic-width box
    max_len = max(len(l) for l in lines) + 4
    box_width = max(max_len, 50)
    _log("")
    _log("╔" + "═" * box_width + "╗")
    for line in lines:
        padded = f"  {line}  v{VERSION}" if line == lines[0] else f"  {line}"
        _log(f"║{padded:<{box_width}}║")
    _log("╚" + "═" * box_width + "╝")
    _log("")


# ──────────────────────────────────────────────────────────────────────────────
#  ARGUMENT PARSING
# ──────────────────────────────────────────────────────────────────────────────

def _positive_hours(value: str) -> float:
    """Window length in hours. Fractional values are accepted so the GUI can
    pass minutes (= hours / 60) and seconds (= hours / 3600) through the same
    flag without introducing parallel options."""
    try:
        n = float(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(
            f"hours must be a number: {value!r}"
        ) from e
    if n <= 0:
        raise argparse.ArgumentTypeError("hours must be greater than 0")
    if n > 24 * 365:
        raise argparse.ArgumentTypeError(
            "hours exceeds sensible maximum (8760); refine the window"
        )
    # Preserve int when the value is whole — keeps log output and existing
    # int-typed callsites unchanged for the common case.
    return int(n) if n == int(n) else n


# Accepted datetime formats (most specific to least)
_DATETIME_FORMATS = [
    "%Y-%m-%dT%H:%M:%S",   # ISO 8601
    "%Y-%m-%d %H:%M:%S",   # datetime with seconds
    "%Y-%m-%d %H:%M",      # datetime without seconds
    "%Y-%m-%dT%H:%M",      # ISO without seconds
    "%Y-%m-%d",             # date only (midnight)
    "%m/%d/%Y %H:%M:%S",   # US format
    "%m/%d/%Y %H:%M",      # US format without seconds
    "%m/%d/%Y",             # US date only
]


def _parse_datetime(value: str) -> datetime.datetime:
    """Parse a user-supplied datetime string in various common formats."""
    value = value.strip()
    for fmt in _DATETIME_FORMATS:
        try:
            return datetime.datetime.strptime(value, fmt)
        except ValueError:
            continue
    raise argparse.ArgumentTypeError(
        f"unrecognized date/time format: {value!r}\n"
        f"  Accepted formats: YYYY-MM-DD, YYYY-MM-DD HH:MM, "
        f"YYYY-MM-DD HH:MM:SS, YYYY-MM-DDTHH:MM:SS"
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=f"Analyze {_cfg_product_name()} and system logs to diagnose issues.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--hours", type=_positive_hours, default=24,
        help="Analyze logs from the last N hours (default: 24). "
             "Ignored when --from-date / --to-date are specified.",
    )
    parser.add_argument(
        "--from-date", type=_parse_datetime, default=None, metavar="DATETIME",
        help="Start of analysis window (e.g. '2026-04-06', '2026-04-06 18:00', "
             "'2026-04-06T18:00:00'). Used with --to-date for an absolute time range. "
             "Overrides --hours.",
    )
    parser.add_argument(
        "--to-date", type=_parse_datetime, default=None, metavar="DATETIME",
        help="End of analysis window (e.g. '2026-04-08', '2026-04-08 14:00'). "
             "Defaults to now if --from-date is set without --to-date.",
    )
    parser.add_argument(
        "--output", default=None,
        help="Output HTML report path (default: auto-timestamped in --report-dir)",
    )
    parser.add_argument(
        "--report-dir", default=None, metavar="PATH",
        help="Directory for auto-timestamped reports when --output is not set (default: same directory as this script)",
    )
    parser.add_argument(
        "--text", action="store_true",
        help="Also generate a plain-text (.txt) report",
    )
    parser.add_argument(
        "--json-output", default=None, metavar="PATH",
        help="Export findings as JSON (for automation / SIEM integration)",
    )
    parser.add_argument(
        "--log-dir", default=None, metavar="PATH",
        help="Log directory (default: auto-detect standard paths on this device)",
    )
    parser.add_argument(
        "--analyze-dir", default=None, metavar="PATH",
        help="Offline: analyze logs from another device's exported directory",
    )
    parser.add_argument(
        "--target-os", default=None, choices=["macos", "windows", "linux"],
        help="Target OS for fix recommendations (e.g., --target-os windows shows "
             "Windows-specific fixes first). Auto-detected from log content if omitted. "
             "Use with --analyze-dir when analyzing logs from a different OS.",
    )
    parser.add_argument(
        "--verbose", action="store_true",
        help="Verbose output during analysis (ignored in --silent mode)",
    )
    parser.add_argument(
        "--silent", action="store_true",
        help="Suppress all console output (suitable for LaunchDaemon / MDM / cron use)",
    )
    parser.add_argument(
        "--log-output", default=None, metavar="PATH",
        help="Redirect all console output to a log file (implies --silent on stdout)",
    )
    parser.add_argument(
        "--no-syslog", action="store_true",
        help="Skip OS system log collection (faster, less data)",
    )
    parser.add_argument(
        "--include-debug", action="store_true",
        help="Include DEBUG-level log entries in analysis",
    )
    parser.add_argument(
        "--timeout", type=int, default=60, metavar="N",
        help="Unified log query timeout in seconds (default: 60)",
    )
    parser.add_argument(
        "--max-lines", type=int, default=0, metavar="N",
        help="Maximum total log lines to scan across all sources "
             "(0 = no limit; default: 0)",
    )
    parser.add_argument(
        "--trace-lines", default=None, metavar="PATH",
        help="Write every matched log line to the given file for detailed troubleshooting "
             "(may be large).",
    )
    parser.add_argument(
        "--auto-open", action="store_true",
        help="Auto-open the HTML report in the default browser when done",
    )
    parser.add_argument(
        "--debug-log", default=None, metavar="PATH",
        help="Write a detailed debug log of every script step to the given file. "
             "If set to 'auto', creates zscaler_debug_<timestamp>.log in the script directory.",
    )
    parser.add_argument(
        "--validate-detections", action="store_true",
        help="Validate all YAML detection files in detections/ and exit. "
             "Checks for required fields, duplicate IDs, dangling cause-effect references, "
             "and regex compilation errors.",
    )
    parser.add_argument(
        "--trace-file", default=None, action="append", metavar="PATH",
        help="Network/client trace file(s) to analyze alongside product logs. "
             "Supports: .etl (Windows Event Trace), .pcap/.pcapng (packet capture), "
             ".evtx (Windows Event Log), .cab (diagnostic bundle). "
             "Can be specified multiple times: --trace-file A --trace-file B",
    )
    parser.add_argument(
        "--trace-only", action="store_true", default=False,
        help="Analyze only trace files (--trace-file) without scanning a log "
             "directory. Skips product log collection, issue detection, and "
             "root-cause correlation. Generates a report with trace analysis only.",
    )
    parser.add_argument(
        "--profile", nargs="?", const="", default=None, metavar="PATH",
        help="Enable cProfile profiling. If a path is given, save stats to that file; "
             "otherwise print top 30 bottlenecks to console.",
    )
    parser.add_argument(
        "--diagnostic", nargs="?", const="auto", default=None, metavar="PATH",
        help="Generate a diagnostic trace: per-phase RSS samples (1Hz), tracemalloc "
             "top allocators, per-source line counts, per-detection scan times. "
             "Output goes to a timestamped folder (default: ~/Desktop/sift_diagnostic_<ts>/, "
             "or pass an explicit path). Use this when investigating slow / memory-heavy "
             "runs — the output folder contains everything needed to pinpoint the runaway.",
    )
    parser.add_argument(
        "--timeline", action="store_true",
        help="(Deprecated / no-op) Timeline is now built into the unified HTML "
             "report by default. This flag is accepted for backward compatibility.",
    )
    return parser


# ──────────────────────────────────────────────────────────────────────────────
#  MAIN
# ──────────────────────────────────────────────────────────────────────────────

def _run_detection_validation() -> int:
    """Validate all YAML detection files and cause-effect pairs. Returns 0 on success."""
    import re as _re
    errors = []
    warnings = []

    # 1. Check issue definitions loaded
    if not ISSUE_DEFINITIONS:
        errors.append("No issue definitions loaded from YAML files!")
    else:
        print(f"  ✓  Loaded {len(ISSUE_DEFINITIONS)} detection definitions")

    # 2. Check for duplicate IDs
    seen_ids: Dict[str, str] = {}
    for defn in ISSUE_DEFINITIONS:
        did = defn.get("id", "UNKNOWN")
        if did in seen_ids:
            errors.append(f"Duplicate detection ID: {did}")
        seen_ids[did] = defn.get("title", "")

    # 3. Validate required fields. `patterns:` is required for legacy
    #    detections, but DSL-only detections (which have a `detect:`
    #    block) don't need it — the engine evaluates the detect block
    #    directly and `patterns:` is just legacy regression-safety
    #    documentation.
    required_fields = ["id", "name", "severity", "category", "description", "fixes"]
    for defn in ISSUE_DEFINITIONS:
        did = defn.get("id", "UNKNOWN")
        for field in required_fields:
            if field not in defn or not defn[field]:
                errors.append(f"{did}: missing required field '{field}'")
        # `patterns:` OR `detect:` must be present, but not necessarily both.
        if not defn.get("patterns") and not defn.get("detect"):
            errors.append(
                f"{did}: must define either `patterns:` (legacy) or `detect:` (DSL)"
            )
        # Validate severity
        sev = defn.get("severity", "")
        if sev not in (SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SEV_LOW, SEV_INFO,
                       "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            errors.append(f"{did}: invalid severity '{sev}'")

    # 4. Validate regex patterns compile
    for defn in ISSUE_DEFINITIONS:
        did = defn.get("id", "UNKNOWN")
        for i, pat in enumerate(defn.get("patterns", [])):
            try:
                _re.compile(pat)
            except _re.error as e:
                errors.append(f"{did}: pattern[{i}] invalid regex: {e}")

    # 5. Validate cause-effect pairs reference existing IDs
    pairs = RootCauseCorrelator.CAUSE_EFFECT_PAIRS
    print(f"  ✓  Loaded {len(pairs)} cause-effect pairs")
    for cause, effect in pairs:
        if cause not in seen_ids:
            warnings.append(f"Cause-effect pair ({cause} → {effect}): "
                          f"cause '{cause}' not found in detections")
        if effect not in seen_ids:
            warnings.append(f"Cause-effect pair ({cause} → {effect}): "
                          f"effect '{effect}' not found in detections")

    # 6. Check for IDs in cause-effect pairs that don't appear in any pair
    ce_ids = set()
    for c, e in pairs:
        ce_ids.add(c)
        ce_ids.add(e)
    orphan_ids = set(seen_ids.keys()) - ce_ids
    if orphan_ids:
        warnings.append(f"{len(orphan_ids)} detection(s) not referenced in any "
                       f"cause-effect pair: {', '.join(sorted(orphan_ids)[:10])}"
                       f"{'...' if len(orphan_ids) > 10 else ''}")

    # Print results
    if warnings:
        print(f"\n  ⚠  {len(warnings)} warning(s):")
        for w in warnings:
            print(f"     - {w}")
    if errors:
        print(f"\n  ✗  {len(errors)} error(s):")
        for e in errors:
            print(f"     - {e}")
        return 1
    else:
        print(f"\n  ✓  All validations passed!")
        return 0


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()

    # ── Setup profiler (if requested) ──────────────────────────────────────────
    profiler = None
    if args.profile is not None:
        profiler = cProfile.Profile()
        profiler.enable()

    # ── Setup diagnostic tracer (if requested) ────────────────────────────────
    diagnostic_dir: Optional[str] = None
    if args.diagnostic is not None:
        from . import diagnostic as _diag
        if args.diagnostic == "auto" or not args.diagnostic:
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            diagnostic_dir = os.path.expanduser(
                f"~/Desktop/sift_diagnostic_{ts}"
            )
        else:
            diagnostic_dir = os.path.abspath(os.path.expanduser(args.diagnostic))
        _diag.enable(diagnostic_dir)
        _log(f"  Diagnostic tracing → {diagnostic_dir}")

    # ── Validate-only mode ────────────────────────────────────────────────────
    if args.validate_detections:
        print("=" * 60)
        print("  YAML Detection Validation")
        print("=" * 60)
        result = _run_detection_validation()
        if profiler:
            profiler.disable()
            if args.profile:  # path was given
                profiler.dump_stats(args.profile)
                _log(f"  ✓  Profile stats saved: {args.profile}")
            else:
                _log("\n  PROFILING RESULTS (top 30 by cumulative time):")
                ps = pstats.Stats(profiler)
                ps.sort_stats("cumulative")
                ps.print_stats(30)
        return result

    # ── Validate --from-date / --to-date ─────────────────────────────────────
    if args.to_date and not args.from_date:
        parser.error("--to-date requires --from-date")
    if args.from_date and args.to_date and args.from_date >= args.to_date:
        parser.error("--from-date must be earlier than --to-date")

    # ── Offline mode setup ────────────────────────────────────────────────────
    offline = bool(args.analyze_dir)
    if offline:
        args.no_syslog = True
        args.log_dir = os.path.abspath(os.path.expanduser(args.analyze_dir))

    # ── Logging setup (before any _log() calls) ─────────────────────────────
    silent = args.silent or bool(args.log_output)

    # Resolve --debug-log path
    debug_log_path = None
    if args.debug_log:
        if args.debug_log.lower() == "auto":
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            debug_dir = os.path.dirname(os.path.abspath(__file__)) or "."
            if offline and args.analyze_dir:
                debug_dir = os.path.abspath(os.path.expanduser(args.analyze_dir))
            debug_log_path = os.path.join(debug_dir, f"zscaler_debug_{ts}.log")
        else:
            debug_log_path = os.path.abspath(os.path.expanduser(args.debug_log))

    _setup_logging(silent=silent, log_output=args.log_output, debug_log=debug_log_path)

    if debug_log_path:
        _log(f"[+] Debug log:       {debug_log_path}")

    # verbose only makes sense if not fully silent
    verbose = args.verbose and not silent

    # ── Resolve output path ─────────────────────────────────────────────────
    if args.output:
        output_path = os.path.abspath(os.path.expanduser(args.output))
    else:
        # Default priority: --report-dir > --analyze-dir > script directory
        if args.report_dir:
            report_dir = args.report_dir
        elif offline and args.analyze_dir:
            report_dir = os.path.abspath(os.path.expanduser(args.analyze_dir))
        else:
            report_dir = os.path.dirname(os.path.abspath(__file__)) or "."
        output_path = os.path.abspath(_auto_report_path(report_dir, ".html"))

    out_parent = Path(output_path).parent
    try:
        out_parent.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        print(
            f"ERROR: Cannot create output directory {out_parent}: {e}",
            file=sys.stderr,
        )
        return 2

    # ── Banner + startup info ────────────────────────────────────────────────
    print_banner()
    _debug(f"Script started — version {VERSION}")
    _debug(f"Python {sys.version}")
    _debug(f"Platform: {sys.platform}")
    _debug(f"Arguments: {vars(args)}")
    _debug(f"CPU count: {multiprocessing.cpu_count()}")
    if args.from_date:
        _to_str = args.to_date.strftime("%Y-%m-%d %H:%M:%S") if args.to_date else "now"
        _log(f"[+] Analysis window: {args.from_date.strftime('%Y-%m-%d %H:%M:%S')} → {_to_str}")
    else:
        _log(f"[+] Analysis window: last {args.hours} hours")
    _log(f"[+] Output:          {output_path}")
    if offline:
        _log(f"[+] Mode:            Offline analysis (--analyze-dir)")
    if args.log_dir:
        _log(
            f"[+] Log directory:   "
            f"{os.path.abspath(os.path.expanduser(args.log_dir))} (--log-dir)"
        )
    else:
        _log(f"[+] Log directory:   (auto-detect {_cfg_product_name()} paths on this device)")

    # ── Collect system info once ─────────────────────────────────────────────
    _debug("Collecting system information...")
    sysinfo = SystemInfo(offline=offline, analyze_dir=args.analyze_dir)
    _debug(f"System info: hostname={sysinfo.hostname}, os={sysinfo.os_name} {sysinfo.os_version}, zscaler={sysinfo.zscaler_ver}")

    # ══ TRACE-ONLY MODE ═════════════════════════════════════════════════════
    # Analyze only trace files — skip log collection, issue detection, and
    # root-cause correlation entirely.
    if getattr(args, "trace_only", False):
        trace_paths = list(args.trace_file or [])
        if not trace_paths:
            print("ERROR: --trace-only requires at least one --trace-file.", file=sys.stderr)
            return 2

        _log(f"\n[1/2] Analyzing {len(trace_paths)} trace file(s) (trace-only mode)...")
        trace_analyses_to: List[TraceAnalysis] = []
        deep_results_to: List[DeepAnalysisResult] = []
        for tf_path in trace_paths:
            tf_path = os.path.abspath(os.path.expanduser(tf_path))
            if not os.path.isfile(tf_path):
                _log(f"  ⚠  Trace file not found: {tf_path}")
                continue
            trace = parse_trace_file(tf_path)
            trace_analyses_to.append(trace)
            _log(f"  ✓  {os.path.basename(tf_path)}: "
                 f"{len(trace.events):,} events, "
                 f"duration={trace.duration_str}")
            if trace.errors:
                for err in trace.errors:
                    _log(f"      ⚠  {err}")
            _log(f"  Running deep analysis on {os.path.basename(tf_path)}...")
            deep = run_deep_analysis(trace)
            deep_results_to.append(deep)
            if deep.critical_findings:
                _log(f"  ✗  {len(deep.critical_findings)} critical finding(s):")
                for cf in deep.critical_findings[:5]:
                    _log(f"      {cf}")
            if deep.warnings:
                _log(f"  ⚠  {len(deep.warnings)} warning(s)")
            if deep.wifi_health_score >= 0:
                _log(f"  WiFi health: {deep.wifi_health_score}/100")

        if not trace_analyses_to:
            print("ERROR: No valid trace files found.", file=sys.stderr)
            return 2

        # ── Bridge trace findings into the detection system ──────────────
        _log("  Bridging trace findings into detection system...")
        trace_findings = trace_findings_to_findings(
            deep_results_to, trace_analyses_to,
        )
        if trace_findings:
            _log(f"  ✓  {len(trace_findings)} finding(s) from trace analysis")
            for tf in trace_findings:
                _log(f"      [{tf.severity}] {tf.name}: {tf.hit_count} evidence line(s)")

        # ── Correlate root causes ────────────────────────────────────────
        correlator = RootCauseCorrelator(trace_findings)
        root_causes, secondary_ids = correlator.correlate()
        if root_causes:
            _log(f"  ✓  {len(root_causes)} root cause(s) identified from trace data")

        _log(f"\n[2/2] Generating report...")
        # Create minimal stubs for the report generator
        collector = LogCollector(
            log_dir=None, hours=args.hours, verbose=verbose,
            include_debug=False, unified_timeout=args.timeout,
        )
        stats = Statistics(collector, trace_findings)
        generate_unified_report(
            stats=stats, findings=trace_findings,
            root_causes=root_causes, secondary_ids=secondary_ids,
            collector=collector, hours=args.hours, report_path=output_path,
            sysinfo=sysinfo, detected_os="unknown",
            trace_analyses=trace_analyses_to, deep_results=deep_results_to,
            enterprise_config=None,
        )
        size_kb = os.path.getsize(output_path)
        _log(f"  ✓  HTML report saved: {output_path}")
        _log(f"HTML report size: {size_kb:,} bytes")

        if args.text:
            text_path = output_path.replace(".html", ".txt")
            generate_text_report(
                stats=stats, findings=trace_findings,
                root_causes=root_causes, secondary_ids=secondary_ids,
                collector=collector, hours=args.hours, report_path=text_path,
                sysinfo=sysinfo, detected_os="unknown",
            )
            _log(f"  ✓  Text report saved: {text_path}")

        elapsed = (datetime.datetime.now() - datetime.datetime.now()).total_seconds()
        _log(f"\n{'─' * 60}")
        _log(f"  TRACE ANALYSIS COMPLETE — {len(trace_analyses_to)} file(s) analyzed")
        _log(f"{'─' * 60}")
        _log(f"\n  Open your report: open \"{output_path}\"")

        if getattr(args, "auto_open", False):
            import webbrowser
            webbrowser.open(f"file://{output_path}")

        if profiler:
            profiler.disable()
            if args.profile:  # path was given
                profiler.dump_stats(args.profile)
                _log(f"  ✓  Profile stats saved: {args.profile}")
            else:
                _log("\n  PROFILING RESULTS (top 30 by cumulative time):")
                ps = pstats.Stats(profiler)
                ps.sort_stats("cumulative")
                ps.print_stats(30)

        return 0

    # ── 1. COLLECT LOGS ──────────────────────────────────────────────────────
    _log("\n[1/4] Collecting logs...")
    _debug("Phase 1: Log collection starting")
    t1_start = datetime.datetime.now()
    collector = LogCollector(
        log_dir=args.log_dir,
        hours=args.hours,
        verbose=verbose,
        include_debug=args.include_debug,
        unified_timeout=args.timeout,
        skip_mtime_filter=offline,
        max_lines=args.max_lines if getattr(args, "max_lines", 0) > 0 else None,
        time_start=args.from_date,
        time_end=args.to_date,
    )

    if not collector.find_log_dir():
        if args.log_dir:
            print("ERROR: Invalid --log-dir; see errors below.", file=sys.stderr)
            for e in collector.errors:
                print(f"  ! {e}", file=sys.stderr)
            return 2
        _log(f"  ⚠  No log directory found under standard {_cfg_product_name()} paths.")
        _log("      Pass --log-dir /path/to/logs explicitly.")
    else:
        _debug(f"Log directory found: {collector.found_log_dir}")
        collector.collect_file_logs()
        _log(
            f"  ✓  {len(collector.log_files)} log file(s), "
            f"{len(collector.lines):,} lines from {collector.found_log_dir}"
        )
        _debug(f"File log collection: {len(collector.log_files)} files, {len(collector.lines):,} lines, errors={len(collector.errors)}")

    if not args.no_syslog:
        _log("  Querying OS system log (may take up to 60 seconds)...")
        _debug("Starting system log collection...")
        collector.collect_unified_logs()
        _log(f"  ✓  {len(collector.unified_lines):,} lines from system log")
        _debug(f"System log: {len(collector.unified_lines):,} lines")
    else:
        _log("  (Skipping system log — --no-syslog flag set)")

    # Per-line timestamp filtering when an absolute date range is active
    dropped = collector.filter_lines_by_timestamp()
    if dropped:
        _log(f"  ✓  Filtered {dropped:,} lines outside date range")

    all_lines = collector.all_lines()
    total = len(all_lines)
    _log(f"  ✓  Total: {total:,} log lines to analyze")
    t1_elapsed = (datetime.datetime.now() - t1_start).total_seconds()
    _debug(f"Phase 1 completed in {t1_elapsed:.1f}s — {total:,} total lines")

    # ── 1a. ENTERPRISE CONFIG (auto-detect from log content) ─────────────
    from .enterprise_config import (
        get_enterprise_config, set_enterprise_config,
        auto_detect_cloud_instance, auto_detect_vpn_domains, auto_detect_ad_domains,
        auto_detect_pac_urls, auto_extract_pac_content,
        auto_extract_forwarding_profiles,
    )
    ent_cfg = get_enterprise_config(
        search_dirs=[args.analyze_dir] if args.analyze_dir else None
    )
    auto_detected_items = []
    # all_lines is List[Tuple[str, str]] — extract just the text for auto-detect.
    # NOTE: This holds a parallel list of references to the same line strings
    # for the duration of the enterprise auto-detect block. We delete it
    # explicitly at the end of this block (`del _text_lines`) so the
    # references release before scan_start, letting the GC reclaim line
    # storage if any of the original tuples become unreferenced.
    _text_lines = [t[1] if isinstance(t, tuple) else t for t in all_lines]
    if not ent_cfg.zscaler_cloud and _text_lines:
        cloud = auto_detect_cloud_instance(_text_lines)
        if cloud:
            ent_cfg.zscaler_cloud = cloud
            ent_cfg._compile()
            auto_detected_items.append(f"cloud={cloud}")
    if not ent_cfg.vpn_domains and _text_lines:
        vpn = auto_detect_vpn_domains(_text_lines)
        if vpn:
            ent_cfg.vpn_domains = vpn
            ent_cfg._compile()
            auto_detected_items.append(f"vpn_domains={len(vpn)}")
    if not ent_cfg.ad_domains and _text_lines:
        ad = auto_detect_ad_domains(_text_lines)
        if ad:
            ent_cfg.ad_domains = ad
            ent_cfg._compile()
            auto_detected_items.append(f"ad_domains={len(ad)}")
    # PAC URL discovery
    if not ent_cfg.pac_urls and _text_lines:
        pac_urls = auto_detect_pac_urls(_text_lines)
        if pac_urls:
            ent_cfg.pac_urls = pac_urls
            auto_detected_items.append(f"pac_urls={len(pac_urls)}")
    # PAC content extraction (scan ALL lines — PAC appears in tunnel logs)
    if not ent_cfg.pac_raw_js and _text_lines:
        pac_data = auto_extract_pac_content(_text_lines)
        if pac_data["raw_js"]:
            ent_cfg.pac_raw_js = pac_data["raw_js"]
            ent_cfg.pac_bypass_domains = pac_data["bypass_domains"]
            ent_cfg.pac_proxy_targets = pac_data["proxy_targets"]
            ent_cfg.pac_always_proxy = pac_data["always_proxy"]
            parts = []
            if pac_data["bypass_domains"]:
                parts.append(f"{len(pac_data['bypass_domains'])} bypass domains")
            if pac_data["always_proxy"]:
                parts.append(f"{len(pac_data['always_proxy'])} always-proxy domains")
            if pac_data["proxy_targets"]:
                parts.append(f"proxy={','.join(pac_data['proxy_targets'])}")
            auto_detected_items.append(f"pac_content({', '.join(parts)})")
            # Also populate corp_domains from bypass if empty
            if not ent_cfg.corp_domains and pac_data["bypass_domains"]:
                ent_cfg.corp_domains = pac_data["bypass_domains"]
                ent_cfg._compile()
    set_enterprise_config(ent_cfg)
    if ent_cfg.zscaler_cloud:
        _log(f"  ✓  Enterprise config: cloud={ent_cfg.zscaler_cloud}, "
             f"gateway={ent_cfg.get_gateway_placeholder()}")
    if auto_detected_items:
        _log(f"  ✓  Auto-detected from logs: {', '.join(auto_detected_items)}")
    if ent_cfg.pac_urls:
        _log(f"  ✓  PAC URLs: {', '.join(ent_cfg.pac_urls[:3])}")
    if ent_cfg.pac_bypass_domains:
        _log(f"  ✓  PAC bypass (DIRECT): {', '.join(ent_cfg.pac_bypass_domains[:8])}"
             + (f" (+{len(ent_cfg.pac_bypass_domains)-8} more)" if len(ent_cfg.pac_bypass_domains) > 8 else ""))
    if ent_cfg.pac_always_proxy:
        _log(f"  ✓  PAC always-proxy: {', '.join(ent_cfg.pac_always_proxy[:5])}"
             + (f" (+{len(ent_cfg.pac_always_proxy)-5} more)" if len(ent_cfg.pac_always_proxy) > 5 else ""))
    if ent_cfg.pac_proxy_targets:
        _log(f"  ✓  Corporate proxy servers: {', '.join(ent_cfg.pac_proxy_targets)}")
    # Forwarding profile extraction
    if not ent_cfg.forwarding_profiles and _text_lines:
        fwd_profiles = auto_extract_forwarding_profiles(_text_lines)
        if fwd_profiles:
            ent_cfg.forwarding_profiles = fwd_profiles
            auto_detected_items.append(f"forwarding_profiles={len(fwd_profiles)}")
            # Log profile types seen
            ptypes = sorted(set(p["profile_type"] for p in fwd_profiles if p.get("profile_type")))
            _log(f"  ✓  Forwarding profiles: {len(fwd_profiles)} snapshots, types: {', '.join(ptypes)}")
            # Log unique proxy action types
            actions = sorted(set(p["proxyActionType"] for p in fwd_profiles if p.get("proxyActionType")))
            if actions:
                _log(f"  ✓  Proxy action types seen: {', '.join(actions)}")
            # Log tunnel fallback types
            fallbacks = sorted(set(p["tunnel2FallbackType"] for p in fwd_profiles if p.get("tunnel2FallbackType")))
            if fallbacks:
                _log(f"  ✓  Tunnel fallback types: {', '.join(fallbacks)}")
    set_enterprise_config(ent_cfg)
    _debug(f"Enterprise config: {ent_cfg}")

    # Release the parallel string-references list now that auto-detect is
    # done. On 770k-line bundles this is ~6 MB of pointer overhead plus
    # whatever per-string churn the GC was deferring while the list lived.
    del _text_lines

    # ── 1b. PARSE TRACE FILES (if any) ───────────────────────────────────
    trace_analyses: List[TraceAnalysis] = []
    deep_results: List[DeepAnalysisResult] = []

    # Auto-discover trace files in the log / analyze directory
    trace_file_paths: List[str] = list(args.trace_file or [])
    _auto_scan_dirs = []
    if collector.found_log_dir:
        _auto_scan_dirs.append(collector.found_log_dir)
    if args.analyze_dir and args.analyze_dir not in _auto_scan_dirs:
        _auto_scan_dirs.append(args.analyze_dir)
    # Filename patterns that indicate a parseable trace-format text file.
    # Includes:
    #   (1) Cisco DART / wevtutil text exports — AnyConnectVPN.txt etc.
    #   (2) PowerShell `Name : Value` block snapshots commonly produced by
    #       Get-NetRoute / Get-NetIPAddress / Get-DnsClientServerAddress /
    #       Get-NetConnectionProfile / Get-NetAdapter / Get-WlanProfile etc.
    # The actual parser (`_parse_txt_dispatch`) content-sniffs to decide.
    # Other .txt files continue through the normal log-line scanner.
    _TXT_TRACE_RE = re.compile(
        r"^(?:"
        # Cisco DART exports
        r"AnyConnectVPN|CiscoSecureClient|NetworkAccessManager|"
        r"NetworkVisibility|SecureFirewallPosture|securefirewallposture|"
        r"ZeroTrustAccess|"
        # PowerShell network snapshots — common filenames
        r"routes|ip_addresses|ip_config|dns_servers|connection_profiles|"
        r"adapters|wlan_interfaces|wlan_connected_profile|wlan_autoconfig|"
        r"netstat|tcp_zscaler|dns_zscaler"
        r")[^/\\]*\.txt$", re.IGNORECASE,
    )
    for _scan_dir in _auto_scan_dirs:
        try:
            for _root, _dirs, _files in os.walk(_scan_dir):
                for _fn in _files:
                    _ext = os.path.splitext(_fn)[1].lower()
                    if _ext not in SUPPORTED_EXTENSIONS:
                        continue
                    # .txt auto-discovery limited to known DART exports
                    if _ext == ".txt" and not _TXT_TRACE_RE.match(_fn):
                        continue
                    _full = os.path.join(_root, _fn)
                    if _full not in trace_file_paths:
                        trace_file_paths.append(_full)
        except OSError:
            pass

    if trace_file_paths:
        _log(f"\n[1b/4] Analyzing trace file(s)... ({len(trace_file_paths)} found)")
        for tf_path in trace_file_paths:
            tf_path = os.path.abspath(os.path.expanduser(tf_path))
            if not os.path.isfile(tf_path):
                _log(f"  ⚠  Trace file not found: {tf_path}")
                continue
            trace = parse_trace_file(tf_path)
            # Skip results that produced no events AND have no useful errors
            # — these come from fall-through .txt sniffs (file IS plain text,
            # not a recognized trace format). They'd otherwise clutter the
            # report with empty trace entries.
            if not trace.events and not trace.errors:
                continue
            if not trace.events and trace.file_type in ("text", "unknown"):
                continue
            trace_analyses.append(trace)
            _log(f"  ✓  {os.path.basename(tf_path)}: "
                 f"{len(trace.events):,} events, "
                 f"duration={trace.duration_str}")
            if trace.errors:
                for err in trace.errors:
                    _log(f"      ⚠  {err}")

            # Run deep analysis
            _log(f"  Running deep analysis on {os.path.basename(tf_path)}...")
            deep = run_deep_analysis(trace)
            deep_results.append(deep)

            # Print summary
            if deep.critical_findings:
                _log(f"  ✗  {len(deep.critical_findings)} critical finding(s):")
                for cf in deep.critical_findings[:5]:
                    _log(f"      {cf}")
            if deep.warnings:
                _log(f"  ⚠  {len(deep.warnings)} warning(s)")
            if deep.wifi and deep.wifi_health_score >= 0:
                _log(f"  WiFi health: {deep.wifi_health_score}/100")
            if deep.decodable_params:
                _log(f"  {len(deep.decodable_params)} encoded parameter(s) decoded locally")

    # ── 2. DETECT ISSUES ─────────────────────────────────────────────────────
    _log("\n[2/4] Detecting issues...")
    _debug("Phase 2: Issue detection starting")
    t2_start = datetime.datetime.now()
    detector = IssueDetector(
        all_lines,
        verbose=verbose,
        trace_path=os.path.abspath(os.path.expanduser(args.trace_lines))
        if getattr(args, "trace_lines", None) else None,
        # Pass parsed trace analyses through so the DSL engine can use
        # them as event input alongside line-scanned text logs.
        trace_analyses=trace_analyses,
    )
    findings = detector.detect()
    t2_elapsed = (datetime.datetime.now() - t2_start).total_seconds()
    _log(
        f"  ✓  {len(findings)} issue(s) found across "
        f"{len(ISSUE_DEFINITIONS)} checks"
    )
    _debug(f"Phase 2 completed in {t2_elapsed:.1f}s — {len(findings)} findings")
    for f in findings:
        _debug(f"  Finding: {f.id} [{f.severity}] {f.name} — {f.hit_count} hits")

    # ── 2b. BRIDGE TRACE FINDINGS INTO DETECTION SYSTEM ──────────────────────
    if deep_results:
        _log("  Bridging trace analysis findings into detection system...")
        trace_bridge_findings = trace_findings_to_findings(
            deep_results, trace_analyses,
        )
        if trace_bridge_findings:
            findings.extend(trace_bridge_findings)
            _log(f"  ✓  {len(trace_bridge_findings)} trace-derived finding(s) "
                 f"added (total: {len(findings)})")
            for bf in trace_bridge_findings:
                _debug(f"  Trace finding: {bf.id} [{bf.severity}] {bf.name}")

    # ── 3. CORRELATE ROOT CAUSES ─────────────────────────────────────────────
    _log("\n[3/4] Correlating root causes...")
    _debug("Phase 3: Root cause correlation starting")
    t3_start = datetime.datetime.now()
    correlator = RootCauseCorrelator(findings)
    root_causes, secondary_ids = correlator.correlate()
    t3_elapsed = (datetime.datetime.now() - t3_start).total_seconds()
    _log(
        f"  ✓  {len(root_causes)} root cause(s) identified, "
        f"{len(secondary_ids)} secondary"
    )
    _debug(f"Phase 3 completed in {t3_elapsed:.3f}s")

    # ── 4. GENERATE REPORTS ───────────────────────────────────────────────────
    _log("\n[4/4] Generating report(s)...")
    _debug("Phase 4: Report generation starting")
    t4_start = datetime.datetime.now()
    _log("  Computing statistics...")
    stats = Statistics(collector, findings)
    _log(f"  Findings by severity: {stats.critical_count} critical, {stats.high_count} high, "
         f"{stats.medium_count} medium, {stats.low_count} low")

    # Detect OS from log content for platform-aware fix recommendations
    detected_os = "unknown"
    if getattr(args, 'target_os', None):
        detected_os = args.target_os
        _log(f"  Using --target-os override: {detected_os}")
    else:
        _log("  Inferring source OS from log content...")
        detected_os = _infer_os_from_lines(all_lines)
    if detected_os != "unknown":
        _log(f"  Detected source OS: {detected_os} — {detected_os}-specific fixes will appear first")
    else:
        _log("  Could not determine source OS — showing all platform fixes equally")

    _log(f"  Adapting fix recommendations for {detected_os} platform...")
    _debug(f"Building unified HTML report with {len(findings)} findings, {len(root_causes)} root causes...")
    _log(f"  Generating unified HTML report...")
    generate_unified_report(
        stats, findings, root_causes, secondary_ids,
        collector, args.hours, output_path, sysinfo,
        detected_os=detected_os,
        trace_analyses=trace_analyses,
        deep_results=deep_results,
        enterprise_config=ent_cfg,
    )
    _log(f"  ✓  HTML report saved: {output_path}")
    _debug(f"HTML report size: {os.path.getsize(output_path):,} bytes")

    if args.text:
        text_path = re.sub(r"\.html$", ".txt", output_path, flags=re.IGNORECASE)
        if text_path == output_path:
            text_path = output_path + ".txt"
        _debug(f"Building text report...")
        _log(f"  Generating text report...")
        generate_text_report(
            stats, findings, root_causes, secondary_ids,
            collector, args.hours, text_path, sysinfo,
            detected_os=detected_os,
        )
        _log(f"  ✓  Text report saved: {text_path}")
        _debug(f"Text report size: {os.path.getsize(text_path):,} bytes")

    if args.json_output:
        json_path = os.path.abspath(os.path.expanduser(args.json_output))
        Path(json_path).parent.mkdir(parents=True, exist_ok=True)
        _debug(f"Building JSON report...")
        _log(f"  Generating JSON report...")
        generate_json_report(
            stats, findings, root_causes, secondary_ids,
            collector, args.hours, json_path, sysinfo,
        )
        _log(f"  ✓  JSON report saved: {json_path}")
        _debug(f"JSON report size: {os.path.getsize(json_path):,} bytes")

    t4_elapsed = (datetime.datetime.now() - t4_start).total_seconds()
    _debug(f"Phase 4 completed in {t4_elapsed:.1f}s")
    total_elapsed = (datetime.datetime.now() - t1_start).total_seconds()
    _debug(f"Total execution time: {total_elapsed:.1f}s")

    # ── CONSOLE SUMMARY ───────────────────────────────────────────────────────
    _log("\n" + "─" * 60)
    _log(
        f"  SUMMARY: {stats.total_findings} finding(s)  |  "
        f"{stats.critical_count} CRITICAL  {stats.high_count} HIGH"
    )
    if root_causes:
        _log("\n  TOP ROOT CAUSES:")
        for rc in root_causes[:5]:
            _log(f"    [{rc.severity:8}] {rc.id}: {rc.name}")
    _log("─" * 60)
    _log(f'\n  Open your report: open "{output_path}"')
    _log("")

    if collector.errors:
        _log("  ⚠ Collection warnings:")
        for e in collector.errors:
            _log(f"    ! {e}")

    # ── AUTO-OPEN ─────────────────────────────────────────────────────────────
    if args.auto_open:
        try:
            import webbrowser
            webbrowser.open(output_path)
        except Exception:
            pass  # non-fatal if auto-open fails (e.g. headless environment)

    # ── PROFILING OUTPUT ───────────────────────────────────────────────────────
    if profiler:
        profiler.disable()
        if args.profile:  # path was given
            profiler.dump_stats(args.profile)
            _log(f"  ✓  Profile stats saved: {args.profile}")
        else:
            _log("\n  PROFILING RESULTS (top 30 by cumulative time):")
            ps = pstats.Stats(profiler)
            ps.sort_stats("cumulative")
            ps.print_stats(30)

    # ── Finalize diagnostic trace ────────────────────────────────────────────
    if diagnostic_dir:
        try:
            from . import diagnostic as _diag
            tr = _diag.get_tracer()
            if tr is not None:
                summary_path = tr.finish()
                _log("")
                _log(f"  ━━━ Diagnostic trace saved ━━━")
                _log(f"  Folder:  {diagnostic_dir}")
                _log(f"  Summary: {summary_path}")
                _log(f"  Chart:   {os.path.join(diagnostic_dir, 'rss_timeline.html')}")
        except Exception as _exc:
            _log(f"  ⚠  Could not finalize diagnostic trace: {_exc}")

    return 0 if stats.critical_count == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
