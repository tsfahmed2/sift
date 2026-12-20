#!/usr/bin/env python3
"""
Batch analyzer: runs the log analyzer against every bundle in a directory.
Outputs a consolidated gap-analysis report showing what each bundle found,
what errors occurred, and raw log samples that didn't match any detection.

Usage:
    python3 batch_analyze.py /path/to/Downloads --output batch_results.json
"""

import os
import sys
import json
import time
import re
import traceback
from pathlib import Path
from collections import Counter, defaultdict

import yaml

# Add parent to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from zscaler_analyzer.utils import _setup_logging, _extract_literal_hint
from zscaler_analyzer.loaders import ISSUE_DEFINITIONS
from zscaler_analyzer.constants import SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM
from zscaler_analyzer.collectors import LogCollector
from zscaler_analyzer.analysis import IssueDetector, RootCauseCorrelator
from zscaler_analyzer.reporters import _infer_os_from_lines
from zscaler_analyzer.product_config import bundle_indicators as _cfg_bundle_indicators

# ─── Configuration ──────────────────────────────────────────────────────────

# Bundle indicators loaded from product.yaml (with fallback)
BUNDLE_INDICATORS = _cfg_bundle_indicators() or [
    "*.log", "*.evtx", "*.pcapng",
]

# Error/warning patterns that might indicate gaps in detection
# These are patterns we look for in UNMATCHED lines.
# A line is a "gap" if it matches a GAP pattern AND does NOT match any EXCLUSION.
GAP_INDICATOR_PATTERNS = [
    # ── ERR-level log lines ──
    (r"\] ERR ", "err_log_line"),
    # ── Exception/crash ──
    (r"(?i)\b(?:exception|crash|fatal|panic|abort|SIGABRT|SIGSEGV)\b", "exception_crash"),
    # ── Error codes (excluding memory addresses) ──
    (r"(?i)(?:HRESULT|error code|exit code|error=|eCode).*?(?:0x[89A-Fa-f][0-9A-Fa-f]{3,7}|\b[1-9]\d{2,})", "error_code"),
    # ── Non-zero errno ──
    (r"errno [1-9]\d*", "errno_nonzero"),
    # ── Connection reset/refused/timeout ──
    (r"(?i)(?:connection|connect)\s+(?:refused|reset|timeout)\b", "connection_error"),
    # ── SSL/TLS actual errors ──
    (r"(?i)SSL[_/ ](?:error|fail|verify.*fail)", "ssl_error"),
    (r"(?i)certificate\s+(?:error|invalid|expired|untrusted|revoked|mismatch)", "cert_error"),
    # ── Service failures ──
    (r"(?i)service\s+(?:fail|crash|unavailable|not\s+(?:running|found|started))", "service_error"),
    # ── Process crash (exit non-zero) ──
    (r"(?i)(?:exit code|exited with code):?\s*(?:\[?4294967295\]?|-1\b)", "process_crash"),
    # ── Auth failures ──
    (r"(?i)(?:auth|login|credential|token)\s+(?:fail|error|expired|invalid|denied|reject)", "auth_error"),
    (r"(?i)HTTP/1\.[01]\s+(?:401|403|407)", "http_auth_error"),
    # ── DNS failures ──
    (r"(?i)dns\s+(?:fail|error|timeout|refused|NXDOMAIN|SERVFAIL)", "dns_error"),
    # ── ZPA/ZIA errors ──
    (r"ZPN_ERR_\w+", "zpn_error"),
    (r"(?i)tunnel\s+(?:fail|error|down|teardown|abort)", "tunnel_error"),
    (r"(?i)(?:proxy|PAC)\s+(?:fail|error|unavailable|timeout|unreachable)", "proxy_error"),
    # ── JSON parse failures ──
    (r"(?i)JSON\s+(?:pars(?:e|ing)|decode)\s+(?:fail|error)", "json_parse_error"),
    # ── IPC timeouts ──
    (r"(?i)(?:PerformSDRequest|XPC|IPC)\s*(?:\(\))?\s*(?:Exception|Error|Timeout):\s*Timeout", "ipc_timeout"),
    # ── Wake/restart blocked ──
    (r"wake:.*restartBlockState:[2-9]", "wake_restart_blocked"),
    # ── HTTP 500 from cloud ──
    (r'eCode["\s:]*500\b', "cloud_http_500"),
    # ── WAN link query failure ──
    (r"(?i)Failed to query active WAN links", "wan_link_failure"),
    # ── Windows: BSOD ──
    (r"(?i)(?:blue\s*screen|bugcheck|stop\s+error)\b", "bsod"),
    # ── Windows: GPO ──
    (r"(?i)(?:Group\s+Policy|GPO)\s+(?:fail|error)", "gpo_error"),
    # ── Windows: Driver ──
    (r"(?i)\bdriver\s+(?:fail|error|crash)\b", "driver_error"),
    # ── macOS: kernel ──
    (r"(?i)(?:kernel|kext)\s+(?:panic|error|fail)", "kernel_error"),
    # ── macOS: sysext ──
    (r"(?i)(?:system\s+extension|sysext|networkextension)\s+(?:error|fail|deny|block)", "sysext_error"),
    # ── mutex / threading ──
    (r"(?i)(?:cannot lock mutex|deadlock|mutex.*(?:error|timeout|fail))", "mutex_error"),
]

# Lines matching ANY of these patterns are EXCLUDED from gaps (already detected or not errors).
# Loaded from gap_exclusions.yaml so they can be customized per product.

def _load_gap_exclusions() -> list:
    """Load gap exclusion patterns from gap_exclusions.yaml."""
    from zscaler_analyzer.paths import _get_base_dir
    base = _get_base_dir()
    yaml_path = os.path.join(base, "gap_exclusions.yaml")
    if not os.path.isfile(yaml_path):
        # Fallback: same dir as this script
        yaml_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gap_exclusions.yaml")
    if os.path.isfile(yaml_path):
        with open(yaml_path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        return data.get("gap_exclusion_patterns", [])
    print(f"WARNING: gap_exclusions.yaml not found at {yaml_path}", file=sys.stderr)
    return []

GAP_EXCLUSION_PATTERNS = _load_gap_exclusions()
# Legacy in-source fallback removed — all patterns now in gap_exclusions.yaml

# Compile all patterns
_compiled_gap_patterns = [(re.compile(p), label) for p, label in GAP_INDICATOR_PATTERNS]
_compiled_exclusions = [re.compile(p) for p in GAP_EXCLUSION_PATTERNS]


def is_log_bundle(path: str) -> bool:
    """Check if a directory looks like a product log bundle."""
    for indicator in BUNDLE_INDICATORS:
        from glob import glob
        if glob(os.path.join(path, indicator)) or glob(os.path.join(path, "**", indicator), recursive=True):
            return True
    return False


def find_unmatched_errors(lines, matched_line_indices: set) -> dict:
    """Find lines that contain error indicators but weren't matched by any detection.

    This is the GAP FINDER — lines that look important but we have no detection for.
    """
    gap_samples = defaultdict(list)  # category -> [sample lines]
    gap_counts = Counter()

    for i, (source, line) in enumerate(lines):
        if i in matched_line_indices:
            continue
        if not isinstance(line, str):
            continue
        # Check exclusions first — if any exclusion matches, skip this line
        excluded = False
        for excl_pat in _compiled_exclusions:
            if excl_pat.search(line):
                excluded = True
                break
        if excluded:
            continue
        for pat, label in _compiled_gap_patterns:
            if pat.search(line):
                gap_counts[label] += 1
                if len(gap_samples[label]) < 10:  # Keep up to 10 samples per category
                    gap_samples[label].append(line[:500])  # Truncate long lines
                break  # Only count each line once in the most specific category

    return {
        "counts": dict(gap_counts),
        "samples": {k: v for k, v in gap_samples.items()},
    }


def analyze_bundle(bundle_path: str) -> dict:
    """Run full analysis on a single bundle. Returns detailed results."""
    result = {
        "path": bundle_path,
        "name": os.path.basename(bundle_path),
        "status": "unknown",
        "error": None,
        "collection_time": 0,
        "detection_time": 0,
        "total_time": 0,
        "line_count": 0,
        "file_count": 0,
        "detected_os": "unknown",
        "findings": [],
        "root_causes": [],
        "secondary_ids": [],
        "gaps": {},
        "collector_errors": [],
    }

    t_start = time.time()

    try:
        # Phase 1: Collect
        t0 = time.time()
        collector = LogCollector(
            log_dir=bundle_path,
            hours=24,
            verbose=False,
            include_debug=False,
            unified_timeout=60,
            skip_mtime_filter=True,
        )

        if not collector.find_log_dir():
            result["status"] = "no_logs_found"
            result["error"] = "No log directory found"
            return result

        collector.collect_file_logs()
        lines = collector.all_lines()
        t1 = time.time()

        result["collection_time"] = round(t1 - t0, 1)
        result["line_count"] = len(lines)
        result["file_count"] = len(collector.log_files)
        result["collector_errors"] = collector.errors[:20]  # Cap at 20

        if not lines:
            result["status"] = "empty"
            result["error"] = "No log lines collected"
            return result

        # Detect OS
        result["detected_os"] = _infer_os_from_lines(lines)

        # Phase 2: Detect
        t2 = time.time()
        detector = IssueDetector(lines, verbose=False)
        findings = detector.detect()
        t3 = time.time()
        result["detection_time"] = round(t3 - t2, 1)

        # Phase 3: Correlate
        correlator = RootCauseCorrelator(findings)
        root_causes, secondary_ids = correlator.correlate()

        result["findings"] = [
            {
                "id": f.id,
                "name": f.name,
                "severity": f.severity,
                "category": f.category,
                "hit_count": f.hit_count,
                "sample_lines": [l[:300] for _, l in f.matched_lines[:3]],
            }
            for f in findings
        ]
        result["root_causes"] = [
            {"id": f.id, "name": f.name, "severity": f.severity}
            for f in root_causes
        ]
        result["secondary_ids"] = list(secondary_ids)

        # Phase 4: Gap analysis — find unmatched error lines
        # Build set of matched line hashes for fast lookup
        matched_hashes = set()
        for f in findings:
            for _, mline in f.matched_lines[:200]:  # sample from each finding
                matched_hashes.add(hash(mline))

        # For efficiency, sample unmatched analysis from evenly spaced lines
        sample_size = min(len(lines), 300000)
        step = max(1, len(lines) // sample_size)
        sample_lines = [(src, line) for i, (src, line) in enumerate(lines) if i % step == 0]
        result["gaps"] = find_unmatched_errors(
            sample_lines, {i for i, (_, l) in enumerate(sample_lines) if hash(l) in matched_hashes}
        )

        result["status"] = "success"

    except Exception as e:
        result["status"] = "error"
        result["error"] = f"{type(e).__name__}: {str(e)}"
        result["traceback"] = traceback.format_exc()

    result["total_time"] = round(time.time() - t_start, 1)
    return result


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Batch analyze log bundles")
    parser.add_argument("downloads_dir", help="Path to Downloads directory")
    parser.add_argument("--output", default="batch_results.json", help="Output JSON file")
    parser.add_argument("--bundle", default=None, help="Analyze a single specific bundle by name")
    parser.add_argument("--skip-large", action="store_true", help="Skip bundles > 500MB")
    args = parser.parse_args()

    _setup_logging(silent=True, log_output=None)

    downloads = os.path.expanduser(args.downloads_dir)

    # Find all bundles
    bundles = []
    for entry in sorted(os.listdir(downloads)):
        full = os.path.join(downloads, entry)
        if not os.path.isdir(full):
            continue
        if args.bundle and entry != args.bundle:
            continue
        if is_log_bundle(full):
            size_mb = sum(
                os.path.getsize(os.path.join(dp, f))
                for dp, _, filenames in os.walk(full)
                for f in filenames
            ) / (1024 * 1024)
            if args.skip_large and size_mb > 500:
                print(f"  SKIP (>500MB): {entry} ({size_mb:.0f}MB)")
                continue
            bundles.append((entry, full, size_mb))

    print(f"Found {len(bundles)} Zscaler bundle(s) to analyze\n")

    all_results = []
    all_gap_counts = Counter()
    all_gap_samples = defaultdict(list)

    for i, (name, path, size_mb) in enumerate(bundles, 1):
        print(f"[{i}/{len(bundles)}] {name} ({size_mb:.0f}MB)...")
        sys.stdout.flush()

        result = analyze_bundle(path)
        all_results.append(result)

        # Aggregate gap data
        if result.get("gaps", {}).get("counts"):
            for cat, count in result["gaps"]["counts"].items():
                all_gap_counts[cat] += count
            for cat, samples in result["gaps"].get("samples", {}).items():
                for s in samples:
                    if len(all_gap_samples[cat]) < 20:
                        all_gap_samples[cat].append({"bundle": name, "line": s})

        status = result["status"]
        if status == "success":
            nf = len(result["findings"])
            nr = len(result["root_causes"])
            print(f"  ✓ {result['line_count']:,} lines, {nf} findings, "
                  f"{nr} root causes, {result['total_time']:.0f}s "
                  f"(collect={result['collection_time']:.0f}s, detect={result['detection_time']:.0f}s)")
            # Print gaps summary
            gap_total = sum(result["gaps"].get("counts", {}).values())
            if gap_total:
                top_gaps = sorted(result["gaps"]["counts"].items(), key=lambda x: -x[1])[:5]
                gap_str = ", ".join(f"{cat}={cnt}" for cat, cnt in top_gaps)
                print(f"  ⚠ GAPS: {gap_total:,} unmatched error lines — top: {gap_str}")
        elif status == "error":
            print(f"  ✗ ERROR: {result['error']}")
        else:
            print(f"  - {status}: {result.get('error', '')}")
        sys.stdout.flush()

    # Write consolidated results
    output_data = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "bundles_analyzed": len(all_results),
        "total_lines_scanned": sum(r["line_count"] for r in all_results),
        "total_findings": sum(len(r["findings"]) for r in all_results),
        "aggregate_gap_counts": dict(all_gap_counts.most_common()),
        "aggregate_gap_samples": dict(all_gap_samples),
        "results": all_results,
    }

    output_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), args.output)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(output_data, f, indent=2, default=str)

    print(f"\n{'='*70}")
    print(f"BATCH ANALYSIS COMPLETE")
    print(f"{'='*70}")
    print(f"Bundles: {len(all_results)}")
    print(f"Total lines: {output_data['total_lines_scanned']:,}")
    print(f"Total findings: {output_data['total_findings']}")
    print(f"\nAGGREGATE DETECTION GAPS (unmatched error lines across all bundles):")
    for cat, count in all_gap_counts.most_common(20):
        print(f"  {cat:30s} {count:>8,} unmatched lines")
        # Show 2 sample lines
        for sample in all_gap_samples[cat][:2]:
            print(f"    [{sample['bundle'][:30]}] {sample['line'][:120]}")

    print(f"\nResults saved to: {output_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
