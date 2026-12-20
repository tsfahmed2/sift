"""
Sift — YAML-driven log diagnostics engine.

A product-agnostic detection engine. Parses device log bundles against a
YAML detection catalog, correlates root causes via configurable cause-effect
pairs, and generates HTML/text/JSON reports with severity ratings, evidence,
and remediation steps. Currently tuned for Zscaler Client Connector logs
via product.yaml and detections/*.yaml; retarget to any product by editing
those files.

Note: the Python package directory is still named `zscaler_analyzer` for
import-path compatibility. The user-facing product name is "Sift" (see
product.yaml analyzer_name).
"""

import os as _os
import sys as _sys
from typing import List, Optional

if _sys.version_info < (3, 10):
    # On 3.9 the collector fails on every file and the report comes out empty.
    _sys.exit("ERROR: Sift needs Python 3.10 or newer (this is %d.%d)." % _sys.version_info[:2])


def _is_sift_cli_invocation() -> bool:
    """Return True when the active Python process was launched as Sift's CLI."""
    if not _sys.argv:
        return False
    prog = _os.path.basename(_sys.argv[0]).lower()
    for token in ("sift", "zscaler_analyzer", "__main__.py"):
        if token in prog:
            return True
    return False


def apply_product_dir(argv: Optional[List[str]] = None) -> Optional[str]:
    """Apply ``--product-dir DIR``, ``--product NAME``, or ``SIFT_PRODUCT_DIR``.

    DIR holds ``product.yaml`` and ``detections/``. Explicit CLI arguments
    always take precedence over ``SIFT_PRODUCT_DIR`` in the environment.
    Returns the resolved product directory if one was applied, else None.
    """
    scan_args = list(_sys.argv[1:] if argv is None else argv)
    env_product_dir = _os.environ.get("SIFT_PRODUCT_DIR")
    cli_product_dir: Optional[str] = None
    cli_product_name: Optional[str] = None

    for i, arg in enumerate(scan_args):
        if arg == "--product-dir" and i + 1 < len(scan_args):
            cli_product_dir = scan_args[i + 1]
            cli_product_name = None
        elif arg.startswith("--product-dir="):
            cli_product_dir = arg.split("=", 1)[1]
            cli_product_name = None
        elif arg == "--product" and i + 1 < len(scan_args):
            cli_product_name = scan_args[i + 1]
            cli_product_dir = None
        elif arg.startswith("--product="):
            cli_product_name = arg.split("=", 1)[1]
            cli_product_dir = None

    product_dir = cli_product_dir
    if not product_dir and cli_product_name:
        from .product_config import resolve_named_product
        resolved = resolve_named_product(cli_product_name)
        if not resolved:
            _sys.exit(
                f"ERROR: named product pack {cli_product_name!r} not found "
                f"(checked ~/.sift/products/, examples/, and sift.products entry points)"
            )
        product_dir = resolved
    if not product_dir and not cli_product_name:
        product_dir = env_product_dir

    if product_dir:
        product_dir = _os.path.abspath(_os.path.expanduser(product_dir))
        if not _os.path.isfile(_os.path.join(product_dir, "product.yaml")):
            _sys.exit(f"ERROR: no product.yaml in product folder {product_dir}")
        _os.environ["SIFT_PRODUCT_DIR"] = product_dir      # for child processes
        _os.environ["SIFT_PRODUCT_YAML"] = _os.path.join(product_dir, "product.yaml")
        _os.environ["SIFT_DETECTIONS_DIR"] = _os.path.join(product_dir, "detections")
        return product_dir
    return None


_UNSET = object()


def reload_product_context(
    product_dir: object = _UNSET,
    detections_dir: object = _UNSET,
) -> None:
    """Reload product configuration, constants, detections, and cause-effect pairs in-place.

    Pass ``product_dir=None`` (or call with no arguments) to reset back to the
    bundled default product. Safe to call without ``importlib.reload()`` side effects.
    """
    if product_dir is _UNSET and detections_dir is _UNSET:
        _os.environ.pop("SIFT_PRODUCT_DIR", None)
        _os.environ.pop("SIFT_PRODUCT_YAML", None)
        _os.environ.pop("SIFT_DETECTIONS_DIR", None)
    else:
        if product_dir is not _UNSET:
            if product_dir:
                pdir = _os.path.abspath(_os.path.expanduser(str(product_dir)))
                _os.environ["SIFT_PRODUCT_DIR"] = pdir
                _os.environ["SIFT_PRODUCT_YAML"] = _os.path.join(pdir, "product.yaml")
                _os.environ["SIFT_DETECTIONS_DIR"] = _os.path.join(pdir, "detections")
            else:
                _os.environ.pop("SIFT_PRODUCT_DIR", None)
                _os.environ.pop("SIFT_PRODUCT_YAML", None)
                _os.environ.pop("SIFT_DETECTIONS_DIR", None)

        if detections_dir is not _UNSET:
            if detections_dir:
                _os.environ["SIFT_DETECTIONS_DIR"] = _os.path.abspath(_os.path.expanduser(str(detections_dir)))
            elif not _os.environ.get("SIFT_PRODUCT_DIR"):
                _os.environ.pop("SIFT_DETECTIONS_DIR", None)

    from .product_config import reset_product_config
    from .constants import refresh_constants
    from .loaders import reload_detections, _load_cause_effects_from_yaml
    from .analysis import RootCauseCorrelator

    reset_product_config()
    refresh_constants()
    reload_detections()
    RootCauseCorrelator.CAUSE_EFFECT_PAIRS[:] = _load_cause_effects_from_yaml()

    try:
        from .trace_enrichment import reset_catalog
        reset_catalog()
    except Exception:
        pass
    try:
        from . import deep_analysis
        deep_analysis._TRACE_ISSUE_DEFS.clear()
    except Exception:
        pass
    try:
        from .enterprise_config import set_enterprise_config
        set_enterprise_config(None)  # type: ignore[arg-type]
    except Exception:
        pass


if _is_sift_cli_invocation() or _os.environ.get("SIFT_PRODUCT_DIR"):
    apply_product_dir(_sys.argv[1:] if _is_sift_cli_invocation() else [])

from .constants import VERSION  # noqa: E402
from .loaders import ISSUE_DEFINITIONS  # noqa: E402
from .cli import main  # noqa: E402

__version__ = VERSION


def compute_signal_quality(
    all_lines,
    collection_warnings,
    power_dict: Optional[dict] = None,
):
    """Fail-fast telemetry readiness & signal-quality metrics for a collected bundle.

    Quantifies whether an offline bundle carries sufficient timestamped structure
    and uncollapsed records for temporal operators (``burst``, ``correlate``,
    ``unresolved``) and causal ordering.
    """
    from .timeline import _extract_timestamp

    total = len(all_lines)
    sources = {src for src, _ in all_lines}
    snapshot_exts = (".db", ".sqlite", ".sqlite3", ".plist", ".reg", ".ips", ".crash", ".dmp", ".mdmp")
    text_lines = 0
    snapshot_lines = 0
    timestamps = []
    for src, ln in all_lines:
        is_snap = str(src).lower().endswith(snapshot_exts)
        if is_snap:
            snapshot_lines += 1
        else:
            text_lines += 1
        ts = _extract_timestamp(ln)
        if ts is not None:
            timestamps.append(ts)
    denom = text_lines if text_lines > 0 else total
    ts_ratio = round(min(1.0, len(timestamps) / denom), 4) if denom else 0.0
    span_s = round((max(timestamps) - min(timestamps)).total_seconds(), 2) if len(timestamps) >= 2 else 0.0
    collapsed_warnings = sum(
        1 for w in (collection_warnings or [])
        if "merged" in str(w).lower() or "carry a time" in str(w).lower()
    )
    clock_status = ((power_dict or {}).get("clock") or {}).get("client_log_clock") or "n/a"
    analyzable = bool(total > 0 and (text_lines == 0 or ts_ratio >= 0.5) and collapsed_warnings == 0)
    return {
        "total_lines": total,
        "text_log_lines": text_lines,
        "snapshot_lines": snapshot_lines,
        "distinct_sources": len(sources),
        "timestamped_lines": len(timestamps),
        "timestamp_parse_ratio": ts_ratio,
        "temporal_span_seconds": span_s,
        "collapsed_record_warnings": collapsed_warnings,
        "clock_status": clock_status,
        "analyzable": analyzable,
    }


def analyze_bundle(
    path: str,
    *,
    product_dir: Optional[str] = None,
    hours: float = 24.0,
    redact: bool = False,
    ignore_path: Optional[str] = None,
    include_debug: bool = False,
):
    """Programmatic Python API for replaying a log directory or archive bundle.

    Runs Sift's four-stage replay pipeline (collection, DSL detection, shared-event
    clock/power-state modeling, and directed dependency correlation) in-process and
    returns a JSON-serializable dictionary matching the ``--json-output`` schema.
    """
    prev_pdir = _os.environ.get("SIFT_PRODUCT_DIR")
    prev_pyaml = _os.environ.get("SIFT_PRODUCT_YAML")
    prev_ddir = _os.environ.get("SIFT_DETECTIONS_DIR")
    if product_dir is not None:
        reload_product_context(product_dir=product_dir)

    from . import power_model as _pm
    from .analysis import IssueDetector, RootCauseCorrelator, Statistics
    from .collectors import LogCollector
    from .utils import _setup_logging

    _setup_logging(silent=True, log_output=None, debug_log=None)
    collector = LogCollector(
        log_dir=_os.path.abspath(_os.path.expanduser(path)),
        hours=hours,
        include_debug=include_debug,
        skip_mtime_filter=True,
    )
    try:
        if not collector.find_log_dir():
            raise FileNotFoundError(
                "; ".join(collector.errors) or f"Log path not found: {path}"
            )
        collector.collect_file_logs()
        collector.filter_lines_by_timestamp()
        all_lines = collector.all_lines()

        detector = IssueDetector(all_lines)
        findings = detector.detect()

        power = _pm.build(all_lines, collector.log_files)
        if power:
            _pm.annotate_findings(findings, power["timeline"])

        correlator = RootCauseCorrelator(
            findings,
            clock_info=power["clock"] if power else None,
        )
        root_causes, secondary_ids = correlator.correlate()

        suppressed_records = []
        if ignore_path:
            from .baselines import apply_suppressions, load_suppressions
            rules, _ = load_suppressions(_os.path.expanduser(ignore_path))
            findings, suppressed_records = apply_suppressions(findings, rules)
            if suppressed_records:
                sup_ids = {s["id"] for s in suppressed_records}
                root_causes = [rc for rc in root_causes if rc.id not in sup_ids]
                secondary_ids = {sid for sid in secondary_ids if sid not in sup_ids}
                correlator.active_edges = [
                    (c, e) for c, e in correlator.active_edges
                    if c not in sup_ids and e not in sup_ids
                ]

        if redact:
            from .redaction import Redactor
            Redactor().redact_run(collector=collector, findings=findings)

        stats = Statistics(collector, findings)
        root_cause_ids = {r.id for r in root_causes}
        pm_dict = _pm.to_dict(power) if power else None
        sig_qual = compute_signal_quality(all_lines, collector.errors, pm_dict)
        return {
            "meta": {
                "version": VERSION,
                "hours_analyzed": hours,
                "log_directory": getattr(collector, "source_bundle_path", None) or collector.found_log_dir,
                "log_files": list(collector.log_files),
            },
            "signal_quality": sig_qual,
            "stats": {
                "total_findings": stats.total_findings,
                "critical": stats.critical_count,
                "high": stats.high_count,
                "total_log_lines": stats.total_log_lines,
            },
            "findings": [
                {
                    **f.to_dict(),
                    "is_root_cause": f.id in root_cause_ids,
                    "unexplained": bool(getattr(f, "unexplained", False)),
                    "is_secondary": f.id in secondary_ids,
                    "sleep_time": bool(getattr(f, "sleep_time", False)),
                    "power_context": getattr(f, "power_context", None),
                }
                for f in findings
            ],
            "active_edges": list(correlator.active_edges),
            "edge_diagnostics": list(correlator.edge_diagnostics),
            "power_model": pm_dict,
            "suppressed_findings": suppressed_records,
            "collection_warnings": list(collector.errors),
        }
    finally:
        collector.cleanup()
        if product_dir is not None:
            if prev_pdir:
                reload_product_context(product_dir=prev_pdir, detections_dir=prev_ddir)
            else:
                reload_product_context(product_dir=None, detections_dir=None)
                if prev_pyaml:
                    _os.environ["SIFT_PRODUCT_YAML"] = prev_pyaml


__all__ = [
    "main",
    "analyze_bundle",
    "compute_signal_quality",
    "ISSUE_DEFINITIONS",
    "VERSION",
    "apply_product_dir",
    "reload_product_context",
]
