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

import contextlib as _contextlib
import os as _os
import sys as _sys
from typing import Iterator, List, Optional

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


def _refresh_active_product_state() -> None:
    """Reset and reload in-memory product configuration, detections, and caches."""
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


def reload_product_context(
    product_dir: object = _UNSET,
    detections_dir: object = _UNSET,
) -> None:
    """Reload product configuration, constants, detections, and cause-effect pairs in-place.

    Pass ``product_dir=None`` (or call with no arguments) to reset back to the
    bundled default product. Safe to call without ``importlib.reload()`` side effects.
    Validates ``product.yaml`` existence before mutating environment state.
    """
    resolved_pdir: Optional[str] = None
    resolved_ddir: Optional[str] = None
    if product_dir is not _UNSET and product_dir:
        resolved_pdir = _os.path.abspath(_os.path.expanduser(str(product_dir)))
        if not _os.path.isfile(_os.path.join(resolved_pdir, "product.yaml")):
            raise FileNotFoundError(f"no product.yaml in product folder {resolved_pdir}")
    if detections_dir is not _UNSET and detections_dir:
        resolved_ddir = _os.path.abspath(_os.path.expanduser(str(detections_dir)))
        if not _os.path.isdir(resolved_ddir):
            raise FileNotFoundError(f"detections directory not found: {resolved_ddir}")

    if product_dir is _UNSET and detections_dir is _UNSET:
        _os.environ.pop("SIFT_PRODUCT_DIR", None)
        _os.environ.pop("SIFT_PRODUCT_YAML", None)
        _os.environ.pop("SIFT_DETECTIONS_DIR", None)
    else:
        if product_dir is not _UNSET:
            if resolved_pdir:
                _os.environ["SIFT_PRODUCT_DIR"] = resolved_pdir
                _os.environ["SIFT_PRODUCT_YAML"] = _os.path.join(resolved_pdir, "product.yaml")
                _os.environ["SIFT_DETECTIONS_DIR"] = _os.path.join(resolved_pdir, "detections")
            else:
                _os.environ.pop("SIFT_PRODUCT_DIR", None)
                _os.environ.pop("SIFT_PRODUCT_YAML", None)
                _os.environ.pop("SIFT_DETECTIONS_DIR", None)

        if detections_dir is not _UNSET:
            if resolved_ddir:
                _os.environ["SIFT_DETECTIONS_DIR"] = resolved_ddir
            elif not _os.environ.get("SIFT_PRODUCT_DIR"):
                _os.environ.pop("SIFT_DETECTIONS_DIR", None)

    _refresh_active_product_state()


@_contextlib.contextmanager
def scoped_product_context(
    product_dir: Optional[str] = None,
    detections_dir: Optional[str] = None,
) -> Iterator[None]:
    """Exception-safe context manager that temporarily activates ``product_dir``
    and/or ``detections_dir`` and unconditionally restores the exact prior
    product state on exit (even if loading or analysis raises).
    """
    if product_dir is None and detections_dir is None:
        yield
        return

    prev_env = {
        k: _os.environ.get(k)
        for k in ("SIFT_PRODUCT_DIR", "SIFT_PRODUCT_YAML", "SIFT_DETECTIONS_DIR")
    }
    try:
        reload_product_context(
            product_dir=product_dir if product_dir is not None else _UNSET,
            detections_dir=detections_dir if detections_dir is not None else _UNSET,
        )
        yield
    finally:
        for k, val in prev_env.items():
            if val is None:
                _os.environ.pop(k, None)
            else:
                _os.environ[k] = val
        _refresh_active_product_state()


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
    """Structural telemetry readiness and signal-quality metrics for a bundle.

    Evaluated after collection and timestamp windowing, prior to rule detection.
    Measures ``timestamp_parse_ratio`` strictly over eligible text log rows
    (``timestamped_text_lines / text_log_lines``) so structured snapshot sources
    (SQLite ledgers, plists, registry exports, crash dumps) never inflate text
    timestamp coverage. When ``text_log_lines == 0`` and ``snapshot_lines > 0``,
    ``timestamp_parse_ratio`` is ``None`` and ``snapshot_only`` is ``True``.

    Formal eligibility rule (``analyzable``):
      - ``total_lines > 0`` and ``collapsed_record_warnings == 0``, AND
      - Either ``text_log_lines > 0`` with ``timestamp_parse_ratio >= 0.5``,
        OR ``snapshot_only`` is ``True`` (non-empty structured snapshot records
        with no untimed/corrupt text logs).

    ``temporal_span_seconds`` is computed across ``timestamped_text_lines``
    (documented via ``temporal_span_population``); snapshot timestamps are
    summarized separately in ``snapshot_temporal_span_seconds``.
    """
    from .timeline import _extract_timestamp
    from .utils import normalize_archive_source_name

    total = len(all_lines)
    sources = {src for src, _ in all_lines}
    snapshot_exts = (".db", ".sqlite", ".sqlite3", ".plist", ".reg", ".ips", ".crash", ".dmp", ".mdmp")
    text_lines = 0
    snapshot_lines = 0
    text_timestamps = []
    snapshot_timestamps = []
    for src, ln in all_lines:
        raw_src = str(src).lower()
        norm_src = normalize_archive_source_name(str(src)).lower()
        is_snap = raw_src.endswith(snapshot_exts) or norm_src.endswith(snapshot_exts)
        ts = _extract_timestamp(ln)
        if is_snap:
            snapshot_lines += 1
            if ts is not None:
                snapshot_timestamps.append(ts)
        else:
            text_lines += 1
            if ts is not None:
                text_timestamps.append(ts)

    snapshot_only = bool(total > 0 and text_lines == 0 and snapshot_lines > 0)
    ts_ratio = round(len(text_timestamps) / text_lines, 4) if text_lines > 0 else None
    span_s = (
        round((max(text_timestamps) - min(text_timestamps)).total_seconds(), 2)
        if len(text_timestamps) >= 2
        else 0.0
    )
    snap_span_s = (
        round((max(snapshot_timestamps) - min(snapshot_timestamps)).total_seconds(), 2)
        if len(snapshot_timestamps) >= 2
        else 0.0
    )
    collapsed_warnings = sum(
        1 for w in (collection_warnings or [])
        if "merged" in str(w).lower() or "carry a time" in str(w).lower()
    )
    clock_status = ((power_dict or {}).get("clock") or {}).get("client_log_clock") or "n/a"

    if total == 0:
        analyzable = False
        readiness_reason = "no_usable_records"
    elif collapsed_warnings > 0:
        analyzable = False
        readiness_reason = "collapsed_records"
    elif snapshot_only:
        analyzable = True
        readiness_reason = "snapshot_only_eligible"
    elif ts_ratio is None or ts_ratio < 0.5:
        analyzable = False
        readiness_reason = "insufficient_text_timestamps"
    else:
        analyzable = True
        readiness_reason = "ok"

    return {
        "total_lines": total,
        "text_log_lines": text_lines,
        "snapshot_lines": snapshot_lines,
        "snapshot_only": snapshot_only,
        "distinct_sources": len(sources),
        "timestamped_lines": len(text_timestamps),
        "timestamped_text_lines": len(text_timestamps),
        "timestamped_snapshot_lines": len(snapshot_timestamps),
        "timestamp_parse_ratio": ts_ratio,
        "temporal_span_seconds": span_s,
        "temporal_span_population": "timestamped_text_lines",
        "snapshot_temporal_span_seconds": snap_span_s,
        "collapsed_record_warnings": collapsed_warnings,
        "clock_status": clock_status,
        "readiness_reason": readiness_reason,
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
    clock_audit: bool = False,
    source_uncertainty_bounds: Optional[dict] = None,
    tolerance_seconds: float = 30.0,
    wake_review: object = False,
):
    """Programmatic Python API for replaying a log directory or archive bundle.

    Runs Sift's offline replay pipeline (collection, pre-detection structural
    readiness, DSL detection, shared-event clock/power-state modeling, and
    directed dependency correlation) in-process and returns a JSON-serializable
    dictionary built by the same shared serializer as ``--json-output``.
    """
    from . import power_model as _pm
    from .analysis import IssueDetector, RootCauseCorrelator, Statistics
    from .collectors import LogCollector
    from .reporters import build_analysis_payload
    from .utils import _setup_logging

    with scoped_product_context(product_dir=product_dir):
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

            # Measure structural readiness before detection; attach clock status after power_model
            sig_qual = compute_signal_quality(all_lines, collector.errors)

            detector = IssueDetector(all_lines)
            findings = detector.detect()

            power = _pm.build(all_lines, collector.log_files)
            if power:
                _pm.annotate_findings(findings, power["timeline"])

            correlator = RootCauseCorrelator(
                findings,
                clock_info=power["clock"] if power else None,
                tolerance_seconds=tolerance_seconds,
            )
            root_causes, secondary_ids = correlator.correlate()

            opt_clock_payload = None
            if clock_audit:
                from .clock_audit import (
                    audit_bundle_clocks,
                    build_compact_clock_explanation,
                    evaluate_ambiguity_aware_graph,
                )
                ca = audit_bundle_clocks(all_lines, collector.log_files, power)
                ga = evaluate_ambiguity_aware_graph(
                    findings,
                    power,
                    ca,
                    tolerance_seconds=tolerance_seconds,
                    respect_sleep_isolation=True,
                    source_uncertainty_bounds=source_uncertainty_bounds,
                )
                opt_clock_payload = {
                    **ca,
                    "ambiguity_graph": ga,
                    "explanation": build_compact_clock_explanation(ca, ga),
                }

            opt_wake_payload = None
            if wake_review:
                from .wake_review import (
                    coerce_wake_review_config,
                    evaluate_post_resume_policy,
                )
                wr_cfg = coerce_wake_review_config(wake_review)  # type: ignore[arg-type]
                opt_wake_payload = evaluate_post_resume_policy(
                    findings,
                    all_lines,
                    power,
                    config=wr_cfg,
                )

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
                    correlator.edge_diagnostics = [
                        d for d in correlator.edge_diagnostics
                        if d.get("cause") not in sup_ids and d.get("effect") not in sup_ids
                    ]
                    for _f in findings:
                        if hasattr(_f, "caused_findings"):
                            _f.caused_findings = [
                                e for e in _f.caused_findings if e not in sup_ids
                            ]

            if redact:
                from .redaction import Redactor
                redactor = Redactor()
                redactor.redact_run(collector=collector, findings=findings)
                if suppressed_records:
                    suppressed_records = redactor.redact_obj(suppressed_records)

            stats = Statistics(collector, findings)
            pm_dict = _pm.to_dict(power) if power else None
            sig_qual["clock_status"] = (
                ((pm_dict or {}).get("clock") or {}).get("client_log_clock") or "n/a"
            )
            payload = build_analysis_payload(
                stats=stats,
                findings=findings,
                root_causes=root_causes,
                secondary_ids=secondary_ids,
                collector=collector,
                hours=hours,
                signal_quality=sig_qual,
                active_edges=correlator.active_edges,
                edge_diagnostics=correlator.edge_diagnostics,
                power_model=pm_dict,
                suppressed_findings=suppressed_records,
                redacted=bool(redact),
                sysinfo=None,
            )
            if opt_clock_payload is not None:
                if redact:
                    payload["clock_audit"] = redactor.redact_obj(opt_clock_payload)
                else:
                    payload["clock_audit"] = opt_clock_payload
            if opt_wake_payload is not None:
                if redact:
                    payload["wake_review"] = redactor.redact_obj(opt_wake_payload)
                else:
                    payload["wake_review"] = opt_wake_payload
            return payload
        finally:
            collector.cleanup()


__all__ = [
    "main",
    "analyze_bundle",
    "compute_signal_quality",
    "scoped_product_context",
    "ISSUE_DEFINITIONS",
    "VERSION",
    "apply_product_dir",
    "reload_product_context",
]
