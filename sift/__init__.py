"""
sift — Declarative cross-layer telemetry replay, clock/power-state calibration,
and causal root-cause analysis library.

Provides a clean, domain-neutral Python research API on top of ``zscaler_analyzer``
(which remains available for full backwards compatibility).
"""
from __future__ import annotations

from zscaler_analyzer import (
    ISSUE_DEFINITIONS,
    VERSION,
    __version__,
    analyze_bundle,
    apply_product_dir,
    compute_signal_quality,
    main,
    reload_product_context,
    scoped_product_context,
)


def run_ablation(*args, **kwargs):
    """Run controlled counterfactual ablations and parameter sweeps on a bundle."""
    from zscaler_analyzer.ablation import run_ablation as _run
    return _run(*args, **kwargs)


def format_ablation_markdown(*args, **kwargs) -> str:
    """Format an ablation result dict as a reproducible Markdown table."""
    from zscaler_analyzer.ablation import format_ablation_markdown as _fmt
    return _fmt(*args, **kwargs)


def evaluate_corpus(*args, **kwargs):
    """Evaluate Sift rulepacks against labeled ground-truth incident manifests."""
    from zscaler_analyzer.evaluation import evaluate_corpus as _eval
    return _eval(*args, **kwargs)


def format_evaluation_markdown(*args, **kwargs) -> str:
    """Format a corpus evaluation summary as Markdown."""
    from zscaler_analyzer.evaluation import format_evaluation_markdown as _fmt
    return _fmt(*args, **kwargs)


def convert_sigma_rule(*args, **kwargs):
    """Convert a parsed Sigma rule dict into a Sift DSL detection dict."""
    from zscaler_analyzer.sigma_import import convert_sigma_rule as _conv
    return _conv(*args, **kwargs)


def convert_sigma_yaml(*args, **kwargs) -> str:
    """Convert Sigma YAML rule document(s) into Sift DSL YAML text."""
    from zscaler_analyzer.sigma_import import convert_sigma_yaml as _conv_yml
    return _conv_yml(*args, **kwargs)


__all__ = [
    "VERSION",
    "__version__",
    "ISSUE_DEFINITIONS",
    "analyze_bundle",
    "compute_signal_quality",
    "run_ablation",
    "format_ablation_markdown",
    "evaluate_corpus",
    "format_evaluation_markdown",
    "convert_sigma_rule",
    "convert_sigma_yaml",
    "apply_product_dir",
    "reload_product_context",
    "scoped_product_context",
    "main",
]
