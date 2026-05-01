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

from .constants import VERSION
from .loaders import ISSUE_DEFINITIONS
from .cli import main

__version__ = VERSION
__all__ = ["main", "ISSUE_DEFINITIONS", "VERSION"]
