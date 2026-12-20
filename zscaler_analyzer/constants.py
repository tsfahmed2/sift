"""
Configuration constants for the Log Analyzer.

Severity levels are defined here (engine-level, product-agnostic).
All product-specific settings (log paths, process names, category maps,
branding) are loaded from product.yaml via product_config.py.

Module-level names (PROCESS_NAMES, LOG_FILE_PATTERNS, BROAD_CATEGORY_MAP,
etc.) are thin proxies that read product.yaml on import. Use these for
read-only access; for fresh values after a product.yaml reload, call the
underlying product_config functions directly.
"""

import os
import sys
from typing import Dict, List, Optional

# ──────────────────────────────────────────────────────────────────────────────
#  VERSION
# ──────────────────────────────────────────────────────────────────────────────

def _resolve_version() -> str:
    try:
        from importlib.metadata import version as _pkg_version
        return _pkg_version("sift-diagnostics")
    except Exception:
        return "3.8.1"


VERSION = _resolve_version()

# ──────────────────────────────────────────────────────────────────────────────
#  SEVERITY LEVELS  (engine-level, product-agnostic)
# ──────────────────────────────────────────────────────────────────────────────

SEV_CRITICAL = "CRITICAL"
SEV_HIGH     = "HIGH"
SEV_MEDIUM   = "MEDIUM"
SEV_LOW      = "LOW"
SEV_INFO     = "INFO"

SEVERITY_ORDER: Dict[str, int] = {
    SEV_CRITICAL: 0, SEV_HIGH: 1, SEV_MEDIUM: 2, SEV_LOW: 3, SEV_INFO: 4,
}

# ──────────────────────────────────────────────────────────────────────────────
#  PRODUCT-SPECIFIC CONFIG (delegated to product_config.py / product.yaml)
#
#  The names below are product-agnostic; their values come from product.yaml
#  via product_config. Importing the constant gives you a snapshot taken at
#  module-import time. For a live read (e.g. after reload), call the
#  product_config function directly.
# ──────────────────────────────────────────────────────────────────────────────

from .product_config import (
    log_dirs_for_platform    as _log_dirs_for_platform,
    process_names            as _process_names,
    log_file_patterns        as _log_file_patterns,
    broad_category_map       as _broad_category_map,
    broad_category_order     as _broad_category_order,
    broad_category_icons     as _broad_category_icons,
    broad_category_descriptions as _broad_category_descriptions,
)


def get_log_dirs_for_platform(target_os: Optional[str] = None) -> List[str]:
    """Return the appropriate log directory search list for the current or target OS."""
    return _log_dirs_for_platform(target_os)


# Module-level snapshots (product.yaml is loaded once and cached, so first
# import is the only file-read).

PROCESS_NAMES: List[str] = _process_names()
LOG_FILE_PATTERNS: List[str] = _log_file_patterns()
BROAD_CATEGORY_MAP: Dict[str, str] = _broad_category_map()
BROAD_CATEGORY_ORDER: List[str] = _broad_category_order()
BROAD_CATEGORY_ICONS: Dict[str, str] = _broad_category_icons()
BROAD_CATEGORY_DESCRIPTIONS: Dict[str, str] = _broad_category_descriptions()


def refresh_constants() -> None:
    """Refresh in-place module snapshots after a product configuration change."""
    PROCESS_NAMES[:] = _process_names()
    LOG_FILE_PATTERNS[:] = _log_file_patterns()
    BROAD_CATEGORY_MAP.clear()
    BROAD_CATEGORY_MAP.update(_broad_category_map())
    BROAD_CATEGORY_ORDER[:] = _broad_category_order()
    BROAD_CATEGORY_ICONS.clear()
    BROAD_CATEGORY_ICONS.update(_broad_category_icons())
    BROAD_CATEGORY_DESCRIPTIONS.clear()
    BROAD_CATEGORY_DESCRIPTIONS.update(_broad_category_descriptions())
