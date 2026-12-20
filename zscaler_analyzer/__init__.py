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
__all__ = ["main", "ISSUE_DEFINITIONS", "VERSION", "apply_product_dir", "reload_product_context"]
