"""
Path resolution for Sift.

Handles runtime base directory detection across five deployment modes
(Python, Nuitka standalone/onefile, PyInstaller onefile/onedir) and
user-writable detection override directories.

User overrides are resolved PER-FILE, not directory-wholesale. A YAML in
``~/.sift/detections/`` only wins if (a) it exists in both the user dir
and the bundled dir, and (b) the user copy's version (per the
``files:`` map in ``detections_manifest.yaml``) is >= the bundled copy's
version. Otherwise the bundled copy is used.

This prevents a stale user-override directory from a previous Sift
version from masking a newer detection set inside a freshly built
``Sift.app``. Files that exist only in the bundled set (e.g. newly
added detection YAMLs) always show up automatically.
"""

import os
import sys
from typing import Dict, List, Optional


# ──────────────────────────────────────────────────────────────────────────────
# Base directory resolution (bundled / installed / dev tree)
# ──────────────────────────────────────────────────────────────────────────────


def _get_base_dir() -> str:
    """Return the base directory for locating bundled data files.

    Handles five runtime modes:
      1. Normal Python script       → parent of the package directory
      2. PyInstaller --onefile      → sys._MEIPASS (temp extraction folder)
      3. PyInstaller --onedir       → directory containing the executable
      4. Nuitka --standalone        → parent of package dir via __file__
      5. Nuitka --onefile           → parent of package dir via __file__

    Detection order matters:
      - Nuitka sets __compiled__ on the module AND sys.frozen = True
      - PyInstaller sets sys.frozen = True AND sys._MEIPASS
      - Check Nuitka first (via __compiled__) to avoid falling into
        the PyInstaller branch where _MEIPASS doesn't exist.
    """
    # ── Nuitka ────────────────────────────────────────────────────────────
    if "__compiled__" in globals():
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        res_dir = os.path.normpath(os.path.join(base, "..", "Resources"))
        if (
            not os.path.isdir(os.path.join(base, "detections"))
            and os.path.isdir(os.path.join(res_dir, "detections"))
        ):
            return res_dir
        return base

    # ── PyInstaller ───────────────────────────────────────────────────────
    if getattr(sys, 'frozen', False):
        return getattr(sys, '_MEIPASS', os.path.dirname(sys.executable))

    # ── Normal Python execution (source checkout or installed wheel) ──────
    pkg_dir = os.path.dirname(os.path.abspath(__file__))
    repo_root = os.path.dirname(pkg_dir)
    bundled_root = os.path.join(pkg_dir, "_bundled")
    if (
        not os.path.isfile(os.path.join(repo_root, "product.yaml"))
        and os.path.isfile(os.path.join(bundled_root, "product.yaml"))
    ):
        return bundled_root
    return repo_root


def _get_bundled_detections_dir() -> str:
    """Directory containing the YAML detections shipped with the binary."""
    return os.path.join(_get_base_dir(), "detections")


def _get_user_detections_dir() -> str:
    """Return the user-writable detections directory.

    macOS/Linux: ~/.{app_id}/detections/
    Windows:     %LOCALAPPDATA%/{app_id}/detections/

    The app_id comes from product.yaml; defaults to 'sift'.
    """
    # Lazy import to avoid circular dependency (paths is imported by product_config)
    try:
        from .product_config import app_id
        _app_id = app_id()
    except (ImportError, RecursionError):
        _app_id = "sift"

    if sys.platform == "win32":
        base = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
                            _app_id)
    else:
        base = os.path.join(os.path.expanduser("~"), f".{_app_id}")
    return os.path.join(base, "detections")


# ──────────────────────────────────────────────────────────────────────────────
# Per-file resolution + staleness gating
# ──────────────────────────────────────────────────────────────────────────────


def _parse_version(s: object) -> tuple:
    """Coerce a version-string into a tuple of ints (best effort).

    "2.5"      → (2, 5)
    "2.4.1"    → (2, 4, 1)
    "1.0-rc1"  → (1, 0)
    "unknown"  → (-1,)            # sorts before any numeric version

    Non-numeric or unparseable inputs collapse to (-1,) so they always
    lose to a real version.
    """
    if not isinstance(s, str) or not s.strip():
        return (-1,)
    parts = []
    for tok in s.replace("-", ".").split("."):
        tok = tok.strip()
        if not tok:
            continue
        try:
            parts.append(int(tok))
        except ValueError:
            # First non-numeric token aborts parsing -- everything after is metadata
            break
    if not parts:
        return (-1,)
    return tuple(parts)


def _read_manifest_file_versions(manifest_path: str) -> Dict[str, str]:
    """Pull the ``files:`` map out of a detections_manifest.yaml on disk.

    Returns ``{filename: version_string}``. Missing or unparseable
    manifests yield ``{}``.
    """
    if not os.path.isfile(manifest_path):
        return {}
    try:
        # Local import keeps yaml off the import-time critical path.
        import yaml
        with open(manifest_path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    files_map = data.get("files") or {}
    if not isinstance(files_map, dict):
        return {}
    out: Dict[str, str] = {}
    for fname, entry in files_map.items():
        if isinstance(entry, dict) and "version" in entry:
            out[fname] = str(entry["version"])
    return out


def _read_manifest_top_version(manifest_path: str) -> str:
    """Read the top-level ``version:`` key out of a manifest YAML."""
    if not os.path.isfile(manifest_path):
        return "unknown"
    try:
        import yaml
        with open(manifest_path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except Exception:
        return "unknown"
    if isinstance(data, dict) and "version" in data:
        return str(data["version"])
    return "unknown"


def _detections_override() -> str:
    """The folder named by SIFT_DETECTIONS_DIR (set by --product-dir and by
    the detection preview), or '' when it is unset or missing. When set it
    is the only source: bundled and user copies belong to another product."""
    override = os.environ.get("SIFT_DETECTIONS_DIR")
    return override if override and os.path.isdir(override) else ""


def resolve_detection_file(filename: str) -> str:
    """Return the absolute path to the chosen copy of ``filename``.

    Resolution order:
      1. User copy -- if it exists AND its manifest-recorded version is
         >= the bundled manifest version for the same file.
      2. Bundled copy -- otherwise.

    Files that don't appear in the bundled manifest's ``files:`` map
    fall through to the user copy if present (treated as user-only,
    e.g. local custom detections). The manifest itself uses its own
    top-level ``version:`` key for comparison.
    """
    override = _detections_override()
    if override:
        return os.path.join(override, filename)

    bundled_dir = _get_bundled_detections_dir()
    user_dir = _get_user_detections_dir()

    bundled_path = os.path.join(bundled_dir, filename)
    user_path = os.path.join(user_dir, filename)

    user_exists = os.path.isfile(user_path)
    bundled_exists = os.path.isfile(bundled_path)

    # Fast paths
    if user_exists and not bundled_exists:
        return user_path
    if bundled_exists and not user_exists:
        return bundled_path
    if not bundled_exists and not user_exists:
        # Neither exists -- return the bundled path so the caller's
        # "file not found" handling reports a sensible location.
        return bundled_path

    # Both exist. The manifest is gated against its own top-level version.
    bundled_manifest = os.path.join(bundled_dir, "detections_manifest.yaml")
    user_manifest = os.path.join(user_dir, "detections_manifest.yaml")

    if filename == "detections_manifest.yaml":
        bundled_v_str = _read_manifest_top_version(bundled_manifest)
        user_v_str = _read_manifest_top_version(user_manifest)
    else:
        bundled_versions = _read_manifest_file_versions(bundled_manifest)
        user_versions = _read_manifest_file_versions(user_manifest)
        bundled_v_str = bundled_versions.get(filename, "unknown")
        user_v_str = user_versions.get(filename, "unknown")

    bundled_v = _parse_version(bundled_v_str)
    user_v = _parse_version(user_v_str)

    if user_v >= bundled_v:
        return user_path
    # Stale user copy -- bundled wins. Surface a one-time warning per
    # file so the user knows their local edits are being shadowed.
    _warn_stale_user_override(filename, user_v_str, bundled_v_str)
    return bundled_path


_warned_stale: set = set()


def _warn_stale_user_override(filename: str, user_v: str, bundled_v: str) -> None:
    """Emit a single stderr warning per stale-shadowed file."""
    if filename in _warned_stale:
        return
    _warned_stale.add(filename)
    user_path = os.path.join(_get_user_detections_dir(), filename)
    print(
        f"NOTE: {user_path} is older "
        f"(v{user_v}) than the bundled copy (v{bundled_v}); using bundled. "
        f"Move your overrides aside or re-edit if you want them to win.",
        file=sys.stderr,
    )


def list_detection_yaml_files() -> List[str]:
    """Return absolute paths to every detection YAML the runtime should load.

    Union of bundled + user filenames, deduped by basename, with each
    basename resolved through :func:`resolve_detection_file` so per-file
    version-gating is applied.
    """
    override = _detections_override()
    if override:
        return sorted(os.path.join(override, f) for f in os.listdir(override)
                      if f.endswith(".yaml"))

    bundled_dir = _get_bundled_detections_dir()
    user_dir = _get_user_detections_dir()

    seen: set = set()
    bundled_names = (
        set(f for f in os.listdir(bundled_dir) if f.endswith(".yaml"))
        if os.path.isdir(bundled_dir) else set()
    )
    user_names = (
        set(f for f in os.listdir(user_dir) if f.endswith(".yaml"))
        if os.path.isdir(user_dir) else set()
    )

    all_names = sorted(bundled_names | user_names)
    out: List[str] = []
    for name in all_names:
        if name in seen:
            continue
        seen.add(name)
        out.append(resolve_detection_file(name))
    return out


# ──────────────────────────────────────────────────────────────────────────────
# Backwards-compatible shim
# ──────────────────────────────────────────────────────────────────────────────


def _get_active_detections_dir() -> str:
    """Legacy helper kept for callers that just want a directory path.

    Returns the bundled directory by default. Per-file overrides are
    normally applied inside the loaders via
    :func:`resolve_detection_file`, not by swapping the whole directory.

    The ``SIFT_DETECTIONS_DIR`` environment variable, if set, overrides
    the bundled directory entirely. This is the entry point used by the
    detection-edit impact preview (`detection_preview.py`) — it sets
    the env var, reloads the loader, runs the corpus, then restores the
    previous value.
    """
    override = os.environ.get("SIFT_DETECTIONS_DIR")
    if override and os.path.isdir(override):
        return override
    return _get_bundled_detections_dir()
