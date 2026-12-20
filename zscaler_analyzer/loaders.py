"""
Detection definition loading for the Log Analyzer.

Loads issue definitions from YAML files (detections/*.yaml) and
cause-effect correlation pairs from detections/cause_effects.yaml.
YAML files are the single source of truth — no inline fallback.
"""

import os
import sys
import glob
from typing import Dict, List, Tuple

import yaml

from .paths import (
    _get_active_detections_dir,
    resolve_detection_file,
    list_detection_yaml_files,
)
from .constants import SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SEV_LOW, SEV_INFO


def _load_categories_from_yaml() -> Dict[str, List[str]]:
    """Load category → log-source patterns mapping from
    detections/categories.yaml.

    The file lets each detection's `category:` field auto-resolve to a pool
    of log-source regex patterns, so a "Network" detection automatically
    matches against Zscaler logs + PowerShell snapshots + EVTX-CSV exports
    without each detection re-listing them.

    Returns a dict {category_name: [pattern_str, ...]} (already alias-flattened).
    """
    filepath = resolve_detection_file("categories.yaml")
    if not os.path.isfile(filepath):
        return {}
    try:
        with open(filepath, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except Exception as exc:
        print(f"ERROR: Failed to load categories.yaml: {exc}", file=sys.stderr)
        return {}

    if not isinstance(data, dict):
        return {}

    # Resolve aliases first
    resolved: Dict[str, List[str]] = {}
    for key, val in data.items():
        if not isinstance(val, dict):
            continue
        if "alias_of" in val:
            target_key = val["alias_of"]
            target = data.get(target_key) or {}
            if isinstance(target, dict):
                resolved[key] = list(target.get("log_sources") or [])
        else:
            resolved[key] = list(val.get("log_sources") or [])
    return resolved


def _expand_log_sources(item: Dict, categories: Dict[str, List[str]]) -> None:
    """Augment item['log_sources'] with the category's implicit pool.

    The detection still owns the explicit list (always wins / always
    included). The category pool is added afterwards as deduped extras —
    so a NEW evidence format added to the category pool automatically
    becomes scannable for every detection in that category, no per-rule
    edits.

    Mutates `item` in place.
    """
    if not categories:
        return
    explicit = list(item.get("log_sources") or [])
    seen = {p for p in explicit}
    extras: List[str] = []
    cat = (item.get("category") or "").strip()

    # Apply category pool (case-sensitive first, then a case-insensitive lookup)
    pool = categories.get(cat) or categories.get(cat.title()) or \
           categories.get(cat.upper()) or categories.get(cat.lower()) or []
    for p in pool:
        if p not in seen:
            seen.add(p)
            extras.append(p)

    # Apply universal pool
    for p in categories.get("__all__") or []:
        if p not in seen:
            seen.add(p)
            extras.append(p)

    if extras:
        item["log_sources"] = explicit + extras


def _synthesize_dsl_detect(item: Dict) -> None:
    """If the detection only has legacy `patterns:`, build an equivalent
    DSL `detect:` block so the engine has a single execution path.

    Mapping:
      patterns: [<regex>, ...]    →  detect.match.any_of: [...]
      log_sources: [<regex>, ...] →  detect.match.sources: [...]
      min_count: <int>            →  detect.match.threshold: <int>

    Idempotent: if `detect:` is already present, leave it alone (the
    YAML author has hand-tuned the DSL and we don't want to override).
    """
    if item.get("detect"):
        return
    patterns = item.get("patterns") or []
    if not patterns:
        return
    log_sources = item.get("log_sources") or []
    threshold = int(item.get("min_count", 1) or 1)
    match_block: Dict = {"any_of": list(patterns), "threshold": threshold}
    if log_sources:
        match_block["sources"] = list(log_sources)
    item["detect"] = {"match": match_block}
    # Tag the detection so the validator + report can show that this
    # detect: was synthesized from legacy fields (purely informational).
    item["_detect_synthesized_from_legacy"] = True


def _load_detections_from_yaml() -> List[Dict]:
    """Load all issue definitions from detections/*.yaml files.

    Each detection's `log_sources:` is then expanded with the implicit
    pool defined for its `category:` in detections/categories.yaml.
    """
    # Resolve every YAML through the per-file user/bundled resolver so a
    # stale ~/.sift/detections/ override of one file doesn't shadow the
    # bundled set wholesale.
    yaml_files = list_detection_yaml_files()

    # Exclude non-detection YAML files
    _EXCLUDED_YAMLS = {"cause_effects.yaml", "bypass_sequences.yaml",
                       "trace_detections.yaml", "detections_manifest.yaml",
                       "trace_events.yaml", "categories.yaml"}
    yaml_files = [f for f in yaml_files
                  if os.path.basename(f) not in _EXCLUDED_YAMLS]

    if not yaml_files:
        print("WARNING: No detection YAML files found "
              "(checked bundled and ~/.sift/detections)", file=sys.stderr)
        return []

    all_issues: List[Dict] = []

    # Pre-load category → log-source pools so we can expand each detection.
    categories = _load_categories_from_yaml()

    for filepath in yaml_files:
        try:
            with open(filepath, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
            if not isinstance(data, list):
                print(f"WARNING: {filepath} does not contain a YAML list, skipping",
                      file=sys.stderr)
                continue
            # Validate each issue has required fields. A detection must
            # have EITHER `patterns:` (legacy) OR `detect:` (DSL form) — not
            # both required, but at least one.
            required_always = {"id", "name", "severity", "category",
                               "description", "fixes"}
            for item in data:
                missing = required_always - set(item.keys())
                if missing:
                    print(f"WARNING: {filepath}: issue {item.get('id', '???')} "
                          f"missing fields: {missing}", file=sys.stderr)
                    continue
                # Need a detection mechanism — legacy patterns or DSL detect
                if "patterns" not in item and "detect" not in item:
                    print(f"WARNING: {filepath}: issue {item.get('id', '???')} "
                          f"has neither `patterns:` nor `detect:`",
                          file=sys.stderr)
                    continue
                # Normalize severity
                sev = item["severity"].upper()
                if sev not in (SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SEV_LOW, SEV_INFO):
                    print(f"WARNING: {filepath}: {item['id']} has invalid "
                          f"severity '{item['severity']}'", file=sys.stderr)
                    continue
                item["severity"] = sev
                # ── Auto-expand log_sources from the category pool ──
                _expand_log_sources(item, categories)
                # ── Synthesize a DSL `detect:` block from legacy fields ──
                # If the detection only declares `patterns:` (no `detect:`),
                # build an equivalent `detect: { match: { any_of, sources,
                # threshold } }` so the engine has a single execution path.
                # The detection authors don't need to convert by hand; the
                # `patterns:` shorthand stays valid as a sugar form.
                _synthesize_dsl_detect(item)
                all_issues.append(item)
        except yaml.YAMLError as e:
            print(f"ERROR: Failed to parse {filepath}: {e}", file=sys.stderr)
        except Exception as e:
            print(f"ERROR: Failed to load {filepath}: {e}", file=sys.stderr)

    return all_issues


def _load_cause_effects_from_yaml() -> List[Tuple[str, str]]:
    """Load cause-effect pairs from detections/cause_effects.yaml."""
    filepath = resolve_detection_file("cause_effects.yaml")

    if not os.path.isfile(filepath):
        print(f"WARNING: cause_effects.yaml not found at {filepath}",
              file=sys.stderr)
        return []

    try:
        with open(filepath, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if not isinstance(data, list):
            print(f"WARNING: cause_effects.yaml does not contain a list",
                  file=sys.stderr)
            return []
        pairs = []
        for item in data:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                pairs.append((str(item[0]), str(item[1])))
            elif isinstance(item, dict) and "cause" in item and "effect" in item:
                pairs.append((str(item["cause"]), str(item["effect"])))
            else:
                print(f"WARNING: cause_effects.yaml: invalid pair: {item}",
                      file=sys.stderr)
        return pairs
    except Exception as e:
        print(f"ERROR: Failed to load cause_effects.yaml: {e}", file=sys.stderr)
        return []


# ──────────────────────────────────────────────────────────────────────────────
#  MODULE-LEVEL INITIALIZATION
#  Load from YAML on import. If YAML unavailable, fall back to inline defs.
# ──────────────────────────────────────────────────────────────────────────────

def load_detections_version() -> str:
    """Load top-level version string from detections_manifest.yaml.
    Returns 'unknown' if not found.
    """
    filepath = resolve_detection_file("detections_manifest.yaml")
    if not os.path.isfile(filepath):
        return "unknown"
    try:
        with open(filepath, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if isinstance(data, dict):
            return str(data.get("version", "unknown"))
    except Exception:
        pass
    return "unknown"


def load_detections_manifest() -> Dict:
    """Load the full manifest dict (version, updated, files map, changelog).
    Used by the GUI to display per-file version metadata in the editor.
    Returns an empty dict if not found.
    """
    filepath = resolve_detection_file("detections_manifest.yaml")
    if not os.path.isfile(filepath):
        return {}
    try:
        with open(filepath, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def load_yaml_version(filename: str) -> str:
    """Resolve the version string for a single YAML file.

    Resolution order:
      1. Per-file entry in detections_manifest.yaml's `files:` map.
      2. Top-level `version:` key in the file itself (e.g. trace_events.yaml).
      3. Top-level manifest version (fallback for un-tracked files).

    Returns 'unknown' if nothing is found.
    """
    manifest = load_detections_manifest()
    if manifest:
        files_map = manifest.get("files") or {}
        entry = files_map.get(filename)
        if isinstance(entry, dict):
            v = entry.get("version")
            if v is not None:
                return str(v)
            return "unknown"

    # Fall back to reading the file's own top-level `version:` key
    filepath = resolve_detection_file(filename)
    if os.path.isfile(filepath):
        try:
            with open(filepath, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
            if isinstance(data, dict):
                v = data.get("version")
                if v is not None:
                    return str(v)
        except Exception:
            pass

    # Last resort: global manifest version (so files without explicit
    # tracking still show *something* useful)
    return str((manifest or {}).get("version") or "unknown")


ISSUE_DEFINITIONS: List[Dict] = _load_detections_from_yaml()

if not ISSUE_DEFINITIONS:
    print("ERROR: No detection definitions loaded. Ensure detections/*.yaml "
          "files are present.", file=sys.stderr)

DETECTIONS_VERSION: str = load_detections_version()


def reload_detections() -> List[Dict]:
    """Reload detection definitions in-place so all imported references stay current."""
    global DETECTIONS_VERSION
    ISSUE_DEFINITIONS[:] = _load_detections_from_yaml()
    DETECTIONS_VERSION = load_detections_version()
    return ISSUE_DEFINITIONS


def reload_product_context(*args, **kwargs) -> None:
    """Delegate to ``zscaler_analyzer.reload_product_context`` for convenience."""
    from . import reload_product_context as _rpc
    _rpc(*args, **kwargs)
