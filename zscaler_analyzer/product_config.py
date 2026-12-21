"""
Product configuration loader for the Log Analyzer.

Loads product-specific settings from product.yaml. The analyzer engine
is product-agnostic — all product-specific behavior (log paths, process
names, branding, category maps, port names, etc.) comes from this file.
"""

import os
import sys
from typing import Dict, List, Optional, Tuple

import yaml

from .paths import _get_base_dir


# ──────────────────────────────────────────────────────────────────────────────
#  PRODUCT CONFIG LOADING
# ──────────────────────────────────────────────────────────────────────────────

_product_config: Optional[Dict] = None


def _find_product_yaml() -> str:
    """
    Locate product.yaml across source, editable, and frozen-app deployments.

    Search order (first hit wins):
      1. User override  ~/.config/{app_id}/product.yaml
         — lets developers iterate on YAML without rebuilding the frozen app.
      2. Base dir (_get_base_dir)
         — repo root when running from source; executable dir when frozen.
      3. Package dir
         — same directory as this .py file (for editable pip installs).
      4. Frozen-app bundle locations (only when sys.frozen or __compiled__):
         - Nuitka macOS .app:   <exe_dir>/../Resources/product.yaml
         - Nuitka standalone:   <exe_dir>/product.yaml
         - PyInstaller onefile: sys._MEIPASS/product.yaml
         - Generic --app layout: <exe_dir>/../Resources/<app>/product.yaml

    Returns the first existing path; if none exist, returns the base-dir
    candidate (so load_product_config can print a clear error message).
    """
    # 0. An explicit product folder (--product-dir / SIFT_PRODUCT_DIR) wins outright.
    explicit = os.environ.get("SIFT_PRODUCT_YAML")
    if explicit:
        return explicit

    candidates = []

    # 1. User override — check FIRST so devs can shadow the bundled YAML
    # without rebuilding. app_id defaults to "sift" but we can't call
    # app_id() from here (circular), so probe current + legacy names.
    for app_name in ("sift", "zscaler_analyzer", "log_analyzer"):
        if sys.platform == "win32":
            local_app = os.environ.get("LOCALAPPDATA")
            if local_app:
                candidates.append(os.path.join(local_app, app_name, "product.yaml"))
        candidates.append(
            os.path.expanduser(f"~/.config/{app_name}/product.yaml")
        )
        # Also probe the ~/.{app_name}/ layout used by paths.py
        candidates.append(
            os.path.expanduser(f"~/.{app_name}/product.yaml")
        )

    # 2. Base dir (repo root / exe dir)
    candidates.append(os.path.join(_get_base_dir(), "product.yaml"))

    # 3. Package dir
    pkg_dir = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(pkg_dir, "product.yaml"))

    # 4. Frozen-app specific locations
    is_frozen = (
        getattr(sys, "frozen", False)
        or "__compiled__" in globals()
        or hasattr(sys, "_MEIPASS")
    )
    if is_frozen:
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        # Nuitka/PyInstaller macOS .app: exe in Contents/MacOS, data in Resources
        candidates.append(os.path.normpath(os.path.join(exe_dir, "..", "Resources", "product.yaml")))
        # Nuitka standalone onedir: data next to exe
        candidates.append(os.path.join(exe_dir, "product.yaml"))
        # PyInstaller --onefile extraction dir
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            candidates.append(os.path.join(meipass, "product.yaml"))
        # Nuitka --macos-create-app-bundle with --include-data-file sometimes puts it
        # under Resources/<executable-base-name>/ — probe both new and legacy layouts.
        # Probe new + legacy executable-name subdirs so this works on
        # both fresh builds (sift_gui) and any older deployed bundles.
        for subdir in ("Sift", "sift", "sift_gui", "zscaler_analyzer_gui"):
            candidates.append(os.path.normpath(
                os.path.join(exe_dir, "..", "Resources", subdir, "product.yaml")
            ))

    for c in candidates:
        if os.path.isfile(c):
            return c

    # Nothing found — return the base-dir candidate for a readable error message.
    return os.path.join(_get_base_dir(), "product.yaml")


def _find_timeline_yaml(product_yaml_path: str) -> Optional[str]:
    """Locate timeline.yaml in the same resolution neighborhood as product.yaml.

    Preferred layout: `timeline.yaml` sits as a sibling of `product.yaml`. If
    product_yaml was a user override, we still look in the same directory.
    Returns None if no timeline.yaml is found (timeline config can still live
    inside product.yaml for backward compat).
    """
    if not product_yaml_path:
        return None
    # Sibling of resolved product.yaml
    sibling = os.path.join(os.path.dirname(product_yaml_path), "timeline.yaml")
    if os.path.isfile(sibling):
        return sibling
    if os.environ.get("SIFT_PRODUCT_YAML"):
        return None      # another product: never borrow this product's timeline
    # Also probe the other canonical locations (user overrides)
    candidates = [
        os.path.expanduser("~/.config/sift/timeline.yaml"),
        os.path.expanduser("~/.sift/timeline.yaml"),
        os.path.expanduser("~/.config/zscaler_analyzer/timeline.yaml"),
        os.path.expanduser("~/.zscaler_analyzer/timeline.yaml"),
        os.path.join(_get_base_dir(), "timeline.yaml"),
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def load_product_config(path: Optional[str] = None) -> Dict:
    """Load and cache product.yaml + timeline.yaml. Returns the full config dict.

    timeline.yaml (if present) wins for these keys:
      connectivity, timeline_events, timeline_event_categories,
      timeline_importance_threshold

    All other keys come from product.yaml. This keeps branding/log-collection
    and presentation concerns in separate files.
    """
    global _product_config
    if _product_config is not None:
        return _product_config

    path = path or _find_product_yaml()
    if not os.path.isfile(path):
        print(f"ERROR: product.yaml not found at {path}", file=sys.stderr)
        print("  Sift requires a product.yaml to define product-specific settings.",
              file=sys.stderr)
        print("  See product.yaml.example for the expected schema.", file=sys.stderr)
        # Return minimal defaults so the engine doesn't crash
        _product_config = dict(_MINIMAL_DEFAULTS)
        return _product_config

    with open(path, "r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh) or {}

    # Layer timeline.yaml on top (if present)
    tl_path = _find_timeline_yaml(path)
    if tl_path:
        try:
            with open(tl_path, "r", encoding="utf-8") as fh:
                tl_cfg = yaml.safe_load(fh) or {}
            # timeline.yaml owns the timeline-presentation keys; deep-overwrite
            # so partial timeline.yaml files work too.
            for key in ("connectivity", "timeline_events",
                        "timeline_event_categories", "timeline_importance_threshold",
                        "timeline_raw_lines_per_event_cap"):
                if key in tl_cfg:
                    cfg[key] = tl_cfg[key]
            cfg["_timeline_yaml_path"] = tl_path
        except Exception as exc:
            print(f"WARNING: failed to load timeline.yaml at {tl_path}: {exc}",
                  file=sys.stderr)

    cfg["_product_yaml_path"] = path
    _product_config = cfg
    return _product_config


def get_product_config() -> Dict:
    """Return the cached product config, loading if needed."""
    if _product_config is None:
        return load_product_config()
    return _product_config


def reset_product_config(path: Optional[str] = None) -> Dict:
    """Invalidate cached product config and reload (optionally from ``path``)."""
    global _product_config
    _product_config = None
    return load_product_config(path)


# ──────────────────────────────────────────────────────────────────────────────
#  ACCESSOR HELPERS
#  Typed accessors so the rest of the codebase doesn't deal with raw dicts.
# ──────────────────────────────────────────────────────────────────────────────

def product_name() -> str:
    return get_product_config().get("product_name", "Unknown Product")

def product_full_name() -> str:
    return get_product_config().get("product_full_name", product_name())

def analyzer_name() -> str:
    return get_product_config().get("analyzer_name", "Sift")


def analyzer_tagline() -> str:
    return get_product_config().get("analyzer_tagline", "")

def report_title() -> str:
    cfg = get_product_config()
    return cfg.get("report_title", f"{product_name()} Analysis Report")

def report_filename_prefix() -> str:
    return get_product_config().get("report_filename_prefix", "analysis_report")

def app_id() -> str:
    return get_product_config().get("app_id", "sift")

def author() -> str:
    return get_product_config().get("author", "")

def cli_banner_text() -> str:
    return get_product_config().get("cli_banner", f"{product_name()} {analyzer_name()}")


# ── Log collection ────────────────────────────────────────────────────────────

def log_dirs_for_platform(target_os: Optional[str] = None) -> List[str]:
    """Return log directory search paths for the current or target OS."""
    cfg = get_product_config()
    dirs_cfg = cfg.get("log_dirs", {})
    plat = (target_os or sys.platform).lower()

    if plat == "darwin" or plat == "macos":
        raw = dirs_cfg.get("macos", [])
    elif plat in ("win32", "windows") or plat.startswith("win"):
        raw = dirs_cfg.get("windows", [])
    else:
        raw = dirs_cfg.get("linux", [])

    # Expand env vars and ~
    expanded = []
    for d in raw:
        d = d.replace("%ProgramData%", os.environ.get("ProgramData", r"C:\ProgramData"))
        d = os.path.expanduser(d)
        expanded.append(d)
    return expanded


def process_names() -> List[str]:
    return get_product_config().get("process_names", [])

def log_file_patterns() -> List[str]:
    return get_product_config().get("log_file_patterns", ["*.log", "*.log.*"])


# ── System log queries ────────────────────────────────────────────────────────

def system_log_queries() -> Dict:
    """Return system log query config (unified log predicates, event log providers, etc.)."""
    return get_product_config().get("system_log_queries", {})


# Default OS-subsystem queries used when product.yaml doesn't override them.
# These describe generic OS plumbing (network, power, DNS, DHCP, WLAN); the
# product-specific predicates / provider names sit in product.yaml alongside.

_DEFAULT_MACOS_GENERIC_PREDICATES: List[str] = [
    'subsystem == "com.apple.networkextension"',
    'process == "powerd" AND (eventMessage CONTAINS "Sleep" OR eventMessage CONTAINS "Wake")',
    'process == "mDNSResponder" AND eventMessage CONTAINS[c] "error"',
    'subsystem == "com.apple.wifi" OR (process == "configd" AND eventMessage CONTAINS "network changed")',
]

_DEFAULT_WINDOWS_SYSTEM_PROVIDERS: List[str] = [
    "Service Control Manager",
    "Microsoft-Windows-NDIS",
    "Microsoft-Windows-Kernel-Power",
    "Microsoft-Windows-Power-Troubleshooter",
    "Microsoft-Windows-DHCPv4-Client",
    "Microsoft-Windows-DHCPv6-Client",
    "Microsoft-Windows-DNS-Client",
    "Microsoft-Windows-FilterManager",
    "Microsoft-Windows-Kernel-PnP",
    "Microsoft-Windows-UserModePowerService",
    "Tcpip",
    "Microsoft-Windows-Winsock-WS2HELP",
    "Microsoft-Windows-Iphlpsvc",
]

_DEFAULT_WINDOWS_APP_GENERIC_PROVIDERS: List[str] = [
    ".NET Runtime",
    "Application Error",
    "Windows Error Reporting",
]

# Channels queried for all events in the time window (no provider filter).
# Excludes anything product-specific — products that need extra channels
# (e.g. Intune MDM diagnostics) should append to this list in their
# product.yaml under system_log_queries.windows_event_log.channels.
_DEFAULT_WINDOWS_CHANNELS: List[str] = [
    "Microsoft-Windows-WLAN-AutoConfig/Operational",
    "Microsoft-Windows-WLAN-AutoConfig/Diagnostic",
    "Microsoft-Windows-NlaSvc/Operational",
    "Microsoft-Windows-DNS-Client/Operational",
    "Microsoft-Windows-NetworkProfile/Operational",
    "Microsoft-Windows-NCSI/Operational",
    "Microsoft-Windows-Dhcp-Client/Admin",
]


def macos_unified_log_generic_predicates() -> List[str]:
    """OS-level macOS unified-log predicates (network/power/wifi/DNS).
    Read from system_log_queries.macos_unified.generic_predicates if set,
    else falls back to a built-in default list."""
    cfg = system_log_queries().get("macos_unified", {})
    return list(cfg.get("generic_predicates", _DEFAULT_MACOS_GENERIC_PREDICATES))


def windows_event_log_system_providers() -> List[str]:
    """Provider names used to filter the Windows 'System' event log.
    Read from system_log_queries.windows_event_log.system_providers, else
    falls back to a built-in list of generic Windows networking/power providers."""
    cfg = system_log_queries().get("windows_event_log", {})
    return list(cfg.get("system_providers", _DEFAULT_WINDOWS_SYSTEM_PROVIDERS))


def windows_event_log_application_providers_generic() -> List[str]:
    """Generic Windows Application-log providers added alongside the
    product-specific ones in `provider_names`. Read from
    system_log_queries.windows_event_log.application_providers_generic,
    else falls back to a built-in default list (.NET Runtime, etc.)."""
    cfg = system_log_queries().get("windows_event_log", {})
    return list(cfg.get(
        "application_providers_generic",
        _DEFAULT_WINDOWS_APP_GENERIC_PROVIDERS,
    ))


def windows_event_log_channels() -> List[str]:
    """Windows event-log channels queried for all events in the time window
    (no provider filter). Read from system_log_queries.windows_event_log.channels,
    else a built-in list of generic networking/wifi/DNS channels. Products
    that need extra channels (e.g. Intune MDM) append to this in product.yaml."""
    cfg = system_log_queries().get("windows_event_log", {})
    return list(cfg.get("channels", _DEFAULT_WINDOWS_CHANNELS))


# ── Detection scanning ────────────────────────────────────────────────────────

def skip_substrings() -> Tuple[str, ...]:
    """Return substrings that cause a log line to be skipped during scanning."""
    raw = get_product_config().get("skip_substrings", [])
    return tuple(raw)


# ── Network / deep analysis ──────────────────────────────────────────────────

def named_ports() -> Dict[int, str]:
    """Return product-specific port→name mappings."""
    raw = get_product_config().get("named_ports", {})
    return {int(k): v for k, v in raw.items()}

def traffic_ip_prefixes() -> List[str]:
    cfg = get_product_config().get("traffic_identification", {})
    return cfg.get("ip_prefixes", [])

def traffic_sni_patterns() -> List[str]:
    cfg = get_product_config().get("traffic_identification", {})
    return cfg.get("sni_patterns", [])

def traffic_service_ports() -> Dict[int, str]:
    cfg = get_product_config().get("traffic_identification", {})
    raw = cfg.get("service_ports", {})
    return {int(k): v for k, v in raw.items()}

def traffic_sni_service_map() -> Dict[str, str]:
    """Return SNI keyword → service label mapping for deep analysis."""
    cfg = get_product_config().get("traffic_identification", {})
    return cfg.get("sni_service_map", {})

def traffic_default_service() -> str:
    """Return default service label for product traffic with no SNI match."""
    cfg = get_product_config().get("traffic_identification", {})
    return cfg.get("default_service", product_name())


# ── Storm thresholds ─────────────────────────────────────────────────────────

def storm_thresholds() -> Dict[str, int]:
    return get_product_config().get("storm_thresholds", {"_default": 100})

def storm_default_threshold() -> int:
    return storm_thresholds().get("_default", 100)


# ── Category maps ────────────────────────────────────────────────────────────

def _build_category_maps() -> Tuple[Dict[str, str], List[str], Dict[str, str], Dict[str, str]]:
    """Build the four category data structures from product.yaml categories list."""
    cfg = get_product_config()
    cats = cfg.get("categories", [])

    cat_map: Dict[str, str] = {}      # fine category → broad group
    cat_order: List[str] = []          # ordered broad group names
    cat_icons: Dict[str, str] = {}     # broad group → icon
    cat_descs: Dict[str, str] = {}     # broad group → description

    for entry in cats:
        group = entry["group"]
        cat_order.append(group)
        cat_icons[group] = entry.get("icon", "•")
        cat_descs[group] = entry.get("description", "")
        for member in entry.get("members", []):
            cat_map[member] = group

    return cat_map, cat_order, cat_icons, cat_descs


# Cached category maps — built once on first access
_cat_cache: Optional[Tuple] = None

def _get_cat_cache():
    global _cat_cache
    if _cat_cache is None:
        _cat_cache = _build_category_maps()
    return _cat_cache

def broad_category_map() -> Dict[str, str]:
    return _get_cat_cache()[0]

def broad_category_order() -> List[str]:
    return _get_cat_cache()[1]

def broad_category_icons() -> Dict[str, str]:
    return _get_cat_cache()[2]

def broad_category_descriptions() -> Dict[str, str]:
    return _get_cat_cache()[3]


# ── Bundle detection ─────────────────────────────────────────────────────────

def bundle_indicators() -> List[str]:
    return get_product_config().get("bundle_indicators", [])


# ── DNS domain exclusion ─────────────────────────────────────────────────────

def dns_domain_exclude() -> set:
    raw = get_product_config().get("dns_domain_exclude", [])
    return set(raw)


# ── Source coverage buckets ──────────────────────────────────────────────────

def source_coverage_buckets() -> List[Dict]:
    return get_product_config().get("source_coverage", [])


# ── OS detection markers ─────────────────────────────────────────────────────

def os_detection_markers() -> Dict[str, List[str]]:
    return get_product_config().get("os_detection", {})


# ── Version detection config ─────────────────────────────────────────────────

def version_detection_config() -> Dict:
    return get_product_config().get("version_detection", {})


# ── Enterprise auto-detection patterns ───────────────────────────────────────

def enterprise_detection_config() -> Dict:
    """Return enterprise auto-detection pattern config from product.yaml."""
    return get_product_config().get("enterprise_detection", {})


# ── Timeline event categories (product-agnostic) ─────────────────────────────

_IMPORTANCE_NAME_TO_INT = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def timeline_event_categories() -> List[Dict]:
    """Return the raw list of timeline event category definitions.

    Each entry may contain: key, label, color, icon, priority,
    prefilter_keywords (list[str]), default_importance (dict[outcome_class→label]).
    """
    raw = get_product_config().get("timeline_event_categories", [])
    return raw if isinstance(raw, list) else []


def timeline_event_category_keys() -> Tuple[str, ...]:
    """Ordered tuple of category keys (by 'priority' ascending, then insertion)."""
    cats = timeline_event_categories()
    if not cats:
        return ()
    indexed = list(enumerate(cats))
    indexed.sort(key=lambda t: (t[1].get("priority", 999), t[0]))
    return tuple(c["key"] for _, c in indexed if c.get("key"))


def _category_field_map(field: str, default=None) -> Dict[str, object]:
    out: Dict[str, object] = {}
    for c in timeline_event_categories():
        k = c.get("key")
        if not k:
            continue
        out[k] = c.get(field, default)
    return out


def timeline_event_category_labels() -> Dict[str, str]:
    return {k: (v or k) for k, v in _category_field_map("label").items()}


def timeline_event_category_colors() -> Dict[str, str]:
    return {k: (v or "#64748b") for k, v in _category_field_map("color").items()}


def timeline_event_category_icons() -> Dict[str, str]:
    return {k: (v or "•") for k, v in _category_field_map("icon").items()}


def timeline_event_category_prefilters() -> Dict[str, Tuple[str, ...]]:
    """Lowercase prefilter keywords per category — cheap substring test before regex."""
    out: Dict[str, Tuple[str, ...]] = {}
    for c in timeline_event_categories():
        k = c.get("key")
        if not k:
            continue
        kws = c.get("prefilter_keywords") or []
        if isinstance(kws, str):
            kws = [kws]
        out[k] = tuple(str(kw).lower() for kw in kws if kw)
    return out


def timeline_event_default_importance() -> Dict[Tuple[str, str], int]:
    """Default importance (1-4) keyed by (category_key, outcome_class).

    outcome_class is one of: 'error', 'warn', 'ok', 'neutral'.
    """
    out: Dict[Tuple[str, str], int] = {}
    for c in timeline_event_categories():
        k = c.get("key")
        if not k:
            continue
        di = c.get("default_importance") or {}
        if not isinstance(di, dict):
            continue
        for outcome_class, label in di.items():
            imp = _IMPORTANCE_NAME_TO_INT.get(str(label).upper().strip())
            if imp is not None:
                out[(k, str(outcome_class).lower().strip())] = imp
    return out


def timeline_importance_threshold() -> int:
    """Minimum importance (1-4) shown by default in the rendered path-events table."""
    raw = get_product_config().get("timeline_importance_threshold", "HIGH")
    if isinstance(raw, int) and 1 <= raw <= 4:
        return raw
    return _IMPORTANCE_NAME_TO_INT.get(str(raw).upper().strip(), 3)


def timeline_raw_lines_per_event_cap() -> int:
    """Max number of raw log lines retained & rendered per aggregated timeline event.

    Controls the size of the on-click "raw" expansion for each row. Lower values
    keep the HTML report small; higher values show more context per event.
    Override in timeline.yaml (or product.yaml) via
    `timeline_raw_lines_per_event_cap`. Minimum 1, default 500.
    """
    raw = get_product_config().get("timeline_raw_lines_per_event_cap", 500)
    try:
        n = int(raw)
    except (TypeError, ValueError):
        n = 500
    return max(1, n)


def timeline_yaml_path() -> str:
    """Return the resolved timeline.yaml path (or empty if none was found)."""
    get_product_config()
    return str(_product_config.get("_timeline_yaml_path", "")) if _product_config else ""


def product_yaml_path() -> str:
    """Return the resolved product.yaml path."""
    get_product_config()
    return str(_product_config.get("_product_yaml_path", "")) if _product_config else ""


# ── Network flow diagram + connectivity impact classification ────────────────

def network_flow_hops() -> List[str]:
    """Ordered labels for the 5-ish-hop network flow diagram (reporters_svg)."""
    raw = get_product_config().get("network_flow", {}).get("hops")
    if isinstance(raw, list) and raw:
        return [str(x) for x in raw]
    return ["Endpoint", "Local Network", "DNS/Proxy", "Tunnel Edge", "Destination"]


def network_flow_category_failure_hop() -> Dict[str, int]:
    raw = get_product_config().get("network_flow", {}).get("category_failure_hop", {})
    out: Dict[str, int] = {}
    for k, v in (raw or {}).items():
        try:
            out[str(k)] = int(v)
        except (TypeError, ValueError):
            continue
    return out


def network_flow_issue_failure_hop() -> Dict[str, int]:
    raw = get_product_config().get("network_flow", {}).get("issue_failure_hop", {})
    out: Dict[str, int] = {}
    for k, v in (raw or {}).items():
        try:
            out[str(k)] = int(v)
        except (TypeError, ValueError):
            continue
    return out


def connectivity_impact_disconnect_ids() -> Tuple[str, ...]:
    """Finding IDs that render as full-disconnect on the interactive timeline."""
    raw = get_product_config().get("connectivity_impact", {}).get("disconnect") or []
    return tuple(str(x) for x in raw)


def connectivity_impact_degrade_ids() -> Tuple[str, ...]:
    """Finding IDs that render as degraded-service on the interactive timeline."""
    raw = get_product_config().get("connectivity_impact", {}).get("degrade") or []
    return tuple(str(x) for x in raw)


def power_state_config() -> Dict:
    """Return the `power_state:` block (client log names, sleep/wake
    notification and running-line patterns, ledger schema) used by
    power_model.py."""
    return get_product_config().get("power_state") or {}


def timestamp_formats() -> List[Dict[str, str]]:
    """Return optional custom timestamp format specs from ``product.yaml``.

    Each entry is a mapping with ``regex`` (containing one capture group for
    the timestamp substring, or matching the prefix) and optional ``strptime``
    format string (omit or set to ``"unix"`` for Unix epoch seconds).
    """
    raw = get_product_config().get("timestamp_formats") or []
    out: List[Dict[str, str]] = []
    if not isinstance(raw, list):
        return out
    for item in raw:
        if isinstance(item, dict) and item.get("regex"):
            entry = {"regex": str(item["regex"])}
            if item.get("strptime"):
                entry["strptime"] = str(item["strptime"])
            if item.get("line_start_regex"):
                entry["line_start_regex"] = str(item["line_start_regex"])
            out.append(entry)
    return out


_PRODUCT_ALIASES: Dict[str, str] = {
    "globalprotect": "palo_alto_gp",
    "global_protect": "palo_alto_gp",
    "palo_alto": "palo_alto_gp",
    "paloalto": "palo_alto_gp",
    "pan_gp": "palo_alto_gp",
    "pangp": "palo_alto_gp",
    "linux": "linux_systemd",
    "iot": "iot_gateway",
}


def list_builtin_products() -> List[Tuple[str, str]]:
    """Return ``[(pack_name, abs_product_dir), ...]`` for shipped product packs."""
    base = _get_base_dir()
    examples_dirs = [os.path.join(base, "examples")]
    res_examples = os.path.normpath(os.path.join(base, "..", "Resources", "examples"))
    if os.path.isdir(res_examples) and res_examples not in examples_dirs:
        examples_dirs.append(res_examples)
    pkg_bundled = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_bundled", "examples")
    if os.path.isdir(pkg_bundled) and pkg_bundled not in examples_dirs:
        examples_dirs.append(pkg_bundled)

    found: Dict[str, str] = {}
    for ex_dir in examples_dirs:
        if not os.path.isdir(ex_dir):
            continue
        for entry in sorted(os.listdir(ex_dir)):
            full = os.path.join(ex_dir, entry)
            if os.path.isfile(os.path.join(full, "product.yaml")):
                short = entry[:-8] if entry.endswith("_product") else entry
                found.setdefault(short, os.path.abspath(full))
    return sorted(found.items())


def resolve_named_product(name: str) -> Optional[str]:
    """Resolve a named product pack (``--product NAME``) to a directory
    containing ``product.yaml``.

    Search order:
      1. Direct directory path (if ``name`` is already a folder with ``product.yaml``)
      2. ``~/.sift/products/<name>`` (and ``%LOCALAPPDATA%/sift/products/<name>`` on Windows)
      3. ``<base_dir>/examples/<name>`` and ``<base_dir>/examples/<name>_product``
         (including wheel ``_bundled/examples`` and macOS ``Resources/examples``)
      4. Canonical aliases (e.g. ``globalprotect`` / ``palo_alto`` → ``palo_alto_gp``)
      5. Installed Python entry points in group ``sift.products``
    """
    if not name:
        return None
    direct = os.path.abspath(os.path.expanduser(name))
    if os.path.isfile(os.path.join(direct, "product.yaml")):
        return direct

    norm_key = name.strip().lower().replace("-", "_")
    names_to_try = [name]
    alias_target = _PRODUCT_ALIASES.get(norm_key)
    if alias_target and alias_target not in names_to_try:
        names_to_try.append(alias_target)

    base = _get_base_dir()
    pkg_bundled = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_bundled")
    res_dir = os.path.normpath(os.path.join(base, "..", "Resources"))

    candidates: List[str] = []
    for nm in names_to_try:
        if sys.platform == "win32":
            local = os.environ.get("LOCALAPPDATA")
            if local:
                candidates.append(os.path.join(local, "sift", "products", nm))
        candidates.extend([
            os.path.expanduser(f"~/.sift/products/{nm}"),
            os.path.join(base, "examples", nm),
            os.path.join(base, "examples", f"{nm}_product"),
            os.path.join(pkg_bundled, "examples", nm),
            os.path.join(pkg_bundled, "examples", f"{nm}_product"),
            os.path.join(res_dir, "examples", nm),
            os.path.join(res_dir, "examples", f"{nm}_product"),
        ])

    for cand in candidates:
        if os.path.isfile(os.path.join(cand, "product.yaml")):
            return os.path.abspath(cand)

    try:
        from importlib.metadata import entry_points
        eps = entry_points(group="sift.products")
        for ep in eps:
            if ep.name in names_to_try:
                target = ep.load()
                resolved = target() if callable(target) else str(target)
                if resolved and os.path.isfile(os.path.join(str(resolved), "product.yaml")):
                    return os.path.abspath(str(resolved))
    except Exception:
        pass
    return None


def fine_category_icons() -> Dict[str, str]:
    """Map fine-grained category name → icon glyph. Shown on per-finding rows."""
    raw = get_product_config().get("fine_category_icons") or {}
    return {str(k): str(v) for k, v in raw.items()}


# ──────────────────────────────────────────────────────────────────────────────
#  MINIMAL DEFAULTS (used only if product.yaml is completely missing)
# ──────────────────────────────────────────────────────────────────────────────

_MINIMAL_DEFAULTS: Dict = {
    "product_name": "",
    "product_full_name": "",
    "analyzer_name": "Sift",
    "analyzer_tagline": "YAML-driven log diagnostics",
    "report_title": "Log Analysis Report",
    "app_id": "sift",
    "report_filename_prefix": "sift_report",
    "log_dirs": {},
    "process_names": [],
    "log_file_patterns": ["*.log", "*.log.*"],
    "skip_substrings": [],
    "categories": [],
}
