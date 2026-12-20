"""
Enterprise Configuration System for Sift.

Provides an enterprise-agnostic configuration layer that replaces all
hardcoded company-specific domains, VPN endpoints, SSIDs, PAC servers,
and Active Directory references. Customers deploy their own
``enterprise_config.yaml`` alongside the analyzer to customize detection
patterns and troubleshooting guidance for their environment.

When no config file is found the analyzer still works — it uses a set
of generic patterns and falls back to the auto-detection regexes defined
in ``product.yaml:enterprise_detection`` (which are product-specific and
user-editable).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

# ──────────────────────────────────────────────────────────────────────────────
#  DATA CLASS
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class EnterpriseConfig:
    """Runtime holder for enterprise-specific identifiers.

    Field names below use the original Zscaler-flavored vocabulary (cloud,
    gateway, pac) for backward compatibility with existing callers. For
    product-agnostic consumption, prefer the `tenant` / `primary_endpoint` /
    `policy_endpoint` accessor methods near the bottom of the class.
    """

    # ── Cloud / Tenant Instance ─────────────────────────────────────────────
    # e.g. "zscalerthree", "zscalerone", "zscalertwo", "zscloud", or your
    # product's equivalent tenant identifier.
    zscaler_cloud: str = ""
    # Fully-qualified primary-service endpoint derived from tenant
    gateway_domain: str = ""
    # Policy / PAC service domain
    pac_domain: str = ""

    # ── Corporate VPN Infrastructure ────────────────────────────────────────
    # Hostnames/patterns used by AnyConnect / GlobalProtect / etc.
    vpn_domains: List[str] = field(default_factory=list)

    # ── Corporate PAC / Proxy Servers ───────────────────────────────────────
    pac_proxy_domains: List[str] = field(default_factory=list)

    # ── Active Directory / Kerberos ─────────────────────────────────────────
    ad_domains: List[str] = field(default_factory=list)

    # ── Corporate Domain (generic) ──────────────────────────────────────────
    corp_domains: List[str] = field(default_factory=list)

    # ── WiFi SSIDs (for ETL trace parsing) ──────────────────────────────────
    ssid_patterns: List[str] = field(default_factory=list)

    # ── Organization Name (for display, not detection) ──────────────────────
    org_name: str = ""

    # ── Microsoft 365 Tenant ────────────────────────────────────────────────
    m365_tenant: str = ""

    # ── ZPA Bypass Domains (should not be intercepted by ZPA) ───────────────
    zpa_bypass_domains: List[str] = field(default_factory=list)

    # ── Additional internal domains for ZPA domain categorization ───────────
    zpa_domain_categories: List[Dict] = field(default_factory=list)

    # ── PAC File Intelligence (auto-populated from log content) ────────────
    pac_urls: List[str] = field(default_factory=list)        # Remote PAC URLs
    pac_bypass_domains: List[str] = field(default_factory=list)  # DIRECT bypass domains from PAC
    pac_proxy_targets: List[str] = field(default_factory=list)   # PROXY targets from PAC
    pac_always_proxy: List[str] = field(default_factory=list)    # Always-proxy domains from PAC
    pac_raw_js: str = ""                                         # Raw PAC JavaScript body

    # ── Forwarding Profile Intelligence (auto-populated from log content) ─
    forwarding_profiles: List[Dict] = field(default_factory=list)  # Parsed profile snapshots
    # Each dict: {timestamp, profile_type, proxyActionType, tunnel2FallbackType,
    #             primaryTransport, zpnActionType, pacDataPath, redirectWebTraffic,
    #             dropIpv6Traffic, blockUnreachableDomainsTraffic, raw_json}

    # ── Computed fields (populated on load) ─────────────────────────────────
    _vpn_regex: Optional[re.Pattern] = field(default=None, repr=False)
    _pac_regex: Optional[re.Pattern] = field(default=None, repr=False)
    _ad_regex: Optional[re.Pattern] = field(default=None, repr=False)
    _corp_regex: Optional[re.Pattern] = field(default=None, repr=False)
    _ssid_bytes_patterns: List[bytes] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        """Pre-compile regexes and byte patterns from the config."""
        self._compile()

    def _compile(self) -> None:
        """Compile domain lists into regex patterns for fast matching."""
        if self.zscaler_cloud and not self.gateway_domain:
            self.gateway_domain = f"gateway.{self.zscaler_cloud}.net"
        if self.zscaler_cloud and not self.pac_domain:
            self.pac_domain = f"pac.{self.zscaler_cloud}.net"

        if self.vpn_domains:
            escaped = [re.escape(d).replace(r"\*", ".*") for d in self.vpn_domains]
            self._vpn_regex = re.compile("|".join(escaped), re.IGNORECASE)
        if self.pac_proxy_domains:
            escaped = [re.escape(d).replace(r"\*", ".*") for d in self.pac_proxy_domains]
            self._pac_regex = re.compile("|".join(escaped), re.IGNORECASE)
        if self.ad_domains:
            escaped = [re.escape(d).replace(r"\*", ".*") for d in self.ad_domains]
            self._ad_regex = re.compile("|".join(escaped), re.IGNORECASE)
        if self.corp_domains:
            escaped = [re.escape(d).replace(r"\*", ".*") for d in self.corp_domains]
            self._corp_regex = re.compile("|".join(escaped), re.IGNORECASE)

        # Pre-compute UTF-16LE byte patterns for SSID scanning in ETL files
        self._ssid_bytes_patterns = []
        for ssid in self.ssid_patterns:
            try:
                encoded = ssid.encode("utf-16-le")
                if len(encoded) >= 4:  # at least 2 chars
                    self._ssid_bytes_patterns.append(encoded)
            except UnicodeEncodeError:
                pass

    # ── Convenience matchers ────────────────────────────────────────────────

    def is_vpn_domain(self, domain: str) -> bool:
        return bool(self._vpn_regex and self._vpn_regex.search(domain))

    def is_pac_domain(self, domain: str) -> bool:
        return bool(self._pac_regex and self._pac_regex.search(domain))

    def is_ad_domain(self, domain: str) -> bool:
        return bool(self._ad_regex and self._ad_regex.search(domain))

    def is_corp_domain(self, domain: str) -> bool:
        return bool(self._corp_regex and self._corp_regex.search(domain))

    def get_gateway_placeholder(self) -> str:
        """Return the gateway domain or a generic placeholder."""
        return self.gateway_domain or "gateway.<cloud>.zscaler.net"

    def get_pac_placeholder(self) -> str:
        return self.pac_domain or "pac.<cloud>.zscaler.net"

    # ── Product-agnostic aliases ────────────────────────────────────────────
    # Downstream code that wants to stay product-neutral should prefer these
    # over the zscaler_* field names above.
    @property
    def tenant(self) -> str:
        """Alias for zscaler_cloud — the tenant / cloud instance identifier."""
        return self.zscaler_cloud

    @property
    def primary_endpoint(self) -> str:
        """Alias for gateway_domain — the primary service endpoint."""
        return self.gateway_domain

    @property
    def policy_endpoint(self) -> str:
        """Alias for pac_domain — the policy / PAC service endpoint."""
        return self.pac_domain

    def get_zpa_domain_categories(self) -> List:
        """Return ZPA domain-to-category mapping, combining enterprise config
        with sensible defaults for common SaaS providers."""
        defaults = [
            ("Corporate VPN Infrastructure", self.vpn_domains or ["sslvpn.*", "*vpn*"]),
            ("Corporate PAC/Proxy", self.pac_proxy_domains or ["*pac*", "*proxy*"]),
            ("Kerberos / Active Directory", self.ad_domains or ["_kerberos.*", "_ldap.*"]),
            ("Microsoft / Office 365", [
                "microsoft.com", "microsoftonline.com", "officeapps.live.com",
                "manage.microsoft", "office365", "live.com", "office.com",
                "microsoft.net",
            ]),
            ("Azure Infrastructure", [
                "cloudapp.azure.com", "azurewebsites.net", "azure.com",
                "core.windows.net", "applicationinsights",
            ]),
            ("AWS / CDN", ["amazonaws.com", "cloudfront.net", "s3-"]),
        ]
        # Prepend any enterprise-specific categories
        return self.zpa_domain_categories + defaults


# ──────────────────────────────────────────────────────────────────────────────
#  YAML LOADER
# ──────────────────────────────────────────────────────────────────────────────

def _load_enterprise_config(search_dirs: Optional[List[str]] = None) -> EnterpriseConfig:
    """Load enterprise_config.yaml from known locations.

    Search order:
      1. Directories passed in ``search_dirs``
      2. Same directory as the analyzer package
      3. Parent of the analyzer package (project root)
      4. Current working directory
      5. ``~/.zscaler_analyzer/``

    Returns a default (empty) EnterpriseConfig if no file is found.
    """
    candidate_dirs: List[str] = list(search_dirs or [])

    # Package dir and parent
    pkg_dir = os.path.dirname(os.path.abspath(__file__))
    candidate_dirs.append(pkg_dir)
    candidate_dirs.append(os.path.dirname(pkg_dir))
    candidate_dirs.append(os.getcwd())
    try:
        from .product_config import app_id as _app_id
        candidate_dirs.append(os.path.expanduser(f"~/.{_app_id()}"))
    except Exception:
        candidate_dirs.append(os.path.expanduser("~/.log_analyzer"))

    for d in candidate_dirs:
        path = os.path.join(d, "enterprise_config.yaml")
        if os.path.isfile(path):
            return _parse_config_file(path)
        # Also try .yml extension
        path2 = os.path.join(d, "enterprise_config.yml")
        if os.path.isfile(path2):
            return _parse_config_file(path2)

    return EnterpriseConfig()  # empty / generic mode


def _parse_config_file(path: str) -> EnterpriseConfig:
    """Parse a YAML enterprise config file into an EnterpriseConfig."""
    try:
        import yaml
    except ImportError:
        # If PyYAML not available, try a minimal parser
        return _parse_config_simple(path)

    try:
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
    except Exception:
        return EnterpriseConfig()

    return _config_from_dict(data)


def _parse_config_simple(path: str) -> EnterpriseConfig:
    """Minimal YAML-like parser for when PyYAML is not installed.
    Handles only flat key: value and key: [list] patterns."""
    data: Dict = {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            current_key = ""
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("- ") and current_key:
                    # List continuation
                    val = line[2:].strip().strip("'\"")
                    if current_key not in data:
                        data[current_key] = []
                    data[current_key].append(val)
                elif ":" in line:
                    key, _, val = line.partition(":")
                    key = key.strip()
                    val = val.strip().strip("'\"")
                    if val:
                        data[key] = val
                    else:
                        data[key] = []
                    current_key = key
    except Exception:
        return EnterpriseConfig()

    return _config_from_dict(data)


def _config_from_dict(data: Dict) -> EnterpriseConfig:
    """Map a dict (from YAML) into an EnterpriseConfig."""
    def _as_list(v) -> List[str]:
        if isinstance(v, list):
            return [str(x) for x in v]
        if isinstance(v, str):
            return [s.strip() for s in v.split(",") if s.strip()]
        return []

    cfg = EnterpriseConfig(
        zscaler_cloud=str(data.get("zscaler_cloud", "")),
        gateway_domain=str(data.get("gateway_domain", "")),
        pac_domain=str(data.get("pac_domain", "")),
        vpn_domains=_as_list(data.get("vpn_domains", [])),
        pac_proxy_domains=_as_list(data.get("pac_proxy_domains", [])),
        ad_domains=_as_list(data.get("ad_domains", [])),
        corp_domains=_as_list(data.get("corp_domains", [])),
        ssid_patterns=_as_list(data.get("ssid_patterns", [])),
        org_name=str(data.get("org_name", "")),
        m365_tenant=str(data.get("m365_tenant", "")),
        zpa_bypass_domains=_as_list(data.get("zpa_bypass_domains", [])),
    )
    # Parse domain categories if provided
    cats = data.get("zpa_domain_categories", [])
    if isinstance(cats, list):
        cfg.zpa_domain_categories = cats

    cfg._compile()
    return cfg


# ──────────────────────────────────────────────────────────────────────────────
#  AUTO-DETECT from log content
# ──────────────────────────────────────────────────────────────────────────────

def _build_cloud_instance_re() -> re.Pattern:
    """Build the cloud instance detection regex from product config."""
    try:
        from .product_config import enterprise_detection_config
        cfg = enterprise_detection_config().get("cloud_instance", {})
        subdomains = cfg.get("subdomains", ["gateway", "pac", "mobile", "login", "tunnel"])
        cloud_names = cfg.get("cloud_names", [r"zscaler(?:one|two|three|four|five|beta|gov|govus|ten)?",
                                               "zscloud", "zscalergov"])
    except Exception:
        subdomains = ["gateway", "pac", "mobile", "login", "tunnel"]
        cloud_names = [r"zscaler(?:one|two|three|four|five|beta|gov|govus|ten)?",
                       "zscloud", "zscalergov"]
    sd_part = "|".join(re.escape(s) for s in subdomains)
    cn_part = "|".join(cloud_names)
    return re.compile(
        rf'(?:{sd_part})\.({cn_part})\b',
        re.IGNORECASE,
    )


def auto_detect_cloud_instance(log_lines: List[str], max_scan: int = 50000) -> str:
    """Scan log lines to auto-detect the product cloud instance.

    Returns the cloud name (e.g. "zscalerthree") or empty string if undetectable.
    """
    cloud_re = _build_cloud_instance_re()
    for line in log_lines[:max_scan]:
        if not isinstance(line, str):
            continue
        m = cloud_re.search(line)
        if m:
            return m.group(1).lower()
    return ""


def auto_detect_vpn_domains(log_lines: List[str], max_scan: int = 50000) -> List[str]:
    """Scan log lines for VPN headend domain references.

    Looks for common VPN patterns: sslvpn.*, vpn.*, gpproxy.*, etc.
    """
    vpn_re = re.compile(
        r'\b((?:ssl)?vpn[\w-]*\.[\w.-]+\.\w{2,}|'
        r'gpproxy[\w-]*\.[\w.-]+\.\w{2,}|'
        r'globalprotect[\w-]*\.[\w.-]+\.\w{2,})',
        re.IGNORECASE,
    )
    found: Set[str] = set()
    for line in log_lines[:max_scan]:
        if not isinstance(line, str):
            continue
        for m in vpn_re.finditer(line):
            domain = m.group(1).lower()
            if not any(z in domain for z in ("zscaler", "zscloud")):
                found.add(domain)
    return sorted(found)[:20]


def auto_detect_ad_domains(log_lines: List[str], max_scan: int = 50000) -> List[str]:
    """Scan log lines for Active Directory domain references."""
    ad_re = re.compile(
        r'\b(_kerberos\._tcp\.[\w.-]+|_ldap\._tcp\.[\w.-]+|[\w.-]+\.corp\.[\w.-]+)',
        re.IGNORECASE,
    )
    found: Set[str] = set()
    for line in log_lines[:max_scan]:
        if not isinstance(line, str):
            continue
        for m in ad_re.finditer(line):
            domain = m.group(0).lower()
            found.add(domain)
    return sorted(found)[:10]


# ──────────────────────────────────────────────────────────────────────────────
#  PAC FILE AUTO-EXTRACTION
# ──────────────────────────────────────────────────────────────────────────────

def _build_pac_url_re() -> re.Pattern:
    """Build the PAC URL detection regex from product config."""
    try:
        from .product_config import enterprise_detection_config
        pattern = enterprise_detection_config().get(
            "pac_url_pattern",
            r"(?:https?://)(pac\.(?:zscaler(?:one|two|three|four|five|beta|gov|govus|ten)?|zscloud|zscalergov)\.net/[^\s\"'\\,)]+)",
        )
    except Exception:
        pattern = r"(?:https?://)(pac\.(?:zscaler(?:one|two|three|four|five|beta|gov|govus|ten)?|zscloud|zscalergov)\.net/[^\s\"'\\,)]+)"
    return re.compile(pattern, re.IGNORECASE)


def auto_detect_pac_urls(log_lines: List[str], max_scan: int = 200000) -> List[str]:
    """Scan log lines for remote PAC file URLs."""
    pac_re = _build_pac_url_re()
    found: Set[str] = set()
    for line in log_lines[:max_scan]:
        if not isinstance(line, str):
            continue
        for m in pac_re.finditer(line):
            url = m.group(1).rstrip("\\,)\"'")
            url = re.sub(r'\(proxyAction=.*', '', url)
            found.add(url)
    return sorted(found)[:20]


# PAC bodies don't grow without bound — even minified PAC files top out at
# a few thousand lines. If we've collected more than this many lines while
# in_pac mode is True, the brace-depth heuristic has latched on to log
# noise and we should DISCARD the body. Empirically observed: one
# bundle produced a 96 MB / 5-block allocation here when latch-on
# caught the rest of a 768k-line corpus. A second pass with the cap at
# 50,000 still produced a 91 MB / 1-block allocation — confirming that
# even capped runaway accumulation is too much. Keep this tight.
_MAX_PAC_BODY_LINES = 5000

# How many CONSECUTIVE timestamped log lines we need to see while in_pac
# mode is active before we conclude the PAC block has ended (independent
# of brace_depth). Multiple consecutive log lines with no PAC content in
# between is a stronger end-of-PAC signal than brace_depth alone.
_PAC_END_LOG_LINE_RUN = 3

# Content that marks a (possibly timestamp-prefixed) line as PAC JavaScript
# rather than an interleaved log injection. Used by the end-of-PAC run guard.
_PAC_JS_HINT_RE = re.compile(
    r'(?:shExpMatch|dnsDomainIs|isPlainHostName|isInNet|dnsResolve|'
    r'FindProxyForURL|return\s+\\?["\']?\s*(?:DIRECT|PROXY)|'
    r'^\s*(?:if|else|var|function)\b|[{}]\s*$)')


def auto_extract_pac_content(log_lines: List[str], max_scan: int = 500000) -> dict:
    """Extract PAC file JavaScript body and parse its bypass/proxy rules.

    Scans log lines (PAC may appear late in tunnel logs) for the
    ``function FindProxyForURL`` body and parses:
      - bypass_domains: domains returned as DIRECT
      - proxy_targets: PROXY host:port targets
      - always_proxy: domains explicitly routed to proxy
      - raw_js: the complete PAC JavaScript

    Returns dict with keys: bypass_domains, proxy_targets, always_proxy, raw_js

    ``max_scan`` defaults to 500,000 lines (was previously 0 = unlimited,
    which caused 96 MB string allocations on bundles where the PAC body
    interleaved with log injections that confused the brace-depth end
    detector). Pass ``max_scan=0`` to opt out of the cap; the inner
    ``_MAX_PAC_BODY_LINES`` guard still protects against runaway latching.
    """
    result = {
        "bypass_domains": [],
        "proxy_targets": [],
        "always_proxy": [],
        "raw_js": "",
    }

    # Phase 1: Extract the raw PAC JavaScript body
    pac_bodies: List[str] = []
    in_pac = False
    current_pac: List[str] = []
    brace_depth = 0
    consecutive_log_lines = 0
    scan_lines = log_lines if max_scan == 0 else log_lines[:max_scan]

    def _close_current_pac(emit: bool = True):
        """Reset PAC accumulation state.

        ``emit=True`` (the normal path): join current_pac into a string
        and append to pac_bodies. ``emit=False`` (the runaway-cap path):
        DROP current_pac without joining. The 91 MB / 1-block allocation
        observed in tracemalloc came from joining a list that had
        latched onto log noise — that body would never have parsed as
        PAC anyway, so building the string was pure waste.
        """
        nonlocal in_pac, current_pac, brace_depth, consecutive_log_lines
        if emit and current_pac and len(current_pac) > 2:
            pac_bodies.append("\n".join(current_pac))
        in_pac = False
        current_pac = []
        brace_depth = 0
        consecutive_log_lines = 0

    for line in scan_lines:
        if not isinstance(line, str):
            continue

        if not in_pac:
            if "function FindProxyForURL" in line:
                in_pac = True
                current_pac = [line]
                brace_depth = line.count("{") - line.count("}")
                consecutive_log_lines = 0
                continue
        else:
            # Runaway guard: brace heuristic latched on to log noise.
            # Discard the body — it's not real PAC content. Joining it
            # would produce a multi-MB string that no caller can parse.
            if len(current_pac) >= _MAX_PAC_BODY_LINES:
                _close_current_pac(emit=False)
                continue

            # Check if this line is a timestamp-prefixed log line (new log entry)
            # that is NOT part of the PAC body
            # PAC lines won't start with a timestamp pattern like "2025-11-12 17:04:"
            is_log_line = bool(re.match(r'\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:', line))

            if is_log_line:
                # Only count toward the end-of-PAC run when the line's
                # content (after the timestamp prefix) is NOT PAC
                # JavaScript. Some log formats timestamp EVERY line of the
                # PAC dump — counting those killed the body after
                # _PAC_END_LOG_LINE_RUN lines and returned an empty rule
                # set even though raw_js was (partially) captured.
                _stripped_probe = re.sub(
                    r'^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+\S*\s+\w+\s+',
                    '', line)
                if _PAC_JS_HINT_RE.search(_stripped_probe):
                    consecutive_log_lines = 0
                else:
                    consecutive_log_lines += 1
                # Strong end-of-PAC signal: N consecutive timestamped log lines
                # with no PAC content between them. This catches the case where
                # brace_depth got confused by interleaved JSON / log injections.
                if consecutive_log_lines >= _PAC_END_LOG_LINE_RUN:
                    _close_current_pac()
                    continue
            else:
                consecutive_log_lines = 0

            if is_log_line and brace_depth <= 0:
                # End of PAC block
                _close_current_pac()
                continue
            elif is_log_line:
                # Timestamped line in middle of PAC — likely a log injection
                # Still track braces but strip the timestamp portion for PAC content
                # Sometimes the PAC body is interleaved with log lines
                stripped = re.sub(r'^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+\S*\s+\w+\s+', '', line)
                current_pac.append(stripped)
                brace_depth += stripped.count("{") - stripped.count("}")
            else:
                current_pac.append(line)
                brace_depth += line.count("{") - line.count("}")

            if brace_depth <= 0 and len(current_pac) > 2:
                _close_current_pac()

    # If still accumulating when we run out of lines, save what we have
    if current_pac and len(current_pac) > 3:
        pac_bodies.append("\n".join(current_pac))

    if not pac_bodies:
        return result

    # Use the longest PAC body (most complete version)
    best_pac = max(pac_bodies, key=len)
    result["raw_js"] = best_pac

    # Phase 2: Parse domains from the PAC body
    bypass_domains: Set[str] = set()
    always_proxy: Set[str] = set()
    proxy_targets: Set[str] = set()

    # Extract shExpMatch patterns with their return context
    # Strategy: find return "DIRECT" blocks and extract their shExpMatch domains
    lines = best_pac.split("\n")
    pending_domains: List[str] = []
    for i, pline in enumerate(lines):
        stripped = pline.strip()

        # Extract shExpMatch domains
        for m in re.finditer(r'shExpMatch\s*\(\s*(?:url|host)\s*,\s*["\']([^"\']+)["\']', stripped):
            domain = m.group(1)
            pending_domains.append(domain)

        # Extract dnsDomainIs domains
        for m in re.finditer(r'dnsDomainIs\s*\(\s*host\s*,\s*["\']([^"\']+)["\']', stripped):
            domain = m.group(1)
            pending_domains.append(domain)

        # Check for return statement to classify pending domains
        ret_match = re.search(r'return\s+["\']([^"\']+)["\']', stripped)
        if ret_match:
            ret_val = ret_match.group(1).strip()
            if ret_val == "DIRECT":
                bypass_domains.update(pending_domains)
            elif "PROXY" in ret_val.upper():
                always_proxy.update(pending_domains)
                # Extract the PROXY target
                proxy_match = re.search(r'PROXY\s+([\w.:]+)', ret_val, re.IGNORECASE)
                if proxy_match:
                    target = proxy_match.group(1)
                    if target != "127.0.0.1:9000":  # Skip local proxy
                        proxy_targets.add(target)
            pending_domains = []

    # Also extract proxy targets from "existing proxy settings" blocks
    for line in scan_lines:
        if not isinstance(line, str):
            continue
        # macOS proxy settings: HTTPProxy, HTTPSProxy, SOCKSProxy, FTPProxy
        for m in re.finditer(
            r'(?:HTTP(?:S)?Proxy|FTPProxy|SOCKSProxy)\s*=\s*"?([^";}\s]+)',
            line, re.IGNORECASE
        ):
            proxy = m.group(1).strip('"')
            if proxy and proxy != "127.0.0.1" and "zscaler" not in proxy.lower():
                proxy_targets.add(proxy)

    # Filter out product infrastructure domains from bypass (they're infrastructure, not bypass)
    try:
        from .product_config import enterprise_detection_config
        infra_list = enterprise_detection_config().get("infrastructure_domains", [])
    except Exception:
        infra_list = []
    product_infra = set(infra_list)
    bypass_domains -= product_infra
    always_proxy -= product_infra

    # Clean up wildcard domains
    def normalize(d):
        d = d.strip().strip("*.")
        return d.lower() if d else None

    result["bypass_domains"] = sorted(set(filter(None, (normalize(d) for d in bypass_domains))))
    result["always_proxy"] = sorted(set(filter(None, (normalize(d) for d in always_proxy))))
    result["proxy_targets"] = sorted(proxy_targets)

    return result


# ──────────────────────────────────────────────────────────────────────────────
#  FORWARDING PROFILE EXTRACTION
# ──────────────────────────────────────────────────────────────────────────────

def auto_extract_forwarding_profiles(log_lines: List[str], max_scan: int = 0) -> List[Dict]:
    """Extract forwarding profile configurations from product tunnel logs.

    Parses lines matching the forwarding profile trigger string (from product.yaml),
    which contain the full JSON config blob.  Returns a list of profile snapshots
    in chronological order, each containing the key routing/bypass fields.

    Fields extracted per profile:
      - timestamp (str): log timestamp
      - profile_type (str): e.g. TUNNEL, TUNNEL_LOCAL_PROXY
      - proxyActionType (str): TUNNEL, ENFORCE_PROXY, NONE, etc.
      - tunnel2FallbackType (str): T1_WITH_BYPASS, NONE, etc.
      - primaryTransport (str): DTLS, TLS
      - zpnActionType (str): TUNNEL, NONE
      - pacDataPath (str): PAC URL embedded in systemProxy
      - redirectWebTraffic (bool)
      - dropIpv6Traffic (bool)
      - blockUnreachableDomainsTraffic (bool)
      - raw_json (str): full JSON blob
    """
    import json as _json

    try:
        from .product_config import enterprise_detection_config
        trigger = enterprise_detection_config().get(
            "forwarding_profile_trigger", "Updating forwarding profile to:")
    except Exception:
        trigger = "Updating forwarding profile to:"

    trigger_escaped = re.escape(trigger)
    profile_re = re.compile(
        r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+(?:\([^)]*\))?)'
        rf'.*?{trigger_escaped}\s*\((\w+)\)\s*(\{{.+)',
    )

    profiles: List[Dict] = []
    scan_lines = log_lines if max_scan == 0 else log_lines[:max_scan]

    for line in scan_lines:
        if not isinstance(line, str):
            continue
        if trigger not in line:
            continue
        m = profile_re.search(line)
        if not m:
            continue

        timestamp = m.group(1)
        profile_type = m.group(2)
        json_str = m.group(3).strip()

        # Parse the JSON config
        try:
            cfg = _json.loads(json_str)
        except _json.JSONDecodeError:
            # Try to fix truncated JSON by finding the last '}'
            last_brace = json_str.rfind('}')
            if last_brace > 0:
                try:
                    cfg = _json.loads(json_str[:last_brace + 1])
                except _json.JSONDecodeError:
                    continue
            else:
                continue

        # Extract pacDataPath from nested systemProxy JSON string
        pac_data_path = ""
        sys_proxy_str = cfg.get("systemProxy", "")
        if isinstance(sys_proxy_str, str) and sys_proxy_str:
            try:
                sp = _json.loads(sys_proxy_str)
                pac_data_path = sp.get("pacDataPath", "")
            except _json.JSONDecodeError:
                # Try regex extraction as fallback
                pm = re.search(r'"pacDataPath"\s*:\s*"([^"]*)"', sys_proxy_str)
                if pm:
                    pac_data_path = pm.group(1)

        profile = {
            "timestamp": timestamp,
            "profile_type": profile_type,
            "proxyActionType": cfg.get("proxyActionType", ""),
            "tunnel2FallbackType": cfg.get("tunnel2FallbackType", ""),
            "primaryTransport": cfg.get("primaryTransport", ""),
            "zpnActionType": cfg.get("zpnActionType", ""),
            "pacDataPath": pac_data_path,
            "redirectWebTraffic": bool(cfg.get("redirectWebTraffic", 0)),
            "dropIpv6Traffic": cfg.get("dropIpv6Traffic", False),
            "blockUnreachableDomainsTraffic": bool(cfg.get("blockUnreachableDomainsTraffic", 0)),
            "enablePacketTunnel": bool(cfg.get("enablePacketTunnel", 0)),
            "latencyBasedZenEnablement": cfg.get("latencyBasedZenEnablement", False),
            "raw_json": json_str,
        }
        profiles.append(profile)

    return profiles


# Singleton instance — initialized on first call to get_enterprise_config()
_INSTANCE: Optional["EnterpriseConfig"] = None


def get_enterprise_config(search_dirs: Optional[List[str]] = None,
                          force_reload: bool = False) -> EnterpriseConfig:
    """Return the singleton EnterpriseConfig instance."""
    global _INSTANCE
    if _INSTANCE is None or force_reload:
        _INSTANCE = _load_enterprise_config(search_dirs)
    return _INSTANCE


def set_enterprise_config(cfg: EnterpriseConfig) -> None:
    """Override the singleton (e.g. after auto-detection from logs)."""
    global _INSTANCE
    _INSTANCE = cfg
