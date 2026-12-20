"""
Configuration diff between two bundles.

Extract and compare the auto-detected enterprise configuration (cloud,
PAC URLs, AD domains, forwarding profiles), PAC content (bypass domains,
proxy targets), and system info (OS, ZCC version) across two bundles.
Surfaces config differences that the finding-set diff misses entirely —
e.g. "User A has trustedNetworks: X, User B has Y, that's why Y has the
issue."

CLI: ``--config-diff BUNDLE_A BUNDLE_B [--output PATH]``

Reuses the same bundle-extraction + collection plumbing as compare.py so
two zip bundles or two unpacked dirs behave the same way. Detection runs
are skipped — we only need the data the collector + enterprise_config
auto-detect produce.
"""

from __future__ import annotations

import datetime
import os
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .collectors import LogCollector, SystemInfo
from .compare import _resolve_log_dir, _label_for
from .enterprise_config import (
    EnterpriseConfig, get_enterprise_config, set_enterprise_config,
    auto_detect_cloud_instance, auto_detect_vpn_domains, auto_detect_ad_domains,
    auto_detect_pac_urls, auto_extract_pac_content,
    auto_extract_forwarding_profiles,
)


# ── Per-bundle snapshot ─────────────────────────────────────────────────────

@dataclass
class ConfigSnapshot:
    """Everything we want to compare across two bundles, in a flat shape
    so the renderer can iterate fields without per-field special-casing."""
    label: str
    source_path: str
    # System
    hostname: str = ""
    os_name: str = ""
    os_version: str = ""
    zscaler_version: str = ""
    # Enterprise / cloud
    zscaler_cloud: str = ""
    gateway_domain: str = ""
    pac_domain: str = ""
    org_name: str = ""
    m365_tenant: str = ""
    # Lists (sorted for stable diff)
    vpn_domains: List[str] = field(default_factory=list)
    ad_domains: List[str] = field(default_factory=list)
    corp_domains: List[str] = field(default_factory=list)
    pac_urls: List[str] = field(default_factory=list)
    pac_bypass_domains: List[str] = field(default_factory=list)
    pac_proxy_targets: List[str] = field(default_factory=list)
    pac_always_proxy: List[str] = field(default_factory=list)
    zpa_bypass_domains: List[str] = field(default_factory=list)
    # Forwarding-profile types and counts (full JSON diff would be too noisy)
    forwarding_profile_count: int = 0
    forwarding_profile_types: List[str] = field(default_factory=list)
    forwarding_proxy_actions: List[str] = field(default_factory=list)
    forwarding_tunnel_fallbacks: List[str] = field(default_factory=list)
    error: Optional[str] = None


# ── Snapshot extraction ─────────────────────────────────────────────────────

def _snapshot_bundle(bundle_path: str, work_dir: str,
                     log: Callable[[str], None],
                     *,
                     redact: bool = False) -> ConfigSnapshot:
    """Run only the collector + enterprise auto-detect (no detection scan)
    so the snapshot is much cheaper than a full analysis run."""
    label = _label_for(bundle_path)
    snap = ConfigSnapshot(label=label, source_path=bundle_path)
    collector: Optional[LogCollector] = None
    sysinfo = None
    try:
        log_dir = _resolve_log_dir(bundle_path, work_dir)
        log(f"  [{label}] collecting logs from {log_dir}")

        # SystemInfo (hostname / OS / ZCC version)
        try:
            sysinfo = SystemInfo(offline=True, analyze_dir=log_dir)
            snap.hostname = getattr(sysinfo, "hostname", "") or ""
            snap.os_name = getattr(sysinfo, "os_name", "") or ""
            snap.os_version = getattr(sysinfo, "os_version", "") or ""
            snap.zscaler_version = getattr(sysinfo, "zscaler_ver", "") or ""
        except Exception:
            pass

        collector = LogCollector(
            log_dir=log_dir, hours=24*365, verbose=False,
            skip_mtime_filter=True,
        )
        if not collector.find_log_dir():
            raise RuntimeError(f"No log directory inside {log_dir!r}")
        collector.collect_file_logs()
        all_lines = list(collector.lines) + list(collector.unified_lines)
        text_lines = [t[1] if isinstance(t, tuple) else t for t in all_lines]
        log(f"  [{label}] {len(text_lines)} log line(s); auto-detecting config")

        ent = EnterpriseConfig()
        if text_lines:
            cloud = auto_detect_cloud_instance(text_lines)
            if cloud:
                ent.zscaler_cloud = cloud
                ent._compile()
            vpn = auto_detect_vpn_domains(text_lines)
            if vpn:  ent.vpn_domains = vpn; ent._compile()
            ad = auto_detect_ad_domains(text_lines)
            if ad:   ent.ad_domains = ad;  ent._compile()
            pac_urls = auto_detect_pac_urls(text_lines)
            if pac_urls:
                ent.pac_urls = pac_urls
            pac_data = auto_extract_pac_content(text_lines)
            if pac_data["raw_js"]:
                ent.pac_bypass_domains = pac_data["bypass_domains"]
                ent.pac_proxy_targets  = pac_data["proxy_targets"]
                ent.pac_always_proxy   = pac_data["always_proxy"]
                if not ent.corp_domains and pac_data["bypass_domains"]:
                    ent.corp_domains = pac_data["bypass_domains"]
            fwd = auto_extract_forwarding_profiles(text_lines)
            if fwd:
                ent.forwarding_profiles = fwd

        if redact:
            from .redaction import Redactor
            red = Redactor()
            red.redact_run(sysinfo=sysinfo, collector=collector, enterprise_config=ent)
            if sysinfo is not None:
                snap.hostname = getattr(sysinfo, "hostname", "") or ""
            elif snap.hostname:
                snap.hostname = red.redact_text(snap.hostname)
            snap.label = red.redact_text(snap.label)

        # Copy into snapshot, sorting list fields for stable diffs.
        snap.zscaler_cloud   = ent.zscaler_cloud
        snap.gateway_domain  = ent.gateway_domain
        snap.pac_domain      = ent.pac_domain
        snap.org_name        = ent.org_name
        snap.m365_tenant     = ent.m365_tenant
        snap.vpn_domains       = sorted(ent.vpn_domains)
        snap.ad_domains        = sorted(ent.ad_domains)
        snap.corp_domains      = sorted(ent.corp_domains)
        snap.pac_urls          = sorted(ent.pac_urls)
        snap.pac_bypass_domains = sorted(ent.pac_bypass_domains)
        snap.pac_proxy_targets  = sorted(ent.pac_proxy_targets)
        snap.pac_always_proxy   = sorted(ent.pac_always_proxy)
        snap.zpa_bypass_domains = sorted(ent.zpa_bypass_domains)
        snap.forwarding_profile_count = len(ent.forwarding_profiles)
        snap.forwarding_profile_types = sorted({
            p.get("profile_type", "") for p in ent.forwarding_profiles
            if p.get("profile_type")
        })
        snap.forwarding_proxy_actions = sorted({
            p.get("proxyActionType", "") for p in ent.forwarding_profiles
            if p.get("proxyActionType")
        })
        snap.forwarding_tunnel_fallbacks = sorted({
            p.get("tunnel2FallbackType", "") for p in ent.forwarding_profiles
            if p.get("tunnel2FallbackType")
        })
    except Exception as exc:
        snap.error = str(exc)
        log(f"  [{label}] ERROR: {exc}")
    finally:
        if collector is not None:
            collector.cleanup()
    return snap


# ── Diff + render ───────────────────────────────────────────────────────────

# (label, attr_name, kind) — kind is 'scalar' or 'list'.
_FIELDS: List[Tuple[str, str, str]] = [
    ("Hostname",            "hostname",                  "scalar"),
    ("OS",                  "os_name",                   "scalar"),
    ("OS version",          "os_version",                "scalar"),
    ("Zscaler version",     "zscaler_version",           "scalar"),
    ("Cloud / tenant",      "zscaler_cloud",             "scalar"),
    ("Gateway domain",      "gateway_domain",            "scalar"),
    ("PAC domain",          "pac_domain",                "scalar"),
    ("Organization",        "org_name",                  "scalar"),
    ("M365 tenant",         "m365_tenant",               "scalar"),
    ("PAC URLs",            "pac_urls",                  "list"),
    ("PAC bypass domains",  "pac_bypass_domains",        "list"),
    ("PAC proxy targets",   "pac_proxy_targets",         "list"),
    ("PAC always-proxy",    "pac_always_proxy",          "list"),
    ("VPN domains",         "vpn_domains",               "list"),
    ("AD domains",          "ad_domains",                "list"),
    ("Corp domains",        "corp_domains",              "list"),
    ("ZPA bypass domains",  "zpa_bypass_domains",        "list"),
    ("Forwarding profiles", "forwarding_profile_count",  "scalar"),
    ("  • Profile types",   "forwarding_profile_types",  "list"),
    ("  • Proxy actions",   "forwarding_proxy_actions",  "list"),
    ("  • Tunnel fallbacks","forwarding_tunnel_fallbacks","list"),
]


def _esc(s) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def _diff_lists(a: List[str], b: List[str]) -> Tuple[List[str], List[str], List[str]]:
    """Return (only_in_a, common, only_in_b)."""
    sa, sb = set(a), set(b)
    return sorted(sa - sb), sorted(sa & sb), sorted(sb - sa)


def _scalar_cell(value: Any, differs: bool) -> str:
    color = "#fbbf24" if differs else "#cbd5e1"
    if not value:
        value = "—"
        color = "#475569"
    return (f'<td style="padding:6px 10px;border-bottom:1px solid #1e293b;'
            f'color:{color};font-family:ui-monospace,monospace;font-size:12px;">'
            f'{_esc(value)}</td>')


def _list_cell(items: List[str], unique: List[str]) -> str:
    """Render a sorted list, marking entries that are unique to this side
    (i.e. not present in the other bundle) with a leading orange chip."""
    if not items:
        return ('<td style="padding:6px 10px;border-bottom:1px solid #1e293b;'
                'color:#475569;font-style:italic;font-size:12px;">(none)</td>')
    rows = []
    unique_set = set(unique)
    for x in items[:30]:
        if x in unique_set:
            rows.append(f'<div style="color:#fbbf24;font-family:ui-monospace,monospace;font-size:11px;">'
                        f'<span style="background:#7c2d12;color:#fed7aa;padding:1px 5px;border-radius:3px;font-size:9px;margin-right:4px;">UNIQ</span>{_esc(x)}</div>')
        else:
            rows.append(f'<div style="color:#94a3b8;font-family:ui-monospace,monospace;font-size:11px;">{_esc(x)}</div>')
    if len(items) > 30:
        rows.append(f'<div style="color:#475569;font-size:11px;">… +{len(items)-30} more</div>')
    return (f'<td style="padding:6px 10px;border-bottom:1px solid #1e293b;'
            f'vertical-align:top;">{"".join(rows)}</td>')


def render_config_diff_html(a: ConfigSnapshot, b: ConfigSnapshot,
                            title: str = "Configuration Diff") -> str:
    """Side-by-side HTML table comparing two snapshots."""
    diff_count = 0
    rows_html: List[str] = []
    for label, attr, kind in _FIELDS:
        va = getattr(a, attr, "")
        vb = getattr(b, attr, "")
        if kind == "scalar":
            differs = (va != vb) and (va or vb)
            if differs: diff_count += 1
            rows_html.append(
                '<tr>'
                f'<td style="padding:6px 12px;border-bottom:1px solid #1e293b;color:#e2e8f0;font-weight:600;font-size:12px;white-space:nowrap;">'
                f'{_esc(label)}</td>'
                + _scalar_cell(va, differs)
                + _scalar_cell(vb, differs)
                + '</tr>'
            )
        else:
            uniq_a, common, uniq_b = _diff_lists(va or [], vb or [])
            differs = bool(uniq_a or uniq_b)
            if differs: diff_count += 1
            rows_html.append(
                '<tr>'
                f'<td style="padding:6px 12px;border-bottom:1px solid #1e293b;color:#e2e8f0;font-weight:600;font-size:12px;vertical-align:top;white-space:nowrap;">'
                f'{_esc(label)}</td>'
                + _list_cell(va or [], uniq_a)
                + _list_cell(vb or [], uniq_b)
                + '</tr>'
            )

    # Verdict
    if diff_count == 0:
        verdict = ("CONFIGURATIONS IDENTICAL", "#22c55e",
                   "Every tracked configuration field matches across both bundles.")
    elif diff_count <= 3:
        verdict = ("MINOR DIFFERENCES", "#3b82f6",
                   f"{diff_count} field(s) differ. Spot-check the highlighted rows.")
    else:
        verdict = (f"{diff_count} CONFIG DIFFERENCES", "#f97316",
                   "Fields highlighted in yellow (scalars) or marked UNIQ (lists) "
                   "differ between the bundles. Domain/PAC mismatches are the most "
                   "common root cause for 'why does it work for User A but not B'.")

    generated = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{_esc(title)}</title>
<style>
  body {{ background:#0f172a; color:#e2e8f0; font-family:system-ui,sans-serif; margin:0; padding:24px; }}
  h1 {{ margin:0 0 4px 0; font-size:22px; }}
  .meta {{ color:#64748b; font-size:12px; margin-bottom:12px; }}
  .verdict {{ background:{verdict[1]}; color:#0f172a; padding:14px 18px; border-radius:8px; margin:0 0 18px; }}
  .verdict h2 {{ margin:0; font-size:18px; color:#0f172a; }}
  .verdict p  {{ margin:4px 0 0; font-size:13px; color:#0f172a; }}
  table {{ width:100%; border-collapse:collapse; }}
  th {{ text-align:left; padding:8px 12px; border-bottom:2px solid #334155; color:#94a3b8;
        font-size:11px; text-transform:uppercase; letter-spacing:0.05em; background:#1e293b; }}
  table tr:hover td {{ background:#1e293b; }}
</style></head><body>
<h1>{_esc(title)}</h1>
<div class="meta">Generated {generated}</div>
<div class="verdict"><h2>{_esc(verdict[0])}</h2><p>{_esc(verdict[2])}</p></div>

<table>
  <thead><tr>
    <th>Field</th>
    <th>{_esc(a.label)}{' <span style="color:#ef4444">(ERROR)</span>' if a.error else ''}</th>
    <th>{_esc(b.label)}{' <span style="color:#ef4444">(ERROR)</span>' if b.error else ''}</th>
  </tr></thead>
  <tbody>{"".join(rows_html)}</tbody>
</table>
</body></html>
"""


def write_config_diff_report(
    bundle_a: str, bundle_b: str, output_path: str,
    log: Optional[Callable[[str], None]] = None,
    title: str = "Configuration Diff",
    *,
    redact: bool = False,
) -> Tuple[ConfigSnapshot, ConfigSnapshot]:
    log = log or (lambda m: None)
    work_root = tempfile.mkdtemp(prefix="zsa_config_diff_")
    try:
        log(f"[1/2] snapshotting {bundle_a}")
        a = _snapshot_bundle(bundle_a, work_root, log, redact=redact)
        log(f"[2/2] snapshotting {bundle_b}")
        b = _snapshot_bundle(bundle_b, work_root, log, redact=redact)
        html = render_config_diff_html(a, b, title=title)
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(html)
        log(f"✓ Config-diff report written: {output_path}")
        return a, b
    finally:
        shutil.rmtree(work_root, ignore_errors=True)
