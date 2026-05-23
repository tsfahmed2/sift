"""
Normalized SIEM output: ArcSight CEF (Common Event Format) records.

CEF schema:
  CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|Extension

We map ZSA findings to one CEF record per finding. Severity translates to
CEF's 0–10 scale; key extensions carry the structured detail.
"""

from __future__ import annotations

import datetime
from typing import Iterable, List

from .findings import Finding


_VENDOR = "Zscaler"
_PRODUCT = "ZSA-Analyzer"
_VERSION = "1"

# CEF severity is 0-10. Map ours.
_SEV_TO_CEF = {
    "CRITICAL": 10,
    "HIGH": 8,
    "MEDIUM": 5,
    "LOW": 3,
    "INFO": 1,
}


def _cef_escape_header(s: str) -> str:
    """CEF header fields (Vendor, Product, etc.) escape backslash and pipe."""
    return str(s).replace("\\", "\\\\").replace("|", "\\|")


def _cef_escape_ext(s: str) -> str:
    """Extension values escape backslash, equals, and newlines."""
    return (
        str(s)
        .replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\r", " ")
        .replace("\n", "\\n")
    )


def finding_to_cef(f: Finding, device_label: str = "") -> str:
    cef_sev = _SEV_TO_CEF.get(f.severity, 5)
    name = _cef_escape_header(f.name)[:512]
    sig_id = _cef_escape_header(f.id)
    header = (
        f"CEF:0|{_cef_escape_header(_VENDOR)}|{_cef_escape_header(_PRODUCT)}"
        f"|{_cef_escape_header(_VERSION)}|{sig_id}|{name}|{cef_sev}|"
    )

    ext_pairs: List[str] = []

    def _add(k: str, v) -> None:
        if v is None or v == "":
            return
        ext_pairs.append(f"{k}={_cef_escape_ext(v)}")

    _add("cat", f.category)
    _add("cs1Label", "ZSAFindingId")
    _add("cs1", f.id)
    _add("cs2Label", "Severity")
    _add("cs2", f.severity)
    _add("cs3Label", "Staleness")
    _add("cs3", f.timeline.staleness_status)
    _add("cnt", f.hit_count)
    if f.timeline.first_seen:
        _add("start", int(f.timeline.first_seen.timestamp() * 1000))
    if f.timeline.last_seen:
        _add("end", int(f.timeline.last_seen.timestamp() * 1000))
    if device_label:
        _add("dvchost", device_label)
    if f.description:
        _add("msg", str(f.description)[:1024])

    return header + " ".join(ext_pairs)


def write_cef_log(
    findings: Iterable[Finding],
    output_path: str,
    device_label: str = "",
) -> int:
    """Write one CEF record per finding to a UTF-8 log file. Returns count."""
    n = 0
    syslog_prefix = datetime.datetime.now().strftime("%b %d %H:%M:%S")
    host = device_label or "zsa-analyzer"
    with open(output_path, "w", encoding="utf-8") as fh:
        for f in findings:
            line = f"{syslog_prefix} {host} {finding_to_cef(f, device_label=device_label)}"
            fh.write(line + "\n")
            n += 1
    return n
