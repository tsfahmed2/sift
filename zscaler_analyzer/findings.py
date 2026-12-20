"""
Finding data class for the Log Analyzer.

The Finding class represents a detected issue with matched evidence lines,
hit counts, severity, domain extraction, and serialization.
Includes extractor registry integration and summary methods.
"""

import os
import re
import datetime
from typing import Dict, List, Optional, Set, Tuple

from .constants import BROAD_CATEGORY_MAP
from .product_config import dns_domain_exclude as _cfg_dns_domain_exclude, broad_category_map as _cfg_broad_category_map
from .timeline import IssueTimeline, _extract_timestamp
from .utils import _extract_literal_hint, _escape

# Legacy extractor_registry removed. The DSL engine now produces
# per-finding enrichment via `_dsl_enrich_data` (set by the DSL pass
# in analysis.py). The per-detection `_<id>_config` aliases below are
# kept as None so reporters that reference them still work — when
# their corresponding DSL enrich block produces data, the renderer
# reads `_dsl_enrich_data` directly.
EXTRACTOR_REGISTRY = None  # placeholder: legacy compatibility shim

# Display labels for the verification panel's OS tabs
_PLAT_LABELS = {"windows": "Windows (PowerShell)",
                "macos":   "macOS (Terminal)",
                "linux":   "Linux (bash)"}


class Finding:
    # Regex patterns to extract domain names from specific issue log lines
    _ZPA_DOMAIN_RE = re.compile(r'"name"\s*:\s*"([^"]+)"')
    _ZPA_TYPE_RE = re.compile(r'"type"\s*:\s*"([^"]+)"')
    _ZPA_BROKER_RE = re.compile(r'brokerIp:\s*\[([^\]]+)\]')

    # Domain-to-category mapping for ZPA-004 grouped display
    _ZPA_DOMAIN_CATEGORIES = [
        ("Corporate VPN Infrastructure", [
            "sslvpn", "vpn.", "gpproxy.",
            "globalprotect.", "anyconnect.",
        ]),
        ("Corporate PAC/Proxy", ["pac.", "proxy.", "wpad."]),
        ("Kerberos / Active Directory", ["_kerberos.", "_ldap.", "_gc."]),
        ("Monitoring / DLP", ["observeit.net", "proofpoint.", "dlp."]),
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
        ("Google Cloud", ["googleapis.com", "gstatic.com", "google.com"]),
    ]
    _DNS_DOMAIN_PATTERNS = [
        # ── Zscaler-specific log formats ──
        # ZSATunnel: "DNS resolution failed for host: smres.zdxcloud.net"
        re.compile(r'DNS resolution failed for host:\s*(\S+)', re.IGNORECASE),
        # ZSATunnel: "getaddrinfo for hostname smres.zdxcloud.net failed"
        re.compile(r'getaddrinfo\s+(?:for\s+)?(?:hostname\s+)?(\S+)', re.IGNORECASE),
        # ZSATunnel: "resolve smres.zdxcloud.net failed"
        re.compile(r'resolve\s+(\S+)\s+(?:failed|timeout|error)', re.IGNORECASE),
        # ZDX UPM: "endpoint URL smres.zdxcloud.net"
        re.compile(r'endpoint\s+URL\s+(\S+)', re.IGNORECASE),
        # ZDX UPM: "DNS Time: 54321ms" with domain on the same line
        re.compile(r'DNS\s+Time.*?(\b[a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9]*){2,})', re.IGNORECASE),
        # JSON in ZSA request bodies: "url":"https://smres.zdxcloud.net" or "host":"domain.com"
        re.compile(r'"url"\s*:\s*"https?://([^/"]+)', re.IGNORECASE),
        re.compile(r'"host"\s*:\s*"([^"]+)"', re.IGNORECASE),
        # ZSATunnel: "lookup <domain> failed"
        re.compile(r'lookup\s+(\S+)\s+(?:failed|timeout|error)', re.IGNORECASE),
        # ZSATunnel: "dns query for <domain> timeout" (domain between dns keyword and failure)
        re.compile(r'dns\s+(?:query|lookup|resolution)\s+(?:for\s+)?(\S+)', re.IGNORECASE),
        # ZSATunnel: "name resolution for <domain>"
        re.compile(r'name\s+resolution\s+(?:for\s+)?(\S+)', re.IGNORECASE),

        # ── Generic formats ──
        re.compile(r'failed\s+to\s+resolve\s+(?:host\s+)?["\']?(\S+?)["\']?[\s,]', re.IGNORECASE),
        re.compile(r'unable\s+to\s+resolve\s+["\']?(\S+?)["\']?[\s,]', re.IGNORECASE),
        # Windows DNS event log: "DNS:.*Name=<domain>"
        re.compile(r'DNS:.*Name=(\S+)', re.IGNORECASE),
        # NXDOMAIN with domain
        re.compile(r'nxdomain.*?(\b[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z0-9][-a-zA-Z0-9.]+)', re.IGNORECASE),
        # SERVFAIL with domain
        re.compile(r'servfail.*?(\b[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z0-9][-a-zA-Z0-9.]+)', re.IGNORECASE),

        # ── Broad fallbacks — dns keyword + any FQDN (3+ labels) on the same line ──
        re.compile(r'dns.*(?:timeout|fail|error).*?(\b[a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9]*){2,})', re.IGNORECASE),
        re.compile(r'(\b[a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9]*){2,}).*dns.*(?:timeout|fail)', re.IGNORECASE),
    ]
    # Domains to exclude from extraction (loaded from product.yaml)
    _DNS_DOMAIN_EXCLUDE = _cfg_dns_domain_exclude()

    def __init__(self, issue_def: Dict, matched_lines: List[Tuple[str, str]],
                 source_lines: Optional[Dict[str, List[str]]] = None) -> None:
        self.issue_def = issue_def
        self.matched_lines = matched_lines
        self.hit_count = len(matched_lines)
        self.min_count = issue_def.get("min_count", 1)
        self.timeline = IssueTimeline(matched_lines)
        self._source_lines = source_lines or {}
        # Build timeline-ordered log sections.
        # VPN and IPv6-chain findings get wider context to capture the full
        # Check if this detection requests wider context (from YAML 'wide_context: true')
        _wide_context = issue_def.get("wide_context", False)
        # Build timeline-ordered log sections.
        if _wide_context:
            self._event_sections = self._build_event_sections(lines_per_section=25)
        else:
            self._event_sections = self._build_event_sections()
        # Build context sequences around representative events.
        if _wide_context:
            self._context_sequences = self._build_context_sequences(
                before=25, after=30, max_sequences=8,
            )
        else:
            self._context_sequences = self._build_context_sequences()
        # Extract domain details if detection requests it (YAML 'extract_domains: true')
        self._domain_counts: Optional[Dict[str, int]] = None
        if issue_def.get("extract_domains", False):
            self._domain_counts = self._extract_domains()
        # Initialize custom extractions from registry (ensures extractors module is loaded).
        # For genuinely product-agnostic use, downstream code should prefer
        # `self.custom_extraction` (dict) directly. The named `_vpn004_config`,
        # `_win005_config`, etc. aliases below exist because reporters.py reads
        # them by name — a clean refactor would replace those with a generic
        # `finding.custom_extraction` lookup and a switch on `self.id`. Left as
        # legacy for now to avoid a high-blast-radius rename across reporters.
        # Legacy custom-extraction registry retired — DSL engine now
        # provides per-finding enrichment via _dsl_enrich_data set in
        # analysis.py. Per-detection aliases below kept as None for
        # backward-compatible attribute access from reporters.
        self._custom_extraction: Optional[Dict] = None
        # Backward-compatible property aliases pointing to custom extraction
        self._vpn004_config: Optional[Dict] = None
        self._win005_config: Optional[Dict] = None
        self._zia003_config: Optional[Dict] = None
        self._pac001_config: Optional[Dict] = None
        self._storm001_config: Optional[Dict] = None
        self._mdm001_config: Optional[Dict] = None
        self._net004_config: Optional[Dict] = None
        self._ncsi001_config: Optional[Dict] = None
        self._csc009_config: Optional[Dict] = None
        # Map custom extraction to appropriate property based on issue ID
        if self._custom_extraction is not None:
            if self.id == "VPN-004":
                self._vpn004_config = self._custom_extraction
            elif self.id == "WIN-005":
                self._win005_config = self._custom_extraction
            elif self.id == "ZIA-003":
                self._zia003_config = self._custom_extraction
            elif self.id == "PAC-001":
                self._pac001_config = self._custom_extraction
            elif self.id == "STORM-001":
                self._storm001_config = self._custom_extraction
            elif self.id == "MDM-001":
                self._mdm001_config = self._custom_extraction
            elif self.id == "NET-011":
                self._net004_config = self._custom_extraction
            elif self.id == "NCSI-001":
                self._ncsi001_config = self._custom_extraction
            elif self.id == "CSC-009":
                self._csc009_config = self._custom_extraction
        # Generic evidence summary for ALL findings
        self._evidence = self._build_evidence_summary()

    @property
    def domain_counts(self) -> Optional[Dict[str, int]]:
        return self._domain_counts

    @property
    def custom_extraction(self) -> Optional[Dict]:
        """Per-finding custom data produced by the EXTRACTOR_REGISTRY.

        Product-agnostic consumers should use this property instead of the
        legacy `_vpn004_config` / `_win005_config` / etc. attribute names.
        Returns None when no extractor is registered for this finding's ID.
        """
        return self._custom_extraction

    @property
    def id(self) -> str:        return self.issue_def["id"]
    @property
    def name(self) -> str:      return self.issue_def["name"]
    @property
    def severity(self) -> str:  return self.issue_def["severity"]
    @property
    def confidence(self) -> str:
        """Engine's self-assessment of how distinctive the matched patterns
        are — independent of severity. ``high`` (default) means the patterns
        are unambiguous and a hit is almost certainly a real instance of the
        issue. ``medium`` / ``low`` flag detections whose patterns are
        broader and may need user review. Used by the report renderer to
        de-emphasize low-confidence findings without dropping them."""
        return str(self.issue_def.get("confidence", "high")).lower()
    @property
    def category(self) -> str:  return self.issue_def["category"]
    @property
    def broad_category(self) -> str:
        from .product_config import broad_category_map as _cfg_broad_category_map
        return _cfg_broad_category_map().get(
            self.category, BROAD_CATEGORY_MAP.get(self.category, "Other")
        )
    @property
    def description(self) -> str: return self.issue_def["description"]
    @property
    def fixes(self) -> List[str]: return self.issue_def["fixes"]

    @property
    def verification(self) -> Dict:
        """Per-OS verification commands for this finding.

        Shape (optional in the YAML):
          verification:
            windows: [{label, shell, command, interpret, run_as?}, ...]
            macos:   [{...}, ...]
            linux:   [{...}, ...]

        If the detection's YAML has no ``verification`` key, returns an empty
        dict. Downstream renderers should pick the OS-specific list and gate
        on ``len() > 0`` before drawing a panel.
        """
        raw = self.issue_def.get("verification") or {}
        return raw if isinstance(raw, dict) else {}

    def verification_html(self, os_key: str = "") -> str:
        """Render the verification panel for this finding.

        Args:
            os_key: One of "windows", "macos", "linux", or "" for auto (picks
                    whichever platform has commands, preferring the detected
                    platform). If empty and the detection has multiple
                    platforms, all are shown under an OS tab bar.
        """
        spec = self.verification
        if not spec:
            return ""

        platforms = [p for p in ("windows", "macos", "linux")
                     if isinstance(spec.get(p), list) and spec[p]]
        if not platforms:
            return ""

        # If caller specified an OS and we have commands for it, show only that;
        # otherwise show all available platforms as a tab group.
        if os_key and os_key.lower() in platforms:
            platforms = [os_key.lower()]

        # Emit a data-attributes block the renderer can consume; the shared
        # copy-button JS lives in the main report scaffold. Each command
        # block gets a unique ID so the copy JS can reach it.
        import hashlib
        fid = self.id
        blocks = []
        for plat in platforms:
            cmds = spec[plat]
            if not isinstance(cmds, list):
                continue
            cmd_rows = []
            for i, c in enumerate(cmds):
                if not isinstance(c, dict):
                    continue
                label   = c.get("label") or "Verification step"
                shell   = c.get("shell") or "shell"
                command = c.get("command") or ""
                interpret = c.get("interpret") or ""
                run_as  = (c.get("run_as") or "").lower()
                # Deterministic ID so copy buttons work after DOM rebuilds
                key = hashlib.md5(
                    f"{fid}|{plat}|{i}|{label}".encode("utf-8")
                ).hexdigest()[:12]
                admin_note = (
                    ' <span class="verify-admin">(run as administrator)</span>'
                    if run_as == "admin" else ""
                )
                cmd_rows.append(
                    f'<div class="verify-step">'
                    f'<div class="verify-step-head">'
                    f'<span class="verify-step-num">{i + 1}.</span>'
                    f'<span class="verify-step-label">{_escape(label)}</span>'
                    f'<span class="verify-step-shell">{_escape(shell)}</span>'
                    f'{admin_note}'
                    f'</div>'
                    f'<pre class="verify-cmd" id="verify-{key}"><code>'
                    f'{_escape(command)}</code></pre>'
                    f'<div class="verify-step-foot">'
                    f'<button class="verify-copy-btn" type="button" '
                    f'onclick="_siftCopy(\'verify-{key}\',this)">Copy</button>'
                    + (f'<div class="verify-interpret">{_escape(interpret)}</div>'
                       if interpret else "")
                    + f'</div></div>'
                )
            blocks.append(
                f'<div class="verify-plat-block" data-os="{plat}">'
                f'<h5 class="verify-plat-head">'
                f'{_PLAT_LABELS.get(plat, plat.title())}</h5>'
                f'{"".join(cmd_rows)}</div>'
            )

        return (
            f'<details class="verify-panel">'
            f'<summary>🔎 Verify / test — {len(platforms)} platform'
            f'{"s" if len(platforms) != 1 else ""}</summary>'
            f'<p class="verify-lead">'
            f'Copy-paste these commands to confirm the finding on the live '
            f'system (or to check whether your fix is holding). '
            f'Read-only unless noted.'
            f'</p>'
            f'{"".join(blocks)}'
            f'</details>'
        )

    def verification_text(self, os_key: str = "") -> str:
        """Plain-text version of the verification commands (for text reports)."""
        spec = self.verification
        if not spec:
            return ""
        platforms = [p for p in ("windows", "macos", "linux")
                     if isinstance(spec.get(p), list) and spec[p]]
        if os_key and os_key.lower() in platforms:
            platforms = [os_key.lower()]
        if not platforms:
            return ""
        out = ["  Verify / test:"]
        for plat in platforms:
            out.append(f"    [{_PLAT_LABELS.get(plat, plat)}]")
            for i, c in enumerate(spec[plat]):
                if not isinstance(c, dict):
                    continue
                label = c.get("label") or "Step"
                shell = c.get("shell") or ""
                cmd   = c.get("command") or ""
                interp = c.get("interpret") or ""
                out.append(f"      {i+1}. {label} ({shell})")
                for ln in cmd.strip().splitlines():
                    out.append(f"         $ {ln}")
                if interp:
                    out.append(f"         → {interp}")
        return "\n".join(out)

    # ══════════════════════════════════════════════════════════════════════
    #  EVIDENCE — cross-source snippets, state snapshots, related findings
    # ══════════════════════════════════════════════════════════════════════

    @property
    def evidence(self) -> Dict:
        """Per-finding supporting-evidence block (optional YAML key).

        Shape:
          evidence:
            related_log_patterns:
              - source: <regex>           # file-path regex
                pattern: <regex>          # line-content regex
                window_seconds: <int>     # ± this many sec around each hit
                max_lines: <int>          # cap
                caption: <str>
            collected_state:
              - source: <regex>           # filename regex (DART command output)
                extract: <regex>          # what to extract (may use (?s) flag)
                caption: <str>
                max_matches: <int>        # default 1
            related_findings: [<id>, ...]

        Empty dict if the detection has no ``evidence:`` block.
        """
        raw = self.issue_def.get("evidence") or {}
        return raw if isinstance(raw, dict) else {}

    def _evidence_related_snippets(self) -> List[Dict]:
        """For each related_log_pattern, pull time-windowed lines from matching
        source files in this finding's source-line index.

        Returns a list of dicts: {caption, source_file, entries: [(ts_str, line)]}
        Only includes snippets where at least one line was found.
        """
        spec = self.evidence.get("related_log_patterns") or []
        if not spec or not self._source_lines:
            return []

        # Gather all THIS finding's timestamps — we find snippets within a
        # window around any of them.
        my_timestamps: List[datetime.datetime] = []
        for _, line in self.matched_lines:
            ts = _extract_timestamp(line)
            if ts:
                my_timestamps.append(ts)
        if not my_timestamps:
            return []
        my_timestamps_sorted = sorted(my_timestamps)

        out: List[Dict] = []
        for cfg in spec:
            if not isinstance(cfg, dict):
                continue
            src_re  = cfg.get("source", "")
            pat     = cfg.get("pattern", "")
            window  = int(cfg.get("window_seconds", 60))
            max_lines = int(cfg.get("max_lines", 10))
            caption = cfg.get("caption", "")
            if not src_re or not pat:
                continue
            try:
                src_pat  = re.compile(src_re, re.IGNORECASE)
                line_pat = re.compile(pat)
            except re.error:
                continue

            # Find matching source files in our index (including *_log.zip / *.log.gz)
            from .utils import normalize_archive_source_name
            matching_sources = [
                s for s in self._source_lines.keys()
                if src_pat.search(s) or src_pat.search(normalize_archive_source_name(s))
            ]
            if not matching_sources:
                continue

            # Scan each matching source; collect lines that (a) match the
            # pattern and (b) fall within window_seconds of one of this
            # finding's own timestamps. Dedup by line content.
            collected: List[Tuple[datetime.datetime, str, str]] = []
            seen_lines = set()
            for src in matching_sources:
                for raw in self._source_lines.get(src, []):
                    if not line_pat.search(raw):
                        continue
                    ts = _extract_timestamp(raw)
                    if ts is None:
                        continue
                    # Is this line's timestamp within window of any finding ts?
                    if not any(abs((ts - m).total_seconds()) <= window
                               for m in my_timestamps_sorted):
                        continue
                    # Dedup
                    key = raw.strip()
                    if key in seen_lines:
                        continue
                    seen_lines.add(key)
                    collected.append((ts, src, raw))
                    if len(collected) >= max_lines:
                        break
                if len(collected) >= max_lines:
                    break
            if not collected:
                continue
            collected.sort(key=lambda t: t[0])
            entries = [(t.strftime("%Y-%m-%d %H:%M:%S"), src, ln.rstrip())
                       for t, src, ln in collected]
            out.append({"caption": caption,
                        "source_regex": src_re,
                        "entries": entries})
        return out

    def _evidence_state_snippets(self) -> List[Dict]:
        """For each collected_state entry, grep a DART command-output file."""
        spec = self.evidence.get("collected_state") or []
        if not spec or not self._source_lines:
            return []
        out: List[Dict] = []
        for cfg in spec:
            if not isinstance(cfg, dict):
                continue
            src_re    = cfg.get("source", "")
            extract   = cfg.get("extract", "")
            caption   = cfg.get("caption", "")
            max_matches = int(cfg.get("max_matches", 10))
            if not src_re or not extract:
                continue
            try:
                src_pat     = re.compile(src_re, re.IGNORECASE)
                extract_pat = re.compile(extract, re.MULTILINE)
            except re.error:
                continue
            # Find matching source files (including *_log.zip / *.log.gz)
            from .utils import normalize_archive_source_name
            for src in self._source_lines.keys():
                if not (src_pat.search(src) or src_pat.search(normalize_archive_source_name(src))):
                    continue
                # Reconstruct the file body (source_lines stores it line-by-line)
                body = "\n".join(self._source_lines[src])
                matches = extract_pat.findall(body)[:max_matches]
                if not matches:
                    continue
                # findall may return tuples when there are groups; flatten
                rendered = []
                for m in matches:
                    if isinstance(m, tuple):
                        rendered.append(" | ".join(str(x) for x in m if x))
                    else:
                        rendered.append(str(m).rstrip())
                out.append({"caption": caption,
                            "source_file": src,
                            "matches": rendered})
                break   # only first matching file per pattern
        return out

    def evidence_window(self, window_seconds: int = 120,
                        max_lines: int = 400) -> Dict:
        """Return every log line from ALL indexed sources within a time window
        around this finding's match timestamps. Used by the Tier-3 interactive
        evidence browser.

        Schema:
          {
            "id": "CSC-009",
            "severity": "CRITICAL",
            "name": "...",
            "window_start": "2026-04-24T09:53:14",
            "window_end":   "2026-04-24T09:57:36",
            "window_expand_sec": 120,
            "sources": ["AnyConnectVPN.txt", "ZSATunnel_....log"],
            "lines": [
              {"ts": "...", "src": "...", "line": "...", "matched": bool},
              ...
            ],
            "truncated": bool,       # max_lines hit?
            "total_considered": int, # raw count before truncation
          }
        """
        result = {
            "id": self.id,
            "severity": self.severity,
            "name": self.name,
            "window_start": None,
            "window_end": None,
            "window_expand_sec": window_seconds,
            "sources": [],
            "lines": [],
            "truncated": False,
            "total_considered": 0,
        }

        # Collect this finding's own timestamps. Try three strategies in order:
        #   1. Timestamp embedded directly in the matched line (standard case)
        #   2. DART format — Date:/Time: headers precede the matched line
        #      (the AnyConnectVPN.txt / CiscoSecureClient.txt format)
        #   3. Timeline's first_seen/last_seen as a last resort
        my_ts: List[datetime.datetime] = []
        for _, line in self.matched_lines:
            t = _extract_timestamp(line)
            if t:
                my_ts.append(t)

        if not my_ts and self._source_lines:
            # Strategy 2 — DART-aware walk: for each source file, track the
            # most recent Date:/Time: headers seen and attribute them to every
            # following matched line until the next header.
            _dart_date = re.compile(r"Date\s+:\s+(\d{2}/\d{2}/\d{4})")
            _dart_time = re.compile(r"Time\s+:\s+(\d{2}:\d{2}:\d{2})")
            matched_lines_set = {line for _, line in self.matched_lines}
            for src, lines in self._source_lines.items():
                cur_date = ""
                cur_time = ""
                for ln in lines:
                    dm = _dart_date.search(ln)
                    if dm:
                        cur_date = dm.group(1); continue
                    tm = _dart_time.search(ln)
                    if tm:
                        cur_time = tm.group(1); continue
                    if ln in matched_lines_set and cur_date and cur_time:
                        try:
                            my_ts.append(datetime.datetime.strptime(
                                f"{cur_date} {cur_time}", "%m/%d/%Y %H:%M:%S"))
                        except ValueError:
                            pass

        if not my_ts:
            # Strategy 3 — use timeline's first_seen/last_seen
            tl_first = getattr(getattr(self, "timeline", None), "first_seen", None)
            tl_last  = getattr(getattr(self, "timeline", None), "last_seen", None)
            if tl_first and tl_last:
                my_ts = [tl_first, tl_last]

        if not my_ts:
            # Strategy 4 — timestamp-less finding (static-file analysis like PAC
            # variables, WLAN config, cert store). Emit the matched_lines
            # themselves as the "evidence" so the side-pane still gives users
            # the source context. All lines marked matched=True, all share a
            # synthetic timestamp so the renderer is happy.
            if self.matched_lines:
                synth_ts = datetime.datetime(1970, 1, 1)
                result["window_start"] = "static"
                result["window_end"]   = "static"
                result["window_expand_sec"] = 0
                by_src: Dict[str, List[str]] = {}
                for src, line in self.matched_lines[:max_lines]:
                    by_src.setdefault(src, []).append(line)
                for src, lines in by_src.items():
                    short_src = src.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
                    for ln in lines:
                        result["lines"].append({
                            "ts": synth_ts.isoformat(),
                            "src": short_src,
                            "full_src": src,
                            "line": ln[:800],
                            "matched": True,
                        })
                result["total_considered"] = len(result["lines"])
                result["truncated"] = len(self.matched_lines) > max_lines
                result["sources"] = sorted({
                    s.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
                    for s, _ in self.matched_lines
                })
                result["static"] = True  # flag for the renderer
            return result
        my_ts.sort()

        # ── Cluster-based windowing ──
        # If the finding's match timestamps span multiple bursts (e.g. matches
        # at 09:53, 10:07, 14:22), building ONE window from first→last creates
        # a multi-hour (sometimes multi-day) window that dominates the UI with
        # unrelated context. Instead: split timestamps into clusters (gap > 5
        # min breaks a cluster), build a tight ±60s window around each cluster,
        # and take the UNION.
        _CLUSTER_GAP_SEC = 300  # 5 min
        _CLUSTER_PAD_SEC = min(window_seconds, 60)
        clusters: List[Tuple[datetime.datetime, datetime.datetime]] = []
        cur_lo = my_ts[0]
        cur_hi = my_ts[0]
        for t in my_ts[1:]:
            if (t - cur_hi).total_seconds() > _CLUSTER_GAP_SEC:
                clusters.append((cur_lo, cur_hi))
                cur_lo = t
            cur_hi = t
        clusters.append((cur_lo, cur_hi))

        # Per-cluster [start-pad, end+pad] ranges
        cluster_windows = [
            (lo - datetime.timedelta(seconds=_CLUSTER_PAD_SEC),
             hi + datetime.timedelta(seconds=_CLUSTER_PAD_SEC))
            for lo, hi in clusters
        ]
        # Outer bounds for reporting
        win_start = min(w[0] for w in cluster_windows)
        win_end   = max(w[1] for w in cluster_windows)
        result["window_start"] = my_ts[0].isoformat()
        result["window_end"]   = my_ts[-1].isoformat()
        result["cluster_count"] = len(clusters)

        if not self._source_lines:
            return result

        # Pre-build a quick set of this finding's matched (src, line) tuples
        # so we can flag them in the window output
        matched_set = set()
        matched_sources_set = set()
        for src, line in self.matched_lines:
            matched_set.add((src, line))
            matched_sources_set.add(src)

        # ── Source scoping ──
        # Only walk source files that are relevant to THIS specific finding:
        #   1. Files where this finding's patterns actually matched
        #   2. Files explicitly listed in the detection YAML's evidence block
        # Without this, a bundle-wide source_lines_index would surface every
        # log file the tool scanned — drowning the side-pane in irrelevant
        # source-filter pills.
        relevant_sources: Set[str] = set(matched_sources_set)
        evidence_spec = getattr(self, "evidence", None) or {}
        extra_patterns = evidence_spec.get("log_sources") or []
        if extra_patterns:
            import re as _re
            for src in self._source_lines:
                short = src.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
                for pat in extra_patterns:
                    try:
                        if _re.search(pat, short) or _re.search(pat, src):
                            relevant_sources.add(src)
                            break
                    except _re.error:
                        continue

        # Helper: is a timestamp inside any cluster window?
        def _in_any_cluster(t: datetime.datetime) -> bool:
            for lo, hi in cluster_windows:
                if lo <= t <= hi:
                    return True
            return False

        # Walk relevant source files, gather in-window lines. For DART-format
        # files, track the most-recent Date:/Time: headers so individual
        # Description / Source / field lines get attributed to their enclosing
        # record's timestamp.
        _dart_date_re = re.compile(r"Date\s+:\s+(\d{2}/\d{2}/\d{4})")
        _dart_time_re = re.compile(r"Time\s+:\s+(\d{2}:\d{2}:\d{2})")
        all_collected: List[Tuple[datetime.datetime, str, str, bool]] = []
        for src in relevant_sources:
            lines = self._source_lines.get(src) or []
            cur_date = ""
            cur_time = ""
            for ln in lines:
                # Track DART headers
                dm = _dart_date_re.search(ln)
                if dm:
                    cur_date = dm.group(1)
                    continue
                tm = _dart_time_re.search(ln)
                if tm:
                    cur_time = tm.group(1)
                    continue
                # Determine this line's effective timestamp
                t = _extract_timestamp(ln)
                if t is None and cur_date and cur_time:
                    try:
                        t = datetime.datetime.strptime(
                            f"{cur_date} {cur_time}", "%m/%d/%Y %H:%M:%S")
                    except ValueError:
                        t = None
                if t is None:
                    continue
                if not _in_any_cluster(t):
                    continue
                # Skip uninteresting DART field-only lines (Type:, Source:, blank)
                stripped = ln.strip()
                if not stripped:
                    continue
                if stripped.startswith(("Type", "Source", "*****")):
                    continue
                is_matched = (src, ln) in matched_set
                all_collected.append((t, src, ln, is_matched))

        result["total_considered"] = len(all_collected)
        if not all_collected:
            return result

        # Chronological, then smart-truncate: preserve ALL matched lines
        # (those are the evidentiary core), then fill remaining budget with
        # context lines sampled head/mid/tail for temporal coverage.
        all_collected.sort(key=lambda x: x[0])
        if len(all_collected) > max_lines:
            matched_rows  = [r for r in all_collected if r[3]]
            context_rows  = [r for r in all_collected if not r[3]]

            # How much budget is left for context after keeping all matched?
            budget = max(0, max_lines - len(matched_rows))
            if budget == 0:
                # Edge case: more matched lines than budget. Sample matched.
                step = max(1, len(matched_rows) // max_lines)
                selected = matched_rows[::step][:max_lines]
            else:
                # Head / middle / tail sampling of context to cover the window
                n = budget
                head = context_rows[:n // 2]
                tail = context_rows[-(n // 4):] if n >= 4 else []
                mid_start = n // 2
                mid_end   = len(context_rows) - (n // 4) if n >= 4 else len(context_rows)
                step = max(1, (mid_end - mid_start) // max(1, n // 4))
                mid = context_rows[mid_start:mid_end:step][:n - len(head) - len(tail)]
                selected = matched_rows + head + mid + tail
                selected.sort(key=lambda x: x[0])
            all_collected = selected
            result["truncated"] = True

        # Emit line records + source set
        sources_seen = set()
        for t, src, ln, is_matched in all_collected:
            sources_seen.add(src)
            short_src = src.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
            result["lines"].append({
                "ts": t.isoformat(),
                "src": short_src,
                "full_src": src,
                "line": ln[:800],
                "matched": bool(is_matched),
            })
        result["sources"] = sorted(
            {s.rsplit("/", 1)[-1].rsplit("\\", 1)[-1] for s in sources_seen}
        )
        return result

    def evidence_html(self, all_findings: Optional[List["Finding"]] = None) -> str:
        """Render the combined evidence block for this finding.

        Shows three optional subsections:
          - Related findings (pills with severity + id)
          - Supporting log evidence (time-windowed snippets from other files)
          - System state (grepped excerpts from DART command-output files)

        Returns "" if the detection has no evidence block or nothing was found.
        """
        if not self.evidence:
            return ""

        sections: List[str] = []

        # 1. Related findings pills
        related_ids = self.evidence.get("related_findings") or []
        if related_ids and all_findings:
            by_id = {f.id: f for f in all_findings}
            pills = []
            for rid in related_ids:
                rf = by_id.get(rid)
                if not rf:
                    # Still show a static pill even if not matched in this run
                    pills.append(
                        f'<span class="related-pill related-pill-dim" '
                        f'title="Detection not triggered in this run">'
                        f'{_escape(rid)}</span>'
                    )
                    continue
                sev_class = f"related-pill-sev-{rf.severity.lower()}"
                pills.append(
                    f'<a class="related-pill {sev_class}" '
                    f'href="#finding-{_escape(rf.id)}" '
                    f'title="{_escape(rf.name)}">'
                    f'<span class="related-pill-sev">{_escape(rf.severity)}</span>'
                    f'<span class="related-pill-id">{_escape(rf.id)}</span>'
                    f'<span class="related-pill-hits">{rf.hit_count:,} hits</span>'
                    f'</a>'
                )
            if pills:
                sections.append(
                    f'<div class="evidence-sub">'
                    f'<h5>🔗 Related findings</h5>'
                    f'<div class="related-pills">{"".join(pills)}</div>'
                    f'</div>'
                )

        # 2. Supporting log evidence
        related_snippets = self._evidence_related_snippets()
        for snip in related_snippets:
            rows = []
            for ts, src, line in snip["entries"]:
                short_src = src.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
                rows.append(
                    f'<tr>'
                    f'<td class="ev-ts"><code>{_escape(ts)}</code></td>'
                    f'<td class="ev-src">{_escape(short_src)}</td>'
                    f'<td class="ev-line"><code>{_escape(line[:300])}'
                    f'{"…" if len(line) > 300 else ""}</code></td>'
                    f'</tr>'
                )
            sections.append(
                f'<div class="evidence-sub">'
                f'<h5>🔍 Supporting log evidence</h5>'
                + (f'<div class="ev-caption">{_escape(snip["caption"])}</div>'
                   if snip["caption"] else "")
                + f'<table class="ev-log-table">'
                f'<thead><tr><th>Time</th><th>Source</th><th>Line</th></tr></thead>'
                f'<tbody>{"".join(rows)}</tbody></table>'
                f'</div>'
            )

        # 3. System state snapshots
        state_snippets = self._evidence_state_snippets()
        for snip in state_snippets:
            short_src = snip["source_file"].rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
            pre_body = "\n".join(snip["matches"])
            sections.append(
                f'<div class="evidence-sub">'
                f'<h5>🗺️ System state</h5>'
                + (f'<div class="ev-caption">{_escape(snip["caption"])}</div>'
                   if snip["caption"] else "")
                + f'<div class="ev-state-src"><code>{_escape(short_src)}</code></div>'
                f'<pre class="ev-state">{_escape(pre_body[:1200])}</pre>'
                f'</div>'
            )

        if not sections:
            return ""

        return (
            f'<details class="evidence-panel" open>'
            f'<summary>🧩 Connected evidence — '
            f'{sum(1 for s in sections if s)} block(s)</summary>'
            f'{"".join(sections)}'
            f'</details>'
        )

    def _build_event_sections(self, lines_per_section: int = 15) -> Dict[str, List[Tuple[str, str, Optional[datetime.datetime]]]]:
        """Select representative log lines from beginning, middle, end, and burst peaks.

        Returns a dict with sections:
          "initial"  — first events when the issue started
          "middle"   — events from the middle of the timeline
          "peak"     — events from the highest-activity burst period
          "final"    — most recent events (end of timeline)

        Each entry is (source, line, timestamp_or_None).
        """
        def _prioritize_storm_lines(
            entries: List[Tuple[str, str, Optional[datetime.datetime]]]
        ) -> List[Tuple[str, str, Optional[datetime.datetime]]]:
            # For STORM-001, ensure surfaced snippets visibly include the failing 0.0.0.0 target.
            if self.id != "STORM-001" or not entries:
                return entries
            ip_hits = [e for e in entries if "0.0.0.0" in e[1]]
            other = [e for e in entries if "0.0.0.0" not in e[1]]
            return ip_hits + other

        def _enforce_storm_visibility(
            sections_in: Dict[str, List[Tuple[str, str, Optional[datetime.datetime]]]]
        ) -> Dict[str, List[Tuple[str, str, Optional[datetime.datetime]]]]:
            if self.id != "STORM-001":
                return sections_in

            visible = any(
                "0.0.0.0" in line
                for key in ("initial", "middle", "peak", "final", "no_timestamp")
                for _src, line, _ts in sections_in.get(key, [])
            )
            if visible:
                return sections_in

            storm_candidates = [(s, l, _extract_timestamp(l)) for s, l in self.matched_lines if "0.0.0.0" in l]
            if storm_candidates:
                # Force one concrete storm line into initial events so it always appears.
                forced = storm_candidates[0]
                existing = sections_in.get("initial", [])
                deduped = [e for e in existing if not (e[0] == forced[0] and e[1] == forced[1])]
                sections_in["initial"] = [forced] + deduped[:max(0, lines_per_section - 1)]
                return sections_in

            # Detection matched but no literal 0.0.0.0 appears in sampled lines.
            sections_in.setdefault("no_timestamp", [])
            sections_in["no_timestamp"] = [(
                "analyzer",
                "[NOTE] STORM-001 matched, but no literal 0.0.0.0 address appears in sampled lines. "
                "Check full trace output (--trace-lines) for expanded context.",
                None,
            )] + sections_in["no_timestamp"][:9]
            return sections_in

        sections: Dict[str, List[Tuple[str, str, Optional[datetime.datetime]]]] = {
            "initial": [],
            "middle": [],
            "peak": [],
            "final": [],
        }

        if not self.matched_lines:
            return sections

        # Pair each matched line with its extracted timestamp for sorting
        timed: List[Tuple[str, str, Optional[datetime.datetime]]] = []
        for src, line in self.matched_lines:
            ts = _extract_timestamp(line)
            timed.append((src, line, ts))

        # Separate lines with timestamps from those without
        with_ts = [(s, l, t) for s, l, t in timed if t is not None]
        without_ts = [(s, l, t) for s, l, t in timed if t is None]

        if not with_ts:
            # No timestamps — just split evenly by position
            n = len(timed)
            sections["initial"] = _prioritize_storm_lines(timed[:lines_per_section])
            if n > lines_per_section * 2:
                mid = n // 2
                half = lines_per_section // 2
                sections["middle"] = _prioritize_storm_lines(timed[mid - half : mid + half + 1])
            sections["final"] = _prioritize_storm_lines(timed[-lines_per_section:]) if n > lines_per_section else []
            return sections

        # Sort by timestamp
        with_ts.sort(key=lambda x: x[2])
        n = len(with_ts)

        # Initial events
        sections["initial"] = _prioritize_storm_lines(with_ts[:lines_per_section])

        # Final events
        if n > lines_per_section:
            sections["final"] = _prioritize_storm_lines(with_ts[-lines_per_section:])

        # Middle events
        if n > lines_per_section * 3:
            mid = n // 2
            half = lines_per_section // 2
            sections["middle"] = _prioritize_storm_lines(with_ts[mid - half : mid + half + 1])

        # Peak burst events — events from the top burst period
        if self.timeline.burst_periods:
            top_burst = self.timeline.burst_periods[0]
            try:
                burst_start = datetime.datetime.strptime(top_burst["start"], "%Y-%m-%d %H:%M:%S")
                burst_end = datetime.datetime.strptime(top_burst["end"], "%Y-%m-%d %H:%M:%S")
                burst_lines = [
                    (s, l, t) for s, l, t in with_ts
                    if t is not None and burst_start <= t <= burst_end
                ]
                # Take up to lines_per_section from the burst, evenly spaced if large
                if len(burst_lines) > lines_per_section:
                    step = max(1, len(burst_lines) // lines_per_section)
                    sections["peak"] = _prioritize_storm_lines(burst_lines[::step][:lines_per_section])
                else:
                    sections["peak"] = _prioritize_storm_lines(burst_lines)
            except (ValueError, KeyError):
                pass

        # Append a selection of non-timestamped lines if any (might contain useful context)
        if without_ts and len(without_ts) <= 10:
            sections.setdefault("no_timestamp", [])
            sections["no_timestamp"] = _prioritize_storm_lines(without_ts)
        elif without_ts:
            sections.setdefault("no_timestamp", [])
            sections["no_timestamp"] = _prioritize_storm_lines(without_ts[:5] + without_ts[-5:])
        sections = _enforce_storm_visibility(sections)
        return sections

    def _build_context_sequences(
        self, before: int = 10, after: int = 15, max_sequences: int = 5,
    ) -> List[Dict]:
        """Build context windows around representative matched lines.

        For each selected representative event, extracts `before` lines before
        and `after` lines after from the same source file to show the full
        evidence sequence.

        Returns a list of dicts:
          {"source": str, "match_line": str, "context": [(line, is_match), ...],
           "match_idx_in_context": int, "source_line_num": int}
        """
        if not self._source_lines or not self.matched_lines:
            return []

        # Pick representative lines from event sections (first, peak, last)
        representatives: List[Tuple[str, str]] = []
        seen_lines: Set[str] = set()
        for key in ("initial", "peak", "final", "middle"):
            for src, line, _ts in self._event_sections.get(key, []):
                line_key = f"{src}||{line}"
                if line_key not in seen_lines:
                    seen_lines.add(line_key)
                    representatives.append((src, line))
                    if len(representatives) >= max_sequences:
                        break
            if len(representatives) >= max_sequences:
                break

        # If event sections didn't yield enough, use first matched lines
        if not representatives:
            for src, line in self.matched_lines[:max_sequences]:
                line_key = f"{src}||{line}"
                if line_key not in seen_lines:
                    seen_lines.add(line_key)
                    representatives.append((src, line))

        sequences: List[Dict] = []
        seen_ranges: Set[str] = set()  # dedup overlapping context ranges

        for src, match_line in representatives:
            file_lines = self._source_lines.get(src)
            if not file_lines:
                continue

            # Find the matched line's position in the source file
            match_idx = None
            for i, fl in enumerate(file_lines):
                if fl == match_line:
                    match_idx = i
                    break

            if match_idx is None:
                # Try substring match for truncated lines (guard against empty/tiny lines)
                for i, fl in enumerate(file_lines):
                    if fl and len(fl) >= 16 and match_line and (match_line in fl or fl in match_line):
                        match_idx = i
                        break

            if match_idx is None:
                continue

            # Dedup overlapping ranges from same file
            range_key = f"{src}:{max(0, match_idx - before)}-{min(len(file_lines), match_idx + after)}"
            if range_key in seen_ranges:
                continue
            seen_ranges.add(range_key)

            # Extract context window
            start = max(0, match_idx - before)
            end = min(len(file_lines), match_idx + after + 1)
            context_lines: List[Tuple[str, bool]] = []
            match_idx_in_context = match_idx - start
            for i in range(start, end):
                is_match = (i == match_idx)
                context_lines.append((file_lines[i], is_match))

            sequences.append({
                "source": src,
                "match_line": match_line,
                "context": context_lines,
                "match_idx_in_context": match_idx_in_context,
                "source_line_num": match_idx + 1,  # 1-based
            })

        return sequences

    def context_sequences_text(self) -> str:
        """Render context sequences as plain text."""
        if not self._context_sequences:
            return ""
        parts: List[str] = []
        parts.append(f"  ── Evidence Sequences ({len(self._context_sequences)} context blocks) ──")
        for i, seq in enumerate(self._context_sequences):
            src_short = os.path.basename(seq["source"]) if seq["source"] else ""
            parts.append(f"\n  [{i+1}] {src_short} (around line {seq['source_line_num']}):")
            for line, is_match in seq["context"]:
                marker = " >>>" if is_match else "    "
                parts.append(f"{marker} {line[:250]}")
        return "\n".join(parts)

    def context_sequences_html(self) -> str:
        """Render context sequences as collapsible HTML blocks."""
        if not self._context_sequences:
            return ""
        parts: List[str] = []
        parts.append('<div class="ctx-section">')
        parts.append(
            f'<h4 class="ctx-heading">Evidence Sequences '
            f'<span class="ctx-count">({len(self._context_sequences)} context blocks)</span></h4>'
        )
        for i, seq in enumerate(self._context_sequences):
            src_short = os.path.basename(seq["source"]) if seq["source"] else ""
            ctx_len = len(seq["context"])
            parts.append(
                f'<details class="ctx-block">'
                f'<summary><strong>Sequence {i+1}</strong> — '
                f'<code>{_escape(src_short)}</code> line {seq["source_line_num"]} '
                f'({ctx_len} lines)</summary>'
                f'<pre class="ctx-pre">'
            )
            for line, is_match in seq["context"]:
                cls = ' class="ctx-match"' if is_match else ''
                marker = "▶ " if is_match else "  "
                parts.append(
                    f'<span{cls}>{_escape(marker + line[:400])}</span>'
                )
            parts.append('</pre></details>')
        parts.append('</div>')
        return "\n".join(parts)


    def _extract_domains(self) -> Dict[str, int]:
        """Extract and count unique domain names from matched log lines.

        For ZPA-004: parses JSON "name" field from zpn_app_client_check responses,
        also extracts record type (A/AAAA/SRV) and broker IP.
        For DNS-001 / ZDX-001: uses multiple regex patterns to find domain names in failure lines.
        """
        counts: Dict[str, int] = {}
        # ZPA-004 extra tracking
        self._domain_types: Dict[str, Dict[str, int]] = {}  # domain -> {type: count}
        self._broker_ips: set = set()

        for _src, line in self.matched_lines:
            domain = None

            if self.id == "ZPA-004":
                m = self._ZPA_DOMAIN_RE.search(line)
                if m:
                    domain = m.group(1).strip().lower().rstrip(".")
                    # Extract record type
                    mt = self._ZPA_TYPE_RE.search(line)
                    if mt and domain:
                        rtype = mt.group(1).upper()
                        if domain not in self._domain_types:
                            self._domain_types[domain] = {}
                        self._domain_types[domain][rtype] = self._domain_types[domain].get(rtype, 0) + 1
                # Extract broker IP from nearby lines
                mb = self._ZPA_BROKER_RE.search(line)
                if mb:
                    self._broker_ips.add(mb.group(1))

            elif self.id in ("DNS-001", "ZDX-001", "DNS-003"):
                for pat in self._DNS_DOMAIN_PATTERNS:
                    m = pat.search(line)
                    if m:
                        candidate = m.group(1).strip().lower().rstrip(".")
                        # Validate: must have at least one dot and no weird chars
                        if "." not in candidate:
                            continue
                        if any(c in candidate for c in " ,:;{}[]()\"'"):
                            continue
                        # Exclude known non-domain matches (bundle IDs, arpa zones)
                        if any(candidate.startswith(excl) or candidate.endswith(excl) for excl in self._DNS_DOMAIN_EXCLUDE):
                            continue
                        # Must look like a real domain: at least 2 labels, TLD >= 2 chars
                        parts = candidate.split(".")
                        if len(parts) < 2 or len(parts[-1]) < 2:
                            continue
                        domain = candidate
                        break

            if domain:
                counts[domain] = counts.get(domain, 0) + 1

        return counts

    _VPN004_ROUTE_RE = re.compile(r'No route exist for 2000::/3')
    _VPN004_DUAL_RE = re.compile(r'current network stack:Dual_stack')
    _VPN004_IFACE_RE = re.compile(r'iface ip:([^;]+).*def iface ipv6:([^;]+).*primary service:([^;]+).*interface:(\S+)')
    _VPN004_DROP_PROFILE_RE = re.compile(r'dropIpv6Traffic.:(\d)')
    _VPN004_PROFILE_NAME_RE = re.compile(r'(Trusted-VPN|OFF-Trusted|Trusted) Profile Actions')

    def _extract_vpn004_config(self) -> Dict:
        """Extract IPv6 profile config and route failure stats for VPN-004."""
        data: Dict = {
            "route_failures": 0,
            "dual_stack_detections": 0,
            "profiles": {},          # profile_name → dropIpv6Traffic value
            "anyconnect_iface": {},   # ip, ipv6, service, interface
            "cycle_count": 0,        # deleteZIARoutes cycles
            "v6_translate_failures": 0,
        }
        for _src, line in self.matched_lines:
            if self._VPN004_ROUTE_RE.search(line):
                data["route_failures"] += 1
            if self._VPN004_DUAL_RE.search(line):
                data["dual_stack_detections"] += 1
            if "deleteZIARoutes Called" in line:
                data["cycle_count"] += 1
            if "Not generating V6 translated address" in line:
                data["v6_translate_failures"] += 1
            # Extract AnyConnect interface details
            m = self._VPN004_IFACE_RE.search(line)
            if m and not data["anyconnect_iface"]:
                data["anyconnect_iface"] = {
                    "ip": m.group(1).strip(), "ipv6": m.group(2).strip(),
                    "service": m.group(3).strip(), "interface": m.group(4).strip(),
                }
            # Extract profile configs
            pm = self._VPN004_PROFILE_NAME_RE.search(line)
            if pm:
                profile_name = pm.group(1)
                dm = self._VPN004_DROP_PROFILE_RE.search(line)
                if dm:
                    data["profiles"][profile_name] = int(dm.group(1))
            elif "dropIpv6Traffic" in line and "=" in line:
                # plist-style: dropIpv6Traffic = 0;
                dm = re.search(r'dropIpv6Traffic\s*=\s*(\d)', line)
                if dm:
                    val = int(dm.group(1))
                    if val == 0 and "Trusted-VPN" not in data["profiles"]:
                        data["profiles"]["Trusted-VPN (inferred)"] = val
                    elif val == 1 and "OFF-Trusted" not in data["profiles"]:
                        data["profiles"]["OFF-Trusted (inferred)"] = val
        return data

    def vpn004_summary_text(self) -> str:
        """Render VPN-004 config summary as plain text."""
        if not self._vpn004_config:
            return ""
        d = self._vpn004_config
        parts = []
        parts.append(f"  IPv6 Route Conflict Analysis:")
        parts.append(f"    2000::/3 route failures:       {d['route_failures']:,}")
        parts.append(f"    Dual_stack detections:         {d['dual_stack_detections']:,}")
        parts.append(f"    deleteZIARoutes cycles:        {d['cycle_count']:,}")
        parts.append(f"    V6 translation failures:       {d['v6_translate_failures']:,}")
        if d["anyconnect_iface"]:
            ac = d["anyconnect_iface"]
            parts.append(f"    AnyConnect interface:          {ac['interface']} ({ac['service']})")
            parts.append(f"    AnyConnect IPv4:               {ac['ip']}")
            parts.append(f"    AnyConnect IPv6:               {ac['ipv6']}  ← link-local only (no global)")
        if d["profiles"]:
            parts.append(f"  Forwarding Profile IPv6 Settings:")
            for name, val in sorted(d["profiles"].items()):
                marker = "✗ PROBLEM" if val == 0 else "✓ correct"
                parts.append(f"    {name:30s}  dropIpv6Traffic = {val}  {marker}")
        return "\n".join(parts)

    def vpn004_summary_html(self) -> str:
        """Render VPN-004 config summary as HTML."""
        if not self._vpn004_config:
            return ""
        d = self._vpn004_config
        ac = d.get("anyconnect_iface", {})

        rows = f"""
        <tr><td>2000::/3 route failures</td><td><strong>{d['route_failures']:,}</strong></td>
            <td>Global unicast IPv6 route cannot be installed — no upstream path</td></tr>
        <tr><td>Dual_stack detections</td><td>{d['dual_stack_detections']:,}</td>
            <td>macOS reports dual-stack because AnyConnect utun has fe80:: link-local</td></tr>
        <tr><td>deleteZIARoutes cycles</td><td>{d['cycle_count']:,}</td>
            <td>Route cleanup cycles (~every 46 sec while AnyConnect is active)</td></tr>
        <tr><td>V6 translation failures</td><td>{d['v6_translate_failures']:,}</td>
            <td>Apps requesting IPv6 addresses that can't be served</td></tr>
        """

        ac_html = ""
        if ac:
            ac_html = f"""
            <tr><td colspan="3" style="padding-top:12px;font-weight:bold;">AnyConnect Interface</td></tr>
            <tr><td>Interface</td><td colspan="2"><code>{_escape(ac.get('interface',''))}</code> ({_escape(ac.get('service',''))})</td></tr>
            <tr><td>IPv4</td><td colspan="2"><code>{_escape(ac.get('ip',''))}</code></td></tr>
            <tr><td>IPv6</td><td colspan="2"><code>{_escape(ac.get('ipv6',''))}</code>
                <span style="color:#e74c3c;font-weight:bold;"> ← link-local only (no global routes)</span></td></tr>
            """

        profile_html = ""
        if d["profiles"]:
            profile_html = '<tr><td colspan="3" style="padding-top:12px;font-weight:bold;">Forwarding Profile IPv6 Settings</td></tr>'
            for name, val in sorted(d["profiles"].items()):
                if val == 0:
                    badge = '<span style="background:#e74c3c;color:#fff;padding:2px 8px;border-radius:3px;font-size:0.85em;">dropIpv6Traffic = 0 — PROBLEM</span>'
                else:
                    badge = '<span style="background:#2ecc71;color:#fff;padding:2px 8px;border-radius:3px;font-size:0.85em;">dropIpv6Traffic = 1 — correct</span>'
                profile_html += f'<tr><td>{_escape(name)}</td><td colspan="2">{badge}</td></tr>'

        return f"""
        <div class="domain-section">
          <details open>
            <summary>IPv6 Dual-Stack Route Conflict — Evidence Chain</summary>
            <table class="domain-table" style="margin-top:8px;">
              <thead><tr><th>Metric</th><th>Value</th><th>Meaning</th></tr></thead>
              <tbody>{rows}{ac_html}{profile_html}</tbody>
            </table>
          </details>
        </div>
        """

    # ── WIN-005 adapter cycling extraction ──
    _WIN005_IFINDEX_RE = re.compile(r'IfIndex:\s*(\d+)')
    _WIN005_CONNECTED_RE = re.compile(
        r'IfIndex:\s*(\d+)\s+Connected:\s*(\d).*?Metric:\s*(\d+).*?\[Changed\s*:\s*(\w+)\]'
    )
    _WIN005_TYPE_RE = re.compile(r'IfIndex:\s*(\d+),\s*Type:\s*(\d+),\s*Status:\s*(\d)')
    _WIN005_ADAPTER_RE = re.compile(r'Checking VPN for:\s*(.+?)(?:\r|\n|$)')
    _WIN005_STATE_RE = re.compile(r'From:\s*(\S+)\s+To:\s*(\S+)')
    _WIN005_ALIAS_RE = re.compile(r'ConvertInterfaceLuidToAlias.*(?:Error|Failed).*?(0x[0-9A-Fa-f]+)')
    _WIN005_DEFAULT_IP_RE = re.compile(r'Default Interface IP:\s*(\S+)')
    _WIN005_DEFAULT_IDX_RE = re.compile(
        r'InferfaceIndex\s+(\d+)\s*:\s*Name:\s*(\S+),\s*Alias:\s*([^,]*),\s*GUID:\s*\{([^}]+)\}'
    )

    def _extract_win005_config(self) -> Dict:
        """Extract adapter cycling details for WIN-005."""
        data: Dict = {
            "alias_errors": 0,
            "alias_error_codes": {},     # error_code → count
            "adapter_down_transitions": 0,
            "state_transitions": [],     # list of {from, to, count}
            "adapters_seen": [],         # list of adapter names from "Checking VPN for:"
            "ifindex_inactive": {},      # ifindex → {count, type, status}
            "ifindex_connect_events": [],  # list of {ifindex, connected, metric, changed, ts}
            "default_ips": set(),
            "default_interfaces": [],    # list of {ifindex, name, alias, guid}
            "rapid_cycles": 0,          # connect→disconnect within 1 sec same IfIndex
        }
        transition_counts: Dict[str, int] = {}
        adapter_set: set = set()
        prev_connect: Dict[int, str] = {}  # ifindex → timestamp of last Connected:1

        ts_re = re.compile(r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)')

        for _src, line in self.matched_lines:
            # Alias errors
            am = self._WIN005_ALIAS_RE.search(line)
            if am:
                data["alias_errors"] += 1
                code = am.group(1)
                data["alias_error_codes"][code] = data["alias_error_codes"].get(code, 0) + 1

            # State transitions
            if "ADAPTER_DOWN" in line:
                sm = self._WIN005_STATE_RE.search(line)
                if sm:
                    key = f"{sm.group(1)} → {sm.group(2)}"
                    transition_counts[key] = transition_counts.get(key, 0) + 1
                    if "ADAPTER_DOWN" in sm.group(2):
                        data["adapter_down_transitions"] += 1

            # Adapter names
            adm = self._WIN005_ADAPTER_RE.search(line)
            if adm:
                name = adm.group(1).strip()
                if name and name not in adapter_set:
                    adapter_set.add(name)
                    data["adapters_seen"].append(name)

            # Inactive interfaces
            if "oper status is not active" in line or "Ignoring interface" in line:
                im = self._WIN005_IFINDEX_RE.search(line)
                if im:
                    idx = int(im.group(1))
                    entry = data["ifindex_inactive"].get(idx, {"count": 0, "type": "?", "status": "?"})
                    entry["count"] += 1
                    tm = self._WIN005_TYPE_RE.search(line)
                    if tm:
                        entry["type"] = tm.group(2)
                        entry["status"] = tm.group(3)
                    data["ifindex_inactive"][idx] = entry

            # Connect/disconnect events (rapid cycling detection)
            cm = self._WIN005_CONNECTED_RE.search(line)
            if cm and cm.group(4) == "True":
                idx = int(cm.group(1))
                connected = cm.group(2) == "1"
                ts_m = ts_re.search(line)
                ts_str = ts_m.group(1) if ts_m else ""
                if len(data["ifindex_connect_events"]) < 50:
                    data["ifindex_connect_events"].append({
                        "ifindex": idx, "connected": connected,
                        "metric": cm.group(3), "ts": ts_str,
                    })
                # Rapid cycle detection
                if connected:
                    prev_connect[idx] = ts_str
                else:
                    if idx in prev_connect and ts_str and prev_connect[idx]:
                        try:
                            t1 = datetime.datetime.strptime(prev_connect[idx][:23], "%Y-%m-%d %H:%M:%S.%f")
                            t2 = datetime.datetime.strptime(ts_str[:23], "%Y-%m-%d %H:%M:%S.%f")
                            delta = (t2 - t1).total_seconds()
                            if 0 < delta < 1.0:
                                data["rapid_cycles"] += 1
                        except (ValueError, TypeError):
                            pass

            # Default IP
            ipm = self._WIN005_DEFAULT_IP_RE.search(line)
            if ipm:
                data["default_ips"].add(ipm.group(1))

            # Default interface details
            dim = self._WIN005_DEFAULT_IDX_RE.search(line)
            if dim and len(data["default_interfaces"]) < 5:
                data["default_interfaces"].append({
                    "ifindex": dim.group(1), "name": dim.group(2),
                    "alias": dim.group(3).strip(), "guid": dim.group(4),
                })

        # Build sorted transition list
        data["state_transitions"] = sorted(
            [{"transition": k, "count": v} for k, v in transition_counts.items()],
            key=lambda x: -x["count"]
        )
        data["default_ips"] = sorted(data["default_ips"])

        return data

    def win005_summary_text(self) -> str:
        if not self._win005_config:
            return ""
        d = self._win005_config
        parts = []
        parts.append("  Adapter Cycling Analysis:")
        parts.append(f"    ConvertInterfaceLuidToAlias errors:  {d['alias_errors']:,}")
        parts.append(f"    ADAPTER_DOWN transitions:            {d['adapter_down_transitions']:,}")
        parts.append(f"    Rapid cycles (<1s connect→drop):     {d['rapid_cycles']:,}")
        if d["alias_error_codes"]:
            codes = ", ".join(f"{c}: {n}x" for c, n in sorted(d["alias_error_codes"].items(), key=lambda x: -x[1]))
            parts.append(f"    Error codes:                         {codes}")
        if d["default_ips"]:
            parts.append(f"    Default IPs seen:                    {', '.join(d['default_ips'])}")

        if d["adapters_seen"]:
            parts.append(f"  Adapters Detected ({len(d['adapters_seen'])}):")
            for name in d["adapters_seen"]:
                parts.append(f"    • {name}")

        if d["ifindex_inactive"]:
            parts.append(f"  Interfaces Cycling (oper status inactive):")
            for idx, info in sorted(d["ifindex_inactive"].items(), key=lambda x: -x[1]["count"]):
                itype = {"6": "Ethernet", "71": "Wi-Fi", "53": "VPN/Tunnel"}.get(str(info["type"]), f"Type {info['type']}")
                parts.append(f"    IfIndex {idx:3d}  ({itype:12s})  → {info['count']:,} inactive events")

        if d["state_transitions"]:
            parts.append(f"  ZIA State Transitions:")
            for t in d["state_transitions"][:8]:
                parts.append(f"    {t['count']:>5,}x  {t['transition']}")

        if d["ifindex_connect_events"]:
            parts.append(f"  Adapter Connect/Disconnect Events (first {len(d['ifindex_connect_events'])}):")
            for ev in d["ifindex_connect_events"][:12]:
                state = "CONNECTED" if ev["connected"] else "DISCONNECTED"
                parts.append(f"    [{ev['ts'][:19]}]  IfIndex {ev['ifindex']:3d}  {state:13s}  metric={ev['metric']}")

        if d["default_interfaces"]:
            parts.append(f"  Default Interface(s):")
            for di in d["default_interfaces"]:
                parts.append(f"    IfIndex {di['ifindex']}  name={di['name']}  alias={di['alias'] or '(empty)'}  GUID={{{di['guid']}}}")

        return "\n".join(parts)

    def win005_summary_html(self) -> str:
        if not self._win005_config:
            return ""
        d = self._win005_config

        # Metrics table
        rapid_color = "#e74c3c" if d["rapid_cycles"] > 0 else "#2ecc71"
        metrics = f"""
        <tr><td>ConvertInterfaceLuidToAlias errors</td><td><strong>{d['alias_errors']:,}</strong></td>
            <td>Adapter vanishes before Windows can resolve its name</td></tr>
        <tr><td>ADAPTER_DOWN transitions</td><td><strong>{d['adapter_down_transitions']:,}</strong></td>
            <td>ZSA detected adapter going offline</td></tr>
        <tr><td>Rapid cycles (&lt;1s connect→drop)</td>
            <td><span style="color:{rapid_color};font-weight:bold;">{d['rapid_cycles']:,}</span></td>
            <td>Adapter connected then disconnected within 1 second</td></tr>
        """
        if d["default_ips"]:
            metrics += f'<tr><td>Default IPs seen</td><td colspan="2"><code>{", ".join(d["default_ips"])}</code></td></tr>'

        # Adapters
        adapter_rows = ""
        if d["adapters_seen"]:
            for name in d["adapters_seen"]:
                is_wifi = any(w in name.lower() for w in ("wi-fi", "wifi", "wireless", "qualcomm", "intel"))
                is_usb = any(w in name.lower() for w in ("usb", "dock", "thunderbolt"))
                badge = ""
                if is_wifi:
                    badge = '<span style="background:#3498db;color:#fff;padding:1px 6px;border-radius:3px;font-size:0.8em;margin-left:6px;">Wi-Fi</span>'
                elif is_usb:
                    badge = '<span style="background:#e67e22;color:#fff;padding:1px 6px;border-radius:3px;font-size:0.8em;margin-left:6px;">USB/Dock</span>'
                adapter_rows += f'<tr><td colspan="3">{_escape(name)}{badge}</td></tr>'

        # IfIndex cycling table
        ifindex_rows = ""
        if d["ifindex_inactive"]:
            for idx, info in sorted(d["ifindex_inactive"].items(), key=lambda x: -x[1]["count"]):
                itype = {"6": "Ethernet", "71": "Wi-Fi", "53": "VPN/Tunnel"}.get(str(info["type"]), f"Type {info['type']}")
                bar_w = min(100, max(3, info["count"] * 100 // max(1, d["alias_errors"] + d["adapter_down_transitions"])))
                ifindex_rows += (
                    f'<tr><td>IfIndex <strong>{idx}</strong></td><td>{itype}</td>'
                    f'<td>{info["count"]:,} inactive events</td>'
                    f'<td style="width:30%;"><div style="background:#e74c3c;height:8px;'
                    f'border-radius:3px;width:{bar_w}%;opacity:0.7;"></div></td></tr>'
                )

        # State transitions
        state_rows = ""
        if d["state_transitions"]:
            for t in d["state_transitions"][:6]:
                is_down = "ADAPTER_DOWN" in t["transition"].split("→")[1] if "→" in t["transition"] else False
                color = "#e74c3c" if is_down else "#2ecc71"
                state_rows += (
                    f'<tr><td style="text-align:right;font-weight:bold;">{t["count"]:,}x</td>'
                    f'<td><span style="color:{color};">{_escape(t["transition"])}</span></td></tr>'
                )

        # Connect/disconnect events
        connect_rows = ""
        if d["ifindex_connect_events"]:
            for ev in d["ifindex_connect_events"][:12]:
                state = "CONNECTED" if ev["connected"] else "DISCONNECTED"
                color = "#2ecc71" if ev["connected"] else "#e74c3c"
                connect_rows += (
                    f'<tr><td><code>{ev["ts"][:23]}</code></td>'
                    f'<td>IfIndex <strong>{ev["ifindex"]}</strong></td>'
                    f'<td><span style="color:{color};font-weight:bold;">{state}</span></td>'
                    f'<td>metric={ev["metric"]}</td></tr>'
                )

        sections = [f"""
        <div style="margin-bottom:10px;">
          <strong>Adapter Cycling Metrics</strong>
          <table class="domain-table" style="margin-top:4px;">
            <thead><tr><th>Metric</th><th>Value</th><th>Meaning</th></tr></thead>
            <tbody>{metrics}</tbody>
          </table>
        </div>
        """]

        if adapter_rows:
            sections.append(f"""
            <div style="margin-bottom:10px;">
              <strong>Adapters Detected</strong>
              <table class="domain-table" style="margin-top:4px;">
                <tbody>{adapter_rows}</tbody>
              </table>
            </div>
            """)

        if ifindex_rows:
            sections.append(f"""
            <div style="margin-bottom:10px;">
              <strong>Interfaces Cycling (oper status inactive)</strong>
              <table class="domain-table" style="margin-top:4px;">
                <thead><tr><th>Interface</th><th>Type</th><th>Events</th><th>Frequency</th></tr></thead>
                <tbody>{ifindex_rows}</tbody>
              </table>
            </div>
            """)

        if state_rows:
            sections.append(f"""
            <div style="margin-bottom:10px;">
              <strong>ZIA State Transitions</strong>
              <table class="domain-table" style="margin-top:4px;">
                <tbody>{state_rows}</tbody>
              </table>
            </div>
            """)

        if connect_rows:
            sections.append(f"""
            <div style="margin-bottom:10px;">
              <strong>Adapter Connect/Disconnect Log</strong>
              <table class="domain-table" style="margin-top:4px;">
                <thead><tr><th>Timestamp</th><th>Interface</th><th>State</th><th>Metric</th></tr></thead>
                <tbody>{connect_rows}</tbody>
              </table>
            </div>
            """)

        return f"""
        <div class="domain-section">
          <details open>
            <summary>Adapter Cycling — Evidence Chain</summary>
            {"".join(sections)}
          </details>
        </div>
        """

    # ── ZIA-003: ZIA State Machine Timeline Extraction ──
    _ZIA_STATE_RE = re.compile(
        r'ZIA state changed\s+From:\s*(\w+)\s+To:\s*(\w+)',
        re.IGNORECASE,
    )
    _ZPHM_RE = re.compile(r'ZPHM probe result.*?(healthy|unhealthy)', re.IGNORECASE)

    def _extract_zia003_state_machine(self) -> Dict:
        """Extract ZIA state transitions to build a state machine timeline."""
        data: Dict = {
            "transitions": [],          # [{ts, from_state, to_state}, ...]
            "state_counts": {},         # state_name → count of times entered
            "transition_counts": {},    # "FROM→TO" → count
            "unhealthy_probes": 0,
            "healthy_probes": 0,
            "captive_portal_events": 0,
            "total_disconnected_seconds": 0.0,
            "longest_outage_seconds": 0.0,
            "state_durations": {},      # state_name → total seconds spent
        }
        ts_re = re.compile(r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})')

        for _src, line in self.matched_lines:
            # State transitions
            m = self._ZIA_STATE_RE.search(line)
            if m:
                from_s = m.group(1).upper()
                to_s = m.group(2).upper()
                ts_m = ts_re.search(line)
                ts_str = ts_m.group(1) if ts_m else ""
                data["transitions"].append({
                    "ts": ts_str, "from_state": from_s, "to_state": to_s,
                })
                key = f"{from_s} → {to_s}"
                data["transition_counts"][key] = data["transition_counts"].get(key, 0) + 1
                data["state_counts"][to_s] = data["state_counts"].get(to_s, 0) + 1
                if "CAPTIVE_PORTAL" in to_s:
                    data["captive_portal_events"] += 1

            # ZPHM probes
            pm = self._ZPHM_RE.search(line)
            if pm:
                if pm.group(1).lower() == "unhealthy":
                    data["unhealthy_probes"] += 1
                else:
                    data["healthy_probes"] += 1

        # Calculate state durations from timestamped transitions
        sorted_trans = [t for t in data["transitions"] if t["ts"]]
        sorted_trans.sort(key=lambda x: x["ts"])
        current_outage_start = None
        for i in range(1, len(sorted_trans)):
            prev = sorted_trans[i - 1]
            curr = sorted_trans[i]
            try:
                t1 = datetime.datetime.strptime(prev["ts"], "%Y-%m-%d %H:%M:%S")
                t2 = datetime.datetime.strptime(curr["ts"], "%Y-%m-%d %H:%M:%S")
                delta = (t2 - t1).total_seconds()
                if 0 < delta < 86400:  # ignore gaps > 1 day
                    state = prev["to_state"]
                    data["state_durations"][state] = data["state_durations"].get(state, 0) + delta
                    # Track disconnected time
                    if state in ("DISCONNECTED", "SERVER_DOWN_ERROR", "TUNNEL_DOWN",
                                 "ADAPTER_DOWN_ERROR", "DRIVER_ERROR"):
                        data["total_disconnected_seconds"] += delta
                        if current_outage_start is None:
                            current_outage_start = t1
                    else:
                        if current_outage_start is not None:
                            outage = (t1 - current_outage_start).total_seconds()
                            data["longest_outage_seconds"] = max(data["longest_outage_seconds"], outage)
                            current_outage_start = None
            except (ValueError, TypeError):
                pass

        # Cap stored transitions to avoid memory bloat
        data["transitions"] = data["transitions"][:200]
        return data

    def zia003_summary_text(self) -> str:
        """Render ZIA-003 state machine summary as plain text."""
        if not self._zia003_config:
            return ""
        d = self._zia003_config
        parts = []
        parts.append("  ZIA State Machine Analysis:")
        parts.append(f"    Total transitions:           {sum(d['transition_counts'].values()):,}")
        parts.append(f"    Unique transition types:      {len(d['transition_counts'])}")
        parts.append(f"    ZPHM healthy/unhealthy:       {d['healthy_probes']}/{d['unhealthy_probes']}")
        parts.append(f"    Captive portal events:        {d['captive_portal_events']}")
        if d["total_disconnected_seconds"] > 0:
            mins = d["total_disconnected_seconds"] / 60
            parts.append(f"    Total disconnected time:      {mins:.1f} minutes")
        if d["longest_outage_seconds"] > 0:
            parts.append(f"    Longest single outage:        {d['longest_outage_seconds']:.0f} seconds")

        if d["transition_counts"]:
            parts.append("  Transition Frequency:")
            for key, cnt in sorted(d["transition_counts"].items(), key=lambda x: -x[1])[:10]:
                parts.append(f"    {cnt:>5,}x  {key}")

        if d["state_durations"]:
            parts.append("  Time Spent in Each State:")
            for state, secs in sorted(d["state_durations"].items(), key=lambda x: -x[1])[:8]:
                parts.append(f"    {state:<25s}  {secs/60:.1f} min")

        return "\n".join(parts)

    def zia003_summary_html(self) -> str:
        """Render ZIA-003 state machine summary as HTML."""
        if not self._zia003_config:
            return ""
        d = self._zia003_config
        total = sum(d["transition_counts"].values())

        # State flow diagram as inline SVG
        states_seen = set()
        for t in d["transitions"][:100]:
            states_seen.add(t["from_state"])
            states_seen.add(t["to_state"])

        # Metrics table
        disc_mins = d["total_disconnected_seconds"] / 60 if d["total_disconnected_seconds"] else 0
        metrics = f"""
        <tr><td>Total state transitions</td><td><strong>{total:,}</strong></td></tr>
        <tr><td>ZPHM healthy / unhealthy probes</td><td>{d['healthy_probes']} / <span style="color:#e74c3c;">{d['unhealthy_probes']}</span></td></tr>
        <tr><td>Captive portal events</td><td>{d['captive_portal_events']}</td></tr>
        <tr><td>Total disconnected time</td><td><strong>{disc_mins:.1f} min</strong></td></tr>
        <tr><td>Longest single outage</td><td>{d['longest_outage_seconds']:.0f} sec</td></tr>
        """

        # Transition frequency table
        trans_rows = ""
        for key, cnt in sorted(d["transition_counts"].items(), key=lambda x: -x[1])[:10]:
            is_bad = any(s in key.split("→")[1].strip() for s in
                        ("DISCONNECTED", "SERVER_DOWN", "ADAPTER_DOWN", "DRIVER_ERROR", "TUNNEL_DOWN"))
            color = "#e74c3c" if is_bad else "#2ecc71"
            bar_w = min(100, max(3, cnt * 100 // max(1, total)))
            trans_rows += (
                f'<tr><td style="text-align:right;font-weight:bold;">{cnt:,}x</td>'
                f'<td><span style="color:{color};">{_escape(key)}</span></td>'
                f'<td><div style="background:{color};height:8px;border-radius:3px;'
                f'width:{bar_w}%;opacity:0.7;"></div></td></tr>'
            )

        # State duration table
        dur_rows = ""
        if d["state_durations"]:
            max_dur = max(d["state_durations"].values()) if d["state_durations"] else 1
            for state, secs in sorted(d["state_durations"].items(), key=lambda x: -x[1])[:8]:
                is_good = state == "CONNECTED"
                color = "#2ecc71" if is_good else "#e74c3c"
                bar_w = min(100, max(3, int(secs * 100 / max(1, max_dur))))
                dur_rows += (
                    f'<tr><td><span style="color:{color};font-weight:bold;">{_escape(state)}</span></td>'
                    f'<td>{secs/60:.1f} min</td>'
                    f'<td><div style="background:{color};height:8px;border-radius:3px;'
                    f'width:{bar_w}%;opacity:0.7;"></div></td></tr>'
                )

        sections = [f"""
        <div style="margin-bottom:10px;">
          <strong>ZIA Connection Health Metrics</strong>
          <table class="domain-table" style="margin-top:4px;">
            <tbody>{metrics}</tbody>
          </table>
        </div>
        """]
        if trans_rows:
            sections.append(f"""
            <div style="margin-bottom:10px;">
              <strong>State Transition Frequency</strong>
              <table class="domain-table" style="margin-top:4px;">
                <thead><tr><th>Count</th><th>Transition</th><th>Frequency</th></tr></thead>
                <tbody>{trans_rows}</tbody>
              </table>
            </div>
            """)
        if dur_rows:
            sections.append(f"""
            <div style="margin-bottom:10px;">
              <strong>Time in Each State</strong>
              <table class="domain-table" style="margin-top:4px;">
                <thead><tr><th>State</th><th>Duration</th><th></th></tr></thead>
                <tbody>{dur_rows}</tbody>
              </table>
            </div>
            """)

        return f"""
        <div class="domain-section">
          <details open>
            <summary>ZIA State Machine — Connection Stability Analysis</summary>
            {"".join(sections)}
          </details>
        </div>
        """

    # ── PAC-001: PAC File URL & Template Variable Extraction ──
    _PAC_URL_RE = re.compile(r'(?:pac[_\s]*(?:url|file|path))\s*[:=]\s*["\']?(\S+?)["\';\s]', re.IGNORECASE)
    _PAC_TEMPLATE_RE = re.compile(r'(\$\{[^}]+\})')
    _PAC_GATEWAY_RE = re.compile(r'(?:PROXY|DIRECT|SOCKS)\s+(\S+?)(?:;|"|\s|$)', re.IGNORECASE)
    _PAC_FETCH_FAIL_RE = re.compile(r'(?:pac|proxy\s*auto).*(?:fail|error|timeout|unreachable)', re.IGNORECASE)

    def _extract_pac001_details(self) -> Dict:
        """Extract PAC file URLs, template variables, and gateway references."""
        data: Dict = {
            "pac_urls": {},             # url → count
            "template_vars": {},        # ${var_name} → count
            "gateways_referenced": {},  # gateway:port → count
            "fetch_failures": 0,
            "unique_errors": [],        # deduplicated error messages
        }
        error_set: set = set()

        for _src, line in self.matched_lines:
            # PAC URLs
            um = self._PAC_URL_RE.search(line)
            if um:
                url = um.group(1).rstrip('"\';\r\n')
                data["pac_urls"][url] = data["pac_urls"].get(url, 0) + 1

            # Template variables (e.g., ${secondary_gateway})
            for tm in self._PAC_TEMPLATE_RE.finditer(line):
                var = tm.group(1)
                data["template_vars"][var] = data["template_vars"].get(var, 0) + 1

            # Gateway references
            gm = self._PAC_GATEWAY_RE.search(line)
            if gm:
                gw = gm.group(1).rstrip('"\';\r\n')
                if gw and "." in gw:
                    data["gateways_referenced"][gw] = data["gateways_referenced"].get(gw, 0) + 1

            # Fetch failures
            if self._PAC_FETCH_FAIL_RE.search(line):
                data["fetch_failures"] += 1
                clean = re.sub(r'\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\S*\s*', '', line).strip()
                if len(clean) > 200:
                    clean = clean[:197] + "..."
                if clean not in error_set and len(error_set) < 10:
                    error_set.add(clean)
                    data["unique_errors"].append(clean)

        return data

    def pac001_summary_text(self) -> str:
        """Render PAC-001 details as plain text."""
        if not self._pac001_config:
            return ""
        d = self._pac001_config
        parts = []
        parts.append("  PAC File Analysis:")
        parts.append(f"    PAC fetch failures:  {d['fetch_failures']:,}")
        if d["pac_urls"]:
            parts.append("  PAC URLs Found:")
            for url, cnt in sorted(d["pac_urls"].items(), key=lambda x: -x[1]):
                parts.append(f"    {cnt:>4,}x  {url}")
        if d["template_vars"]:
            parts.append("  Unresolved Template Variables:")
            for var, cnt in sorted(d["template_vars"].items(), key=lambda x: -x[1]):
                parts.append(f"    {cnt:>4,}x  {var}  ← NOT REPLACED by ZCC")
        if d["gateways_referenced"]:
            parts.append("  Gateway References in PAC:")
            for gw, cnt in sorted(d["gateways_referenced"].items(), key=lambda x: -x[1])[:10]:
                parts.append(f"    {cnt:>4,}x  {gw}")
        if d["unique_errors"]:
            parts.append("  PAC Error Samples:")
            for err in d["unique_errors"][:5]:
                parts.append(f"    • {err}")
        return "\n".join(parts)

    def pac001_summary_html(self) -> str:
        """Render PAC-001 details as HTML."""
        if not self._pac001_config:
            return ""
        d = self._pac001_config

        # PAC URLs
        url_rows = ""
        for url, cnt in sorted(d["pac_urls"].items(), key=lambda x: -x[1]):
            url_rows += f'<tr><td><code>{_escape(url)}</code></td><td>{cnt:,}</td></tr>'

        # Template variables (the key diagnostic for PAC-001)
        tvar_rows = ""
        for var, cnt in sorted(d["template_vars"].items(), key=lambda x: -x[1]):
            tvar_rows += (
                f'<tr><td><code style="background:#ffeaa7;padding:2px 6px;">'
                f'{_escape(var)}</code></td><td>{cnt:,}</td>'
                f'<td><span style="color:#e74c3c;font-weight:bold;">NOT REPLACED</span> — '
                f'ZCC should substitute this at download time</td></tr>'
            )

        # Gateways
        gw_rows = ""
        for gw, cnt in sorted(d["gateways_referenced"].items(), key=lambda x: -x[1])[:10]:
            gw_rows += f'<tr><td><code>{_escape(gw)}</code></td><td>{cnt:,}</td></tr>'

        sections = [f"""
        <div style="margin-bottom:10px;">
          <strong>PAC File Health</strong>
          <table class="domain-table" style="margin-top:4px;">
            <tbody>
              <tr><td>PAC fetch failures</td><td><strong>{d['fetch_failures']:,}</strong></td></tr>
            </tbody>
          </table>
        </div>
        """]
        if url_rows:
            sections.append(f"""
            <div style="margin-bottom:10px;">
              <strong>PAC URLs Found</strong>
              <table class="domain-table" style="margin-top:4px;">
                <thead><tr><th>URL</th><th>Occurrences</th></tr></thead>
                <tbody>{url_rows}</tbody>
              </table>
            </div>
            """)
        if tvar_rows:
            sections.append(f"""
            <div style="margin-bottom:10px;">
              <strong style="color:#e74c3c;">Unresolved Template Variables</strong>
              <table class="domain-table" style="margin-top:4px;">
                <thead><tr><th>Variable</th><th>Count</th><th>Issue</th></tr></thead>
                <tbody>{tvar_rows}</tbody>
              </table>
            </div>
            """)
        if gw_rows:
            sections.append(f"""
            <div style="margin-bottom:10px;">
              <strong>Gateway References</strong>
              <table class="domain-table" style="margin-top:4px;">
                <thead><tr><th>Gateway</th><th>Occurrences</th></tr></thead>
                <tbody>{gw_rows}</tbody>
              </table>
            </div>
            """)

        return f"""
        <div class="domain-section">
          <details open>
            <summary>PAC File Configuration — Evidence Chain</summary>
            {"".join(sections)}
          </details>
        </div>
        """

    # ── STORM-001: Connection Storm Metrics Extraction ──
    _STORM_TARGET_RE = re.compile(r'(?:connect(?:ing)?|target|dest)\S*\s+(\d+\.\d+\.\d+\.\d+):(\d+)', re.IGNORECASE)
    _STORM_0000_RE = re.compile(r'0\.0\.0\.0[:\s]+(\d+)')

    def _extract_storm001_metrics(self) -> Dict:
        """Quantify connection storm magnitude: connections per second, duration, targets."""
        data: Dict = {
            "total_connections": 0,
            "targets": {},              # ip:port → count
            "zero_addr_connections": 0,  # 0.0.0.0 connections
            "per_second_peak": 0,
            "per_second_avg": 0.0,
            "storm_duration_seconds": 0.0,
            "first_ts": None,
            "last_ts": None,
        }
        ts_re = re.compile(r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})')
        per_second: Dict[str, int] = {}  # "YYYY-MM-DD HH:MM:SS" → count

        for _src, line in self.matched_lines:
            data["total_connections"] += 1

            # Extract targets
            tm = self._STORM_TARGET_RE.search(line)
            if tm:
                target = f"{tm.group(1)}:{tm.group(2)}"
                data["targets"][target] = data["targets"].get(target, 0) + 1

            # 0.0.0.0 connections
            if "0.0.0.0" in line:
                data["zero_addr_connections"] += 1
                zm = self._STORM_0000_RE.search(line)
                if zm:
                    target = f"0.0.0.0:{zm.group(1)}"
                    data["targets"][target] = data["targets"].get(target, 0) + 1

            # Timestamp-based rate calculation
            ts_m = ts_re.search(line)
            if ts_m:
                ts_str = ts_m.group(1)
                per_second[ts_str] = per_second.get(ts_str, 0) + 1
                try:
                    ts = datetime.datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
                    if data["first_ts"] is None or ts < data["first_ts"]:
                        data["first_ts"] = ts
                    if data["last_ts"] is None or ts > data["last_ts"]:
                        data["last_ts"] = ts
                except ValueError:
                    pass

        # Calculate rates
        if per_second:
            data["per_second_peak"] = max(per_second.values())
            data["per_second_avg"] = sum(per_second.values()) / len(per_second)
        if data["first_ts"] and data["last_ts"]:
            data["storm_duration_seconds"] = (data["last_ts"] - data["first_ts"]).total_seconds()

        # Serialize timestamps for JSON safety
        data["first_ts"] = data["first_ts"].isoformat() if data["first_ts"] else None
        data["last_ts"] = data["last_ts"].isoformat() if data["last_ts"] else None

        return data

    def storm001_summary_text(self) -> str:
        """Render STORM-001 metrics as plain text."""
        if not self._storm001_config:
            return ""
        d = self._storm001_config
        parts = []
        parts.append("  Connection Storm Analysis:")
        parts.append(f"    Total connections matched:    {d['total_connections']:,}")
        parts.append(f"    0.0.0.0 connections:          {d['zero_addr_connections']:,}")
        parts.append(f"    Peak rate:                    {d['per_second_peak']:,} conn/sec")
        parts.append(f"    Average rate:                 {d['per_second_avg']:.1f} conn/sec")
        if d["storm_duration_seconds"] > 0:
            parts.append(f"    Storm duration:               {d['storm_duration_seconds']:.0f} sec ({d['storm_duration_seconds']/60:.1f} min)")
        if d["first_ts"]:
            parts.append(f"    First seen:                   {d['first_ts']}")
        if d["last_ts"]:
            parts.append(f"    Last seen:                    {d['last_ts']}")
        if d["targets"]:
            parts.append("  Top Targets:")
            for target, cnt in sorted(d["targets"].items(), key=lambda x: -x[1])[:10]:
                parts.append(f"    {cnt:>6,}x  {target}")
        return "\n".join(parts)

    def storm001_summary_html(self) -> str:
        """Render STORM-001 metrics as HTML."""
        if not self._storm001_config:
            return ""
        d = self._storm001_config
        dur_min = d["storm_duration_seconds"] / 60 if d["storm_duration_seconds"] else 0
        peak_color = "#e74c3c" if d["per_second_peak"] > 10 else "#f39c12"

        metrics = f"""
        <tr><td>Total connections</td><td><strong>{d['total_connections']:,}</strong></td></tr>
        <tr><td>0.0.0.0 (invalid target) connections</td>
            <td><span style="color:#e74c3c;font-weight:bold;">{d['zero_addr_connections']:,}</span></td></tr>
        <tr><td>Peak connection rate</td>
            <td><span style="color:{peak_color};font-weight:bold;">{d['per_second_peak']:,} conn/sec</span></td></tr>
        <tr><td>Average connection rate</td><td>{d['per_second_avg']:.1f} conn/sec</td></tr>
        <tr><td>Storm duration</td><td>{d['storm_duration_seconds']:.0f} sec ({dur_min:.1f} min)</td></tr>
        """
        if d["first_ts"]:
            metrics += f'<tr><td>First seen</td><td><code>{d["first_ts"]}</code></td></tr>'
        if d["last_ts"]:
            metrics += f'<tr><td>Last seen</td><td><code>{d["last_ts"]}</code></td></tr>'

        # Target table
        target_rows = ""
        if d["targets"]:
            max_cnt = max(d["targets"].values()) if d["targets"] else 1
            for target, cnt in sorted(d["targets"].items(), key=lambda x: -x[1])[:10]:
                is_zero = target.startswith("0.0.0.0")
                color = "#e74c3c" if is_zero else "#3498db"
                bar_w = min(100, max(3, cnt * 100 // max(1, max_cnt)))
                target_rows += (
                    f'<tr><td><code style="color:{color};font-weight:bold;">{_escape(target)}</code></td>'
                    f'<td>{cnt:,}</td>'
                    f'<td><div style="background:{color};height:8px;border-radius:3px;'
                    f'width:{bar_w}%;opacity:0.7;"></div></td></tr>'
                )

        sections = [f"""
        <div style="margin-bottom:10px;">
          <strong>Connection Storm Metrics</strong>
          <table class="domain-table" style="margin-top:4px;">
            <tbody>{metrics}</tbody>
          </table>
        </div>
        """]
        if target_rows:
            sections.append(f"""
            <div style="margin-bottom:10px;">
              <strong>Top Connection Targets</strong>
              <table class="domain-table" style="margin-top:4px;">
                <thead><tr><th>Target</th><th>Count</th><th>Frequency</th></tr></thead>
                <tbody>{target_rows}</tbody>
              </table>
            </div>
            """)

        return f"""
        <div class="domain-section">
          <details open>
            <summary>Connection Storm — Magnitude Analysis</summary>
            {"".join(sections)}
          </details>
        </div>
        """

    # ── MDM-001: Intune WiFi CSP Profile Conflict Extraction ──
    _MDM_PROFILE_RE = re.compile(r'WiFi/Profile/([^/]+)/WlanXml', re.IGNORECASE)
    _MDM_ERROR_RE = re.compile(r'error[:\s]+\(?0x([0-9A-Fa-f]+)\)?', re.IGNORECASE)
    _MDM_ENROLLMENT_RE = re.compile(
        r'(?:Source ID|Enrollment.*?Name)[:\s]+\(?([0-9A-Fa-f-]{36})\)?', re.IGNORECASE
    )
    _MDM_CSP_URI_RE = re.compile(r'CSP URI[:\s]+\(([^)]+)\)', re.IGNORECASE)

    def _extract_mdm001_details(self) -> Dict:
        """Extract Intune WiFi CSP profile names, error codes, and sync patterns."""
        data: Dict = {
            "profiles": {},            # profile_name → {count, errors}
            "error_codes": {},         # error_code → count
            "enrollment_ids": {},      # enrollment GUID → count
            "csp_uris": {},            # full CSP URI → count
            "sync_timestamps": [],     # list of timestamps
            "total_failures": 0,
            "delete_operations": 0,
        }
        ts_re = re.compile(r'(\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}\s+[AP]M|\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})')

        for _src, line in self.matched_lines:
            # Profile names
            pm = self._MDM_PROFILE_RE.search(line)
            if pm:
                profile = pm.group(1)
                entry = data["profiles"].get(profile, {"count": 0, "errors": []})
                entry["count"] += 1
                data["profiles"][profile] = entry

            # Error codes
            em = self._MDM_ERROR_RE.search(line)
            if em:
                code = f"0x{em.group(1).upper()}"
                data["error_codes"][code] = data["error_codes"].get(code, 0) + 1

            # Enrollment IDs
            enr = self._MDM_ENROLLMENT_RE.search(line)
            if enr:
                eid = enr.group(1).upper()
                data["enrollment_ids"][eid] = data["enrollment_ids"].get(eid, 0) + 1

            # CSP URIs
            uri = self._MDM_CSP_URI_RE.search(line)
            if uri:
                data["csp_uris"][uri.group(1)] = data["csp_uris"].get(uri.group(1), 0) + 1

            # Failures
            if any(kw in line.lower() for kw in ("failed", "failure", "cannot create", "error")):
                data["total_failures"] += 1

            # Delete operations
            if "delete child" in line.lower() or "node delete" in line.lower():
                data["delete_operations"] += 1

            # Timestamps
            ts_m = ts_re.search(line)
            if ts_m:
                data["sync_timestamps"].append(ts_m.group(1))

        # Deduplicate and sort timestamps into sync batches
        if data["sync_timestamps"]:
            unique_ts = sorted(set(data["sync_timestamps"]))
            data["sync_timestamps"] = unique_ts[:50]

        return data

    # ──────────────────────────────────────────────────────────────────────
    #  CSC-009 — Cisco Secure Client Reason-Code-15 Reconnect Loop rendering
    #  The extractor in extractors/cisco_reconnect_loop.py populates
    #  self._csc009_config with cycle statistics. We surface them on the
    #  finding card so the user sees "47 reconnects in 4m23s, median cycle
    #  12s" instead of just a hit count.
    # ──────────────────────────────────────────────────────────────────────

    def csc009_summary_text(self) -> str:
        """Render CSC-009 reconnect-loop cadence as plain text."""
        if not self._csc009_config:
            return ""
        d = self._csc009_config
        parts = ["  Reason-Code-15 Reconnect Loop Cadence:"]
        parts.append(f"    Reconnects observed:          {d['total_reconnects']:,}")
        if d.get("first_seen"):
            parts.append(f"    First reconnect:              {d['first_seen']}")
        if d.get("last_seen"):
            parts.append(f"    Last reconnect:               {d['last_seen']}")
        if d.get("window_duration_str"):
            parts.append(f"    Loop window:                  {d['window_duration_str']}")
        if d.get("reconnects_per_minute"):
            parts.append(f"    Rate:                         {d['reconnects_per_minute']} reconnects/minute")
        if d.get("median_cycle_sec"):
            parts.append(f"    Median cycle:                 {d['median_cycle_sec']}s  "
                         f"(shortest {d['shortest_cycle_sec']}s, longest {d['longest_cycle_sec']}s)")
        if d.get("longest_stable_period_str"):
            parts.append(f"    Longest stable period:        {d['longest_stable_period_str']} "
                         f"({d['stable_periods_count']} stable window(s) ≥45s)")
        else:
            parts.append("    Longest stable period:        none ≥45s — tunnel never stayed up long enough to be usable")
        return "\n".join(parts)

    def csc009_summary_html(self) -> str:
        """Render CSC-009 reconnect-loop cadence as HTML."""
        if not self._csc009_config:
            return ""
        d = self._csc009_config
        # Highlight dangerously high reconnect rates
        rate = d.get("reconnects_per_minute", 0) or 0
        rate_color = "#e74c3c" if rate >= 5 else ("#f39c12" if rate >= 2 else "#2980b9")
        med = d.get("median_cycle_sec", 0) or 0
        med_color = "#e74c3c" if 0 < med <= 30 else "#2980b9"
        rows = [
            f'<tr><td>Reconnects observed</td><td><strong>{d["total_reconnects"]:,}</strong></td></tr>',
        ]
        if d.get("first_seen"):
            rows.append(f'<tr><td>First reconnect</td><td><code>{_escape(d["first_seen"])}</code></td></tr>')
        if d.get("last_seen"):
            rows.append(f'<tr><td>Last reconnect</td><td><code>{_escape(d["last_seen"])}</code></td></tr>')
        if d.get("window_duration_str"):
            rows.append(f'<tr><td>Loop window</td><td>{_escape(d["window_duration_str"])}</td></tr>')
        if rate:
            rows.append(f'<tr><td>Rate</td><td><span style="color:{rate_color};font-weight:bold;">'
                        f'{rate} reconnects/minute</span></td></tr>')
        if med:
            rows.append(f'<tr><td>Median cycle length</td>'
                        f'<td><span style="color:{med_color};font-weight:bold;">{med}s</span>'
                        f' &nbsp;<span style="color:#64748b;font-size:0.85em">(shortest '
                        f'{d["shortest_cycle_sec"]}s, longest {d["longest_cycle_sec"]}s)</span></td></tr>')
        if d.get("longest_stable_period_str"):
            rows.append(f'<tr><td>Longest stable period</td>'
                        f'<td>{_escape(d["longest_stable_period_str"])} '
                        f'<span style="color:#64748b;font-size:0.85em">'
                        f'({d["stable_periods_count"]} window(s) ≥ 45s)</span></td></tr>')
        else:
            rows.append('<tr><td>Longest stable period</td>'
                        '<td><span style="color:#e74c3c;font-weight:bold;">'
                        'none ≥ 45s</span> &nbsp;<span style="color:#64748b;font-size:0.85em">'
                        '— tunnel never stayed up long enough to be usable</span></td></tr>')
        return f"""
        <div class="extracted-details" style="margin-top:12px;">
          <h4 style="margin:0 0 8px;font-size:0.9rem;color:#1e293b;">🔁 Reason-Code-15 Reconnect Loop Cadence</h4>
          <table class="detail-table" style="width:100%;border-collapse:collapse;font-size:0.85rem;">
            {"".join(rows)}
          </table>
          <p style="font-size:0.78rem;color:#64748b;margin-top:6px;">
            Reason code 15 = Cisco's internal signal for "route table modified by
            another party". Each cycle re-establishes the full DTLS/TLS
            handshake; a median cycle under 30 seconds means the tunnel is not
            usable for real traffic. See the fixes below for remediation.
          </p>
        </div>"""

    def mdm001_summary_text(self) -> str:
        """Render MDM-001 details as plain text."""
        if not self._mdm001_config:
            return ""
        d = self._mdm001_config
        parts = []
        parts.append("  Intune WiFi CSP Analysis:")
        parts.append(f"    Total failure events:    {d['total_failures']:,}")
        parts.append(f"    Delete operations:       {d['delete_operations']:,}")
        if d["profiles"]:
            parts.append("  WiFi Profiles Being Pushed:")
            for profile, info in sorted(d["profiles"].items(), key=lambda x: -x[1]["count"]):
                no_auto = " ← DISABLES AUTO-CONNECT" if "NO-AUTOCONNECT" in profile.upper() else ""
                parts.append(f"    {info['count']:>4,}x  {profile}{no_auto}")
        if d["error_codes"]:
            parts.append("  Error Codes:")
            for code, cnt in sorted(d["error_codes"].items(), key=lambda x: -x[1]):
                meaning = {"0xB7": "ERROR_ALREADY_EXISTS"}.get(code, "")
                parts.append(f"    {cnt:>4,}x  {code}  {meaning}")
        if d["enrollment_ids"]:
            parts.append("  Intune Enrollment IDs:")
            for eid, cnt in d["enrollment_ids"].items():
                parts.append(f"    {eid}  ({cnt} events)")
        return "\n".join(parts)

    def mdm001_summary_html(self) -> str:
        """Render MDM-001 details as HTML."""
        if not self._mdm001_config:
            return ""
        d = self._mdm001_config

        # Profiles table
        profile_rows = ""
        for profile, info in sorted(d["profiles"].items(), key=lambda x: -x[1]["count"]):
            is_no_auto = "NO-AUTOCONNECT" in profile.upper()
            badge = ""
            if is_no_auto:
                badge = (' <span style="background:#e74c3c;color:#fff;padding:2px 8px;'
                         'border-radius:3px;font-size:0.8em;">DISABLES AUTO-CONNECT</span>')
            profile_rows += (
                f'<tr><td><code>{_escape(profile)}</code>{badge}</td>'
                f'<td>{info["count"]:,}</td></tr>'
            )

        # Error codes
        error_rows = ""
        for code, cnt in sorted(d["error_codes"].items(), key=lambda x: -x[1]):
            meanings = {
                "0xB7": "ERROR_ALREADY_EXISTS — profile cannot be created, it already exists",
            }
            meaning = meanings.get(code, "")
            error_rows += (
                f'<tr><td><code style="color:#e74c3c;font-weight:bold;">{_escape(code)}</code></td>'
                f'<td>{cnt:,}</td><td>{_escape(meaning)}</td></tr>'
            )

        # Enrollment IDs
        enroll_rows = ""
        for eid, cnt in d["enrollment_ids"].items():
            enroll_rows += f'<tr><td><code>{_escape(eid)}</code></td><td>{cnt:,}</td></tr>'

        # CSP URIs
        uri_rows = ""
        for uri, cnt in sorted(d["csp_uris"].items(), key=lambda x: -x[1])[:10]:
            uri_rows += f'<tr><td><code style="font-size:0.85em;">{_escape(uri)}</code></td><td>{cnt:,}</td></tr>'

        sections = [f"""
        <div style="margin-bottom:10px;">
          <strong>Intune WiFi CSP Failure Metrics</strong>
          <table class="domain-table" style="margin-top:4px;">
            <tbody>
              <tr><td>Total failure events</td><td><strong style="color:#e74c3c;">{d['total_failures']:,}</strong></td></tr>
              <tr><td>Profile delete/recreate operations</td><td><strong>{d['delete_operations']:,}</strong></td></tr>
            </tbody>
          </table>
        </div>
        """]
        if profile_rows:
            sections.append(f"""
            <div style="margin-bottom:10px;">
              <strong>WiFi Profiles Being Pushed</strong>
              <table class="domain-table" style="margin-top:4px;">
                <thead><tr><th>Profile Name</th><th>Events</th></tr></thead>
                <tbody>{profile_rows}</tbody>
              </table>
            </div>
            """)
        if error_rows:
            sections.append(f"""
            <div style="margin-bottom:10px;">
              <strong style="color:#e74c3c;">CSP Error Codes</strong>
              <table class="domain-table" style="margin-top:4px;">
                <thead><tr><th>Code</th><th>Count</th><th>Meaning</th></tr></thead>
                <tbody>{error_rows}</tbody>
              </table>
            </div>
            """)
        if uri_rows:
            sections.append(f"""
            <div style="margin-bottom:10px;">
              <strong>CSP URIs</strong>
              <table class="domain-table" style="margin-top:4px;">
                <thead><tr><th>URI</th><th>Events</th></tr></thead>
                <tbody>{uri_rows}</tbody>
              </table>
            </div>
            """)
        if enroll_rows:
            sections.append(f"""
            <div style="margin-bottom:10px;">
              <strong>Intune Enrollment IDs</strong>
              <table class="domain-table" style="margin-top:4px;">
                <thead><tr><th>Enrollment GUID</th><th>Events</th></tr></thead>
                <tbody>{enroll_rows}</tbody>
              </table>
            </div>
            """)

        return f"""
        <div class="domain-section">
          <details open>
            <summary>Intune WiFi CSP — Profile Conflict Analysis</summary>
            {"".join(sections)}
          </details>
        </div>
        """

    # ── NET-004: NetworkProfile cycling evidence extractor ──

    def _extract_net004_details(self) -> Dict:
        """Parse NetworkProfile re-identification events and correlate with WLAN disconnects."""
        info: Dict = {
            "reidentifications": 0,
            "category_changes": [],
            "identifying_events": 0,
            "categories_seen": {},
        }
        cat_re = re.compile(
            r"(?:category|type).*?(?:changed|set).*?(Domain|Private|Public|Identifying)",
            re.IGNORECASE,
        )
        ident_re = re.compile(r"(?:identifying|identification|NLA)", re.IGNORECASE)
        for _src, line in self.matched_lines:
            if ident_re.search(line):
                info["identifying_events"] += 1
            m = cat_re.search(line)
            if m:
                cat = m.group(1)
                info["categories_seen"][cat] = info["categories_seen"].get(cat, 0) + 1
                info["reidentifications"] += 1
        return info if info["reidentifications"] > 0 or info["identifying_events"] > 0 else {}

    def net004_summary_text(self) -> str:
        if not self._net004_config:
            return ""
        c = self._net004_config
        parts = [
            f"  NetworkProfile Re-Identification Analysis:",
            f"    Total re-identification events: {c['identifying_events']}",
            f"    Category transitions detected:  {c['reidentifications']}",
        ]
        for cat, count in sorted(c.get("categories_seen", {}).items(), key=lambda x: -x[1]):
            parts.append(f"      {cat}: {count} occurrences")
        if c.get("categories_seen", {}).get("Public", 0) > 0:
            parts.append("    WARNING: Public category seen — Windows Firewall public profile may block Zscaler tunnel traffic")
        return "\n".join(parts)

    def net004_summary_html(self) -> str:
        if not self._net004_config:
            return ""
        c = self._net004_config
        cat_rows = ""
        for cat, count in sorted(c.get("categories_seen", {}).items(), key=lambda x: -x[1]):
            badge = ' <span style="color:#e74c3c;font-weight:bold;">⚠ FIREWALL RISK</span>' if cat == "Public" else ""
            cat_rows += f"<tr><td>{_escape(cat)}{badge}</td><td>{count}</td></tr>"
        return f"""
        <div class="domain-section">
          <details open>
            <summary>NetworkProfile — Re-Identification Cycling</summary>
            <div style="margin-bottom:8px;">
              <span style="font-size:0.92em;">
                <strong>{c['identifying_events']}</strong> identification events &nbsp;|&nbsp;
                <strong>{c['reidentifications']}</strong> category transitions
              </span>
            </div>
            <table class="domain-table" style="margin-top:4px;">
              <thead><tr><th>Network Category</th><th>Times Assigned</th></tr></thead>
              <tbody>{cat_rows}</tbody>
            </table>
          </details>
        </div>
        """

    # ── NCSI-001: Connectivity oscillation extractor ──

    def _extract_ncsi001_details(self) -> Dict:
        """Parse NCSI connectivity state changes."""
        info: Dict = {
            "state_changes": 0,
            "probe_failures": 0,
            "probe_successes": 0,
            "not_connected_events": 0,
        }
        fail_re = re.compile(r"(?:fail|not available|not connected|lost)", re.IGNORECASE)
        success_re = re.compile(r"(?:succeed|available|connected|restored)", re.IGNORECASE)
        for _src, line in self.matched_lines:
            info["state_changes"] += 1
            if fail_re.search(line):
                info["probe_failures"] += 1
                info["not_connected_events"] += 1
            elif success_re.search(line):
                info["probe_successes"] += 1
        return info if info["state_changes"] > 0 else {}

    def ncsi001_summary_text(self) -> str:
        if not self._ncsi001_config:
            return ""
        c = self._ncsi001_config
        parts = [
            f"  NCSI Connectivity Oscillation:",
            f"    Total state changes:   {c['state_changes']}",
            f"    Probe failures:        {c['probe_failures']}",
            f"    Probe successes:       {c['probe_successes']}",
            f"    Not-connected events:  {c['not_connected_events']}",
        ]
        if c['state_changes'] > 0:
            fail_pct = c['probe_failures'] * 100 // c['state_changes']
            parts.append(f"    Failure rate:          {fail_pct}%")
        return "\n".join(parts)

    def ncsi001_summary_html(self) -> str:
        if not self._ncsi001_config:
            return ""
        c = self._ncsi001_config
        fail_pct = c['probe_failures'] * 100 // max(1, c['state_changes'])
        color = "#e74c3c" if fail_pct > 30 else "#f39c12" if fail_pct > 10 else "#27ae60"
        return f"""
        <div class="domain-section">
          <details open>
            <summary>NCSI — Connectivity Status Oscillation</summary>
            <div style="margin-bottom:8px;">
              <span style="font-size:0.92em;">
                <strong>{c['state_changes']}</strong> state changes &nbsp;|&nbsp;
                <strong style="color:{color};">{fail_pct}%</strong> failure rate
              </span>
            </div>
            <table class="domain-table" style="margin-top:4px;">
              <thead><tr><th>Metric</th><th>Count</th></tr></thead>
              <tbody>
                <tr><td>Probe Failures</td><td>{c['probe_failures']}</td></tr>
                <tr><td>Probe Successes</td><td>{c['probe_successes']}</td></tr>
                <tr><td>Not-Connected Events</td><td>{c['not_connected_events']}</td></tr>
              </tbody>
            </table>
          </details>
        </div>
        """

    # ── Timestamp stripping regex for deduplication ──
    _TS_STRIP_RE = re.compile(
        r'^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+\([^)]*\)\[\d+:\d+\]\s*\w{3}\s*'
        r'|^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\S*\s*'
        r'|^\[\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}[^\]]*\]\s*'
    )

    def _build_evidence_summary(self) -> Dict:
        """Build a generic evidence breakdown for any finding.

        Returns a dict with:
          signal_breakdown: list of {label, count, pct} per pattern
          unique_messages:  list of {msg, count} deduplicated matched lines
        """
        patterns = self.issue_def.get("patterns", [])

        # ── Signal breakdown: re-match sampled lines against each pattern ──
        # Use literal hints for fast matching, fall back to regex
        compiled = []
        for pat_str in patterns:
            hint = _extract_literal_hint(pat_str)
            try:
                pat_re = re.compile(pat_str) if not hint else None
            except re.error:
                pat_re = None
            compiled.append((pat_str, hint, pat_re))

        signal_counts = [0] * len(patterns)
        # Sample for performance — up to 2000 lines
        sample = self.matched_lines if len(self.matched_lines) <= 2000 else (
            self.matched_lines[:1000] + self.matched_lines[-1000:]
        )
        for _src, line in sample:
            for i, (pat_str, hint, pat_re) in enumerate(compiled):
                if hint:
                    if hint in line:
                        signal_counts[i] += 1
                elif pat_re and pat_re.search(line):
                    signal_counts[i] += 1

        total_sampled = len(sample)
        signal_breakdown = []
        for i, (pat_str, hint, _) in enumerate(compiled):
            if signal_counts[i] == 0:
                continue
            label = hint if hint else pat_str
            # Truncate long labels
            if len(label) > 65:
                label = label[:62] + "…"
            pct = (signal_counts[i] * 100) // total_sampled if total_sampled else 0
            signal_breakdown.append({
                "label": label, "count": signal_counts[i], "pct": pct,
            })
        signal_breakdown.sort(key=lambda x: -x["count"])

        # ── Unique messages: strip timestamp, deduplicate ──
        msg_counts: Dict[str, int] = {}
        for _src, line in sample:
            clean = self._TS_STRIP_RE.sub("", line).strip()
            if not clean:
                clean = line.strip()
            # Further normalize: collapse whitespace, truncate
            clean = re.sub(r'\s+', ' ', clean)
            if len(clean) > 200:
                clean = clean[:197] + "…"
            msg_counts[clean] = msg_counts.get(clean, 0) + 1
        unique_messages = sorted(msg_counts.items(), key=lambda x: -x[1])[:15]

        return {
            "signal_breakdown": signal_breakdown,
            "unique_messages": [{"msg": m, "count": c} for m, c in unique_messages],
            "total_sampled": total_sampled,
        }

    def evidence_summary_text(self) -> str:
        """Render generic evidence breakdown as plain text."""
        if not self._evidence:
            return ""
        ev = self._evidence
        parts = []

        if ev["signal_breakdown"]:
            parts.append("  Detected Signals:")
            for s in ev["signal_breakdown"]:
                bar = "█" * max(1, s["pct"] // 5)
                parts.append(f"    {s['count']:>6,}x  {bar:<20s}  {s['label']}")

        if ev["unique_messages"]:
            parts.append("")
            parts.append(f"  Unique Log Patterns ({len(ev['unique_messages'])} of {ev['total_sampled']:,} sampled):")
            for m in ev["unique_messages"][:8]:
                parts.append(f"    {m['count']:>5,}x  {m['msg']}")

        return "\n".join(parts)

    def evidence_summary_html(self) -> str:
        """Render generic evidence breakdown as an HTML section."""
        if not self._evidence:
            return ""
        ev = self._evidence
        if not ev["signal_breakdown"] and not ev["unique_messages"]:
            return ""

        # Signal breakdown table
        signal_rows = ""
        if ev["signal_breakdown"]:
            for s in ev["signal_breakdown"]:
                bar_w = max(2, min(s["pct"], 100))
                signal_rows += (
                    f'<tr><td style="white-space:nowrap;"><code>{_escape(s["label"])}</code></td>'
                    f'<td style="text-align:right;font-weight:bold;">{s["count"]:,}</td>'
                    f'<td style="width:40%;"><div style="background:#3498db;height:10px;'
                    f'border-radius:3px;width:{bar_w}%;opacity:0.7;"></div></td></tr>'
                )

        # Unique messages
        msg_rows = ""
        if ev["unique_messages"]:
            for m in ev["unique_messages"][:10]:
                msg_rows += (
                    f'<tr><td style="text-align:right;font-weight:bold;width:60px;">{m["count"]:,}x</td>'
                    f'<td><code style="font-size:0.85em;word-break:break-all;">{_escape(m["msg"])}</code></td></tr>'
                )

        signal_html = ""
        if signal_rows:
            signal_html = f"""
            <div style="margin-bottom:10px;">
              <strong>Detected Signals</strong>
              <table class="domain-table" style="margin-top:4px;">
                <thead><tr><th>Signal</th><th>Count</th><th>Frequency</th></tr></thead>
                <tbody>{signal_rows}</tbody>
              </table>
            </div>
            """

        msg_html = ""
        if msg_rows:
            msg_html = f"""
            <div>
              <strong>Unique Log Patterns</strong>
              <span style="color:#8892a4;font-size:0.85em;">({len(ev['unique_messages'])} distinct of {ev['total_sampled']:,} sampled)</span>
              <table class="domain-table" style="margin-top:4px;">
                <tbody>{msg_rows}</tbody>
              </table>
            </div>
            """

        return f"""
        <div class="domain-section">
          <details>
            <summary>Evidence Breakdown</summary>
            {signal_html}
            {msg_html}
          </details>
        </div>
        """

    def domain_summary_text(self) -> str:
        """Render domain summary as plain text."""
        if not self._domain_counts:
            return ""
        sorted_domains = sorted(self._domain_counts.items(), key=lambda x: -x[1])

        parts = []
        if self.id == "ZPA-004":
            total_hits = sum(c for _, c in sorted_domains)
            broker_str = ", ".join(self._broker_ips) if self._broker_ips else "unknown"
            parts.append(f"  ZPA App Segment Gaps — {len(sorted_domains)} unique domains, {total_hits:,} rejections (broker: {broker_str})")
            # Categorize
            categorized: Dict[str, list] = {}
            uncategorized = []
            for domain, count in sorted_domains:
                placed = False
                for cat_name, patterns in self._ZPA_DOMAIN_CATEGORIES:
                    if any(p in domain for p in patterns):
                        categorized.setdefault(cat_name, []).append((domain, count))
                        placed = True
                        break
                if not placed:
                    uncategorized.append((domain, count))
            if uncategorized:
                categorized["Other / Uncategorized"] = uncategorized
            cat_order = [c for c, _ in self._ZPA_DOMAIN_CATEGORIES] + ["Other / Uncategorized"]
            for cat in cat_order:
                if cat not in categorized:
                    continue
                domains = categorized[cat]
                cat_total = sum(c for _, c in domains)
                parts.append(f"  [{cat}] ({len(domains)} domains, {cat_total:,} hits)")
                for domain, count in domains:
                    types = self._domain_types.get(domain, {})
                    type_str = " ".join(f"{t}:{n}" for t, n in sorted(types.items())) if types else ""
                    parts.append(f"    {count:>6,}x  {domain}  {type_str}")
        elif self.id == "DNS-001":
            parts.append(f"  DNS Failure Domains ({len(sorted_domains)} unique domains):")
            for domain, count in sorted_domains:
                parts.append(f"    {count:>6,}x  {domain}")
        elif self.id == "ZDX-001":
            parts.append(f"  ZDX DNS Failure Domains ({len(sorted_domains)} unique domains):")
            for domain, count in sorted_domains:
                parts.append(f"    {count:>6,}x  {domain}")
        elif self.id == "DNS-003":
            parts.append(f"  PAC/Gateway DNS Failure Domains ({len(sorted_domains)} unique domains):")
            for domain, count in sorted_domains:
                parts.append(f"    {count:>6,}x  {domain}")
        else:
            parts.append(f"  Affected Domains ({len(sorted_domains)}):")
            for domain, count in sorted_domains:
                parts.append(f"    {count:>6,}x  {domain}")
        return "\n".join(parts)

    def domain_summary_html(self) -> str:
        """Render domain summary as HTML."""
        if not self._domain_counts:
            return ""
        sorted_domains = sorted(self._domain_counts.items(), key=lambda x: -x[1])

        # ZPA-004 gets a categorized view
        if self.id == "ZPA-004":
            return self._zpa004_domain_summary_html(sorted_domains)

        if self.id == "DNS-001":
            title = f"DNS Failure Domains ({len(sorted_domains)} unique domains)"
        elif self.id == "ZDX-001":
            title = f"ZDX DNS Failure Domains ({len(sorted_domains)} unique domains)"
        elif self.id == "DNS-003":
            title = f"PAC/Gateway DNS Failure Domains ({len(sorted_domains)} unique domains)"
        else:
            title = f"Affected Domains ({len(sorted_domains)})"

        rows = ""
        for domain, count in sorted_domains:
            bar_pct = min(100, (count / sorted_domains[0][1]) * 100) if sorted_domains[0][1] > 0 else 0
            rows += (
                f'<tr>'
                f'<td class="domain-name"><code>{_escape(domain)}</code></td>'
                f'<td class="domain-count">{count:,}</td>'
                f'<td class="domain-bar-cell"><div class="domain-bar" style="width:{bar_pct:.0f}%"></div></td>'
                f'</tr>'
            )

        return f"""
        <div class="domain-section">
          <details open>
            <summary>{title}</summary>
            <div class="domain-table-wrap">
              <table class="domain-table">
                <thead><tr><th>Domain</th><th>Count</th><th></th></tr></thead>
                <tbody>{rows}</tbody>
              </table>
            </div>
          </details>
        </div>
        """

    def _zpa004_domain_summary_html(self, sorted_domains: list) -> str:
        """Render ZPA-004 domain summary with categorization and record types."""
        total_hits = sum(c for _, c in sorted_domains)
        broker_str = ", ".join(self._broker_ips) if self._broker_ips else "unknown"

        # Categorize domains
        categorized: Dict[str, list] = {}
        uncategorized = []
        for domain, count in sorted_domains:
            placed = False
            for cat_name, patterns in self._ZPA_DOMAIN_CATEGORIES:
                if any(p in domain for p in patterns):
                    categorized.setdefault(cat_name, []).append((domain, count))
                    placed = True
                    break
            if not placed:
                uncategorized.append((domain, count))
        if uncategorized:
            categorized["Other / Uncategorized"] = uncategorized

        # Build the HTML
        parts = []
        parts.append(f'<div class="domain-section">')
        parts.append(f'<details open>')
        parts.append(
            f'<summary>ZPA App Segment Gaps — {len(sorted_domains)} unique domains, '
            f'{total_hits:,} total rejections (broker: {_escape(broker_str)})</summary>'
        )

        # Category breakdown
        cat_order = [c for c, _ in self._ZPA_DOMAIN_CATEGORIES] + ["Other / Uncategorized"]
        for cat in cat_order:
            if cat not in categorized:
                continue
            domains = categorized[cat]
            cat_total = sum(c for _, c in domains)
            sev = "🔴" if cat in ("Corporate VPN Infrastructure", "Corporate PAC/Proxy", "Kerberos / Active Directory") else "🟡"
            parts.append(f'<div style="margin:8px 0 4px 0;font-weight:bold;">'
                         f'{sev} {_escape(cat)} ({len(domains)} domains, {cat_total:,} hits)</div>')
            parts.append('<div class="domain-table-wrap"><table class="domain-table">')
            parts.append('<thead><tr><th>Domain</th><th>Type</th><th>Count</th><th></th></tr></thead><tbody>')
            max_count = domains[0][1] if domains else 1
            for domain, count in domains:
                types = self._domain_types.get(domain, {})
                type_str = " / ".join(f"{t}:{n}" for t, n in sorted(types.items())) if types else "—"
                bar_pct = min(100, (count / max_count) * 100) if max_count > 0 else 0
                parts.append(
                    f'<tr>'
                    f'<td class="domain-name"><code>{_escape(domain)}</code></td>'
                    f'<td style="font-size:0.85em;color:#888;">{_escape(type_str)}</td>'
                    f'<td class="domain-count">{count:,}</td>'
                    f'<td class="domain-bar-cell"><div class="domain-bar" style="width:{bar_pct:.0f}%"></div></td>'
                    f'</tr>'
                )
            parts.append('</tbody></table></div>')

        parts.append('</details></div>')
        return "\n".join(parts)

    def event_sections_text(self) -> str:
        """Render event sections as plain text."""
        parts: List[str] = []
        section_labels = {
            "initial": "Initial Events (start of issue)",
            "middle": "Mid-Timeline Events",
            "peak": "Peak Burst Events (highest activity)",
            "final": "Recent Events (end of timeline)",
            "no_timestamp": "Events Without Timestamps",
        }
        for key in ("initial", "middle", "peak", "final", "no_timestamp"):
            entries = self._event_sections.get(key, [])
            if not entries:
                continue
            label = section_labels.get(key, key)
            parts.append(f"  ── {label} ({len(entries)} lines) ──")
            for src, line, ts in entries:
                ts_str = ts.strftime("%Y-%m-%d %H:%M:%S") if ts else "                   "
                src_short = os.path.basename(src) if src else ""
                # Truncate long lines but show substantially more than before
                display_line = line[:300]
                parts.append(f"    [{ts_str}] {display_line}")
            parts.append("")
        return "\n".join(parts)

    def event_sections_html(self) -> str:
        """Render event sections as HTML."""
        parts: List[str] = []
        section_labels = {
            "initial": ("Initial Events", "start of issue"),
            "middle": ("Mid-Timeline Events", "middle of timeline"),
            "peak": ("Peak Burst Events", "highest activity period"),
            "final": ("Recent Events", "end of timeline"),
            "no_timestamp": ("Events Without Timestamps", "context lines"),
        }
        has_any = any(self._event_sections.get(k) for k in section_labels)
        if not has_any:
            return '<p><em>No log lines available</em></p>'

        for key in ("initial", "middle", "peak", "final", "no_timestamp"):
            entries = self._event_sections.get(key, [])
            if not entries:
                continue
            label, sublabel = section_labels.get(key, (key, ""))
            section_class = f"evt-section evt-{key}"
            parts.append(f'<details open class="{section_class}">')
            parts.append(f'<summary><strong>{label}</strong> <span class="evt-sublabel">— {sublabel} ({len(entries)} lines)</span></summary>')
            parts.append('<div class="evt-lines">')
            for src, line, ts in entries:
                ts_str = ts.strftime("%Y-%m-%d %H:%M:%S") if ts else ""
                src_short = os.path.basename(src) if src else ""
                ts_html = f'<span class="evt-ts">{_escape(ts_str)}</span>' if ts_str else ''
                parts.append(
                    f'<div class="evt-line">'
                    f'{ts_html}'
                    f'<code>{_escape(line[:500])}</code>'
                    f'<span class="evt-src">{_escape(src_short)}</span>'
                    f'</div>'
                )
            parts.append('</div></details>')
        return "\n".join(parts)

    def to_dict(self) -> Dict:
        sections_dict = {}
        for key, entries in self._event_sections.items():
            sections_dict[key] = [
                {"source": src, "line": line, "timestamp": ts.isoformat() if ts else None}
                for src, line, ts in entries
            ]
        # Recovery state — set by analysis.py via setattr; surface it in
        # the JSON export so SIEM / automation consumers can see whether
        # the issue is still active or has self-healed.
        rec_state = getattr(self, "_recovery_state", None)
        rec_at = getattr(self, "_recovery_at", None)
        rec_label = getattr(self, "_recovery_label", None)
        rec_block = None
        if rec_state and rec_state != "unknown":
            rec_block = {
                "state": rec_state,
                "at": rec_at.isoformat() if rec_at else None,
                "label": rec_label or "",
            }
        return {
            "id":          self.id,
            "name":        self.name,
            "severity":    self.severity,
            "category":    self.category,
            "broad_category": self.broad_category,
            "description": self.description,
            "hit_count":   self.hit_count,
            "fixes":       self.fixes,
            "timeline":    self.timeline.to_dict(),
            "event_sections": sections_dict,
            "sample_lines": [
                {"source": src, "line": line}
                for src, line in self.matched_lines[:5]
            ],
            "affected_domains": (
                {domain: count for domain, count in sorted(self._domain_counts.items(), key=lambda x: -x[1])}
                if self._domain_counts else None
            ),
            "recovery": rec_block,
        }

