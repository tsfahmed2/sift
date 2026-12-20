"""
Deterministic, structure-preserving PII redaction / pseudonymization for Sift.

When ``--redact`` is enabled, Sift pseudonymizes usernames, email addresses,
IP addresses, MAC addresses, auth tokens/secrets, and absolute local file
paths consistently within a single run (e.g. ``alice@corp.com`` always maps
to ``user-1@redacted.local``, ``10.50.1.22`` always maps to ``10.x.x.1``)
so correlations and debugging remain readable while protecting sensitive
telemetry in HTML/JSON/Markdown reports, LLM requests, and MCP outputs.
"""
from __future__ import annotations

import ipaddress
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple


_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9\-._~+/]+=*")
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b(Authorization\s*[\"']?\s*[:=]\s*[\"']?(?:Basic|Digest|Negotiate|NTLM)\s+)([^\s\"',;&\}]+)"
)
_COOKIE_HEADER_RE = re.compile(r"(?i)\b((?:Set-)?Cookie\s*[\"']?\s*[:=]\s*[\"']?)([^\r\n\"']+)")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")
_SECRET_KV_RE = re.compile(
    r"(?i)\b(api[_-]?key|password|passwd|secret|client[_-]?secret|access[_-]?token|"
    r"refresh[_-]?token|id[_-]?token|session[_-]?id|samlresponse|sig)"
    r"([\"']?\s*[:=]\s*[\"']?)([^\s\"',;&\}]+)"
)
_USER_PATH_UNIX_RE = re.compile(r"(/Users/|/home/)([A-Za-z0-9._-]+)")
_USER_PATH_WIN_RE = re.compile(
    r"([A-Za-z]:(?:\\\\|/|\\)Users(?:\\\\|/|\\))([A-Za-z0-9._-]+(?:\s+[A-Za-z0-9._-]+)?)(?=(?:\\\\|/|\\|[\"'`\s,;)\]]|$))",
    re.IGNORECASE,
)
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
# Matches both full and RFC 5952 `::`-compressed IPv6 literals (validated via ipaddress)
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![:\w])(?:"
    r"(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,7}:"
    r"|:(?::[0-9a-fA-F]{1,4}){1,7}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}"
    r"|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}"
    r"|::(?:ffff(?::0{1,4})?:)?(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)"
    r")(?:%[0-9A-Za-z._-]+)?(?![:\w])"
)

# Non-sensitive / structural IPs preserved so diagnostics stay meaningful
_PRESERVED_IPV4 = {
    "0.0.0.0",
    "127.0.0.1",
    "255.255.255.255",
    "100.64.0.1",
    "100.64.0.6",
}

_ALREADY_REDACTED_IPV4_RE = re.compile(
    r"^(?:10\.x\.(?:x|\d+)\.\d+|192\.168\.x\.\d+|172\.16\.x\.\d+|169\.254\.x\.\d+|100\.64\.x\.\d+"
    r"|203\.0\.113\.\d+|198\.51\.100\.\d+|192\.0\.2\.\d+)$"
)


def _split_any_basename(path: str) -> str:
    """Cross-platform basename handling both POSIX `/` and Windows `\\` separators."""
    cleaned = path.rstrip("/\\")
    if not cleaned:
        return ""
    idx = max(cleaned.rfind("/"), cleaned.rfind("\\"))
    return cleaned[idx + 1:] if idx >= 0 else cleaned


class Redactor:
    """Stateful, deterministic pseudonymizer scoped to a single analysis run."""

    def __init__(self, strip_paths: bool = True) -> None:
        self.strip_paths = strip_paths
        self._emails: Dict[str, str] = {}
        self._users: Dict[str, str] = {}
        self._priv_ipv4: Dict[str, str] = {}
        self._pub_ipv4: Dict[str, str] = {}
        self._ipv6: Dict[str, str] = {}
        self._macs: Dict[str, str] = {}
        self._hosts: Dict[str, str] = {}
        self._known_literals: Dict[str, str] = {}
        self.stats: Dict[str, int] = {
            "emails": 0,
            "users": 0,
            "hosts": 0,
            "ipv4": 0,
            "ipv6": 0,
            "macs": 0,
            "secrets": 0,
            "paths": 0,
        }

    def _tok(self, table: Dict[str, str], raw: str, fmt_or_fn: Any, stat_key: str) -> str:
        key = raw.lower()
        if key not in table:
            idx = len(table) + 1
            table[key] = fmt_or_fn(idx) if callable(fmt_or_fn) else fmt_or_fn.format(idx)
            self.stats[stat_key] = self.stats.get(stat_key, 0) + 1
        return table[key]

    def register_known_identity(self, raw: str, replacement: str) -> None:
        """Register an exact device hostname or username to scrub inside free-text lines."""
        val = (raw or "").strip()
        if len(val) >= 3 and val.lower() not in ("unknown", "localhost", "local", "user", "admin", "root", "system"):
            self._known_literals[val] = replacement

    def redact_hostname(self, host: str) -> str:
        if not host or host.lower() in ("unknown", "localhost") or re.fullmatch(r"host-\d+", host):
            return host
        tok = self._tok(self._hosts, host, "host-{}", "hosts")
        self.register_known_identity(host, tok)
        if "." in host:
            short = host.split(".", 1)[0]
            self.register_known_identity(short, tok)
        return tok

    def redact_path(self, path: str) -> str:
        if not path:
            return path
        if path.startswith("<bundle>/"):
            return path
        if self.strip_paths and (os.path.isabs(path) or "\\" in path or "/" in path):
            base = _split_any_basename(path)
            if base and base != path:
                self.stats["paths"] += 1
                return f"<bundle>/{self.redact_text(base)}"
        return self.redact_text(path)

    @staticmethod
    def _format_priv_ipv4(prefix: str, idx: int) -> str:
        if idx <= 254:
            return f"{prefix}.x.{idx}"
        hi = (idx - 1) // 254
        lo = ((idx - 1) % 254) + 1
        return f"{prefix}.{hi}.{lo}"

    @staticmethod
    def _format_pub_ipv4(idx: int) -> str:
        # Cycle through RFC 5737 documentation blocks before falling back to 203.0.hi.lo
        blocks = ("203.0.113", "198.51.100", "192.0.2")
        block_idx = (idx - 1) // 254
        lo = ((idx - 1) % 254) + 1
        if block_idx < len(blocks):
            return f"{blocks[block_idx]}.{lo}"
        hi = min(255, block_idx)
        return f"203.0.{hi}.{lo}"

    @staticmethod
    def _format_mac(idx: int) -> str:
        b2 = (idx >> 16) & 0xFF
        b1 = (idx >> 8) & 0xFF
        b0 = idx & 0xFF
        return f"02:00:00:{b2:02x}:{b1:02x}:{b0:02x}"

    def _sub_ipv4(self, match: re.Match) -> str:
        ip = match.group(0)
        if ip in _PRESERVED_IPV4 or _ALREADY_REDACTED_IPV4_RE.match(ip):
            return ip
        parts = ip.split(".")
        first = int(parts[0])
        second = int(parts[1])
        is_private = (
            first == 10
            or (first == 172 and 16 <= second <= 31)
            or (first == 192 and second == 168)
            or (first == 169 and second == 254)
            or (first == 100 and 64 <= second <= 127)
        )
        if is_private:
            if first == 10:
                return self._tok(self._priv_ipv4, ip, lambda n: self._format_priv_ipv4("10.x", n), "ipv4")
            if first == 192:
                return self._tok(self._priv_ipv4, ip, lambda n: f"192.168.x.{n}" if n <= 254 else f"192.168.{(n-1)//254}.{((n-1)%254)+1}", "ipv4")
            if first == 172:
                return self._tok(self._priv_ipv4, ip, lambda n: f"172.16.x.{n}" if n <= 254 else f"172.16.{(n-1)//254}.{((n-1)%254)+1}", "ipv4")
            if first == 169:
                return self._tok(self._priv_ipv4, ip, lambda n: f"169.254.x.{n}" if n <= 254 else f"169.254.{(n-1)//254}.{((n-1)%254)+1}", "ipv4")
            return self._tok(self._priv_ipv4, ip, lambda n: f"100.64.x.{n}" if n <= 254 else f"100.64.{(n-1)//254}.{((n-1)%254)+1}", "ipv4")
        return self._tok(self._pub_ipv4, ip, self._format_pub_ipv4, "ipv4")

    def redact_text(self, text: str) -> str:
        if not isinstance(text, str) or not text:
            return text
        out = text

        # 1. Secrets / JWTs / Bearer / Basic Auth / Cookies
        def _sub_bearer(m: re.Match) -> str:
            if "<REDACTED" in m.group(0):
                return m.group(0)
            self.stats["secrets"] += 1
            return m.group(1) + "<REDACTED_TOKEN>"

        out = _BEARER_RE.sub(_sub_bearer, out)

        def _sub_auth_scheme(m: re.Match) -> str:
            if m.group(2).startswith("<REDACTED"):
                return m.group(0)
            self.stats["secrets"] += 1
            return f"{m.group(1)}<REDACTED_AUTH>"

        out = _AUTH_SCHEME_RE.sub(_sub_auth_scheme, out)

        def _sub_cookie(m: re.Match) -> str:
            if "<REDACTED" in m.group(2):
                return m.group(0)
            self.stats["secrets"] += 1
            return f"{m.group(1)}<REDACTED_COOKIE>"

        out = _COOKIE_HEADER_RE.sub(_sub_cookie, out)

        def _sub_jwt(m: re.Match) -> str:
            self.stats["secrets"] += 1
            return "<REDACTED_JWT>"

        out = _JWT_RE.sub(_sub_jwt, out)

        def _sub_secret_kv(m: re.Match) -> str:
            val = m.group(3)
            if val.startswith("<REDACTED") or val.lower() in ("bearer", "basic", "digest", "negotiate", "ntlm", "true", "false", "null", "none", "0", "1"):
                return m.group(0)
            self.stats["secrets"] += 1
            return f"{m.group(1)}{m.group(2)}<REDACTED>"

        out = _SECRET_KV_RE.sub(_sub_secret_kv, out)

        # 2. Emails
        def _sub_email(m: re.Match) -> str:
            raw = m.group(0)
            if raw.endswith("@redacted.local"):
                return raw
            return self._tok(self._emails, raw, "user-{}@redacted.local", "emails")

        out = _EMAIL_RE.sub(_sub_email, out)

        # 3. User home paths
        def _sub_unix_user(m: re.Match) -> str:
            uname = m.group(2)
            if re.fullmatch(r"user-\d+", uname):
                return m.group(0)
            tok = self._tok(self._users, uname, "user-{}", "users")
            self.register_known_identity(uname, tok)
            return m.group(1) + tok

        out = _USER_PATH_UNIX_RE.sub(_sub_unix_user, out)

        def _sub_win_user(m: re.Match) -> str:
            uname = m.group(2)
            if re.fullmatch(r"user-\d+", uname):
                return m.group(0)
            tok = self._tok(self._users, uname, "user-{}", "users")
            self.register_known_identity(uname, tok)
            return m.group(1) + tok

        out = _USER_PATH_WIN_RE.sub(_sub_win_user, out)

        # 4. MAC addresses
        def _sub_mac(m: re.Match) -> str:
            raw = m.group(0)
            if raw.lower().startswith("02:00:00:"):
                return raw
            return self._tok(self._macs, raw, self._format_mac, "macs")

        out = _MAC_RE.sub(_sub_mac, out)

        # 5. IPv6 and IPv4 (run IPv6 before IPv4 so IPv4-mapped IPv6 `::ffff:1.2.3.4` stays intact)
        def _sub_ipv6(m: re.Match) -> str:
            raw = m.group(0)
            if re.fullmatch(r"\d{1,2}:\d{2}:\d{2}", raw):
                return raw
            addr_part = raw.split("%", 1)[0]
            if addr_part.lower().startswith("2001:db8::") or addr_part in ("::1", "::"):
                return raw
            try:
                ipaddress.IPv6Address(addr_part)
            except ValueError:
                return raw
            return self._tok(self._ipv6, raw, lambda n: f"2001:db8::{n:x}", "ipv6")

        out = _IPV6_CANDIDATE_RE.sub(_sub_ipv6, out)
        out = _IPV4_RE.sub(self._sub_ipv4, out)

        # 6. Registered literal device hostnames / usernames
        for lit, repl in self._known_literals.items():
            if lit in out:
                out = re.sub(rf"(?i)\b{re.escape(lit)}\b", repl, out)

        return out

    def redact_lines(self, lines: Iterable[Tuple[str, str]]) -> List[Tuple[str, str]]:
        return [(self.redact_path(src), self.redact_text(line)) for src, line in lines]

    def redact_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.redact_text(obj)
        if isinstance(obj, list):
            return [self.redact_obj(v) for v in obj]
        if isinstance(obj, tuple):
            return tuple(self.redact_obj(v) for v in obj)
        if isinstance(obj, dict):
            out: Dict[Any, Any] = {}
            for k, v in obj.items():
                if k in ("log_directory", "source", "file", "filepath", "path", "file_path") and isinstance(v, str):
                    out[k] = self.redact_path(v)
                elif k == "hostname" and isinstance(v, str):
                    out[k] = self.redact_hostname(v)
                else:
                    out[k] = self.redact_obj(v)
            return out
        return obj

    def redact_findings(self, findings: Iterable[Any]) -> None:
        """Redact matched lines, internal cached sections/windows, and source paths in place."""
        for f in findings:
            if hasattr(f, "matched_lines") and f.matched_lines:
                f.matched_lines = [
                    (self.redact_path(src), self.redact_text(ln))
                    for src, ln in f.matched_lines
                ]
            if hasattr(f, "_source_lines") and isinstance(f._source_lines, dict):
                f._source_lines = {
                    self.redact_path(src): [self.redact_text(ln) for ln in lns]
                    for src, lns in f._source_lines.items()
                }
            if hasattr(f, "source_lines") and isinstance(f.source_lines, dict):
                f.source_lines = {
                    self.redact_path(src): [self.redact_text(ln) for ln in lns]
                    for src, lns in f.source_lines.items()
                }
            if hasattr(f, "_event_sections") and isinstance(f._event_sections, dict):
                f._event_sections = {
                    sec_k: [
                        (self.redact_path(src), self.redact_text(ln), ts)
                        for src, ln, ts in entries
                    ]
                    for sec_k, entries in f._event_sections.items()
                }
            if hasattr(f, "_context_sequences") and isinstance(f._context_sequences, list):
                new_seqs = []
                for seq in f._context_sequences:
                    if isinstance(seq, dict):
                        new_seqs.append({
                            **seq,
                            "source": self.redact_path(str(seq.get("source", ""))),
                            "match_line": self.redact_text(str(seq.get("match_line", ""))),
                            "context": [
                                (self.redact_text(ln), is_m)
                                for ln, is_m in (seq.get("context") or [])
                            ],
                        })
                    else:
                        new_seqs.append(seq)
                f._context_sequences = new_seqs
            if hasattr(f, "_evidence") and isinstance(f._evidence, dict):
                f._evidence = self.redact_obj(f._evidence)
            if hasattr(f, "_broker_ips") and isinstance(f._broker_ips, list):
                f._broker_ips = [self.redact_text(str(ip)) for ip in f._broker_ips]
            if hasattr(f, "sample_lines") and isinstance(f.sample_lines, list):
                new_samples = []
                for item in f.sample_lines:
                    if isinstance(item, tuple) and len(item) == 2:
                        new_samples.append((self.redact_path(item[0]), self.redact_text(item[1])))
                    else:
                        new_samples.append(self.redact_obj(item))
                f.sample_lines = new_samples
            if hasattr(f, "affected_hosts") and isinstance(f.affected_hosts, list):
                f.affected_hosts = [self.redact_text(h) for h in f.affected_hosts]
            if hasattr(f, "_dsl_enrich_data") and f._dsl_enrich_data:
                f._dsl_enrich_data = self.redact_obj(f._dsl_enrich_data)
            if isinstance(getattr(f, "issue_def", None), dict):
                idef = dict(f.issue_def)
                if isinstance(idef.get("name"), str):
                    idef["name"] = self.redact_text(idef["name"])
                if isinstance(idef.get("description"), str):
                    idef["description"] = self.redact_text(idef["description"])
                if isinstance(idef.get("fixes"), list):
                    idef["fixes"] = [self.redact_text(str(x)) for x in idef["fixes"]]
                f.issue_def = idef
            else:
                for attr in ("name", "description"):
                    val = getattr(f, attr, None)
                    if isinstance(val, str):
                        try:
                            setattr(f, attr, self.redact_text(val))
                        except AttributeError:
                            pass
                if isinstance(getattr(f, "fixes", None), list):
                    try:
                        f.fixes = [self.redact_text(str(x)) for x in f.fixes]
                    except AttributeError:
                        pass

    def redact_sysinfo(self, sysinfo: Any) -> None:
        if sysinfo is None:
            return
        if hasattr(sysinfo, "hostname") and sysinfo.hostname:
            sysinfo.hostname = self.redact_hostname(str(sysinfo.hostname))
        if hasattr(sysinfo, "username") and getattr(sysinfo, "username", None):
            raw_user = str(sysinfo.username)
            tok = self._tok(self._users, raw_user, "user-{}", "users")
            self.register_known_identity(raw_user, tok)
            sysinfo.username = tok

    def redact_collector(self, collector: Any) -> None:
        """Redact collected log buffers, file lists, and warnings in place."""
        if collector is None:
            return
        if getattr(collector, "found_log_dir", None):
            collector.found_log_dir = self.redact_path(collector.found_log_dir)
        if getattr(collector, "source_bundle_path", None):
            collector.source_bundle_path = self.redact_path(collector.source_bundle_path)
        if getattr(collector, "log_files", None):
            collector.log_files = [self.redact_path(p) for p in collector.log_files]
        if getattr(collector, "lines", None):
            collector.lines = self.redact_lines(collector.lines)
        if getattr(collector, "unified_lines", None):
            collector.unified_lines = self.redact_lines(collector.unified_lines)
        if getattr(collector, "errors", None):
            collector.errors = [self.redact_text(str(e)) for e in collector.errors]

    def redact_enterprise_config(self, ent_cfg: Any) -> None:
        """Redact auto-detected enterprise domains, PAC URLs, and PAC JS in place."""
        if ent_cfg is None:
            return
        if getattr(ent_cfg, "org_name", ""):
            ent_cfg.org_name = self.redact_hostname(ent_cfg.org_name)
        for list_attr in (
            "ad_domains", "vpn_domains", "corp_domains",
            "pac_urls", "pac_bypass_domains", "pac_always_proxy", "pac_proxy_targets",
        ):
            vals = getattr(ent_cfg, list_attr, None)
            if isinstance(vals, list) and vals:
                setattr(ent_cfg, list_attr, [self.redact_text(str(v)) for v in vals])
        if getattr(ent_cfg, "pac_raw_js", ""):
            ent_cfg.pac_raw_js = self.redact_text(ent_cfg.pac_raw_js)
        if getattr(ent_cfg, "forwarding_profiles", None):
            ent_cfg.forwarding_profiles = self.redact_obj(ent_cfg.forwarding_profiles)

    def redact_traces(
        self,
        trace_analyses: Optional[Iterable[Any]] = None,
        deep_results: Optional[Iterable[Any]] = None,
    ) -> None:
        """Redact parsed binary/text trace events and deep-analysis payloads in place."""
        for tr in trace_analyses or []:
            if hasattr(tr, "file_path") and tr.file_path:
                tr.file_path = self.redact_path(str(tr.file_path))
            if hasattr(tr, "errors") and isinstance(tr.errors, list):
                tr.errors = [self.redact_text(str(e)) for e in tr.errors]
            for ev in getattr(tr, "events", None) or []:
                for attr in ("message", "human_description", "raw_xml"):
                    val = getattr(ev, attr, None)
                    if isinstance(val, str) and val:
                        setattr(ev, attr, self.redact_text(val))
                if hasattr(ev, "fields") and isinstance(ev.fields, dict):
                    ev.fields = self.redact_obj(ev.fields)
            for list_attr in ("dns_queries", "tcp_connections", "tls_handshakes", "wifi_events"):
                items = getattr(tr, list_attr, None)
                if isinstance(items, list) and items:
                    setattr(tr, list_attr, self.redact_obj(items))

        for dr in deep_results or []:
            if hasattr(dr, "file_path") and dr.file_path:
                dr.file_path = self.redact_path(str(dr.file_path))
            for list_attr in ("critical_findings", "warnings"):
                items = getattr(dr, list_attr, None)
                if isinstance(items, list) and items:
                    setattr(dr, list_attr, [self.redact_text(str(x)) for x in items])
            for dp in getattr(dr, "decodable_params", None) or []:
                for attr in ("raw_value", "decoded_value", "source_context"):
                    val = getattr(dp, attr, None)
                    if isinstance(val, str) and val:
                        setattr(dp, attr, self.redact_text(val))
            wifi = getattr(dr, "wifi", None)
            if wifi is not None:
                for attr in ("ssid", "bssid"):
                    val = getattr(wifi, attr, None)
                    if isinstance(val, str) and val:
                        setattr(wifi, attr, self.redact_text(val))
                if hasattr(wifi, "anomalies") and isinstance(wifi.anomalies, list):
                    wifi.anomalies = [self.redact_text(str(a)) for a in wifi.anomalies]

    def redact_run(
        self,
        *,
        sysinfo: Any = None,
        collector: Any = None,
        findings: Optional[Iterable[Any]] = None,
        trace_analyses: Optional[Iterable[Any]] = None,
        deep_results: Optional[Iterable[Any]] = None,
        enterprise_config: Any = None,
    ) -> None:
        """Redact all artifacts of an analysis run in a single coordinated pass."""
        # 1. Register host/user identities first so free-text scrubbing catches them too
        self.redact_sysinfo(sysinfo)
        # 2. Redact collector buffers, findings, traces, and enterprise config
        self.redact_collector(collector)
        if findings is not None:
            self.redact_findings(findings)
        self.redact_traces(trace_analyses, deep_results)
        self.redact_enterprise_config(enterprise_config)
