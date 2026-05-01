"""
Trace event enrichment — converts raw parsed trace events into human-readable
forensic records using the YAML event catalog (detections/trace_events.yaml).

Public API:
    enrich(event)                  — mutate a TraceEvent in-place, filling in
                                     human_description, category, fields, and
                                     (optionally) tags. Safe to call twice.
    enrich_all(analysis)           — walk analysis.events and enrich each one.
    get_category(cat_key)          — look up category metadata (label/icon/color).
    list_known_providers()         — list providers the catalog recognizes.
    register_decoder(name, fn)     — attach a Python payload-decoder plugin.

Decoder plugins receive the raw ``TraceEvent`` and return a dict of fields
that are merged into ``event.fields``. See the stock decoders at the bottom
of this module for examples (wlan_connect, wlan_disconnect, wlan_conn_state,
dns_query_event, dns_response_event, etc.).
"""
from __future__ import annotations

import os
import re
import struct
from typing import Callable, Dict, List, Optional

import yaml

from .paths import _get_active_detections_dir, resolve_detection_file


# ──────────────────────────────────────────────────────────────────────────────
#  Catalog loading
# ──────────────────────────────────────────────────────────────────────────────

_CATALOG: Optional[Dict] = None
_DECODERS: Dict[str, Callable] = {}


def _load_catalog() -> Dict:
    """Load trace_events.yaml from the active detections directory.

    Returns an empty dict if the file is missing or malformed, so callers
    can use this defensively.
    """
    global _CATALOG
    if _CATALOG is not None:
        return _CATALOG
    path = resolve_detection_file("trace_events.yaml")
    if not os.path.isfile(path):
        _CATALOG = {"categories": {}, "providers": {}, "provider_defaults": {}}
        return _CATALOG
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except Exception:
        _CATALOG = {"categories": {}, "providers": {}, "provider_defaults": {}}
        return _CATALOG
    # Normalize: string event IDs get int keys
    providers = data.get("providers") or {}
    for prov_name, prov_events in list(providers.items()):
        if not isinstance(prov_events, dict):
            continue
        fixed = {}
        for k, v in prov_events.items():
            try:
                fixed[int(k)] = v
            except (TypeError, ValueError):
                fixed[k] = v
        providers[prov_name] = fixed
    data["providers"] = providers
    _CATALOG = data
    return _CATALOG


def reset_catalog() -> None:
    """Force-reload the YAML on next access. Used by tests."""
    global _CATALOG
    _CATALOG = None


def get_category(cat_key: str) -> Dict:
    """Return category metadata (label/icon/color/default_severity) for a key."""
    cats = (_load_catalog().get("categories") or {})
    return cats.get(cat_key, {
        "label": cat_key or "Other",
        "icon": "•",
        "color": "#94a3b8",
        "default_severity": "INFO",
    })


def list_known_providers() -> List[str]:
    return sorted((_load_catalog().get("providers") or {}).keys())


# ──────────────────────────────────────────────────────────────────────────────
#  Decoder plugin registry
# ──────────────────────────────────────────────────────────────────────────────


def register_decoder(name: str, fn: Callable) -> None:
    """Register a payload decoder. Called by individual decoder modules at
    import time. `fn` signature: (event) -> Dict[str, object].
    """
    _DECODERS[name] = fn


def get_decoder(name: str) -> Optional[Callable]:
    return _DECODERS.get(name)


# ──────────────────────────────────────────────────────────────────────────────
#  Enrichment
# ──────────────────────────────────────────────────────────────────────────────


def _format_description(template: str, fields: Dict) -> str:
    """Substitute {field_name} placeholders in a description template, falling
    back to "?" for unknown keys."""
    if not template:
        return ""
    try:
        return template.format_map(_SafeDict(fields))
    except Exception:
        return template


class _SafeDict(dict):
    def __missing__(self, key):
        # Return a visible placeholder that renders cleanly in prose.
        # Avoid "?key" because it shows up as ugly noise when the decoder
        # hasn't populated the field yet.
        return "—"


def enrich(event) -> None:
    """Populate event.category, event.human_description, event.fields using
    the YAML catalog. No-op if the catalog doesn't know this (provider, id)
    and the event already has a human_description.
    """
    catalog = _load_catalog()
    providers = catalog.get("providers") or {}
    defaults  = catalog.get("provider_defaults") or {}

    prov_entries = providers.get(event.provider) or {}
    entry = prov_entries.get(event.event_id) if event.event_id else None

    # Fallback for event_id 0 (PCAP-synthetic) — providers like "TCP" / "DNS" / "TLS"
    # only have a {0: {...}} default entry. If there's no literal-0 entry, try
    # the provider default.
    if entry is None and event.event_id == 0 and 0 in prov_entries:
        entry = prov_entries[0]

    # Run any registered decoder first — its output may be referenced by the
    # description template.
    if entry and isinstance(entry, dict):
        decoder_name = entry.get("decoder")
        if decoder_name:
            decoder = get_decoder(decoder_name)
            if decoder:
                try:
                    decoded = decoder(event) or {}
                    if isinstance(decoded, dict):
                        event.fields.update(decoded)
                except Exception:
                    pass

        # Reason-code translation — if the event has a reason/error/status int
        # in fields and the entry has a reason_codes map, translate it.
        rc_map = entry.get("reason_codes")
        if rc_map:
            for key in ("reason", "reason_code", "error", "error_code",
                        "status", "status_code", "rcode", "failure_reason"):
                code = event.fields.get(key)
                if isinstance(code, int) and code in rc_map:
                    event.fields[f"{key}_str"] = rc_map[code]
                    # Also expose the translated value under its base name for
                    # templates: "{failure_reason}" renders the human string.
                    if key in ("failure_reason", "reason", "status", "rcode",
                              "error"):
                        event.fields[key] = rc_map[code]
                    break

        # Resolve category + severity + human description
        cat_key = entry.get("category", "generic")
        event.category = cat_key
        cat_meta = get_category(cat_key)
        sev = entry.get("severity") or cat_meta.get("default_severity") or "INFO"
        # Map severity string → TraceEventLevel if available
        try:
            from .trace_parsers import TraceEventLevel
            sev_map = {
                "CRITICAL": TraceEventLevel.CRITICAL,
                "ERROR":    TraceEventLevel.ERROR,
                "WARNING":  TraceEventLevel.WARNING,
                "INFO":     TraceEventLevel.INFO,
                "VERBOSE":  TraceEventLevel.VERBOSE,
            }
            new_level = sev_map.get(sev.upper() if isinstance(sev, str) else "")
            if new_level is not None:
                event.level = new_level
        except ImportError:
            pass

        if entry.get("name"):
            event.event_name = entry["name"]
        desc_template = entry.get("description") or ""
        event.human_description = _format_description(desc_template, event.fields)
        return

    # Unknown (provider, event_id) — apply provider-level default, with
    # optional content-based rule matching for providers flagged as
    # `use_content_rules: true` (primarily Cisco Secure Client text exports).
    pd = defaults.get(event.provider) or {}
    if pd:
        event.category = pd.get("category", "generic")
        prefix = pd.get("name_prefix") or event.provider
        # Content-based match: ALWAYS scan when the provider is flagged, even if
        # the parser already set a tentative human_description — the content
        # rule usually provides a crisper headline and proper severity.
        if pd.get("use_content_rules"):
            rule_hit = _match_content_rule(event, catalog)
            if rule_hit:
                event.category = rule_hit.get("category", event.category)
                _apply_severity(event, rule_hit.get("severity"))
                if rule_hit.get("headline"):
                    event.event_name = rule_hit["headline"]
                    # Preserve the parser's original payload string as extra
                    # context in human_description when the rule only supplies
                    # a headline (no description template).
                    desc = rule_hit.get("description") or rule_hit.get("headline")
                    rendered = _format_description(desc, event.fields)
                    if event.human_description and event.human_description != rendered:
                        event.human_description = f"{rendered} — {event.human_description}"
                    else:
                        event.human_description = rendered
                return
        # Default case — use parser's headline if it looks useful; otherwise
        # fall back to prefix + event_id.
        if not event.human_description:
            if event.event_id:
                event.human_description = f"{prefix} {event.event_id}"
            else:
                event.human_description = event.event_name or prefix
        return

    # No provider in catalog either — still try content rules (global fallback)
    event.category = event.category or "generic"
    rule_hit = _match_content_rule(event, catalog)
    if rule_hit:
        event.category = rule_hit.get("category", event.category)
        _apply_severity(event, rule_hit.get("severity"))
        if rule_hit.get("headline"):
            event.event_name = rule_hit["headline"]
        desc = rule_hit.get("description") or rule_hit.get("headline") or ""
        rendered = _format_description(desc, event.fields)
        if event.human_description and event.human_description != rendered:
            event.human_description = f"{rendered} — {event.human_description}"
        else:
            event.human_description = rendered
        return

    if not event.human_description:
        event.human_description = event.event_name or f"Event {event.event_id}"


def _match_content_rule(event, catalog: Dict) -> Optional[Dict]:
    """Scan the event's message (and name) against catalog content_rules.
    Returns the first matching rule dict, or None."""
    rules = catalog.get("content_rules") or []
    if not rules:
        return None
    haystack = (event.message or "") + "\n" + (event.event_name or "")
    for rule in rules:
        pat = rule.get("pattern")
        if not pat:
            continue
        try:
            if re.search(pat, haystack, re.IGNORECASE | re.MULTILINE):
                return rule
        except re.error:
            continue
    return None


def _apply_severity(event, sev) -> None:
    if not sev:
        return
    try:
        from .trace_parsers import TraceEventLevel
        sev_map = {
            "CRITICAL": TraceEventLevel.CRITICAL, "ERROR": TraceEventLevel.ERROR,
            "WARNING": TraceEventLevel.WARNING, "INFO": TraceEventLevel.INFO,
            "VERBOSE": TraceEventLevel.VERBOSE,
        }
        new_level = sev_map.get(sev.upper() if isinstance(sev, str) else "")
        if new_level is not None:
            event.level = new_level
    except ImportError:
        pass


def enrich_all(analysis) -> int:
    """Walk a TraceAnalysis, enrich each event. Returns count enriched."""
    if not analysis or not getattr(analysis, "events", None):
        return 0
    n = 0
    for ev in analysis.events:
        try:
            enrich(ev)
            n += 1
        except Exception:
            continue
    return n


# ──────────────────────────────────────────────────────────────────────────────
#  Stock payload decoders
#
#  Each decoder takes a TraceEvent and returns a dict of extracted fields.
#  Decoders are best-effort — on any parse failure they return an empty dict
#  and the enrichment still produces a useful (if less detailed) description.
# ──────────────────────────────────────────────────────────────────────────────


def _utf16_strings(payload: bytes, min_len: int = 3) -> List[str]:
    """Extract printable UTF-16LE strings from a binary blob."""
    if not payload:
        return []
    out = []
    # Quick decode attempt — WLAN ETW payloads are mostly UTF-16LE
    try:
        text = payload.decode("utf-16-le", errors="ignore")
    except Exception:
        return []
    for m in re.finditer(r"[\x20-\x7e]{%d,}" % min_len, text):
        s = m.group(0).strip()
        if s:
            out.append(s)
    return out


def _extract_mac(strings: List[str]) -> str:
    """Find a BSSID-shaped string in a list of printable strings."""
    for s in strings:
        m = re.search(r"\b([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})\b", s)
        if m:
            return m.group(1).upper()
    return ""


def _decode_wlan_connect(event) -> Dict:
    strings = _utf16_strings(event.raw_payload)
    ssid = ""
    for s in strings:
        # Pick the first string that looks like an SSID (printable, not MAC)
        if 1 <= len(s) <= 32 and not re.match(r"^[0-9A-Fa-f:-]+$", s):
            ssid = s
            break
    return {
        "ssid":      ssid,
        "bssid":     _extract_mac(strings),
        "auth_type": _find_token(strings, r"WPA2|WPA3|WPA|OPEN|WEP|802\.1X|PSK") or "?",
        "cipher":    _find_token(strings, r"AES|CCMP|GCMP|TKIP|WEP") or "?",
    }


register_decoder("wlan_connect", _decode_wlan_connect)


def _decode_wlan_disconnect(event) -> Dict:
    strings = _utf16_strings(event.raw_payload)
    # Reason code is typically a uint32 at a fixed offset in the binary payload.
    # Attempt to find it if the payload is long enough.
    reason = None
    if len(event.raw_payload) >= 4:
        try:
            reason = struct.unpack_from("<I", event.raw_payload, 0)[0]
            if reason > 100000:
                # Probably not a reason code — scan for smaller int at end
                reason = struct.unpack_from("<I", event.raw_payload, -4)[0]
                if reason > 100000:
                    reason = None
        except Exception:
            reason = None
    return {
        "ssid":   _find_first_printable(strings, exclude_mac=True),
        "bssid":  _extract_mac(strings),
        "reason": reason if reason is not None else 0,
    }


register_decoder("wlan_disconnect", _decode_wlan_disconnect)


def _decode_wlan_roam(event) -> Dict:
    strings = _utf16_strings(event.raw_payload)
    macs = re.findall(r"\b([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})\b",
                      " ".join(strings))
    return {
        "ssid": _find_first_printable(strings, exclude_mac=True),
        "old_bssid": macs[0].upper() if len(macs) >= 1 else "?",
        "new_bssid": macs[1].upper() if len(macs) >= 2 else (macs[0].upper() if macs else "?"),
    }


register_decoder("wlan_roam", _decode_wlan_roam)


def _decode_wlan_assoc(event) -> Dict:
    strings = _utf16_strings(event.raw_payload)
    return {
        "ssid":  _find_first_printable(strings, exclude_mac=True),
        "bssid": _extract_mac(strings),
    }


register_decoder("wlan_assoc", _decode_wlan_assoc)


def _decode_wlan_conn_state(event) -> Dict:
    """Extract signal % and RSSI from Connection-State (20014) payload."""
    signal_pct = -1
    rssi_dbm = 0
    pl = event.raw_payload
    if len(pl) >= 2:
        try:
            # Signal % typically at end of payload as uint16 little-endian
            val = struct.unpack_from("<H", pl, max(0, len(pl) - 2))[0]
            if 0 <= val <= 100:
                signal_pct = val
        except Exception:
            pass
    if len(pl) >= 4:
        try:
            # RSSI may be signed int32
            val = struct.unpack_from("<i", pl, max(0, len(pl) - 4))[0]
            if -120 < val < 0:
                rssi_dbm = val
        except Exception:
            pass
    return {"signal_pct": signal_pct, "rssi_dbm": rssi_dbm}


register_decoder("wlan_conn_state", _decode_wlan_conn_state)


def _decode_wlan_roam_decision(event) -> Dict:
    """Extract old/new RSSI from Roam-Decision (20025) payload."""
    pl = event.raw_payload
    old_rssi = 0
    new_rssi = 0
    if len(pl) >= 8:
        try:
            old_rssi = struct.unpack_from("<i", pl, 0)[0]
            new_rssi = struct.unpack_from("<i", pl, 4)[0]
        except Exception:
            pass
    strings = _utf16_strings(pl)
    return {"old_rssi": old_rssi, "new_rssi": new_rssi,
            "new_bssid": _extract_mac(strings) or "?"}


register_decoder("wlan_roam_decision", _decode_wlan_roam_decision)


def _decode_wlan_scan(event) -> Dict:
    strings = _utf16_strings(event.raw_payload)
    # Scan type: passive | active | one-shot
    return {"scan_type": _find_token(strings, r"passive|active|one.?shot") or "?"}


register_decoder("wlan_scan", _decode_wlan_scan)


def _decode_dns_query_event(event) -> Dict:
    """Pull query name + type from a DNS-Client event message / payload.

    DNS-Client ETW events typically carry the query name as a null-terminated
    UTF-16LE string and the type code as a uint16. Event messages (when
    rendered by an EVTX parser) often include the name in readable form.
    """
    # Try message first (EVTX case)
    msg = event.message or ""
    name = ""
    qtype = ""
    rcode = None
    m = re.search(r"QueryName:\s*([^\s,;|]+)", msg, re.IGNORECASE)
    if m:
        name = m.group(1).strip(".")
    else:
        strings = _utf16_strings(event.raw_payload)
        for s in strings:
            if re.match(r"^[\w.-]+\.[a-z]{2,}$", s, re.IGNORECASE):
                name = s
                break
    m = re.search(r"QueryType:\s*(\w+)", msg, re.IGNORECASE)
    if m:
        qtype = m.group(1)
    m = re.search(r"(?:QueryStatus|Rcode):\s*(\d+)", msg, re.IGNORECASE)
    if m:
        try: rcode = int(m.group(1))
        except ValueError: pass
    out = {"query_name": name or "?", "query_type": qtype or "?"}
    if rcode is not None:
        out["rcode"] = rcode
    return out


register_decoder("dns_query_event", _decode_dns_query_event)


def _decode_dns_response_event(event) -> Dict:
    out = _decode_dns_query_event(event)
    # Try to pull an answer count and ttl from message text
    msg = event.message or ""
    m = re.search(r"AnswerCount:\s*(\d+)", msg, re.IGNORECASE)
    if m:
        try: out["answer_count"] = int(m.group(1))
        except ValueError: pass
    return out


register_decoder("dns_response_event", _decode_dns_response_event)


# ──────────────────────────────────────────────────────────────────────────────
#  Small string helpers
# ──────────────────────────────────────────────────────────────────────────────


def _find_first_printable(strings: List[str], exclude_mac: bool = False) -> str:
    for s in strings:
        if exclude_mac and re.match(r"^[0-9A-Fa-f:-]+$", s):
            continue
        if 1 <= len(s) <= 64:
            return s
    return "?"


def _find_token(strings: List[str], pattern: str) -> str:
    rx = re.compile(pattern, re.IGNORECASE)
    for s in strings:
        m = rx.search(s)
        if m:
            return m.group(0)
    return ""
