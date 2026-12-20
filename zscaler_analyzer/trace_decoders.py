"""
In-process decoders for tokens found in trace data (pcap, ETL, EVTX, text
exports). Replaces the old CyberChef-URL-based workflow — the decoded values
are produced here at analysis time and embedded in the report, so the user
never needs to click out to an external site. Pure stdlib by default; uses
`cryptography` if available for richer X.509 parsing.

Scope:
  - Base64   → UTF-8 string (when printable) or hex/binary summary
  - Hex      → UTF-8 string or binary summary
  - URL-encoded (percent-encoded) → decoded text
  - JWT      → header + payload JSON (signature verification not attempted)
  - X.509    → subject / issuer / validity / SAN / key info
  - gzip/zlib → inflated content preview
  - PEM envelope → strips, delegates to the inner encoding

Design rules:
  - No external network calls.
  - No platform-specific libs — works on macOS, Windows, Linux identically.
  - Every decoder returns a uniform ``DecodeResult`` so callers can render
    results the same way regardless of what shape the input had.
  - Defensive: unknown / malformed input returns an explanatory message, not
    an exception.
"""
from __future__ import annotations

import base64
import binascii
import datetime
import gzip
import io
import json
import re
import struct
import urllib.parse
import zlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# ──────────────────────────────────────────────────────────────────────────────
#  PUBLIC DATACLASS
# ──────────────────────────────────────────────────────────────────────────────


@dataclass
class DecodeResult:
    """Result of attempting to decode a single token.

    Fields are designed so a report renderer can show them without special
    casing per encoding:
      encoding     — short label ("Base64", "JWT", "X.509", "URL-encoded", ...)
      ok           — did the decode produce meaningful output?
      decoded      — the decoded payload as a string (JSON-serialized when
                     the source is structured, like JWT or X.509).
      note         — optional human-readable hint about how to read `decoded`
                     (e.g. "JWT — payload JSON follows").
      fields       — structured fields extracted (dict) — present for JWT /
                     X.509 / others; callers can ignore if they only want text.
      raw_truncated_at — if raw was truncated before decoding, index at which
                         truncation happened; 0 means full raw was used.
    """
    encoding: str
    ok: bool
    decoded: str = ""
    note: str = ""
    fields: Dict[str, object] = field(default_factory=dict)
    raw_truncated_at: int = 0


# ──────────────────────────────────────────────────────────────────────────────
#  INDIVIDUAL DECODERS
# ──────────────────────────────────────────────────────────────────────────────


_MAX_DECODE_INPUT = 1 << 20      # 1 MiB hard cap on anything we try to decode
_MAX_DECODE_OUTPUT = 8 * 1024    # 8 KiB max rendered output per token


def _binary_summary(data: bytes) -> str:
    """Render a short human-friendly summary of raw bytes."""
    if not data:
        return "(empty)"
    size = len(data)
    head = data[:32]
    hex_head = head.hex()
    preview = hex_head + (" ..." if size > 32 else "")
    return f"<{size} bytes, hex={preview}>"


def _looks_printable(text: str, min_ratio: float = 0.8) -> bool:
    if not text:
        return False
    printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t")
    return printable / len(text) >= min_ratio


def _truncate(s: str) -> Tuple[str, int]:
    if len(s) <= _MAX_DECODE_OUTPUT:
        return s, 0
    return s[:_MAX_DECODE_OUTPUT], _MAX_DECODE_OUTPUT


def decode_base64(token: str) -> DecodeResult:
    """Decode a Base64 token. Returns ok=False if not valid Base64."""
    if not token or len(token) > _MAX_DECODE_INPUT:
        return DecodeResult(encoding="Base64", ok=False, note="Input too large or empty.")
    # Add padding if missing (base64 must be multiple of 4)
    padded = token + "=" * (-len(token) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError) as e:
        return DecodeResult(encoding="Base64", ok=False, note=f"Invalid Base64: {e}")

    # Try UTF-8 first
    try:
        text = raw.decode("utf-8")
        if _looks_printable(text):
            body, trunc = _truncate(text)
            return DecodeResult(encoding="Base64", ok=True, decoded=body,
                                note="Decoded as UTF-8 text.",
                                raw_truncated_at=trunc)
    except UnicodeDecodeError:
        pass

    # Binary — check for known container signatures
    sig = raw[:4]
    if sig.startswith(b"\x1f\x8b"):
        # gzip inside — recurse
        return decode_gzip(raw)
    if sig.startswith(b"PK"):
        return DecodeResult(encoding="Base64", ok=True,
                            decoded=_binary_summary(raw),
                            note="Decoded to ZIP/archive data (binary).")
    if sig[:2] == b"\x78\x9c" or sig[:2] == b"\x78\xda":
        return decode_zlib(raw)
    # Generic binary summary
    return DecodeResult(encoding="Base64", ok=True,
                        decoded=_binary_summary(raw),
                        note="Decoded to non-UTF8 binary; shown as byte summary.")


def decode_hex(token: str) -> DecodeResult:
    """Decode a hex-encoded string."""
    if not token or len(token) > _MAX_DECODE_INPUT:
        return DecodeResult(encoding="Hex", ok=False, note="Input too large or empty.")
    # Strip whitespace and common separators
    clean = re.sub(r"[\s:\-]", "", token)
    if len(clean) % 2 != 0 or not re.match(r"^[0-9a-fA-F]+$", clean):
        return DecodeResult(encoding="Hex", ok=False, note="Not valid hex.")
    try:
        raw = bytes.fromhex(clean)
    except ValueError as e:
        return DecodeResult(encoding="Hex", ok=False, note=f"Hex decode error: {e}")
    try:
        text = raw.decode("utf-8")
        if _looks_printable(text):
            body, trunc = _truncate(text)
            return DecodeResult(encoding="Hex", ok=True, decoded=body,
                                note="Decoded as UTF-8 text.",
                                raw_truncated_at=trunc)
    except UnicodeDecodeError:
        pass
    return DecodeResult(encoding="Hex", ok=True, decoded=_binary_summary(raw),
                        note="Decoded to non-UTF8 binary; shown as byte summary.")


def decode_url(token: str) -> DecodeResult:
    """Decode a percent-encoded URL string."""
    if not token:
        return DecodeResult(encoding="URL-encoded", ok=False, note="Empty input.")
    try:
        decoded = urllib.parse.unquote(token, errors="replace")
    except Exception as e:
        return DecodeResult(encoding="URL-encoded", ok=False,
                            note=f"URL decode error: {e}")
    body, trunc = _truncate(decoded)
    return DecodeResult(encoding="URL-encoded", ok=True, decoded=body,
                        note="Percent-decoded.", raw_truncated_at=trunc)


def decode_jwt(token: str) -> DecodeResult:
    """Decode a JWT token into {header, payload} JSON (signature not verified)."""
    parts = token.split(".")
    if len(parts) != 3:
        return DecodeResult(encoding="JWT", ok=False,
                            note="Not a JWT (expected 3 dot-separated parts).")

    def _b64url_decode(s: str) -> bytes:
        s_padded = s + "=" * (-len(s) % 4)
        return base64.urlsafe_b64decode(s_padded.encode("ascii"))

    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except (ValueError, binascii.Error, UnicodeDecodeError) as e:
        return DecodeResult(encoding="JWT", ok=False, note=f"JWT parse error: {e}")

    # Human-friendly timestamp hints for common claims
    for key in ("exp", "iat", "nbf", "auth_time"):
        if isinstance(payload.get(key), (int, float)):
            try:
                dt = datetime.datetime.fromtimestamp(
                    payload[key], tz=datetime.timezone.utc,
                ).strftime("%Y-%m-%d %H:%M:%S UTC")
                payload[f"_{key}_utc"] = dt
            except (OSError, ValueError, OverflowError):
                pass

    fields = {"header": header, "payload": payload,
              "signature_bytes": len(parts[2]),
              "alg": header.get("alg", "?"),
              "typ": header.get("typ", "?"),
              "iss": payload.get("iss"),
              "sub": payload.get("sub"),
              "aud": payload.get("aud"),
              "exp_utc": payload.get("_exp_utc"),
              "iat_utc": payload.get("_iat_utc")}
    rendered = json.dumps({"header": header, "payload": payload},
                          indent=2, default=str, ensure_ascii=False)
    body, trunc = _truncate(rendered)
    return DecodeResult(encoding="JWT", ok=True, decoded=body,
                        note=f"Signature ({len(parts[2])} chars) not verified.",
                        fields=fields, raw_truncated_at=trunc)


# ──────────────────────────────────────────────────────────────────────────────
#  X.509 — tries `cryptography` first, falls back to minimal DER parser
# ──────────────────────────────────────────────────────────────────────────────

try:
    from cryptography import x509 as _x509
    from cryptography.hazmat.backends import default_backend as _cbackend
    _HAS_CRYPTO = True
except ImportError:
    _HAS_CRYPTO = False


def _pem_to_der(pem: str) -> Optional[bytes]:
    m = re.search(r"-----BEGIN CERTIFICATE-----\s*(.+?)\s*-----END CERTIFICATE-----",
                  pem, re.DOTALL)
    if not m:
        return None
    try:
        return base64.b64decode(re.sub(r"\s", "", m.group(1)))
    except Exception:
        return None


def decode_x509(pem_or_der: bytes | str) -> DecodeResult:
    """Parse an X.509 cert (PEM string or raw DER bytes). Produces a dict of
    useful fields. Uses `cryptography` when present; otherwise a minimal
    DER walker that extracts subject/issuer/validity."""
    der: Optional[bytes]
    if isinstance(pem_or_der, str):
        der = _pem_to_der(pem_or_der)
        if der is None:
            # Maybe it's base64-only (no BEGIN/END) — try direct decode
            try:
                der = base64.b64decode(re.sub(r"\s", "", pem_or_der))
            except Exception:
                return DecodeResult(encoding="X.509", ok=False,
                                    note="Could not extract DER bytes from input.")
    else:
        der = pem_or_der

    if not der or not der.startswith(b"\x30"):
        return DecodeResult(encoding="X.509", ok=False,
                            note="Input is not DER-encoded (missing 0x30 SEQUENCE tag).")

    if _HAS_CRYPTO:
        try:
            cert = _x509.load_der_x509_certificate(der, _cbackend())
            san = []
            try:
                ext = cert.extensions.get_extension_for_oid(
                    _x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME
                )
                san = [str(n) for n in ext.value]
            except _x509.ExtensionNotFound:
                pass
            fields = {
                "subject": cert.subject.rfc4514_string(),
                "issuer": cert.issuer.rfc4514_string(),
                "serial_hex": format(cert.serial_number, "x"),
                "not_before_utc": cert.not_valid_before_utc.strftime(
                    "%Y-%m-%d %H:%M:%S UTC"),
                "not_after_utc": cert.not_valid_after_utc.strftime(
                    "%Y-%m-%d %H:%M:%S UTC"),
                "signature_algorithm": cert.signature_algorithm_oid._name,
                "san": san,
                "der_size": len(der),
            }
            rendered = json.dumps(fields, indent=2, default=str, ensure_ascii=False)
            body, trunc = _truncate(rendered)
            return DecodeResult(encoding="X.509", ok=True, decoded=body,
                                note="Parsed via `cryptography`.", fields=fields,
                                raw_truncated_at=trunc)
        except Exception as e:
            return DecodeResult(encoding="X.509", ok=False,
                                note=f"`cryptography` parse failed: {e}")

    # Fallback: DER-walking for subject + issuer + validity.
    try:
        subject, issuer, not_before, not_after = _minimal_x509_walk(der)
        fields = {"subject": subject, "issuer": issuer,
                  "not_before": not_before, "not_after": not_after,
                  "der_size": len(der), "parser": "minimal"}
        rendered = json.dumps(fields, indent=2, ensure_ascii=False)
        body, trunc = _truncate(rendered)
        return DecodeResult(encoding="X.509", ok=True, decoded=body,
                            note="Parsed via minimal DER walker (install "
                                 "`cryptography` for richer details).",
                            fields=fields, raw_truncated_at=trunc)
    except Exception as e:
        return DecodeResult(encoding="X.509", ok=False,
                            note=f"DER walk failed: {e}")


def _minimal_x509_walk(der: bytes) -> Tuple[str, str, str, str]:
    """Very small DER walker that pulls subject+issuer+validity out of a cert.

    Not a full ASN.1 parser — just enough to navigate
      Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
      TBSCertificate ::= SEQUENCE { version?, serialNumber, signature, issuer, validity, subject, ... }
    """
    def _read_tlv(buf: bytes, off: int):
        tag = buf[off]
        length_byte = buf[off + 1]
        if length_byte & 0x80 == 0:
            length = length_byte
            header = 2
        else:
            nbytes = length_byte & 0x7F
            length = int.from_bytes(buf[off + 2:off + 2 + nbytes], "big")
            header = 2 + nbytes
        return tag, buf[off + header:off + header + length], off + header + length

    # Strip outer SEQUENCE
    _, outer_body, _ = _read_tlv(der, 0)
    # Strip tbsCertificate SEQUENCE
    _, tbs, _ = _read_tlv(outer_body, 0)

    def _walk_name(buf: bytes) -> str:
        # RFC 5280 Name ::= CHOICE { rdnSequence SEQUENCE OF RelativeDistinguishedName }
        rdns = []
        off = 0
        while off < len(buf):
            tag, rdn_body, off = _read_tlv(buf, off)
            # rdn_body is a SET of AttributeTypeAndValue SEQUENCE
            inner_off = 0
            while inner_off < len(rdn_body):
                _, attr, inner_off = _read_tlv(rdn_body, inner_off)
                # attr = SEQUENCE { OID, value }
                _, _oid, a2 = _read_tlv(attr, 0)
                _, value, _ = _read_tlv(attr, a2)
                try:
                    rdns.append(value.decode("utf-8", errors="replace"))
                except Exception:
                    pass
        return " / ".join(rdns)

    off = 0
    # Optional [0] EXPLICIT version
    tag = tbs[0]
    if tag == 0xA0:
        _, _, off = _read_tlv(tbs, 0)
    # serialNumber
    _, _, off = _read_tlv(tbs, off)
    # signatureAlgorithm
    _, _, off = _read_tlv(tbs, off)
    # issuer
    _, issuer_body, off = _read_tlv(tbs, off)
    issuer_str = _walk_name(issuer_body)
    # validity
    _, validity_body, off = _read_tlv(tbs, off)
    _, nb_val, v2 = _read_tlv(validity_body, 0)
    _, na_val, _ = _read_tlv(validity_body, v2)
    not_before = nb_val.decode("ascii", errors="replace")
    not_after = na_val.decode("ascii", errors="replace")
    # subject
    _, subject_body, _ = _read_tlv(tbs, off)
    subject_str = _walk_name(subject_body)
    return subject_str, issuer_str, not_before, not_after


# ──────────────────────────────────────────────────────────────────────────────
#  gzip / zlib
# ──────────────────────────────────────────────────────────────────────────────


def decode_gzip(raw: bytes) -> DecodeResult:
    try:
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        data = decomp.decompress(raw, _MAX_DECODE_INPUT + 1)
        over_cap = bool(decomp.unconsumed_tail) or len(data) > _MAX_DECODE_INPUT
        if not over_cap:
            tail = decomp.flush(_MAX_DECODE_INPUT + 1 - len(data))
            data += tail
            over_cap = len(data) > _MAX_DECODE_INPUT
        if over_cap:
            data = data[:_MAX_DECODE_INPUT]
    except (OSError, zlib.error) as e:
        return DecodeResult(encoding="gzip", ok=False,
                            note=f"Not valid gzip: {e}")
    cap_suffix = " (capped at 1 MiB)" if over_cap else ""
    try:
        text = data.decode("utf-8")
        if _looks_printable(text):
            body, trunc = _truncate(text)
            return DecodeResult(encoding="gzip", ok=True, decoded=body,
                                note=f"Inflated to UTF-8 ({len(data)} bytes{cap_suffix}).",
                                raw_truncated_at=trunc or (_MAX_DECODE_INPUT if over_cap else 0))
    except UnicodeDecodeError:
        pass
    return DecodeResult(encoding="gzip", ok=True, decoded=_binary_summary(data),
                        note=f"Inflated to binary ({len(data)} bytes{cap_suffix}).")


def decode_zlib(raw: bytes) -> DecodeResult:
    try:
        decomp = zlib.decompressobj()
        data = decomp.decompress(raw, _MAX_DECODE_INPUT + 1)
        over_cap = bool(decomp.unconsumed_tail) or len(data) > _MAX_DECODE_INPUT
        if not over_cap:
            tail = decomp.flush(_MAX_DECODE_INPUT + 1 - len(data))
            data += tail
            over_cap = len(data) > _MAX_DECODE_INPUT
        if over_cap:
            data = data[:_MAX_DECODE_INPUT]
    except zlib.error as e:
        return DecodeResult(encoding="zlib", ok=False,
                            note=f"Not valid zlib: {e}")
    cap_suffix = " (capped at 1 MiB)" if over_cap else ""
    try:
        text = data.decode("utf-8")
        if _looks_printable(text):
            body, trunc = _truncate(text)
            return DecodeResult(encoding="zlib", ok=True, decoded=body,
                                note=f"Inflated to UTF-8 ({len(data)} bytes{cap_suffix}).",
                                raw_truncated_at=trunc or (_MAX_DECODE_INPUT if over_cap else 0))
    except UnicodeDecodeError:
        pass
    return DecodeResult(encoding="zlib", ok=True, decoded=_binary_summary(data),
                        note=f"Inflated to binary ({len(data)} bytes{cap_suffix}).")


# ──────────────────────────────────────────────────────────────────────────────
#  AUTO-DETECT + DECODE IN ONE CALL
# ──────────────────────────────────────────────────────────────────────────────


_JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")
_PEM_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")


def auto_decode(token: str) -> DecodeResult:
    """Sniff the most likely encoding of `token` and dispatch to the right
    decoder. Order matters — JWT and PEM are strictly-shaped, so they win
    over generic Base64 (which also matches). Returns a DecodeResult with
    ok=False if nothing plausible matched.
    """
    if not token:
        return DecodeResult(encoding="unknown", ok=False, note="Empty input.")
    stripped = token.strip()

    if _PEM_CERT_RE.search(stripped):
        return decode_x509(stripped)
    if _JWT_RE.match(stripped):
        return decode_jwt(stripped)
    # Percent-encoding — requires at least one %HH
    if "%" in stripped and re.search(r"%[0-9A-Fa-f]{2}", stripped):
        return decode_url(stripped)
    # Base64 before hex (Base64 matches A-Za-z0-9 which is narrower than hex-only)
    if _BASE64_RE.match(stripped):
        result = decode_base64(stripped)
        if result.ok:
            return result
    if _HEX_RE.match(stripped):
        return decode_hex(stripped)
    return DecodeResult(encoding="unknown", ok=False,
                        note="No encoding signature recognized.")


# ──────────────────────────────────────────────────────────────────────────────
#  TEXT SCANNER — replaces detect_decodable_parameters() in deep_analysis.py
# ──────────────────────────────────────────────────────────────────────────────


# Tokens shorter than this won't be auto-decoded
_MIN_SCAN_TOKEN = 16
# Tokens longer than this aren't scanned for performance
_MAX_SCAN_TOKEN = 16_384
# Common identifier / URL / path tokens to skip (pure ASCII words that look
# like Base64 but are really words / camelCase / snake_case / kebab-case).
_IDENTIFIER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")


def _probably_identifier(token: str) -> bool:
    if not _IDENTIFIER_RE.match(token):
        return False
    has_upper = any(c.isupper() for c in token)
    has_lower = any(c.islower() for c in token)
    has_digit = any(c.isdigit() for c in token)
    # CamelCase / snake_case / kebab-case identifiers are unlikely Base64 intent
    if has_upper and has_lower and not has_digit:
        return True
    if "_" in token or "-" in token:
        return True
    return False


def scan_for_decodables(text: str, context: str = "") -> List[Tuple[str, DecodeResult]]:
    """Pull every plausibly-decodable token out of `text` and actually decode
    them locally. Returns a list of (raw_token, DecodeResult) tuples for
    results where the decode succeeded.
    """
    if not text:
        return []
    results: List[Tuple[str, DecodeResult]] = []
    seen: set = set()  # dedupe identical raw tokens in one pass
    # Split on whitespace and common shell/log punctuation, but keep dots + slashes
    # so JWTs / percent-encoded strings / PEM blobs stay intact.
    for token in re.split(r"[\s=&;,\"'<>\[\]\{\}()]+", text):
        tok = token.strip(".:,;")
        if len(tok) < _MIN_SCAN_TOKEN or len(tok) > _MAX_SCAN_TOKEN:
            continue
        if tok in seen:
            continue
        seen.add(tok)
        if _probably_identifier(tok):
            continue
        result = auto_decode(tok)
        if result.ok:
            results.append((tok, result))
    return results
