"""
ZIA / ZPA API client for Sift policy enrichment.

Fetches live policy state from ZIA and ZPA to cross-reference against
observed traffic decisions in the report.

Config file: ~/.sift/config.yaml
  zia:
    cloud: zscalerthree.net
    username: admin@example.com
    api_key: <key>
    password: <password>   # optional — will prompt if omitted
  zpa:
    cloud: private.zscaler.com
    client_id: <id>
    client_secret: <secret>

Auth notes:
  ZIA  — session cookie via POST /api/v1/authenticatedSession with
          timestamp-obfuscated API key. Logout via DELETE on same endpoint.
  ZPA  — OAuth2 client_credentials via POST to config.<cloud>/signin.

All calls are best-effort: errors return None / empty structures so the
report degrades gracefully when the API is unreachable or credentials
are missing.
"""

from __future__ import annotations

import os
import stat
import sys
import ssl
import time
import getpass
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# ── optional deps — only needed at runtime, not at import time ────────────────
try:
    import urllib.request
    import urllib.error
    import urllib.parse
    _HAS_URLLIB = True
except ImportError:
    _HAS_URLLIB = False

try:
    import yaml as _yaml
    _HAS_YAML = True
except ImportError:
    _HAS_YAML = False


# ── Config file location ───────────────────────────────────────────────────────

_DEFAULT_CONFIG_PATH = Path.home() / ".sift" / "config.yaml"


def config_path() -> Path:
    env = os.environ.get("SIFT_CONFIG")
    return Path(env) if env else _DEFAULT_CONFIG_PATH


def load_config(path: Optional[Path] = None) -> Dict:
    p = path or config_path()
    if not p.exists():
        return {}
    if not _HAS_YAML:
        # Fall back to a minimal YAML parser for simple key: value structures
        return _parse_simple_yaml(p.read_text())
    with open(p) as f:
        return _yaml.safe_load(f) or {}


def save_config(cfg: Dict, path: Optional[Path] = None) -> None:
    p = path or config_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    if _HAS_YAML:
        import yaml
        with open(p, "w") as f:
            yaml.dump(cfg, f, default_flow_style=False, sort_keys=False)
    else:
        # Minimal YAML writer — only handles the flat structure we need
        lines = []
        for section, vals in cfg.items():
            lines.append(f"{section}:")
            if isinstance(vals, dict):
                for k, v in vals.items():
                    v_str = str(v) if v is not None else ""
                    lines.append(f"  {k}: {v_str}")
            else:
                lines.append(f"  {vals}")
        p.write_text("\n".join(lines) + "\n")
    # Restrict to owner read/write only (0600) — file contains credentials.
    # No-op on Windows (os.chmod has no effect on ACLs there), but harmless.
    try:
        os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def _parse_simple_yaml(text: str) -> Dict:
    """Bare-minimum YAML parser for two-level key: value structures."""
    result: Dict = {}
    current_section: Optional[str] = None
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        if line.startswith("  ") or line.startswith("\t"):
            if current_section is not None:
                k, _, v = line.strip().partition(":")
                result[current_section][k.strip()] = v.strip()
        else:
            k, _, _ = line.partition(":")
            current_section = k.strip()
            result[current_section] = {}
    return result


# ── SSL context resolution ─────────────────────────────────────────────────────
#
# PyInstaller-bundled Python on macOS often ships without a working CA trust
# store, which makes every HTTPS verify fail with "unable to get local issuer
# certificate". This helper builds an SSLContext using whatever trust source
# is actually available, in this priority order:
#
#   1. SIFT_INSECURE_SKIP_VERIFY=1  → no verification (emergency, with warning)
#   2. SIFT_CA_BUNDLE=/path.pem     → custom CA file (use for corporate MITM
#                                     scenarios where Zscaler / Netskope /
#                                     Palo Alto re-signs traffic with an
#                                     internal CA you need to trust)
#   3. certifi.where()              → public CA bundle if certifi is bundled
#   4. /etc/ssl/cert.pem            → macOS system bundle (present by default)
#   5. ssl.create_default_context() → whatever OpenSSL picks (often empty in
#                                     PyInstaller builds)
#
# The context is cached after first build.

_SSL_CTX: Optional[ssl.SSLContext] = None


def _make_ssl_context() -> ssl.SSLContext:
    if os.environ.get("SIFT_INSECURE_SKIP_VERIFY", "").strip().lower() in (
        "1", "true", "yes", "on",
    ):
        # Refuse to disable TLS verification if real credentials are configured.
        # Allowing CERT_NONE alongside live credentials creates a MitM window
        # around every OAuth2 token exchange and session auth call.
        cfg = load_config()
        _has_creds = any([
            cfg.get("oneapi", {}).get("client_secret"),
            cfg.get("zia", {}).get("password"),
            cfg.get("zia", {}).get("api_key"),
            cfg.get("zpa", {}).get("client_secret"),
            cfg.get("zdx", {}).get("client_secret"),
        ])
        if _has_creds:
            raise RuntimeError(
                "[sift] SIFT_INSECURE_SKIP_VERIFY=1 is set but credentials are "
                "present in the config file. Disabling TLS verification while "
                "live credentials are configured is unsafe. Unset "
                "SIFT_INSECURE_SKIP_VERIFY, or remove credentials before using "
                "this flag for local/debug-only testing."
            )
        print(
            "\n[sift] *** WARNING: SSL verification fully disabled via "
            "SIFT_INSECURE_SKIP_VERIFY ***\n"
            "       All HTTPS traffic is vulnerable to interception.\n"
            "       Never use this in a production or credential-bearing context.\n",
            file=sys.stderr,
        )
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    custom = os.environ.get("SIFT_CA_BUNDLE", "").strip()
    if custom and Path(custom).is_file():
        return ssl.create_default_context(cafile=custom)

    try:
        import certifi  # type: ignore
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        pass

    # macOS / many Linux distros ship a working PEM bundle here
    for p in (
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/usr/local/etc/openssl/cert.pem",
        "/opt/homebrew/etc/openssl@3/cert.pem",
    ):
        if Path(p).is_file():
            return ssl.create_default_context(cafile=p)

    return ssl.create_default_context()


def _get_ssl_ctx() -> ssl.SSLContext:
    global _SSL_CTX
    if _SSL_CTX is None:
        _SSL_CTX = _make_ssl_context()
    return _SSL_CTX


# ── ZIA auth helpers ───────────────────────────────────────────────────────────

def _obfuscate_api_key(api_key: str, timestamp_ms: str) -> str:
    """
    Zscaler's timestamp-based API key obfuscation.
    Reference: https://help.zscaler.com/zia/api-getting-started#MakingAPIcalls
    """
    high = str(int(timestamp_ms) >> 32)
    low  = str(int(timestamp_ms) & 0xFFFFFFFF)
    obf  = ""
    for c in high:
        obf += api_key[int(c)]
    for c in low:
        obf += api_key[int(c) + 2]
    return obf


def _http_json(url: str, method: str = "GET",
               data: Optional[Dict] = None,
               headers: Optional[Dict] = None,
               cookies: Optional[str] = None,
               timeout: int = 15) -> Tuple[int, Any, str]:
    """
    Minimal HTTP client using only stdlib urllib.
    Returns (status_code, parsed_json_or_None, raw_cookie_header).
    """
    req_headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    if cookies:
        req_headers["Cookie"] = cookies

    body = json.dumps(data).encode() if data else None
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_get_ssl_ctx()) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            cookie_out = resp.headers.get("Set-Cookie", "")
            try:
                return resp.status, json.loads(raw), cookie_out
            except json.JSONDecodeError:
                return resp.status, None, cookie_out
    except urllib.error.HTTPError as e:
        # Return the error response body as `data` so callers can surface it
        # (e.g. a 400 body usually explains exactly what's wrong with the
        # request shape). Try JSON first, fall back to raw text.
        raw = e.read().decode("utf-8", errors="replace") if e.fp else ""
        try:
            return e.code, json.loads(raw), ""
        except (json.JSONDecodeError, ValueError):
            return e.code, raw, ""
    except Exception as exc:
        return 0, str(exc), ""


# ── OneAPI (OAuth2 client_credentials) — single token covers ZIA/ZPA/ZDX ────
#
# Zscaler's OneAPI gateway lets one OAuth2 app cover ZIA + ZPA + ZDX:
#     POST https://{vanity}.zslogin.net/oauth2/v1/token
#         grant_type=client_credentials
#         client_id=<id>
#         client_secret=<secret>
#         audience=https://api.zscaler.com
#  → { "access_token": "<bearer>", "expires_in": 3600 }
# Service calls then hit  https://api.zsapi.net/{zia|zpa|zdx}/v?/...  with
# `Authorization: Bearer <token>`.
#
# If your tenant doesn't have a vanity domain, the token endpoint may default
# to `https://api.zsapi.net/oauth2/v1/token`. Both are config-overridable.

class OneAPIAuth:
    """OneAPI OAuth2 client-credentials authenticator. One token covers
    ZIA, ZPA, and ZDX via the api.zsapi.net gateway."""

    _DEFAULT_TOKEN_URL = "https://api.zsapi.net/oauth2/v1/token"
    _DEFAULT_AUDIENCE  = "https://api.zscaler.com"
    _SERVICE_BASE      = "https://api.zsapi.net"

    def __init__(self, client_id: str, client_secret: str,
                 vanity_domain: Optional[str] = None,
                 token_url: Optional[str] = None,
                 audience: Optional[str] = None):
        self.client_id     = client_id
        self.client_secret = client_secret
        # Build token URL: vanity_domain → https://{vanity}.zslogin.net/...
        if vanity_domain:
            v = vanity_domain.strip().replace(".zslogin.net", "").strip(".")
            self.token_url = f"https://{v}.zslogin.net/oauth2/v1/token"
        else:
            self.token_url = (token_url or self._DEFAULT_TOKEN_URL).strip()
        self.audience = (audience or self._DEFAULT_AUDIENCE).strip()
        self._token: str = ""
        self._expires_at: float = 0.0
        self.last_error: str = ""

    @classmethod
    def from_config(cls, cfg: Dict) -> Optional["OneAPIAuth"]:
        oneapi = cfg.get("oneapi", {}) or {}
        cid = (oneapi.get("client_id") or "").strip()
        sec = (oneapi.get("client_secret") or "").strip()
        if not (cid and sec):
            return None
        return cls(
            client_id=cid,
            client_secret=sec,
            vanity_domain=(oneapi.get("vanity_domain") or "").strip() or None,
            token_url=(oneapi.get("token_url") or "").strip() or None,
            audience=(oneapi.get("audience") or "").strip() or None,
        )

    def get_token(self) -> Optional[str]:
        """Fetch (or return cached) bearer token. Returns None on failure;
        the reason lands in `self.last_error` for the caller to surface."""
        now = time.time()
        # Refresh 30s before expiry so a slow request doesn't expire mid-call
        if self._token and now < self._expires_at - 30:
            return self._token
        body = urllib.parse.urlencode({
            "grant_type":    "client_credentials",
            "client_id":     self.client_id,
            "client_secret": self.client_secret,
            "audience":      self.audience,
        }).encode()
        req = urllib.request.Request(
            self.token_url,
            data=body,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept":       "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15, context=_get_ssl_ctx()) as resp:
                payload = json.loads(resp.read().decode("utf-8", errors="replace"))
            token = payload.get("access_token")
            if not token:
                self.last_error = f"token endpoint returned no access_token (response keys: {list(payload.keys())})"
                return None
            self._token = token
            # Conservative default if expires_in isn't returned
            self._expires_at = now + float(payload.get("expires_in", 3600))
            self.last_error = ""
            return self._token
        except urllib.error.HTTPError as e:
            try: body = e.read().decode("utf-8", errors="replace")[:200]
            except Exception: body = ""
            self.last_error = f"HTTP {e.code} from token endpoint ({self.token_url}): {body}"
            return None
        except Exception as exc:
            self.last_error = f"token request failed ({self.token_url}): {exc}"
            return None

    @staticmethod
    def _log_service_call(method: str, url: str, status: int,
                          data: Any = None) -> None:
        """Print a one-liner to stderr describing a non-200 service call.
        Helps diagnose empty enrichment results: 403 = permissions,
        404 = wrong endpoint for tenant, 0 = network/SSL exception swallowed
        upstream. Also logs 200-with-empty-list since that's the symptom
        of role/scope mis-assignment on ZIdentity OAuth2 clients."""
        if status == 200:
            # Only log empty-list responses; non-empty 200s are quiet.
            if isinstance(data, list) and len(data) == 0:
                print(f"[zia-enrich]   {method} {url} → 200 (empty list — "
                      f"likely missing role permissions on the OAuth client)",
                      file=sys.stderr)
            return
        hint = {
            0:   " (request failed before reaching server — check SSL/network)",
            400: " (bad request — likely request body or query format issue)",
            401: " (token rejected — credentials problem)",
            403: " (forbidden — OAuth client lacks role permissions for this scope)",
            404: " (endpoint not found — wrong service path for this tenant)",
            429: " (rate limited)",
        }.get(status, "")
        # Surface a short snippet of the response body when available — for
        # 400s especially, the body usually pinpoints the exact field that's
        # malformed.
        body_str = ""
        if data is not None:
            try:
                if isinstance(data, (dict, list)):
                    body_str = json.dumps(data)[:200]
                else:
                    body_str = str(data)[:200]
            except Exception:
                body_str = ""
        body_suffix = f"  body={body_str}" if body_str else ""
        print(f"[zia-enrich]   {method} {url} → {status}{hint}{body_suffix}",
              file=sys.stderr)

    def _service_get(self, service: str, path: str,
                     params: Optional[Dict] = None) -> Optional[Any]:
        """Authenticated GET against the OneAPI service gateway. `service` is
        one of 'zia', 'zpa', 'zdx'. Returns parsed JSON or None on failure."""
        token = self.get_token()
        if not token:
            return None
        url = f"{self._SERVICE_BASE}/{service}{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        status, data, _ = _http_json(
            url, method="GET",
            headers={"Authorization": f"Bearer {token}"},
        )
        self._log_service_call("GET", url, status, data)
        return data if status == 200 else None

    def _service_post(self, service: str, path: str,
                      data: Any) -> Optional[Any]:
        """Authenticated POST (JSON body) against the OneAPI service gateway."""
        token = self.get_token()
        if not token:
            return None
        url = f"{self._SERVICE_BASE}/{service}{path}"
        status, parsed, _ = _http_json(
            url, method="POST", data=data,
            headers={"Authorization": f"Bearer {token}"},
        )
        self._log_service_call("POST", url, status, parsed)
        return parsed if status == 200 else None


# ── ZIA client ─────────────────────────────────────────────────────────────────

class ZIAClient:
    """Authenticated ZIA REST API client.

    Supports two auth modes:
      • Legacy admin API: cloud + username + api_key + password (cookie-based)
      • OneAPI OAuth2:    one bearer token covering ZIA/ZPA/ZDX (passed in as
                          a OneAPIAuth instance via `from_config` selecting it
                          when `oneapi:` is present in the config)
    """

    def __init__(self, cloud: str, username: str, api_key: str, password: str,
                 oneapi_auth: Optional[OneAPIAuth] = None):
        # Legacy fields (used only when oneapi_auth is None)
        self.base   = f"https://zsapi.{cloud}/api/v1"
        self.user   = username
        self.key    = api_key
        self.pw     = password
        self._cookie: str = ""
        self._authenticated = False
        # OneAPI mode — if set, all calls go through the OneAPI gateway
        self.oneapi: Optional[OneAPIAuth] = oneapi_auth

    @classmethod
    def from_config(cls, cfg: Dict) -> Optional["ZIAClient"]:
        # Prefer OneAPI when configured — one credential set covers all
        # three products and is what Zscaler recommends for new tenants.
        oneapi = OneAPIAuth.from_config(cfg)
        if oneapi is not None:
            return cls(cloud="", username="", api_key="", password="",
                       oneapi_auth=oneapi)
        # Otherwise fall back to the legacy ZIA admin API flow
        zia = cfg.get("zia", {})
        cloud    = zia.get("cloud", "").strip()
        username = zia.get("username", "").strip()
        api_key  = zia.get("api_key", "").strip()
        password = zia.get("password", "").strip()
        if not (cloud and username and api_key):
            return None
        return cls(cloud, username, api_key, password)

    def login(self) -> bool:
        # OneAPI: just fetch a bearer; no session cookie involved.
        if self.oneapi is not None:
            return self.oneapi.get_token() is not None
        # Legacy path
        ts  = str(int(time.time() * 1000))
        obf = _obfuscate_api_key(self.key, ts)
        payload = {
            "username":  self.user,
            "password":  self.pw,
            "apiKey":    obf,
            "timestamp": ts,
        }
        status, _, cookie = _http_json(
            f"{self.base}/authenticatedSession",
            method="POST", data=payload,
        )
        if status == 200 and cookie:
            # Extract session cookie (JSESSIONID=...) from Set-Cookie header
            parts = [p.strip() for p in cookie.split(";")]
            self._cookie = parts[0]  # first segment is name=value
            self._authenticated = True
            return True
        return False

    def logout(self) -> None:
        if self.oneapi is not None:
            return  # bearer tokens self-expire; nothing to revoke client-side
        if self._authenticated:
            _http_json(f"{self.base}/authenticatedSession",
                       method="DELETE", cookies=self._cookie)
            self._authenticated = False

    def _get(self, path: str, params: Optional[Dict] = None) -> Optional[Any]:
        # OneAPI: route through the gateway with /zia/api/v1 prefix
        if self.oneapi is not None:
            return self.oneapi._service_get("zia/api/v1", path, params)
        # Legacy
        url = f"{self.base}{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        status, data, _ = _http_json(url, cookies=self._cookie)
        return data if status == 200 else None

    # ── Policy endpoints ───────────────────────────────────────────────────────

    def url_filtering_rules(self) -> List[Dict]:
        """All URL filtering rules. Each rule has 'action', 'urlCategories', etc."""
        return self._get("/urlFilteringRules") or []

    def ssl_inspection_rules(self) -> List[Dict]:
        """SSL inspection exempted URLs. OneAPI's gateway 404s on the
        sub-path `/sslSettings/exemptedUrls`; the parent `/sslSettings`
        returns an object that includes the exempted URL list as a nested
        field. We try the parent endpoint and pull out the list."""
        data = self._get("/sslSettings")
        if isinstance(data, dict):
            # Field name varies by API generation: `exemptedUrls`, `urlExceptions`,
            # `sslExceptions`. Try the common names.
            for key in ("exemptedUrls", "urlExceptions", "sslExceptions"):
                val = data.get(key)
                if isinstance(val, list):
                    return val
            return []
        if isinstance(data, list):
            return data  # legacy admin API still returns a flat list
        return []

    def firewall_rules(self) -> List[Dict]:
        """Cloud firewall filtering rules."""
        return self._get("/firewallFilteringRules") or []

    def url_lookup(self, urls: List[str]) -> List[Dict]:
        """
        Look up URL categories for up to 100 URLs.
        Returns list of {url, urlClassifications, urlClassificationsWithSecurityAlert}.

        Both legacy ZIA admin API and OneAPI gateway accept a bare JSON
        array as the body. The OneAPI gateway is stricter about URL string
        format though: it 400s on `https://host/` style and wants the bare
        hostname (or path-relative) form. The legacy API is permissive.
        We normalize defensively for both paths.
        """
        if not urls:
            return []

        def _normalize(u: str) -> str:
            """Strip scheme + trailing slash. OneAPI urlLookup rejects
            'https://host/' with 'Request body is invalid' — bare hostname
            (or hostname+path) is what the endpoint actually wants."""
            u = u.strip()
            for prefix in ("https://", "http://"):
                if u.lower().startswith(prefix):
                    u = u[len(prefix):]
                    break
            return u.rstrip("/")

        capped = [_normalize(u) for u in urls[:100]]
        capped = [u for u in capped if u]  # drop empties from normalization
        if not capped:
            return []

        if self.oneapi is not None:
            data = self.oneapi._service_post("zia/api/v1", "/urlLookup", capped)
            return data if isinstance(data, list) else []
        status, data, _ = _http_json(
            f"{self.base}/urlLookup",
            method="POST",
            data=capped,
            cookies=self._cookie,
        )
        return data if status == 200 and isinstance(data, list) else []


# ── ZPA client ─────────────────────────────────────────────────────────────────

class ZPAClient:
    """Authenticated ZPA REST API client. Supports legacy OAuth2 (signin
    on config.<cloud>) and OneAPI OAuth2 (api.zsapi.net gateway)."""

    def __init__(self, cloud: str, client_id: str, client_secret: str,
                 customer_id: str = "",
                 oneapi_auth: Optional[OneAPIAuth] = None):
        self.cloud         = cloud
        self.client_id     = client_id
        self.client_secret = client_secret
        self.customer_id   = customer_id
        self._token: str   = ""
        self.oneapi: Optional[OneAPIAuth] = oneapi_auth

    @classmethod
    def from_config(cls, cfg: Dict) -> Optional["ZPAClient"]:
        # OneAPI takes priority — one token covers ZIA/ZPA/ZDX
        oneapi = OneAPIAuth.from_config(cfg)
        if oneapi is not None:
            customer_id = ((cfg.get("oneapi") or {}).get("customer_id") or
                           (cfg.get("zpa") or {}).get("customer_id") or "")
            return cls("", "", "", customer_id=str(customer_id).strip(),
                       oneapi_auth=oneapi)
        zpa = cfg.get("zpa", {})
        cloud         = zpa.get("cloud", "private.zscaler.com").strip()
        client_id     = zpa.get("client_id", "").strip()
        client_secret = zpa.get("client_secret", "").strip()
        customer_id   = str(zpa.get("customer_id", "")).strip()
        if not (client_id and client_secret):
            return None
        return cls(cloud, client_id, client_secret, customer_id=customer_id)

    def login(self) -> bool:
        if self.oneapi is not None:
            return self.oneapi.get_token() is not None
        url  = f"https://config.{self.cloud}/signin"
        body = urllib.parse.urlencode({
            "client_id":     self.client_id,
            "client_secret": self.client_secret,
            "grant_type":    "client_credentials",
        }).encode()
        req  = urllib.request.Request(
            url, data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode())
                self._token = data.get("token_type", "Bearer") + " " + data.get("access_token", "")
                return bool(data.get("access_token"))
        except Exception:
            return False

    def _get(self, path: str, customer_id: str = "") -> Optional[Any]:
        if self.oneapi is not None:
            # OneAPI gateway routes ZPA under /zpa/mgmtconfig/v1/admin/customers/<id>/...
            # When the user has provided a customer_id, prepend it where ZPA
            # legacy endpoints expect it (the engine that built `path` already
            # included /mgmtconfig/v1/... so we just hit /zpa{path}).
            return self.oneapi._service_get("zpa", path)
        base = f"https://config.{self.cloud}/zpa/api/v1"
        url  = f"{base}{path}"
        status, data, _ = _http_json(url, headers={"Authorization": self._token})
        return data if status == 200 else None

    def app_segments(self) -> List[Dict]:
        """All ZPA application segments."""
        data = self._get("/application")
        if isinstance(data, dict):
            return data.get("list", [])
        return data or []

    def connector_groups(self) -> List[Dict]:
        """All ZPA App Connector groups with member connector status."""
        data = self._get("/appConnectorGroup")
        groups = data.get("list", []) if isinstance(data, dict) else (data or [])
        # Enrich each group with its connectors' health
        for group in groups:
            gid = group.get("id", "")
            if gid:
                conn_data = self._get(f"/appConnectorGroup/{gid}/appConnector")
                connectors = conn_data.get("list", []) if isinstance(conn_data, dict) else []
                group["_connectors"] = connectors
        return groups

    def connectors(self) -> List[Dict]:
        """All individual ZPA App Connectors with control-channel status."""
        data = self._get("/connector")
        if isinstance(data, dict):
            return data.get("list", [])
        return data or []

    def access_policy_rules(self) -> List[Dict]:
        """ZPA access policy rules."""
        data = self._get("/policySet/rules/policyType/ACCESS_POLICY")
        if isinstance(data, dict):
            return data.get("rules", []) or data.get("list", [])
        return data or []

    def server_groups(self) -> List[Dict]:
        """ZPA server groups (associates connectors to app segments)."""
        data = self._get("/serverGroup")
        if isinstance(data, dict):
            return data.get("list", [])
        return data or []


# ── ZDX client ─────────────────────────────────────────────────────────────────

class ZDXClient:
    """
    Authenticated ZDX (Zscaler Digital Experience) REST API client.

    Auth: OAuth2 client_credentials via POST https://api.zdxcloud.net/v1/oauth/token.
    Base URL: https://api.zdxcloud.net/v1
    """

    _BASE = "https://api.zdxcloud.net/v1"

    def __init__(self, client_id: str, client_secret: str,
                 oneapi_auth: Optional[OneAPIAuth] = None):
        self.client_id     = client_id
        self.client_secret = client_secret
        self._token: str   = ""
        self.oneapi: Optional[OneAPIAuth] = oneapi_auth

    @classmethod
    def from_config(cls, cfg: Dict) -> Optional["ZDXClient"]:
        # OneAPI takes priority — single token covers ZIA/ZPA/ZDX
        oneapi = OneAPIAuth.from_config(cfg)
        if oneapi is not None:
            return cls("", "", oneapi_auth=oneapi)
        zdx = cfg.get("zdx", {})
        client_id     = zdx.get("client_id", "").strip()
        client_secret = zdx.get("client_secret", "").strip()
        if not (client_id and client_secret):
            return None
        return cls(client_id, client_secret)

    # Original `login()` was moved below as `_legacy_login()` and replaced
    # with a OneAPI-aware version. This removes a duplicate-method redeclaration
    # that silently shadowed the new logic.

    def _get(self, path: str, params: Optional[Dict] = None) -> Optional[Any]:
        if self.oneapi is not None:
            return self.oneapi._service_get("zdx/v1", path, params)
        url = f"{self._BASE}{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        status, data, _ = _http_json(url, headers={"Authorization": self._token})
        return data if status == 200 else None

    def login(self) -> bool:
        """Bring ZDXClient login in line with the others — OneAPI mode just
        fetches the bearer; legacy mode does the original /oauth/token POST
        (this method was missing in the legacy class definition above)."""
        if self.oneapi is not None:
            return self.oneapi.get_token() is not None
        # Fall through to the existing /oauth/token handler defined later.
        return self._legacy_login()

    def _legacy_login(self) -> bool:
        """Original ZDX login flow — only used when OneAPI is not configured."""
        body = urllib.parse.urlencode({
            "client_id":     self.client_id,
            "client_secret": self.client_secret,
            "grant_type":    "client_credentials",
        }).encode()
        req = urllib.request.Request(
            f"{self._BASE}/oauth/token", data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode())
                token = data.get("access_token", "")
                ttype = data.get("token_type", "Bearer")
                self._token = f"{ttype} {token}"
                return bool(token)
        except Exception:
            return False

    def alerts(self, since: int, to: int) -> List[Dict]:
        """
        Active and historical ZDX alerts in the given Unix timestamp range.
        Returns list of alert objects with startTime, endTime, severity, etc.
        """
        data = self._get("/alerts", params={"since": since, "to": to})
        if isinstance(data, dict):
            return data.get("alerts", []) or data.get("list", [])
        return data or []

    def devices(self, since: int, to: int) -> List[Dict]:
        """All ZDX-monitored devices seen in the time window."""
        data = self._get("/devices", params={"since": since, "to": to})
        if isinstance(data, dict):
            return data.get("devices", []) or data.get("list", [])
        return data or []

    def device_score(self, device_id: str, since: int, to: int) -> Optional[Dict]:
        """ZDX health score trend for a specific device."""
        return self._get(f"/devices/{device_id}/score",
                         params={"since": since, "to": to})

    def app_scores(self, since: int, to: int) -> List[Dict]:
        """Per-app ZDX experience scores for all monitored apps."""
        data = self._get("/apps/score", params={"since": since, "to": to})
        if isinstance(data, dict):
            return data.get("apps", []) or data.get("list", [])
        return data or []


# ── ZDX data model ─────────────────────────────────────────────────────────────

class ZDXCorrelation:
    """
    ZDX alerts and app scores cross-referenced against a Sift analysis window.
    """

    def __init__(self,
                 alerts: List[Dict],
                 app_scores: List[Dict],
                 window_start: int,
                 window_end: int):
        self.alerts      = alerts       # all alerts in window
        self.app_scores  = app_scores   # per-app scores
        self.window_start = window_start
        self.window_end   = window_end

    def overlapping_alerts(self) -> List[Dict]:
        """Alerts whose time range overlaps the analysis window."""
        out = []
        for a in self.alerts:
            a_start = a.get("startTime", 0)
            a_end   = a.get("endTime") or self.window_end
            if a_start <= self.window_end and a_end >= self.window_start:
                out.append(a)
        return out

    def degraded_apps(self, threshold: float = 60.0) -> List[Dict]:
        """Apps whose average score in the window is below threshold (0–100)."""
        out = []
        for app in self.app_scores:
            score = app.get("score", 100)
            if isinstance(score, (int, float)) and score < threshold:
                out.append(app)
        return out


# ── ZPA health model ───────────────────────────────────────────────────────────

class ZPAHealth:
    """
    ZPA connector and policy state for cross-referencing with observed traffic.
    """

    def __init__(self,
                 segments: List[Dict],
                 connector_groups: List[Dict],
                 connectors: List[Dict],
                 access_rules: List[Dict],
                 server_groups: List[Dict]):
        self.segments         = segments
        self.connector_groups = connector_groups
        self.connectors       = connectors
        self.access_rules     = access_rules
        self.server_groups    = server_groups

        # Build index: segment_id → connector status summary
        self._seg_connector_status: Dict[str, Dict] = {}
        self._build_index()

    def _build_index(self) -> None:
        """Pre-compute segment → connector health for fast per-host lookup."""
        # Map server group id → connector status
        sg_health: Dict[str, str] = {}
        for conn in self.connectors:
            for sg in conn.get("serverGroups", []) or []:
                sgid   = sg.get("id", "")
                status = conn.get("controlChannelStatus", "UNKNOWN")
                if sgid:
                    # If any connector in group is degraded, mark the group degraded
                    existing = sg_health.get(sgid, "CONNECTED")
                    if status != "CONNECTED":
                        sg_health[sgid] = status

        # Map segment id → server group health
        for seg in self.segments:
            sid = seg.get("id", "")
            if not sid:
                continue
            seg_sgs  = [sg.get("id") for sg in seg.get("serverGroups", []) or []]
            statuses = [sg_health.get(sgid, "CONNECTED") for sgid in seg_sgs if sgid]
            if not statuses:
                health = "UNKNOWN"
            elif all(s == "CONNECTED" for s in statuses):
                health = "CONNECTED"
            else:
                degraded = [s for s in statuses if s != "CONNECTED"]
                health = degraded[0] if degraded else "DEGRADED"
            self._seg_connector_status[sid] = {
                "health": health,
                "connector_count": len(statuses),
                "degraded_count": len([s for s in statuses if s != "CONNECTED"]),
            }

    def connector_health_for_host(self, host: str) -> Optional[Dict]:
        """
        Return connector health summary for the ZPA segment serving this host.
        Returns None if host doesn't match any ZPA segment.
        """
        for seg in self.segments:
            for domain in seg.get("domainNames", []) or []:
                d = domain.lstrip("*.")
                if host == d or host.endswith("." + d):
                    sid = seg.get("id", "")
                    return {
                        "segment": seg.get("name", ""),
                        **self._seg_connector_status.get(sid, {"health": "UNKNOWN"}),
                    }
        return None

    def degraded_connectors(self) -> List[Dict]:
        """All connectors not in CONNECTED state."""
        return [c for c in self.connectors
                if c.get("controlChannelStatus", "UNKNOWN") != "CONNECTED"]

    def access_rule_for_host(self, host: str) -> Optional[Dict]:
        """First access rule whose app-segment domains match this host."""
        matching_segs = set()
        for seg in self.segments:
            for domain in seg.get("domainNames", []) or []:
                d = domain.lstrip("*.")
                if host == d or host.endswith("." + d):
                    matching_segs.add(seg.get("id"))

        for rule in self.access_rules:
            for condition in rule.get("conditions", []) or []:
                for operand in condition.get("operands", []) or []:
                    if operand.get("objectType") == "APP" and \
                       operand.get("values", []):
                        if any(v in matching_segs for v in operand["values"]):
                            return rule
        return None


# ── Policy analysis helpers ────────────────────────────────────────────────────

class ZIAPolicy:
    """
    Snapshot of fetched ZIA/ZPA/ZDX policy, with helpers to answer
    per-host questions for report enrichment.
    """

    def __init__(self,
                 url_rules: List[Dict],
                 ssl_exemptions: Any,
                 fw_rules: List[Dict],
                 url_lookups: Dict[str, List[str]],
                 zpa_segments: List[Dict],
                 zpa_health: Optional["ZPAHealth"] = None,
                 zdx_correlation: Optional["ZDXCorrelation"] = None):
        self.url_rules       = url_rules
        self.ssl_exemptions  = ssl_exemptions if isinstance(ssl_exemptions, list) else []
        self.fw_rules        = fw_rules
        self.url_lookups     = url_lookups   # host → [category, ...]
        self.zpa_segments    = zpa_segments
        self.zpa_health      = zpa_health        # ZPAHealth or None
        self.zdx_correlation = zdx_correlation   # ZDXCorrelation or None

    # ── per-host queries ───────────────────────────────────────────────────────

    def zia_action_for(self, host: str) -> Optional[str]:
        """
        Return the ZIA URL filtering action for a host ('ALLOW', 'BLOCK',
        'CAUTION', etc.) by cross-referencing its categories against rules.
        Returns None if no matching rule found.
        """
        host_cats = set(self.url_lookups.get(host, []))
        if not host_cats:
            return None
        for rule in self.url_rules:
            if not rule.get("state") == "ENABLED":
                continue
            rule_cats = set(rule.get("urlCategories", []))
            if rule_cats & host_cats:
                return rule.get("action")
        return None

    def ssl_inspected(self, host: str) -> Optional[bool]:
        """
        True  = host IS being SSL-inspected (no exemption found).
        False = host has an SSL inspection exemption.
        None  = cannot determine.
        """
        host_cats = set(self.url_lookups.get(host, []))
        for entry in self.ssl_exemptions:
            exempted = entry if isinstance(entry, str) else entry.get("val", "")
            if exempted and (host.endswith(exempted.lstrip("*")) or host == exempted):
                return False
            # category-based exemption
            if isinstance(entry, dict):
                exempt_cats = set(entry.get("urlCategories", []))
                if exempt_cats & host_cats:
                    return False
        return True if host_cats else None

    def zpa_segment_for(self, host: str) -> Optional[str]:
        """Return ZPA app segment name if this host matches one, else None."""
        for seg in self.zpa_segments:
            for domain in seg.get("domainNames", []):
                d = domain.lstrip("*.")
                if host == d or host.endswith("." + d):
                    return seg.get("name", "unknown segment")
        return None

    def summary_for(self, host: str) -> Dict[str, Any]:
        """All policy attributes for a host, ready for report rendering."""
        zpa_connector_health = None
        if self.zpa_health:
            zpa_connector_health = self.zpa_health.connector_health_for_host(host)
        return {
            "host":                 host,
            "categories":           self.url_lookups.get(host, []),
            "zia_action":           self.zia_action_for(host),
            "ssl_inspected":        self.ssl_inspected(host),
            "zpa_segment":          self.zpa_segment_for(host),
            "zpa_connector_health": zpa_connector_health,
        }


# ── Top-level fetch function ────────────────────────────────────────────────────

def fetch_policy(hosts_of_interest: Optional[List[str]] = None,
                 config_file: Optional[Path] = None,
                 verbose: bool = False,
                 window_start: Optional[int] = None,
                 window_end: Optional[int] = None) -> Optional[ZIAPolicy]:
    """
    Authenticate to ZIA, ZPA, and ZDX (each if configured), fetch policy
    and experience state, and return a ZIAPolicy object for report enrichment.

    window_start / window_end: Unix timestamps for the analysis window.
    Used by ZDX alert correlation. Defaults to the last 24 hours if omitted.

    Returns None if no credentials are configured or all API calls fail.
    """
    cfg = load_config(config_file)
    if not cfg:
        return None

    now        = int(time.time())
    win_end    = window_end   or now
    win_start  = window_start or (now - 86400)

    def _v(msg: str) -> None:
        if verbose:
            print(f"[zia-enrich] {msg}", file=sys.stderr)

    # ── ZIA ────────────────────────────────────────────────────────────────────
    zia = ZIAClient.from_config(cfg)
    url_rules: List[Dict]             = []
    ssl_exemptions: Any               = []
    fw_rules: List[Dict]              = []
    url_lookups: Dict[str, List[str]] = {}

    if zia:
        _v(f"Authenticating to ZIA ({cfg.get('zia', {}).get('cloud')})")
        if zia.login():
            _v("ZIA auth OK — fetching policy")
            url_rules      = zia.url_filtering_rules()
            ssl_exemptions = zia.ssl_inspection_rules()
            fw_rules       = zia.firewall_rules()
            _v(f"  URL rules: {len(url_rules)}, SSL exemptions: "
               f"{len(ssl_exemptions) if isinstance(ssl_exemptions, list) else '?'}, "
               f"FW rules: {len(fw_rules)}")

            if hosts_of_interest:
                lookup_urls = [f"https://{h}/" for h in hosts_of_interest]
                results = zia.url_lookup(lookup_urls)
                for entry in results:
                    raw_url = entry.get("url", "")
                    host    = raw_url.replace("https://", "").rstrip("/")
                    cats    = (entry.get("urlClassifications") or []) + \
                              (entry.get("urlClassificationsWithSecurityAlert") or [])
                    if host and cats:
                        url_lookups[host] = cats
                _v(f"  URL lookups: {len(url_lookups)} hosts categorised")
            zia.logout()
        else:
            _v("ZIA auth FAILED — check credentials in ~/.sift/config.yaml")
    else:
        _v("No ZIA credentials configured — skipping ZIA enrichment")

    # ── ZPA ────────────────────────────────────────────────────────────────────
    zpa = ZPAClient.from_config(cfg)
    zpa_segments: List[Dict]       = []
    zpa_health: Optional[ZPAHealth] = None

    if zpa:
        _v(f"Authenticating to ZPA ({cfg.get('zpa', {}).get('cloud', 'private.zscaler.com')})")
        if zpa.login():
            _v("ZPA auth OK — fetching app segments, connector groups, access policy")
            zpa_segments   = zpa.app_segments()
            conn_groups    = zpa.connector_groups()
            connectors     = zpa.connectors()
            access_rules   = zpa.access_policy_rules()
            server_groups  = zpa.server_groups()
            _v(f"  App segments: {len(zpa_segments)}, "
               f"connectors: {len(connectors)} "
               f"({len([c for c in connectors if c.get('controlChannelStatus') != 'CONNECTED'])} degraded), "
               f"access rules: {len(access_rules)}")
            zpa_health = ZPAHealth(
                segments=zpa_segments,
                connector_groups=conn_groups,
                connectors=connectors,
                access_rules=access_rules,
                server_groups=server_groups,
            )
        else:
            _v("ZPA auth FAILED — check credentials in ~/.sift/config.yaml")
    else:
        _v("No ZPA credentials configured — skipping ZPA enrichment")

    # ── ZDX ────────────────────────────────────────────────────────────────────
    zdx = ZDXClient.from_config(cfg)
    zdx_correlation: Optional[ZDXCorrelation] = None

    if zdx:
        _v("Authenticating to ZDX")
        if zdx.login():
            _v(f"ZDX auth OK — fetching alerts and app scores "
               f"({win_start} → {win_end})")
            alerts     = zdx.alerts(since=win_start, to=win_end)
            app_scores = zdx.app_scores(since=win_start, to=win_end)
            _v(f"  Alerts: {len(alerts)}, app scores: {len(app_scores)}")
            zdx_correlation = ZDXCorrelation(
                alerts=alerts,
                app_scores=app_scores,
                window_start=win_start,
                window_end=win_end,
            )
        else:
            _v("ZDX auth FAILED — check credentials in ~/.sift/config.yaml")
    else:
        _v("No ZDX credentials configured — skipping ZDX enrichment")

    if not url_rules and not ssl_exemptions and not zpa_segments and \
       not zpa_health and not zdx_correlation:
        return None

    return ZIAPolicy(
        url_rules, ssl_exemptions, fw_rules, url_lookups, zpa_segments,
        zpa_health=zpa_health,
        zdx_correlation=zdx_correlation,
    )


# ── Interactive setup wizard ────────────────────────────────────────────────────

def run_setup_wizard(config_file: Optional[Path] = None) -> None:
    """
    Interactive CLI wizard to write ~/.sift/config.yaml with ZIA/ZPA credentials.
    """
    p = config_file or config_path()
    existing = load_config(p)

    print(f"\nSift API Configuration Wizard")
    print(f"Config file: {p}\n")

    # ── ZIA ────────────────────────────────────────────────────────────────────
    print("── ZIA (Zscaler Internet Access) ──────────────────────────────────────")
    zia_cfg = existing.get("zia", {})

    cloud = input(f"  ZIA cloud name [{zia_cfg.get('cloud', 'zscalerthree.net')}]: ").strip()
    if not cloud:
        cloud = zia_cfg.get("cloud", "zscalerthree.net")

    username = input(f"  Admin username [{zia_cfg.get('username', '')}]: ").strip()
    if not username:
        username = zia_cfg.get("username", "")

    api_key = input(f"  API key [{('***' if zia_cfg.get('api_key') else '')}]: ").strip()
    if not api_key:
        api_key = zia_cfg.get("api_key", "")

    password = getpass.getpass(f"  Admin password (leave blank to keep existing): ")
    if not password:
        password = zia_cfg.get("password", "")

    # ── ZPA ────────────────────────────────────────────────────────────────────
    print("\n── ZPA (Zscaler Private Access) ───────────────────────────────────────")
    zpa_cfg = existing.get("zpa", {})

    zpa_cloud = input(f"  ZPA cloud [{zpa_cfg.get('cloud', 'private.zscaler.com')}]: ").strip()
    if not zpa_cloud:
        zpa_cloud = zpa_cfg.get("cloud", "private.zscaler.com")

    client_id = input(f"  Client ID [{zpa_cfg.get('client_id', '')}]: ").strip()
    if not client_id:
        client_id = zpa_cfg.get("client_id", "")

    client_secret = getpass.getpass(f"  Client secret (leave blank to keep existing): ")
    if not client_secret:
        client_secret = zpa_cfg.get("client_secret", "")

    # ── ZDX ────────────────────────────────────────────────────────────────────
    print("\n── ZDX (Zscaler Digital Experience) ──────────────────────────────────")
    zdx_cfg = existing.get("zdx", {})

    zdx_client_id = input(f"  Client ID [{zdx_cfg.get('client_id', '')}]: ").strip()
    if not zdx_client_id:
        zdx_client_id = zdx_cfg.get("client_id", "")

    zdx_client_secret = getpass.getpass(f"  Client secret (leave blank to keep existing): ")
    if not zdx_client_secret:
        zdx_client_secret = zdx_cfg.get("client_secret", "")

    # ── Environment ────────────────────────────────────────────────────────────
    print("\n── Environment — personalise remediation advice (optional) ──────────")
    print("  These values replace placeholders like <corporate-dns-ip> in fix")
    print("  recommendations so report output is copy-paste ready.")
    print("  Press Enter to skip any field.\n")
    env_cfg = existing.get("env", {}) or {}

    def _env_input(prompt, key, example):
        current = env_cfg.get(key, "")
        shown   = current if current else f"e.g. {example}"
        val     = input(f"  {prompt} [{shown}]: ").strip()
        return val if val else current

    corp_domain  = _env_input("Corporate domain ",  "corp_domain",  "corp.example.com")
    corp_dns_ip  = _env_input("Corporate DNS IP  ",  "corp_dns_ip",  "10.1.2.3")
    vpn_gateway  = _env_input("VPN gateway FQDN  ",  "vpn_gateway",  "sslvpn.vpn.example.com")
    internal_app = _env_input("Internal app name ",  "internal_app", "myapp (Azure PNA prefix)")

    # ── Write ──────────────────────────────────────────────────────────────────
    cfg = {
        "zia": {
            "cloud":    cloud,
            "username": username,
            "api_key":  api_key,
            "password": password,
        },
        "zpa": {
            "cloud":         zpa_cloud,
            "client_id":     client_id,
            "client_secret": client_secret,
        },
        "zdx": {
            "client_id":     zdx_client_id,
            "client_secret": zdx_client_secret,
        },
        "env": {
            "corp_domain":  corp_domain,
            "corp_dns_ip":  corp_dns_ip,
            "vpn_gateway":  vpn_gateway,
            "internal_app": internal_app,
        },
    }

    save_config(cfg, p)
    print(f"\nConfig saved to {p}")

    # ── Test ───────────────────────────────────────────────────────────────────
    test = input("\nTest ZIA connection now? [y/N]: ").strip().lower()
    if test == "y":
        print("  Connecting...", end=" ", flush=True)
        zia = ZIAClient.from_config(cfg)
        if zia and zia.login():
            print("OK")
            zia.logout()
        else:
            print("FAILED — check credentials and try again")
