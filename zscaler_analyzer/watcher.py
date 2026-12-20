"""
Watch-mode: poll a folder for new log bundles, analyze each, diff against the
last bundle from the same device, and push notifications to Slack/email.

Foreground / single-process. Wrap with launchd / systemd / a Docker container
for production. State is persisted so restarts don't re-process or re-alert.

State file: ~/.zscaler_analyzer/watch_state.json
  {
    "<device_label>": {
      "last_bundle": "<filename>",
      "last_analyzed_at": "ISO-8601",
      "last_finding_ids": ["VPN-001", ...]
    }
  }

device_label is derived from the bundle filename — the part before the first
underscore-with-digits (e.g. `laptop-A_20260501_120000.zip` → `laptop-A`).
This is best-effort; users can override with --watch-device-from-name regex.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import smtplib
import ssl
import tempfile
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from email.message import EmailMessage
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Set

from .compare import analyze_bundle, BundleResult


_DEFAULT_DEVICE_RE = re.compile(r"^([A-Za-z0-9-]+?)(?:[_-]?\d{4,}|\.zip$|/$|$)")


def _state_path() -> Path:
    p = Path(os.path.expanduser("~/.zscaler_analyzer/watch_state.json"))
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def _load_state() -> Dict[str, dict]:
    p = _state_path()
    if not p.is_file():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_state(state: Dict[str, dict]) -> None:
    _state_path().write_text(json.dumps(state, indent=2), encoding="utf-8")


def _device_label(filename: str, regex: Optional[re.Pattern] = None) -> str:
    base = os.path.basename(filename)
    pat = regex or _DEFAULT_DEVICE_RE
    m = pat.match(base)
    if m and m.group(1):
        return m.group(1)
    return Path(base).stem


# ── Stability check (file is fully copied) ──────────────────────────────────

def _is_stable(path: str, settle_seconds: float = 2.0) -> bool:
    """Return True if the file's size hasn't changed for `settle_seconds`."""
    try:
        s1 = os.path.getsize(path)
    except OSError:
        return False
    time.sleep(settle_seconds)
    try:
        s2 = os.path.getsize(path)
    except OSError:
        return False
    return s1 == s2 and s1 > 0


# ── Notifiers ───────────────────────────────────────────────────────────────

@dataclass
class Notification:
    title: str
    body: str
    severity: str = "INFO"  # INFO | WARN | CRIT


class Notifier:
    def send(self, n: Notification) -> None:  # pragma: no cover (interface)
        raise NotImplementedError


class SlackWebhookNotifier(Notifier):
    def __init__(self, webhook_url: str):
        u = urllib.parse.urlparse((webhook_url or "").strip())
        if u.scheme != "https" or not u.hostname:
            raise ValueError("slack: webhook URL must use https://")
        if u.hostname.lower() in ("localhost", "127.0.0.1", "::1") or u.hostname.startswith("169.254."):
            raise ValueError("slack: webhook URL must not target loopback or link-local addresses")
        self.url = webhook_url.strip()

    def send(self, n: Notification) -> None:
        emoji = {"CRIT": ":rotating_light:", "WARN": ":warning:", "INFO": ":information_source:"}.get(n.severity, "")
        payload = {
            "text": f"{emoji} *{n.title}*\n```{n.body[:3500]}```",
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.url, data=data,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()


class EmailNotifier(Notifier):
    """Plain SMTP. Reads creds from env: ZSA_SMTP_HOST, _PORT, _USER, _PASS, _FROM."""

    def __init__(self, recipients: Sequence[str]):
        self.recipients = list(recipients)
        self.host = os.environ.get("ZSA_SMTP_HOST", "localhost")
        self.port = int(os.environ.get("ZSA_SMTP_PORT", "25"))
        self.user = os.environ.get("ZSA_SMTP_USER", "")
        self.pw = os.environ.get("ZSA_SMTP_PASS", "")
        self.sender = os.environ.get("ZSA_SMTP_FROM", "zscaler-analyzer@localhost")

    def send(self, n: Notification) -> None:
        msg = EmailMessage()
        msg["Subject"] = f"[{n.severity}] {n.title}"
        msg["From"] = self.sender
        msg["To"] = ", ".join(self.recipients)
        msg.set_content(n.body)
        if self.port == 465:
            with smtplib.SMTP_SSL(self.host, self.port, context=ssl.create_default_context(), timeout=15) as s:
                if self.user:
                    s.login(self.user, self.pw)
                s.send_message(msg)
        else:
            with smtplib.SMTP(self.host, self.port, timeout=15) as s:
                s.ehlo()
                if self.port == 587 or s.has_extn("starttls"):
                    s.starttls(context=ssl.create_default_context())
                    s.ehlo()
                elif self.user and self.host.lower() not in ("localhost", "127.0.0.1", "::1"):
                    raise RuntimeError("Refusing to send SMTP credentials over unencrypted connection without STARTTLS")
                if self.user:
                    s.login(self.user, self.pw)
                s.send_message(msg)


def parse_notify_spec(spec: str) -> Notifier:
    """Turn a CLI string into a Notifier.

    Forms:
      slack:https://hooks.slack.com/services/...
      email:user@host.com,other@host.com
    """
    if spec.startswith("slack:"):
        return SlackWebhookNotifier(spec[len("slack:"):])
    if spec.startswith("email:"):
        recips = [r.strip() for r in spec[len("email:"):].split(",") if r.strip()]
        if not recips:
            raise ValueError("email: notifier needs at least one recipient")
        return EmailNotifier(recips)
    raise ValueError(f"Unknown notifier spec: {spec!r}. Use slack:URL or email:addr1,addr2")


# ── Diff payload ────────────────────────────────────────────────────────────

@dataclass
class WatchDiff:
    device: str
    bundle: str
    new_ids: Set[str]
    resolved_ids: Set[str]
    persistent_ids: Set[str]
    severity_summary: Dict[str, int] = field(default_factory=dict)

    @property
    def severity(self) -> str:
        if self.severity_summary.get("CRITICAL"):
            return "CRIT"
        if self.severity_summary.get("HIGH"):
            return "WARN"
        return "INFO"

    def to_text(self) -> str:
        lines = [
            f"Device: {self.device}",
            f"Bundle: {self.bundle}",
            "",
        ]
        if self.new_ids:
            lines.append(f"NEW ({len(self.new_ids)}): {', '.join(sorted(self.new_ids))}")
        if self.resolved_ids:
            lines.append(f"RESOLVED ({len(self.resolved_ids)}): {', '.join(sorted(self.resolved_ids))}")
        if self.persistent_ids:
            lines.append(f"PERSISTENT ({len(self.persistent_ids)}): "
                         f"{', '.join(sorted(self.persistent_ids))}")
        if self.severity_summary:
            sev_str = ", ".join(f"{c} {s}" for s, c in sorted(self.severity_summary.items()))
            lines.append("")
            lines.append(f"Severity totals: {sev_str}")
        return "\n".join(lines)


def _build_diff(prev_ids: List[str], result: BundleResult, device: str, bundle: str) -> WatchDiff:
    cur_ids = result.finding_ids
    prev = set(prev_ids or [])
    sev_counts: Dict[str, int] = {}
    for f in result.findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
    return WatchDiff(
        device=device,
        bundle=bundle,
        new_ids=cur_ids - prev,
        resolved_ids=prev - cur_ids,
        persistent_ids=cur_ids & prev,
        severity_summary=sev_counts,
    )


# ── Main watch loop ─────────────────────────────────────────────────────────

def _scan_dir(folder: str) -> List[str]:
    """List candidate bundle files (.zip) in `folder`, sorted by mtime."""
    out: List[str] = []
    try:
        for name in os.listdir(folder):
            if not name.lower().endswith(".zip"):
                continue
            full = os.path.join(folder, name)
            if os.path.isfile(full):
                out.append(full)
    except OSError:
        return []
    out.sort(key=lambda p: os.path.getmtime(p))
    return out


def watch_folder(
    folder: str,
    notifiers: Sequence[Notifier],
    *,
    poll_seconds: float = 10.0,
    hours: int = 24,
    device_regex: Optional[re.Pattern] = None,
    log: Optional[Callable[[str], None]] = None,
    once: bool = False,
) -> None:
    """Run the watch loop until interrupted.

    `once=True` does a single pass over current contents and returns (useful
    for cron-style invocation instead of long-running daemon).
    """
    log = log or print
    folder = os.path.abspath(os.path.expanduser(folder))
    if not os.path.isdir(folder):
        raise FileNotFoundError(f"watch folder does not exist: {folder}")

    try:
        from .product_config import analyzer_name as _cfg_analyzer_name
        alert_tag = _cfg_analyzer_name() or "Sift"
    except Exception:
        alert_tag = "Sift"

    state = _load_state()
    seen_paths: Set[str] = set()
    for s in state.values():
        if s.get("last_bundle"):
            seen_paths.add(s["last_bundle"])
        for pb in s.get("processed_bundles", []) or []:
            seen_paths.add(pb)
    log(f"[watcher] watching {folder} (poll={poll_seconds}s, devices known={len(state)})")

    while True:
        try:
            for bundle_path in _scan_dir(folder):
                if bundle_path in seen_paths:
                    continue
                if not _is_stable(bundle_path):
                    log(f"[watcher] skipping unstable file: {bundle_path}")
                    continue
                device = _device_label(bundle_path, device_regex)
                log(f"[watcher] new bundle for {device!r}: {os.path.basename(bundle_path)}")

                with tempfile.TemporaryDirectory(prefix="zsa_watch_", ignore_cleanup_errors=True) as work:
                    result = analyze_bundle(bundle_path, work, hours=hours, log=log)

                if result.error:
                    diff_text = f"ERROR analyzing {bundle_path}: {result.error}"
                    n = Notification(
                        title=f"[{alert_tag}] {device} bundle failed",
                        body=diff_text,
                        severity="WARN",
                    )
                else:
                    prev = state.get(device, {}).get("last_finding_ids", [])
                    diff = _build_diff(prev, result, device, os.path.basename(bundle_path))
                    n = Notification(
                        title=f"[{alert_tag}] {device} — {len(diff.new_ids)} new, "
                              f"{len(diff.resolved_ids)} resolved",
                        body=diff.to_text(),
                        severity=diff.severity,
                    )

                for notifier in notifiers:
                    try:
                        notifier.send(n)
                    except Exception as e:
                        log(f"[watcher] notifier {type(notifier).__name__} failed: {e}")

                prev_processed = list(state.get(device, {}).get("processed_bundles", []) or [])
                if bundle_path not in prev_processed:
                    prev_processed.append(bundle_path)
                state[device] = {
                    "last_bundle": bundle_path,
                    "processed_bundles": prev_processed[-200:],
                    "last_analyzed_at": datetime.datetime.now().isoformat(),
                    "last_finding_ids": sorted(result.finding_ids) if not result.error else state.get(device, {}).get("last_finding_ids", []),
                }
                _save_state(state)
                seen_paths.add(bundle_path)

            if once:
                return
        except KeyboardInterrupt:
            log("[watcher] interrupted, exiting")
            return
        except Exception as e:
            log(f"[watcher] loop error: {e}")
        time.sleep(poll_seconds)
