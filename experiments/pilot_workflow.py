"""Supervised physical-device pilot workflow for Sift clock-and-power studies.

Automates repetitive preflight validation, one-device/multi-device scheduling,
read-only log windowing and probe timing, independent service/power evidence
review, blind bundle allowlist preview/export, and labeled loopback rehearsals.

Safety invariants:
- No privileged changes, forced sleep, forced wake, system clock modification,
  live DNS edits, VPN/tunnel reconfiguration, corporate log scraping, or uploads.
- Service truth requires independent external confirmation of route, resolver,
  and destination service state; HTTP 5xx responses cannot establish tunnel loss.
- Configured service grace (--grace, default 15s) is independent of Sift's 10s
  wake settle threshold and never imports or queries Sift internals during review.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import fnmatch
import hashlib
import http.client
import http.server
import ipaddress
import itertools
import json
import math
import os
import platform
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
PIN = "324a61dc4d17209288e363028d2feacc817ce703"

POWERS = ["awake", "resume"]
CONDITIONS = ["sham", "transient_resolved", "persistent_dns", "persistent_tunnel"]
LABEL_COLUMNS = [
    "episode",
    "status",
    "observed_power",
    "observed_condition",
    "power_checked",
    "service_checked",
    "record_id",
]

PACK_SOURCE_PATTERNS: dict[str, dict[str, tuple[str, ...]]] = {
    "default": {
        "logs": (
            "zsatunnel*.log",
            "zsaservice*.log",
            "zsatray*.log",
            "zsatraymanager*.log",
            "zsaupdater*.log",
        ),
        "ledgers": ("upm_device_events.db",),
    },
    "globalprotect": {
        "logs": ("pangps*.log", "pangpa*.log", "pangphip*.log"),
        "ledgers": ("gp_power_events.db",),
    },
    "linux": {
        "logs": ("syslog*.log", "journal*.log", "networkmanager*.log", "daemon*.log"),
        "ledgers": (),
    },
    "iot": {
        "logs": ("edge*.log", "mqtt*.log", "gateway*.log", "modem*.log", "sensor*.log"),
        "ledgers": (),
    },
}

RESERVED_NAME_RE = re.compile(
    r"(truth|operator|probe|receipt|prior|answer|assign|private|review|label|"
    r"intervention|witness|power_trace|schedule|timing_landmarks|capture_summary)",
    re.IGNORECASE,
)

LEAKED_CONTENT_RE = re.compile(
    r"(\bpersistent_dns\b|\bpersistent_tunnel\b|\btransient_resolved\b|"
    r"\bassigned_condition\b|\bassigned_power\b|/check/[0-9a-f]{32}\b)",
    re.IGNORECASE,
)

TIMEOUT_ERRORS = frozenset({"TimeoutError", "timeout", "resolver_timeout"})


class PilotWorkflowError(ValueError):
    """Raised when a preflight, capture, review, or export safety check fails."""


def require(ok: Any, msg: str) -> None:
    if not ok:
        raise PilotWorkflowError(msg)


def utc_iso(ns: int | None = None) -> str:
    val = time.time_ns() if ns is None else ns
    return dt.datetime.fromtimestamp(val / 1e9, dt.timezone.utc).isoformat()


def parse_utc_ns(text: str | None) -> int | None:
    if not text or text.strip().lower() == "unknown":
        return None
    parsed = dt.datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    require(parsed.tzinfo is not None, f"Timestamp must include explicit UTC offset: {text!r}")
    return int(parsed.timestamp() * 1e9)


def validate_code(value: str) -> str:
    require(
        isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}", value)),
        f"Invalid opaque identifier: {value!r}",
    )
    return value


def sha256_file(path: Path) -> str:
    with Path(path).open("rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def load_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def save_json_exclusive(path: Path, payload: Any) -> None:
    path = Path(path)
    require(not path.exists(), f"Refusing output collision at existing file: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True, allow_nan=False)
        fh.write("\n")


def write_csv_exclusive(path: Path, rows: list[dict[str, Any]], fieldnames: list[str] | None = None) -> None:
    path = Path(path)
    require(not path.exists(), f"Refusing output collision at existing CSV: {path}")
    require(bool(rows), f"Refusing to write empty table: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    cols = fieldnames or list(dict.fromkeys(k for row in rows for k in row))
    with path.open("x", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=cols)
        writer.writeheader()
        writer.writerows(rows)


def read_csv_rows(path: Path) -> list[dict[str, str]]:
    with Path(path).open("r", encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def append_jsonl(path: Path, row: dict[str, Any]) -> None:
    with Path(path).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, sort_keys=True, allow_nan=False) + "\n")


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    path = Path(path)
    if not path.exists():
        return []
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return [json.loads(ln) for ln in lines]


def ensure_outside_repo(path: Path, label: str = "path") -> Path:
    resolved = Path(path).resolve()
    require(
        not resolved.is_relative_to(REPO_ROOT),
        f"{label} must reside outside the Sift repository ({REPO_ROOT}): {resolved}",
    )
    return resolved


def validate_private_ipv4(ip_text: str, allow_loopback: bool = False) -> str:
    try:
        addr = ipaddress.IPv4Address(ip_text)
    except ipaddress.AddressValueError as exc:
        raise PilotWorkflowError(f"Invalid IPv4 address {ip_text!r}: {exc}") from exc
    nets = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    if allow_loopback:
        nets.append("127.0.0.0/8")
    require(
        any(addr in ipaddress.ip_network(net) for net in nets),
        f"Address {ip_text!r} must be an isolated private IPv4 address"
        + (" (or loopback in rehearsal)" if allow_loopback else " (loopback disallowed in live lab config)"),
    )
    return str(addr)


def validate_lab_config(
    cfg: dict[str, Any],
    *,
    rehearsal: bool = False,
    pack: str = "default",
) -> dict[str, Any]:
    required_keys = {"direct", "tunnel", "dns_name", "port", "timeout", "rest_seconds", "logs"}
    optional_keys = {"optional_ledger", "pack"}
    unknown = set(cfg) - (required_keys | optional_keys)
    missing = required_keys - set(cfg)
    require(not missing and not unknown, f"Invalid config schema (missing={sorted(missing)}, unknown={sorted(unknown)})")

    direct_ip = validate_private_ipv4(str(cfg["direct"]), allow_loopback=rehearsal)
    tunnel_ip = validate_private_ipv4(str(cfg["tunnel"]), allow_loopback=rehearsal)
    require(direct_ip != tunnel_ip, "direct and tunnel targets must be distinct IPv4 addresses")

    dns_name = str(cfg["dns_name"])
    if rehearsal:
        require(
            dns_name == "localhost" or bool(re.fullmatch(r"[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.test\.?", dns_name)),
            f"Rehearsal dns_name must be 'localhost' or a .test domain, got {dns_name!r}",
        )
    else:
        require(
            bool(re.fullmatch(r"[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.test\.?", dns_name)),
            f"Lab dns_name must use a dedicated .test zone, got {dns_name!r}",
        )

    port = cfg["port"]
    timeout = cfg["timeout"]
    rest_seconds = cfg["rest_seconds"]
    require(isinstance(port, int) and not isinstance(port, bool) and 1024 <= port <= 65535, "port must be integer in 1024..65535")
    require(isinstance(timeout, (int, float)) and not isinstance(timeout, bool) and 0.1 <= float(timeout) <= 2.0, "timeout must be in 0.1..2.0s")
    require(
        isinstance(rest_seconds, (int, float)) and not isinstance(rest_seconds, bool) and 30 <= float(rest_seconds) <= 3600,
        "rest_seconds must be in 30..3600s",
    )
    require(
        isinstance(cfg["logs"], list) and all(isinstance(item, str) for item in cfg["logs"]),
        "logs must be a list of file path strings",
    )

    effective_pack = str(cfg.get("pack", pack))
    require(effective_pack in PACK_SOURCE_PATTERNS, f"Unsupported pack {effective_pack!r}")

    seen_names: set[str] = set()
    matched_pack_logs: list[str] = []
    unmatched_pack_logs: list[str] = []
    pack_globs = PACK_SOURCE_PATTERNS[effective_pack]["logs"]
    for raw_path in cfg["logs"]:
        p = Path(raw_path).expanduser()
        lower = p.name.lower()
        require(lower.endswith(".log"), f"Configured log must end with .log: {raw_path}")
        require(lower not in seen_names, f"Duplicate log basename {p.name!r} in config")
        require(not RESERVED_NAME_RE.search(p.name), f"Configured log basename uses reserved study word: {p.name}")
        seen_names.add(lower)
        if any(fnmatch.fnmatch(lower, pat) for pat in pack_globs):
            matched_pack_logs.append(p.name)
        else:
            unmatched_pack_logs.append(p.name)

    ledger_info = None
    if cfg.get("optional_ledger"):
        lp = Path(str(cfg["optional_ledger"])).expanduser()
        require(lp.suffix.lower() == ".db", f"optional_ledger must be a .db file: {lp}")
        require(not RESERVED_NAME_RE.search(lp.name), f"optional_ledger uses reserved word: {lp.name}")
        ledger_info = {
            "path": str(lp),
            "basename": lp.name,
            "exists": lp.is_file() and not lp.is_symlink(),
            "matches_pack_ledger": lp.name.lower() in PACK_SOURCE_PATTERNS[effective_pack]["ledgers"],
        }

    return {
        "direct": direct_ip,
        "tunnel": tunnel_ip,
        "dns_name": dns_name,
        "port": int(port),
        "timeout": float(timeout),
        "rest_seconds": float(rest_seconds),
        "pack": effective_pack,
        "log_count": len(cfg["logs"]),
        "matched_pack_logs": matched_pack_logs,
        "unmatched_pack_logs": unmatched_pack_logs,
        "manual_export_required": len(cfg["logs"]) == 0,
        "optional_ledger": ledger_info,
    }


def make_echo_server(bind_ip: str, port: int, receipts_path: Path, *, allow_loopback: bool = False) -> http.server.ThreadingHTTPServer:
    checked_ip = validate_private_ipv4(bind_ip, allow_loopback=allow_loopback)
    require(port == 0 or (1024 <= port <= 65535), "Echo server port must be in 1024..65535 (or 0 in loopback rehearsal)")
    if port != 0:
        require(not allow_loopback or checked_ip.startswith("127."), "Verify bind mode")

    class EchoHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def setup(self) -> None:
            super().setup()
            self.connection.settimeout(3)

        def do_GET(self) -> None:
            now_ns = time.time_ns()
            if not re.fullmatch(r"/check/[0-9a-f]{32}", self.path):
                self.send_error(404)
                return
            status_code = int(getattr(self.server, "lab_status", 200))
            payload = {
                "marker": self.path.split("/")[-1],
                "server_ns": now_ns,
                "status": status_code,
            }
            with getattr(self.server, "lock"):
                append_jsonl(receipts_path, payload)
            body = json.dumps(payload, sort_keys=True).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer((checked_ip, port), EchoHandler)
    srv.lock = threading.Lock()  # type: ignore[attr-defined]
    srv.lab_status = 200  # type: ignore[attr-defined]
    return srv


def probe_once(
    cfg: dict[str, Any],
    kind: str,
    lookup: Callable[[], str] | None = None,
) -> dict[str, Any]:
    require(kind in ("direct", "named", "tunnel"), f"Unknown probe kind: {kind!r}")
    marker = uuid.uuid4().hex
    send_ns = time.time_ns()
    mono_start = time.monotonic_ns()
    row: dict[str, Any] = {
        "kind": kind,
        "marker": marker,
        "send_ns": send_ns,
        "mono_ns": mono_start,
        "attempted": True,
        "ok": False,
        "error": "",
        "http_status": None,
        "server_ns": None,
    }
    target_ip = str(cfg["tunnel"] if kind == "tunnel" else cfg["direct"])
    conn: http.client.HTTPConnection | None = None
    try:
        if kind == "named":
            if lookup is None:
                resolver_code = "import socket,sys;print(socket.gethostbyname(sys.argv[1]))"
                proc = subprocess.run(
                    [sys.executable, "-I", "-c", resolver_code, str(cfg["dns_name"])],
                    capture_output=True,
                    text=True,
                    timeout=float(cfg["timeout"]),
                )
                if proc.returncode != 0:
                    if "gaierror" in proc.stderr:
                        raise socket.gaierror("name resolution failed")
                    raise RuntimeError("resolver_worker_failed")
                resolved_ip = proc.stdout.strip()
            else:
                resolved_ip = lookup()
            if resolved_ip != target_ip:
                raise ValueError(f"unexpected_resolved_ip:{resolved_ip}")
        conn = http.client.HTTPConnection(target_ip, int(cfg["port"]), timeout=float(cfg["timeout"]))
        conn.request("GET", f"/check/{marker}")
        resp = conn.getresponse()
        data = json.loads(resp.read(1024))
        require(data.get("marker") == marker and isinstance(data.get("server_ns"), int), "bad echo payload")
        row.update(
            ok=(resp.status == 200),
            http_status=int(resp.status),
            server_ns=int(data["server_ns"]),
            error="" if resp.status == 200 else f"http_{resp.status}",
        )
    except socket.gaierror:
        row["error"] = "dns_error"
    except subprocess.TimeoutExpired:
        row["error"] = "resolver_timeout"
    except TimeoutError:
        row["error"] = "TimeoutError"
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        RuntimeError,
        http.client.HTTPException,
        PilotWorkflowError,
    ) as exc:
        err_name = type(exc).__name__
        if isinstance(exc, ValueError) and str(exc).startswith("unexpected_resolved_ip:"):
            err_name = "unexpected_resolved_address"
        row["error"] = err_name
    finally:
        if conn is not None:
            conn.close()
    row.update(
        end_ns=time.time_ns(),
        elapsed_ns=time.monotonic_ns() - mono_start,
    )
    return row


def probe_batch(cfg: dict[str, Any], lookup: Callable[[], str] | None = None) -> list[dict[str, Any]]:
    with ThreadPoolExecutor(max_workers=3) as pool:
        return list(pool.map(lambda k: probe_once(cfg, k, lookup), ("direct", "named", "tunnel")))


def run_probe_phase(
    cfg: dict[str, Any],
    probes_path: Path,
    phase: str,
    cycles: int,
    *,
    interval_s: float = 5.0,
    lookup: Callable[[], str] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> list[dict[str, Any]]:
    start_mono = monotonic_fn()
    collected: list[dict[str, Any]] = []
    for slot in range(cycles):
        target_mono = start_mono + interval_s * slot
        wait_s = max(0.0, target_mono - monotonic_fn())
        if wait_s > 0:
            sleep_fn(wait_s)
        late_s = monotonic_fn() - target_mono
        batch_rows = probe_batch(cfg, lookup)
        for item in batch_rows:
            rec = dict(item, phase=phase, slot=slot, late_s=round(late_s, 4))
            append_jsonl(probes_path, rec)
            collected.append(rec)
        if phase == "baseline":
            require(
                all(r["ok"] for r in batch_rows),
                f"Baseline control failed at slot {slot}: {[r['kind'] + ':' + (r['error'] or 'ok') for r in batch_rows]}",
            )
    return collected


def begin_log_snapshots(cfg: dict[str, Any]) -> dict[str, dict[str, Any]]:
    snapshots: dict[str, dict[str, Any]] = {}
    for raw_path in cfg["logs"]:
        fpath = Path(raw_path).expanduser()
        require(
            fpath.exists() and fpath.is_file() and not fpath.is_symlink(),
            f"Log path must be an existing regular non-symlink file: {fpath}",
        )
        require(os.access(fpath, os.R_OK), f"Log file is not readable: {fpath}")
        lower = fpath.name.lower()
        require(lower.endswith(".log") and lower not in snapshots, f"Duplicate or non-.log source: {fpath.name}")
        st = fpath.stat()
        with fpath.open("rb") as fh:
            fh.seek(max(0, st.st_size - 128))
            tail = fh.read(128)
        require(not tail or tail.endswith(b"\n"), f"Partial starting line in {fpath.name}")
        snapshots[lower] = {
            "path": fpath,
            "basename": fpath.name,
            "st_dev": st.st_dev,
            "st_ino": st.st_ino,
            "start_size": st.st_size,
            "tail_bytes": tail,
        }
    return snapshots


def finish_log_snapshots(snapshots: dict[str, dict[str, Any]], candidate_logs_dir: Path) -> dict[str, Any]:
    require(not candidate_logs_dir.exists(), f"candidate_logs output already exists: {candidate_logs_dir}")
    candidate_logs_dir.mkdir(parents=True)
    per_file: list[dict[str, Any]] = []
    issues: list[str] = []
    total_appended = 0

    for snap in snapshots.values():
        fpath: Path = snap["path"]
        require(fpath.exists() and fpath.is_file() and not fpath.is_symlink(), f"Log disappeared or became symlink: {fpath}")
        with fpath.open("rb") as fh:
            st = os.fstat(fh.fileno())
            if (st.st_dev, st.st_ino) != (snap["st_dev"], snap["st_ino"]):
                issues.append("log_rotated")
                raise PilotWorkflowError(f"Log rotated during capture: {fpath.name}")
            if st.st_size < snap["start_size"]:
                issues.append("log_truncated")
                raise PilotWorkflowError(f"Log truncated during capture: {fpath.name}")
            tail: bytes = snap["tail_bytes"]
            fh.seek(snap["start_size"] - len(tail))
            if fh.read(len(tail)) != tail:
                issues.append("lost_log_coverage")
                raise PilotWorkflowError(f"Baseline prefix bytes mutated (lost log coverage) in {fpath.name}")
            appended = fh.read(st.st_size - snap["start_size"])
            if appended and not appended.endswith(b"\n"):
                issues.append("partial_end_line")
                raise PilotWorkflowError(f"Partial trailing line write detected in {fpath.name}")
            try:
                appended.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise PilotWorkflowError(f"Non-UTF-8 bytes appended to {fpath.name}: {exc}") from exc
            dest = candidate_logs_dir / snap["basename"]
            with dest.open("xb") as out_fh:
                out_fh.write(appended)
            total_appended += len(appended)
            per_file.append(
                {
                    "basename": snap["basename"],
                    "appended_bytes": len(appended),
                    "sha256": sha256_file(dest),
                }
            )

    if snapshots and total_appended == 0:
        issues.append("zero_appended_log_bytes")
    return {
        "tracked_files": len(snapshots),
        "total_appended_bytes": total_appended,
        "files": per_file,
        "issues": sorted(set(issues)),
    }


def collect_readonly_power_trace(
    episode_vault: Path,
    start_ns: int,
    *,
    platform_override: str | None = None,
    runner: Callable[..., Any] = subprocess.run,
) -> dict[str, Any]:
    """Read-only macOS/Windows power event collector. Never modifies OS power state."""
    plat = platform_override if platform_override is not None else sys.platform
    try:
        if plat == "darwin":
            raw = runner(
                ["/usr/bin/pmset", "-g", "log"],
                capture_output=True,
                timeout=45,
                check=True,
                text=True,
                errors="replace",
            )
            since = dt.datetime.fromtimestamp(start_ns / 1e9 - 120).strftime("%Y-%m-%d %H:%M:%S")
            filtered = [
                line
                for line in raw.stdout.splitlines()
                if line[:19] >= since
                and re.match(r"^\d{4}-\d{2}-\d{2}", line)
                and re.search(r"Sleep|Wake|Standby|DarkWake", line, re.IGNORECASE)
            ]
            text = "\n".join(filtered)
            source = "macos_pmset_readonly"
        elif plat == "win32":
            lookback_s = max(120, int((time.time_ns() - start_ns) / 1e9 + 120))
            ps_cmd = (
                "$ErrorActionPreference='Stop'; "
                "Get-WinEvent -FilterHashtable @{LogName='System'; "
                "ProviderName=@('Microsoft-Windows-Kernel-Power','Microsoft-Windows-Power-Troubleshooter'); "
                f"StartTime=(Get-Date).AddSeconds(-{lookback_s})}} | "
                "Select-Object @{N='UTC'; E={$_.TimeCreated.ToUniversalTime().ToString('o')}},Id,ProviderName,RecordId | "
                "ConvertTo-Csv -NoTypeInformation"
            )
            raw = runner(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                timeout=45,
                check=True,
                capture_output=True,
                text=True,
                errors="replace",
            )
            lines = [ln for ln in raw.stdout.splitlines() if ln.strip()]
            # CSV header alone counts as empty records
            text = "\n".join(lines) if len(lines) > 1 else ""
            source = "windows_get_winevent_readonly"
        else:
            return {"status": "manual_trace_required", "source": plat, "record_count": 0}

        if not text.strip():
            return {"status": "no_records_manual_trace_required", "source": source, "record_count": 0}

        dest = episode_vault / "private_power.txt"
        dest.write_text(text + "\n", encoding="utf-8")
        rec_count = max(0, len(text.splitlines()) - (1 if plat == "win32" else 0))
        return {
            "status": "review_private_power_txt",
            "source": source,
            "record_count": rec_count,
            "file": "private_power.txt",
        }
    except Exception as exc:
        return {
            "status": f"manual_trace_required:{type(exc).__name__}",
            "source": plat,
            "record_count": 0,
        }


def validate_schedule_ordinal(
    schedule_dir: Path,
    episode: str,
    vault_dir: Path | None = None,
    *,
    allow_out_of_order: bool = False,
) -> dict[str, Any]:
    op_dir = schedule_dir / "private_operator" if (schedule_dir / "private_operator").is_dir() else schedule_dir
    op_csv = op_dir / "operator.csv"
    sched_json = op_dir / "schedule.json"
    require(op_csv.is_file() and sched_json.is_file(), f"Missing operator.csv or schedule.json in {op_dir}")
    meta = load_json(sched_json)
    require(meta.get("operator_digest") == sha256_file(op_csv), "schedule.json operator_digest mismatch (edited schedule)")
    rows = read_csv_rows(op_csv)
    by_ep = {validate_code(r["episode"]): r for r in rows}
    require(len(by_ep) == len(rows), "Duplicate episode IDs in operator.csv")
    require(episode in by_ep, f"Episode {episode!r} is not present in schedule {op_csv}")

    target = by_ep[episode]
    target_order = int(target["order"])
    same_block = [
        r
        for r in rows
        if r["device"] == target["device"] and str(r["session_day"]) == str(target["session_day"])
    ]
    orders = sorted(int(r["order"]) for r in same_block)
    require(orders == list(range(1, len(same_block) + 1)), "Corrupted ordinal sequence in operator.csv")

    missing_prior: list[str] = []
    if vault_dir is not None and vault_dir.exists():
        for r in same_block:
            if int(r["order"]) < target_order and not (vault_dir / r["episode"]).exists():
                missing_prior.append(r["episode"])
        if missing_prior and not allow_out_of_order:
            raise PilotWorkflowError(
                f"Episode {episode} has ordinal {target_order}, but earlier scheduled episodes {missing_prior} "
                "have no vault directory; preserve randomized order or pass --allow-out-of-order to log deviation."
            )

    return {
        "episode": episode,
        "device": target["device"],
        "session_day": int(target["session_day"]),
        "order": target_order,
        "missing_prior_ordinals": missing_prior,
    }


def cmd_preflight(
    config_path: Path,
    *,
    out_dir: Path | None = None,
    schedule_dir: Path | None = None,
    episode: str | None = None,
    receipts: list[Path] | None = None,
    witness_path: Path | None = None,
    rehearsal: bool = False,
    probe_live: bool = False,
    pack: str = "default",
) -> dict[str, Any]:
    ensure_outside_repo(config_path, "Lab configuration file")
    if out_dir is not None:
        ensure_outside_repo(out_dir, "Output directory")
        require(not out_dir.exists(), f"Output collision: {out_dir} already exists")

    cfg = load_json(config_path)
    cfg_report = validate_lab_config(cfg, rehearsal=rehearsal, pack=pack)
    snapshots = begin_log_snapshots(cfg)

    ordinal_report = None
    if schedule_dir is not None:
        ensure_outside_repo(schedule_dir, "Schedule directory")
        if episode is not None:
            validate_code(episode)
            ordinal_report = validate_schedule_ordinal(schedule_dir, episode, out_dir)

    evidence_report: dict[str, Any] = {
        "receipts_checked": [],
        "witness_checked": None,
        "live_probe": None,
    }
    for rpath in receipts or []:
        ensure_outside_repo(rpath, "Receipt path")
        require(rpath.exists() and rpath.is_file() and not rpath.is_symlink(), f"Unavailable receipt file: {rpath}")
        recs = read_jsonl(rpath)
        evidence_report["receipts_checked"].append({"basename": rpath.name, "records": len(recs)})

    if witness_path is not None:
        ensure_outside_repo(witness_path, "Witness path")
        require(witness_path.exists() and witness_path.is_file() and not witness_path.is_symlink(), f"Unavailable witness file: {witness_path}")
        wrecs = read_jsonl(witness_path)
        evidence_report["witness_checked"] = {"basename": witness_path.name, "records": len(wrecs)}

    if probe_live:
        batch = probe_batch(cfg)
        evidence_report["live_probe"] = [
            {"kind": r["kind"], "ok": r["ok"], "error": r["error"], "elapsed_ms": round(r["elapsed_ns"] / 1e6, 2)}
            for r in batch
        ]
        require(all(r["ok"] for r in batch), f"Live preflight probe failed: {evidence_report['live_probe']}")

    return {
        "status": "ok",
        "simulated": bool(rehearsal),
        "config": cfg_report,
        "readable_append_logs": len(snapshots),
        "ordinal": ordinal_report,
        "reference_evidence": evidence_report,
    }


def cmd_plan(
    out_dir: Path,
    *,
    devices: int = 1,
    days: int = 1,
    seed: int = 210126,
    pack: str = "default",
    service_grace_s: float = 15.0,
) -> dict[str, Any]:
    ensure_outside_repo(out_dir, "Plan directory")
    require(not out_dir.exists(), f"Refusing output collision at existing plan directory: {out_dir}")
    require(1 <= devices <= 500 and 1 <= days <= 90, "Unsupported devices/days plan range")
    require(pack in PACK_SOURCE_PATTERNS, f"Unsupported pack {pack!r}")
    require(service_grace_s >= 0, "service_grace_s must be non-negative")

    rng = random.Random(seed)
    total_episodes = devices * days * 8
    ids = list(range(1, total_episodes + 1))
    rng.shuffle(ids)

    rows: list[dict[str, Any]] = []
    for dev_idx, day_idx in itertools.product(range(1, devices + 1), range(1, days + 1)):
        block = list(itertools.product(POWERS, CONDITIONS))
        rng.shuffle(block)
        for order_idx, (power, cond) in enumerate(block, 1):
            rows.append(
                {
                    "episode": f"E{ids.pop():03d}",
                    "device": f"D{dev_idx}",
                    "session_day": day_idx,
                    "order": order_idx,
                    "assigned_power": power,
                    "assigned_condition": cond,
                    "seed": seed,
                }
            )

    cells = {(r["device"], r["session_day"], r["assigned_power"], r["assigned_condition"]) for r in rows}
    require(len(cells) == total_episodes, "Plan failed unique cell invariant")

    priv_op = out_dir / "private_operator"
    priv_ev = out_dir / "private_evidence"
    blind_dir = out_dir / "blind"
    rev_dir = out_dir / "reviewers"
    for d in (priv_op, priv_ev, blind_dir, rev_dir):
        d.mkdir(parents=True)

    write_csv_exclusive(priv_op / "operator.csv", rows)
    write_csv_exclusive(
        priv_op / "interventions.csv",
        [
            {
                "episode": r["episode"],
                "start_utc": "",
                "stop_utc": "",
                "verified_restored_utc": "",
                "scheduled_return_utc": "",
                "actual_os_resume_utc": "",
                "interactive_readiness_utc": "",
                "first_transaction_utc": "",
                "end_of_capture_utc": "",
                "route_confirmed": "",
                "resolver_confirmed": "",
                "service_confirmed": "",
                "power_confirmed": "",
                "device_profile_id": "",
                "power_record_id": "",
                "observer_record_id": "",
                "notes": "",
            }
            for r in rows
        ],
    )

    blank_review_rows = [
        dict.fromkeys(LABEL_COLUMNS, "") | {"episode": r["episode"]}
        for r in sorted(rows, key=lambda item: item["episode"])
    ]
    for rev_name in ("reviewer1", "reviewer2", "adjudicated"):
        write_csv_exclusive(rev_dir / f"{rev_name}.csv", blank_review_rows, fieldnames=LABEL_COLUMNS)

    schedule_meta = {
        "pin": PIN,
        "pack": pack,
        "seed": seed,
        "devices": devices,
        "days": days,
        "scheduled_episodes": len(rows),
        "unique_cells_per_device_day": 8,
        "operator_digest": sha256_file(priv_op / "operator.csv"),
        "protocol": {
            "baseline_cycles": 3,
            "post_cycles": 24,
            "post_interval_s": 5.0,
            "recovery_cycles": 3,
            "service_grace_s": float(service_grace_s),
            "sift_wake_settle_s_independent": 10.0,
        },
        "simulated": False,
        "physical_trials": 0,
    }
    save_json_exclusive(priv_op / "schedule.json", schedule_meta)
    return {
        "schedule": schedule_meta,
        "episodes": [r["episode"] for r in rows],
        "unique_cells": sorted(
            f"{r['assigned_power']}:{r['assigned_condition']}"
            for r in rows
            if r["device"] == "D1" and r["session_day"] == 1
        ),
    }


def execute_capture(
    cfg: dict[str, Any],
    episode: str,
    vault_root: Path,
    *,
    schedule_dir: Path | None = None,
    rehearsal: bool = False,
    interval_s: float = 5.0,
    actual_os_resume_utc: str | None = None,
    interactive_readiness_utc: str | None = None,
    lookup: Callable[[], str] | None = None,
    wall_ns_fn: Callable[[], int] = time.time_ns,
    monotonic_ns_fn: Callable[[], int] = time.monotonic_ns,
    sleep_fn: Callable[[float], None] = time.sleep,
    prompt_fn: Callable[[str], str] = input,
    power_collector: Callable[[Path, int], dict[str, Any]] | None = None,
    allow_out_of_order: bool = False,
) -> dict[str, Any]:
    ensure_outside_repo(vault_root, "Private evidence vault")
    validate_code(episode)
    cfg_summary = validate_lab_config(cfg, rehearsal=rehearsal)

    if actual_os_resume_utc is not None:
        parse_utc_ns(actual_os_resume_utc)
    if interactive_readiness_utc is not None:
        parse_utc_ns(interactive_readiness_utc)

    ordinal_info = None
    if schedule_dir is not None:
        ordinal_info = validate_schedule_ordinal(
            schedule_dir,
            episode,
            vault_root,
            allow_out_of_order=allow_out_of_order,
        )

    ep_vault = vault_root / episode
    require(not ep_vault.exists(), f"Refusing output collision at existing episode vault: {ep_vault}")
    ep_vault.mkdir(parents=True)

    t0_ns = wall_ns_fn()
    probes_path = ep_vault / "probes.jsonl"
    operator_log = ep_vault / "operator.jsonl"
    issues: list[str] = []

    def mark(event: str, **extra: Any) -> None:
        append_jsonl(
            operator_log,
            {
                "event": event,
                "time_ns": wall_ns_fn(),
                "mono_ns": monotonic_ns_fn(),
                **extra,
            },
        )

    mark(
        "begin",
        episode=episode,
        device_os=platform.system(),
        os_release=platform.release(),
        simulated=bool(rehearsal),
        config_sha=hashlib.sha256(json.dumps(cfg, sort_keys=True).encode("utf-8")).hexdigest(),
    )

    scheduled_return_ns: int | None = None
    first_tx_ns: int | None = None
    log_result: dict[str, Any] | None = None
    power_result: dict[str, Any] | None = None

    def mono_s() -> float:
        return monotonic_ns_fn() / 1e9

    try:
        snapshots = begin_log_snapshots(cfg)
        run_probe_phase(
            cfg,
            probes_path,
            "baseline",
            3,
            interval_s=interval_s,
            lookup=lookup,
            sleep_fn=sleep_fn,
            monotonic_fn=mono_s,
        )

        rest_ns = int(float(cfg["rest_seconds"]) * 1e9)
        rest_wall_start = wall_ns_fn()
        rest_mono_start = monotonic_ns_fn()
        scheduled_return_ns = rest_wall_start + rest_ns
        mark("rest", planned_target_ns=scheduled_return_ns, scheduled_return_utc=utc_iso(scheduled_return_ns))

        max_mono_budget_ns = rest_ns + int(60 * 1e9)
        while wall_ns_fn() < scheduled_return_ns:
            mono_elapsed = monotonic_ns_fn() - rest_mono_start
            wall_elapsed = wall_ns_fn() - rest_wall_start
            if mono_elapsed > max_mono_budget_ns or wall_elapsed < -int(1e9):
                issues.append("abnormal_clock_change")
                raise PilotWorkflowError("Abnormal wall-vs-monotonic clock movement during rest; inspect timing")
            remaining_s = max(0.0, (scheduled_return_ns - wall_ns_fn()) / 1e9)
            sleep_fn(min(0.25, remaining_s))

        # Also check post-rest forward jump vs monotonic elapsed when non-simulated
        if not rehearsal:
            wall_delta = wall_ns_fn() - rest_wall_start
            mono_delta = monotonic_ns_fn() - rest_mono_start
            if abs(wall_delta - mono_delta) > int(5 * 1e9):
                issues.append("abnormal_clock_change")

        mark("first_possible_attempt")
        post_rows = run_probe_phase(
            cfg,
            probes_path,
            "post",
            24,
            interval_s=interval_s,
            lookup=lookup,
            sleep_fn=sleep_fn,
            monotonic_fn=mono_s,
        )
        if post_rows:
            first_tx_ns = min(r["send_ns"] for r in post_rows if r["slot"] == 0)

        log_result = finish_log_snapshots(snapshots, ep_vault / "candidate_logs")
        issues.extend(log_result["issues"])
        mark("capture_closed", appended_bytes=log_result["total_appended_bytes"])

        prompt_fn("Restore the lab condition to normal healthy operation, then press Enter to verify recovery: ")
        mark("restore_reported")

        washout_rows = run_probe_phase(
            cfg,
            probes_path,
            "washout",
            3,
            interval_s=interval_s,
            lookup=lookup,
            sleep_fn=sleep_fn,
            monotonic_fn=mono_s,
        )
        if any(not r["ok"] for r in washout_rows):
            issues.append("recovery_failure")
            raise PilotWorkflowError("Recovery/washout probe failed; keep lab condition under restoration check")

        collector = power_collector or collect_readonly_power_trace
        power_result = collector(ep_vault, t0_ns)
        mark("finished", power_status=power_result["status"])
        status = "complete"
    except (Exception, KeyboardInterrupt) as exc:
        status = "incomplete"
        reason = f"{type(exc).__name__}:{exc}"
        mark("incomplete", reason=type(exc).__name__, detail=str(exc)[:240])
        landmarks = {
            "episode": episode,
            "status": status,
            "failure_reason": reason,
            "simulated": bool(rehearsal),
            "physical_trials": 0 if rehearsal else 1,
            "scheduled_return_utc": utc_iso(scheduled_return_ns) if scheduled_return_ns is not None else "unknown",
            "actual_os_resume_utc": actual_os_resume_utc if actual_os_resume_utc else "unknown",
            "interactive_readiness_utc": interactive_readiness_utc if interactive_readiness_utc else "unknown",
            "first_transaction_utc": utc_iso(first_tx_ns) if first_tx_ns is not None else "unknown",
            "observed_power_state": "unknown",
            "issues": sorted(set(issues)),
        }
        save_json_exclusive(ep_vault / "timing_landmarks.json", landmarks)
        raise

    landmarks = {
        "episode": episode,
        "status": status,
        "simulated": bool(rehearsal),
        "physical_trials": 0 if rehearsal else 1,
        "scheduled_return_utc": utc_iso(scheduled_return_ns) if scheduled_return_ns is not None else "unknown",
        "actual_os_resume_utc": actual_os_resume_utc if actual_os_resume_utc else "unknown",
        "interactive_readiness_utc": interactive_readiness_utc if interactive_readiness_utc else "unknown",
        "first_transaction_utc": utc_iso(first_tx_ns) if first_tx_ns is not None else "unknown",
        "observed_power_state": "unknown",
        "ordinal": ordinal_info,
        "logs": log_result,
        "power_trace": power_result,
        "config_summary": cfg_summary,
        "issues": sorted(set(issues)),
    }
    save_json_exclusive(ep_vault / "timing_landmarks.json", landmarks)
    return landmarks


def evaluate_episode_evidence(
    probes_path: Path,
    receipt_paths: list[Path],
    *,
    return_utc: str | None = None,
    scheduled_return_utc: str | None = None,
    actual_os_resume_utc: str | None = None,
    interactive_readiness_utc: str | None = None,
    grace_s: float = 15.0,
    post_slots: int = 24,
    post_interval_s: float = 5.0,
    witness_path: Path | None = None,
    landmarks_path: Path | None = None,
    route_confirmed: bool = False,
    resolver_confirmed: bool = False,
    service_confirmed: bool = False,
    power_confirmed_state: str = "unknown",
    simulated: bool = False,
) -> dict[str, Any]:
    """Screen probe receipts, clock jumps, absent attempts vs timeouts, and external confirmations.

    Note: `grace_s` (default 15.0s) is the service-truth evaluation grace period and is strictly
    independent of Sift's 10.0s `WAKE_SETTLE_S` sleep-isolation window.
    """
    require(grace_s >= 0, "Service grace period must be non-negative")
    require(
        power_confirmed_state in ("unknown", "awake", "resume"),
        f"power_confirmed_state must be 'unknown', 'awake', or 'resume', got {power_confirmed_state!r}",
    )

    saved_landmarks: dict[str, Any] = {}
    if landmarks_path is not None and landmarks_path.is_file():
        saved_landmarks = load_json(landmarks_path)

    eff_scheduled_utc = scheduled_return_utc or saved_landmarks.get("scheduled_return_utc") or "unknown"
    eff_os_resume_utc = actual_os_resume_utc or return_utc or saved_landmarks.get("actual_os_resume_utc") or "unknown"
    eff_interactive_utc = interactive_readiness_utc or saved_landmarks.get("interactive_readiness_utc") or "unknown"

    anchor_utc = return_utc or (eff_os_resume_utc if eff_os_resume_utc != "unknown" else None)
    return_ns = parse_utc_ns(anchor_utc)

    records = read_jsonl(probes_path)
    received: dict[str, dict[str, Any]] = {}
    for rpath in receipt_paths:
        for rec in read_jsonl(rpath):
            require(rec["marker"] not in received, f"Duplicate server receipt marker: {rec['marker']}")
            received[rec["marker"]] = rec

    by_slot: dict[tuple[str, int, str], dict[str, Any]] = {}
    seen_markers: set[str] = set()
    issues: list[str] = list(saved_landmarks.get("issues", []))
    markers: list[dict[str, Any]] = []
    timeouts: list[dict[str, Any]] = []
    server_http_errors: list[dict[str, Any]] = []

    for r in records:
        key = (str(r["phase"]), int(r["slot"]), str(r["kind"]))
        require(key not in by_slot and r["marker"] not in seen_markers, f"Duplicate probe observation: {key}")
        seen_markers.add(r["marker"])
        by_slot[key] = r

        if float(r.get("late_s", 0.0)) > 1.0:
            issues.append("late_slot")
        if abs((int(r["end_ns"]) - int(r["send_ns"])) - int(r["elapsed_ns"])) > 100_000_000:
            issues.append("clock_jump")

        err = str(r.get("error", ""))
        if err in TIMEOUT_ERRORS:
            timeouts.append(
                {
                    "phase": r["phase"],
                    "slot": r["slot"],
                    "kind": r["kind"],
                    "error": err,
                    "elapsed_ms": round(int(r["elapsed_ns"]) / 1e6, 2),
                }
            )
        if err.startswith("http_5"):
            server_http_errors.append(
                {
                    "phase": r["phase"],
                    "slot": r["slot"],
                    "kind": r["kind"],
                    "error": err,
                }
            )
            if r["kind"] == "tunnel" and r["phase"] == "post":
                issues.append("tunnel_http_server_error_not_tunnel_failure")

        if r.get("ok") or r.get("server_ns") is not None:
            rec = received.get(r["marker"])
            if rec is None:
                issues.append("missing_receipt")
            elif int(r["server_ns"]) != int(rec["server_ns"]) or (int(rec["status"]) == 200) != bool(r["ok"]):
                issues.append("receipt_mismatch")
            elif r["kind"] == "direct":
                markers.append(
                    {
                        "phase": r["phase"],
                        "slot": r["slot"],
                        "marker": r["marker"],
                        "offset_lower_ms": (int(r["server_ns"]) - int(r["end_ns"])) / 1e6,
                        "offset_upper_ms": (int(r["server_ns"]) - int(r["send_ns"])) / 1e6,
                    }
                )

        if err in ("RuntimeError", "KeyError", "TypeError", "ValueError", "JSONDecodeError", "unexpected_resolved_address"):
            issues.append("probe_error")

    expected_keys = {
        (phase, slot_idx, kind)
        for phase, count in (("baseline", 3), ("post", post_slots), ("washout", 3))
        for slot_idx in range(count)
        for kind in ("direct", "named", "tunnel")
    }
    absent_attempts = sorted(
        [{"phase": ph, "slot": sl, "kind": kd} for (ph, sl, kd) in (expected_keys - set(by_slot))],
        key=lambda x: (x["phase"], x["slot"], x["kind"]),
    )
    extra_keys = set(by_slot) - expected_keys
    if absent_attempts:
        issues.append("absent_attempt")
    if extra_keys:
        issues.append("extra_unexpected_records")

    if any(not by_slot[k]["ok"] for k in by_slot if k[0] == "baseline"):
        issues.append("baseline_failure")
    if any(not by_slot[k]["ok"] for k in by_slot if k[0] == "washout"):
        issues.append("recovery_failure")

    first_post_rows = [by_slot.get(("post", 0, k)) for k in ("direct", "named", "tunnel")]
    present_first_post = [r for r in first_post_rows if r is not None]
    first_tx_utc = (
        utc_iso(min(int(r["send_ns"]) for r in present_first_post))
        if present_first_post
        else saved_landmarks.get("first_transaction_utc", "unknown")
    )

    witness_healthy = None
    if witness_path is not None and witness_path.is_file():
        w_rows = read_jsonl(witness_path)
        witness_healthy = bool(w_rows) and all(bool(w.get("ok")) for w in w_rows)
        if not witness_healthy:
            issues.append("witness_service_unhealthy")

    streak = {"named": 0, "tunnel": 0}
    longest = {"named": 0, "tunnel": 0}
    failures = {"named": 0, "tunnel": 0}
    settled_slots = 0
    first_delay_s: float | None = None

    if return_ns is None:
        issues.append("unknown_return_reference")
    else:
        for slot_idx in range(post_slots):
            triple = [by_slot.get(("post", slot_idx, k)) for k in ("direct", "named", "tunnel")]
            if not all(triple):
                streak = {"named": 0, "tunnel": 0}
                continue
            ctrl, dns_row, tun_row = triple  # type: ignore[misc]
            assert ctrl is not None and dns_row is not None and tun_row is not None
            if not ctrl["ok"]:
                issues.append("control_down")
            if min(int(x["send_ns"]) for x in (ctrl, dns_row, tun_row)) < return_ns + int(grace_s * 1e9):
                continue
            settled_slots += 1

            # Named DNS check: valid DNS impairment requires DNS/resolver failure while direct & tunnel work
            failures["named"] += int(not dns_row["ok"])
            dns_valid = (
                (not dns_row["ok"])
                and bool(ctrl["ok"])
                and bool(tun_row["ok"])
                and str(dns_row["error"]) in ("dns_error", "resolver_timeout")
            )
            streak["named"] = streak["named"] + 1 if dns_valid else 0
            longest["named"] = max(longest["named"], streak["named"])

            # Tunnel check: HTTP 5xx server response proves packets traversed tunnel to server -> NOT tunnel failure!
            failures["tunnel"] += int(not tun_row["ok"])
            tun_err = str(tun_row["error"])
            tun_valid = (
                (not tun_row["ok"])
                and bool(ctrl["ok"])
                and bool(dns_row["ok"])
                and not tun_err.startswith("http_")
            )
            streak["tunnel"] = streak["tunnel"] + 1 if tun_valid else 0
            longest["tunnel"] = max(longest["tunnel"], streak["tunnel"])

        if settled_slots < 3:
            issues.append("too_little_after_grace")

        first_direct = by_slot.get(("post", 0, "direct"))
        first_delay_s = (int(first_direct["send_ns"]) - return_ns) / 1e9 if first_direct else None
        if first_delay_s is None or not (-1.0 <= first_delay_s <= 5.0):
            issues.append("misaligned_start")

        last_direct = by_slot.get(("post", post_slots - 1, "direct"))
        if post_slots == 24 and post_interval_s == 5.0:
            if not last_direct or not (110.0 <= (int(last_direct["send_ns"]) - return_ns) / 1e9 <= 122.0):
                issues.append("misaligned_end")

    dedup_issues = sorted(set(issues))
    candidates = [k for k, v in longest.items() if v >= 3]
    if dedup_issues or len(candidates) > 1:
        probe_observation = "uncertain"
    elif candidates:
        probe_observation = f"{candidates[0]}_impairment"
    elif any(failures.values()):
        probe_observation = "review_intermittent"
    else:
        probe_observation = "settled_clean"

    eff_service_confirmed = bool(service_confirmed or (witness_healthy is True))
    missing_confirmations: list[str] = []
    if not route_confirmed:
        missing_confirmations.append("route")
    if not resolver_confirmed:
        missing_confirmations.append("resolver")
    if not eff_service_confirmed:
        missing_confirmations.append("service")
    if power_confirmed_state == "unknown":
        missing_confirmations.append("power")

    if dedup_issues or missing_confirmations:
        confirmed_service_state = "unknown"
    else:
        confirmed_service_state = f"confirmed_{probe_observation}"

    return {
        "simulated": bool(simulated or saved_landmarks.get("simulated", False)),
        "physical_trials": 0 if (simulated or saved_landmarks.get("simulated", False)) else 1,
        "probe_observation": probe_observation,
        "confirmed_service_state": confirmed_service_state,
        "actual_power_state": power_confirmed_state,
        "missing_external_confirmations": missing_confirmations,
        "external_confirmations": {
            "route_confirmed": bool(route_confirmed),
            "resolver_confirmed": bool(resolver_confirmed),
            "service_confirmed": eff_service_confirmed,
            "witness_healthy": witness_healthy,
            "power_confirmed_state": power_confirmed_state,
        },
        "landmarks": {
            "scheduled_return_utc": eff_scheduled_utc,
            "actual_os_resume_utc": eff_os_resume_utc,
            "interactive_readiness_utc": eff_interactive_utc,
            "first_transaction_utc": first_tx_utc,
        },
        "issues": dedup_issues,
        "absent_attempts": absent_attempts,
        "timeouts": timeouts,
        "server_http_errors": server_http_errors,
        "failures": failures,
        "longest_valid_streak": longest,
        "settled_slots": settled_slots,
        "first_delay_s": first_delay_s,
        "service_grace_s": float(grace_s),
        "sift_wake_settle_s_independent": 10.0,
        "return_ns": return_ns,
        "markers": markers,
    }


def export_blind_bundle(
    episode_vault: Path,
    blind_root: Path,
    *,
    episode: str | None = None,
    pack: str = "default",
    allowlist: list[str] | None = None,
    optional_ledger: Path | None = None,
    preview_only: bool = True,
    out_manifest: Path | None = None,
) -> dict[str, Any]:
    """Preview or export an allowlisted, flat blind episode bundle with leakage screening."""
    ensure_outside_repo(episode_vault, "Episode vault")
    ensure_outside_repo(blind_root, "Blind export directory")
    require(pack in PACK_SOURCE_PATTERNS, f"Unsupported pack {pack!r}")

    ep_id = validate_code(episode or episode_vault.name)
    dest_dir = blind_root / ep_id
    if not preview_only:
        require(not dest_dir.exists(), f"Refusing output collision at existing blind bundle: {dest_dir}")

    patterns = tuple(p.lower() for p in allowlist) if allowlist else (
        PACK_SOURCE_PATTERNS[pack]["logs"] + PACK_SOURCE_PATTERNS[pack]["ledgers"]
    )

    cand_dir = episode_vault / "candidate_logs"
    require(cand_dir.is_dir() and not cand_dir.is_symlink(), f"Missing candidate_logs directory in {episode_vault}")

    approved_files: list[dict[str, Any]] = []
    blocked_files: list[dict[str, Any]] = []

    # Audit every file inside episode_vault so the preview shows both blocked private artifacts and approved logs
    for item in sorted(episode_vault.rglob("*")):
        require(not item.is_symlink(), f"Symlink forbidden in episode vault: {item}")
        if not item.is_file():
            continue
        rel = item.relative_to(episode_vault).as_posix()
        in_candidate_logs = item.parent.resolve() == cand_dir.resolve()
        lower = item.name.lower()

        reasons: list[str] = []
        if not in_candidate_logs:
            reasons.append("outside_candidate_logs")
        if RESERVED_NAME_RE.search(item.name):
            reasons.append("reserved_filename")
        if item.suffix.lower() not in (".log", ".db"):
            reasons.append("disallowed_extension")
        if not any(fnmatch.fnmatch(lower, pat) for pat in patterns):
            reasons.append("not_in_allowlist")

        if not reasons and item.suffix.lower() == ".log":
            text = item.read_text(encoding="utf-8")
            leak = LEAKED_CONTENT_RE.search(text)
            if leak:
                reasons.append(f"leaked_label_or_probe_marker:{leak.group(0)}")

        if reasons:
            blocked_files.append({"relative_path": rel, "basename": item.name, "reasons": reasons})
        else:
            approved_files.append(
                {
                    "source_path": item,
                    "relative_path": rel,
                    "basename": item.name,
                    "size_bytes": item.stat().st_size,
                    "sha256": sha256_file(item),
                }
            )

    if optional_ledger is not None:
        ensure_outside_repo(optional_ledger, "Optional ledger")
        require(optional_ledger.is_file() and not optional_ledger.is_symlink(), f"Invalid optional_ledger: {optional_ledger}")
        lname = optional_ledger.name.lower()
        l_reasons: list[str] = []
        if RESERVED_NAME_RE.search(optional_ledger.name):
            l_reasons.append("reserved_filename")
        if optional_ledger.suffix.lower() != ".db":
            l_reasons.append("disallowed_extension")
        if not any(fnmatch.fnmatch(lname, pat) for pat in patterns):
            l_reasons.append("not_in_allowlist")
        if any(a["basename"].lower() == lname for a in approved_files):
            l_reasons.append("duplicate_basename")
        require(not l_reasons, f"Optional ledger rejected by allowlist: {l_reasons}")
        approved_files.append(
            {
                "source_path": optional_ledger,
                "relative_path": optional_ledger.name,
                "basename": optional_ledger.name,
                "size_bytes": optional_ledger.stat().st_size,
                "sha256": sha256_file(optional_ledger),
            }
        )

    require(bool(approved_files), "Refusing blind export with zero approved files")

    exported = False
    if not preview_only:
        dest_dir.mkdir(parents=True)
        for entry in approved_files:
            src: Path = entry["source_path"]
            target = dest_dir / entry["basename"]
            shutil.copyfile(src, target)
            require(sha256_file(target) == entry["sha256"], f"Digest mismatch copying {entry['basename']}")
        exported = True

    public_approved = [
        {
            "basename": e["basename"],
            "relative_path": e["relative_path"],
            "size_bytes": e["size_bytes"],
            "sha256": e["sha256"],
        }
        for e in approved_files
    ]
    report = {
        "episode": ep_id,
        "pack": pack,
        "preview_only": bool(preview_only),
        "exported": exported,
        "allowlist_patterns": list(patterns),
        "approved_count": len(public_approved),
        "blocked_count": len(blocked_files),
        "approved_files": public_approved,
        "blocked_files": blocked_files,
    }
    if out_manifest is not None:
        ensure_outside_repo(out_manifest, "Export manifest")
        save_json_exclusive(out_manifest, report)
    return report


def run_rehearsal_suite(out_dir: Path) -> dict[str, Any]:
    """Run labeled local loopback and mocked-collector checks without live interventions."""
    ensure_outside_repo(out_dir, "Rehearsal output directory")
    require(not out_dir.exists(), f"Refusing output collision at existing rehearsal directory: {out_dir}")
    out_dir.mkdir(parents=True)

    checks: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp_raw:
        tmp = Path(tmp_raw)
        rec_a = out_dir / "receipts_direct.jsonl"
        rec_b = out_dir / "receipts_tunnel.jsonl"
        witness_ok = out_dir / "witness_healthy.jsonl"

        with (
            make_echo_server("127.0.0.1", 0, rec_a, allow_loopback=True) as srv_a,
            make_echo_server("127.0.0.2", srv_a.server_address[1], rec_b, allow_loopback=True) as srv_b,
        ):
            for srv in (srv_a, srv_b):
                threading.Thread(target=srv.serve_forever, daemon=True).start()

            port = srv_a.server_address[1]
            zlog = tmp / "ZSATunnel_2026.log"
            zlog.write_bytes(b"2026-12-21T00:00:00Z INF prior baseline line\n")

            cfg = {
                "direct": "127.0.0.1",
                "tunnel": "127.0.0.2",
                "dns_name": "localhost",
                "port": port,
                "timeout": 1.2,
                "rest_seconds": 30,
                "logs": [str(zlog)],
            }
            append_jsonl(
                witness_ok,
                {"kind": "tunnel", "ok": True, "slot": 0, "late_s": 0.0},
            )

            # 1. Full state-machine dry capture with virtual rest clock + blind export preview & execute
            virt_wall = [time.time_ns()]

            def fast_wall_ns() -> int:
                virt_wall[0] += int(5 * 1e9)
                return virt_wall[0]

            orig_begin = begin_log_snapshots

            def hooked_sleep(sec: float) -> None:
                time.sleep(min(sec, 0.005))

            with zlog.open("ab") as fh:
                pass

            # Append episode line right after baseline via custom prompt hook check or wrapper
            vault_dir = out_dir / "vault"
            # Write episode bytes during prompt before close? Wait: logs close BEFORE prompt, so append via lookup wrapper!
            appended_flag = [False]

            def localhost_lookup() -> str:
                if not appended_flag[0]:
                    with zlog.open("ab") as fh:
                        fh.write(b"2026-12-21T00:03:05Z INF tunnel keepalive ok\n")
                    appended_flag[0] = True
                return "127.0.0.1"

            cap_res = execute_capture(
                cfg,
                "SIM01",
                vault_dir,
                rehearsal=True,
                interval_s=0.01,
                lookup=localhost_lookup,
                wall_ns_fn=fast_wall_ns,
                sleep_fn=hooked_sleep,
                prompt_fn=lambda _: "",
                power_collector=lambda folder, s_ns: {
                    "status": "simulated_only",
                    "source": "mock",
                    "record_count": 0,
                },
            )
            preview = export_blind_bundle(
                vault_dir / "SIM01",
                out_dir / "blind",
                preview_only=True,
            )
            exported = export_blind_bundle(
                vault_dir / "SIM01",
                out_dir / "blind",
                preview_only=False,
            )
            checks.append(
                {
                    "case": "capture_and_blind_export",
                    "passed": (
                        cap_res["status"] == "complete"
                        and cap_res["landmarks"]["actual_os_resume_utc"] == "unknown"
                        if "landmarks" in cap_res
                        else cap_res["actual_os_resume_utc"] == "unknown"
                    )
                    and preview["preview_only"]
                    and exported["exported"]
                    and exported["approved_count"] == 1,
                    "detail": "90 probes, episode-only log slice, blind allowlist export",
                }
            )

            # 2. Review cases: healthy, DNS error, HTTP 503 (must NOT confirm tunnel failure!), absent attempt, missing receipt, failed control, failed recovery
            def dns_fail() -> str:
                raise socket.gaierror("simulated_dns_failure")

            for case_name, setup_mode in (
                ("healthy_confirmed", "healthy"),
                ("dns_impairment_confirmed", "dns_fail"),
                ("http_503_not_tunnel_failure", "http_503"),
                ("absent_attempt_vs_timeout", "absent"),
                ("missing_receipt", "bad_receipt"),
                ("failed_recovery", "bad_recovery"),
                ("control_down", "control_down"),
            ):
                p_file = out_dir / f"probes_{case_name}.jsonl"
                run_probe_phase(cfg, p_file, "baseline", 3, interval_s=0.01, lookup=lambda: "127.0.0.1")
                ret_ns = time.time_ns()
                ret_utc = utc_iso(ret_ns)
                if setup_mode == "http_503":
                    srv_b.lab_status = 503  # type: ignore[attr-defined]
                if setup_mode == "control_down":
                    srv_a.lab_status = 503  # type: ignore[attr-defined]
                run_probe_phase(
                    cfg,
                    p_file,
                    "post",
                    5,
                    interval_s=0.01,
                    lookup=dns_fail if setup_mode == "dns_fail" else (lambda: "127.0.0.1"),
                )
                srv_a.lab_status = 200  # type: ignore[attr-defined]
                srv_b.lab_status = 503 if setup_mode == "bad_recovery" else 200  # type: ignore[attr-defined]
                run_probe_phase(cfg, p_file, "washout", 3, interval_s=0.01, lookup=lambda: "127.0.0.1")
                srv_b.lab_status = 200  # type: ignore[attr-defined]

                if setup_mode == "absent":
                    rows = read_jsonl(p_file)
                    rows.pop(12)  # remove one post-return attempt completely
                    p_file = out_dir / f"probes_{case_name}_edited.jsonl"
                    for item in rows:
                        append_jsonl(p_file, item)

                used_receipts = [rec_a] if setup_mode == "bad_receipt" else [rec_a, rec_b]
                rev = evaluate_episode_evidence(
                    p_file,
                    used_receipts,
                    return_utc=ret_utc,
                    grace_s=0.0,
                    post_slots=5,
                    post_interval_s=0.01,
                    witness_path=witness_ok,
                    route_confirmed=True,
                    resolver_confirmed=True,
                    service_confirmed=True,
                    power_confirmed_state="resume",
                    simulated=True,
                )
                save_json_exclusive(out_dir / f"review_{case_name}.json", rev)

                if setup_mode == "healthy":
                    ok = rev["confirmed_service_state"] == "confirmed_settled_clean"
                elif setup_mode == "dns_fail":
                    ok = rev["confirmed_service_state"] == "confirmed_named_impairment"
                elif setup_mode == "http_503":
                    ok = (
                        "tunnel_http_server_error_not_tunnel_failure" in rev["issues"]
                        and rev["confirmed_service_state"] == "unknown"
                    )
                elif setup_mode == "absent":
                    ok = "absent_attempt" in rev["issues"] and len(rev["absent_attempts"]) == 1 and len(rev["timeouts"]) == 0
                elif setup_mode == "bad_receipt":
                    ok = "missing_receipt" in rev["issues"] and rev["confirmed_service_state"] == "unknown"
                elif setup_mode == "bad_recovery":
                    ok = "recovery_failure" in rev["issues"] and rev["confirmed_service_state"] == "unknown"
                else:
                    ok = "control_down" in rev["issues"] and rev["confirmed_service_state"] == "unknown"

                checks.append(
                    {
                        "case": case_name,
                        "passed": bool(ok),
                        "detail": f"obs={rev['probe_observation']} confirmed={rev['confirmed_service_state']} issues={rev['issues']}",
                    }
                )

            for srv in (srv_a, srv_b):
                srv.shutdown()

        # 3. Mocked read-only macOS and Windows power collectors
        for plat, sample_stdout in (
            ("darwin", "2026-01-01 12:00:00 -0600 Sleep   Entering Sleep state\n2026-01-02 00:00:00 -0600 Display is turned on"),
            ("win32", '"UTC","Id","ProviderName","RecordId"\n"2026-01-01T18:00:00.0000000Z","42","Microsoft-Windows-Kernel-Power","101"'),
        ):
            pdir = out_dir / f"mock_power_{plat}"
            pdir.mkdir()
            res = collect_readonly_power_trace(
                pdir,
                1767268800000000000,
                platform_override=plat,
                runner=lambda *a, **k: argparse.Namespace(stdout=sample_stdout),
            )
            checks.append(
                {
                    "case": f"mock_power_{plat}",
                    "passed": res["status"] == "review_private_power_txt" and (pdir / "private_power.txt").is_file(),
                    "detail": f"source={res['source']} records={res['record_count']}",
                }
            )

    require(all(c["passed"] for c in checks), f"Rehearsal self-check failed: {[c for c in checks if not c['passed']]}")
    summary = {
        "simulated": True,
        "physical_trials": 0,
        "simulation_notice": "Loopback sockets, virtual wait, and mocked OS collector outputs only. Zero physical device trials.",
        "checks_passed": sum(1 for c in checks if c["passed"]),
        "checks_total": len(checks),
        "checks": checks,
    }
    save_json_exclusive(out_dir / "rehearsal_summary.json", summary)
    write_csv_exclusive(out_dir / "rehearsal_checks.csv", checks)
    return summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pre = sub.add_parser("preflight", help="Validate lab config, paths, ports, log basenames, ordinal, and collisions")
    p_pre.add_argument("--config", type=Path, required=True)
    p_pre.add_argument("--out", type=Path, default=None, help="Target output directory to check for collisions")
    p_pre.add_argument("--schedule-dir", type=Path, default=None)
    p_pre.add_argument("--episode", default=None)
    p_pre.add_argument("--receipts", type=Path, nargs="*", default=None)
    p_pre.add_argument("--witness", type=Path, default=None)
    p_pre.add_argument("--pack", default="default", choices=sorted(PACK_SOURCE_PATTERNS))
    p_pre.add_argument("--rehearsal", action="store_true", help="Allow loopback addresses for labeled local rehearsals")
    p_pre.add_argument("--probe-live", action="store_true", help="Send one live direct/named/tunnel preflight batch")
    p_pre.add_argument("--report-out", type=Path, default=None)

    p_plan = sub.add_parser("plan", help="Generate separated operator, evidence, blind, and reviewer schedule folders")
    p_plan.add_argument("--out", type=Path, required=True)
    p_plan.add_argument("--devices", type=int, default=1)
    p_plan.add_argument("--days", type=int, default=1)
    p_plan.add_argument("--seed", type=int, default=210126)
    p_plan.add_argument("--pack", default="default", choices=sorted(PACK_SOURCE_PATTERNS))
    p_plan.add_argument("--grace", type=float, default=15.0)

    p_srv = sub.add_parser("serve", help="Run plain-HTTP fixed echo receipt server on an isolated private IPv4 address")
    p_srv.add_argument("--bind", required=True)
    p_srv.add_argument("--port", type=int, default=8765)
    p_srv.add_argument("--receipts", type=Path, required=True)
    p_srv.add_argument("--rehearsal", action="store_true")

    p_wit = sub.add_parser("witness", help="Continuously check direct and tunnel lab targets from an independent vantage")
    p_wit.add_argument("--config", type=Path, required=True)
    p_wit.add_argument("--out", type=Path, required=True)
    p_wit.add_argument("--seconds", type=int, default=1800)
    p_wit.add_argument("--interval", type=float, default=5.0)
    p_wit.add_argument("--rehearsal", action="store_true")

    p_cap = sub.add_parser("capture", help="Execute 3 baseline + rest + 24 post-return (5s) + 3 recovery cycles")
    p_cap.add_argument("--config", type=Path, required=True)
    p_cap.add_argument("--episode", required=True)
    p_cap.add_argument("--out", type=Path, required=True, help="Private evidence vault root outside repo")
    p_cap.add_argument("--schedule-dir", type=Path, default=None)
    p_cap.add_argument("--actual-os-resume-utc", default=None)
    p_cap.add_argument("--interactive-readiness-utc", default=None)
    p_cap.add_argument("--allow-out-of-order", action="store_true")
    p_cap.add_argument("--rehearsal", action="store_true")

    p_rev = sub.add_parser("review", help="Review probe receipts, power/service confirmations, and timing landmarks")
    p_rev.add_argument("--vault", type=Path, required=True, help="Episode vault folder containing probes.jsonl")
    p_rev.add_argument("--receipts", type=Path, nargs="+", required=True)
    p_rev.add_argument("--out", type=Path, required=True)
    p_rev.add_argument("--return-utc", default=None)
    p_rev.add_argument("--scheduled-return-utc", default=None)
    p_rev.add_argument("--actual-os-resume-utc", default=None)
    p_rev.add_argument("--interactive-readiness-utc", default=None)
    p_rev.add_argument("--grace", type=float, default=15.0)
    p_rev.add_argument("--witness", type=Path, default=None)
    p_rev.add_argument("--confirm-route", action="store_true")
    p_rev.add_argument("--confirm-resolver", action="store_true")
    p_rev.add_argument("--confirm-service", action="store_true")
    p_rev.add_argument("--confirm-power", default="unknown", choices=["unknown", "awake", "resume"])
    p_rev.add_argument("--simulated", action="store_true")

    p_exp = sub.add_parser("export-blind", help="Preview or execute allowlist export of a flat blind episode bundle")
    p_exp.add_argument("--vault", type=Path, required=True, help="Episode vault folder")
    p_exp.add_argument("--blind-root", type=Path, required=True)
    p_exp.add_argument("--episode", default=None)
    p_exp.add_argument("--pack", default="default", choices=sorted(PACK_SOURCE_PATTERNS))
    p_exp.add_argument("--allow", nargs="*", default=None, help="Explicit filename globs overriding pack defaults")
    p_exp.add_argument("--optional-ledger", type=Path, default=None)
    mode_grp = p_exp.add_mutually_exclusive_group()
    mode_grp.add_argument("--preview", action="store_true", help="Release preview only without copying files (default)")
    mode_grp.add_argument("--execute", action="store_true", help="Copy allowlisted files into blind-root/<EPISODE>")
    p_exp.add_argument("--out", type=Path, default=None, help="Optional JSON report path")

    p_reh = sub.add_parser("rehearse", help="Run labeled local loopback and mocked OS collector verification suite")
    p_reh.add_argument("--out", type=Path, required=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "preflight":
        rep = cmd_preflight(
            args.config,
            out_dir=args.out,
            schedule_dir=args.schedule_dir,
            episode=args.episode,
            receipts=args.receipts,
            witness_path=args.witness,
            rehearsal=args.rehearsal,
            probe_live=args.probe_live,
            pack=args.pack,
        )
        if args.report_out is not None:
            ensure_outside_repo(args.report_out, "Preflight report")
            save_json_exclusive(args.report_out, rep)
        print(json.dumps(rep, indent=2, sort_keys=True))
        return 0

    if args.cmd == "plan":
        rep = cmd_plan(
            args.out,
            devices=args.devices,
            days=args.days,
            seed=args.seed,
            pack=args.pack,
            service_grace_s=args.grace,
        )
        print(json.dumps(rep, indent=2, sort_keys=True))
        return 0

    if args.cmd == "serve":
        ensure_outside_repo(args.receipts, "Receipts output")
        require(1024 <= args.port <= 65535, "port must be in 1024..65535")
        require(not args.receipts.exists(), f"Refusing output collision at {args.receipts}")
        args.receipts.parent.mkdir(parents=True, exist_ok=True)
        args.receipts.touch(exist_ok=False)
        with make_echo_server(args.bind, args.port, args.receipts, allow_loopback=args.rehearsal) as srv:
            print(f"Serving echo markers on {args.bind}:{args.port}. Stop with Ctrl+C.", flush=True)
            try:
                srv.serve_forever()
            except KeyboardInterrupt:
                pass
        return 0

    if args.cmd == "witness":
        ensure_outside_repo(args.config, "Lab config")
        ensure_outside_repo(args.out, "Witness output")
        require(not args.out.exists(), f"Refusing output collision at {args.out}")
        cfg = load_json(args.config)
        validate_lab_config(cfg, rehearsal=args.rehearsal)
        require(0 < args.seconds <= 86400 and args.interval > 0, "Invalid witness duration or interval")
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.touch(exist_ok=False)
        start = time.monotonic()
        total = math.ceil(args.seconds / args.interval)
        with ThreadPoolExecutor(max_workers=2) as pool:
            for slot in range(total):
                target = start + args.interval * slot
                time.sleep(max(0.0, target - time.monotonic()))
                late = time.monotonic() - target
                rows = list(pool.map(lambda k: probe_once(cfg, k), ("direct", "tunnel")))
                for row in rows:
                    append_jsonl(args.out, dict(row, slot=slot, late_s=round(late, 4)))
        return 0

    if args.cmd == "capture":
        ensure_outside_repo(args.config, "Lab config")
        cfg = load_json(args.config)
        rep = execute_capture(
            cfg,
            args.episode,
            args.out,
            schedule_dir=args.schedule_dir,
            rehearsal=args.rehearsal,
            actual_os_resume_utc=args.actual_os_resume_utc,
            interactive_readiness_utc=args.interactive_readiness_utc,
            allow_out_of_order=args.allow_out_of_order,
        )
        print(json.dumps(rep, indent=2, sort_keys=True))
        return 0

    if args.cmd == "review":
        ensure_outside_repo(args.vault, "Episode vault")
        ensure_outside_repo(args.out, "Review output")
        for rp in args.receipts:
            ensure_outside_repo(rp, "Receipt file")
        rep = evaluate_episode_evidence(
            args.vault / "probes.jsonl",
            args.receipts,
            return_utc=args.return_utc,
            scheduled_return_utc=args.scheduled_return_utc,
            actual_os_resume_utc=args.actual_os_resume_utc,
            interactive_readiness_utc=args.interactive_readiness_utc,
            grace_s=args.grace,
            witness_path=args.witness,
            landmarks_path=args.vault / "timing_landmarks.json",
            route_confirmed=args.confirm_route,
            resolver_confirmed=args.confirm_resolver,
            service_confirmed=args.confirm_service,
            power_confirmed_state=args.confirm_power,
            simulated=args.simulated,
        )
        save_json_exclusive(args.out, rep)
        print(json.dumps(rep, indent=2, sort_keys=True))
        return 0

    if args.cmd == "export-blind":
        preview_only = not bool(args.execute)
        rep = export_blind_bundle(
            args.vault,
            args.blind_root,
            episode=args.episode,
            pack=args.pack,
            allowlist=args.allow,
            optional_ledger=args.optional_ledger,
            preview_only=preview_only,
            out_manifest=args.out,
        )
        print(json.dumps(rep, indent=2, sort_keys=True))
        return 0

    if args.cmd == "rehearse":
        rep = run_rehearsal_suite(args.out)
        print(json.dumps(rep, indent=2, sort_keys=True))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
