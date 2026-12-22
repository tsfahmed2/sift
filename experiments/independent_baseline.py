"""Genuinely independent diagnostic baseline comparator outside the Sift import path.

This module uses ONLY Python's standard library and ordinary plain-text endpoint
`.log` records (`iso_client_text_log_v1`). It never imports `sift` or
`zscaler_analyzer`, and never reads Sift findings, calibrated clocks, dependency
graphs, sleep tags, SQLite power ledgers, scenario names, schedules, labels,
probe markers, or server receipts.

Frozen specification (`FROZEN_BASELINE_SPEC_V1`):
- Supported format: UTF-8 `.log` files with ISO-8601-style line timestamps
  `YYYY-MM-DD[T ]HH:MM:SS(.ffffff)?(Z|([+-]HH:?MM))?` (at least 2 parsed lines
  and >=50% timestamp parse ratio across non-empty lines). Other formats
  (e.g., OTLP JSONL, syslog without ISO date, binary `.evtx`) return an honest
  `status="unsupported"`.
- Return landmark (observable in plain-text logs without truth):
  1. `observed_wake_marker`: latest explicit wake notification line within 300s
     of the episode end (`t_max - t_wake <= 300s`), with `settle_grace_s = 10.0`
     and post-return window `(t_wake + 10.0s, t_wake + 130.0s]`.
  2. `trailing_awake_window`: comparable landmark for matched awake controls
     (no wake line in logs) or long post-wake sessions (`t_max - t_wake > 300s`),
     anchored at `max(t_min, t_max - 120.0s)` with `settle_grace_s = 0.0` while
     still excluding any events inside earlier `[sleep, wake + 10.0s]` intervals.
- Decision & abstention rules:
  - Deduplicate identical `(timestamp_us, offset_min, normalized_message)` lines
    across all `.log` files so filenames and duplicate lines cannot alter counts.
  - Clear any `dns` or `tunnel` fault hits at or before the latest observed
    recovery message for that class.
  - Nominate `dns` and/or `tunnel` independently iff >=2 distinct unrecovered
    post-landmark timestamps span >=10.0 seconds.
  - Abstain (`status="abstained"`, `abstained=True`) when >=1 unrecovered awake
    fault hit occurs after the landmark/settle window without meeting the repeat
    rule, or when mixed timezone offsets make fault-vs-recovery ordering ambiguous.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import importlib.abc
import json
import re
import sys
from pathlib import Path
from typing import Any

FROZEN_BASELINE_SPEC_V1: dict[str, Any] = {
    "spec_id": "independent_log_repeat_baseline_v1",
    "supported_format": "iso_client_text_log_v1",
    "supported_classes": ["dns", "tunnel"],
    "uses_sift_imports": False,
    "uses_sqlite_power_ledger": False,
    "min_parsed_lines": 2,
    "min_timestamp_parse_ratio": 0.50,
    "wake_recent_horizon_s": 300.0,
    "wake_settle_grace_s": 10.0,
    "post_return_window_s": 120.0,
    "repeat_min_distinct_timestamps": 2,
    "repeat_min_span_s": 10.0,
    "abstention_policy": [
        "unrepeated_or_short_span_awake_fault",
        "mixed_clock_offset_fault_recovery_ambiguity",
    ],
}

ISO_LINE_RE = re.compile(
    r"^\s*(?P<ymd>\d{4}-\d{2}-\d{2})[T ]"
    r"(?P<hms>\d{2}:\d{2}:\d{2})(?P<frac>\.\d{1,9})?"
    r"(?:\((?P<paren_tz>[+-]\d{4})\)|(?P<iso_tz>Z|[+-]\d{2}:?\d{2}))?"
    r"\s*(?P<body>.*)$"
)

SLEEP_MARKER_RE = re.compile(
    r"\b(?:sleep\s+notification\s+recvd|nsworkspacewillsleepnotification|"
    r"entering\s+sleep\s+state|system\s+entering\s+suspend|begin\s+rest\s+suspend)\b",
    re.IGNORECASE,
)

WAKE_MARKER_RE = re.compile(
    r"\b(?:wake\s+notification\s+recvd|nsworkspacedidwakenotification|"
    r"system\s+(?:resumed|returned)\s+from\s+sleep(?:\s+state)?|"
    r"pbt_apmresumeautomatic|resume\s+notification\s+recvd)\b",
    re.IGNORECASE,
)

SLEEP_SUPPRESSED_DISTRACTOR_RE = re.compile(
    r"\bskip\s+raising\b.*\bsleep\s+state\b",
    re.IGNORECASE,
)

DNS_FAILURE_RE = re.compile(
    r"\b(?:dns\s+(?:resolution|lookup|query)\s+(?:failed|error|timed?\s*out)|"
    r"nxdomain|servfail|getaddrinfo\s+failed|"
    r"name\s+resolution\s+(?:failed|error|timed?\s*out)|"
    r"failed\s+to\s+resolve\s+(?:host|domain|name|study\s+name))\b",
    re.IGNORECASE,
)

DNS_DISTRACTOR_RE = re.compile(
    r"\b(?:dns\s+cache\s+(?:initialized|flushed|hit|warm)|"
    r"dns\s+server\s+configured|mdns|bonjour|llmnr|dns\s+ttl)\b",
    re.IGNORECASE,
)

DNS_RECOVERY_RE = re.compile(
    r"\b(?:dns\s+(?:resolution|lookup|service)\s+(?:restored|recovered|succeeded|ok)|"
    r"name\s+resolution\s+restored|resolved\s+successfully)\b",
    re.IGNORECASE,
)

TUNNEL_FAILURE_RE = re.compile(
    r"\b(?:tunnel\s+(?:disconnect(?:ed)?|reset|down|failed|session\s+lost|establishment\s+failed)|"
    r"zcc_zia_state_flap_down|zpn\s+connection\s+failure|"
    r"isudpechoserverupimpl:\s+connection\s+failed\s+\(error:\s+timeout\)|"
    r"dtls\s+tunnel\s+(?:timeout|closed|failed)|"
    r"vpn\s+tunnel\s+(?:down|disconnected|failed))\b",
    re.IGNORECASE,
)

TUNNEL_DISTRACTOR_RE = re.compile(
    r"\b(?:updating\s+forwarding\s+profile|initialized\s+under\b.*\[tunnel_forwarding\]|"
    r"tunnel\s+keepalive\s+ok|checkztunnelhealth\s+called)\b",
    re.IGNORECASE,
)

TUNNEL_RECOVERY_RE = re.compile(
    r"\b(?:connection\s+restored|service\s+restored|"
    r"tunnel\s+(?:restored|established|up|connected|recovered)|"
    r"state\s+\[tunnel_forwarding\]\s+restored)\b",
    re.IGNORECASE,
)

RESERVED_AUX_RE = re.compile(
    r"(truth|operator|probe|receipt|prior|answer|assign|private|review|label|intervention|schedule|manifest|audit)",
    re.IGNORECASE,
)


class _BlockSiftImporter(importlib.abc.MetaPathFinder):
    """MetaPathFinder that blocks any import of `sift` or `zscaler_analyzer`."""

    def find_spec(self, fullname: str, path: Any, target: Any = None) -> Any:
        top = fullname.split(".", 1)[0]
        if top in ("sift", "zscaler_analyzer"):
            raise ImportError(f"Blocked forbidden import {fullname!r} in independent baseline comparator")
        return None


def _loaded_sift_modules() -> list[str]:
    return [
        m
        for m in sys.modules
        if m == "sift" or m.startswith("sift.") or m == "zscaler_analyzer" or m.startswith("zscaler_analyzer.")
    ]


def is_sift_blocker_active() -> bool:
    return any(isinstance(f, _BlockSiftImporter) for f in sys.meta_path)


def install_sift_import_blocker() -> None:
    assert_sift_not_loaded()
    if not is_sift_blocker_active():
        sys.meta_path.insert(0, _BlockSiftImporter())


def assert_sift_not_loaded() -> None:
    loaded = _loaded_sift_modules()
    if loaded:
        raise RuntimeError(f"Independent baseline invariant violated; Sift modules present: {loaded}")


def spec_digest() -> str:
    canonical = json.dumps(FROZEN_BASELINE_SPEC_V1, sort_keys=True).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _parse_tz_offset_minutes(paren_tz: str | None, iso_tz: str | None) -> int | None:
    raw = paren_tz or iso_tz
    if not raw:
        return None
    if raw == "Z":
        return 0
    cleaned = raw.replace(":", "")
    sign = -1 if cleaned[0] == "-" else 1
    hours = int(cleaned[1:3])
    mins = int(cleaned[3:5])
    return sign * (hours * 60 + mins)


def _normalize_body(body: str) -> str:
    # Strip optional `[pid:tid]` prefix and collapse whitespace so filename/pid noise does not create fake distinct events
    stripped = re.sub(r"^\[[0-9]+:[0-9]+\]\s*", "", body.strip())
    return re.sub(r"\s+", " ", stripped)


def _parse_iso_line(line: str) -> dict[str, Any] | None:
    m = ISO_LINE_RE.match(line)
    if not m:
        return None
    frac_raw = (m.group("frac") or "")[1:]
    micro = int((frac_raw + "000000")[:6]) if frac_raw else 0
    naive_dt = dt.datetime.strptime(f"{m.group('ymd')} {m.group('hms')}", "%Y-%m-%d %H:%M:%S").replace(
        microsecond=micro
    )
    offset_min = _parse_tz_offset_minutes(m.group("paren_tz"), m.group("iso_tz"))
    if offset_min is not None:
        tz = dt.timezone(dt.timedelta(minutes=offset_min))
        epoch_s = naive_dt.replace(tzinfo=tz).timestamp()
    else:
        # Naive wall-clock fallback in fixed UTC reference frame for relative delta comparisons within same basis
        epoch_s = naive_dt.replace(tzinfo=dt.timezone.utc).timestamp()
    norm_body = _normalize_body(m.group("body"))
    return {
        "epoch_s": float(epoch_s),
        "naive_epoch_s": float(naive_dt.replace(tzinfo=dt.timezone.utc).timestamp()),
        "offset_min": offset_min,
        "body": norm_body,
    }


def _classify_message(body: str) -> list[str]:
    tags: list[str] = []
    if SLEEP_MARKER_RE.search(body):
        tags.append("sleep_marker")
    if WAKE_MARKER_RE.search(body):
        tags.append("wake_marker")
    if SLEEP_SUPPRESSED_DISTRACTOR_RE.search(body):
        return tags

    if DNS_RECOVERY_RE.search(body):
        tags.append("dns_recovery")
    elif DNS_FAILURE_RE.search(body) and not DNS_DISTRACTOR_RE.search(body):
        tags.append("dns_failure")

    if TUNNEL_RECOVERY_RE.search(body):
        tags.append("tunnel_recovery")
    elif TUNNEL_FAILURE_RE.search(body) and not TUNNEL_DISTRACTOR_RE.search(body):
        tags.append("tunnel_failure")

    return tags


def predict_episode(
    episode_dir: Path,
    *,
    episode_id: str | None = None,
    require_no_sift: bool = False,
) -> dict[str, Any]:
    """Produce an independent per-episode diagnostic prediction from `.log` contents alone."""
    if require_no_sift or is_sift_blocker_active():
        assert_sift_not_loaded()
    episode_dir = Path(episode_dir)
    if not episode_dir.is_dir() or episode_dir.is_symlink():
        raise ValueError(f"Episode path must be a regular directory: {episode_dir}")

    ep_label = episode_id if episode_id is not None else episode_dir.name

    # Collect regular `.log` files while explicitly ignoring auxiliary/SQLite/Sift outputs and filenames
    log_files: list[Path] = []
    other_extensions: set[str] = set()
    ignored_sqlite_ledgers = 0
    for item in sorted(episode_dir.iterdir()):
        if item.is_symlink() or not item.is_file():
            continue
        if RESERVED_AUX_RE.search(item.name):
            continue
        suffix_lower = item.suffix.lower()
        name_lower = item.name.lower()
        if suffix_lower == ".log":
            log_files.append(item)
        elif suffix_lower == ".db":
            ignored_sqlite_ledgers += 1
        elif name_lower.endswith((".otlp.jsonl", ".otel.jsonl", ".otlp.json", ".otel.json")):
            other_extensions.add(".otlp.jsonl")
        else:
            other_extensions.add(suffix_lower or "<no_ext>")

    if not log_files:
        reason = (
            f"unsupported_format:no_plain_text_log_files(found={sorted(other_extensions)})"
            if other_extensions
            else "unsupported_format:empty_log_inputs"
        )
        return {
            "episode": ep_label,
            "spec_id": FROZEN_BASELINE_SPEC_V1["spec_id"],
            "spec_sha256": spec_digest(),
            "status": "unsupported",
            "supported": False,
            "unsupported": True,
            "abstained": False,
            "reason": reason,
            "predicted_classes": [],
            "predicted_label": "UNSUPPORTED",
            "landmark_mode": "none",
            "ignored_sqlite_ledgers": ignored_sqlite_ledgers,
            "diagnostics": {
                "non_empty_lines": 0,
                "parsed_iso_lines": 0,
                "deduplicated_records": 0,
                "other_extensions": sorted(other_extensions),
            },
        }

    non_empty_lines = 0
    parsed_raw: list[dict[str, Any]] = []
    for lf in log_files:
        try:
            content = lf.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return {
                "episode": ep_label,
                "spec_id": FROZEN_BASELINE_SPEC_V1["spec_id"],
                "spec_sha256": spec_digest(),
                "status": "unsupported",
                "supported": False,
                "unsupported": True,
                "abstained": False,
                "reason": "unsupported_format:non_utf8_log",
                "predicted_classes": [],
                "predicted_label": "UNSUPPORTED",
                "landmark_mode": "none",
                "ignored_sqlite_ledgers": ignored_sqlite_ledgers,
                "diagnostics": {"non_empty_lines": 0, "parsed_iso_lines": 0, "deduplicated_records": 0},
            }
        for raw_line in content.splitlines():
            if not raw_line.strip():
                continue
            non_empty_lines += 1
            parsed = _parse_iso_line(raw_line)
            if parsed is not None:
                parsed_raw.append(parsed)

    parse_ratio = (len(parsed_raw) / non_empty_lines) if non_empty_lines > 0 else 0.0
    if (
        len(parsed_raw) < int(FROZEN_BASELINE_SPEC_V1["min_parsed_lines"])
        or parse_ratio < float(FROZEN_BASELINE_SPEC_V1["min_timestamp_parse_ratio"])
    ):
        return {
            "episode": ep_label,
            "spec_id": FROZEN_BASELINE_SPEC_V1["spec_id"],
            "spec_sha256": spec_digest(),
            "status": "unsupported",
            "supported": False,
            "unsupported": True,
            "abstained": False,
            "reason": f"unsupported_format:insufficient_iso_lines(parsed={len(parsed_raw)},total={non_empty_lines})",
            "predicted_classes": [],
            "predicted_label": "UNSUPPORTED",
            "landmark_mode": "none",
            "ignored_sqlite_ledgers": ignored_sqlite_ledgers,
            "diagnostics": {
                "non_empty_lines": non_empty_lines,
                "parsed_iso_lines": len(parsed_raw),
                "parse_ratio": round(parse_ratio, 4),
                "deduplicated_records": 0,
                "other_extensions": sorted(other_extensions),
            },
        }

    # Content-only deduplication & chronological sort (completely invariant to filenames and file ordering!)
    dedup_map: dict[tuple[int, int | None, str], dict[str, Any]] = {}
    for rec in parsed_raw:
        key = (int(round(rec["epoch_s"] * 1_000_000)), rec["offset_min"], rec["body"])
        if key not in dedup_map:
            dedup_map[key] = rec
    records = sorted(dedup_map.values(), key=lambda r: (r["epoch_s"], r["body"]))

    offsets_present = {r["offset_min"] for r in records}
    mixed_naive_and_offset = (None in offsets_present) and (len(offsets_present) > 1)

    t_min = records[0]["epoch_s"]
    t_max = records[-1]["epoch_s"]

    # Build observed [sleep, wake + settle_grace_s] intervals from plain-text log markers
    settle_s = float(FROZEN_BASELINE_SPEC_V1["wake_settle_grace_s"])
    post_win_s = float(FROZEN_BASELINE_SPEC_V1["post_return_window_s"])
    wake_horizon_s = float(FROZEN_BASELINE_SPEC_V1["wake_recent_horizon_s"])

    sleep_intervals: list[tuple[float, float]] = []
    open_sleep: float | None = None
    wake_times: list[float] = []
    for rec in records:
        tags = _classify_message(rec["body"])
        rec["tags"] = tags
        if "sleep_marker" in tags and open_sleep is None:
            open_sleep = rec["epoch_s"]
        if "wake_marker" in tags:
            wake_t = rec["epoch_s"]
            wake_times.append(wake_t)
            start_s = open_sleep if open_sleep is not None else t_min
            sleep_intervals.append((start_s, wake_t + settle_s))
            open_sleep = None
    if open_sleep is not None:
        sleep_intervals.append((open_sleep, t_max))

    def in_sleep_or_settle(ts: float) -> bool:
        return any(lo <= ts <= hi for lo, hi in sleep_intervals)

    if wake_times and (t_max - wake_times[-1]) <= wake_horizon_s:
        landmark_mode = "observed_wake_marker"
        landmark_ts = wake_times[-1]
        eval_start = landmark_ts + settle_s
        eval_end = landmark_ts + settle_s + post_win_s
    else:
        landmark_mode = "trailing_awake_window"
        landmark_ts = max(t_min, t_max - post_win_s)
        eval_start = landmark_ts
        eval_end = t_max

    # Track class faults and recovery across the timeline (prior recovery clears earlier hits; post-fault recovery clears episode fault)
    active_faults: dict[str, list[dict[str, Any]]] = {"dns": [], "tunnel": []}
    recovered_counts: dict[str, int] = {"dns": 0, "tunnel": 0}
    wake_settle_ignored: dict[str, int] = {"dns": 0, "tunnel": 0}
    offset_ambiguity = False

    for rec in records:
        ts = rec["epoch_s"]
        tags = rec["tags"]

        for cls in ("dns", "tunnel"):
            if f"{cls}_recovery" in tags:
                if active_faults[cls]:
                    if mixed_naive_and_offset:
                        offset_ambiguity = True
                    recovered_counts[cls] += len(active_faults[cls])
                    active_faults[cls] = []
            if f"{cls}_failure" in tags:
                if in_sleep_or_settle(ts):
                    wake_settle_ignored[cls] += 1
                    continue
                if eval_start <= ts <= eval_end:
                    active_faults[cls].append(rec)

    if offset_ambiguity:
        return {
            "episode": ep_label,
            "spec_id": FROZEN_BASELINE_SPEC_V1["spec_id"],
            "spec_sha256": spec_digest(),
            "status": "abstained",
            "supported": True,
            "unsupported": False,
            "abstained": True,
            "reason": "mixed_clock_offset_fault_recovery_ambiguity",
            "predicted_classes": [],
            "predicted_label": "NONE",
            "landmark_mode": landmark_mode,
            "ignored_sqlite_ledgers": ignored_sqlite_ledgers,
            "diagnostics": {
                "non_empty_lines": non_empty_lines,
                "parsed_iso_lines": len(parsed_raw),
                "deduplicated_records": len(records),
                "duplicates_removed": len(parsed_raw) - len(records),
                "wake_settle_ignored": wake_settle_ignored,
                "recovered_fault_hits": recovered_counts,
            },
        }

    min_distinct = int(FROZEN_BASELINE_SPEC_V1["repeat_min_distinct_timestamps"])
    min_span_s = float(FROZEN_BASELINE_SPEC_V1["repeat_min_span_s"])

    predicted_classes: list[str] = []
    unconfirmed_awake_faults: dict[str, dict[str, Any]] = {}
    class_summaries: dict[str, dict[str, Any]] = {}

    for cls in ("dns", "tunnel"):
        distinct_ts = sorted({round(r["epoch_s"], 6) for r in active_faults[cls]})
        span_s = (distinct_ts[-1] - distinct_ts[0]) if len(distinct_ts) >= 2 else 0.0
        class_summaries[cls] = {
            "unrecovered_post_landmark_hits": len(active_faults[cls]),
            "distinct_timestamps": len(distinct_ts),
            "span_s": round(span_s, 3),
            "recovered_hits": recovered_counts[cls],
            "wake_settle_ignored": wake_settle_ignored[cls],
        }
        if len(distinct_ts) >= min_distinct and span_s >= min_span_s:
            predicted_classes.append(cls)
        elif len(distinct_ts) > 0:
            unconfirmed_awake_faults[cls] = class_summaries[cls]

    if predicted_classes:
        status = "predicted_fault"
        abstained = False
        reason = "repeated_unrecovered_post_return_fault"
    elif unconfirmed_awake_faults:
        status = "abstained"
        abstained = True
        reason = "unrepeated_or_short_span_awake_fault"
    else:
        status = "predicted_clean"
        abstained = False
        reason = "no_unrecovered_post_return_fault"

    if require_no_sift or is_sift_blocker_active():
        assert_sift_not_loaded()
    return {
        "episode": ep_label,
        "spec_id": FROZEN_BASELINE_SPEC_V1["spec_id"],
        "spec_sha256": spec_digest(),
        "status": status,
        "supported": True,
        "unsupported": False,
        "abstained": abstained,
        "reason": reason,
        "predicted_classes": sorted(predicted_classes),
        "predicted_label": "|".join(sorted(predicted_classes)) or "NONE",
        "landmark_mode": landmark_mode,
        "ignored_sqlite_ledgers": ignored_sqlite_ledgers,
        "diagnostics": {
            "non_empty_lines": non_empty_lines,
            "parsed_iso_lines": len(parsed_raw),
            "deduplicated_records": len(records),
            "duplicates_removed": len(parsed_raw) - len(records),
            "class_summaries": class_summaries,
        },
    }


def predict_episodes_dir(
    episodes_dir: Path,
    out_dir: Path,
    *,
    require_no_sift: bool = False,
) -> dict[str, Any]:
    """Run independent baseline across a directory of blind episode folders."""
    if require_no_sift or is_sift_blocker_active():
        assert_sift_not_loaded()
    episodes_dir = Path(episodes_dir)
    out_dir = Path(out_dir)
    if out_dir.exists():
        raise ValueError(f"Refusing output collision at existing directory: {out_dir}")
    if out_dir.resolve().is_relative_to(episodes_dir.resolve()):
        raise ValueError("Output directory must reside outside episodes_dir")

    out_dir.mkdir(parents=True)
    episode_folders = sorted(p for p in episodes_dir.iterdir() if p.is_dir() and not p.is_symlink())
    if not episode_folders:
        raise ValueError(f"No episode subdirectories found in {episodes_dir}")

    summary_rows: list[dict[str, Any]] = []
    counts = {"predicted_fault": 0, "predicted_clean": 0, "abstained": 0, "unsupported": 0}

    for folder in episode_folders:
        res = predict_episode(folder, episode_id=folder.name, require_no_sift=require_no_sift)
        ep_json = out_dir / f"{folder.name}.json"
        with ep_json.open("x", encoding="utf-8") as fh:
            json.dump(res, fh, indent=2, sort_keys=True)
            fh.write("\n")
        counts[res["status"]] = counts.get(res["status"], 0) + 1
        summary_rows.append(
            {
                "episode": res["episode"],
                "status": res["status"],
                "supported": int(res["supported"]),
                "abstained": int(res["abstained"]),
                "unsupported": int(res["unsupported"]),
                "predicted_label": res["predicted_label"],
                "landmark_mode": res["landmark_mode"],
                "reason": res["reason"],
                "ignored_sqlite_ledgers": res["ignored_sqlite_ledgers"],
            }
        )

    csv_path = out_dir / "predictions.csv"
    with csv_path.open("x", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(summary_rows[0].keys()))
        writer.writeheader()
        writer.writerows(summary_rows)

    manifest = {
        "spec": FROZEN_BASELINE_SPEC_V1,
        "spec_sha256": spec_digest(),
        "total_episodes": len(summary_rows),
        "status_counts": counts,
        "predictions_csv_sha256": hashlib.file_digest(csv_path.open("rb"), "sha256").hexdigest(),
        "sift_loaded": bool(_loaded_sift_modules()),
    }
    with (out_dir / "manifest.json").open("x", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return manifest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--block-sift-imports",
        action="store_true",
        help="Install a sys.meta_path import blocker forbidding sift and zscaler_analyzer imports",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("spec", help="Print frozen baseline specification and SHA-256 digest")

    p_b = sub.add_parser("predict-bundle", help="Predict operational classes for a single episode bundle")
    p_b.add_argument("--bundle", type=Path, required=True)
    p_b.add_argument("--episode-id", default=None)
    p_b.add_argument("--out", type=Path, default=None)

    p_d = sub.add_parser("predict-dir", help="Predict operational classes for a blind episodes directory")
    p_d.add_argument("--episodes-dir", type=Path, required=True)
    p_d.add_argument("--out", type=Path, required=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.block_sift_imports:
        install_sift_import_blocker()
    assert_sift_not_loaded()

    if args.cmd == "spec":
        print(json.dumps({"spec": FROZEN_BASELINE_SPEC_V1, "spec_sha256": spec_digest()}, indent=2, sort_keys=True))
        return 0

    if args.cmd == "predict-bundle":
        res = predict_episode(args.bundle, episode_id=args.episode_id, require_no_sift=True)
        if args.out is not None:
            if args.out.exists():
                raise ValueError(f"Refusing output collision at {args.out}")
            args.out.parent.mkdir(parents=True, exist_ok=True)
            with args.out.open("x", encoding="utf-8") as fh:
                json.dump(res, fh, indent=2, sort_keys=True)
                fh.write("\n")
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    if args.cmd == "predict-dir":
        manifest = predict_episodes_dir(args.episodes_dir, args.out, require_no_sift=True)
        print(json.dumps(manifest, indent=2, sort_keys=True))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
