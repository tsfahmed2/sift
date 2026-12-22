#!/usr/bin/env python3
"""
Offline reference-versus-candidate diagnostic replay comparator for Sift.

Evaluates a pinned, clean reference Sift checkout against an explicit candidate
Sift checkout in separate, bytecode-free Python subprocesses without mutating
either checkout, input evidence, or the external Sift_TNSM study archive.

Supported input modes (mutually exclusive):
  - ``--bundle PATH``       : Replay one bundle directory (optional ``--episode-id``)
  - ``--episodes-dir PATH`` : Replay a directory of blind episode folders
  - ``--suite {stock,controls,all}`` : Replay the 6 public stock bundles and/or
                              the 15 constructed boundary + clock-probe controls

All nine archived decision policies are retained:
  ``early``, ``literal``, ``window``, ``repeat``,
  ``g00``, ``g10``, ``g01``, ``g11``, ``guard``

For ``g00``, ``g10``, ``g01``, and ``g11``, the first bit enables verified
cross-source clock normalization on causal graph edges and the second bit
enables sleep-cycle isolation, sharing the initial detections and calculated
power tags from the bundle's reconstructed timeline.

Portable machine-readable outputs written to a fresh ``--out`` directory:
  - ``manifest.json``
  - ``reference_predictions.json``
  - ``candidate_predictions.json``
  - ``paired_diff.json``
  - ``diff_incidents.csv``
  - ``diff_rules.csv``
  - ``diff_edges.csv``
  - ``diff_review.csv``
"""
from __future__ import annotations

import argparse
import copy
import csv
import datetime as dt
import hashlib
import importlib.metadata
import json
import os
import platform
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass

REFERENCE_PIN = "d182de939a98f34fe598631908b4c30e258b384c"
METHODS: Tuple[str, ...] = (
    "early",
    "literal",
    "window",
    "repeat",
    "g00",
    "g10",
    "g01",
    "g11",
    "guard",
)
GRAPH_ARMS: Tuple[str, ...] = ("00", "10", "01", "11")
ALLOWED_MAPPED_CLASSES = frozenset(
    {"dns", "tunnel", "other", "symptom", "path", "app", "auth"}
)
_PSEUDONYM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")
_RESERVED_INPUT_RE = re.compile(
    r"truth|operator|probe|receipt|prior|answer|assign|private|review|label|intervention",
    re.IGNORECASE,
)
_NAMED_BUILTIN_PACKS: Dict[str, Optional[str]] = {
    "default": None,
    "zscaler": None,
    "palo_alto_gp": "examples/palo_alto_gp_product",
    "globalprotect": "examples/palo_alto_gp_product",
    "linux_systemd": "examples/linux_systemd_product",
    "linux": "examples/linux_systemd_product",
    "iot_gateway": "examples/iot_gateway_product",
    "iot": "examples/iot_gateway_product",
}
_EXTERNAL_WRAPPER_PREFIXES = ("Sift_Gemini_Workspace/", "Sift_Gemini_Prompts.md")


class ReplayComparisonError(ValueError):
    """Raised when a safety, provenance, or parity invariant is violated."""


def _require(condition: Any, message: str) -> None:
    if not condition:
        raise ReplayComparisonError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    with Path(path).open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def sha256_json(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return sha256_bytes(raw)


def _save_json_exclusive(path: Path, payload: Any) -> None:
    with Path(path).open("x", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True, allow_nan=False)
        fh.write("\n")


def _save_csv_exclusive(path: Path, fieldnames: Sequence[str], rows: Sequence[Dict[str, Any]]) -> None:
    with Path(path).open("x", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(fieldnames))
        writer.writeheader()
        writer.writerows(rows)


def validate_episode_id(raw: str) -> str:
    _require(
        isinstance(raw, str) and _PSEUDONYM_RE.fullmatch(raw) is not None,
        f"Invalid pseudonymous episode ID: {raw!r}",
    )
    return raw


# ─────────────────────────────────────────────────────────────────────────────
#  Git & Repository Identity Fingerprinting
# ─────────────────────────────────────────────────────────────────────────────

def _git_raw(repo: Path, *args: str) -> bytes:
    resolved = Path(repo).resolve()
    cmd = ["git", "-c", f"safe.directory={resolved.as_posix()}", "-C", str(resolved), *args]
    proc = subprocess.run(cmd, capture_output=True)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ReplayComparisonError(f"Git command failed in target checkout ({' '.join(args)}): {err}")
    return proc.stdout


def _is_relevant_new_file(rel_posix: str) -> bool:
    if not rel_posix:
        return False
    if any(rel_posix == p or rel_posix.startswith(p) for p in _EXTERNAL_WRAPPER_PREFIXES):
        return False
    parts = rel_posix.split("/")
    if "__pycache__" in parts or ".pytest_cache" in parts:
        return False
    if rel_posix.endswith((".pyc", ".pyo")):
        return False
    return True


def snapshot_repo_identity(repo: Path, *, require_pinned_clean: bool = False) -> Dict[str, Any]:
    """Capture a reproducible identity snapshot of a Sift Git checkout."""
    resolved = Path(repo).resolve()
    _require(resolved.is_dir() and not resolved.is_symlink(), "Checkout path must be a real directory")
    _require((resolved / ".git").exists(), "Checkout path is missing .git metadata")

    toplevel = Path(_git_raw(resolved, "rev-parse", "--show-toplevel").decode("utf-8").strip()).resolve()
    _require(toplevel == resolved, "Checkout path is not a Git repository root")

    head = _git_raw(resolved, "rev-parse", "HEAD").decode("utf-8").strip()
    porcelain = _git_raw(resolved, "status", "--porcelain").decode("utf-8", errors="replace").strip()

    if require_pinned_clean:
        _require(
            head == REFERENCE_PIN,
            f"Wrong reference revision: expected {REFERENCE_PIN}, got {head}",
        )
        _require(
            not porcelain,
            "Reference checkout must be clean (uncommitted or untracked changes detected)",
        )

    diff_bytes = _git_raw(resolved, "diff", "--no-ext-diff", "--binary", "HEAD", "--")
    diff_sha = sha256_bytes(diff_bytes)
    tracked_dirty = len(diff_bytes) > 0

    untracked_raw = _git_raw(resolved, "ls-files", "-z", "--others", "--exclude-standard")
    candidate_rels = {
        entry.decode("utf-8", errors="surrogateescape")
        for entry in untracked_raw.split(b"\x00")
        if entry
    }

    staged_raw = _git_raw(resolved, "diff", "--cached", "--name-status", "-z", "HEAD", "--")
    tokens = [t.decode("utf-8", errors="surrogateescape") for t in staged_raw.split(b"\x00") if t]
    idx = 0
    while idx < len(tokens):
        status = tokens[idx]
        if status.startswith(("R", "C")) and idx + 2 < len(tokens):
            idx += 3
            continue
        if idx + 1 < len(tokens):
            if status == "A":
                candidate_rels.add(tokens[idx + 1])
            idx += 2
        else:
            break

    new_files: Dict[str, str] = {}
    for rel in sorted(candidate_rels):
        norm_rel = rel.replace("\\", "/")
        if not _is_relevant_new_file(norm_rel):
            continue
        fpath = resolved / norm_rel
        _require(not fpath.is_symlink(), f"Symlink not permitted in checkout new files: {norm_rel}")
        if fpath.is_file():
            new_files[norm_rel] = sha256_file(fpath)

    is_clean = (not tracked_dirty) and (len(new_files) == 0)
    fingerprint = sha256_json(
        {"head": head, "diff_sha256": diff_sha, "new_files": new_files}
    )
    return {
        "head": head,
        "matches_reference_pin": head == REFERENCE_PIN,
        "is_clean": is_clean,
        "tracked_dirty": tracked_dirty,
        "diff_sha256": diff_sha,
        "new_files": new_files,
        "fingerprint": fingerprint,
    }


def verify_external_framework(framework_dir: Path) -> Dict[str, Any]:
    """Verify an unmodified external Sift_TNSM directory via its SHA256SUMS."""
    fw = Path(framework_dir).resolve()
    _require(fw.is_dir() and not fw.is_symlink(), "External framework path must be a directory")
    sums_path = fw / "SHA256SUMS"
    _require(sums_path.is_file(), "External framework directory is missing SHA256SUMS")
    entries = 0
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, rel_name = line.split("  ", 1)
        target = (fw / rel_name).resolve()
        _require(target.is_relative_to(fw) and target.is_file(), f"Missing framework file: {rel_name}")
        _require(sha256_file(target) == digest, f"External framework checksum mismatch: {rel_name}")
        entries += 1
    engine_path = fw / "engine.py"
    _require(engine_path.is_file(), "External framework is missing engine.py")
    return {
        "verified_files": entries,
        "sha256sums_digest": sha256_file(sums_path),
        "engine_sha256": sha256_file(engine_path),
    }


# ─────────────────────────────────────────────────────────────────────────────
#  Blind Input Hygiene, Product Pack Digests & Rule Class Mappings
# ─────────────────────────────────────────────────────────────────────────────

def inventory_evidence_dir(bundle_dir: Path) -> Tuple[Dict[str, str], str]:
    """Verify blind input hygiene (no symlinks or truth/operator/intervention files)
    and return ``(per_file_sha256_map, combined_sha256)``."""
    root = Path(bundle_dir).resolve()
    _require(root.is_dir() and not Path(bundle_dir).is_symlink(), "Input bundle must be a real directory")
    _require(
        _RESERVED_INPUT_RE.search(root.name) is None,
        f"Reserved truth/operator/intervention directory name rejected: {root.name}",
    )
    files: Dict[str, str] = {}
    for item in sorted(root.rglob("*")):
        rel = item.relative_to(root).as_posix()
        _require(not item.is_symlink(), f"Symlinks are forbidden in input evidence: {rel}")
        for part in item.relative_to(root).parts:
            _require(
                _RESERVED_INPUT_RE.search(part) is None,
                f"Reserved truth/operator/intervention file rejected in input evidence: {rel}",
            )
        if item.is_file():
            files[rel] = sha256_file(item)
    _require(bool(files), f"Input evidence directory is empty: {root.name}")
    return files, sha256_json(files)


def compute_product_pack_digest(checkout_root: Path, product_dir: Optional[Path]) -> Dict[str, Any]:
    """Compute a portable SHA-256 digest of the active product pack YAML files."""
    files: Dict[str, str] = {}
    if product_dir is None:
        base = Path(checkout_root).resolve()
        label = "default"
        for root_yaml in ("product.yaml", "timeline.yaml", "gap_exclusions.yaml"):
            p = base / root_yaml
            if p.is_file():
                files[root_yaml] = sha256_file(p)
        det_dir = base / "detections"
        if det_dir.is_dir():
            for p in sorted(det_dir.rglob("*.yaml")):
                if p.is_file():
                    files[p.relative_to(base).as_posix()] = sha256_file(p)
    else:
        base = Path(product_dir).resolve()
        _require((base / "product.yaml").is_file(), "Product directory is missing product.yaml")
        label = base.name
        for p in sorted(base.rglob("*")):
            _require(not p.is_symlink(), "Symlinks are forbidden in product pack directory")
            if p.is_file() and "__pycache__" not in p.parts:
                files[p.relative_to(base).as_posix()] = sha256_file(p)
    _require(bool(files), "Product pack contains no YAML configuration files")
    return {
        "pack_label": label,
        "file_count": len(files),
        "sha256": sha256_json(files),
    }


def load_rule_mapping(
    mapping_path: Optional[Path] = None,
    lock_path: Optional[Path] = None,
    expected_mapping_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """Load and validate an optional rule-to-class mapping CSV/JSON and/or frozen lock JSON."""
    if mapping_path is None and lock_path is None:
        _require(
            expected_mapping_sha256 is None,
            "--expected-mapping-sha256 requires --mapping",
        )
        return {"classes": None, "mapping_sha256": None, "lock_sha256": None, "unsupported": []}

    map_classes: Optional[Dict[str, str]] = None
    map_sha: Optional[str] = None
    if mapping_path is not None:
        mp = Path(mapping_path).resolve()
        _require(mp.is_file() and not mp.is_symlink(), "Mapping file does not exist")
        map_sha = sha256_file(mp)
        if expected_mapping_sha256 is not None:
            _require(
                map_sha.lower() == expected_mapping_sha256.strip().lower(),
                f"Mapping digest mismatch: expected {expected_mapping_sha256}, got {map_sha}",
            )
        if mp.suffix.lower() == ".json":
            def _reject_dupes(pairs: Sequence[Tuple[str, Any]]) -> Dict[str, Any]:
                acc: Dict[str, Any] = {}
                for k, v in pairs:
                    if k in acc:
                        raise ReplayComparisonError(f"Duplicate rule ID in mapping: {k}")
                    acc[k] = v
                return acc

            raw = json.loads(mp.read_text(encoding="utf-8"), object_pairs_hook=_reject_dupes)
            _require(isinstance(raw, dict) and raw, "JSON mapping must be a non-empty object")
            map_classes = {str(k): str(v) for k, v in raw.items()}
        else:
            with mp.open(encoding="utf-8-sig", newline="") as fh:
                rows = list(csv.DictReader(fh))
            _require(bool(rows), "CSV mapping is empty")
            _require(
                "id" in rows[0] and "mapped_class" in rows[0],
                "CSV mapping must include 'id' and 'mapped_class' columns",
            )
            seen_ids: Dict[str, str] = {}
            for row in rows:
                rid = str(row["id"])
                _require(rid not in seen_ids, f"Duplicate rule ID in mapping: {rid}")
                seen_ids[rid] = str(row["mapped_class"])
            map_classes = seen_ids
        for rid, cls in map_classes.items():
            _require(
                cls in ALLOWED_MAPPED_CLASSES,
                f"Invalid mapped_class {cls!r} for rule {rid} (allowed: {sorted(ALLOWED_MAPPED_CLASSES)})",
            )

    lock_sha: Optional[str] = None
    unsupported: List[str] = []
    if lock_path is not None:
        lp = Path(lock_path).resolve()
        _require(lp.is_file() and not lp.is_symlink(), "Lock file does not exist")
        lock_sha = sha256_file(lp)
        lock_obj = json.loads(lp.read_text(encoding="utf-8"))
        _require(isinstance(lock_obj, dict) and isinstance(lock_obj.get("classes"), dict), "Invalid lock file format")
        if "pin" in lock_obj:
            _require(lock_obj["pin"] == REFERENCE_PIN, f"Lock file pin mismatch: {lock_obj['pin']}")
        lock_classes = {str(k): str(v) for k, v in lock_obj["classes"].items()}
        for rid, cls in lock_classes.items():
            _require(cls in ALLOWED_MAPPED_CLASSES, f"Invalid class {cls!r} in lock file for {rid}")
        if map_sha is not None:
            _require(
                lock_obj.get("map_sha") == map_sha,
                f"Mapping digest mismatch against lock file: lock expects {lock_obj.get('map_sha')}, got {map_sha}",
            )
            _require(map_classes == lock_classes, "Mapping entries disagree with lock file classes")
        else:
            map_classes = lock_classes
            map_sha = lock_obj.get("map_sha")
        unsupported = sorted(str(x) for x in (lock_obj.get("unsupported") or []))

    return {
        "classes": map_classes,
        "mapping_sha256": map_sha,
        "lock_sha256": lock_sha,
        "unsupported": unsupported,
    }


# ─────────────────────────────────────────────────────────────────────────────
#  Constructed Controls Suite (Boundary +2/+10/+11s & 11-Variant Clock Probe)
# ─────────────────────────────────────────────────────────────────────────────

def _build_synthetic_control_fixture(root: Path, carrier: bool, after_s: int) -> Tuple[Path, Path]:
    """Create the study's synthetic +0200 control pack and episode directory."""
    import yaml

    prod = root / "study-pack"
    bundle = root / "evidence"
    (prod / "detections").mkdir(parents=True)
    bundle.mkdir()
    p_cfg = {
        "product_name": "Post-wake diagnostic control",
        "log_file_patterns": ["client.log", "system.log", "events.db"],
        "power_state": {
            "client_logs": r"^client\.log$",
            "sleep_patterns": ["begin rest"],
            "wake_patterns": ["resume done"],
            "ledger": {
                "file": "events.db",
                "table": "events",
                "time_column": "at_ms",
                "name_column": "kind",
                "suspend_event": "sleep",
                "resume_event": "wake",
            },
        },
    }
    (prod / "product.yaml").write_text(yaml.safe_dump(p_cfg), encoding="utf-8")
    (prod / "detections" / "cause_effects.yaml").write_text(
        "- [LAB-001, LAB-002]\n- [LAB-002, LAB-003]\n",
        encoding="utf-8",
    )
    rules = [
        {
            "id": f"LAB-{n:03d}",
            "name": name,
            "severity": "HIGH",
            "category": "Connectivity",
            "description": f"Synthetic check for {name}",
            "fixes": ["Inspect reference trace."],
            "detect": {"match": {"pattern": name, "threshold": 1}},
        }
        for n, name in enumerate(["carrier lost", "tunnel reset", "transaction timeout"], 1)
    ]
    (prod / "detections" / "lab.yaml").write_text(yaml.safe_dump(rules), encoding="utf-8")

    zero = dt.datetime(2026, 1, 15, 12, 0, 0)
    at = lambda s: zero + dt.timedelta(seconds=s)
    rows = [
        (-180, "reference point"),
        (-120, "begin rest"),
        (0, "resume done"),
        (after_s, "tunnel reset"),
        (21, "transaction timeout"),
        (65, "reference end"),
    ]
    (bundle / "client.log").write_text(
        "".join(f"{at(s)}.000000(+0200) INF {name}\n" for s, name in rows),
        encoding="utf-8",
    )
    (bundle / "system.log").write_text(
        f"{at(7200 - 130)} INF {'carrier lost' if carrier else 'carrier stable'}\n",
        encoding="utf-8",
    )
    con = sqlite3.connect(bundle / "events.db")
    try:
        with con:
            con.execute("CREATE TABLE events (at_ms INTEGER, kind TEXT)")
            for s, kind in [(-120, "sleep"), (0, "wake")]:
                epoch_ms = int(at(s).replace(tzinfo=dt.timezone.utc).timestamp() * 1000)
                con.execute("INSERT INTO events VALUES (?, ?)", (epoch_ms, kind))
    finally:
        con.close()
    return bundle, prod


def _materialize_constructed_controls(scratch_root: Path) -> List[Dict[str, Any]]:
    """Materialize the 4 wake-boundary controls and 11 clock-probe encodings."""
    specs: List[Dict[str, Any]] = []
    for carrier, after in [(True, 2), (False, 2), (False, 10), (False, 11)]:
        ep_id = f"lab_{'carrier' if carrier else 'tunnel'}_{after:02d}"
        b_dir, p_dir = _build_synthetic_control_fixture(scratch_root / ep_id, carrier, after)
        specs.append(
            {
                "episode": ep_id,
                "bundle_dir": b_dir,
                "ref_product_dir": p_dir,
                "cand_product_dir": p_dir,
                "pack_label": "synthetic_study_pack",
            }
        )

    variants: List[Tuple[int, str, bool, int]] = [
        (off, basis, ledger, 0)
        for off in (2, -2)
        for basis in ("local", "utc")
        for ledger in (True, False)
    ]
    variants += [(2, "utc", True, step) for step in (170, 171, 172)]

    def _shift_line(line: str, seconds: int) -> str:
        stamp = dt.datetime.fromisoformat(line[:19]) + dt.timedelta(seconds=seconds)
        return str(stamp) + line[19:]

    for idx, (off, basis, ledger, step) in enumerate(variants, 1):
        sign_tag = f"p{off}" if off >= 0 else f"m{abs(off)}"
        ep_id = f"clock_{idx:02d}_{sign_tag}_{basis}_led{int(ledger)}_step{step}"
        b_dir, p_dir = _build_synthetic_control_fixture(scratch_root / ep_id, True, 11)
        client_p = b_dir / "client.log"
        src_lines = client_p.read_text(encoding="utf-8").splitlines(keepends=True)
        client_p.write_text(
            "".join(
                _shift_line(ln, 3600 * off if basis == "local" else 0).replace("(+0200)", f"({off:+03d}00)")
                for ln in src_lines
            ),
            encoding="utf-8",
        )
        sys_p = b_dir / "system.log"
        sys_p.write_text(_shift_line(sys_p.read_text(encoding="utf-8"), (off - 2) * 3600 + step), encoding="utf-8")
        if not ledger:
            (b_dir / "events.db").unlink()
        specs.append(
            {
                "episode": ep_id,
                "bundle_dir": b_dir,
                "ref_product_dir": p_dir,
                "cand_product_dir": p_dir,
                "pack_label": "synthetic_study_pack",
            }
        )
    return specs


# ─────────────────────────────────────────────────────────────────────────────
#  Isolated Subprocess Worker (Evaluates One Checkout Only)
# ─────────────────────────────────────────────────────────────────────────────

def verify_checkout_imports(checkout_root: Path, role: str) -> Dict[str, Any]:
    """Confirm ``sift`` and ``zscaler_analyzer`` loaded strictly from ``checkout_root``."""
    import sift
    import zscaler_analyzer

    target = Path(checkout_root).resolve()
    modules_meta: Dict[str, Any] = {}
    for name, mod in (("sift", sift), ("zscaler_analyzer", zscaler_analyzer)):
        mod_file = getattr(mod, "__file__", None)
        _require(bool(mod_file), f"Wrong Sift import: {name} has no __file__")
        resolved = Path(mod_file).resolve()
        _require(
            resolved.is_relative_to(target),
            f"Wrong Sift import for {name}: loaded from outside {role} checkout",
        )
        rel_posix = resolved.relative_to(target).as_posix()
        modules_meta[name] = {
            "portable_path": f"<{role}>/{rel_posix}",
            "relpath": rel_posix,
            "sha256": sha256_file(resolved),
            "verified_within_checkout": True,
        }
    return modules_meta


def _collect_dependency_versions() -> Dict[str, Optional[str]]:
    versions: Dict[str, Optional[str]] = {}
    for dist_name in ("PyYAML", "Jinja2", "pytest", "psutil", "python-evtx", "cryptography"):
        try:
            versions[dist_name] = importlib.metadata.version(dist_name)
        except importlib.metadata.PackageNotFoundError:
            versions[dist_name] = None
    return versions


def _evaluate_episode_in_worker(
    bundle_path: Path,
    product_dir: Optional[Path],
    *,
    hours: float,
    tolerance_seconds: float,
    parity: bool,
) -> Dict[str, Any]:
    import sift
    import zscaler_analyzer as za
    from zscaler_analyzer import power_model as pm
    from zscaler_analyzer.ablation import _clone_findings_fresh
    from zscaler_analyzer.analysis import IssueDetector, RootCauseCorrelator
    from zscaler_analyzer.collectors import LogCollector, _extract_timestamp
    from zscaler_analyzer.evaluation import rank_root_causes
    from zscaler_analyzer.utils import _setup_logging

    b_str = str(Path(bundle_path).resolve())
    p_str = str(Path(product_dir).resolve()) if product_dir is not None else None

    with za.scoped_product_context(product_dir=p_str):
        _setup_logging(silent=True, log_output=None, debug_log=None)
        co = LogCollector(log_dir=b_str, hours=hours, skip_mtime_filter=True)
        try:
            _require(co.find_log_dir(), "Missing readable records in bundle")
            co.collect_file_logs()
            co.filter_lines_by_timestamp()
            lines = co.all_lines()
            quality = za.compute_signal_quality(lines, co.errors)
            _require(
                quality.get("analyzable")
                and not quality.get("snapshot_only")
                and (quality.get("temporal_span_seconds") or 0) < 86400,
                f"Insufficient or overlong evidence ({quality.get('readiness_reason')})",
            )

            fs = IssueDetector(lines).detect()
            power = pm.build(lines, co.log_files)
            if power:
                pm.annotate_findings(fs, power["timeline"])
            clock = power["clock"] if power else {}

            methods_out: Dict[str, List[str]] = {}
            graphs: Dict[str, Any] = {}
            arms_out: Dict[str, Dict[str, Any]] = {}
            for bits in GRAPH_ARMS:
                use_clock = clock if bits[0] == "1" else None
                use_sleep = bits[1] == "1"
                cloned = _clone_findings_fresh(copy.deepcopy(fs), keep_sleep=use_sleep)
                corr = RootCauseCorrelator(
                    cloned,
                    clock_info=use_clock,
                    tolerance_seconds=tolerance_seconds,
                    respect_sleep_isolation=use_sleep,
                )
                roots, second = corr.correlate()
                root_ids = sorted(x.id for x in roots)
                sec_ids = sorted(second)
                unexp_ids = sorted(x.id for x in corr.unexplained)
                sleep_ids = sorted(x.id for x in corr.sleep_time)
                partition = root_ids + sec_ids + unexp_ids + sleep_ids
                _require(
                    len(partition) == len(set(partition)) == len(fs),
                    f"Non-exclusive 4-way finding partition in arm {bits}",
                )
                methods_out["g" + bits] = root_ids
                graphs[bits] = corr
                arms_out[bits] = {
                    "roots": root_ids,
                    "secondary": sec_ids,
                    "sleep_bucket": sleep_ids,
                    "unexplained": unexp_ids,
                    "review": sorted(root_ids + unexp_ids),
                    "edges": list(corr.edge_diagnostics),
                }

            raw = graphs["00"]
            edges = set(raw.CAUSE_EFFECT_PAIRS)
            causes = {a for a, _ in edges}
            seen = {x.id: raw._get_first_seen(x) for x in fs if x.id in causes}
            known = {k: t for k, t in seen.items() if t is not None}
            methods_out["early"] = sorted(
                k for k, t in known.items() if t == min(known.values())
            )

            forced_local = {"clock": "local", "offset": clock.get("offset")}
            cloned_lit = _clone_findings_fresh(copy.deepcopy(fs), keep_sleep=False)
            corr_lit = RootCauseCorrelator(
                cloned_lit,
                clock_info=forced_local,
                tolerance_seconds=tolerance_seconds,
                respect_sleep_isolation=False,
            )
            lit_roots, _ = corr_lit.correlate()
            methods_out["literal"] = sorted(x.id for x in lit_roots)

            methods_out["window"] = sorted(
                set(seen)
                - {
                    b
                    for a, b in edges
                    if a in known
                    and b in known
                    and 0 <= (known[b] - known[a]).total_seconds() <= 60
                }
            )

            times: Dict[str, List[dt.datetime]] = {}
            for f in fs:
                vals = {_extract_timestamp(x[1]) for x in (f.matched_lines or [])}
                times[f.id] = sorted(v for v in vals if v is not None)
            methods_out["repeat"] = sorted(
                k
                for k in seen
                if len(times[k]) >= 2 and (times[k][-1] - times[k][0]).total_seconds() >= 10
            )

            lost = set(methods_out["g10"]) - set(methods_out["g11"])
            rescue = set()
            for a in lost:
                for b in fs:
                    if (a, b.id) not in edges or getattr(b, "sleep_time", False):
                        continue
                    ev = next(
                        (
                            e
                            for e in graphs["10"].edge_diagnostics
                            if e["cause"] == a and e["effect"] == b.id
                        ),
                        None,
                    )
                    if (
                        not ev
                        or ev["status"] != "retained"
                        or ev["lead_time_s"] is None
                        or ev["lead_time_s"] < 0
                    ):
                        continue
                    awake_ctx = getattr(b, "power_context", None) or {}
                    t_list = times[b.id]
                    if (
                        awake_ctx.get("awake", 0) >= 2
                        and len(t_list) >= 2
                        and (t_list[-1] - t_list[0]).total_seconds() >= 10
                    ):
                        rescue.add(a)
            methods_out["guard"] = sorted(rescue | set(methods_out["g11"]))
            _require(set(methods_out) == set(METHODS), "Incomplete method dictionary")

            tagged_sleep = sorted(f.id for f in fs if getattr(f, "sleep_time", False))
            hits = {f.id: len(f.matched_lines) for f in sorted(fs, key=lambda x: x.id)}
            off = clock.get("offset")
            offset_min = int(off.total_seconds() // 60) if isinstance(off, dt.timedelta) else None

            warnings_count = len(co.errors)
            rows_count = len(lines)
            parse_ratio = quality.get("timestamp_parse_ratio")
            span_s = quality.get("temporal_span_seconds")
            collected_sources = sorted({os.path.basename(p) for p in co.log_files})
        finally:
            co.cleanup()

    full_ranked: List[str] = []
    if parity:
        api_res = sift.analyze_bundle(b_str, product_dir=p_str, hours=hours)
        api_roots = sorted(f["id"] for f in api_res["findings"] if f["is_root_cause"])
        _require(api_roots == methods_out["g11"], "Public API g11 root mismatch")
        full_ranked = rank_root_causes(api_res["findings"])

        if tolerance_seconds == 30.0:
            stock_abl = sift.run_ablation(b_str, product_dir=p_str, hours=hours)["conditions"]
            for arm_key, m_key, cond_row in zip(
                ("11", "10", "01"), ("g11", "g10", "g01"), stock_abl[:3]
            ):
                arm_data = arms_out[arm_key]
                _require(
                    methods_out[m_key] == sorted(cond_row["root_cause_ids"])
                    and len(arm_data["secondary"]) == cond_row["secondary_count"]
                    and len(arm_data["sleep_bucket"]) == cond_row["sleep_cycle_count"]
                    and len(arm_data["unexplained"]) == cond_row["unexplained_count"],
                    f"Stock ablation parity mismatch for {m_key}",
                )

    rules_summary: Dict[str, Any] = {}
    for rid in sorted(hits):
        role_by_arm: Dict[str, str] = {}
        for bits in GRAPH_ARMS:
            a = arms_out[bits]
            if rid in a["roots"]:
                role_by_arm[bits] = "root"
            elif rid in a["unexplained"]:
                role_by_arm[bits] = "unexplained"
            elif rid in a["sleep_bucket"]:
                role_by_arm[bits] = "sleep_bucket"
            elif rid in a["secondary"]:
                role_by_arm[bits] = "secondary"
            else:
                role_by_arm[bits] = "absent"
        rules_summary[rid] = {
            "hits": hits[rid],
            "sleep_tagged": rid in tagged_sleep,
            "role_by_arm": role_by_arm,
            "in_review_11": rid in arms_out["11"]["review"],
        }

    return {
        "clock": {
            "status": clock.get("clock") or "unverified",
            "anchors_utc": int(clock.get("anchors_utc", 0)),
            "anchors_local": int(clock.get("anchors_local", 0)),
            "offset_minutes": offset_min,
            "support_ratio": float(clock.get("support_ratio", 0.0)),
            "median_residual_s": clock.get("median_residual_s"),
            "max_residual_s": clock.get("max_residual_s"),
            "drift_ppm": clock.get("drift_ppm"),
        },
        "signal_quality": {
            "rows": rows_count,
            "warnings": warnings_count,
            "parse_ratio": parse_ratio,
            "span_s": span_s,
        },
        "collected_sources": collected_sources,
        "tagged_sleep": tagged_sleep,
        "hits": hits,
        "methods": {m: methods_out[m] for m in METHODS},
        "guard_added": sorted(set(methods_out["guard"]) - set(methods_out["g11"])),
        "guard_unresolved": sorted(
            (set(methods_out["g10"]) - set(methods_out["g11"])) - set(methods_out["guard"])
        ),
        "full_ranked": full_ranked,
        "arms": arms_out,
        "rules": rules_summary,
    }


def _worker_entry(spec_path: Path, out_path: Path) -> int:
    spec = json.loads(Path(spec_path).read_text(encoding="utf-8"))
    role = str(spec["role"])
    repo = Path(spec["repo"]).resolve()
    hours = float(spec["hours"])
    tolerance_s = float(spec["tolerance_seconds"])
    parity = bool(spec["parity"])
    prepend_paths = [str(Path(p).resolve()) for p in (spec.get("prepend_sys_path") or [])]

    for env_key in ("SIFT_PRODUCT_DIR", "SIFT_PRODUCT_YAML", "SIFT_DETECTIONS_DIR"):
        os.environ.pop(env_key, None)

    sys.dont_write_bytecode = True
    script_dir = str(Path(__file__).resolve().parent)
    sys.path = [p for p in sys.path if p not in ("", script_dir)]
    sys.path.insert(0, str(repo))
    for extra in reversed(prepend_paths):
        sys.path.insert(0, extra)

    imported_meta = verify_checkout_imports(repo, role)
    import sift

    episodes_out: Dict[str, Any] = {}
    for item in spec["episodes"]:
        ep_id = str(item["episode"])
        b_dir = Path(item["bundle_dir"])
        p_dir = Path(item["product_dir"]) if item.get("product_dir") else None
        episodes_out[ep_id] = _evaluate_episode_in_worker(
            b_dir,
            p_dir,
            hours=hours,
            tolerance_seconds=tolerance_s,
            parity=parity,
        )

    payload = {
        "pid": os.getpid(),
        "version": str(sift.VERSION),
        "python": platform.python_version(),
        "platform": platform.system(),
        "dependencies": _collect_dependency_versions(),
        "imported_modules": imported_meta,
        "episodes": episodes_out,
    }
    Path(out_path).write_text(
        json.dumps(payload, sort_keys=True, allow_nan=False),
        encoding="utf-8",
    )
    return 0


def _invoke_worker_subprocess(
    python_exe: str,
    role: str,
    repo: Path,
    episodes: Sequence[Dict[str, Any]],
    *,
    hours: float,
    tolerance_seconds: float,
    parity: bool,
    prepend_sys_path: Optional[Sequence[Path]] = None,
) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix=f"sift_cmp_{role}_") as td:
        tmp = Path(td)
        spec_file = tmp / "worker_spec.json"
        out_file = tmp / "worker_out.json"
        spec_payload = {
            "role": role,
            "repo": str(Path(repo).resolve()),
            "hours": hours,
            "tolerance_seconds": tolerance_seconds,
            "parity": parity,
            "prepend_sys_path": [str(Path(p).resolve()) for p in (prepend_sys_path or [])],
            "episodes": [
                {
                    "episode": ep["episode"],
                    "bundle_dir": str(Path(ep["bundle_dir"]).resolve()),
                    "product_dir": (
                        str(Path(ep["product_dir"]).resolve())
                        if ep.get("product_dir") is not None
                        else None
                    ),
                }
                for ep in episodes
            ],
        }
        spec_file.write_text(json.dumps(spec_payload), encoding="utf-8")

        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("PYTHONPATH", "SIFT_PRODUCT_DIR", "SIFT_PRODUCT_YAML", "SIFT_DETECTIONS_DIR")
        }
        clean_env["PYTHONDONTWRITEBYTECODE"] = "1"
        clean_env["PYTHONUTF8"] = "1"

        proc = subprocess.run(
            [
                str(python_exe),
                "-B",
                str(Path(__file__).resolve()),
                "--_worker-spec",
                str(spec_file),
                "--_worker-out",
                str(out_file),
            ],
            cwd=str(tmp),
            env=clean_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode != 0 or not out_file.is_file():
            detail = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
            raise ReplayComparisonError(f"{role.capitalize()} worker failed: {detail}")
        return json.loads(out_file.read_text(encoding="utf-8"))


# ─────────────────────────────────────────────────────────────────────────────
#  Paired Diff Construction (Incident, Rule ID, Edge Decision, Review Status)
# ─────────────────────────────────────────────────────────────────────────────

def _attach_mapping_and_metadata(
    ep_result: Dict[str, Any],
    *,
    episode: str,
    input_sha256: str,
    product_pack_sha256: str,
    mapping_classes: Optional[Dict[str, str]],
    mapping_sha256: Optional[str],
) -> Dict[str, Any]:
    enriched = copy.deepcopy(ep_result)
    enriched["episode"] = episode
    enriched["input_sha256"] = input_sha256
    enriched["product_pack_sha256"] = product_pack_sha256
    enriched["mapping_sha256"] = mapping_sha256

    if mapping_classes is not None:
        unmapped = sorted(set(enriched["hits"]) - set(mapping_classes))
        _require(
            not unmapped,
            f"Unmapped fired rule(s) in episode {episode}: {', '.join(unmapped)}",
        )
        enriched["mapped_methods"] = {
            m: sorted({mapping_classes[rid] for rid in rids})
            for m, rids in enriched["methods"].items()
        }
        for rid, rinfo in enriched["rules"].items():
            rinfo["mapped_class"] = mapping_classes[rid]
    else:
        enriched["mapped_methods"] = None
        for rinfo in enriched["rules"].values():
            rinfo["mapped_class"] = None
    return enriched


def _stable_prediction_projection(ep_obj: Dict[str, Any]) -> Dict[str, Any]:
    """Return all analytical/decision fields of an episode prediction, excluding checkout-local pack file SHA."""
    return {k: v for k, v in ep_obj.items() if k != "product_pack_sha256"}


def _build_paired_diffs(
    ref_episodes: Dict[str, Dict[str, Any]],
    cand_episodes: Dict[str, Dict[str, Any]],
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    incident_rows: List[Dict[str, Any]] = []
    rule_rows: List[Dict[str, Any]] = []
    edge_rows: List[Dict[str, Any]] = []
    review_rows: List[Dict[str, Any]] = []

    by_incident_json: List[Dict[str, Any]] = []

    for ep in sorted(ref_episodes):
        ref_ep = ref_episodes[ep]
        cand_ep = cand_episodes[ep]

        method_diffs: Dict[str, Any] = {}
        methods_changed = False
        for m in METHODS:
            r_ids = ref_ep["methods"][m]
            c_ids = cand_ep["methods"][m]
            added = sorted(set(c_ids) - set(r_ids))
            removed = sorted(set(r_ids) - set(c_ids))
            m_changed = r_ids != c_ids
            if m_changed:
                methods_changed = True
            method_diffs[m] = {
                "reference": r_ids,
                "candidate": c_ids,
                "added": added,
                "removed": removed,
                "changed": m_changed,
            }

        clock_changed = ref_ep["clock"] != cand_ep["clock"]
        hits_changed = ref_ep["hits"] != cand_ep["hits"]
        tags_changed = ref_ep["tagged_sleep"] != cand_ep["tagged_sleep"]
        arms_changed = ref_ep["arms"] != cand_ep["arms"]
        proj_changed = _stable_prediction_projection(ref_ep) != _stable_prediction_projection(cand_ep)
        ep_changed = bool(
            methods_changed or clock_changed or hits_changed or tags_changed or arms_changed or proj_changed
        )

        ref_q = len(ref_ep["arms"]["11"]["review"])
        cand_q = len(cand_ep["arms"]["11"]["review"])
        by_incident_json.append(
            {
                "episode": ep,
                "changed": ep_changed,
                "clock_reference": ref_ep["clock"]["status"],
                "clock_candidate": cand_ep["clock"]["status"],
                "clock_changed": clock_changed,
                "hits_changed": hits_changed,
                "sleep_tags_changed": tags_changed,
                "review_queue_reference": ref_q,
                "review_queue_candidate": cand_q,
                "review_queue_delta": cand_q - ref_q,
                "methods": method_diffs,
            }
        )
        incident_row: Dict[str, Any] = {
            "episode": ep,
            "changed": int(ep_changed),
            "clock_reference": ref_ep["clock"]["status"],
            "clock_candidate": cand_ep["clock"]["status"],
            "clock_changed": int(clock_changed),
            "hits_changed": int(hits_changed),
            "sleep_tags_changed": int(tags_changed),
            "review_queue_reference": ref_q,
            "review_queue_candidate": cand_q,
            "review_queue_delta": cand_q - ref_q,
        }
        for m in METHODS:
            incident_row[f"ref_{m}"] = "|".join(ref_ep["methods"][m]) or "NONE"
            incident_row[f"cand_{m}"] = "|".join(cand_ep["methods"][m]) or "NONE"
            incident_row[f"{m}_changed"] = int(method_diffs[m]["changed"])
        incident_rows.append(incident_row)

        # Per-rule & review-status diffs
        all_rules = sorted(set(ref_ep["rules"]) | set(cand_ep["rules"]))
        for rid in all_rules:
            r_rule = ref_ep["rules"].get(rid)
            c_rule = cand_ep["rules"].get(rid)
            r_hits = r_rule["hits"] if r_rule else 0
            c_hits = c_rule["hits"] if c_rule else 0
            r_tag = bool(r_rule["sleep_tagged"]) if r_rule else False
            c_tag = bool(c_rule["sleep_tagged"]) if c_rule else False
            r_role11 = r_rule["role_by_arm"]["11"] if r_rule else "absent"
            c_role11 = c_rule["role_by_arm"]["11"] if c_rule else "absent"

            # Explicitly distinguish leaving candidate roots vs disappearing entirely
            if r_role11 == "root" and c_role11 != "root":
                disposition = "disappeared_entirely" if c_hits == 0 else f"left_roots_to_{c_role11}"
            elif r_role11 != "root" and c_role11 == "root":
                disposition = "newly_detected_root" if r_hits == 0 else f"entered_roots_from_{r_role11}"
            elif r_hits > 0 and c_hits == 0:
                disposition = "disappeared_entirely"
            elif r_hits == 0 and c_hits > 0:
                disposition = "newly_detected"
            elif r_role11 != c_role11:
                disposition = f"shifted_{r_role11}_to_{c_role11}"
            else:
                disposition = "unchanged"

            r_arms = r_rule["role_by_arm"] if r_rule else {b: "absent" for b in GRAPH_ARMS}
            c_arms = c_rule["role_by_arm"] if c_rule else {b: "absent" for b in GRAPH_ARMS}
            rule_changed = (
                (r_hits != c_hits)
                or (r_tag != c_tag)
                or (r_arms != c_arms)
            )
            rule_rows.append(
                {
                    "episode": ep,
                    "rule_id": rid,
                    "mapped_class": (r_rule or c_rule or {}).get("mapped_class") or "",
                    "ref_fired": int(r_hits > 0),
                    "cand_fired": int(c_hits > 0),
                    "ref_hits": r_hits,
                    "cand_hits": c_hits,
                    "ref_sleep_tagged": int(r_tag),
                    "cand_sleep_tagged": int(c_tag),
                    "ref_role_00": r_arms["00"],
                    "cand_role_00": c_arms["00"],
                    "ref_role_10": r_arms["10"],
                    "cand_role_10": c_arms["10"],
                    "ref_role_01": r_arms["01"],
                    "cand_role_01": c_arms["01"],
                    "ref_role_11": r_role11,
                    "cand_role_11": c_role11,
                    "disposition_11": disposition,
                    "changed": int(rule_changed),
                }
            )

            r_rev = bool(r_rule["in_review_11"]) if r_rule else False
            c_rev = bool(c_rule["in_review_11"]) if c_rule else False
            rev_changed = (r_role11 != c_role11) or (r_rev != c_rev)
            review_rows.append(
                {
                    "episode": ep,
                    "rule_id": rid,
                    "ref_bucket_11": r_role11,
                    "cand_bucket_11": c_role11,
                    "ref_in_operator_review": int(r_rev),
                    "cand_in_operator_review": int(c_rev),
                    "review_transition": f"{r_role11}->{c_role11}",
                    "changed": int(rev_changed),
                }
            )

        # Per-edge decision diffs across all 4 graph arms
        for bits in GRAPH_ARMS:
            r_edges = {(e["cause"], e["effect"]): e for e in ref_ep["arms"][bits]["edges"]}
            c_edges = {(e["cause"], e["effect"]): e for e in cand_ep["arms"][bits]["edges"]}
            for cause_id, effect_id in sorted(set(r_edges) | set(c_edges)):
                re_obj = r_edges.get((cause_id, effect_id))
                ce_obj = c_edges.get((cause_id, effect_id))
                r_st = re_obj["status"] if re_obj else "absent"
                c_st = ce_obj["status"] if ce_obj else "absent"
                r_cf = re_obj["confidence"] if re_obj else "absent"
                c_cf = ce_obj["confidence"] if ce_obj else "absent"
                r_lt = re_obj["lead_time_s"] if re_obj else None
                c_lt = ce_obj["lead_time_s"] if ce_obj else None
                edge_changed = (r_st != c_st) or (r_cf != c_cf) or (r_lt != c_lt)
                edge_rows.append(
                    {
                        "episode": ep,
                        "arm": bits,
                        "cause": cause_id,
                        "effect": effect_id,
                        "ref_status": r_st,
                        "cand_status": c_st,
                        "ref_confidence": r_cf,
                        "cand_confidence": c_cf,
                        "ref_lead_time_s": "" if r_lt is None else r_lt,
                        "cand_lead_time_s": "" if c_lt is None else c_lt,
                        "changed": int(edge_changed),
                    }
                )

    all_identical = not any(row["changed"] for row in by_incident_json)
    paired_diff = {
        "all_stable_identical": all_identical,
        "summary": {
            "episodes_total": len(by_incident_json),
            "episodes_identical": sum(not x["changed"] for x in by_incident_json),
            "episodes_changed": sum(bool(x["changed"]) for x in by_incident_json),
            "rules_compared": len(rule_rows),
            "rules_changed": sum(x["changed"] for x in rule_rows),
            "edges_compared": len(edge_rows),
            "edges_changed": sum(x["changed"] for x in edge_rows),
            "review_items_compared": len(review_rows),
            "review_items_changed": sum(x["changed"] for x in review_rows),
        },
        "by_incident": by_incident_json,
        "by_rule": rule_rows,
        "by_edge": edge_rows,
        "by_review_status": review_rows,
    }
    return paired_diff, incident_rows, rule_rows, edge_rows, review_rows


# ─────────────────────────────────────────────────────────────────────────────
#  Main Orchestrator
# ─────────────────────────────────────────────────────────────────────────────

def _resolve_pack_dirs(
    ref_repo: Path,
    cand_repo: Path,
    *,
    product: Optional[str],
    product_dir: Optional[Path],
) -> Tuple[Optional[Path], Optional[Path], str]:
    _require(
        not (product and product_dir),
        "Specify at most one of --product or --product-dir",
    )
    if product_dir is not None:
        p_res = Path(product_dir).resolve()
        _require((p_res / "product.yaml").is_file(), "External --product-dir is missing product.yaml")
        return p_res, p_res, p_res.name
    if product is not None:
        key = product.strip().lower()
        _require(
            key in _NAMED_BUILTIN_PACKS,
            f"Unknown built-in product pack {product!r} (expected one of {sorted(_NAMED_BUILTIN_PACKS)})",
        )
        rel = _NAMED_BUILTIN_PACKS[key]
        if rel is None:
            return None, None, "default"
        return (ref_repo / rel).resolve(), (cand_repo / rel).resolve(), key
    return None, None, "default"


def _assert_safe_output_path(out_dir: Path, forbidden_roots: Iterable[Optional[Path]]) -> None:
    out_res = Path(out_dir).resolve()
    _require(not out_res.exists(), f"Output directory already exists (reused outputs refused): {out_res.name}")
    for root in forbidden_roots:
        if root is None:
            continue
        r_res = Path(root).resolve()
        _require(
            not out_res.is_relative_to(r_res) and not r_res.is_relative_to(out_res),
            "Output directory must reside outside all source, framework, product, and input evidence paths",
        )


def run_comparison(
    *,
    reference_repo: Path,
    candidate_repo: Path,
    out_dir: Path,
    bundle_dir: Optional[Path] = None,
    episode_id: Optional[str] = None,
    episodes_dir: Optional[Path] = None,
    suite: Optional[str] = None,
    product: Optional[str] = None,
    product_dir: Optional[Path] = None,
    mapping_path: Optional[Path] = None,
    lock_path: Optional[Path] = None,
    expected_mapping_sha256: Optional[str] = None,
    framework_dir: Optional[Path] = None,
    reference_python: Optional[str] = None,
    candidate_python: Optional[str] = None,
    hours: float = 24.0,
    tolerance_seconds: float = 30.0,
    seed: int = 210126,
    parity: bool = True,
    require_identical: bool = False,
    _mid_run_hook: Optional[Callable[[], None]] = None,
    _candidate_prepend_sys_path: Optional[Sequence[Path]] = None,
) -> Dict[str, Any]:
    """Run a full offline reference-versus-candidate comparison and write portable artifacts."""
    modes_chosen = sum(x is not None for x in (bundle_dir, episodes_dir, suite))
    _require(modes_chosen == 1, "Specify exactly one of --bundle, --episodes-dir, or --suite")
    _require(hours > 0, "--hours must be positive")
    _require(tolerance_seconds >= 0, "--tolerance-seconds must be non-negative")

    ref_repo = Path(reference_repo).resolve()
    cand_repo = Path(candidate_repo).resolve()
    out_res = Path(out_dir).resolve()

    _assert_safe_output_path(
        out_res,
        [ref_repo, cand_repo, bundle_dir, episodes_dir, product_dir, framework_dir],
    )

    framework_meta = verify_external_framework(framework_dir) if framework_dir is not None else None
    mapping_info = load_rule_mapping(mapping_path, lock_path, expected_mapping_sha256)

    ref_identity_before = snapshot_repo_identity(ref_repo, require_pinned_clean=True)
    cand_identity_before = snapshot_repo_identity(cand_repo, require_pinned_clean=False)

    ref_py = reference_python or sys.executable
    cand_py = candidate_python or sys.executable

    with tempfile.TemporaryDirectory(prefix="sift_suite_inputs_") as suite_tmp:
        suite_tmp_p = Path(suite_tmp)
        episode_specs: List[Dict[str, Any]] = []

        if bundle_dir is not None:
            b_res = Path(bundle_dir).resolve()
            ep_name = validate_episode_id(
                episode_id if episode_id is not None else re.sub(r"[^A-Za-z0-9_-]", "_", b_res.name)
            )
            ref_pdir, cand_pdir, pack_label = _resolve_pack_dirs(
                ref_repo, cand_repo, product=product, product_dir=product_dir
            )
            episode_specs.append(
                {
                    "episode": ep_name,
                    "bundle_dir": b_res,
                    "ref_product_dir": ref_pdir,
                    "cand_product_dir": cand_pdir,
                    "pack_label": pack_label,
                }
            )
            mode_name = "bundle"
        elif episodes_dir is not None:
            e_root = Path(episodes_dir).resolve()
            _require(e_root.is_dir() and not Path(episodes_dir).is_symlink(), "--episodes-dir must be a real directory")
            ref_pdir, cand_pdir, pack_label = _resolve_pack_dirs(
                ref_repo, cand_repo, product=product, product_dir=product_dir
            )
            children = sorted(e_root.iterdir())
            _require(bool(children), "--episodes-dir contains no episode directories")
            for child in children:
                _require(
                    child.is_dir() and not child.is_symlink(),
                    f"Every entry in --episodes-dir must be a non-symlink episode folder: {child.name}",
                )
                ep_name = validate_episode_id(child.name)
                episode_specs.append(
                    {
                        "episode": ep_name,
                        "bundle_dir": child.resolve(),
                        "ref_product_dir": ref_pdir,
                        "cand_product_dir": cand_pdir,
                        "pack_label": pack_label,
                    }
                )
            mode_name = "episodes_dir"
        else:
            _require(suite in ("stock", "controls", "all"), f"Unsupported --suite {suite!r}")
            _require(
                product is None and product_dir is None,
                "--product / --product-dir cannot be combined with --suite",
            )
            import yaml

            if suite in ("stock", "all"):
                corpus_p = ref_repo / "regression" / "synthetic_benchmark_corpus.yaml"
                cases = yaml.safe_load(corpus_p.read_text(encoding="utf-8"))["cases"]
                for case in cases:
                    b_res = (corpus_p.parent / case["bundle_dir"]).resolve()
                    ep_name = validate_episode_id(b_res.name)
                    if case.get("product_dir"):
                        rel_prod = (corpus_p.parent / case["product_dir"]).resolve().relative_to(ref_repo)
                        ref_pdir = (ref_repo / rel_prod).resolve()
                        cand_pdir = (cand_repo / rel_prod).resolve()
                        pack_label = ref_pdir.name
                    else:
                        ref_pdir = None
                        cand_pdir = None
                        pack_label = "default"
                    episode_specs.append(
                        {
                            "episode": ep_name,
                            "bundle_dir": b_res,
                            "ref_product_dir": ref_pdir,
                            "cand_product_dir": cand_pdir,
                            "pack_label": pack_label,
                        }
                    )
            if suite in ("controls", "all"):
                episode_specs.extend(_materialize_constructed_controls(suite_tmp_p))
            mode_name = f"suite:{suite}"

        # Snapshot input inventories & product pack digests BEFORE execution
        pre_inventories: Dict[str, Tuple[Dict[str, str], str]] = {}
        ref_pack_digests: Dict[str, Dict[str, Any]] = {}
        cand_pack_digests: Dict[str, Dict[str, Any]] = {}
        for spec in episode_specs:
            ep = spec["episode"]
            _require(ep not in pre_inventories, f"Duplicate episode ID: {ep}")
            pre_inventories[ep] = inventory_evidence_dir(spec["bundle_dir"])
            ref_pack_digests[ep] = compute_product_pack_digest(ref_repo, spec["ref_product_dir"])
            cand_pack_digests[ep] = compute_product_pack_digest(cand_repo, spec["cand_product_dir"])

        ref_worker_out = _invoke_worker_subprocess(
            ref_py,
            "reference",
            ref_repo,
            [
                {
                    "episode": s["episode"],
                    "bundle_dir": s["bundle_dir"],
                    "product_dir": s["ref_product_dir"],
                }
                for s in episode_specs
            ],
            hours=hours,
            tolerance_seconds=tolerance_seconds,
            parity=parity,
        )

        if _mid_run_hook is not None:
            _mid_run_hook()

        cand_worker_out = _invoke_worker_subprocess(
            cand_py,
            "candidate",
            cand_repo,
            [
                {
                    "episode": s["episode"],
                    "bundle_dir": s["bundle_dir"],
                    "product_dir": s["cand_product_dir"],
                }
                for s in episode_specs
            ],
            hours=hours,
            tolerance_seconds=tolerance_seconds,
            parity=parity,
            prepend_sys_path=_candidate_prepend_sys_path,
        )

        _require(
            ref_worker_out["pid"] != os.getpid() and cand_worker_out["pid"] != os.getpid(),
            "Workers must execute in child processes distinct from coordinator",
        )

        # Verify zero mid-run drift of checkouts, inputs, product packs, or mappings
        ref_identity_after = snapshot_repo_identity(ref_repo, require_pinned_clean=True)
        cand_identity_after = snapshot_repo_identity(cand_repo, require_pinned_clean=False)
        _require(ref_identity_after == ref_identity_before, "Reference repository identity drifted mid-run")
        _require(cand_identity_after == cand_identity_before, "Candidate repository identity drifted mid-run")

        if mapping_path is not None or lock_path is not None:
            post_mapping = load_rule_mapping(mapping_path, lock_path, expected_mapping_sha256)
            _require(post_mapping == mapping_info, "Mapping or lock file changed mid-run")

        for spec in episode_specs:
            ep = spec["episode"]
            post_inv = inventory_evidence_dir(spec["bundle_dir"])
            _require(post_inv == pre_inventories[ep], f"Input evidence mutated during replay: {ep}")
            _require(
                compute_product_pack_digest(ref_repo, spec["ref_product_dir"]) == ref_pack_digests[ep],
                f"Reference product pack mutated mid-run: {ep}",
            )
            _require(
                compute_product_pack_digest(cand_repo, spec["cand_product_dir"]) == cand_pack_digests[ep],
                f"Candidate product pack mutated mid-run: {ep}",
            )

        ref_predictions_ep: Dict[str, Dict[str, Any]] = {}
        cand_predictions_ep: Dict[str, Dict[str, Any]] = {}
        for spec in episode_specs:
            ep = spec["episode"]
            _, input_sha = pre_inventories[ep]
            ref_predictions_ep[ep] = _attach_mapping_and_metadata(
                ref_worker_out["episodes"][ep],
                episode=ep,
                input_sha256=input_sha,
                product_pack_sha256=ref_pack_digests[ep]["sha256"],
                mapping_classes=mapping_info["classes"],
                mapping_sha256=mapping_info["mapping_sha256"],
            )
            cand_predictions_ep[ep] = _attach_mapping_and_metadata(
                cand_worker_out["episodes"][ep],
                episode=ep,
                input_sha256=input_sha,
                product_pack_sha256=cand_pack_digests[ep]["sha256"],
                mapping_classes=mapping_info["classes"],
                mapping_sha256=mapping_info["mapping_sha256"],
            )

        paired_diff, inc_rows, rule_rows, edge_rows, rev_rows = _build_paired_diffs(
            ref_predictions_ep, cand_predictions_ep
        )

        if require_identical:
            _require(
                paired_diff["all_stable_identical"],
                f"Reference vs candidate outputs differed on {paired_diff['summary']['episodes_changed']} episode(s)",
            )

        run_id = uuid.uuid4().hex
        unique_ref_packs = {
            v["pack_label"]: v for v in ref_pack_digests.values()
        }
        unique_cand_packs = {
            v["pack_label"]: v for v in cand_pack_digests.values()
        }

        manifest = {
            "run_id": run_id,
            "reference_pin": REFERENCE_PIN,
            "methods": list(METHODS),
            "options": {
                "mode": mode_name,
                "hours": hours,
                "tolerance_seconds": tolerance_seconds,
                "seed": seed,
                "parity_checks": parity,
                "require_identical": require_identical,
                "mapping_sha256": mapping_info["mapping_sha256"],
                "lock_sha256": mapping_info["lock_sha256"],
                "unsupported_classes": mapping_info["unsupported"],
            },
            "external_framework": framework_meta,
            "reference": {
                **ref_identity_before,
                "version": ref_worker_out["version"],
                "python": ref_worker_out["python"],
                "platform": ref_worker_out["platform"],
                "dependencies": ref_worker_out["dependencies"],
                "imported_modules": ref_worker_out["imported_modules"],
                "product_packs": unique_ref_packs,
            },
            "candidate": {
                **cand_identity_before,
                "version": cand_worker_out["version"],
                "python": cand_worker_out["python"],
                "platform": cand_worker_out["platform"],
                "dependencies": cand_worker_out["dependencies"],
                "imported_modules": cand_worker_out["imported_modules"],
                "product_packs": unique_cand_packs,
            },
            "episodes": [
                {
                    "episode": s["episode"],
                    "pack_label": s["pack_label"],
                    "file_count": len(pre_inventories[s["episode"]][0]),
                    "input_sha256": pre_inventories[s["episode"]][1],
                    "reference_product_pack_sha256": ref_pack_digests[s["episode"]]["sha256"],
                    "candidate_product_pack_sha256": cand_pack_digests[s["episode"]]["sha256"],
                    "stable_identical": (
                        _stable_prediction_projection(ref_predictions_ep[s["episode"]])
                        == _stable_prediction_projection(cand_predictions_ep[s["episode"]])
                    ),
                }
                for s in episode_specs
            ],
            "summary": paired_diff["summary"],
            "all_stable_identical": paired_diff["all_stable_identical"],
        }

        out_res.mkdir(parents=True, exist_ok=False)
        try:
            _save_json_exclusive(out_res / "manifest.json", manifest)
            _save_json_exclusive(
                out_res / "reference_predictions.json",
                {
                    "role": "reference",
                    "fingerprint": ref_identity_before["fingerprint"],
                    "head": ref_identity_before["head"],
                    "episodes": ref_predictions_ep,
                },
            )
            _save_json_exclusive(
                out_res / "candidate_predictions.json",
                {
                    "role": "candidate",
                    "fingerprint": cand_identity_before["fingerprint"],
                    "head": cand_identity_before["head"],
                    "episodes": cand_predictions_ep,
                },
            )
            _save_json_exclusive(out_res / "paired_diff.json", paired_diff)

            inc_fields = [
                "episode",
                "changed",
                "clock_reference",
                "clock_candidate",
                "clock_changed",
                "hits_changed",
                "sleep_tags_changed",
                "review_queue_reference",
                "review_queue_candidate",
                "review_queue_delta",
            ]
            for m in METHODS:
                inc_fields.extend([f"ref_{m}", f"cand_{m}", f"{m}_changed"])
            _save_csv_exclusive(out_res / "diff_incidents.csv", inc_fields, inc_rows)

            _save_csv_exclusive(
                out_res / "diff_rules.csv",
                [
                    "episode",
                    "rule_id",
                    "mapped_class",
                    "ref_fired",
                    "cand_fired",
                    "ref_hits",
                    "cand_hits",
                    "ref_sleep_tagged",
                    "cand_sleep_tagged",
                    "ref_role_00",
                    "cand_role_00",
                    "ref_role_10",
                    "cand_role_10",
                    "ref_role_01",
                    "cand_role_01",
                    "ref_role_11",
                    "cand_role_11",
                    "disposition_11",
                    "changed",
                ],
                rule_rows,
            )
            _save_csv_exclusive(
                out_res / "diff_edges.csv",
                [
                    "episode",
                    "arm",
                    "cause",
                    "effect",
                    "ref_status",
                    "cand_status",
                    "ref_confidence",
                    "cand_confidence",
                    "ref_lead_time_s",
                    "cand_lead_time_s",
                    "changed",
                ],
                edge_rows,
            )
            _save_csv_exclusive(
                out_res / "diff_review.csv",
                [
                    "episode",
                    "rule_id",
                    "ref_bucket_11",
                    "cand_bucket_11",
                    "ref_in_operator_review",
                    "cand_in_operator_review",
                    "review_transition",
                    "changed",
                ],
                rev_rows,
            )
        except Exception:
            shutil.rmtree(out_res, ignore_errors=True)
            raise

        return manifest


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Compare a pinned clean Sift reference checkout against an explicit candidate checkout."
    )
    p.add_argument("--_worker-spec", type=Path, default=None, help=argparse.SUPPRESS)
    p.add_argument("--_worker-out", type=Path, default=None, help=argparse.SUPPRESS)

    p.add_argument("--reference", type=Path, help="Path to clean pinned reference Sift checkout")
    p.add_argument("--candidate", type=Path, help="Path to explicit candidate Sift checkout")
    p.add_argument("--out", type=Path, help="Fresh output directory outside all checkouts and inputs")

    grp = p.add_mutually_exclusive_group()
    grp.add_argument("--bundle", type=Path, default=None, help="Single bundle directory to replay")
    grp.add_argument("--episodes-dir", type=Path, default=None, help="Directory of blind episode subdirectories")
    grp.add_argument(
        "--suite",
        choices=("stock", "controls", "all"),
        default=None,
        help="Built-in verification suite: stock (6 public bundles), controls (15 boundary/clock cases), or all (21)",
    )

    p.add_argument("--episode-id", default=None, help="Optional pseudonymous episode ID for --bundle")
    p.add_argument("--product", default=None, help="Built-in product pack name (default, palo_alto_gp, linux_systemd, iot_gateway)")
    p.add_argument("--product-dir", type=Path, default=None, help="Explicit external product directory")
    p.add_argument("--mapping", type=Path, default=None, help="Optional rule-to-class mapping CSV or JSON")
    p.add_argument("--lock", type=Path, default=None, help="Optional frozen study lock JSON")
    p.add_argument("--expected-mapping-sha256", default=None, help="Expected SHA-256 of --mapping")
    p.add_argument("--framework-dir", type=Path, default=None, help="Optional external Sift_TNSM folder to verify against SHA256SUMS")
    p.add_argument("--reference-python", default=None, help="Optional Python executable for the reference subprocess")
    p.add_argument("--candidate-python", default=None, help="Optional Python executable for the candidate subprocess")
    p.add_argument("--hours", type=float, default=24.0, help="Collection window in hours (default: 24.0)")
    p.add_argument("--tolerance-seconds", type=float, default=30.0, help="Causal inversion tolerance in seconds (default: 30.0)")
    p.add_argument("--seed", type=int, default=210126, help="Recorded experiment seed metadata (default: 210126)")
    p.add_argument("--no-parity", action="store_true", help="Skip internal public-API / run_ablation cross-check")
    p.add_argument("--require-identical", action="store_true", help="Exit nonzero if any stable output differs")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args._worker_spec is not None or args._worker_out is not None:
        if args._worker_spec is None or args._worker_out is None:
            parser.error("Internal worker requires both --_worker-spec and --_worker-out")
        try:
            return _worker_entry(args._worker_spec, args._worker_out)
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    if args.reference is None or args.candidate is None or args.out is None:
        parser.error("--reference, --candidate, and --out are required")

    try:
        manifest = run_comparison(
            reference_repo=args.reference,
            candidate_repo=args.candidate,
            out_dir=args.out,
            bundle_dir=args.bundle,
            episode_id=args.episode_id,
            episodes_dir=args.episodes_dir,
            suite=args.suite,
            product=args.product,
            product_dir=args.product_dir,
            mapping_path=args.mapping,
            lock_path=args.lock,
            expected_mapping_sha256=args.expected_mapping_sha256,
            framework_dir=args.framework_dir,
            reference_python=args.reference_python,
            candidate_python=args.candidate_python,
            hours=args.hours,
            tolerance_seconds=args.tolerance_seconds,
            seed=args.seed,
            parity=not args.no_parity,
            require_identical=args.require_identical,
        )
    except ReplayComparisonError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    s = manifest["summary"]
    print(
        f"Replay comparison complete (run_id={manifest['run_id'][:12]}): "
        f"{s['episodes_identical']}/{s['episodes_total']} episodes identical | "
        f"rule_diffs={s['rules_changed']} edge_diffs={s['edges_changed']} review_diffs={s['review_items_changed']}"
    )
    print(
        f"  reference={manifest['reference']['head'][:12]} (fp={manifest['reference']['fingerprint'][:12]}) "
        f"vs candidate={manifest['candidate']['head'][:12]} (fp={manifest['candidate']['fingerprint'][:12]}, "
        f"clean={manifest['candidate']['is_clean']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
