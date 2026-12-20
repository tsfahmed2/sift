"""
Fleet comparison: analyze multiple log bundles and produce a side-by-side
diff showing which findings are common, unique, or differ in severity.

Reuses the existing LogCollector + IssueDetector pipeline per bundle.
v1 scope:
  - Set comparison of finding IDs across bundles.
  - Per-bundle severity / hit count / staleness for each shared finding.
  - HTML matrix view: rows = finding IDs, columns = devices.

Out of scope (v2): time-aligned event correlation, cross-bundle root-cause inference.
"""

from __future__ import annotations

import datetime
import os
import shutil
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

from .analysis import IssueDetector
from .collectors import LogCollector
from .findings import Finding


# Bundle extraction caps (mirror decoders.py defenses).
_MAX_TOTAL_UNCOMPRESSED = 4 * 1024 * 1024 * 1024  # 4 GB
_MAX_PER_MEMBER = 512 * 1024 * 1024               # 512 MB
_MAX_MEMBERS = 50_000


@dataclass
class BundleResult:
    """Per-bundle analysis output for the fleet diff."""
    label: str
    source_path: str
    findings: List[Finding] = field(default_factory=list)
    error: Optional[str] = None

    @property
    def finding_ids(self) -> Set[str]:
        return {f.id for f in self.findings}

    def by_id(self) -> Dict[str, Finding]:
        return {f.id: f for f in self.findings}


@dataclass
class FleetReport:
    """Aggregated comparison across bundles."""
    bundles: List[BundleResult]
    common_ids: Set[str]
    union_ids: Set[str]
    unique_per_bundle: Dict[str, Set[str]]  # label -> set of IDs only in that bundle

    @property
    def labels(self) -> List[str]:
        return [b.label for b in self.bundles]


# ── Bundle extraction ────────────────────────────────────────────────────────

def _safe_extract_zip(zip_path: str, dest: str) -> None:
    """Extract a zip into `dest` with size, symlink, and path-traversal limits."""
    total = 0
    dest_real = os.path.normcase(os.path.realpath(dest))
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > _MAX_MEMBERS:
            raise RuntimeError(f"too many zip members ({len(infos)})")
        for info in infos:
            name = info.filename
            # Reject absolute paths, drive-letter prefixes, and traversal segments.
            if (
                name.startswith(("/", "\\"))
                or (len(name) >= 2 and name[1] == ":")
                or ".." in name.replace("\\", "/").split("/")
            ):
                continue
            # Reject Unix symlinks embedded in zip attributes.
            if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                continue
            if info.file_size > _MAX_PER_MEMBER:
                continue
            if total + info.file_size > _MAX_TOTAL_UNCOMPRESSED:
                raise RuntimeError("bundle exceeds total uncompressed size cap")
            target = os.path.realpath(os.path.join(dest, name))
            target_nc = os.path.normcase(target)
            try:
                if os.path.commonpath([dest_real, target_nc]) != dest_real:
                    continue
            except ValueError:
                continue
            if info.is_dir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            member_bytes = 0
            with zf.open(info) as src, open(target, "wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    member_bytes += len(chunk)
                    total += len(chunk)
                    if member_bytes > _MAX_PER_MEMBER:
                        raise RuntimeError(f"zip member {name!r} exceeds per-file size cap")
                    if total > _MAX_TOTAL_UNCOMPRESSED:
                        raise RuntimeError("bundle exceeds total uncompressed size cap")
                    dst.write(chunk)


def _resolve_log_dir(bundle_path: str, work_dir: str) -> str:
    """Return a usable log directory: extract zip into a unique subdir, or use directory as-is."""
    p = os.path.abspath(os.path.expanduser(bundle_path))
    if os.path.isdir(p):
        return p
    if zipfile.is_zipfile(p):
        extract_to = tempfile.mkdtemp(prefix=f"{Path(p).stem}_", dir=work_dir)
        _safe_extract_zip(p, extract_to)
        return extract_to
    raise FileNotFoundError(f"Not a zip or directory: {bundle_path}")


def _label_for(bundle_path: str) -> str:
    """Friendly label for a bundle (filename stem, or last dir segment)."""
    p = os.path.abspath(os.path.expanduser(bundle_path))
    if os.path.isdir(p):
        return os.path.basename(p.rstrip(os.sep)) or p
    return Path(p).stem


# ── Single bundle analysis ───────────────────────────────────────────────────

def analyze_bundle(
    bundle_path: str,
    work_dir: str,
    hours: float = 24,
    log: Optional[Callable[[str], None]] = None,
    *,
    redact: bool = False,
) -> BundleResult:
    """Run the standard collector → detector pipeline on one bundle."""
    log = log or (lambda m: None)
    label = _label_for(bundle_path)
    result = BundleResult(label=label, source_path=bundle_path)
    collector: Optional[LogCollector] = None
    try:
        log_dir = _resolve_log_dir(bundle_path, work_dir)
        log(f"  [{label}] collecting logs from {log_dir}")
        collector = LogCollector(
            log_dir=log_dir, hours=hours, verbose=False,
            skip_mtime_filter=True,  # offline bundles often have stale mtimes
        )
        if not collector.find_log_dir():
            raise RuntimeError(
                f"No usable log directory found inside {log_dir!r}")
        collector.collect_file_logs()
        collector.filter_lines_by_timestamp()
        all_lines = list(collector.lines) + list(collector.unified_lines)
        log(f"  [{label}] {len(all_lines)} log line(s)")

        detector = IssueDetector(all_lines, verbose=False)
        result.findings = detector.detect()
        if redact:
            from .redaction import Redactor
            red = Redactor()
            red.redact_run(collector=collector, findings=result.findings)
            result.label = red.redact_text(result.label)
        log(f"  [{label}] {len(result.findings)} finding(s)")
    except Exception as exc:
        result.error = str(exc)
        log(f"  [{label}] ERROR: {exc}")
    finally:
        if collector is not None:
            collector.cleanup()
    return result


# ── Aggregation ──────────────────────────────────────────────────────────────

def _disambiguate_bundle_labels(bundles: List[BundleResult]) -> None:
    """Ensure duplicate bundle labels (e.g. two `logs.zip` files) get distinct suffixes."""
    counts: Dict[str, int] = {}
    for b in bundles:
        counts[b.label] = counts.get(b.label, 0) + 1
    seen: Dict[str, int] = {}
    for b in bundles:
        if counts.get(b.label, 0) > 1:
            idx = seen.get(b.label, 0) + 1
            seen[b.label] = idx
            b.label = f"{b.label} ({idx})"


def build_fleet_report(bundles: List[BundleResult]) -> FleetReport:
    _disambiguate_bundle_labels(bundles)
    sets = [b.finding_ids for b in bundles if not b.error]
    union = set().union(*sets) if sets else set()
    common = set.intersection(*sets) if sets and len(sets) > 1 else (sets[0] if sets else set())
    unique: Dict[str, Set[str]] = {}
    for b in bundles:
        if b.error:
            unique[b.label] = set()
            continue
        others = [o.finding_ids for o in bundles if not o.error and o is not b]
        others_union = set().union(*others) if others else set()
        unique[b.label] = b.finding_ids - others_union
    return FleetReport(
        bundles=bundles, common_ids=common, union_ids=union, unique_per_bundle=unique,
    )


# ── HTML rendering ───────────────────────────────────────────────────────────

_SEV_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#3b82f6",
    "LOW": "#94a3b8",
    "INFO": "#64748b",
}
_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _esc(s) -> str:
    return (
        str(s)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def render_fleet_html(report: FleetReport, title: str = "Fleet Comparison") -> str:
    """Render a self-contained HTML page comparing the fleet."""
    bundles = report.bundles
    by_id_per_bundle: List[Dict[str, Finding]] = [b.by_id() for b in bundles]

    # Sort all union IDs by worst severity seen, then by ID.
    def worst_sev(fid: str) -> int:
        sevs = []
        for d in by_id_per_bundle:
            f = d.get(fid)
            if f:
                sevs.append(_SEV_ORDER.get(f.severity, 9))
        return min(sevs) if sevs else 9

    sorted_ids = sorted(report.union_ids, key=lambda fid: (worst_sev(fid), fid))

    # Header row
    header_cells = "".join(
        f'<th style="padding:8px 10px;text-align:left;border-bottom:1px solid #334155;'
        f'color:#e2e8f0;font-size:12px;">{_esc(b.label)}'
        + (f'<br><span style="color:#ef4444;font-size:10px;">ERROR</span>' if b.error else "")
        + "</th>"
        for b in bundles
    )

    rows_html: List[str] = []
    for fid in sorted_ids:
        # Determine display name from any bundle that has the finding.
        name = ""
        category = ""
        for d in by_id_per_bundle:
            if fid in d:
                name = d[fid].name
                category = d[fid].category
                break

        in_all = fid in report.common_ids
        unique_label = next(
            (b.label for b in bundles if fid in report.unique_per_bundle.get(b.label, set())),
            None,
        )
        if in_all:
            badge = '<span style="background:#1e40af;color:#dbeafe;padding:1px 6px;border-radius:4px;font-size:10px;">FLEET-WIDE</span>'
        elif unique_label:
            badge = f'<span style="background:#7c2d12;color:#fed7aa;padding:1px 6px;border-radius:4px;font-size:10px;">UNIQUE → {_esc(unique_label)}</span>'
        else:
            badge = '<span style="background:#334155;color:#cbd5e1;padding:1px 6px;border-radius:4px;font-size:10px;">PARTIAL</span>'

        cells = []
        for d in by_id_per_bundle:
            f = d.get(fid)
            if f is None:
                cells.append('<td style="padding:6px 10px;color:#475569;border-bottom:1px solid #1e293b;">—</td>')
            else:
                color = _SEV_COLORS.get(f.severity, "#94a3b8")
                stale = ""
                if f.timeline.staleness_status == "STALE":
                    stale = ' <span style="color:#94a3b8;font-size:10px;">(stale)</span>'
                elif f.timeline.staleness_status == "POSSIBLY_RESOLVED":
                    stale = ' <span style="color:#94a3b8;font-size:10px;">(maybe resolved)</span>'
                cells.append(
                    '<td style="padding:6px 10px;border-bottom:1px solid #1e293b;">'
                    f'<span style="color:{color};font-weight:600;">{_esc(f.severity)}</span> '
                    f'<span style="color:#94a3b8;font-size:11px;">{f.hit_count} hits</span>'
                    + stale
                    + "</td>"
                )

        rows_html.append(
            '<tr>'
            f'<td style="padding:6px 10px;border-bottom:1px solid #1e293b;color:#e2e8f0;white-space:nowrap;">'
            f'<strong>{_esc(fid)}</strong> {badge}'
            f'<div style="color:#94a3b8;font-size:11px;">{_esc(name)}'
            + (f' · {_esc(category)}' if category else "")
            + '</div></td>'
            + "".join(cells)
            + '</tr>'
        )

    # Per-bundle summary cards
    cards = []
    for b in bundles:
        if b.error:
            cards.append(
                f'<div style="background:#1e293b;border-left:4px solid #ef4444;padding:10px 14px;border-radius:0 6px 6px 0;">'
                f'<div style="color:#e2e8f0;font-weight:600;">{_esc(b.label)}</div>'
                f'<div style="color:#fca5a5;font-size:12px;margin-top:4px;">ERROR: {_esc(b.error)}</div></div>'
            )
            continue
        sev_counts: Dict[str, int] = {}
        for f in b.findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        sev_html = " · ".join(
            f'<span style="color:{_SEV_COLORS.get(s, "#94a3b8")};">{sev_counts[s]} {s}</span>'
            for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
            if sev_counts.get(s)
        ) or '<span style="color:#94a3b8;">no findings</span>'
        unique_count = len(report.unique_per_bundle.get(b.label, set()))
        cards.append(
            f'<div style="background:#1e293b;border-left:4px solid #3b82f6;padding:10px 14px;border-radius:0 6px 6px 0;">'
            f'<div style="color:#e2e8f0;font-weight:600;">{_esc(b.label)}</div>'
            f'<div style="font-size:12px;margin-top:4px;">{sev_html}</div>'
            f'<div style="color:#94a3b8;font-size:11px;margin-top:2px;">{len(b.findings)} total · {unique_count} unique to this bundle</div></div>'
        )

    fleet_summary = (
        f'<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;margin-bottom:16px;">'
        + "".join(cards)
        + '</div>'
    )

    legend = (
        '<div style="font-size:11px;color:#94a3b8;margin-bottom:12px;">'
        '<strong style="color:#dbeafe;">FLEET-WIDE</strong> = present in all bundles · '
        '<strong style="color:#fed7aa;">UNIQUE</strong> = only this bundle · '
        '<strong style="color:#cbd5e1;">PARTIAL</strong> = some but not all bundles'
        '</div>'
    )

    # NOTE: Python 3.10 f-strings can't contain backslashes inside the
    # `{...}` expression, so we precompute the body and embed it.
    _empty_msg = (
        '<tr><td colspan=99 style="padding:20px;text-align:center;'
        'color:#94a3b8;">No findings detected in any bundle.</td></tr>'
    )
    body_rows = "".join(rows_html) or _empty_msg
    table_html = (
        '<table style="width:100%;border-collapse:collapse;font-family:system-ui,sans-serif;">'
        f'<thead><tr><th style="padding:8px 10px;text-align:left;border-bottom:1px solid #334155;color:#e2e8f0;font-size:12px;">Finding</th>{header_cells}</tr></thead>'
        f'<tbody>{body_rows}</tbody>'
        '</table>'
    )

    generated = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{_esc(title)}</title>
<style>
  body {{ background:#0f172a; color:#e2e8f0; font-family:system-ui,sans-serif; margin:0; padding:24px; }}
  h1 {{ margin:0 0 4px 0; font-size:22px; }}
  h2 {{ font-size:16px; color:#cbd5e1; margin:20px 0 10px; }}
  .meta {{ color:#64748b; font-size:12px; margin-bottom:16px; }}
  table tr:hover td {{ background:#1e293b; }}
</style></head><body>
<h1>{_esc(title)}</h1>
<div class="meta">Generated {generated} · {len(bundles)} bundle(s) · {len(report.union_ids)} unique finding(s) across fleet · {len(report.common_ids)} fleet-wide</div>
<h2>Bundles</h2>
{fleet_summary}
<h2>Finding Matrix</h2>
{legend}
{table_html}
</body></html>
"""


def write_fleet_report(
    bundle_paths: List[str],
    output_path: str,
    hours: float = 24,
    log: Optional[Callable[[str], None]] = None,
    title: str = "Fleet Comparison",
    *,
    redact: bool = False,
) -> FleetReport:
    """Top-level helper: analyze each bundle and write the diff HTML to disk."""
    log = log or (lambda m: None)
    if len(bundle_paths) < 2:
        raise ValueError("Fleet comparison requires at least 2 bundles")

    work_root = tempfile.mkdtemp(prefix="zsa_compare_")
    try:
        results: List[BundleResult] = []
        for i, bp in enumerate(bundle_paths, start=1):
            log(f"[{i}/{len(bundle_paths)}] analyzing {bp}")
            results.append(analyze_bundle(bp, work_root, hours=hours, log=log, redact=redact))
        report = build_fleet_report(results)
        html = render_fleet_html(report, title=title)
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(html)
        log(f"✓ Fleet diff written: {output_path}")
        return report
    finally:
        shutil.rmtree(work_root, ignore_errors=True)
