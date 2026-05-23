"""
Detection-edit impact preview.

Before saving a detection edit, run the OLD and NEW versions of the
detection set against a labeled bundle corpus and report which bundles'
finding sets changed. Turns "I edited a regex, hope it didn't break
anything" into a measurable yes/no.

The corpus layout is intentionally simple — a directory of bundle dirs
or .zip files, optionally each with a sidecar `<bundle>.meta.json`
describing the expected findings:

    corpus/
      arkannan_2026-05-01.zip
      arkannan_2026-05-01.meta.json    ← {"expected_findings": ["CSC-009", ...]}
      steve-nahra_2026-04-28/
      steve-nahra_2026-04-28.meta.json

`expected_findings` is optional. When present, the preview reports
precision (false positives) and recall (false negatives) per bundle.
When absent, the preview reports only the *delta* between OLD and NEW.

CLI: ``--detection-preview YAML_DIR_OLD YAML_DIR_NEW --corpus DIR
        [--output PATH]``

GUI: in the Detection Editor, "Test against corpus" button passes the
in-memory edited YAML as YAML_DIR_NEW (written to a temp dir) and the
on-disk bundled detections as YAML_DIR_OLD.
"""

from __future__ import annotations

import datetime
import json
import os
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

from .compare import _resolve_log_dir, _label_for, BundleResult


# ── Corpus discovery ────────────────────────────────────────────────────────

@dataclass
class CorpusBundle:
    """One bundle in the corpus: path + optional ground-truth labels."""
    path: str
    label: str
    expected_findings: Optional[Set[str]] = None  # None = no labels available

    @classmethod
    def from_path(cls, p: str) -> "CorpusBundle":
        full = os.path.abspath(p)
        meta_path = (full[:-4] if full.endswith(".zip") else full) + ".meta.json"
        # Also accept <bundle>/meta.json inside a directory bundle
        if not os.path.isfile(meta_path) and os.path.isdir(full):
            alt = os.path.join(full, "meta.json")
            if os.path.isfile(alt):
                meta_path = alt
        expected = None
        if os.path.isfile(meta_path):
            try:
                with open(meta_path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                if isinstance(data, dict) and "expected_findings" in data:
                    expected = set(data["expected_findings"])
            except (OSError, json.JSONDecodeError):
                pass
        return cls(path=full, label=_label_for(p), expected_findings=expected)


def discover_corpus(corpus_dir: str) -> List[CorpusBundle]:
    """Find all bundles in `corpus_dir` (zips + subdirs)."""
    out: List[CorpusBundle] = []
    if not os.path.isdir(corpus_dir):
        return out
    for entry in sorted(os.listdir(corpus_dir)):
        full = os.path.join(corpus_dir, entry)
        if entry.startswith(".") or entry.endswith(".meta.json"):
            continue
        if entry.endswith(".zip") and os.path.isfile(full):
            out.append(CorpusBundle.from_path(full))
        elif os.path.isdir(full):
            out.append(CorpusBundle.from_path(full))
    return out


# ── Per-corpus run ──────────────────────────────────────────────────────────

def _analyze_with_yamls(bundle_path: str, yaml_dir: str, work_dir: str,
                         log: Callable[[str], None]) -> Set[str]:
    """Run a bundle through the standard analysis pipeline but with
    detections loaded from `yaml_dir` instead of the default location.
    Returns the set of finding IDs that fired."""
    # Override the detection-source dir for the duration of this call. The
    # loader reads from `_get_active_detections_dir()`, which honors the
    # SIFT_DETECTIONS_DIR env var first.
    saved = os.environ.get("SIFT_DETECTIONS_DIR")
    os.environ["SIFT_DETECTIONS_DIR"] = os.path.abspath(yaml_dir)
    try:
        # Force a fresh load of ISSUE_DEFINITIONS for the new YAML dir.
        # The loader caches lazily; reimporting forces re-evaluation.
        import importlib
        from . import loaders, analysis
        importlib.reload(loaders)
        importlib.reload(analysis)
        from .compare import analyze_bundle as _analyze_bundle
        importlib.reload(__import__("zscaler_analyzer.compare", fromlist=["compare"]))
        # Re-import after reload so we pick up the new IssueDetector binding.
        from .compare import analyze_bundle
        result = analyze_bundle(bundle_path, work_dir, hours=24*365, log=log)
        return {f.id for f in result.findings}
    finally:
        if saved is None:
            os.environ.pop("SIFT_DETECTIONS_DIR", None)
        else:
            os.environ["SIFT_DETECTIONS_DIR"] = saved


# ── Diff per bundle ─────────────────────────────────────────────────────────

@dataclass
class PreviewBundleDiff:
    """One bundle's old vs new finding-set comparison."""
    bundle: CorpusBundle
    old_ids: Set[str]
    new_ids: Set[str]

    @property
    def added(self) -> Set[str]:    return self.new_ids - self.old_ids
    @property
    def removed(self) -> Set[str]:  return self.old_ids - self.new_ids
    @property
    def stable(self) -> Set[str]:   return self.old_ids & self.new_ids
    @property
    def changed(self) -> bool:      return bool(self.added or self.removed)

    # Precision/recall are only meaningful when the bundle has expected_findings.
    def metrics(self) -> Optional[Dict[str, float]]:
        if not self.bundle.expected_findings:
            return None
        exp = self.bundle.expected_findings
        old_tp = len(exp & self.old_ids)
        old_fp = len(self.old_ids - exp)
        old_fn = len(exp - self.old_ids)
        new_tp = len(exp & self.new_ids)
        new_fp = len(self.new_ids - exp)
        new_fn = len(exp - self.new_ids)
        def _safe(num, den): return num / den if den else 1.0
        return {
            "old_precision": _safe(old_tp, old_tp + old_fp),
            "old_recall":    _safe(old_tp, old_tp + old_fn),
            "new_precision": _safe(new_tp, new_tp + new_fp),
            "new_recall":    _safe(new_tp, new_tp + new_fn),
            "old_tp": old_tp, "old_fp": old_fp, "old_fn": old_fn,
            "new_tp": new_tp, "new_fp": new_fp, "new_fn": new_fn,
        }


@dataclass
class PreviewReport:
    """All bundles' diffs plus aggregate metrics."""
    diffs: List[PreviewBundleDiff] = field(default_factory=list)
    yaml_dir_old: str = ""
    yaml_dir_new: str = ""

    @property
    def changed_bundles(self) -> List[PreviewBundleDiff]:
        return [d for d in self.diffs if d.changed]


def run_preview(yaml_dir_old: str, yaml_dir_new: str,
                corpus: List[CorpusBundle],
                log: Optional[Callable[[str], None]] = None,
                ) -> PreviewReport:
    """Run both detection sets across the corpus, produce per-bundle diffs."""
    log = log or (lambda m: None)
    report = PreviewReport(yaml_dir_old=yaml_dir_old, yaml_dir_new=yaml_dir_new)
    work_root = tempfile.mkdtemp(prefix="zsa_preview_")
    try:
        for i, b in enumerate(corpus, 1):
            log(f"[{i}/{len(corpus)}] {b.label} — running OLD detections")
            old_ids = _analyze_with_yamls(b.path, yaml_dir_old, work_root, log)
            log(f"[{i}/{len(corpus)}] {b.label} — running NEW detections")
            new_ids = _analyze_with_yamls(b.path, yaml_dir_new, work_root, log)
            report.diffs.append(PreviewBundleDiff(
                bundle=b, old_ids=old_ids, new_ids=new_ids,
            ))
        return report
    finally:
        shutil.rmtree(work_root, ignore_errors=True)


# ── HTML rendering ──────────────────────────────────────────────────────────

def _esc(s) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def render_preview_html(report: PreviewReport,
                         title: str = "Detection-Edit Impact Preview") -> str:
    rows: List[str] = []
    has_labels = False
    agg_old_precision = []; agg_old_recall = []
    agg_new_precision = []; agg_new_recall = []

    for d in report.diffs:
        m = d.metrics()
        if m:
            has_labels = True
            agg_old_precision.append(m["old_precision"])
            agg_old_recall.append(m["old_recall"])
            agg_new_precision.append(m["new_precision"])
            agg_new_recall.append(m["new_recall"])
            metrics_cell = (
                f'<div style="font-size:11px;color:#94a3b8;font-family:ui-monospace,monospace;">'
                f'P: {m["old_precision"]:.0%} → {m["new_precision"]:.0%}<br>'
                f'R: {m["old_recall"]:.0%} → {m["new_recall"]:.0%}</div>'
            )
        else:
            metrics_cell = ('<div style="font-size:11px;color:#475569;font-style:italic;">'
                            'no labels</div>')

        if d.changed:
            row_color = "#7c2d12" if d.added or d.removed else "#1e293b"
        else:
            row_color = "#1e293b"
        added_html = ", ".join(f'<span style="color:#22c55e;">+{_esc(x)}</span>' for x in sorted(d.added)) or "—"
        removed_html = ", ".join(f'<span style="color:#ef4444;">−{_esc(x)}</span>' for x in sorted(d.removed)) or "—"
        rows.append(
            f'<tr style="background:{row_color};">'
            f'<td style="padding:8px 12px;border-bottom:1px solid #1e293b;color:#e2e8f0;">{_esc(d.bundle.label)}</td>'
            f'<td style="padding:8px 12px;border-bottom:1px solid #1e293b;text-align:center;color:#94a3b8;">{len(d.old_ids)}</td>'
            f'<td style="padding:8px 12px;border-bottom:1px solid #1e293b;text-align:center;color:#94a3b8;">{len(d.new_ids)}</td>'
            f'<td style="padding:8px 12px;border-bottom:1px solid #1e293b;color:#cbd5e1;font-size:12px;">{added_html}</td>'
            f'<td style="padding:8px 12px;border-bottom:1px solid #1e293b;color:#cbd5e1;font-size:12px;">{removed_html}</td>'
            f'<td style="padding:8px 12px;border-bottom:1px solid #1e293b;">{metrics_cell}</td>'
            '</tr>'
        )

    # Verdict banner
    n_changed = len(report.changed_bundles)
    total_added = sum(len(d.added) for d in report.diffs)
    total_removed = sum(len(d.removed) for d in report.diffs)
    if n_changed == 0:
        verdict = ("NO IMPACT", "#22c55e",
                   "Edits produced identical findings on every corpus bundle.")
    elif total_removed > total_added:
        verdict = (f"NET FEWER FINDINGS ({total_added} added, {total_removed} removed)",
                   "#3b82f6",
                   f"{n_changed} bundle(s) changed. NEW raises fewer findings — "
                   "either a precision improvement (good) or a missed signal (bad). "
                   "Check the metrics column.")
    else:
        verdict = (f"{n_changed} BUNDLE(S) CHANGED",
                   "#f97316",
                   f"+{total_added} new finding(s), −{total_removed} removed. "
                   "Review each row before merging.")

    metrics_summary = ""
    if has_labels and agg_old_precision:
        def _avg(xs): return (sum(xs) / len(xs)) if xs else 0.0
        op, or_, np_, nr = (_avg(agg_old_precision), _avg(agg_old_recall),
                             _avg(agg_new_precision), _avg(agg_new_recall))
        metrics_summary = (
            f'<p style="color:#cbd5e1;font-size:13px;margin:0 0 14px;">'
            f'<strong>Average precision/recall across labeled bundles:</strong><br>'
            f'OLD — precision {op:.0%}, recall {or_:.0%}<br>'
            f'NEW — precision {np_:.0%}, recall {nr:.0%}'
            f'</p>'
        )

    generated = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{_esc(title)}</title>
<style>
  body {{ background:#0f172a; color:#e2e8f0; font-family:system-ui,sans-serif; margin:0; padding:24px; }}
  h1 {{ margin:0 0 4px 0; font-size:22px; }}
  .meta {{ color:#64748b; font-size:12px; margin-bottom:12px; }}
  .verdict {{ background:{verdict[1]}; color:#0f172a; padding:14px 18px; border-radius:8px; margin:0 0 18px; }}
  .verdict h2 {{ margin:0; font-size:18px; color:#0f172a; }}
  .verdict p  {{ margin:4px 0 0; font-size:13px; color:#0f172a; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th {{ text-align:left; padding:8px 12px; border-bottom:2px solid #334155; color:#94a3b8;
        font-size:11px; text-transform:uppercase; letter-spacing:0.05em; background:#1e293b; }}
</style></head><body>
<h1>{_esc(title)}</h1>
<div class="meta">Generated {generated} · {len(report.diffs)} corpus bundle(s) · OLD={_esc(report.yaml_dir_old)} · NEW={_esc(report.yaml_dir_new)}</div>
<div class="verdict"><h2>{_esc(verdict[0])}</h2><p>{_esc(verdict[2])}</p></div>
{metrics_summary}
<table>
  <thead><tr>
    <th>Bundle</th>
    <th style="text-align:center;">OLD #</th>
    <th style="text-align:center;">NEW #</th>
    <th>Added (NEW only)</th>
    <th>Removed (OLD only)</th>
    <th>Precision / Recall</th>
  </tr></thead>
  <tbody>{"".join(rows) or '<tr><td colspan=6 style="padding:24px;text-align:center;color:#94a3b8;">No bundles in corpus.</td></tr>'}</tbody>
</table>
</body></html>
"""


def write_preview_report(
    yaml_dir_old: str, yaml_dir_new: str, corpus_dir: str, output_path: str,
    log: Optional[Callable[[str], None]] = None,
    title: str = "Detection-Edit Impact Preview",
) -> PreviewReport:
    log = log or (lambda m: None)
    corpus = discover_corpus(corpus_dir)
    if not corpus:
        raise ValueError(f"No bundles found in corpus dir: {corpus_dir}")
    log(f"Discovered {len(corpus)} bundle(s) in {corpus_dir}")
    n_labeled = sum(1 for b in corpus if b.expected_findings is not None)
    log(f"  {n_labeled} bundle(s) have labels (.meta.json with expected_findings)")
    report = run_preview(yaml_dir_old, yaml_dir_new, corpus, log=log)
    html = render_preview_html(report, title=title)
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write(html)
    log(f"✓ Detection-preview report written: {output_path}")
    return report
