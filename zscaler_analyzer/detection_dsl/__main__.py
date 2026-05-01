"""
`python -m zscaler_analyzer.detection_dsl <files...>` — DSL lint CLI.

Validates one or more detection YAML files against the DSL grammar and
prints diagnostics in a human-readable format. Exits 0 if no errors
(warnings are non-fatal), 1 otherwise.

Examples:
    python -m zscaler_analyzer.detection_dsl detections/network_state.yaml
    python -m zscaler_analyzer.detection_dsl detections/*.yaml
    python -m zscaler_analyzer.detection_dsl --json detections/network_state.yaml
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List

from .schema import Issue, lint_yaml_file


def _color(s: str, code: str) -> str:
    """ANSI color helper — only colorizes if stdout is a TTY."""
    if not sys.stdout.isatty():
        return s
    return f"\033[{code}m{s}\033[0m"


def _format_issue(issue: Issue, path: str) -> str:
    sev_pretty = {
        "error":   _color("error",   "31;1"),
        "warning": _color("warning", "33;1"),
        "hint":    _color("hint",    "36;1"),
    }.get(issue.severity, issue.severity)
    head = f"{path}: {issue.detection_id}: {sev_pretty}[{issue.code}]: {issue.message}"
    body = f"  at: {issue.field_path}"
    out = head + "\n" + body
    if issue.hint:
        out += "\n  " + _color("hint:", "36") + " " + issue.hint
    return out


def main(argv: List[str] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sift-lint",
        description="Lint detection-DSL YAML files."
    )
    parser.add_argument("paths", nargs="+",
                        help="YAML files (or globs) to lint")
    parser.add_argument("--json", action="store_true",
                        help="Output diagnostics as JSON")
    parser.add_argument("--quiet", action="store_true",
                        help="Suppress success messages; only show issues")
    parser.add_argument("--strict", action="store_true",
                        help="Treat warnings as errors")
    args = parser.parse_args(argv)

    # YAML files in detections/ that are NOT detection lists — skipped
    # by default when scanning a directory. Mirrors the exclusion set
    # used by the main loader.
    NON_DETECTION_FILES = {
        "cause_effects.yaml", "bypass_sequences.yaml",
        "detections_manifest.yaml", "trace_events.yaml",
        "categories.yaml", "trace_detections.yaml",
    }

    # Expand globs
    import glob
    files: List[str] = []
    for p in args.paths:
        if any(c in p for c in "*?["):
            files.extend(sorted(glob.glob(p)))
        elif os.path.isdir(p):
            for fp in sorted(glob.glob(os.path.join(p, "*.yaml"))):
                if os.path.basename(fp) in NON_DETECTION_FILES:
                    continue
                files.append(fp)
        else:
            files.append(p)
    if not files:
        print("No files matched.", file=sys.stderr)
        return 2

    all_issues: List = []
    has_error = False
    has_warning = False
    for f in files:
        if not os.path.isfile(f):
            print(f"{f}: not found", file=sys.stderr)
            has_error = True
            continue
        issues = lint_yaml_file(f)
        for i in issues:
            all_issues.append((f, i))
            if i.severity == "error":
                has_error = True
            elif i.severity == "warning":
                has_warning = True

    if args.json:
        out = []
        for path, i in all_issues:
            out.append({
                "file": path,
                "code": i.code,
                "severity": i.severity,
                "detection_id": i.detection_id,
                "field_path": i.field_path,
                "message": i.message,
                "hint": i.hint,
            })
        print(json.dumps(out, indent=2))
    else:
        for path, i in all_issues:
            print(_format_issue(i, path), file=sys.stderr)
            print(file=sys.stderr)
        if not args.quiet:
            n_err = sum(1 for _, i in all_issues if i.severity == "error")
            n_warn = sum(1 for _, i in all_issues if i.severity == "warning")
            n_files = len(files)
            summary = f"checked {n_files} file(s)"
            if n_err:
                summary += f", {_color(f'{n_err} error(s)', '31;1')}"
            if n_warn:
                summary += f", {_color(f'{n_warn} warning(s)', '33;1')}"
            if not n_err and not n_warn:
                summary += f", {_color('no issues found', '32;1')}"
            print(summary, file=sys.stderr)

    if has_error:
        return 1
    if args.strict and has_warning:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
