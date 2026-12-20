#!/usr/bin/env python3
"""
Audit timestamp parsing across a bundle directory.

Walks a directory, runs every line through Sift's timestamp regex set, and
reports every parse that lands in the future (more than 1h past now). Helps
identify which log files / which regex patterns are over-matching (e.g. a
10-digit PID being parsed as a Unix epoch).

Usage:
    python3 tools/audit_timestamps.py <bundle_dir> [--limit N] [--per-file M]

Options:
    --limit N      cap total reported lines (default: 200)
    --per-file M   cap reported lines per source file (default: 5)

Output: one section per source file with parse hits, showing the matching
pattern, the parsed datetime, and the original line. A summary at the end
breaks down which regex pattern(s) are responsible.
"""

import argparse
import datetime
import os
import sys
from collections import Counter, defaultdict
from typing import Dict, List, Optional, Tuple

# Make the parent package importable when run from the build5 root or tools/
_THIS = os.path.abspath(os.path.dirname(__file__))
_ROOT = os.path.dirname(_THIS)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from zscaler_analyzer.timeline import _TS_PATTERNS  # noqa: E402


# Pattern → human-readable label (matches _TS_PATTERNS order).
_PATTERN_LABELS = [
    "ZSATunnel-format (YYYY-MM-DD HH:MM:SS.fff(±HHMM))",
    "ISO-8601 (YYYY-MM-DDTHH:MM:SS)",
    "ISO-ish (YYYY-MM-DD HH:MM:SS)",
    "Slash-separated (YYYY/MM/DD HH:MM:SS)",
    "Windows EVTX-CSV (M/D/YYYY HH:MM:SS AM/PM)",
    "Syslog (Mon DD HH:MM:SS — year injected from now)",
    ".diag/.snapshot (YYYY-MM-DD HH:MM:SS.fff ±HHMM)",
    "Unix epoch (10-digit number)",
]


def _parse_with_pattern(line: str, idx: int) -> Optional[datetime.datetime]:
    """Run a single pattern from _TS_PATTERNS against `line`, return parsed
    datetime or None. Mirrors `timeline._extract_timestamp` per-pattern logic
    BUT does not apply the future-cutoff filter — the whole point of this
    tool is to surface parses that the cutoff would have rejected."""
    pattern, fmt = _TS_PATTERNS[idx]
    m = pattern.search(line)
    if not m:
        return None
    try:
        if fmt == "unix":
            return datetime.datetime.utcfromtimestamp(int(m.group(1)))
        if fmt:
            return datetime.datetime.strptime(m.group(1), fmt)
        return datetime.datetime.strptime(
            f"{datetime.datetime.now().year} {m.group(1)}",
            "%Y %b %d %H:%M:%S",
        )
    except (ValueError, OSError, OverflowError):
        return None


def audit_file(path: str, future_cutoff: datetime.datetime) -> List[Tuple[int, int, datetime.datetime, str]]:
    """Yield (line_no, pattern_idx, parsed_ts, line_text) for every line in
    `path` whose first matching pattern produces a future-dated timestamp."""
    hits: List[Tuple[int, int, datetime.datetime, str]] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for ln, line in enumerate(f, 1):
                # Same first-match-wins behavior as _extract_timestamp.
                for idx in range(len(_TS_PATTERNS)):
                    ts = _parse_with_pattern(line, idx)
                    if ts is None:
                        continue
                    if ts > future_cutoff:
                        hits.append((ln, idx, ts, line.rstrip("\n")))
                    break  # first match wins, like the real parser
    except (OSError, UnicodeDecodeError):
        pass
    return hits


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("bundle_dir", help="directory to scan")
    p.add_argument("--limit", type=int, default=200,
                   help="cap total reported hits (default: 200)")
    p.add_argument("--per-file", type=int, default=5,
                   help="cap reported hits per source file (default: 5)")
    args = p.parse_args()

    if not os.path.isdir(args.bundle_dir):
        print(f"ERROR: not a directory: {args.bundle_dir}", file=sys.stderr)
        return 2

    future_cutoff = datetime.datetime.now() + datetime.timedelta(hours=1)
    by_file: Dict[str, List[Tuple[int, int, datetime.datetime, str]]] = defaultdict(list)
    by_pattern: Counter = Counter()
    total_hits = 0
    files_scanned = 0

    print(f"Scanning {args.bundle_dir}")
    print(f"Now is {datetime.datetime.now()}; cutoff = {future_cutoff}")
    print()

    for root, _dirs, files in os.walk(args.bundle_dir):
        for fn in files:
            full = os.path.join(root, fn)
            if not os.path.isfile(full):
                continue
            files_scanned += 1
            hits = audit_file(full, future_cutoff)
            if hits:
                rel = os.path.relpath(full, args.bundle_dir)
                by_file[rel] = hits
                for _, idx, _, _ in hits:
                    by_pattern[idx] += 1
                total_hits += len(hits)

    if total_hits == 0:
        print(f"✓ Scanned {files_scanned} file(s); no future-dated parses.")
        return 0

    print(f"⚠  {total_hits:,} future-dated parse(s) across {len(by_file)} file(s) "
          f"(scanned {files_scanned} total)")
    print()
    print("=" * 78)
    print("BY PATTERN")
    print("=" * 78)
    for idx, count in by_pattern.most_common():
        label = _PATTERN_LABELS[idx] if idx < len(_PATTERN_LABELS) else f"pattern #{idx}"
        print(f"  {count:>7,}  {label}")
    print()
    print("=" * 78)
    print("BY FILE  (first --per-file lines per file, capped at --limit total)")
    print("=" * 78)

    shown = 0
    # Sort files by hit count descending so the worst offenders appear first.
    for rel, hits in sorted(by_file.items(), key=lambda kv: -len(kv[1])):
        if shown >= args.limit:
            break
        print()
        print(f"--- {rel}  ({len(hits):,} hits) ---")
        for ln, idx, ts, text in hits[:args.per_file]:
            label = _PATTERN_LABELS[idx] if idx < len(_PATTERN_LABELS) else f"#{idx}"
            print(f"  L{ln}  parsed→{ts.isoformat()}  via [{label}]")
            print(f"        {text[:240]}{'…' if len(text) > 240 else ''}")
            shown += 1
            if shown >= args.limit:
                print(f"\n  (output truncated at --limit {args.limit})")
                break
    return 0


if __name__ == "__main__":
    sys.exit(main())
