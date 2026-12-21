#!/usr/bin/env python3
"""
Static lint over detection YAML patterns to surface false-positive risk.

Heuristic — flags patterns in `match.any_of` that look like:
  • config snapshots (key=value / key:value with low information)
  • routine "negative" telemetry ("Not generating ...", "skipping ...")
  • patterns missing any error/conflict keyword
  • patterns too short to be specific (< 15 raw chars)
  • profile/config dump headers

Run:
    python3 tools/audit_detection_patterns.py
    python3 tools/audit_detection_patterns.py --quiet     # only flag-count summary
    python3 tools/audit_detection_patterns.py --min 2     # only show detections with ≥ 2 issue patterns

Exit code is non-zero if any HIGH-severity detection has ≥ 2 issue patterns
(use this as a CI guard).
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass

try:
    import yaml
except ImportError:
    print("PyYAML not installed; pip install pyyaml", file=sys.stderr)
    sys.exit(2)


# ──────────────────────────────────────────────────────────────────────────────
# Suspicion heuristics. Each returns a short reason if the pattern looks
# false-positive-prone, else None.
# ──────────────────────────────────────────────────────────────────────────────

_ERR_KEYWORDS = re.compile(
    r"\b(ERR|ERROR|FAIL|FAULT|FATAL|denied|reject|conflict|collision|"
    r"unable|timeout|exhaust|crash|crashed|abort|invalid|corrupt|"
    r"exception|refused|unreachable|broken|missing|disconnect|stale|"
    # Process / signal / OS-level failure indicators
    r"segfault|SIGSEGV|SIGABRT|SIGKILL|SIGBUS|panic|abend|hang|stuck|"
    r"oops|deadlock|killed|terminated|abnormal|EXC_BAD_ACCESS|EXC_CRASH|"
    r"stopped\s+working|signal\s+\d+|"
    # Common YAML phrasings of failure
    r"not\s+(installed|running|exist|present|registered|reachable)|"
    r"does\s+not\s+exist|stack\s+overflow|null\s+pointer|"
    # Reset / blocked / dropped network state
    r"\bRST\b|\breset\b|blocked|dropped|denylist|throttled|"
    # Specific Windows system error tokens
    r"BLOCK_ERROR|ACCESS_DENIED|TIMEOUT|REFUSED|BAD_REQUEST|"
    # Numeric error indicators in patterns: hex codes (0xNN+) and >=3-digit
    # exit/return codes like 1060/0xB7 used by Windows / SCM / WMI APIs.
    r"0x[A-Fa-f0-9]{2,}|exit.?code\s*[1-9]\d{2,}|return\s*code\s*[1-9]\d{2,}|"
    r"\b1060\b|\b0xB7\b)",
    re.IGNORECASE,
)


def _config_snapshot_value(p: str) -> str | None:
    """Patterns matching config-style `key=\\s*\\d` / `key:\\s*[01]` shapes.

    Tightened to avoid HTTP-log false positives (`Method=CONNECT Uri=172.16`
    contains `Uri=172` but isn't a config snapshot). Heuristic: require a
    typical config-key shape — either an all-lowercase / camelCase token
    of 3+ chars OR a snake_case multi-word key — preceding the value.
    """
    config_key_re = (
        r"(?:[a-z][a-zA-Z]{2,}|"          # camelCase like dropIpv6Traffic
        r"[a-z]+(?:_[a-z]+){1,})"          # snake_case like drop_ipv6_traffic
    )
    if re.search(rf"\b{config_key_re}\s*=\s*\\?s?\*?\[?[01](?![\dxX.])", p):
        return "matches config snapshot value (e.g. dropIpv6Traffic=0|1)"
    if re.search(rf"\b{config_key_re}\s*:(?!\*)\s*\\?s?\*?\[?[01](?![\dxX.])", p):
        return "matches config snapshot value (e.g. dropIpv6Traffic:0|1)"
    return None


def _profile_dump_header(p: str) -> str | None:
    if re.search(
        r"\b(Profile Actions|Configuration|Settings|Snapshot|Status|"
        r"State Dump|Updating .* profile|Loaded config)\b",
        p,
    ):
        return "matches a config / profile / status dump header"
    return None


def _negative_telemetry(p: str) -> str | None:
    """Phrases that report routine 'we did NOT do X' decisions."""
    if re.search(
        r"(?<!Host\s)(?<!host\s)\bNot\s+(generating|sending|receiving|using|yet|configured|"
        r"ready|attempting|forwarding|matching|set|"
        r"initialized|started|loaded|enabled)\b",
        p, re.IGNORECASE,
    ):
        return "negative-phrasing routine telemetry (matches healthy state)"
    # "skipping" / "bypassing" / "will not" are usually routine unless paired
    # with an explicit error/invalid/conflict token.
    if not _ERR_KEYWORDS.search(p) and re.search(
        r"\bskipping\b|\bbypassing\b|\bwill not\b",
        p, re.IGNORECASE,
    ):
        return "non-failure routine telemetry"
    return None


def _no_error_keyword(p: str) -> str | None:
    if not _ERR_KEYWORDS.search(p):
        return ("no error/conflict keyword — pattern matches potentially "
                "healthy log lines too")
    return None


def _too_short(p: str) -> str | None:
    # Strip regex metacharacters when measuring "informative length"
    bare = re.sub(r"[\\\^\$\.\*\+\?\(\)\[\]\{\}\|]", "", p)
    if len(bare.strip()) < 15:
        return f"pattern too short ({len(bare)} bare chars) — risk of accidental matches"
    return None


def _gerund_pair(p: str) -> str | None:
    """`Updating xyz`, `Setting xyz`, `Loading xyz` are routine."""
    if re.search(
        r"^\s*(Updating|Setting|Loading|Initializing|Reading|Writing|"
        r"Calling|Executing|Beginning|Starting|Finished|Completed)\s+\w+",
        p,
    ):
        # Only flag if there's also no error keyword nearby.
        if not _ERR_KEYWORDS.search(p):
            return ("starts with neutral gerund (Updating/Loading/...) "
                    "without an error keyword")
    return None


def _redos_risk(p: str) -> str | None:
    """Flag nested repeating quantifiers or adjacent unbounded wildcards."""
    if re.search(
        r"\((?:\?[=!<:]*)?(?:[^()\\]|\\.)*(?:(?<!\(\?)[*+]|\{\d+,\s*\d*\})(?:[^()\\]|\\.)*\)\s*(?:[*+]|\{\d+,)",
        p,
    ):
        return "nested repeating quantifier (catastrophic backtracking / ReDoS risk)"
    if re.search(r"\.\*[+*?]?\.[\*+]", p):
        return "adjacent unbounded wildcards (.*.*) — quadratic backtracking risk"
    return None


_CHECKERS = (
    _config_snapshot_value,
    _profile_dump_header,
    _negative_telemetry,
    _too_short,
    _gerund_pair,
    _redos_risk,
    # _no_error_keyword is intentionally NOT in the active checker list:
    # it produced too many false positives on patterns that *are* specific
    # (service names, file paths, hex codes, EVT IDs, etc.) but happen
    # not to contain a literal ERR/FAIL keyword. Use it as a manual
    # explore step (audit_pattern_loose() below) when you suspect a
    # detection is broad and want to inspect every soft-signal pattern.
)


def audit_pattern_loose(p: str) -> List[str]:
    """Same as audit_pattern() but also flags missing-error-keyword.
    Useful for manual exploration; not used in default lint output.
    """
    out = audit_pattern(p)
    extra = _no_error_keyword(p)
    if extra:
        out.append(extra)
    return out


def audit_pattern(p: str) -> List[str]:
    return [r for chk in _CHECKERS if (r := chk(p))]


# ──────────────────────────────────────────────────────────────────────────────
# Walk the detection YAMLs.
# ──────────────────────────────────────────────────────────────────────────────

def _walk_for_any_of(node: Any) -> List[List[str]]:
    """Return every positive symptom `any_of` / `all_of` regex list found under `node`.

    Excludes `left:` inside `correlate: { presence_gate: true }`, `not_any_of:`,
    and `recovery:` / `resolved_by:` resolution matchers, since none of those
    can fire a finding on its own.
    """
    out: List[List[str]] = []
    if isinstance(node, dict):
        is_pg = bool(node.get("presence_gate"))
        for list_key in ("any_of", "all_of"):
            if list_key in node and isinstance(node[list_key], list):
                str_pats = [p for p in node[list_key] if isinstance(p, str)]
                if str_pats:
                    out.append(str_pats)
                for sub in node[list_key]:
                    if isinstance(sub, dict):
                        out.extend(_walk_for_any_of(sub))
        for k, v in node.items():
            if k in ("recovery", "resolved_by", "not_any_of", "any_of", "all_of"):
                continue
            if is_pg and k == "left":
                continue
            out.extend(_walk_for_any_of(v))
    elif isinstance(node, list):
        for item in node:
            out.extend(_walk_for_any_of(item))
    return out


def audit_detection_file(path: Path) -> List[Dict]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"  ⚠  could not parse {path.name}: {e}", file=sys.stderr)
        return []
    if not isinstance(data, list):
        return []
    out = []
    for det in data:
        if not isinstance(det, dict):
            continue
        det_id = det.get("id", "?")
        det_name = det.get("name", "?")
        sev = det.get("severity", "?")
        all_any_of = _walk_for_any_of(det.get("detect", {}))
        flagged: List[Tuple[str, List[str]]] = []
        for pattern_list in all_any_of:
            for p in pattern_list:
                issues = audit_pattern(p)
                if issues:
                    flagged.append((p, issues))
        if flagged:
            out.append({
                "id": det_id,
                "name": det_name,
                "severity": sev,
                "file": path.name,
                "flagged": flagged,
                "issue_count": len(flagged),
            })
    return out


# ──────────────────────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────────────────────

_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--detections-dir", default="detections",
                    help="directory containing detection YAMLs (default: ./detections)")
    ap.add_argument("--min", type=int, default=1,
                    help="only report detections with at least this many flagged patterns")
    ap.add_argument("--quiet", action="store_true",
                    help="only print the totals summary")
    args = ap.parse_args()

    det_dir = Path(args.detections_dir)
    if not det_dir.is_dir():
        print(f"Error: {det_dir} not found (run from build5 root?)", file=sys.stderr)
        return 2

    findings: List[Dict] = []
    for yml in sorted(det_dir.glob("*.yaml")):
        # Skip cause-effect / manifest / category metadata files
        if yml.name in ("cause_effects.yaml", "categories.yaml",
                        "detections_manifest.yaml", "logfiles.yaml",
                        "trace_events.yaml", "trace_detections.yaml",
                        "bypass_sequences.yaml", "dsl_examples.yaml"):
            continue
        findings.extend(audit_detection_file(yml))

    findings.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0),
                                 -f["issue_count"], f["id"]))
    findings = [f for f in findings if f["issue_count"] >= args.min]

    high_with_many = [f for f in findings
                      if f["severity"] in ("CRITICAL", "HIGH") and f["issue_count"] >= 2]

    if not args.quiet:
        for f in findings:
            print(f"\n┏━ {f['id']:<14} [{f['severity']:<8}] "
                  f"{f['issue_count']} flagged pattern(s)  "
                  f"({f['file']})")
            print(f"┃   {f['name']}")
            for pat, issues in f["flagged"]:
                pat_disp = pat if len(pat) <= 90 else pat[:87] + "..."
                print(f"┃   • {pat_disp!r}")
                for r in issues:
                    print(f"┃        ⚠ {r}")
            print("┗" + "━" * 70)

    print()
    print(f"Detections with flagged patterns: {len(findings)}")
    print(f"  CRITICAL/HIGH with ≥2 issues: {len(high_with_many)}  (CI gate)")
    by_sev: Dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if sev in by_sev:
            print(f"    {sev:<10} {by_sev[sev]}")

    return 1 if high_with_many else 0


if __name__ == "__main__":
    sys.exit(main())
