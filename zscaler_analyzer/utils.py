"""
Logging utilities and platform fixes for Sift.

Provides module-level logger, UTF-8 output fix for Windows, and the
_log() / _debug() convenience wrappers used throughout the analyzer.
"""

import io
import os
import sys
import logging
from typing import Optional

# ──────────────────────────────────────────────────────────────────────────────
#  WINDOWS UTF-8 FIX
#  Force UTF-8 output on Windows (cp1252 can't handle ✓ ✗ ⚠ █ ─ ═ ╔ ║ etc.)
# ──────────────────────────────────────────────────────────────────────────────

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        try:
            sys.stdout = io.TextIOWrapper(
                sys.stdout.buffer, encoding="utf-8", errors="replace", line_buffering=True
            )
            sys.stderr = io.TextIOWrapper(
                sys.stderr.buffer, encoding="utf-8", errors="replace", line_buffering=True
            )
        except Exception:
            pass

# ──────────────────────────────────────────────────────────────────────────────
#  LOGGING SETUP  (console + optional file; silence flag suppresses console)
# ──────────────────────────────────────────────────────────────────────────────

_logger = logging.getLogger("zscaler_analyzer")
_logger.setLevel(logging.DEBUG)
_console_handler: Optional[logging.Handler] = None


def _setup_logging(
    silent: bool,
    log_output: Optional[str],
    debug_log: Optional[str] = None,
) -> None:
    """Configure module-level logger for the requested output mode."""
    global _console_handler
    fmt = logging.Formatter("%(message)s")
    # Reinitialization-safe: prevent duplicate handlers if setup is called more than once
    for h in list(_logger.handlers):
        _logger.removeHandler(h)
        try:
            h.close()
        except Exception:
            pass

    if not silent and sys.stdout is not None:
        _console_handler = logging.StreamHandler(sys.stdout)
        _console_handler.setLevel(logging.DEBUG)
        _console_handler.setFormatter(fmt)
        _logger.addHandler(_console_handler)

    if log_output:
        try:
            fh = logging.FileHandler(log_output, encoding="utf-8")
            fh.setLevel(logging.DEBUG)
            fh.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
            _logger.addHandler(fh)
        except OSError as e:
            print(f"WARNING: Could not open --log-output {log_output!r}: {e}", file=sys.stderr)

    if debug_log:
        try:
            dfh = logging.FileHandler(debug_log, encoding="utf-8")
            dfh.setLevel(logging.DEBUG)
            dfh.setFormatter(logging.Formatter(
                "%(asctime)s.%(msecs)03d [%(levelname)s] %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            ))
            _logger.addHandler(dfh)
        except OSError as e:
            print(f"WARNING: Could not open --debug-log {debug_log!r}: {e}", file=sys.stderr)


def _log(msg: str) -> None:
    """Emit a status message, respecting silent mode."""
    _logger.info(msg)


def _debug(msg: str) -> None:
    """Emit a debug-only message (only appears in --debug-log file)."""
    _logger.debug(msg)


# ──────────────────────────────────────────────────────────────────────────────
#  HTML ESCAPING
# ──────────────────────────────────────────────────────────────────────────────

def _escape(s: str) -> str:
    """Escape HTML special characters."""
    return (
        s.replace("&", "&amp;")
         .replace("<", "&lt;")
         .replace(">", "&gt;")
         .replace('"', "&quot;")
    )


# ──────────────────────────────────────────────────────────────────────────────
#  REGEX LITERAL HINT EXTRACTION
#  Shared between analysis.py (parallel scanner) and findings.py (evidence)
# ──────────────────────────────────────────────────────────────────────────────

import re as _re
from typing import List, Set

try:
    import re._parser as _re_ast  # Python 3.11+
except ImportError:  # pragma: no cover - Python 3.10 fallback
    import sre_parse as _re_ast  # type: ignore[no-redef]

_AST_LITERAL = getattr(_re_ast, "LITERAL", "LITERAL")
_AST_SUBPATTERN = getattr(_re_ast, "SUBPATTERN", "SUBPATTERN")
_AST_BRANCH = getattr(_re_ast, "BRANCH", "BRANCH")
_AST_REPEATS = {
    getattr(_re_ast, "MAX_REPEAT", "MAX_REPEAT"),
    getattr(_re_ast, "MIN_REPEAT", "MIN_REPEAT"),
    getattr(_re_ast, "POSSESSIVE_REPEAT", "POSSESSIVE_REPEAT"),
}


def _mandatory_runs_from_ast(items: object) -> List[str]:
    """Extract contiguous literal runs that EVERY match of ``items`` must contain.

    Never descends into negative lookarounds (``ASSERT_NOT``), optional repeats
    (``min_repeat == 0``), character classes, or single alternation branches
    (unless a >=4-char run appears in *every* branch).
    """
    runs: List[str] = []
    cur: List[str] = []

    def _flush() -> None:
        if cur:
            s = "".join(cur)
            if len(s) >= 4:
                runs.append(s.lower())
            cur.clear()

    for op, av in items:  # type: ignore[union-attr]
        if op == _AST_LITERAL:
            cur.append(chr(int(av)))
        elif op == _AST_SUBPATTERN:
            # av is (group, add_flags, del_flags, sub_items)
            _flush()
            runs.extend(_mandatory_runs_from_ast(av[-1]))
        elif op in _AST_REPEATS:
            _flush()
            min_rep, _, body = av
            if int(min_rep) >= 1:
                runs.extend(_mandatory_runs_from_ast(body))
        elif op == _AST_BRANCH:
            _flush()
            branches = av[1]
            if branches:
                branch_sets = [set(_mandatory_runs_from_ast(br)) for br in branches]
                common = set.intersection(*branch_sets) if branch_sets else set()
                runs.extend(common)
        else:
            # Wildcard, anchor (\b, ^, $), lookaround (ASSERT / ASSERT_NOT), char class
            _flush()
    _flush()
    return runs


def _extract_pattern_anchors(pattern_str: str, min_len: int = 4) -> Optional[Set[str]]:
    """Return a set of literal substrings (at least one of which MUST appear in
    any line matching ``pattern_str``), or None if no sound literal prefilter exists.

    If a top-level mandatory literal of ``>= min_len`` exists, returns ``{best}``.
    Otherwise, if the pattern has a top-level alternation where EVERY branch has
    its own mandatory literal ``>= min_len``, returns the union of per-branch anchors.
    """
    if not isinstance(pattern_str, str) or not pattern_str:
        return None
    try:
        parsed = _re_ast.parse(pattern_str)
    except _re.error:
        return None

    direct = [r for r in _mandatory_runs_from_ast(parsed) if len(r) >= min_len]
    if direct:
        # Prefer alphabetic/alphanumeric anchors for selectivity, longest first
        alnum = [r for r in direct if any(c.isalnum() for c in r)]
        pool = alnum or direct
        return {max(pool, key=len)}

    # Check if a top-level BRANCH (or single SUBPATTERN wrapping a BRANCH) provides
    # a mandatory literal on EVERY branch.
    for op, av in parsed:
        branches = None
        if op == _AST_BRANCH:
            branches = av[1]
        elif op == _AST_SUBPATTERN:
            inner = av[-1]
            if len(inner) == 1 and inner[0][0] == _AST_BRANCH:
                branches = inner[0][1][1]
        if branches:
            per_branch: Set[str] = set()
            all_covered = True
            for br in branches:
                br_runs = [r for r in _mandatory_runs_from_ast(br) if len(r) >= min_len]
                if not br_runs:
                    all_covered = False
                    break
                per_branch.add(max(br_runs, key=len))
            if all_covered and per_branch:
                return per_branch

    return None


def _extract_literal_hint(pattern_str: str) -> "Optional[str]":
    """Extract the longest single required literal substring from a regex pattern.

    Returns a lowercase literal guaranteed to appear in every string matched by
    ``pattern_str``, or None if no single >=4-char literal is strictly required.
    """
    if not isinstance(pattern_str, str) or not pattern_str:
        return None
    try:
        parsed = _re_ast.parse(pattern_str)
    except _re.error:
        return None
    runs = [r for r in _mandatory_runs_from_ast(parsed) if len(r) >= 4]
    if not runs:
        return None
    alnum = [r for r in runs if any(c.isalnum() for c in r)]
    return max(alnum or runs, key=len)


def normalize_archive_source_name(path_or_name: str) -> str:
    r"""Normalize rotated archive log filenames so ``*.log`` source filters match.

    Zscaler Client Connector rotates logs as ``ZSATunnel_<ts>_log.zip`` (with an
    underscore before ``log.zip``), ``*.log.zip``, or ``*.log.gz``. Returning the
    underlying ``.log`` name allows detection ``sources: ['ZSATunnel.*\.log']``
    and ``\.log$`` patterns to match rotated archives while callers still check
    the original filename first for archive-specific rules.
    """
    if not path_or_name:
        return path_or_name
    low = path_or_name.lower()
    if low.endswith("_log.zip"):
        return path_or_name[:-8] + ".log"
    if low.endswith("_log.gz"):
        return path_or_name[:-7] + ".log"
    if low.endswith(".log.zip"):
        return path_or_name[:-4]
    if low.endswith(".log.gz"):
        return path_or_name[:-3]
    return path_or_name


def read_text_auto_encoding(
    filepath: str,
    max_bytes: int = 32 * 1024 * 1024,
) -> str:
    """Read a text file, auto-detecting UTF-16LE/BE (with or without BOM) vs UTF-8.

    Windows tools (`reg export`, PowerShell `Out-File` / `Export-Csv`, `.wer`
    bucket files) frequently write UTF-16LE, whereas cross-platform exports use
    UTF-8/ASCII. Sniffing the first 512 bytes avoids both `UnicodeError: UTF-16
    stream does not start with BOM` on UTF-8 files and NUL-interleaved garbage
    on BOM-less UTF-16 files.
    """
    with open(filepath, "rb") as fh:
        raw = fh.read(max_bytes)
    if not raw:
        return ""
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", errors="replace")
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace")
    sample = raw[:512]
    if len(sample) >= 4 and b"\x00" in sample:
        even_nuls = sum(1 for b in sample[0::2] if b == 0)
        odd_nuls = sum(1 for b in sample[1::2] if b == 0)
        half = max(1, len(sample) // 2)
        if odd_nuls / half >= 0.30 and even_nuls / half < 0.10:
            return raw.decode("utf-16-le", errors="replace")
        if even_nuls / half >= 0.30 and odd_nuls / half < 0.10:
            return raw.decode("utf-16-be", errors="replace")
    return raw.decode("utf-8", errors="replace")


def open_sqlite_readonly(filepath: str):
    """Open a SQLite database in read-only mode across local, extended (`\\\\?\\`),
    and Windows UNC (`\\\\server\\share`) paths."""
    import sqlite3
    from pathlib import Path as _Path
    from urllib.parse import quote as _url_quote

    p = os.path.abspath(filepath)
    if p.startswith("\\\\?\\UNC\\"):
        p = "\\\\" + p[8:]
    elif p.startswith("\\\\?\\"):
        p = p[4:]

    uri: Optional[str] = None
    if p.startswith("\\\\"):
        # UNC path \\server\share\dir\db -> file:////server/share/dir/db?mode=ro
        norm = p.lstrip("\\").replace("\\", "/")
        uri = "file:////" + _url_quote(norm, safe="/:") + "?mode=ro"
    else:
        try:
            uri = _Path(p).resolve().as_uri() + "?mode=ro"
        except ValueError:
            norm = p.replace("\\", "/")
            if not norm.startswith("/"):
                norm = "/" + norm
            uri = "file://" + _url_quote(norm, safe="/:") + "?mode=ro"
    try:
        return sqlite3.connect(uri, uri=True)
    except sqlite3.Error:
        conn = sqlite3.connect(p)
        conn.execute("PRAGMA query_only = ON")
        return conn
