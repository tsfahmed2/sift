"""
Logging utilities and platform fixes for Sift.

Provides module-level logger, UTF-8 output fix for Windows, and the
_log() / _debug() convenience wrappers used throughout the analyzer.
"""

import io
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

    if not silent:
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


def _extract_literal_hint(pattern_str: str) -> "Optional[str]":
    """Extract the longest required literal substring from a regex pattern.

    Used as a fast pre-filter: if the literal isn't in the line (case-insensitive),
    the regex can't possibly match, so we skip the expensive re.search().
    Python's ``in`` operator on strings runs in C and is ~100x faster than regex.

    Returns lowercase literal or None if no useful literal can be extracted.
    """
    s = pattern_str
    for esc, ch in (
        (r"\.", "."), (r"\:", ":"), (r"\-", "-"), (r"\/", "/"),
        (r"\(", "("), (r"\)", ")"), (r"\[", "["), (r"\]", "]"),
        (r"\{", "{"), (r"\}", "}"), (r"\_", "_"), (r"\,", ","),
        (r"\;", ";"), (r"\=", "="), (r"\@", "@"), (r"\!", "!"),
    ):
        s = s.replace(esc, ch)
    candidates = _re.findall(r"[A-Za-z][A-Za-z0-9_]{3,}", s)
    if candidates:
        return max(candidates, key=len).lower()
    return None
