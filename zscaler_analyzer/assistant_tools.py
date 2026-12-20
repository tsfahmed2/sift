"""
assistant_tools.py — read-only tools a language model uses to inspect one
Sift run: its findings and, when allowed, the log lines themselves.

One definition serves both ways a model connects:
  * Sift calls a model          (llm.py, `--llm-analyze`)
  * a model client drives Sift  (mcp_server.py)

Nothing here writes, deletes or executes anything.
"""
from __future__ import annotations

import collections
import json
import os
import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .regex_guard import safe_compile

MAX_LINE_CHARS = 500
MAX_RESULTS = 200
MAX_RESULT_CHARS = 60_000      # one tool result; keeps a broad search from filling the model's context

_FINDING_TOOLS = [
    {"name": "get_summary",
     "description": "Overview of the run: analysis window, counts by severity, "
                    "and the clock and sleep/wake summary when present.",
     "input_schema": {"type": "object", "properties": {}}},
    {"name": "list_findings",
     "description": "List findings (id, name, severity, hits, role, first and "
                    "last seen). role is root, secondary, sleep-cycle or unexplained.",
     "input_schema": {"type": "object", "properties": {
         "severity": {"type": "string", "description": "CRITICAL, HIGH, MEDIUM, LOW or INFO"},
         "role": {"type": "string", "description": "root, secondary, sleep-cycle or unexplained"}}}},
    {"name": "get_finding",
     "description": "Full detail of one finding: description, fixes, timeline, "
                    "power state of its hits and sample log lines.",
     "input_schema": {"type": "object", "properties": {"id": {"type": "string"}},
                      "required": ["id"]}},
]
_LOG_TOOLS = [
    {"name": "list_sources",
     "description": "Log files in the analysis window with their line counts.",
     "input_schema": {"type": "object", "properties": {}}},
    {"name": "search_logs",
     "description": "Search the collected log lines with a regular expression. "
                    "Returns matching lines with source file and line index.",
     "input_schema": {"type": "object", "properties": {
         "pattern": {"type": "string", "description": "Python regular expression"},
         "source": {"type": "string", "description": "Only files whose name contains this text"},
         "limit": {"type": "integer", "description": f"Max matches (default 50, max {MAX_RESULTS})"},
         "context": {"type": "integer", "description": "Lines of context before and after each match (0-5)"}},
         "required": ["pattern"]}},
]


def _role(f: Dict[str, Any]) -> str:
    if f.get("is_root_cause"):
        return "root"
    if f.get("is_secondary"):
        return "secondary"
    if f.get("sleep_time"):
        return "sleep-cycle"
    return "unexplained"


class Workspace:
    """One Sift run: the JSON report plus, optionally, the collected lines.

    `load_lines` is called once, on the first log tool call. Without it the
    log tools are not offered and sample log lines are left out of findings.
    """

    def __init__(self, report: Dict[str, Any],
                 load_lines: Optional[Callable[[], List[Tuple[str, str]]]] = None,
                 redactor: Any = None,
                 search_timeout_sec: float = 5.0):
        self.report = redactor.redact_obj(report) if redactor else report
        self._load_lines = load_lines
        self._redactor = redactor
        self._search_timeout_sec = max(0.1, float(search_timeout_sec))
        self._lines: Optional[List[Tuple[str, str]]] = None

    @property
    def tools(self) -> List[Dict[str, Any]]:
        return _FINDING_TOOLS + (_LOG_TOOLS if self._load_lines else [])

    def call(self, name: str, args: Optional[Dict[str, Any]]) -> str:
        """Run one tool. Always returns text; errors are reported, not raised."""
        if name not in {t["name"] for t in self.tools}:
            return f"error: unknown tool {name!r}"
        if not isinstance(args, dict) and args is not None:
            return "error: tool arguments must be a JSON object"
        try:
            result = getattr(self, "_" + name)(**(args or {}))
        except (TypeError, ValueError, re.error) as exc:
            return f"error: {exc}"
        text = json.dumps(result, indent=1, default=str)
        if len(text) > MAX_RESULT_CHARS:
            text = (text[:MAX_RESULT_CHARS] + f"\n... truncated: the result was {len(text):,} "
                    "characters. Narrow the request (smaller limit, a source filter, less context).")
        return text

    # ── findings ─────────────────────────────────────────────────────────
    def _get_summary(self) -> Dict[str, Any]:
        meta = self.report.get("meta", {})
        power = self.report.get("power_model") or {}
        return {
            "generated_at": meta.get("generated_at"),
            "hours_analyzed": meta.get("hours_analyzed"),
            "log_files": len(meta.get("log_files") or []),
            "stats": self.report.get("stats"),
            "findings": len(self.report.get("findings", [])),
            "clock": power.get("clock"),
            "power": power.get("power"),
        }

    def _list_findings(self, severity: Optional[str] = "", role: Optional[str] = "") -> List[Dict[str, Any]]:
        sev_f = (severity or "").strip().upper()
        role_f = (role or "").strip()
        out = []
        for f in self.report.get("findings", []):
            if sev_f and f.get("severity") != sev_f:
                continue
            if role_f and _role(f) != role_f:
                continue
            tl = f.get("timeline") or {}
            out.append({"id": f["id"], "name": f.get("name"),
                        "severity": f.get("severity"), "hits": f.get("hit_count"),
                        "role": _role(f), "first_seen": tl.get("first_seen"),
                        "last_seen": tl.get("last_seen")})
        return out

    def _get_finding(self, id: str) -> Dict[str, Any]:
        for f in self.report.get("findings", []):
            if f["id"] == id:
                out = {k: v for k, v in f.items() if k != "event_sections"}
                out["role"] = _role(f)
                if self._load_lines:
                    out["sample_lines"] = [
                        {"source": os.path.basename(str(s.get("source", ""))),
                         "line": str(s.get("line", s.get("text", "")))[:MAX_LINE_CHARS]}
                        if isinstance(s, dict) else str(s)[:MAX_LINE_CHARS]
                        for s in (f.get("sample_lines") or [])[:10]]
                else:
                    for raw_key in ("sample_lines", "matched_lines", "context_sequences", "source_lines"):
                        out.pop(raw_key, None)
                return out
        raise ValueError(f"no finding with id {id!r}")

    # ── logs ─────────────────────────────────────────────────────────────
    def _all_lines(self) -> List[Tuple[str, str]]:
        if self._lines is None:
            raw = list(self._load_lines())
            self._lines = self._redactor.redact_lines(raw) if self._redactor else raw
        return self._lines

    def _list_sources(self) -> List[Dict[str, Any]]:
        counts = collections.Counter(os.path.basename(s) for s, _ in self._all_lines())
        return [{"source": s, "lines": n} for s, n in sorted(counts.items())]

    def _search_logs(self, pattern: str, source: Optional[str] = "", limit: Optional[int] = 50,
                     context: Optional[int] = 0) -> Dict[str, Any]:
        rx = safe_compile(pattern)
        src_filter = source or ""
        lim_val = 50 if limit is None else int(limit)
        ctx_val = 0 if context is None else int(context)
        lim = max(1, min(lim_val, MAX_RESULTS))
        ctx = max(0, min(ctx_val, 5))
        lines = self._all_lines()
        deadline = time.monotonic() + self._search_timeout_sec
        matches, total, timed_out = [], 0, False
        for i, (src, text) in enumerate(lines):
            if ((i & 15) == 0 or len(text) > 2048) and time.monotonic() > deadline:
                timed_out = True
                break
            if src_filter and src_filter not in os.path.basename(src):
                continue
            haystack = text[:16384] if len(text) > 16384 else text
            if not rx.search(haystack):
                continue
            total += 1
            if len(matches) < lim:
                lo, hi = max(0, i - ctx), min(len(lines), i + ctx + 1)
                matches.append({
                    "source": os.path.basename(src), "index": i,
                    "lines": [t[:MAX_LINE_CHARS] for s, t in lines[lo:hi] if s == src]})
        out: Dict[str, Any] = {"total_matches": total, "returned": len(matches), "matches": matches}
        if timed_out:
            out["timed_out"] = True
        return out
