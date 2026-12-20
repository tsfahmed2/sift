"""
mcp_server.py — expose Sift to a model client over the Model Context
Protocol (stdio), so Claude or another MCP client can run an analysis and
read the findings and logs itself.

    python3 -m zscaler_analyzer.mcp_server [--report run.json] [--no-logs]

Tools: analyze_bundle, load_report, plus everything in assistant_tools.py.
Standard library only. All tools are read-only except analyze_bundle,
which runs Sift on a folder or .zip bundle and writes its report to a temp directory.
"""
from __future__ import annotations

import argparse
import atexit
import json
import os
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional

from .assistant_tools import Workspace
from .constants import VERSION
from .llm import PROMPT_PRESETS
from .redaction import Redactor

_SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18")
_DEFAULT_PROTOCOL_VERSION = "2025-03-26"

_SERVER_TOOLS = [
    {"name": "analyze_bundle",
     "description": "Run Sift on a folder or .zip archive of logs and load the result. "
                    "Can take several minutes on a large bundle.",
     "input_schema": {"type": "object", "properties": {
         "path": {"type": "string", "description": "Folder or .zip bundle of logs on this machine"},
         "hours": {"type": "number", "description": "Window ending at the newest log line (default 24)"}},
         "required": ["path"]}},
    {"name": "load_report",
     "description": "Load a JSON report written earlier by Sift (--json-output).",
     "input_schema": {"type": "object", "properties": {"path": {"type": "string"}},
                      "required": ["path"]}},
]


def _is_bundle_archive(path: str) -> bool:
    low = path.lower()
    return (
        low.endswith(".zip")
        or low.endswith(".tar.gz")
        or low.endswith(".tgz")
        or low.endswith(".tar")
    )


def _is_within_root(target_path: str, allowed_root: str) -> bool:
    """Case-normalized, symlink-resolved path containment check across POSIX and Windows."""
    try:
        resolved_target = os.path.normcase(os.path.realpath(os.path.expanduser(target_path)))
        resolved_root = os.path.normcase(os.path.realpath(os.path.expanduser(allowed_root)))
        return os.path.commonpath([resolved_target, resolved_root]) == resolved_root
    except ValueError:
        # Different Windows drive letters raise ValueError in os.path.commonpath
        return False


class Server:
    def __init__(
        self,
        allow_logs: bool = True,
        allowed_root: Optional[str] = None,
        product_dir: Optional[str] = None,
        timeout_seconds: int = 600,
        redact: bool = False,
    ):
        self.allow_logs = allow_logs
        self.allowed_root = (
            os.path.realpath(os.path.expanduser(allowed_root))
            if allowed_root else None
        )
        self.product_dir = (
            os.path.abspath(os.path.expanduser(product_dir))
            if product_dir else None
        )
        if self.product_dir:
            try:
                from . import reload_product_context
                reload_product_context(product_dir=self.product_dir)
            except Exception:
                pass
        self.timeout_seconds = max(1, int(timeout_seconds))
        self.redact = bool(redact)
        self.ws: Optional[Workspace] = None
        self._tmpdirs: List[str] = []

    def cleanup(self) -> None:
        """Remove temporary output directories created during this session."""
        for d in self._tmpdirs:
            shutil.rmtree(d, ignore_errors=True)
        self._tmpdirs.clear()

    def _check_allowed(self, target_path: str) -> Optional[str]:
        if not self.allowed_root:
            return None
        if not target_path or str(target_path).startswith("<bundle>/"):
            return f"error: path outside allowed root ({self.allowed_root}): {target_path}"
        if _is_within_root(target_path, self.allowed_root):
            return None
        return f"error: path outside allowed root ({self.allowed_root}): {target_path}"

    def _open(self, json_path: str, *, real_log_dir: Optional[str] = None) -> str:
        try:
            with open(json_path, encoding="utf-8") as fh:
                report = json.load(fh)
        except (OSError, ValueError) as exc:
            return f"error: could not read JSON report: {exc}"
        if not isinstance(report, dict):
            return "error: JSON report root must be an object"
        meta = report.get("meta") if isinstance(report.get("meta"), dict) else {}
        log_dir = real_log_dir or meta.get("log_directory") or ""

        # If log access is enabled and --allowed-root is active, verify the
        # underlying log_directory inside the JSON also lives inside allowed_root!
        can_load_logs = self.allow_logs and bool(log_dir) and not str(log_dir).startswith("<bundle>/")
        if can_load_logs and self.allowed_root:
            err = self._check_allowed(str(log_dir))
            if err:
                return f"error: report log_directory outside allowed root ({self.allowed_root})"

        def load_lines():
            from .collectors import LogCollector
            c = LogCollector(log_dir=str(log_dir),
                             hours=float(meta.get("hours_analyzed") or 24),
                             skip_mtime_filter=True)
            if not c.find_log_dir():
                raise ValueError(f"log folder not found: {log_dir}")
            try:
                c.collect_file_logs()
                c.filter_lines_by_timestamp()
                raw_lines = c.all_lines()
                # Filter out any symlinked files inside an allowed directory whose realpath escapes allowed_root
                # (when LogCollector extracted a bundle archive into _dart_tmpdir, symlinks were already skipped)
                if self.allowed_root and not c._dart_tmpdir:
                    raw_lines = [
                        (src, ln) for src, ln in raw_lines
                        if _is_within_root(src, self.allowed_root)
                    ]
                return raw_lines
            finally:
                c.cleanup()

        redactor = Redactor() if self.redact else None
        self.ws = Workspace(
            report,
            load_lines if can_load_logs else None,
            redactor=redactor,
        )
        disp_dir = (
            redactor.redact_path(str(log_dir or meta.get("log_directory", "")))
            if redactor else (log_dir or meta.get("log_directory"))
        )
        return f"Loaded {len(report.get('findings', []))} findings from {disp_dir}."

    def tools(self):
        ws = self.ws or Workspace({}, list if self.allow_logs else None)
        return _SERVER_TOOLS + ws.tools

    def call(self, name: str, args: Dict[str, Any]) -> str:
        if not isinstance(args, dict):
            return "error: tool arguments must be a JSON object"
        if name == "load_report":
            raw_target = args.get("path")
            target = str(raw_target).strip() if isinstance(raw_target, str) else ""
            if not target:
                return "error: missing required argument 'path'"
            err = self._check_allowed(target)
            if err:
                return err
            return self._open(os.path.expanduser(target))
        if name == "analyze_bundle":
            raw_target = args.get("path")
            target = str(raw_target).strip() if isinstance(raw_target, str) else ""
            if not target:
                return "error: missing required argument 'path'"
            err = self._check_allowed(target)
            if err:
                return err
            path = os.path.abspath(os.path.expanduser(target))
            if not (os.path.isdir(path) or (os.path.isfile(path) and _is_bundle_archive(path))):
                return f"error: not a folder or archive bundle (.zip/.tar.gz/.tgz/.tar): {Redactor().redact_path(path) if self.redact else path}"
            out = tempfile.mkdtemp(prefix="sift_mcp_")
            self._tmpdirs.append(out)
            # Run subprocess without --redact so report.json retains consistent raw
            # data on the ephemeral temp folder; Workspace's single Redactor instance
            # then pseudonymizes both findings and live search_logs consistently!
            cmd = [sys.executable, "-m", "zscaler_analyzer", "--analyze-dir", path,
                   "--output", os.path.join(out, "report.html"),
                   "--json-output", os.path.join(out, "report.json")]
            if self.product_dir:
                cmd += ["--product-dir", self.product_dir]
            if args.get("hours"):
                cmd += ["--hours", str(args["hours"])]
            try:
                run = subprocess.run(
                    cmd, capture_output=True, text=True,
                    encoding="utf-8", errors="replace",
                    timeout=self.timeout_seconds,
                )
            except subprocess.TimeoutExpired:
                return f"error: Sift analysis timed out after {self.timeout_seconds}s."
            if not os.path.exists(os.path.join(out, "report.json")):
                tail = (run.stdout or "")[-1500:] + (run.stderr or "")[-500:]
                if self.redact:
                    tail = Redactor().redact_text(tail)
                return f"error: Sift did not produce a report.\n{tail}"
            msg = self._open(os.path.join(out, "report.json"), real_log_dir=path)
            if not self.redact:
                msg += f" HTML report: {os.path.join(out, 'report.html')}"
            return msg
        if self.ws is None:
            return "error: no run loaded. Call analyze_bundle or load_report first."
        return self.ws.call(name, args)

    def handle(self, msg: Any) -> Optional[Any]:
        if isinstance(msg, list):
            if not msg:
                return {"jsonrpc": "2.0", "id": None,
                        "error": {"code": -32600, "message": "invalid request"}}
            replies = [r for item in msg if (r := self.handle(item)) is not None]
            return replies or None
        if not isinstance(msg, dict):
            return {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32600, "message": "invalid request"}}
        method = msg.get("method")
        has_id = "id" in msg and msg.get("id") is not None
        mid = msg.get("id")
        if not isinstance(method, str) or not method:
            return {"jsonrpc": "2.0", "id": mid if has_id else None,
                    "error": {"code": -32600, "message": "invalid request"}}
        if not has_id:                                # a notification
            return None
        raw_params = msg.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32602, "message": "params must be an object"}}
        params: Dict[str, Any] = raw_params or {}
        if method == "initialize":
            req_ver = params.get("protocolVersion")
            neg_ver = (
                req_ver if isinstance(req_ver, str) and req_ver in _SUPPORTED_PROTOCOL_VERSIONS
                else _DEFAULT_PROTOCOL_VERSION
            )
            result = {"protocolVersion": neg_ver,
                      "capabilities": {"tools": {}, "prompts": {}},
                      "serverInfo": {"name": "sift", "version": VERSION}}
        elif method == "ping":
            result = {}
        elif method == "prompts/list":
            result = {
                "prompts": [
                    {
                        "name": k,
                        "description": v["description"],
                        "arguments": [],
                    }
                    for k, v in PROMPT_PRESETS.items()
                ]
            }
        elif method == "prompts/get":
            pname = params.get("name", "")
            if pname not in PROMPT_PRESETS:
                return {"jsonrpc": "2.0", "id": mid,
                        "error": {"code": -32602, "message": f"unknown prompt: {pname}"}}
            preset = PROMPT_PRESETS[pname]
            result = {
                "description": preset["description"],
                "messages": [
                    {"role": "user", "content": {"type": "text", "text": preset["prompt"]}}
                ],
            }
        elif method == "tools/list":
            result = {"tools": [{"name": t["name"], "description": t["description"],
                                 "inputSchema": t["input_schema"]} for t in self.tools()]}
        elif method == "tools/call":
            raw_args = params.get("arguments")
            call_args = {} if raw_args is None else raw_args
            try:
                text = self.call(str(params.get("name", "")), call_args)
            except Exception as exc:                  # report to the client, keep serving
                text = f"error: {exc}"
            result = {"content": [{"type": "text", "text": text}],
                      "isError": text.startswith("error:")}
        else:
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32601, "message": f"method not found: {method}"}}
        return {"jsonrpc": "2.0", "id": mid, "result": result}


def main() -> int:
    ap = argparse.ArgumentParser(description="Sift MCP server (stdio)")
    ap.add_argument("--report", help="JSON report to load at start")
    ap.add_argument("--no-logs", action="store_true",
                    help="Offer findings only; never return log lines")
    ap.add_argument("--allowed-root",
                    help="Restrict analyze_bundle and load_report to paths inside DIR")
    ap.add_argument("--product-dir",
                    help="Optional product folder (product.yaml + detections/) for analyze_bundle")
    ap.add_argument("--product",
                    help="Optional named product pack for analyze_bundle")
    ap.add_argument("--timeout", type=int, default=600,
                    help="Timeout in seconds for analyze_bundle subprocesses (default 600)")
    ap.add_argument("--redact", action="store_true",
                    help="Pseudonymize PII (usernames, emails, IPs, tokens, paths) in all outputs")
    args = ap.parse_args()
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass
    try:
        sys.stdout.reconfigure(newline="\n")
    except (AttributeError, OSError):
        pass

    out = sys.stdout
    sys.stdout = sys.stderr           # the protocol owns stdout; Sift's own prints go to stderr
    try:
        product_dir = args.product_dir
        if not product_dir and args.product:
            from .product_config import resolve_named_product
            product_dir = resolve_named_product(args.product)
            if not product_dir:
                print(f"ERROR: named product pack {args.product!r} not found", file=sys.stderr)
                return 2

        server = Server(
            allow_logs=not args.no_logs,
            allowed_root=args.allowed_root,
            product_dir=product_dir,
            timeout_seconds=args.timeout,
            redact=args.redact,
        )
        atexit.register(server.cleanup)
        if args.report:
            err = server._check_allowed(args.report)
            if err:
                print(err, file=sys.stderr)
                return 2
            open_res = server._open(os.path.expanduser(args.report))
            if open_res.startswith("error:"):
                print(open_res, file=sys.stderr)
                return 2
        while True:
            raw = sys.stdin.readline()
            if not raw:
                break
            raw = raw.strip()
            if not raw:
                continue
            try:
                reply = server.handle(json.loads(raw))
            except json.JSONDecodeError:
                reply = {"jsonrpc": "2.0", "id": None,
                         "error": {"code": -32700, "message": "parse error"}}
            if reply is not None:
                out.write(json.dumps(reply) + "\n")
                out.flush()
        return 0
    finally:
        sys.stdout = out


if __name__ == "__main__":
    sys.exit(main())
