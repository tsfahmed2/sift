"""Tests for the model connection: the shared tools, both wire formats
(against a local stand-in endpoint), the MCP server, and --product-dir.

Run: python3 -m pytest tests/test_llm.py -q
"""
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from zscaler_analyzer import llm
from zscaler_analyzer.assistant_tools import Workspace
from zscaler_analyzer.mcp_server import Server

REPO = os.path.join(os.path.dirname(__file__), "..")
REPORT = {
    "meta": {"hours_analyzed": 24, "log_files": ["/b/a.log"], "log_directory": "/b"},
    "stats": {"critical_count": 1},
    "findings": [
        {"id": "X-1", "name": "Storm", "severity": "CRITICAL", "hit_count": 9,
         "is_root_cause": True, "timeline": {"first_seen": "t0", "last_seen": "t1"},
         "sample_lines": [{"source": "/b/a.log", "line": "ERR boom"}],
         "event_sections": {"big": "x" * 100}},
        {"id": "X-2", "name": "Night noise", "severity": "HIGH", "hit_count": 3,
         "sleep_time": True, "timeline": {}},
    ],
}
LINES = [("/b/a.log", "INF start"), ("/b/a.log", "ERR boom 1"),
         ("/b/a.log", "INF mid"), ("/b/other.log", "ERR boom 2")]


def ws(logs=True):
    return Workspace(REPORT, (lambda: LINES) if logs else None)


# ── tools ────────────────────────────────────────────────────────────────────

def test_findings_only_workspace_offers_no_log_access():
    w = ws(logs=False)
    assert {t["name"] for t in w.tools} == {"get_summary", "list_findings", "get_finding"}
    assert "sample_lines" not in json.loads(w.call("get_finding", {"id": "X-1"}))
    assert w.call("search_logs", {"pattern": "boom"}).startswith("error: unknown tool")


def test_list_and_get_findings():
    w = ws()
    roles = {f["id"]: f["role"] for f in json.loads(w.call("list_findings", {}))}
    assert roles == {"X-1": "root", "X-2": "sleep-cycle"}
    assert [f["id"] for f in json.loads(w.call("list_findings", {"role": "sleep-cycle"}))] == ["X-2"]
    f = json.loads(w.call("get_finding", {"id": "X-1"}))
    assert f["sample_lines"] == [{"source": "a.log", "line": "ERR boom"}]
    assert "event_sections" not in f


def test_search_logs_filters_limits_and_gives_context():
    w = ws()
    r = json.loads(w.call("search_logs", {"pattern": "boom"}))
    assert r["total_matches"] == 2
    r = json.loads(w.call("search_logs", {"pattern": "boom", "source": "a.log", "context": 1}))
    assert r["matches"] == [{"source": "a.log", "index": 1,
                             "lines": ["INF start", "ERR boom 1", "INF mid"]}]
    assert json.loads(w.call("search_logs", {"pattern": "boom", "limit": 1}))["returned"] == 1


def test_bad_input_is_reported_not_raised():
    w = ws()
    assert w.call("search_logs", {"pattern": "("}).startswith("error:")
    assert w.call("get_finding", {"id": "nope"}).startswith("error:")
    assert w.call("get_finding", {"wrong": 1}).startswith("error:")


# ── both wire formats, against a local stand-in ──────────────────────────────

class FakeModel(BaseHTTPRequestHandler):
    """First asks for search_logs, then answers with what the tool returned."""
    seen = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        FakeModel.seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
        msgs = body["messages"]
        if self.path == "/v1/messages":
            if len(msgs) == 1:
                out = {"stop_reason": "tool_use", "content": [
                    {"type": "text", "text": "Looking."},
                    {"type": "tool_use", "id": "tu_1", "name": "search_logs",
                     "input": {"pattern": "boom"}}]}
            else:
                result = msgs[-1]["content"][0]
                assert result["type"] == "tool_result" and result["tool_use_id"] == "tu_1"
                n = json.loads(result["content"])["total_matches"]
                out = {"stop_reason": "end_turn",
                       "content": [{"type": "text", "text": f"Found {n} boom lines."}]}
        else:
            if msgs[-1]["role"] == "user":
                out = {"choices": [{"message": {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "call_1", "type": "function",
                     "function": {"name": "search_logs", "arguments": '{"pattern": "boom"}'}}]}}]}
            else:
                assert msgs[-1]["role"] == "tool" and msgs[-1]["tool_call_id"] == "call_1"
                n = json.loads(msgs[-1]["content"])["total_matches"]
                out = {"choices": [{"message": {"role": "assistant",
                                                "content": f"Found {n} boom lines."}}]}
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture()
def endpoint():
    FakeModel.seen = []
    srv = HTTPServer(("127.0.0.1", 0), FakeModel)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


@pytest.mark.parametrize("provider", ["anthropic", "openai"])
def test_model_calls_a_tool_and_answers(endpoint, provider):
    cfg = llm.LLMConfig(provider, "test-model", endpoint, api_key="k")
    assert llm.analyze(cfg, ws()) == "Found 2 boom lines."
    path, headers, body = FakeModel.seen[0]
    assert body["model"] == "test-model"
    names = [t.get("name") or t["function"]["name"] for t in body["tools"]]
    assert "search_logs" in names
    if provider == "anthropic":
        assert path == "/v1/messages" and headers["x-api-key"] == "k"
    else:
        assert path == "/chat/completions" and headers["authorization"] == "Bearer k"


def test_findings_only_run_sends_no_log_tools(endpoint):
    cfg = llm.LLMConfig("anthropic", "m", endpoint, api_key="k")
    try:
        llm.analyze(cfg, ws(logs=False))
    except Exception:
        pass                    # the stand-in asks for a tool that is not offered
    sent = json.dumps(FakeModel.seen[0][2])
    assert "search_logs" not in sent and "boom" not in sent


class BrokenModel(BaseHTTPRequestHandler):
    """Replies as configured: an HTTP error, non-JSON, or the wrong shape."""
    reply = (200, b"{}")

    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers["content-length"]))
        code, body = BrokenModel.reply
        self.send_response(code)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.mark.parametrize("reply, expect", [
    ((401, b'{"error": "bad key"}'), "returned 401"),
    ((200, b"<html>gateway</html>"), "did not return JSON"),
    ((200, b'{"unexpected": true}'), "unexpected reply shape"),
    ((200, b'{"choices": [{"message": {"role": "assistant", "content": ""}}]}'), "no answer"),
])
def test_model_failures_are_reported_clearly(reply, expect):
    BrokenModel.reply = reply
    srv = HTTPServer(("127.0.0.1", 0), BrokenModel)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cfg = llm.LLMConfig("openai", "m", f"http://127.0.0.1:{srv.server_port}", api_key="k")
        with pytest.raises(RuntimeError, match=expect):
            llm.analyze(cfg, ws())
    finally:
        srv.shutdown()


def test_api_key_echoed_by_the_endpoint_is_not_repeated():
    BrokenModel.reply = (401, b'{"error": "bad key Bearer secret-key-123"}')
    srv = HTTPServer(("127.0.0.1", 0), BrokenModel)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cfg = llm.LLMConfig("openai", "m", f"http://127.0.0.1:{srv.server_port}", api_key="secret-key-123")
        with pytest.raises(RuntimeError) as err:
            llm.analyze(cfg, ws())
        assert "returned 401" in str(err.value) and "secret-key-123" not in str(err.value)
    finally:
        srv.shutdown()


def test_unreachable_endpoint_is_reported_clearly():
    cfg = llm.LLMConfig("anthropic", "m", "http://127.0.0.1:9", api_key="k", timeout=5)
    with pytest.raises(RuntimeError, match="could not reach"):
        llm.analyze(cfg, ws())


def test_a_huge_tool_result_is_cut_with_a_note():
    big = [("/b/a.log", "ERR boom " + "x" * 480)] * 5000
    out = Workspace(REPORT, lambda: big).call("search_logs", {"pattern": "boom", "limit": 200, "context": 5})
    assert len(out) < 61_000 and "truncated" in out


def test_plain_http_is_refused_off_this_machine():
    with pytest.raises(ValueError):
        llm.LLMConfig("openai", "m", "http://models.example.com/v1")


# ── MCP server ───────────────────────────────────────────────────────────────

def test_mcp_server_over_stdio(tmp_path):
    report = tmp_path / "run.json"
    report.write_text(json.dumps(REPORT), encoding="utf-8")
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                    "clientInfo": {"name": "t", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "list_findings", "arguments": {"severity": "critical"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "get_finding", "arguments": {"id": "nope"}}},
    ]
    run = subprocess.run(
        [sys.executable, "-m", "zscaler_analyzer.mcp_server", "--report", str(report), "--no-logs"],
        input="".join(json.dumps(m) + "\n" for m in msgs),
        capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=REPO, timeout=60)
    replies = [json.loads(l) for l in run.stdout.splitlines()]
    assert [r["id"] for r in replies] == [1, 2, 3, 4]         # no reply to the notification
    assert replies[0]["result"]["protocolVersion"] == "2025-03-26"
    names = {t["name"] for t in replies[1]["result"]["tools"]}
    assert {"analyze_bundle", "load_report", "list_findings"} <= names
    assert "search_logs" not in names                          # --no-logs
    assert json.loads(replies[2]["result"]["content"][0]["text"])[0]["id"] == "X-1"
    assert replies[3]["result"]["isError"] is True


def test_mcp_server_needs_a_run_first():
    assert Server().call("list_findings", {}).startswith("error: no run loaded")


# ── another product ──────────────────────────────────────────────────────────

ACME_DETECTIONS = """
- id: ACME-001
  name: Portal Login Failure Burst
  severity: HIGH
  category: Authentication
  description: Five or more portal login failures within two minutes.
  fixes: [Check the portal certificate.]
  detect:
    burst:
      match:
        pattern: 'portal login failed'
      threshold: 5
      window: 120s
- id: ACME-002
  name: Gateway Unreachable
  severity: MEDIUM
  category: Connectivity
  description: The client could not reach the gateway.
  fixes: [Check DNS and routing.]
  detect:
    match:
      pattern: 'gateway \\S+ unreachable'
      threshold: 1
"""


def test_product_dir_runs_another_product_end_to_end(tmp_path):
    """The real command line, with a second product's settings, detections
    and logs. None of the default product's detections may load."""
    prod, logs = tmp_path / "acme", tmp_path / "logs"
    (prod / "detections").mkdir(parents=True)
    logs.mkdir()
    (prod / "product.yaml").write_text(
        'product_name: "Acme Gateway"\nlog_file_patterns: ["acme*.log"]\n', encoding="utf-8")
    (prod / "detections" / "acme.yaml").write_text(ACME_DETECTIONS, encoding="utf-8")
    (prod / "detections" / "cause_effects.yaml").write_text("- [ACME-002, ACME-001]\n", encoding="utf-8")
    lines = [f"2026-11-20 09:01:{i * 5:02d} ERR portal login failed" for i in range(7)]
    lines.append("2026-11-20 09:00:30 ERR gateway gw1.example.net unreachable")
    (logs / "acme_client.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    out = tmp_path / "run.json"
    run = subprocess.run(
        [sys.executable, "-m", "zscaler_analyzer", "--product-dir", str(prod),
         "--analyze-dir", str(logs), "--output", str(tmp_path / "run.html"),
         "--json-output", str(out)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=REPO, timeout=300)
    assert "against 2 detection definitions" in run.stdout, run.stdout[-2000:] + run.stderr
    report = json.loads(out.read_text(encoding="utf-8"))
    found = {f["id"]: f for f in report["findings"]}
    assert set(found) == {"ACME-001", "ACME-002"}
    assert found["ACME-001"]["hit_count"] == 7
    assert found["ACME-002"]["is_root_cause"] and found["ACME-001"]["is_secondary"]
    page = (tmp_path / "run.html").read_text(encoding="utf-8")
    assert "Acme Gateway" in page and "Zscaler" not in page and "(ZIA)" not in page


def test_product_dir_without_settings_file_is_an_error(tmp_path):
    run = subprocess.run(
        [sys.executable, "-m", "zscaler_analyzer", "--product-dir", str(tmp_path),
         "--validate-detections"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=REPO, timeout=60)
    assert run.returncode != 0 and "no product.yaml" in run.stderr


# ── a log format Sift cannot split into records ──────────────────────────────

def test_merged_log_file_is_reported_not_analysed_silently():
    from zscaler_analyzer.collectors import LogCollector, _merged_warning
    from zscaler_analyzer.timeline import _extract_timestamp

    # Palo Alto GlobalProtect (P1-T2) lines are now natively split into records
    gp_lines = ["(P1-T2)Info ( 10): 06/09/26 10:00:%02d:123 portal ok" % i for i in range(53)]
    gp_joined = LogCollector._join_wrapped_lines(gp_lines)
    assert len(gp_joined) == 53 and len(set(gp_joined)) == 53
    gp_ts = [_extract_timestamp(rec) for rec in gp_joined]
    assert len(gp_ts) == 53 and all(ts is not None for ts in gp_ts)
    assert gp_ts == sorted(gp_ts) and len(set(gp_ts)) == 53
    assert _merged_warning("/b/PanGPS.log", gp_lines, len(gp_joined)) is None

    # A genuinely unrecognized prefix carrying a time-of-day collapses via the production joiner
    odd = ["[REC#%03d @ 10:00:%02d] custom daemon event" % (i, i) for i in range(53)]
    odd_joined = LogCollector._join_wrapped_lines(odd)
    assert len(odd_joined) == 1
    warn = _merged_warning("/b/custom_daemon.log", odd, len(odd_joined))
    assert warn is not None
    assert "53 carry a time" in warn and f"joined into {len(odd_joined)} record(s)" in warn
    assert _merged_warning("/b/client.log", odd, 50) is None       # normal wrapping
    assert _merged_warning("/b/crash.ips", odd, len(odd_joined)) is None  # not a line log
    tiny_joined = LogCollector._join_wrapped_lines(odd[:5])
    assert _merged_warning("/b/tiny.log", odd[:5], len(tiny_joined)) is None  # too small to judge
    dump = ["2026-06-09 10:00:00 policy dump follows"] + ['  "key%d": "value",' % i for i in range(60)]
    dump_joined = LogCollector._join_wrapped_lines(dump)
    assert len(dump_joined) == 1
    assert _merged_warning("/b/tray.log", dump, len(dump_joined)) is None  # one record over many lines
