"""Unit and end-to-end tests for Sift's usability, privacy, authoring, and AI features."""
from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

from zscaler_analyzer.assistant_tools import Workspace
from zscaler_analyzer.authoring import format_rule_test_report, init_product, test_rule as run_test_rule
from zscaler_analyzer.baselines import apply_suppressions, load_suppressions
from zscaler_analyzer.collectors import LogCollector
from zscaler_analyzer.llm import PROMPT_PRESETS, resolve_question
from zscaler_analyzer.mcp_server import Server as McpServer
from zscaler_analyzer.product_config import resolve_named_product
from zscaler_analyzer.redaction import Redactor
from zscaler_analyzer.regex_guard import check_redos_risk, safe_compile
from zscaler_analyzer.reporters_dag import render_causal_dag_svg, render_ux_overlay_html
from zscaler_analyzer.reporters_markdown import build_markdown_report
from zscaler_analyzer.timeline import _extract_timestamp
from zscaler_analyzer.trends import _bundle_timestamp


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_redactor_deterministic_pseudonymization():
    r = Redactor()
    sample = (
        "User alice@corp.example from /Users/alice/logs connected 10.50.1.22 -> 8.8.8.8 "
        "MAC aa:bb:cc:dd:ee:ff Bearer tok_secret123 api_key=sk-99999 "
        "local 127.0.0.1 tunnel 100.64.0.1"
    )
    out1 = r.redact_text(sample)
    out2 = r.redact_text("Retry alice@corp.example on 10.50.1.22")

    assert "alice@corp.example" not in out1
    assert "/Users/alice/" not in out1
    assert "10.50.1.22" not in out1
    assert "8.8.8.8" not in out1
    assert "aa:bb:cc:dd:ee:ff" not in out1
    assert "tok_secret123" not in out1
    assert "sk-99999" not in out1
    # Structural IPs preserved
    assert "127.0.0.1" in out1 and "100.64.0.1" in out1
    # Deterministic across calls
    assert "user-1@redacted.local" in out1 and "user-1@redacted.local" in out2
    assert "10.x.x.1" in out1 and "10.x.x.1" in out2
    assert r.redact_path("/Users/alice/Downloads/bundle/ZSATunnel.log") == "<bundle>/ZSATunnel.log"


def test_redos_guard_rejects_bombs_and_allows_safe_regex():
    for bomb in ("(a+)+", "(.*a)+", r"(\w+\s*)*", "([a-z]+){2,}", ".*.*"):
        assert check_redos_risk(bomb) is not None
        with pytest.raises(ValueError):
            safe_compile(bomb)
    for safe in (r"(?:DNS|dns)", r"ZscalerTunnel(?:Service|Daemon)?.*crashed", r"ERR\s+\d+"):
        assert check_redos_risk(safe) is None
        assert safe_compile(safe) is not None


def test_workspace_redacts_and_rejects_redos_in_search_logs():
    report = {
        "meta": {"log_directory": "/Users/alice/secret_bundle"},
        "findings": [
            {
                "id": "X-1",
                "name": "Auth failed for alice@corp.example",
                "severity": "HIGH",
                "hit_count": 1,
                "sample_lines": [{"source": "/Users/alice/a.log", "line": "ERR user alice@corp.example from 10.1.2.3"}],
            }
        ],
    }
    lines = [("/Users/alice/a.log", "2026-06-09 10:00:00 ERR user alice@corp.example from 10.1.2.3")]
    ws = Workspace(report, lambda: lines, redactor=Redactor())

    res = json.loads(ws.call("search_logs", {"pattern": "ERR"}))
    assert res["total_matches"] == 1
    hit_line = res["matches"][0]["lines"][0]
    assert "alice@corp.example" not in hit_line
    assert "10.1.2.3" not in hit_line
    assert "user-1@redacted.local" in hit_line

    # ReDoS pattern rejected safely
    err = ws.call("search_logs", {"pattern": "(a+)+$"})
    assert err.startswith("error: Unsafe regex rejected")


def test_baselines_load_apply_and_warn_on_expired(tmp_path):
    bf = tmp_path / "baselines.yaml"
    bf.write_text(
        """
suppressions:
  - id: ZIA-010
    reason: "Tracked in NET-100"
    expires: "2099-12-31"
  - id: MAC-065
    reason: "Old exception"
    expires: "2020-01-01"
""",
        encoding="utf-8",
    )
    rules, warns = load_suppressions(str(bf), today=dt.date(2026, 12, 20))
    assert "ZIA-010" in rules
    assert "MAC-065" not in rules
    assert any("expired" in w.lower() and "MAC-065" in w for w in warns)

    fake = [
        types.SimpleNamespace(id="ZIA-010", name="Timeouts", severity="MEDIUM", hit_count=1),
        types.SimpleNamespace(id="MAC-065", name="Sleep Gap", severity="LOW", hit_count=5),
    ]
    kept, suppressed = apply_suppressions(fake, rules)
    assert [f.id for f in kept] == ["MAC-065"]
    assert len(suppressed) == 1 and suppressed[0]["id"] == "ZIA-010"


def test_additional_timestamp_formats_parse_and_join():
    assert _extract_timestamp("2026/06/09 14:22:10 INF ok") == dt.datetime(2026, 6, 9, 14, 22, 10)
    assert _extract_timestamp("<134>Jun  9 14:22:10 host app: err") is not None
    assert _extract_timestamp("(P123-T456)Info( 1): 06/09/26 14:22:10:123 connected") == dt.datetime(
        2026, 6, 9, 14, 22, 10
    )

    joined = LogCollector._join_wrapped_lines([
        "2026/06/09 14:22:10 INF first line",
        "continuation line",
        "<134>Jun  9 14:22:11 host syslog entry",
    ])
    assert len(joined) == 2
    assert "continuation line" in joined[0]


def test_unzipped_log_respects_include_debug_consistently(tmp_path):
    lf = tmp_path / "ZSATunnel.log"
    lf.write_text(
        "2026-06-09 10:00:00 INF tunnel started\n"
        "2026-06-09 10:00:01 DBG noisy debug trace\n"
        "2026-06-09 10:00:02 DEBUG verbose trace\n",
        encoding="utf-8",
    )
    _, lines_no_dbg, _ = LogCollector._process_single_file(str(lf), include_debug=False)
    _, lines_with_dbg, _ = LogCollector._process_single_file(str(lf), include_debug=True)
    assert len(lines_no_dbg) == 1
    assert len(lines_with_dbg) == 3


def test_trend_orders_by_log_timestamp_not_mtime(tmp_path):
    older_file = tmp_path / "older.zip"
    newer_file = tmp_path / "newer.zip"
    older_file.write_text("x", encoding="utf-8")
    newer_file.write_text("x", encoding="utf-8")
    # Deliberately give older_file a NEWER filesystem mtime
    os.utime(newer_file, (1700000000, 1700000000))
    os.utime(older_file, (1790000000, 1790000000))

    b_old = types.SimpleNamespace(
        source_path=str(older_file),
        findings=[types.SimpleNamespace(timeline=types.SimpleNamespace(last_seen=dt.datetime(2026, 5, 1, 12, 0)))],
    )
    b_new = types.SimpleNamespace(
        source_path=str(newer_file),
        findings=[types.SimpleNamespace(timeline=types.SimpleNamespace(last_seen=dt.datetime(2026, 6, 1, 12, 0)))],
    )
    assert _bundle_timestamp(b_old) < _bundle_timestamp(b_new)


def test_init_product_and_test_rule_end_to_end(tmp_path):
    created = init_product("Demo Edge", str(tmp_path))
    assert Path(created["product_yaml"]).is_file()
    assert Path(created["rules_yaml"]).is_file()
    assert Path(created["sample_log"]).is_file()

    # Validate scaffolded product via CLI subcommand `validate`
    proc = subprocess.run(
        [sys.executable, "-m", "zscaler_analyzer", "validate", "--product-dir", created["product_dir"]],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr

    # Step-by-step single-rule trace
    trace = run_test_rule(
        created["rules_yaml"],
        created["sample_log"],
        skip_substrings=["CONFIG_DUMP:"],
    )
    by_id = {r["id"]: r for r in trace["rules"]}
    assert by_id["DEMO-001"]["fired"] is True
    assert by_id["DEMO-002"]["fired"] is True
    assert by_id["DEMO-002"]["dropped_by_skip_substrings"] == 1
    assert by_id["DEMO-002"]["hit_count"] == 1
    text = format_rule_test_report(trace)
    assert "[FIRED] DEMO-001" in text


def test_markdown_and_causal_dag_overlay_rendering():
    f1 = types.SimpleNamespace(
        id="ROOT-1", name="Primary Root Cause", severity="HIGH", hit_count=3,
        is_root_cause=True, is_secondary=False, sleep_time=False, snapshot_only=False,
        caused_findings=["SYM-1"], description="Primary fault", fixes=["Fix root"],
        matched_lines=[("/tmp/app.log", "2026-06-09 10:00:00 ERR primary")],
    )
    f2 = types.SimpleNamespace(
        id="SYM-1", name="Downstream Symptom", severity="MEDIUM", hit_count=9,
        is_root_cause=False, is_secondary=True, sleep_time=False, snapshot_only=True,
        caused_findings=[], description="Symptom", fixes=["Wait for root"],
        matched_lines=[("/tmp/app.log", "2026-06-09 10:00:05 WAR symptom")],
    )
    sysinfo = types.SimpleNamespace(hostname="host-1", os_name="Linux")
    suppressed = [{"id": "IGN-1", "severity": "LOW", "hit_count": 2, "reason": "Known", "expires": "2099-01-01"}]

    md = build_markdown_report([f1, f2], [f1], sysinfo, suppressed=suppressed, redacted=True)
    assert "# Sift Diagnostic Summary" in md
    assert "`ROOT-1`" in md and "`SYM-1`" in md
    assert "PII redacted" in md
    assert "Suppressed Findings (1)" in md

    svg = render_causal_dag_svg([f1, f2])
    assert "<svg" in svg and "ROOT-1" in svg and "SYM-1" in svg and "ROOT-1 causes SYM-1" in svg

    overlay = render_ux_overlay_html([f1, f2], md, suppressed=suppressed, redacted=True)
    assert "sift-copy-md-btn" in overlay
    assert "PII Redacted" in overlay
    assert "Suppressed Baseline Findings (1)" in overlay


def test_llm_presets_and_mcp_prompts_protocol():
    q = resolve_question(preset="tac")
    assert "TAC escalation brief" in q
    with pytest.raises(ValueError):
        resolve_question(preset="nonexistent")

    srv = McpServer(allow_logs=False, redact=True)
    init = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert "prompts" in init["result"]["capabilities"]

    plist = srv.handle({"jsonrpc": "2.0", "id": 2, "method": "prompts/list", "params": {}})
    names = {p["name"] for p in plist["result"]["prompts"]}
    assert set(PROMPT_PRESETS.keys()) <= names

    pget = srv.handle({"jsonrpc": "2.0", "id": 3, "method": "prompts/get", "params": {"name": "executive"}})
    assert "executive incident summary" in pget["result"]["messages"][0]["content"]["text"].lower()


def test_named_product_discovery():
    found = resolve_named_product("iot_gateway")
    assert found is not None
    assert Path(found).name == "iot_gateway_product"


def test_cli_positional_redact_ignore_markdown_end_to_end(tmp_path):
    ignore_file = tmp_path / "ignore.yaml"
    ignore_file.write_text(
        "suppressions:\n  - id: MAC-065\n    reason: 'Accepted test suppression'\n",
        encoding="utf-8",
    )
    html_out = tmp_path / "rep.html"
    md_out = tmp_path / "rep.md"
    json_out = tmp_path / "rep.json"

    proc = subprocess.run(
        [
            sys.executable, "-m", "zscaler_analyzer",
            str(REPO_ROOT / "examples" / "sase_darkwake_bundle"),
            "--redact",
            "--ignore", str(ignore_file),
            "--markdown", str(md_out),
            "--json-output", str(json_out),
            "--output", str(html_out),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert proc.returncode in (0, 1), proc.stdout + proc.stderr
    assert html_out.is_file() and md_out.is_file() and json_out.is_file()

    jdata = json.loads(json_out.read_text(encoding="utf-8"))
    assert jdata.get("redacted") is True
    assert any(s["id"] == "MAC-065" for s in jdata.get("suppressed_findings", []))
    assert "MAC-065" not in {f["id"] for f in jdata.get("findings", [])}

    html_txt = html_out.read_text(encoding="utf-8")
    assert "sift-causal-dag-svg" in html_txt
    assert "sift-copy-md-btn" in html_txt
    assert "PII Redacted" in html_txt

    md_txt = md_out.read_text(encoding="utf-8")
    assert "ZIA-010" in md_txt and "Suppressed Findings (1)" in md_txt


def test_joss_paper_integrity_and_sensor_grid_experiment():
    import re
    import yaml

    paper_md = (REPO_ROOT / "paper" / "paper.md").read_text(encoding="utf-8")
    paper_bib = (REPO_ROOT / "paper" / "paper.bib").read_text(encoding="utf-8")

    # YAML frontmatter parses cleanly
    fm_match = re.match(r"^---\n(.*?)\n---\n", paper_md, re.DOTALL)
    assert fm_match is not None
    fm = yaml.safe_load(fm_match.group(1))
    assert fm.get("title") and fm.get("bibliography") == "paper.bib"

    # Referenced figure exists
    assert (REPO_ROOT / "paper" / "figure_pipeline.png").is_file()

    # Every citation key in paper.md exists in paper.bib
    cited = set(re.findall(r"@([a-zA-Z0-9_:-]+)", paper_md))
    bib_keys = set(re.findall(r"@\w+\{([^,\s]+),", paper_bib))
    assert cited, "Expected citations in paper.md"
    missing = cited - bib_keys
    assert not missing, f"Citations missing from paper.bib: {missing}"

    # Verify the 18-run synthetic field-sensor experiment script
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "experiments" / "run_sensor_grid.py"), "--verify"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "18/18 matched" in proc.stdout

