"""Regression tests for the P0-P3 repository audit improvements."""
from __future__ import annotations

import datetime as dt
import gzip
import json
import os
import urllib.error
import urllib.request
import zipfile
import zlib
from pathlib import Path

import pytest

from zscaler_analyzer.analysis import IssueDetector, RootCauseCorrelator
from zscaler_analyzer.baselines import load_suppressions
from zscaler_analyzer.cef import finding_to_cef, write_cef_log
from zscaler_analyzer.client_os_parsers import parse_reg, parse_wer
from zscaler_analyzer.collectors import LogCollector, SystemInfo
from zscaler_analyzer.compare import BundleResult, build_fleet_report, write_fleet_report
from zscaler_analyzer.detection_dsl.engine import evaluate_detection, lines_to_events
from zscaler_analyzer.detection_dsl.expression import evaluate as eval_expr, parse_where as parse_expression
from zscaler_analyzer.detection_preview import CorpusBundle, PreviewBundleDiff
from zscaler_analyzer.diagnostic import enable as enable_diag, get_tracer
from zscaler_analyzer.findings import Finding
from zscaler_analyzer.fix_verify import build_fix_verify_report, render_fix_verify_html
from zscaler_analyzer.llm import LLMConfig, _SameOriginRedirectHandler, _join_endpoint_url
from zscaler_analyzer.loaders import reload_product_context
from zscaler_analyzer.mcp_server import Server as McpServer
from zscaler_analyzer.network_state_summary import render_html as render_net_state_html
from zscaler_analyzer import power_model as pm
from zscaler_analyzer.redaction import Redactor
from zscaler_analyzer.regex_guard import check_redos_risk
from zscaler_analyzer.reporters_bypass_intel import _host_link
from zscaler_analyzer.reporters_dag import render_causal_dag_svg
from zscaler_analyzer.reporters_svg import _build_interactive_timeline
from zscaler_analyzer.reporters_trace import _safe_js_json
from zscaler_analyzer.timeline import _extract_timestamp
from zscaler_analyzer.timeline_events import _extract_ts as _extract_event_ts
from zscaler_analyzer.timeline_report import _extract_ts as _extract_report_ts, _render_references_html
from zscaler_analyzer.trace_decoders import decode_gzip, decode_zlib
from zscaler_analyzer.trace_parsers import parse_psblock_text
from zscaler_analyzer.triage import score_findings
from zscaler_analyzer.utils import _extract_literal_hint, _extract_pattern_anchors


def _make_finding(
    fid: str,
    matched_lines: list[tuple[str, str]],
    *,
    severity: str = "HIGH",
    category: str = "Network",
    source_lines: dict[str, list[str]] | None = None,
) -> Finding:
    idef = {
        "id": fid,
        "name": f"Test {fid}",
        "severity": severity,
        "category": category,
        "description": f"Description for {fid}",
        "fixes": [f"Fix {fid}"],
        "evidence": {
            "related_log_patterns": [
                {
                    "source": r".*\.log",
                    "pattern": r".*",
                    "window_seconds": 60,
                    "max_lines": 5,
                    "caption": "Context",
                }
            ]
        },
    }
    return Finding(idef, matched_lines, source_lines=source_lines)


def test_redactor_scrubs_real_finding_internals_ipv6_and_auth():
    src = "C:/Users/Alice Smith/Downloads/bundle/ZSATunnel.log"
    raw_line = (
        "2026-06-09 10:00:00 ERR user alice@corp.example from 2606:4700::6810:84e5 "
        'Authorization: Basic dXNlcjpzZWNyZXQ= Cookie: sid=xyz987; '
        '"api_key": "sk-live-secret999" path C:/Users/Alice Smith/AppData/app.log '
        "host=LAPTOP-ALICE01"
    )
    f = _make_finding(
        "TEST-RED-1",
        [(src, raw_line)],
        source_lines={src: [raw_line]},
    )
    sysinfo = SystemInfo(offline=True)
    sysinfo.hostname = "LAPTOP-ALICE01"

    red = Redactor()
    red.redact_run(sysinfo=sysinfo, findings=[f])

    dumped = json.dumps({
        "matched": f.matched_lines,
        "sections": f._event_sections,
        "sequences": f._context_sequences,
        "source_lines": f._source_lines,
        "hostname": sysinfo.hostname,
    }, default=str)

    assert "alice@corp.example" not in dumped
    assert "2606:4700::6810:84e5" not in dumped
    assert "2001:db8::1" in dumped
    assert "dXNlcjpzZWNyZXQ=" not in dumped
    assert "xyz987" not in dumped
    assert "sk-live-secret999" not in dumped
    assert "Alice Smith" not in dumped
    assert "LAPTOP-ALICE01" not in dumped
    # Loopback IPv6 must remain unredacted
    assert red.redact_text("listening on ::1 port 53") == "listening on ::1 port 53"


def test_xss_escaping_across_report_surfaces():
    # 1. network_state_summary escapes untrusted values containing '<'
    kv_html = render_net_state_html({
        "snapshots": [{
            "kind": "Get-NetAdapter",
            "src": "adapters.txt",
            "records": [{"Name": "Wi-Fi", "Status": "Up", "LinkSpeed": "<img src=x onerror=alert(1)>"}],
            "key_counts": {},
        }],
        "wfp_blocks": [],
        "wlan_events": [],
        "profile_events": [],
        "csc_network_events": [],
        "zsa_network_events": [],
        "timeline": [],
    })
    assert "<img src=x" not in kv_html
    assert "&lt;img src=x" in kv_html

    # 2. bypass_intel escapes hostile hostnames in onclick / data-host
    bad_host = "evil.example');alert(1)//"
    bp_html = _host_link(bad_host)
    assert "alert(1)//')" not in bp_html
    assert "data-host=" in bp_html

    # 3. trace and SVG inline <script> JSON escapes </script> and <!--
    safe_json = _safe_js_json({"msg": "</script><script>alert(1)</script><!--"})
    assert "</script>" not in safe_json
    assert "<!--" not in safe_json

    f = _make_finding(
        "XSS</script><img onerror=alert(1)>",
        [("a.log", "2026-06-09 10:00:00 ERR boom </script>")],
    )
    tl_html = _build_interactive_timeline([f])
    assert "</script><img" not in tl_html

    # 4. References block javascript: URIs while allowing https://
    f_refs = _make_finding("REF-1", [("a.log", "2026-06-09 10:00:00 ERR x")])
    f_refs.issue_def = dict(
        f_refs.issue_def,
        references=[
            {"title": "Bad", "url": "javascript:alert(1)"},
            {"title": "Good", "url": "https://example.com/doc"},
        ],
    )
    refs_html = _render_references_html(f_refs)
    assert "javascript:" not in refs_html
    assert "https://example.com/doc" in refs_html


def test_redos_ast_guard_and_llm_url_redirect_hardening():
    assert check_redos_risk("(((a+)))+") is not None
    assert check_redos_risk("(foo|foobar)+") is not None
    assert check_redos_risk(".*a.*b.*c.*d.*e") is not None
    assert check_redos_risk(r"\b(?:ERR|WARN)\s+connection\s+reset\b") is None

    # Disallow file:// localhost bypass and preserve Azure-style query params
    with pytest.raises(ValueError):
        LLMConfig(provider="openai", model="gpt-4o", base_url="file://localhost/etc/passwd")
    joined = _join_endpoint_url(
        "https://aoai.openai.azure.com/openai/deployments/gpt4?api-version=2024-10-21",
        "/chat/completions",
    )
    assert "api-version=2024-10-21" in joined
    assert "/chat/completions" in joined

    # Cross-origin and HTTPS->HTTP downgrade redirects are blocked
    handler = _SameOriginRedirectHandler()
    req = urllib.request.Request("https://api.openai.com/v1/responses")
    with pytest.raises(urllib.error.URLError):
        handler.redirect_request(req, None, 302, "Found", {}, "https://attacker.example/steal")
    with pytest.raises(urllib.error.URLError):
        handler.redirect_request(req, None, 302, "Found", {}, "http://api.openai.com/v1/responses")


def test_mcp_allowed_root_meta_validation_redact_search_and_batches(tmp_path):
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    (outside / "secret.log").write_text("2026-06-09 10:00:00 ERR secret_token_123\n", encoding="utf-8")

    # Crafted report inside allowed_root pointing meta.log_directory outside allowed_root
    poisoned_report = allowed / "report.json"
    poisoned_report.write_text(
        json.dumps({"meta": {"log_directory": str(outside)}, "findings": []}),
        encoding="utf-8",
    )
    srv = McpServer(allowed_root=str(allowed), redact=True)
    resp = srv.call("load_report", {"path": str(poisoned_report)})
    assert "outside allowed root" in resp

    # Valid bundle inside allowed_root with --redact + search_logs
    bundle = allowed / "bundle"
    bundle.mkdir()
    (bundle / "ZSATunnel_1.log").write_text(
        "2026-06-09 10:00:00 ERR user alice@corp.example SERVER_DOWN_ERROR\n",
        encoding="utf-8",
    )
    an_msg = srv.call("analyze_bundle", {"path": str(bundle)})
    assert an_msg.startswith("Loaded ")
    listed = json.loads(srv.call("list_findings", {}))
    assert len(listed) >= 1
    search_res = json.loads(srv.call("search_logs", {"pattern": "SERVER_DOWN_ERROR"}))
    assert search_res["total_matches"] == 1
    assert "alice@corp.example" not in json.dumps(search_res)

    # JSON-RPC batch list handling & protocol edge cases
    batch_reply = srv.handle([
        {"jsonrpc": "2.0", "id": 10, "method": "ping"},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
    ])
    assert isinstance(batch_reply, list) and len(batch_reply) == 1 and batch_reply[0]["id"] == 10
    assert srv.handle([])["error"]["code"] == -32600
    assert srv.handle({})["error"]["code"] == -32600
    assert srv.handle({"jsonrpc": "2.0", "id": 11, "method": "tools/list", "params": ["bad"]})["error"]["code"] == -32602
    init_fallback = srv.handle({"jsonrpc": "2.0", "id": 12, "method": "initialize",
                                "params": {"protocolVersion": "1999-01-01"}})
    assert init_fallback["result"]["protocolVersion"] == "2025-03-26"
    assert "missing required argument 'path'" in McpServer().call("analyze_bundle", {})
    srv.cleanup()


def test_ast_anchor_extraction_and_dsl_recovery_and_aggregates():
    # Word boundaries must never fuse 'b' onto the literal
    assert _extract_literal_hint(r"\bNXDOMAIN\b") == "nxdomain"
    # Negative lookaheads must never become required positive anchors
    assert _extract_pattern_anchors(r"^(?!.*healthy_probe)probe_failed") == {"probe_failed"}
    # Alternations extract one anchor per branch, or None if a branch has no >=4-char literal
    assert _extract_pattern_anchors(r"(?:alpha_error|beta_failure)") == {"alpha_error", "beta_failure"}
    assert _extract_pattern_anchors(r"(?:alpha_error|\d+)") is None

    # None-propagating arithmetic in DSL expressions
    ast_node = parse_expression("latency + 10 > 50")
    assert eval_expr(ast_node, {"latency": None}) is False
    assert eval_expr(ast_node, {"latency": 45}) is True

    # Grouped numeric sum/avg aggregate with where filter
    det = {
        "id": "AGG-1",
        "name": "Aggregate Test",
        "severity": "MEDIUM",
        "category": "Network",
        "description": "test",
        "fixes": ["fix"],
        "detect": {
            "match": {
                "pattern": r"host=(\S+) ms=(\d+)",
                "extract": {"host": 1, "ms": 2},
            }
        },
        "enrich": {
            "aggregate": {
                "avg_ms": {
                    "match": {
                        "pattern": r"host=(\S+) ms=(\d+)",
                        "extract": {"host": 1, "ms": 2},
                    },
                    "where": "ms >= 100",
                    "group_by": ["host"],
                    "field": "ms",
                    "as": "avg",
                }
            }
        },
    }
    evs = lines_to_events([
        ("a.log", "2026-06-09 10:00:01 host=gw1 ms=100"),
        ("a.log", "2026-06-09 10:00:02 host=gw1 ms=300"),
        ("a.log", "2026-06-09 10:00:03 host=gw1 ms=20"),
    ])
    res = evaluate_detection(det, evs)
    assert res.fired is True
    assert res.enrich_data["aggregate"]["avg_ms"]["gw1"] == 200.0

    # End-to-end IssueDetector recovery forwarding when recovery line lacks failure anchor
    lines = [
        ("ZSATunnel.log", "2026-06-09 10:00:00 ERR SERVER_DOWN_ERROR on edge"),
        ("ZSATunnel.log", "2026-06-09 10:02:00 INF ZIA state changed From:CONNECTING To:CONNECTED"),
    ]
    findings = IssueDetector(lines).detect()
    zia003 = next(f for f in findings if f.id == "ZIA-003")
    assert zia003._recovery_state == "recovered"


def test_correlator_dag_edges_sleep_isolation_and_utc_clock_alignment():
    # ZIA-010 -> ZIA-009 is a shipped cause_effects pair
    c_awake = _make_finding("ZIA-010", [("ZSATunnel.log", "2026-06-09 14:00:00 INF profile")])
    e_awake = _make_finding("ZIA-009", [("ZSATunnel.log", "2026-06-09 14:05:00 ERR timeout")])
    corr = RootCauseCorrelator([c_awake, e_awake])
    roots, sec = corr.correlate()
    assert [r.id for r in roots] == ["ZIA-010"]
    assert "ZIA-009" in sec
    assert c_awake.is_root_cause is True and c_awake.caused_findings == ["ZIA-009"]
    assert e_awake.is_secondary is True
    svg = render_causal_dag_svg([c_awake, e_awake], cause_effect_edges=corr.active_edges)
    assert "ZIA-010 causes ZIA-009" in svg

    # A sleep_time=True cause must NOT suppress an awake symptom into secondary
    c_sleep = _make_finding("MAC-057", [("ZSATunnel.log", "2026-06-09 03:00:00 ERR darkwake")])
    c_sleep.sleep_time = True
    e_day = _make_finding("ZIA-003", [("ZSATunnel.log", "2026-06-09 16:00:00 ERR SERVER_DOWN_ERROR")])
    e_day.sleep_time = False
    corr2 = RootCauseCorrelator([c_sleep, e_day])
    _, sec2 = corr2.correlate()
    assert "ZIA-003" not in sec2

    # Calibrated UTC client log (14:05 UTC) after local OS log (07:00 PDT = 14:00 UTC)
    # NET-005 (OS DHCP conflict at 07:00 local) -> DISC-001 (client tunnel disconnect at 14:05 UTC)
    os_cause = _make_finding("NET-005", [("syslog", "2026-06-09 07:00:00 ERR duplicate IPv4 address")])
    client_eff = _make_finding("DISC-001", [("ZSATunnel_2026-06-09.log", "2026-06-09 14:05:00.000000(-0700) tunnel disconnect")])
    corr_utc = RootCauseCorrelator(
        [os_cause, client_eff],
        clock_info={"clock": "utc", "offset": dt.timedelta(hours=-7)},
    )
    _, sec_utc = corr_utc.correlate()
    assert "DISC-001" in sec_utc


def test_unified_timestamps_baselines_and_power_model_same_second_order(tmp_path):
    # ISO-8601 'T' timestamps work across all timeline modules
    iso_line = "2026-06-09T14:22:10.500Z INF state connected"
    expected = dt.datetime(2026, 6, 9, 14, 22, 10)
    assert _extract_timestamp(iso_line) == expected
    assert _extract_event_ts(iso_line) == expected
    assert _extract_report_ts(iso_line) == expected
    # Leap-year syslog Feb 29 parses cleanly without ValueError
    assert _extract_timestamp("Feb 29 12:34:56 host daemon: leap event") is not None

    # Baselines handle unquoted ISO datetime timestamps and malformed YAML
    bf = tmp_path / "base.yaml"
    bf.write_text(
        "suppressions:\n  - id: ZIA-010\n    expires: 2099-12-31T23:59:59Z\n",
        encoding="utf-8",
    )
    rules, warns = load_suppressions(str(bf), today=dt.date(2026, 12, 20))
    assert "ZIA-010" in rules and not warns

    bad_bf = tmp_path / "bad.yaml"
    bad_bf.write_text("suppressions: [unclosed", encoding="utf-8")
    bad_rules, bad_warns = load_suppressions(str(bad_bf))
    assert bad_rules == {} and bad_warns

    # Power model preserves same-second order: wake/running at 10:00:00 BEFORE sleep at 10:00:00
    lines = [
        ("/b/ZSAService_2026-06-09.log", "2026-06-09 10:00:00.100000(-0700) INF Screen getting Unlocked"),
        ("/b/ZSAService_2026-06-09.log", "2026-06-09 10:00:00.900000(-0700) INF sleep notification recvd: NSWorkspaceWillSleepNotification"),
        ("/b/ZSAService_2026-06-09.log", "2026-06-09 11:00:00.000000(-0700) INF wake notification recvd: NSWorkspaceDidWakeNotification"),
    ]
    model = pm.build(lines, [])
    assert model["timeline"].intervals == [
        (dt.datetime(2026, 6, 9, 10, 0, 0), dt.datetime(2026, 6, 9, 11, 0, 0))
    ]


def test_fix_verify_compare_preview_cef_and_triage_invariants(tmp_path):
    f1 = _make_finding("ZIA-003", [("ZSATunnel.log", "2026-06-09 10:00:00 SERVER_DOWN_ERROR")], severity="CRITICAL")
    f2 = _make_finding("DNS-001", [("ZSATunnel.log", "2026-06-09 10:00:01 DNS query NXDOMAIN")], severity="MEDIUM")

    # 1. fix_verify: PARTIAL FIX when f1 resolves while f2 remains unchanged
    b_res = BundleResult(label="before", source_path="b", findings=[f1, f2])
    a_res = BundleResult(label="after", source_path="a", findings=[f2])
    fv_html = render_fix_verify_html(build_fix_verify_report(b_res, a_res))
    assert "PARTIAL FIX" in fv_html

    # 2. fix_verify: ANALYSIS ERROR when AFTER bundle failed to load
    err_after = BundleResult(label="after", source_path="a", findings=[], error="corrupt archive")
    err_html = render_fix_verify_html(build_fix_verify_report(b_res, err_after))
    assert "ANALYSIS ERROR" in err_html and "FIX VERIFIED" not in err_html

    # 3. compare: same-stem zip bundles in different folders don't collide or lose unique IDs
    dir_a, dir_b = tmp_path / "site_a", tmp_path / "site_b"
    dir_a.mkdir()
    dir_b.mkdir()
    zip_a, zip_b = dir_a / "logs.zip", dir_b / "logs.zip"
    with zipfile.ZipFile(zip_a, "w") as zf:
        zf.writestr("ZSATunnel_1.log", "2026-06-09 10:00:00 ERR SERVER_DOWN_ERROR\n")
    with zipfile.ZipFile(zip_b, "w") as zf:
        zf.writestr("ZSATunnel_1.log", '2026-06-09 10:00:00 INF PAC Parse Host: ${secondary_gateway}\n')
    fleet_out = tmp_path / "fleet.html"
    fleet = write_fleet_report([str(zip_a), str(zip_b)], str(fleet_out), redact=True)
    assert len(fleet.bundles) == 2
    assert fleet.bundles[0].label != fleet.bundles[1].label
    assert "ZIA-003" in fleet.bundles[0].finding_ids
    assert "PAC-001" in fleet.bundles[1].finding_ids

    # 4. detection_preview: negative-control bundle with expected_findings=set() computes metrics
    neg_bundle = CorpusBundle(path="clean", label="clean", expected_findings=set())
    diff = PreviewBundleDiff(bundle=neg_bundle, old_ids={"FP-1"}, new_ids=set())
    m = diff.metrics()
    assert m is not None and m["old_fp"] == 1 and m["new_fp"] == 0 and m["new_precision"] == 1.0

    # 5. CEF strips newline injection in header & host
    evil_f = _make_finding("CEF-1", [("a.log", "2026-06-09 10:00:00 ERR x")])
    evil_f.issue_def = dict(evil_f.issue_def, name="Line1\r\nLine2|Pipe\\Slash")
    cef_out = tmp_path / "out.cef"
    write_cef_log([evil_f], str(cef_out), device_label="host\nspoofed")
    cef_lines = cef_out.read_text(encoding="utf-8").splitlines()
    assert len(cef_lines) == 1 and "host_spoofed" in cef_lines[0]

    # 6. Triage: stale 1-hit CRITICAL strictly outranks maximally-boosted MEDIUM
    f1.timeline._staleness_status = "STALE"
    boosted_med = _make_finding(
        "MED-HUB",
        [("ZSATunnel.log", f"2026-06-09 10:{i % 60:02d}:00 ERR x") for i in range(1000)],
        severity="MEDIUM",
    )
    downs = [_make_finding(f"EFF-{i}", [("ZSATunnel.log", "2026-06-09 10:05:00 ERR y")], severity="LOW") for i in range(8)]
    pairs = [("MED-HUB", f"EFF-{i}") for i in range(8)]
    ranked = score_findings([boosted_med, f1] + downs, [boosted_med], pairs, now=dt.datetime(2026, 6, 9, 11, 0, 0))
    scores = {e.id: e.score for e in ranked}
    assert scores["ZIA-003"] > scores["MED-HUB"]


def test_utf8_and_utf16_windows_artifacts_and_decompression_caps(tmp_path):
    # UTF-8 .reg (no BOM) and UTF-8 .wer (no BOM)
    reg_p = tmp_path / "policy.reg"
    reg_p.write_text(
        'Windows Registry Editor Version 5.00\n\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Zscaler]\n"CloudName"="zscalerthree"\n',
        encoding="utf-8",
    )
    reg_res = parse_reg(str(reg_p))
    assert not reg_res.errors and len(reg_res.events) == 2

    wer_p = tmp_path / "Report.wer"
    wer_p.write_text(
        "Version=1\nEventType=APPCRASH\nAppPath=C:\\Program Files\\Zscaler\\ZSATunnel.exe\nSig[0].Name=Application Name\nSig[0].Value=ZSATunnel.exe\n",
        encoding="utf-8",
    )
    wer_res = parse_wer(str(wer_p))
    assert not wer_res.errors and "APPCRASH" in wer_res.events[0].human_description

    # UTF-16LE PowerShell Out-File snapshot parsed by both trace_parsers and LogCollector
    ps_p = tmp_path / "connection_profiles.txt"
    ps_body = (
        "Name             : CorpWiFi\n"
        "InterfaceAlias   : Wi-Fi\n"
        "InterfaceIndex   : 12\n"
        "NetworkCategory  : Public\n"
        "IPv4Connectivity : Internet\n"
        "IPv6Connectivity : NoTraffic\n\n"
        "Name             : Loopback\n"
        "InterfaceAlias   : Ethernet 2\n"
        "InterfaceIndex   : 19\n"
        "NetworkCategory  : DomainAuthenticated\n"
    )
    ps_p.write_bytes(b"\xff\xfe" + ps_body.encode("utf-16-le"))
    ps_trace = parse_psblock_text(str(ps_p))
    assert not ps_trace.errors and ps_trace.events
    _, col_lines, col_err = LogCollector._process_single_file(str(ps_p), include_debug=False)
    assert col_err is None
    assert any("NetworkCategory  : Public" in ln for _, ln in col_lines)

    # gzip / zlib token decompression caps at 1 MiB
    big_payload = b"A" * (3 * 1024 * 1024)
    gz_res = decode_gzip(gzip.compress(big_payload))
    zl_res = decode_zlib(zlib.compress(big_payload))
    assert gz_res.ok and "capped at 1 MiB" in gz_res.note
    assert zl_res.ok and "capped at 1 MiB" in zl_res.note


def test_diagnostic_tracer_emits_detection_stats_and_resets_singleton(tmp_path):
    diag_dir = tmp_path / "diag_out"
    tr = enable_diag(str(diag_dir))
    assert get_tracer() is tr
    tr.phase("phase_<script>")
    detector = IssueDetector([("ZSATunnel.log", "2026-06-09 10:00:00 ERR SERVER_DOWN_ERROR")])
    findings = detector.detect()
    assert any(f.id == "ZIA-003" for f in findings)
    summary_path = tr.finish()
    assert get_tracer() is None
    assert Path(summary_path).is_file()
    det_csv = (diag_dir / "detection_stats.csv").read_text(encoding="utf-8")
    assert "detection_id,hits,elapsed_ms" in det_csv
    assert "ZIA-003," in det_csv
    chart_html = (diag_dir / "rss_timeline.html").read_text(encoding="utf-8")
    assert "<script>" not in chart_html and "&lt;script&gt;" in chart_html


def test_in_place_reload_product_context_restores_cleanly(tmp_path):
    from zscaler_analyzer import ISSUE_DEFINITIONS
    orig_len = len(ISSUE_DEFINITIONS)
    prod = tmp_path / "mini_prod"
    (prod / "detections").mkdir(parents=True)
    (prod / "product.yaml").write_text(
        'product_name: "Mini"\nlog_file_patterns: ["*.log"]\n',
        encoding="utf-8",
    )
    (prod / "detections" / "mini.yaml").write_text(
        "- id: MINI-001\n"
        "  name: Mini Fault\n"
        "  severity: HIGH\n"
        "  category: System\n"
        "  description: Test\n"
        "  fixes: [Fix]\n"
        "  detect:\n"
        "    match:\n"
        "      pattern: 'MINI_ERR'\n",
        encoding="utf-8",
    )
    (prod / "detections" / "cause_effects.yaml").write_text("[]\n", encoding="utf-8")
    try:
        reload_product_context(product_dir=str(prod))
        assert len(ISSUE_DEFINITIONS) == 1 and ISSUE_DEFINITIONS[0]["id"] == "MINI-001"
    finally:
        reload_product_context(product_dir=None, detections_dir=None)
    assert len(ISSUE_DEFINITIONS) == orig_len


def test_nested_zscaler_archive_underscore_log_zip_and_tar_gz(tmp_path):
    """Verify nested Zscaler export archives (.zip & .tar.gz containing *_log.zip,
    *.log.gz, and SQLite ledger) match *.log source filters, drop wrapped DBG
    continuations, preserve meta.log_directory, and reload cleanly in MCP."""
    import io
    import os
    import subprocess
    import sys
    import tarfile
    import zipfile

    repo_root = Path(__file__).resolve().parent.parent
    sase = repo_root / "examples" / "sase_darkwake_bundle"
    tunnel_raw = (sase / "ZSATunnel_2026-06-09_01-30-00.log").read_text(encoding="utf-8")
    tunnel_raw += (
        "\n2026-06-09 16:15:00.100000(-0700)[1234:1] DBG verbose trace header\n"
        "  continuation_of_dbg_should_drop: ${secondary_gateway_fake}\n"
        "2026-06-09 16:15:05.000000(-0700)[1234:1] ERR PAC Parse Host: Proxy=PROXY ${secondary_gateway.zscaler.net}:80\n"
    )
    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w", compression=zipfile.ZIP_DEFLATED) as izf:
        izf.writestr("ZSATunnel_2026-06-09_01-30-00.log", tunnel_raw.encode("utf-8"))
    members = {
        "Zscaler_Logs/ZSATunnel_2026-06-09_01-30-00_log.zip": inner_buf.getvalue(),
        "Zscaler_Logs/ZSAService_2026-06-09_01-30-00.log.gz": gzip.compress(
            (sase / "ZSAService_2026-06-09_01-30-00.log").read_bytes()
        ),
        "Zscaler_Logs/upm_device_events.db": (sase / "upm_device_events.db").read_bytes(),
    }

    outer_zip = tmp_path / "Zscaler-Export-Logs.zip"
    with zipfile.ZipFile(outer_zip, "w", compression=zipfile.ZIP_DEFLATED) as ozf:
        for name, data in members.items():
            ozf.writestr(name, data)

    outer_tgz = tmp_path / "Zscaler-Export-Logs.tar.gz"
    with tarfile.open(outer_tgz, "w:gz") as otf:
        for name, data in members.items():
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            otf.addfile(ti, io.BytesIO(data))

    json_zip = tmp_path / "zip_report.json"
    run_zip = subprocess.run(
        [sys.executable, "-B", "-m", "zscaler_analyzer", str(outer_zip),
         "--output", str(tmp_path / "zip.html"), "--json-output", str(json_zip)],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=str(repo_root),
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        timeout=120,
    )
    assert run_zip.returncode == 1
    rep_zip = json.loads(json_zip.read_text(encoding="utf-8"))
    found_zip = {f["id"]: f for f in rep_zip["findings"]}
    assert {"PAC-001", "ZIA-003", "ZIA-009", "ZIA-010", "MAC-057"} <= set(found_zip)
    assert found_zip["PAC-001"]["hit_count"] == 1
    assert rep_zip["power_model"]["clock"]["client_log_clock"] == "utc"
    assert Path(rep_zip["meta"]["log_directory"]).resolve() == outer_zip.resolve()

    srv = McpServer(allowed_root=str(tmp_path))
    try:
        assert srv.call("load_report", {"path": str(json_zip)}).startswith("Loaded ")
        srch = json.loads(srv.call("search_logs", {"pattern": r"\$\{secondary_gateway"}))
        assert srch["total_matches"] == 1
        assert srv.call("analyze_bundle", {"path": str(outer_tgz)}).startswith("Loaded ")
    finally:
        srv.cleanup()


def test_programmatic_analyze_bundle_api():
    from zscaler_analyzer import ISSUE_DEFINITIONS, analyze_bundle

    repo_root = Path(__file__).resolve().parent.parent
    orig_count = len(ISSUE_DEFINITIONS)
    res_sase = analyze_bundle(str(repo_root / "examples" / "sase_darkwake_bundle"), redact=True)
    assert res_sase["power_model"]["clock"]["client_log_clock"] == "utc"
    roots = [f["id"] for f in res_sase["findings"] if f["is_root_cause"]]
    assert roots == ["ZIA-010"]

    res_iot = analyze_bundle(
        str(repo_root / "examples" / "iot_gateway_bundle"),
        product_dir=str(repo_root / "examples" / "iot_gateway_product"),
    )
    assert {f["id"] for f in res_iot["findings"]} == {"EDGE-001", "EDGE-002", "EDGE-003"}
    assert len(ISSUE_DEFINITIONS) == orig_count


