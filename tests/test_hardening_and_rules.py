"""Regression tests for publication-readiness fixes and security hardening."""
from __future__ import annotations

import datetime as dt
import os
import re
import sqlite3
import tempfile
import zipfile
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

from zscaler_analyzer.analysis import IssueDetector
from zscaler_analyzer.collectors import LogCollector
from zscaler_analyzer.constants import VERSION
from zscaler_analyzer.decoders import _decode_sqlite_rows
from zscaler_analyzer.detection_dsl.engine import Event, evaluate_correlate
from zscaler_analyzer.detection_dsl.schema import lint_yaml_file
from zscaler_analyzer.mcp_server import Server as McpServer


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_version_matches_pyproject():
    raw = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    if tomllib is not None:
        ver = tomllib.loads(raw)["project"]["version"]
    else:
        m = re.search(r'^version\s*=\s*"([^"]+)"', raw, re.MULTILINE)
        assert m is not None
        ver = m.group(1)
    assert VERSION == ver


def test_presence_gate_correlate_linear_no_guardrail():
    t0 = dt.datetime(2026, 6, 9, 10, 0, 0)
    # 400 x 400 = 160,000 pairs would exceed a Cartesian guardrail, but
    # presence_gate runs in O(|L| + |R|).
    left_evs = [Event("AppInfo.log", f"vpnagentd pid={i}", None) for i in range(400)]
    right_evs = [
        Event("ZSATunnel.log", f"No route exist for 2000::/3 seq={i}", t0)
        for i in range(400)
    ]
    spec = {
        "left": {"match": {"pattern": "vpnagentd", "sources": ["AppInfo.*"]}},
        "right": {"match": {"pattern": "No route exist for 2000::/3", "sources": ["ZSATunnel.*"]}},
        "presence_gate": True,
        "threshold": 1,
    }
    matches, fired, diag = evaluate_correlate(spec, left_evs + right_evs)
    assert fired is True
    assert diag.get("guardrail_skipped") is False
    assert diag["pair_count"] == 400
    assert len(matches) == 800

    # Silent when left presence token is absent
    _, fired_absent, _ = evaluate_correlate(spec, right_evs)
    assert fired_absent is False


def test_schema_allows_confidence_ignore_skip_and_presence_gate(tmp_path):
    yml = tmp_path / "rule.yaml"
    yml.write_text(
        """
- id: TEST-001
  name: Sample Presence Gate Rule
  severity: MEDIUM
  confidence: medium
  ignore_skip_substrings: true
  category: VPN
  description: Validates schema support for confidence, ignore_skip_substrings, and presence_gate.
  log_sources: ['AppInfo.*', 'ZSATunnel.*']
  detect:
    correlate:
      left:
        match:
          pattern: 'vpnagentd'
          sources: ['AppInfo.*']
      right:
        match:
          pattern: 'No route exist'
          sources: ['ZSATunnel.*']
      presence_gate: true
      threshold: 1
  fixes:
    - Example fix.
""",
        encoding="utf-8",
    )
    issues = lint_yaml_file(str(yml))
    assert issues == []


def test_zia010_fires_despite_skip_substrings():
    lines = [
        (
            "ZSATunnel_2026-06-09.log",
            '2026-06-09 01:30:20.000000(-0700)[1:1] INF Updating forwarding profile to: (TUNNEL) '
            '{"DTLSTimeout":9,"TLSTimeout":9,"optimiseForUnstableConnections":0}',
        )
    ]
    detector = IssueDetector(lines)
    findings = detector.detect()
    ids = {f.id for f in findings}
    assert "ZIA-010" in ids


def test_sqlite_decoder_handles_special_chars_and_quoted_table_names(tmp_path):
    db_dir = tmp_path / "dir#with_hash"
    db_dir.mkdir()
    db_path = db_dir / "state.db"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute('CREATE TABLE "odd]table""name" (id INTEGER, msg TEXT)')
        conn.execute('INSERT INTO "odd]table""name" VALUES (1, "hello")')
        conn.commit()
    finally:
        conn.close()

    lines = _decode_sqlite_rows(str(db_path))
    joined = "\n".join(lines)
    assert "odd]table" in joined
    assert "msg=hello" in joined


def test_zip_extractor_blocks_path_traversal(tmp_path):
    zip_path = tmp_path / "hostile.zip"
    outside_marker = tmp_path / "escaped.txt"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("../escaped.txt", "should not escape")
        zf.writestr("safe_bundle/ZSATunnel.log", "2026-06-09 01:00:00 INF ok\n")

    collector = LogCollector(log_dir=str(zip_path), skip_mtime_filter=True)
    extracted = collector._extract_zip_bundle(str(zip_path))
    try:
        assert extracted is not None
        assert not outside_marker.exists()
        assert (Path(extracted) / "ZSATunnel.log").is_file()
    finally:
        if extracted:
            # extracted may point inside tmpdir when single top-level dir exists
            root_tmp = Path(extracted).parent if Path(extracted).name == "safe_bundle" else Path(extracted)
            import shutil
            shutil.rmtree(root_tmp, ignore_errors=True)


def test_mcp_server_allowed_root_version_and_cleanup(tmp_path):
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()

    srv = McpServer(allow_logs=False, allowed_root=str(allowed))
    init_resp = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["version"] == VERSION

    blocked = srv.call("analyze_bundle", {"path": str(outside)})
    assert blocked.startswith("error: path outside allowed root")

    # Verify cleanup removes tracked temporary directories
    fake_tmp = tempfile.mkdtemp(prefix="sift_mcp_test_")
    srv._tmpdirs.append(fake_tmp)
    assert os.path.isdir(fake_tmp)
    srv.cleanup()
    assert not os.path.exists(fake_tmp)
