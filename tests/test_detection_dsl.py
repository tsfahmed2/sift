"""Unit tests for the detection DSL engine, expression evaluator, schema
validator, and timeline span logic.

Every test here encodes a bug found during the June 2026 reference-bundle
investigation — these are regression locks, not aspirational coverage.
Run: python3 -m pytest tests/test_detection_dsl.py -q
"""
import datetime as dt

import pytest

from zscaler_analyzer.detection_dsl.engine import (
    Event, evaluate_match, evaluate_burst, evaluate_correlate,
)
from zscaler_analyzer.detection_dsl.expression import parse_where, evaluate
from zscaler_analyzer.detection_dsl.schema import lint_yaml_file
from zscaler_analyzer.timeline import IssueTimeline, _extract_timestamp


T0 = dt.datetime(2026, 6, 9, 2, 30, 0)


def ev(text, sec=0, src="ZSATunnel_1.log"):
    return Event(source=src, text=text, timestamp=T0 + dt.timedelta(seconds=sec))


# ── evaluate_match ───────────────────────────────────────────────────────────

class TestMatch:
    def test_pattern_and_sources(self):
        evs = [ev("ZPHM: state BAD"), ev("ZPHM: state BAD", src="other.log")]
        m = evaluate_match({"pattern": "state BAD",
                            "sources": [r"ZSATunnel.*"]}, evs)
        assert len(m) == 1 and m[0].event.source == "ZSATunnel_1.log"

    def test_any_of_first_hit_wins(self):
        m = evaluate_match({"any_of": ["alpha", "beta"], "sources": [".*"]},
                           [ev("beta line"), ev("alpha line")])
        assert len(m) == 2

    def test_extract_record_fields(self):
        m = evaluate_match(
            {"pattern": "dc changed", "sources": [".*"],
             "extract_record": {"n": r"new:(\S+)", "o": r"old:(\S+)"}},
            [ev("dc changed old:A new:B")])
        assert m[0].fields == {"n": "B", "o": "A"}

    def test_where_filters_on_extracted(self):
        spec = {"pattern": r"rtt=(\d+)", "sources": [".*"],
                "extract": {"rtt": 1}, "where": "rtt > 100"}
        m = evaluate_match(spec, [ev("rtt=65"), ev("rtt=250")])
        assert len(m) == 1 and m[0].fields["rtt"] in ("250", 250)

    def test_not_any_of_excludes(self):
        # MAC-021's exclusions were silently dead before not_any_of existed
        spec = {"pattern": "tunnel error", "sources": [".*"],
                "not_any_of": ["expected during shutdown"]}
        m = evaluate_match(spec, [ev("tunnel error: real"),
                                  ev("tunnel error: expected during shutdown")])
        assert len(m) == 1 and "real" in m[0].event.text


# ── evaluate_correlate ───────────────────────────────────────────────────────

class TestCorrelate:
    def _spec(self, **kw):
        spec = {
            "left": {"match": {"pattern": "machine is in sleep",
                               "sources": [".*"]}},
            "right": {"match": {"pattern": "LCL-Proxy: connection",
                                "sources": [".*"]}},
            "within": "60s", "threshold": 1,
        }
        spec.update(kw)
        return spec

    def test_within_bounds_join(self):
        evs = [ev("machine is in sleep"), ev("LCL-Proxy: connection", 30)]
        _, fired, diag = evaluate_correlate(self._spec(), evs)
        assert fired and diag["pair_count"] == 1

    def test_within_excludes_far_pair(self):
        evs = [ev("machine is in sleep"), ev("LCL-Proxy: connection", 3000)]
        _, fired, _ = evaluate_correlate(self._spec(), evs)
        assert not fired

    def test_ts_available_in_where(self):
        # The MAC-054 rollup shipped dead because ts wasn't in the where ctx
        evs = [ev("machine is in sleep"), ev("LCL-Proxy: connection", 30)]
        _, fired, diag = evaluate_correlate(
            self._spec(where="right.ts >= left.ts"), evs)
        assert fired and diag.get("where_errors", 0) == 0

    def test_ts_direction_enforced(self):
        evs = [ev("LCL-Proxy: connection"), ev("machine is in sleep", 30)]
        _, fired, _ = evaluate_correlate(
            self._spec(where="right.ts >= left.ts"), evs)
        assert not fired  # right precedes left → directional where rejects

    def test_duration_arithmetic_in_where(self):
        # timedelta vs int raised TypeError before; sustained-BAD was dead
        evs = [ev("state GOOD to BAD"), ev("state BAD to GOOD", 2000)]
        spec = {"left": {"match": {"pattern": "GOOD to BAD", "sources": [".*"]}},
                "right": {"match": {"pattern": "BAD to GOOD", "sources": [".*"]}},
                "where": "right.ts - left.ts > 1800",
                "within": "4h", "threshold": 1}
        _, fired, diag = evaluate_correlate(spec, evs)
        assert fired and diag.get("where_errors", 0) == 0

    def test_self_join_mirror_dedupe(self):
        # (A,B) and (B,A) double-counted before: threshold 3 meant 1.5 reversals
        evs = [ev("dc changed old:A new:B"),
               ev("dc changed old:B new:A", 30),
               ev("dc changed old:A new:B", 60)]
        m = {"pattern": "dc changed", "sources": [".*"],
             "extract_record": {"o": r"old:(\S+)", "n": r"new:(\S+)"}}
        spec = {"left": {"match": dict(m)}, "right": {"match": dict(m)},
                "where": "right.o == left.n and right.n == left.o",
                "within": "120s", "threshold": 1}
        _, _, diag = evaluate_correlate(spec, evs)
        assert diag["pair_count"] == 2  # two true reversals, not four

    def test_where_type_error_counted_not_swallowed(self):
        evs = [ev("machine is in sleep"), ev("LCL-Proxy: connection", 30)]
        # 'in' against a non-container raises inside eval → counted in diag
        _, fired, diag = evaluate_correlate(
            self._spec(where='"x" in right.ts'), evs)
        assert not fired and diag.get("where_errors", 0) >= 1


# ── evaluate_burst ───────────────────────────────────────────────────────────

class TestBurst:
    def test_burst_group_by_partitions_per_host(self):
        # Thundering-herd detection: 12 CONNECTs to ONE host within 5s
        evs = ([ev(f"HTTP CONNECT Host=mcp.slack.com seq={i}", i * 0.1)
                for i in range(12)] +
               [ev(f"HTTP CONNECT Host=other.example seq={i}", i * 0.1)
                for i in range(3)])
        spec = {"match": {"pattern": r"CONNECT Host=(\S+)",
                          "sources": [".*"], "extract": {"host": 1}},
                "group_by": "host", "threshold": 12, "window": "5s"}
        matches, fired, diag = evaluate_burst(spec, evs)
        assert fired
        assert all("mcp.slack.com" in m.event.text for m in matches)


# ── expression evaluator ─────────────────────────────────────────────────────

class TestExpression:
    def _ev(self, src, ctx):
        return evaluate(parse_where(src), ctx)

    def test_missing_field_is_none_not_crash(self):
        assert self._ev("bogus == 1", {}) is False

    def test_timedelta_coerced_to_seconds(self):
        ctx = {"d": dt.timedelta(seconds=2000)}
        assert self._ev("d > 1800", ctx) is True
        assert self._ev("d > 2500", ctx) is False

    def test_datetime_subtraction_yields_seconds(self):
        ctx = {"a": T0, "b": T0 + dt.timedelta(seconds=90)}
        assert self._ev("b - a > 60", ctx) is True

    def test_matches_operator(self):
        assert self._ev("h matches /slack/", {"h": "mcp.slack.com"}) is True


# ── schema validator ─────────────────────────────────────────────────────────

class TestSchema:
    def _lint(self, tmp_path, body):
        p = tmp_path / "d.yaml"
        p.write_text(body, encoding="utf-8")
        return lint_yaml_file(str(p))

    BASE = """
- id: T-001
  name: t
  severity: LOW
  category: Connectivity
  platforms: [macos]
  description: t
  log_sources: ['a.*']
  detect:
    correlate:
      left:  {{ match: {{ pattern: 'a', sources: ['a.*'] }} }}
      right: {{ match: {{ pattern: 'b', sources: ['a.*'] }} }}
      where: '{where}'
      within: 60s
      threshold: 1
"""

    def test_dsl072_unknown_side_field(self, tmp_path):
        issues = self._lint(tmp_path, self.BASE.format(where="right.typo > 5"))
        assert any(i.code == "DSL072" for i in issues)

    def test_ts_builtin_allowed(self, tmp_path):
        issues = self._lint(tmp_path,
                            self.BASE.format(where="right.ts >= left.ts"))
        assert not any(i.code == "DSL072" for i in issues)

    def test_not_any_of_regex_validated(self, tmp_path):
        body = """
- id: T-002
  name: t
  severity: LOW
  category: Connectivity
  platforms: [macos]
  description: t
  log_sources: ['a.*']
  detect:
    match:
      pattern: 'x'
      not_any_of: ['([unclosed']
      sources: ['a.*']
"""
        issues = self._lint(tmp_path, body)
        assert any(i.code == "DSL024" and "not_any_of" in i.field_path
                   for i in issues)


# ── timeline span ────────────────────────────────────────────────────────────

class TestTimelineSpan:
    def test_midline_epoch_rejected(self):
        # The "+24h" bug: a token-expiry epoch inside a config line stamped
        # the line a day in the future and inflated an 8h span to 32h 5m.
        assert _extract_timestamp(
            '    dnsServers="10.1.1.1" tokenExpiry=1781116021 x') is None

    def test_leading_epoch_still_parses(self):
        assert _extract_timestamp("1781016572 kernel: boot") is not None

    def test_poisoned_span_repro(self):
        lines = [("AppInfo.log",
                  f"2026-04-22 {h:02d}:01:28.000000(-0700) INF sample")
                 for h in range(8, 16)]
        lines.append(("AppInfo.log",
                      "2026-04-22 16:07:01.000000(-0700) INF last real"))
        poison = int(dt.datetime(2026, 4, 23, 23, 7, 1).timestamp())
        lines.append(("AppInfo.log", f'    blob tokenExpiry={poison} y'))
        tl = IssueTimeline(lines)
        assert tl.duration_str.startswith("8h")

    def test_outlier_fence_trims_isolated_extreme(self):
        lines = [("a.log", f"2026-04-22 10:{m:02d}:00 INF x")
                 for m in range(0, 50, 5)]
        lines.append(("a.log", "2026-04-25 10:00:00 INF corrupted"))
        tl = IssueTimeline(lines)
        assert tl.last_seen.day == 22


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-q"]))
