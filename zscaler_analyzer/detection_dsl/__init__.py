"""Sift detection DSL — schema, expression parser, linter, runtime engine."""

from .schema import (
    Issue, DetectionValidator, lint_yaml_file,
    parse_duration_seconds, is_compilable_regex,
    VALID_SEVERITIES, VALID_STATS,
)
from .expression import (
    parse_where, evaluate, collect_field_refs, WhereParseError,
)
from .engine import (
    Event, MatchResult, DetectionResult, CorrelatePair,
    evaluate_match, evaluate_burst, evaluate_correlate, evaluate_unresolved,
    evaluate_detect, evaluate_detection,
    evaluate_enrich, evaluate_enrich_counters,
    evaluate_enrich_extract_first, evaluate_enrich_extract_each,
    evaluate_enrich_stats, evaluate_enrich_aggregate,
    evaluate_enrich_state_machine,
    evaluate_enrich_collect_unique, evaluate_enrich_rate,
    compute_recovery_state,
    lines_to_events, trace_events_to_events,
)

__all__ = [
    # schema/lint
    "Issue", "DetectionValidator", "lint_yaml_file",
    "parse_duration_seconds", "is_compilable_regex",
    "VALID_SEVERITIES", "VALID_STATS",
    # expression language
    "parse_where", "evaluate", "collect_field_refs", "WhereParseError",
    # engine
    "Event", "MatchResult", "DetectionResult", "CorrelatePair",
    "evaluate_match", "evaluate_burst", "evaluate_correlate",
    "evaluate_unresolved",
    "evaluate_detect", "evaluate_detection",
    "evaluate_enrich", "evaluate_enrich_counters",
    "evaluate_enrich_extract_first", "evaluate_enrich_extract_each",
    "evaluate_enrich_stats", "evaluate_enrich_aggregate",
    "evaluate_enrich_state_machine",
    "evaluate_enrich_collect_unique", "evaluate_enrich_rate",
    "lines_to_events", "trace_events_to_events",
]
