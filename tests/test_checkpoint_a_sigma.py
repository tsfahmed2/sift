"""Checkpoint A Section 6 regression suite:
- Faithful Sigma Boolean condition parsing (AND, OR, NOT, parentheses,
  1 of / all of, dict/list selections, modifiers, wildcard escaping,
  positive 'filter*' selection names, count()/timeframe bursts).
- Rejection of unsupported Sigma syntax/modifiers/aggregations with clear
  actionable errors, zero partial output, and nonzero CLI status.
- DSL `all_of` & nested Boolean clause validation, matching, pattern linting,
  and conservative literal-anchor prefilter equivalence across mixed AND/OR,
  negation, and unanchored branches.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

import sift
from zscaler_analyzer.analysis import _build_anchor_filter, _filter_by_anchor
from zscaler_analyzer.detection_dsl import evaluate_detection, lines_to_events
from zscaler_analyzer.detection_dsl.schema import DetectionValidator, lint_yaml_file

REPO_ROOT = Path(__file__).resolve().parent.parent
NO_BYTECODE_ENV = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}


def _eval_rule_on_lines(rule: dict, lines: list[str]) -> list[bool]:
    out: list[bool] = []
    for idx, ln in enumerate(lines):
        evs = lines_to_events([("app.log", f"2026-06-15 12:00:{idx:02d} {ln}")])
        out.append(evaluate_detection(rule, evs).fired)
    return out


def test_sigma_shuttle_and_boarding_conjunction_and_positive_filter_name(tmp_path):
    # Separate named selections connected with AND: shuttle AND boarding
    sigma_and = """
title: Shuttle Boarding Conjunction
id: SHUTTLE-AND-01
level: medium
detection:
  selection_a:
    Message|contains: 'shuttle'
  selection_b:
    Message|contains: 'boarding'
  condition: selection_a and selection_b
"""
    yml = sift.convert_sigma_yaml(sigma_and)
    f_yml = tmp_path / "shuttle.yaml"
    f_yml.write_text(yml, encoding="utf-8")
    assert lint_yaml_file(str(f_yml)) == []
    rule = yaml.safe_load(yml)[0]

    # Neither, shuttle alone, boarding alone, both -> False, False, False, True
    outcomes = _eval_rule_on_lines(
        rule,
        [
            "routine hangar telemetry nominal",
            "shuttle parked on bay 4",
            "passenger boarding gate opened",
            "shuttle ready for crew boarding now",
        ],
    )
    assert outcomes == [False, False, False, True]

    # Selection named `filter_vip` used POSITIVELY (`and filter_vip` without `not`)
    # must NOT be auto-negated by its name!
    sigma_pos_filter = """
title: Positive Filter Name Check
id: POS-FILTER-01
level: low
detection:
  selection_base:
    Message|contains: 'shuttle'
  filter_vip:
    Message|contains: 'boarding'
  condition: selection_base and filter_vip
"""
    rule_pf = yaml.safe_load(sift.convert_sigma_yaml(sigma_pos_filter))[0]
    assert _eval_rule_on_lines(
        rule_pf,
        [
            "shuttle maintenance",
            "boarding pass printed",
            "shuttle boarding complete",
        ],
    ) == [False, False, True]


def test_sigma_precedence_parentheses_quantifiers_modifiers_and_wildcards(tmp_path):
    # 1. Parentheses & precedence: `(sel_a or sel_b) and (sel_c and not filter_benign)`
    sigma_complex = r"""
title: Complex Grouped Sigma Condition
id: SIG-GROUP-01
level: high
detection:
  sel_a:
    - 'shuttle'
    - 'orbiter'
  sel_b:
    Action: 'docking'
    Bay:
      - 'bay-1'
      - 'bay-2'
  sel_c:
    Command|startswith: '/opt/flight/'
    Command|endswith: '.sh'
    Tags|contains|all:
      - 'stage1'
      - 'armed'
  filter_benign:
    Note|contains: 'sim\*drill\?'
  condition: (sel_a or sel_b) and sel_c and not filter_benign
"""
    yml = sift.convert_sigma_yaml(sigma_complex)
    p = tmp_path / "complex.yaml"
    p.write_text(yml, encoding="utf-8")
    assert lint_yaml_file(str(p)) == []
    rule = yaml.safe_load(yml)[0]

    positives = [
        'shuttle Command="/opt/flight/launch.sh" Tags="stage1,armed" Note="live"',
        'Action=docking Bay=bay-2 Command=/opt/flight/dock.sh Tags=armed+stage1',
    ]
    negatives = [
        # Missing sel_a and sel_b
        'Command="/opt/flight/launch.sh" Tags="stage1,armed"',
        # sel_b has Action=docking but wrong Bay
        'Action=docking Bay=bay-9 Command=/opt/flight/dock.sh Tags="stage1,armed"',
        # Command does not start with /opt/flight/
        'shuttle Command="/usr/local/opt/flight/launch.sh" Tags="stage1,armed"',
        # Command does not end with .sh
        'shuttle Command="/opt/flight/launch.sh.bak" Tags="stage1,armed"',
        # Tags missing 'armed' (|all requires both)
        'shuttle Command="/opt/flight/launch.sh" Tags="stage1_only"',
        # Escaped literal wildcard Note="sim*drill?" triggers filter_benign
        'shuttle Command="/opt/flight/launch.sh" Tags="stage1,armed" Note="sim*drill?"',
    ]
    assert _eval_rule_on_lines(rule, positives) == [True, True]
    assert _eval_rule_on_lines(rule, negatives) == [False] * len(negatives)

    # Escaped `\*` and `\?` must NOT match arbitrary characters like `simXdrillY`!
    assert _eval_rule_on_lines(
        rule,
        ['shuttle Command="/opt/flight/launch.sh" Tags="stage1,armed" Note="simXdrillY"'],
    ) == [True]

    # 2. `all of sel_*` and `1 of filter_*` plus `not (A and B)` De Morgan negation
    sigma_quant = """
title: Quantifiers and Negated Conjunction
id: SIG-QUANT-01
level: medium
detection:
  sel_1:
    Message|contains: 'telemetry'
  sel_2:
    Message|re: 'seq=[0-9]{3}'
  maint_a:
    Message|contains: 'window_open'
  maint_b:
    Message|contains: 'approved'
  condition: all of sel_* and not (maint_a and maint_b)
"""
    rule_q = yaml.safe_load(sift.convert_sigma_yaml(sigma_quant))[0]
    assert DetectionValidator(rule_q).validate() == []
    assert _eval_rule_on_lines(
        rule_q,
        [
            "telemetry seq=105",                          # True (neither maint)
            "telemetry seq=105 window_open",              # True (only maint_a, not both)
            "telemetry seq=105 approved",                 # True (only maint_b, not both)
            "telemetry seq=105 window_open approved",     # False (both maint_a and maint_b!)
            "telemetry seq=99",                           # False (seq not 3 digits)
        ],
    ) == [True, True, True, False, False]


@pytest.mark.parametrize("bad_sigma,expected_substr", [
    (
        "title: Bad Mod\ndetection:\n  s:\n    Ip|cidr: '10.0.0.0/8'\n  condition: s\n",
        "Unsupported Sigma modifier",
    ),
    (
        "title: Bad Base64\ndetection:\n  s:\n    Payload|base64offset|contains: 'cmd'\n  condition: s\n",
        "Unsupported Sigma modifier",
    ),
    (
        "title: Conflicting Mods\ndetection:\n  s:\n    Msg|re|contains: 'foo'\n  condition: s\n",
        "Conflicting Sigma match modifiers",
    ),
    (
        "title: Null Field\ndetection:\n  s:\n    User: null\n  condition: s\n",
        "Unsupported null value",
    ),
    (
        "title: Grouped Count\ndetection:\n  s:\n    Message|contains: 'fail'\n  condition: s | count() by User >= 3\n  timeframe: 5m\n",
        "field/grouped aggregation",
    ),
    (
        "title: Distinct Field Count\ndetection:\n  s:\n    Message|contains: 'fail'\n  condition: s | count(User) >= 3\n  timeframe: 5m\n",
        "field/grouped aggregation",
    ),
    (
        "title: Near Join\ndetection:\n  a:\n    Message|contains: 'x'\n  b:\n    Message|contains: 'y'\n  condition: a | near b\n  timeframe: 1m\n",
        "near",
    ),
    (
        "title: Count Without Timeframe\ndetection:\n  s:\n    Message|contains: 'fail'\n  condition: s | count() >= 3\n",
        "requires an explicit 'timeframe:'",
    ),
    (
        "title: Timeframe Without Count\ndetection:\n  s:\n    Message|contains: 'fail'\n  condition: s\n  timeframe: 5m\n",
        "without a '| count() >= N'",
    ),
    (
        "title: Two Of Quantifier\ndetection:\n  s1:\n    Message|contains: 'a'\n  s2:\n    Message|contains: 'b'\n  condition: 2 of s*\n",
        "Unsupported Sigma quantifier",
    ),
    (
        "title: Undefined Selection\ndetection:\n  s1:\n    Message|contains: 'a'\n  condition: s1 and missing_sel\n",
        "undefined selection",
    ),
    (
        "title: Ungrounded Negation\ndetection:\n  s1:\n    Message|contains: 'a'\n  f1:\n    Message|contains: 'b'\n  condition: s1 or not f1\n",
        "not positively grounded",
    ),
])
def test_unsupported_sigma_constructs_rejected_cleanly_in_api_and_cli(
    tmp_path, bad_sigma: str, expected_substr: str
):
    with pytest.raises(ValueError, match=expected_substr):
        sift.convert_sigma_yaml(bad_sigma)

    # Multi-doc stream where doc 1 is valid and doc 2 is unsupported must emit NO partial output!
    valid_doc = (
        "title: Valid First Doc\ndetection:\n  s:\n    Message|contains: 'shuttle'\n  condition: s\n"
    )
    multi_path = tmp_path / "multi_bad.yml"
    multi_path.write_text(valid_doc + "---\n" + bad_sigma, encoding="utf-8")
    out_path = tmp_path / "should_not_exist.yaml"

    proc = subprocess.run(
        [sys.executable, "-B", "-m", "sift", "import-sigma", str(multi_path), "-o", str(out_path)],
        cwd=str(REPO_ROOT),
        env=NO_BYTECODE_ENV,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode != 0
    assert expected_substr.lower() in proc.stderr.lower()
    assert not out_path.exists()


def test_anchor_prefilter_equivalence_on_mixed_and_or_negation_and_unanchored_branches():
    events = lines_to_events([
        ("a.log", "2026-06-15 12:00:01 shuttle docking bay"),
        ("a.log", "2026-06-15 12:00:02 shuttle boarding gate"),
        ("a.log", "2026-06-15 12:00:03 shuttle boarding cancelled"),
        ("a.log", "2026-06-15 12:00:04 x12"),
        ("a.log", "2026-06-15 12:00:05 orbiter launch"),
    ])

    # Case 1: Conjunction with one anchored ('shuttle') and one short/unanchored ('x12|[gb]ate')
    # Anchor prefilter CAN safely use 'shuttle' without losing any valid match!
    rule_conj = {
        "id": "ANC-CONJ",
        "name": "Conjunction with Unanchored Limb",
        "severity": "MEDIUM",
        "category": "Test",
        "description": "Test",
        "fixes": ["Fix"],
        "detect": {
            "match": {
                "all_of": ["shuttle", r"\b[gb]ate\b"],
                "not_any_of": ["cancelled"],
            }
        },
    }
    anc1 = _build_anchor_filter(rule_conj["detect"])
    assert anc1 is not None
    assert (
        evaluate_detection(rule_conj, _filter_by_anchor(events, anc1)).matched_lines
        == evaluate_detection(rule_conj, events).matched_lines
    )

    # Case 2: Disjunction where one branch is anchored ('shuttle'+'boarding') and
    # the other branch is unanchored ('^.*x12$') -> prefilter MUST disable itself (None)!
    rule_disj_unanchored = {
        "id": "ANC-DISJ-UNANC",
        "name": "Disjunction with Unanchored Alternative",
        "severity": "MEDIUM",
        "category": "Test",
        "description": "Test",
        "fixes": ["Fix"],
        "detect": {
            "match": {
                "any_of": [
                    {"all_of": ["shuttle", "boarding"]},
                    r"x\d{2}$",
                ],
                "not_any_of": ["cancelled"],
            }
        },
    }
    anc2 = _build_anchor_filter(rule_disj_unanchored["detect"])
    assert anc2 is None
    res2 = evaluate_detection(rule_disj_unanchored, _filter_by_anchor(events, anc2))
    assert len(res2.matched_lines) == 2  # line 2 (shuttle boarding gate) AND line 4 (x12)!
