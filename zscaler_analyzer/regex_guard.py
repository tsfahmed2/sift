"""
Static ReDoS (catastrophic backtracking) checks and bounded regex search.

Protects Sift against pathological regular expressions supplied via
untrusted YAML detection packs or model-generated ``search_logs`` queries.
"""
from __future__ import annotations

import re
import time
from typing import Any, Iterable, List, Optional, Set, Tuple

try:
    import re._parser as _re_parser  # Python 3.11+
except ImportError:  # pragma: no cover - Python 3.10 fallback
    import sre_parse as _re_parser  # type: ignore[no-redef]


_REPEAT_OPS = {
    getattr(_re_parser, "MAX_REPEAT", "MAX_REPEAT"),
    getattr(_re_parser, "MIN_REPEAT", "MIN_REPEAT"),
    getattr(_re_parser, "POSSESSIVE_REPEAT", "POSSESSIVE_REPEAT"),
}
_POSSESSIVE_OP = getattr(_re_parser, "POSSESSIVE_REPEAT", None)
_SUBPATTERN_OP = getattr(_re_parser, "SUBPATTERN", "SUBPATTERN")
_BRANCH_OP = getattr(_re_parser, "BRANCH", "BRANCH")
_ANY_OP = getattr(_re_parser, "ANY", "ANY")
_IN_OP = getattr(_re_parser, "IN", "IN")
_LITERAL_OP = getattr(_re_parser, "LITERAL", "LITERAL")
_NOT_LITERAL_OP = getattr(_re_parser, "NOT_LITERAL", "NOT_LITERAL")
_CATEGORY_OP = getattr(_re_parser, "CATEGORY", "CATEGORY")
_MAXREPEAT = getattr(_re_parser, "MAXREPEAT", 65535)


def _is_unbounded_or_multi_repeat(op: Any, av: Any) -> bool:
    if op not in _REPEAT_OPS or op == _POSSESSIVE_OP:
        return False
    min_rep, max_rep, _ = av
    return max_rep == _MAXREPEAT or int(max_rep) >= 2


def _contains_inner_repeat(parsed_items: Iterable[Any]) -> bool:
    """Return True if any node inside a repeated group also contains a >=2 / unbounded repeat."""
    for op, av in parsed_items:
        if _is_unbounded_or_multi_repeat(op, av):
            return True
        if op == _SUBPATTERN_OP:
            # av is (group, add_flags, del_flags, p)
            if _contains_inner_repeat(av[-1]):
                return True
        elif op == _BRANCH_OP:
            # av is (None, [branch1, branch2, ...])
            for br in av[1]:
                if _contains_inner_repeat(br):
                    return True
    return False


def _first_char_set(branch_items: Any) -> Optional[Set[int]]:
    """Best-effort set of possible starting ASCII codepoints for a branch, or None if broad/unknown."""
    for op, av in branch_items:
        if op == _LITERAL_OP:
            return {int(av)}
        if op == _ANY_OP or op == _NOT_LITERAL_OP or op == _CATEGORY_OP:
            return None  # Wildcard / broad class overlaps almost anything
        if op == _IN_OP:
            chars: Set[int] = set()
            for sub_op, sub_av in av:
                if sub_op == _LITERAL_OP:
                    chars.add(int(sub_av))
                elif str(sub_op).endswith("RANGE"):
                    lo, hi = int(sub_av[0]), int(sub_av[1])
                    if hi - lo <= 128:
                        chars.update(range(lo, hi + 1))
                    else:
                        return None
                else:
                    return None
            return chars or None
        if op == _SUBPATTERN_OP:
            return _first_char_set(av[-1])
        if op in _REPEAT_OPS:
            min_rep, _, body = av
            inner = _first_char_set(body)
            if min_rep == 0:
                return None
            return inner
        # Anchors / lookarounds: continue to next item
    return set()


def _has_ambiguous_branch(parsed_items: Iterable[Any]) -> bool:
    """Detect overlapping alternatives inside a repeated group: e.g. `(a|a)+`, `(foo|foobar)+`."""
    for op, av in parsed_items:
        if op == _IN_OP:
            # Python's re._parser folds single-char alternations `(a|a)` into IN([(LITERAL, 97), (LITERAL, 97)])
            seen_in: Set[int] = set()
            for sub_op, sub_av in av:
                if sub_op == _LITERAL_OP:
                    ch = int(sub_av)
                    if ch in seen_in:
                        return True
                    seen_in.add(ch)
        elif op == _BRANCH_OP:
            branches = av[1]
            if len(branches) >= 2 and any(len(br) == 0 for br in branches):
                # Common-prefix-factored alternation inside a repeat, e.g. `(a|aa)+` or `(foo|foobar)+`
                return True
            seen: Set[int] = set()
            for br in branches:
                fset = _first_char_set(br)
                if fset is None:
                    if len(branches) >= 2:
                        return True
                else:
                    if seen & fset:
                        return True
                    seen.update(fset)
        elif op == _SUBPATTERN_OP:
            if _has_ambiguous_branch(av[-1]):
                return True
    return False


def _is_dot_star_like(op: Any, av: Any) -> bool:
    if op not in _REPEAT_OPS or op == _POSSESSIVE_OP:
        return False
    _, max_rep, body = av
    if max_rep != _MAXREPEAT or len(body) != 1:
        return False
    inner_op, _ = body[0]
    return inner_op in (_ANY_OP, _NOT_LITERAL_OP)


def _walk_ast_for_redos(parsed_items: Any) -> Optional[str]:
    wildcard_runs = 0
    prev_was_wildcard = False

    for op, av in parsed_items:
        if _is_dot_star_like(op, av):
            if prev_was_wildcard:
                return "adjacent unbounded wildcards (.*.*) can cause quadratic backtracking"
            wildcard_runs += 1
            prev_was_wildcard = True
        else:
            prev_was_wildcard = False

        if _is_unbounded_or_multi_repeat(op, av):
            body = av[2]
            if _contains_inner_repeat(body):
                return "nested quantifier group (catastrophic backtracking / ReDoS risk)"
            if _has_ambiguous_branch(body):
                return "overlapping alternation inside repeated group (catastrophic backtracking / ReDoS risk)"
            sub_risk = _walk_ast_for_redos(body)
            if sub_risk:
                return sub_risk
        elif op == _SUBPATTERN_OP:
            sub_risk = _walk_ast_for_redos(av[-1])
            if sub_risk:
                return sub_risk
        elif op == _BRANCH_OP:
            for br in av[1]:
                sub_risk = _walk_ast_for_redos(br)
                if sub_risk:
                    return sub_risk

    if wildcard_runs >= 5:
        return f"excessive unbounded wildcards ({wildcard_runs} '.*' segments) risk polynomial backtracking"
    return None


def check_redos_risk(pattern: str) -> Optional[str]:
    """Return a warning message if ``pattern`` has a high ReDoS risk, else None."""
    if not isinstance(pattern, str) or not pattern:
        return None
    if len(pattern) > 2000:
        return f"pattern length ({len(pattern)}) exceeds 2000-char safety limit"
    try:
        parsed = _re_parser.parse(pattern)
    except re.error:
        return None
    return _walk_ast_for_redos(parsed)


def safe_compile(pattern: str, flags: int = 0) -> re.Pattern:
    """Compile ``pattern`` after checking for catastrophic backtracking shapes."""
    risk = check_redos_risk(pattern)
    if risk:
        raise ValueError(f"Unsafe regex rejected: {risk}")
    return re.compile(pattern, flags)


def bounded_regex_search(
    pattern: str,
    lines: Iterable[Tuple[str, str]],
    *,
    flags: int = re.IGNORECASE,
    max_matches: int = 200,
    timeout_seconds: float = 5.0,
) -> Tuple[List[Tuple[int, str, str]], bool]:
    """Search ``(source, line)`` pairs with a strict wall-clock budget.

    Returns ``(matches, timed_out)`` where each match is ``(index, source, line)``.
    """
    rx = safe_compile(pattern, flags)
    deadline = time.monotonic() + max(0.05, float(timeout_seconds))
    out: List[Tuple[int, str, str]] = []
    timed_out = False
    for idx, (src, line) in enumerate(lines):
        if ((idx & 15) == 0 or len(line) > 2048) and time.monotonic() > deadline:
            timed_out = True
            break
        # Cap per-line length scanned to avoid single-line backtracking blowups
        haystack = line[:16384] if len(line) > 16384 else line
        if rx.search(haystack):
            out.append((idx, src, line))
            if len(out) >= max_matches:
                break
    return out, timed_out
