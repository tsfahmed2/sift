"""
Sigma YAML rule importer / translator into Sift's typed ``detect:`` DSL.

Supported Sigma Subset:
  - Single-event Boolean ``condition`` expressions with ``and``, ``or``, ``not``,
    parentheses ``( ... )``, and selection quantifiers ``1 of <pattern|them>`` /
    ``all of <pattern|them>`` (standard precedence: ``not`` > ``and`` > ``or``).
    Negation is derived strictly from ``not`` operators in the parsed condition
    expression — never inferred from selection names such as ``filter*``.
  - Selection definitions:
      * Keyword lists (``['kw1', 'kw2']``) — ``OR`` across entries.
      * Lists of field mappings (``[{FieldA: 'x'}, {FieldB: 'y'}]``) — ``OR`` across mappings.
      * Field mappings (``{FieldA: 'x', FieldB: ['y', 'z']}``) — ``AND`` across keys,
        ``OR`` across list values (or ``AND`` when ``|all`` modifier is present).
  - Wildcards & escaping: Sigma ``*`` (``[^\\n]*``), ``?`` (``[^\\n]``), and
    escaped ``\\*``, ``\\?``, ``\\\\``.
  - Field modifiers: ``contains``, ``startswith``, ``endswith``, ``all``, ``re``.
    Unqualified keyword lists and ``Message``/``msg``/``raw``/``keywords`` fields
    match directly against the log record; named fields match ``field=val`` /
    ``"field": "val"`` / ``field: val`` representations.
  - Temporal count bursts: ``<boolean_expr> | count() >= N`` or ``| count() > N``
    paired with ``timeframe: <duration>`` (e.g. ``30s``, ``2m``, ``1h``, ``1d``),
    lowered to ``detect.burst``.

Explicitly Rejected Constructs (raises ``ValueError``; CLI exits nonzero):
  - Unsupported field modifiers (e.g. ``cidr``, ``base64``, ``base64offset``,
    ``windash``, ``wide``, ``expand``, ``fieldref``, ``exists``, ``cased``,
    numeric comparators) or conflicting match modifiers (e.g. ``re|contains``).
  - Null field existence checks (``Field: null``).
  - Grouped or field-cardinality aggregations (``count(Field)``, ``by Field``,
    ``sum``, ``min``, ``max``, ``avg``), upper-bound count comparisons (``<``,
    ``<=``, ``==``, ``!=``), ``near`` temporal joins, ``timeframe`` without
    ``| count()`` (or ``| count()`` without ``timeframe``), ``N of`` quantifiers
    for ``N >= 2``, multiple ``condition`` strings, and ungrounded pure-negation
    branches.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

import yaml

from .detection_dsl.schema import DetectionValidator, parse_duration_seconds

_SIGMA_LEVEL_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "informational": "INFO",
    "info": "INFO",
}

_SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "all", "re"}
_EXCLUSIVE_MATCH_MODS = {"contains", "startswith", "endswith", "re"}
_MESSAGE_FIELDS = {"", "keywords", "message", "msg", "raw"}
_FIELD_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_LEADING_TS_PREFIX = (
    r"(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:\([+-]\d{2}:?\d{2}\)|Z|[+-]\d{2}:?\d{2})?\s+)?"
)


# ─────────────────────────────────────────────────────────────────────────────
#  Boolean AST nodes
# ─────────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class _RegexLeaf:
    pattern: str


@dataclass(frozen=True)
class _AndNode:
    children: Tuple["BoolNode", ...]


@dataclass(frozen=True)
class _OrNode:
    children: Tuple["BoolNode", ...]


@dataclass(frozen=True)
class _NotNode:
    child: "BoolNode"


BoolNode = Union[_RegexLeaf, _AndNode, _OrNode, _NotNode]


def _make_and(items: Sequence[BoolNode]) -> BoolNode:
    flat: List[BoolNode] = []
    for it in items:
        if isinstance(it, _AndNode):
            flat.extend(it.children)
        else:
            flat.append(it)
    if not flat:
        raise ValueError("Empty AND conjunction in Sigma AST")
    if len(flat) == 1:
        return flat[0]
    return _AndNode(tuple(flat))


def _make_or(items: Sequence[BoolNode]) -> BoolNode:
    flat: List[BoolNode] = []
    for it in items:
        if isinstance(it, _OrNode):
            flat.extend(it.children)
        else:
            flat.append(it)
    if not flat:
        raise ValueError("Empty OR disjunction in Sigma AST")
    if len(flat) == 1:
        return flat[0]
    return _OrNode(tuple(flat))


def _make_not(child: BoolNode) -> BoolNode:
    if isinstance(child, _NotNode):
        return child.child
    return _NotNode(child)


# ─────────────────────────────────────────────────────────────────────────────
#  Sigma wildcard & selection translation
# ─────────────────────────────────────────────────────────────────────────────

def _sigma_wildcard_to_regex(val: str) -> str:
    """Translate Sigma ``*`` / ``?`` wildcards (with ``\\*``, ``\\?``, ``\\\\`` escapes) to Python regex."""
    out: List[str] = []
    i = 0
    n = len(val)
    while i < n:
        ch = val[i]
        if ch == "\\" and i + 1 < n and val[i + 1] in ("*", "?", "\\"):
            out.append(re.escape(val[i + 1]))
            i += 2
        elif ch == "*":
            out.append(r"[^\n]*")
            i += 1
        elif ch == "?":
            out.append(r"[^\n]")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    return "".join(out)


def _compile_scalar_pattern(field: str, mods: set[str], raw_scalar: Any) -> str:
    if raw_scalar is None:
        raise ValueError(
            f"Unsupported null value on Sigma field {field or '<keyword>'!r}: "
            "null/field-existence checks cannot be represented faithfully on text log lines"
        )
    if isinstance(raw_scalar, (dict, list)):
        raise ValueError(
            f"Unsupported nested container inside value for Sigma field {field or '<keyword>'!r}"
        )
    v = str(raw_scalar)
    is_msg = field.lower() in _MESSAGE_FIELDS

    if "re" in mods:
        try:
            re.compile(v)
        except re.error as exc:
            raise ValueError(f"Invalid regular expression {v!r} on Sigma field {field or '<keyword>'!r}: {exc}") from exc
        if is_msg:
            return v
        f_esc = re.escape(field)
        return rf"(?:[\"']?{f_esc}[\"']?\s*[:=]\s*[\"']?(?:{v}))"

    w_pat = _sigma_wildcard_to_regex(v)
    if is_msg:
        if "startswith" in mods:
            return rf"^{_LEADING_TS_PREFIX}{w_pat}"
        if "endswith" in mods:
            return rf"{w_pat}\s*$"
        # Plain keyword or Message|contains
        return w_pat

    f_esc = re.escape(field)
    key_prefix = rf"(?:^|(?<=[\s{{,;]))[\"']?{f_esc}[\"']?\s*[:=]\s*"
    if "startswith" in mods:
        return rf"{key_prefix}(?:\"{w_pat}|'{w_pat}|(?![\"']){w_pat})"
    if "endswith" in mods:
        return (
            rf"{key_prefix}(?:\"[^\r\n\"]*?{w_pat}\"|"
            rf"'[^\r\n']*?{w_pat}'|"
            rf"(?![\"'])[^\r\n\s,;}}]*?{w_pat}(?=[\s,;}}]|$))"
        )
    if "contains" in mods:
        return (
            rf"{key_prefix}(?:\"[^\r\n\"]*?{w_pat}[^\r\n\"]*\"|"
            rf"'[^\r\n']*?{w_pat}[^\r\n']*'|"
            rf"(?![\"'])[^\r\n\s,;}}]*?{w_pat})"
        )
    # Exact field value match (wildcards inside w_pat still honored)
    return (
        rf"{key_prefix}(?:\"{w_pat}\"|"
        rf"'{w_pat}'|"
        rf"(?![\"']){w_pat}(?=[\s,;}}]|$))"
    )


def _selection_entry_to_ast(sel_name: str, key: Optional[str], raw_val: Any) -> BoolNode:
    if key is None:
        vals = raw_val if isinstance(raw_val, list) else [raw_val]
        if not vals:
            raise ValueError(f"Sigma selection {sel_name!r} contains an empty keyword list")
        leaves = [_RegexLeaf(_compile_scalar_pattern("", set(), v)) for v in vals]
        return _make_or(leaves)

    parts = str(key).split("|")
    field = parts[0].strip()
    raw_mods = parts[1:]
    if not field and raw_mods:
        raise ValueError(f"Sigma selection {sel_name!r} has empty field name before modifier in {key!r}")
    if any(not m.strip() for m in raw_mods):
        raise ValueError(f"Sigma selection {sel_name!r} has empty pipe modifier in {key!r}")
    if field and field.lower() not in _MESSAGE_FIELDS and not _FIELD_NAME_RE.match(field):
        raise ValueError(f"Unsupported or ambiguous Sigma field identifier {field!r} in selection {sel_name!r}")

    mods = {m.strip().lower() for m in raw_mods}
    unknown_mods = mods - _SUPPORTED_MODIFIERS
    if unknown_mods:
        raise ValueError(
            f"Unsupported Sigma modifier(s) {sorted(unknown_mods)} on {key!r} in selection {sel_name!r} "
            f"(supported: {sorted(_SUPPORTED_MODIFIERS)})"
        )
    exclusive_used = mods & _EXCLUSIVE_MATCH_MODS
    if len(exclusive_used) > 1:
        raise ValueError(
            f"Conflicting Sigma match modifiers {sorted(exclusive_used)} on {key!r} in selection {sel_name!r}"
        )

    if raw_val is None:
        raise ValueError(
            f"Unsupported null value on Sigma field {key!r} in selection {sel_name!r}"
        )
    vals = raw_val if isinstance(raw_val, list) else [raw_val]
    if not vals:
        raise ValueError(f"Empty value list on Sigma field {key!r} in selection {sel_name!r}")

    leaves = [_RegexLeaf(_compile_scalar_pattern(field, mods, v)) for v in vals]
    if "all" in mods:
        return _make_and(leaves)
    return _make_or(leaves)


def _selection_block_to_ast(sel_name: str, sel: Any) -> BoolNode:
    if sel is None:
        raise ValueError(f"Sigma selection {sel_name!r} cannot be null")
    if isinstance(sel, list):
        if not sel:
            raise ValueError(f"Sigma selection {sel_name!r} cannot be an empty list")
        branches: List[BoolNode] = []
        for item in sel:
            if isinstance(item, dict):
                branches.append(_selection_block_to_ast(sel_name, item))
            elif isinstance(item, list):
                raise ValueError(f"Nested list inside Sigma selection {sel_name!r} is not valid Sigma syntax")
            else:
                branches.append(_selection_entry_to_ast(sel_name, None, item))
        return _make_or(branches)
    if isinstance(sel, dict):
        if not sel:
            raise ValueError(f"Sigma selection {sel_name!r} cannot be an empty mapping")
        conjuncts = [_selection_entry_to_ast(sel_name, str(k), v) for k, v in sel.items()]
        return _make_and(conjuncts)
    if isinstance(sel, (str, int, float, bool)):
        return _selection_entry_to_ast(sel_name, None, sel)
    raise ValueError(f"Unsupported type {type(sel).__name__} for Sigma selection {sel_name!r}")


# ─────────────────────────────────────────────────────────────────────────────
#  Condition Tokenizer & Recursive-Descent Parser
# ─────────────────────────────────────────────────────────────────────────────

_TOKEN_RE = re.compile(
    r"\s*(?:(\()|(\))|([A-Za-z0-9_*.-]+)|(.))"
)

_AGG_RE = re.compile(
    r"^count\(\s*([^)]*?)\s*\)(?:\s+by\s+(.+?))?\s*(>=|>|<=|<|==|=|!=)\s*(\d+)\s*$",
    re.IGNORECASE,
)


def _split_top_level_pipe(condition: str) -> Tuple[str, Optional[str]]:
    """Split ``<bool_expr> | <agg_expr>`` at top-level (outside parentheses)."""
    depth = 0
    pipes: List[int] = []
    for idx, ch in enumerate(condition):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                raise ValueError(f"Unbalanced closing parenthesis ')' in Sigma condition: {condition!r}")
        elif ch == "|" and depth == 0:
            pipes.append(idx)
    if depth != 0:
        raise ValueError(f"Unbalanced opening parenthesis '(' in Sigma condition: {condition!r}")
    if len(pipes) > 1:
        raise ValueError(f"Unsupported chained pipe stages in Sigma condition: {condition!r}")
    if not pipes:
        return condition.strip(), None
    p = pipes[0]
    left = condition[:p].strip()
    right = condition[p + 1:].strip()
    if not left or not right:
        raise ValueError(f"Malformed pipe expression in Sigma condition: {condition!r}")
    return left, right


def _tokenize_bool_condition(expr: str) -> List[Tuple[str, str]]:
    raw_tokens: List[Tuple[str, str]] = []
    pos = 0
    n = len(expr)
    while pos < n:
        m = _TOKEN_RE.match(expr, pos)
        if not m:
            raise ValueError(f"Unexpected syntax at offset {pos} in Sigma condition: {expr!r}")
        pos = m.end()
        lp, rp, word, bad = m.groups()
        if bad is not None:
            raise ValueError(f"Unsupported operator or character {bad!r} in Sigma condition: {expr!r}")
        if lp:
            raw_tokens.append(("LPAREN", "("))
        elif rp:
            raw_tokens.append(("RPAREN", ")"))
        elif word:
            low = word.lower()
            if low == "and":
                raw_tokens.append(("AND", word))
            elif low == "or":
                raw_tokens.append(("OR", word))
            elif low == "not":
                raw_tokens.append(("NOT", word))
            elif low == "near":
                raise ValueError("Unsupported Sigma 'near' temporal correlation operator")
            else:
                raw_tokens.append(("WORD", word))
    return raw_tokens


class _ConditionParser:
    def __init__(
        self,
        tokens: List[Tuple[str, str]],
        selections: Dict[str, BoolNode],
        selection_order: List[str],
    ) -> None:
        self.tokens = tokens
        self.pos = 0
        self.selections = selections
        self.selection_order = selection_order

    def _peek(self) -> Optional[Tuple[str, str]]:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _consume(self) -> Tuple[str, str]:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> BoolNode:
        if not self.tokens:
            raise ValueError("Sigma detection 'condition' cannot be empty")
        node = self._parse_or()
        if self.pos < len(self.tokens):
            rem = " ".join(v for _, v in self.tokens[self.pos:])
            raise ValueError(f"Unexpected trailing tokens in Sigma condition: {rem!r}")
        return node

    def _parse_or(self) -> BoolNode:
        items = [self._parse_and()]
        while (tok := self._peek()) is not None and tok[0] == "OR":
            self._consume()
            items.append(self._parse_and())
        return _make_or(items)

    def _parse_and(self) -> BoolNode:
        items = [self._parse_not()]
        while (tok := self._peek()) is not None and tok[0] == "AND":
            self._consume()
            items.append(self._parse_not())
        return _make_and(items)

    def _parse_not(self) -> BoolNode:
        tok = self._peek()
        if tok is not None and tok[0] == "NOT":
            self._consume()
            return _make_not(self._parse_not())
        return self._parse_primary()

    def _parse_primary(self) -> BoolNode:
        tok = self._peek()
        if tok is None:
            raise ValueError("Unexpected end of Sigma condition (missing operand)")
        kind, val = tok
        if kind == "LPAREN":
            self._consume()
            inner = self._parse_or()
            close = self._peek()
            if close is None or close[0] != "RPAREN":
                raise ValueError("Missing closing ')' in Sigma condition")
            self._consume()
            return inner
        if kind != "WORD":
            raise ValueError(f"Expected selection identifier or '(' in Sigma condition, got {val!r}")

        # Check for quantifier: `<quant> of <target>`
        next_tok = self.tokens[self.pos + 1] if (self.pos + 1) < len(self.tokens) else None
        if next_tok is not None and next_tok[0] == "WORD" and next_tok[1].lower() == "of":
            q_word = val.lower()
            self._consume()  # quant
            self._consume()  # 'of'
            target_tok = self._peek()
            if target_tok is None or target_tok[0] != "WORD":
                raise ValueError(f"Expected selection pattern or 'them' after '{val} of'")
            target = self._consume()[1]
            if q_word not in ("1", "any", "all"):
                raise ValueError(
                    f"Unsupported Sigma quantifier '{val} of {target}': "
                    "only '1 of' / 'any of' and 'all of' are supported"
                )
            if target.lower() == "them":
                matched_names = [n for n in self.selection_order if not n.startswith("_")]
            else:
                if "*" not in target and "?" not in target:
                    raise ValueError(
                        f"Sigma '{val} of {target}' requires 'them' or a wildcard selection pattern (e.g. '{target}*')"
                    )
                matched_names = [n for n in self.selection_order if fnmatch.fnmatchcase(n, target)]
            if not matched_names:
                raise ValueError(f"Sigma quantifier '{val} of {target}' matched zero defined selections")
            nodes = [self.selections[n] for n in matched_names]
            return _make_all_or_any(q_word, nodes)

        # Plain selection identifier
        self._consume()
        if "*" in val or "?" in val:
            raise ValueError(
                f"Wildcard selection pattern {val!r} requires '1 of {val}' or 'all of {val}' quantifier"
            )
        if val not in self.selections:
            raise ValueError(f"Sigma condition references undefined selection {val!r}")
        return self.selections[val]


def _make_all_or_any(q_word: str, nodes: Sequence[BoolNode]) -> BoolNode:
    if q_word == "all":
        return _make_and(nodes)
    return _make_or(nodes)


# ─────────────────────────────────────────────────────────────────────────────
#  AST Grounding Check & Sift DSL Lowering
# ─────────────────────────────────────────────────────────────────────────────

def _is_positively_grounded(node: BoolNode) -> bool:
    """Every valid match branch must require at least one positive selection
    so a rule never degenerates into matching the complement of a filter across
    all log lines."""
    if isinstance(node, _RegexLeaf):
        return True
    if isinstance(node, _NotNode):
        return False
    if isinstance(node, _AndNode):
        return any(_is_positively_grounded(c) for c in node.children)
    if isinstance(node, _OrNode):
        return all(_is_positively_grounded(c) for c in node.children)
    return False


def _negated_node_to_not_items(neg_child: BoolNode) -> List[Union[str, Dict[str, Any]]]:
    """Lower ``NOT(neg_child)`` into items for Sift's ``not_any_of`` list.
    By De Morgan's law, ``NOT(A OR B)`` flattens directly to ``not_any_of: [A, B]``."""
    if isinstance(neg_child, _RegexLeaf):
        return [neg_child.pattern]
    if isinstance(neg_child, _OrNode):
        items: List[Union[str, Dict[str, Any]]] = []
        for sub in neg_child.children:
            items.extend(_negated_node_to_not_items(sub))
        return items
    return [_ast_to_clause_dict(neg_child)]


def _ast_to_clause_dict(node: BoolNode) -> Dict[str, Any]:
    """Lower any ``BoolNode`` into a Sift ``match`` / nested boolean clause dict."""
    if isinstance(node, _RegexLeaf):
        return {"any_of": [node.pattern]}

    if isinstance(node, _NotNode):
        return {"not_any_of": _negated_node_to_not_items(node.child)}

    if isinstance(node, _OrNode):
        or_items: List[Union[str, Dict[str, Any]]] = []
        for ch in node.children:
            if isinstance(ch, _RegexLeaf):
                or_items.append(ch.pattern)
            else:
                or_items.append(_ast_to_clause_dict(ch))
        return {"any_of": or_items}

    if isinstance(node, _AndNode):
        pos_children = [ch for ch in node.children if not isinstance(ch, _NotNode)]
        neg_children = [ch.child for ch in node.children if isinstance(ch, _NotNode)]
        not_items: List[Union[str, Dict[str, Any]]] = []
        for nc in neg_children:
            not_items.extend(_negated_node_to_not_items(nc))

        if len(pos_children) == 1 and not isinstance(pos_children[0], _AndNode):
            base = dict(_ast_to_clause_dict(pos_children[0]))
            if not_items:
                existing_not = list(base.get("not_any_of") or [])
                base["not_any_of"] = existing_not + not_items
            return base

        all_items: List[Union[str, Dict[str, Any]]] = []
        for pch in pos_children:
            if isinstance(pch, _RegexLeaf):
                all_items.append(pch.pattern)
            else:
                all_items.append(_ast_to_clause_dict(pch))
        clause: Dict[str, Any] = {}
        if all_items:
            clause["all_of"] = all_items
        if not_items:
            clause["not_any_of"] = not_items
        return clause

    raise TypeError(f"Unexpected AST node: {node!r}")


# ─────────────────────────────────────────────────────────────────────────────
#  Public Conversion Entry Points
# ─────────────────────────────────────────────────────────────────────────────

def convert_sigma_rule(
    sigma: Dict[str, Any],
    *,
    id_prefix: str = "SIGMA",
    index: int = 1,
    sources: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Convert a parsed Sigma rule dictionary into a schema-validated Sift DSL rule."""
    if not isinstance(sigma, dict) or "detection" not in sigma:
        raise ValueError("Invalid Sigma rule: missing 'detection' mapping")

    if sigma.get("correlation"):
        raise ValueError("Unsupported Sigma multi-rule 'correlation:' document")

    raw_id = str(sigma.get("id") or "").strip()
    if raw_id and re.match(r"^[A-Z][A-Z0-9_-]{1,18}$", raw_id):
        rule_id = raw_id
    elif raw_id:
        rule_id = f"{id_prefix}-{raw_id[:8].upper()}"
    else:
        rule_id = f"{id_prefix}-{index:03d}"

    title = str(sigma.get("title") or rule_id).strip()
    sev_raw = str(sigma.get("level") or "medium").lower()
    if sev_raw not in _SIGMA_LEVEL_MAP:
        raise ValueError(f"Invalid Sigma level {sigma.get('level')!r} in rule {title!r}")
    sev = _SIGMA_LEVEL_MAP[sev_raw]

    logs = sigma.get("logsource") if isinstance(sigma.get("logsource"), dict) else {}
    cat_parts = [str(logs.get(k)) for k in ("product", "service", "category") if logs.get(k)]
    category = "/".join(cat_parts) if cat_parts else "Security"
    desc = str(sigma.get("description") or f"Imported Sigma rule: {title}").strip()

    det_map = sigma["detection"]
    if not isinstance(det_map, dict):
        raise ValueError("Sigma 'detection' block must be a mapping")

    if "condition" not in det_map or det_map["condition"] is None:
        raise ValueError(f"Sigma rule {title!r} is missing required 'detection.condition'")
    raw_cond = det_map["condition"]
    if isinstance(raw_cond, list):
        if len(raw_cond) != 1 or not isinstance(raw_cond[0], str):
            raise ValueError(
                f"Sigma rule {title!r} defines multiple condition expressions; "
                "split multi-condition Sigma rules before conversion"
            )
        condition = raw_cond[0].strip()
    elif isinstance(raw_cond, str):
        condition = raw_cond.strip()
    else:
        raise ValueError(f"Sigma 'detection.condition' must be a string, got {type(raw_cond).__name__}")
    if not condition:
        raise ValueError(f"Sigma rule {title!r} has an empty 'detection.condition'")

    raw_tf = det_map.get("timeframe")
    timeframe = ""
    if raw_tf is not None:
        timeframe = str(raw_tf).strip()
        if not timeframe or parse_duration_seconds(timeframe) is None:
            raise ValueError(
                f"Invalid Sigma timeframe {raw_tf!r} in rule {title!r} "
                "(expected duration such as '30s', '2m', '1h', or '1d')"
            )

    selections: Dict[str, BoolNode] = {}
    selection_order: List[str] = []
    for name, block in det_map.items():
        if name in ("condition", "timeframe"):
            continue
        sel_name = str(name).strip()
        if not sel_name or sel_name.lower() in ("and", "or", "not", "of", "them", "near"):
            raise ValueError(f"Reserved or empty Sigma selection identifier {name!r}")
        selections[sel_name] = _selection_block_to_ast(sel_name, block)
        selection_order.append(sel_name)

    if not selections:
        raise ValueError(f"Sigma rule {title!r} defines no detection selections")

    bool_part, agg_part = _split_top_level_pipe(condition)
    tokens = _tokenize_bool_condition(bool_part)
    ast_root = _ConditionParser(tokens, selections, selection_order).parse()

    if not _is_positively_grounded(ast_root):
        raise ValueError(
            f"Sigma rule {title!r} condition {bool_part!r} is not positively grounded "
            "(every OR branch must require at least one positive selection)"
        )

    burst_threshold: Optional[int] = None
    if agg_part is not None:
        if re.match(r"^near\b", agg_part, re.IGNORECASE):
            raise ValueError(f"Unsupported Sigma 'near' aggregation in rule {title!r}")
        m_agg = _AGG_RE.match(agg_part)
        if not m_agg:
            raise ValueError(
                f"Unsupported Sigma aggregation expression '| {agg_part}' in rule {title!r}; "
                "only '| count() >= N' and '| count() > N' are supported"
            )
        cnt_field, grp_field, op, num_str = m_agg.groups()
        if (cnt_field and cnt_field.strip()) or (grp_field and grp_field.strip()):
            raise ValueError(
                f"Unsupported Sigma field/grouped aggregation '| {agg_part}' in rule {title!r}: "
                "field-cardinality and 'by <field>' grouping are not supported"
            )
        if op not in (">=", ">"):
            raise ValueError(
                f"Unsupported Sigma count operator {op!r} in '| {agg_part}' (only '>=' and '>' are supported)"
            )
        raw_n = int(num_str)
        burst_threshold = raw_n if op == ">=" else (raw_n + 1)
        if burst_threshold < 1:
            raise ValueError(f"Sigma count burst threshold must be >= 1, got {burst_threshold}")
        if not timeframe:
            raise ValueError(
                f"Sigma count aggregation '| {agg_part}' in rule {title!r} requires an explicit 'timeframe:' duration"
            )
    elif timeframe:
        raise ValueError(
            f"Sigma rule {title!r} specifies 'timeframe: {timeframe}' without a '| count() >= N' aggregation"
        )

    match_block = _ast_to_clause_dict(ast_root)
    if sources:
        match_block["sources"] = list(sources)

    if burst_threshold is not None:
        detect_spec: Dict[str, Any] = {
            "burst": {
                "match": match_block,
                "threshold": burst_threshold,
                "window": timeframe,
            }
        }
    else:
        detect_spec = {"match": match_block}

    fps = sigma.get("falsepositives")
    fixes: List[str] = [
        f"Investigate matched telemetry events for Sigma rule '{title}'.",
    ]
    if isinstance(fps, list) and fps:
        fixes.append("Known benign contexts to verify: " + "; ".join(str(x) for x in fps[:4]))

    rule: Dict[str, Any] = {
        "id": rule_id,
        "name": title,
        "severity": sev,
        "category": category,
        "description": desc,
        "detect": detect_spec,
        "fixes": fixes,
    }
    refs = sigma.get("references")
    if isinstance(refs, list) and refs:
        rule["references"] = [
            {"title": f"Reference {i + 1}", "url": str(u)}
            for i, u in enumerate(refs[:5])
            if isinstance(u, str) and u.startswith(("http://", "https://"))
        ]
        if not rule["references"]:
            rule.pop("references", None)

    issues = DetectionValidator(rule).validate()
    if issues:
        formatted = "; ".join(f"{iss.code} ({iss.field_path}): {iss.message}" for iss in issues)
        raise ValueError(f"Converted Sigma rule {rule_id!r} failed Sift DSL schema validation: {formatted}")
    return rule


def convert_sigma_yaml(
    sigma_yaml_text: str,
    *,
    id_prefix: str = "SIGMA",
    sources: Optional[Sequence[str]] = None,
) -> str:
    """Convert one or more YAML documents containing Sigma rules into Sift DSL YAML.

    Fails atomically with ``ValueError`` (emitting no partial output) if any
    document in the stream is malformed or uses unsupported Sigma constructs.
    """
    if not isinstance(sigma_yaml_text, str) or not sigma_yaml_text.strip():
        raise ValueError("Input Sigma YAML text is empty")
    try:
        raw_docs = [d for d in yaml.safe_load_all(sigma_yaml_text) if d is not None]
    except yaml.YAMLError as exc:
        raise ValueError(f"Malformed Sigma YAML: {exc}") from exc

    if not raw_docs:
        raise ValueError("No Sigma rule documents found in input YAML")

    converted: List[Dict[str, Any]] = []
    for idx, doc in enumerate(raw_docs):
        if not isinstance(doc, dict) or "detection" not in doc:
            raise ValueError(
                f"YAML document #{idx + 1} is not a valid Sigma rule mapping with 'detection:'"
            )
        converted.append(
            convert_sigma_rule(doc, id_prefix=id_prefix, index=idx + 1, sources=sources)
        )
    return yaml.safe_dump(converted, sort_keys=False, allow_unicode=True)
