"""
Where-clause expression parser for Sift's detection DSL.

Grammar (recursive descent, no external deps):

    expr        := or_expr
    or_expr     := and_expr ('or' and_expr)*
    and_expr    := not_expr ('and' not_expr)*
    not_expr    := 'not' not_expr | comparison
    comparison  := add_expr (comp_op add_expr | 'matches' regex_lit |
                             'in' atom | 'not' 'in' atom)?
    add_expr    := mul_expr (('+'|'-') mul_expr)*
    mul_expr    := atom (('*'|'/') atom)*
    atom        := number | string | duration | list_lit | field_ref
                 | '(' expr ')'
    number      := digit+ ('.' digit+)?
    duration    := digit+ ('s'|'m'|'h'|'d')
    string      := '"' (\\.|[^"])* '"' | "'" (\\.|[^'])* "'"
    field_ref   := IDENT ('.' IDENT)+ | IDENT
    list_lit    := '[' (atom (',' atom)*)? ']'

Evaluator runs against a context dict. Expressions are pure — no calls,
no assignments, no loops. Compile-time syntax errors include precise
column numbers and "did you mean" hints.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union


# ─────────────────────────────────────────────────────────────────────────────
#  Token types
# ─────────────────────────────────────────────────────────────────────────────

class TokenType:
    NUMBER   = "NUMBER"
    DURATION = "DURATION"
    STRING   = "STRING"
    IDENT    = "IDENT"
    REGEX    = "REGEX"   # only follows `matches`
    OP       = "OP"      # ==, !=, <, >, <=, >=, +, -, *, /
    DOT      = "DOT"
    LPAREN   = "LPAREN"
    RPAREN   = "RPAREN"
    LBRACK   = "LBRACK"
    RBRACK   = "RBRACK"
    COMMA    = "COMMA"
    KW       = "KW"      # and, or, not, in, matches
    EOF      = "EOF"


_KEYWORDS = {"and", "or", "not", "in", "matches", "true", "false"}
_DURATION_SUFFIXES = {"s", "m", "h", "d"}


@dataclass
class Token:
    type: str
    value: Any
    col: int  # 1-based column for error messages
    raw: str = ""


# ─────────────────────────────────────────────────────────────────────────────
#  Errors
# ─────────────────────────────────────────────────────────────────────────────

class WhereParseError(Exception):
    """Raised on a where-expression syntax problem."""

    def __init__(self, message: str, col: int, source: str = "",
                 hint: str = ""):
        self.col = col
        self.source = source
        self.hint = hint
        super().__init__(self._format(message))

    def _format(self, message: str) -> str:
        out = f"column {self.col}: {message}"
        if self.source:
            out += f"\n    {self.source}"
            out += f"\n    {' ' * (self.col - 1)}^"
        if self.hint:
            out += f"\n  hint: {self.hint}"
        return out


# ─────────────────────────────────────────────────────────────────────────────
#  Lexer
# ─────────────────────────────────────────────────────────────────────────────

class Lexer:
    """Hand-rolled lexer. Returns a list of Token objects.

    Special-cases `matches` followed by a regex literal `/.../` — once we
    see `matches`, the next non-whitespace token starts with `/` and
    contains everything up to the matching `/`.
    """

    def __init__(self, source: str):
        self.src = source
        self.pos = 0
        self.tokens: List[Token] = []
        self._after_matches = False

    def lex(self) -> List[Token]:
        while self.pos < len(self.src):
            ch = self.src[self.pos]
            if ch.isspace():
                self.pos += 1
                continue

            col = self.pos + 1

            # `matches /regex/` — special slurp
            if self._after_matches and ch == "/":
                self._read_regex_lit(col)
                self._after_matches = False
                continue

            if ch.isdigit():
                self._read_number(col)
                continue

            if ch.isalpha() or ch == "_":
                self._read_ident_or_kw(col)
                continue

            if ch in ('"', "'"):
                self._read_string(col, ch)
                continue

            if ch in "+-*/":
                # Disambiguate `-` as unary later if needed (parser handles)
                self.tokens.append(Token(TokenType.OP, ch, col, ch))
                self.pos += 1
                continue

            if ch in "<>=!":
                self._read_compare(col)
                continue

            if ch == ".":
                self.tokens.append(Token(TokenType.DOT, ".", col, "."))
                self.pos += 1
                continue
            if ch == "(":
                self.tokens.append(Token(TokenType.LPAREN, "(", col, "("))
                self.pos += 1
                continue
            if ch == ")":
                self.tokens.append(Token(TokenType.RPAREN, ")", col, ")"))
                self.pos += 1
                continue
            if ch == "[":
                self.tokens.append(Token(TokenType.LBRACK, "[", col, "["))
                self.pos += 1
                continue
            if ch == "]":
                self.tokens.append(Token(TokenType.RBRACK, "]", col, "]"))
                self.pos += 1
                continue
            if ch == ",":
                self.tokens.append(Token(TokenType.COMMA, ",", col, ","))
                self.pos += 1
                continue

            raise WhereParseError(
                f"unexpected character {ch!r}", col, self.src,
                hint="valid: identifiers, numbers, strings, "
                     "and/or/not/in/matches, ==/!=/<=/>=/<>/+−*/, ()[]")

        self.tokens.append(Token(TokenType.EOF, None, len(self.src) + 1))
        return self.tokens

    def _read_number(self, col: int) -> None:
        start = self.pos
        while self.pos < len(self.src) and self.src[self.pos].isdigit():
            self.pos += 1
        # Float
        if self.pos < len(self.src) and self.src[self.pos] == ".":
            # Dot-numeric only if followed by digit (else field-ref dot)
            if (self.pos + 1 < len(self.src)
                    and self.src[self.pos + 1].isdigit()):
                self.pos += 1
                while (self.pos < len(self.src)
                       and self.src[self.pos].isdigit()):
                    self.pos += 1
        # Duration suffix
        if (self.pos < len(self.src)
                and self.src[self.pos] in _DURATION_SUFFIXES
                and (self.pos + 1 >= len(self.src)
                     or not self.src[self.pos + 1].isalnum())):
            suffix = self.src[self.pos]
            self.pos += 1
            raw = self.src[start:self.pos]
            num = float(raw[:-1])
            mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[suffix]
            self.tokens.append(
                Token(TokenType.DURATION, num * mult, col, raw))
            return
        raw = self.src[start:self.pos]
        try:
            val = int(raw) if "." not in raw else float(raw)
        except ValueError as e:
            raise WhereParseError(f"invalid number: {raw}", col,
                                  self.src) from e
        self.tokens.append(Token(TokenType.NUMBER, val, col, raw))

    def _read_ident_or_kw(self, col: int) -> None:
        start = self.pos
        while (self.pos < len(self.src)
               and (self.src[self.pos].isalnum() or self.src[self.pos] == "_")):
            self.pos += 1
        raw = self.src[start:self.pos]
        if raw in _KEYWORDS:
            self.tokens.append(Token(TokenType.KW, raw, col, raw))
            if raw == "matches":
                self._after_matches = True
        else:
            self.tokens.append(Token(TokenType.IDENT, raw, col, raw))

    def _read_string(self, col: int, quote: str) -> None:
        self.pos += 1  # skip opening quote
        start = self.pos
        out: List[str] = []
        while self.pos < len(self.src) and self.src[self.pos] != quote:
            ch = self.src[self.pos]
            if ch == "\\" and self.pos + 1 < len(self.src):
                nxt = self.src[self.pos + 1]
                escape = {"n": "\n", "t": "\t", "r": "\r",
                          "\\": "\\", '"': '"', "'": "'"}
                out.append(escape.get(nxt, nxt))
                self.pos += 2
            else:
                out.append(ch)
                self.pos += 1
        if self.pos >= len(self.src):
            raise WhereParseError(
                f"unterminated string starting at column {col}",
                col, self.src,
                hint=f"add a closing {quote}")
        self.pos += 1  # skip closing quote
        self.tokens.append(Token(TokenType.STRING, "".join(out), col,
                                 self.src[start - 1:self.pos]))

    def _read_compare(self, col: int) -> None:
        ch = self.src[self.pos]
        if (self.pos + 1 < len(self.src)
                and self.src[self.pos + 1] == "="):
            op = ch + "="
            self.pos += 2
        else:
            if ch == "!":
                raise WhereParseError(
                    "unexpected '!' (did you mean '!='?)", col, self.src)
            if ch == "=":
                raise WhereParseError(
                    "unexpected single '=' (did you mean '=='?)",
                    col, self.src,
                    hint="use '==' for equality")
            op = ch
            self.pos += 1
        self.tokens.append(Token(TokenType.OP, op, col, op))

    def _read_regex_lit(self, col: int) -> None:
        self.pos += 1  # skip opening /
        start = self.pos
        while self.pos < len(self.src):
            if self.src[self.pos] == "\\" and self.pos + 1 < len(self.src):
                self.pos += 2
                continue
            if self.src[self.pos] == "/":
                break
            self.pos += 1
        if self.pos >= len(self.src):
            raise WhereParseError(
                "unterminated regex literal", col, self.src,
                hint="close with '/'")
        raw_pattern = self.src[start:self.pos]
        self.pos += 1  # skip closing /
        # Compile to validate
        try:
            compiled = re.compile(raw_pattern)
        except re.error as e:
            raise WhereParseError(
                f"invalid regex /{raw_pattern}/: {e}", col, self.src) from e
        self.tokens.append(
            Token(TokenType.REGEX, compiled, col, f"/{raw_pattern}/"))


# ─────────────────────────────────────────────────────────────────────────────
#  AST
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class Node:
    pass


@dataclass
class LiteralNode(Node):
    value: Any
    kind: str   # "number"|"string"|"bool"|"duration"|"list"


@dataclass
class FieldRefNode(Node):
    parts: List[str]   # e.g. ["left", "iface"]


@dataclass
class BinaryNode(Node):
    op: str
    left: Node
    right: Node


@dataclass
class UnaryNode(Node):
    op: str
    operand: Node


@dataclass
class MatchesNode(Node):
    field: Node
    regex: Any   # compiled regex


@dataclass
class InNode(Node):
    needle: Node
    haystack: Node
    negated: bool = False


# ─────────────────────────────────────────────────────────────────────────────
#  Parser
# ─────────────────────────────────────────────────────────────────────────────

class Parser:
    def __init__(self, tokens: List[Token], source: str):
        self.tokens = tokens
        self.source = source
        self.pos = 0

    def peek(self, offset: int = 0) -> Token:
        return self.tokens[min(self.pos + offset, len(self.tokens) - 1)]

    def consume(self, expected_type: Optional[str] = None,
                expected_value: Optional[str] = None) -> Token:
        tok = self.tokens[self.pos]
        if expected_type and tok.type != expected_type:
            raise WhereParseError(
                f"expected {expected_type}, got {tok.type} ({tok.raw!r})",
                tok.col, self.source)
        if expected_value and tok.value != expected_value:
            raise WhereParseError(
                f"expected {expected_value!r}, got {tok.raw!r}",
                tok.col, self.source)
        self.pos += 1
        return tok

    def parse(self) -> Node:
        node = self._parse_or()
        if self.peek().type != TokenType.EOF:
            tok = self.peek()
            raise WhereParseError(
                f"trailing input after expression: {tok.raw!r}",
                tok.col, self.source)
        return node

    def _parse_or(self) -> Node:
        left = self._parse_and()
        while self.peek().type == TokenType.KW and self.peek().value == "or":
            self.consume()
            right = self._parse_and()
            left = BinaryNode("or", left, right)
        return left

    def _parse_and(self) -> Node:
        left = self._parse_not()
        while self.peek().type == TokenType.KW and self.peek().value == "and":
            self.consume()
            right = self._parse_not()
            left = BinaryNode("and", left, right)
        return left

    def _parse_not(self) -> Node:
        if self.peek().type == TokenType.KW and self.peek().value == "not":
            # 'not' could be the start of 'not in', but only after an atom —
            # here it's the prefix logical-not operator
            self.consume()
            return UnaryNode("not", self._parse_not())
        return self._parse_comparison()

    def _parse_comparison(self) -> Node:
        left = self._parse_add()
        tok = self.peek()
        if tok.type == TokenType.OP and tok.value in (
                "==", "!=", "<", ">", "<=", ">="):
            self.consume()
            right = self._parse_add()
            return BinaryNode(tok.value, left, right)
        if tok.type == TokenType.KW and tok.value == "matches":
            self.consume()
            rg = self.consume(TokenType.REGEX)
            return MatchesNode(left, rg.value)
        if tok.type == TokenType.KW and tok.value == "in":
            self.consume()
            haystack = self._parse_atom()
            return InNode(left, haystack, negated=False)
        if tok.type == TokenType.KW and tok.value == "not":
            # could be 'not in'
            if (self.peek(1).type == TokenType.KW
                    and self.peek(1).value == "in"):
                self.consume()  # not
                self.consume()  # in
                haystack = self._parse_atom()
                return InNode(left, haystack, negated=True)
        return left

    def _parse_add(self) -> Node:
        left = self._parse_mul()
        while self.peek().type == TokenType.OP and self.peek().value in (
                "+", "-"):
            op = self.consume().value
            right = self._parse_mul()
            left = BinaryNode(op, left, right)
        return left

    def _parse_mul(self) -> Node:
        left = self._parse_atom()
        while self.peek().type == TokenType.OP and self.peek().value in (
                "*", "/"):
            op = self.consume().value
            right = self._parse_atom()
            left = BinaryNode(op, left, right)
        return left

    def _parse_atom(self) -> Node:
        tok = self.peek()
        if tok.type == TokenType.OP and tok.value == "-":
            self.consume()
            return UnaryNode("-", self._parse_atom())
        if tok.type == TokenType.NUMBER:
            self.consume()
            return LiteralNode(tok.value, "number")
        if tok.type == TokenType.DURATION:
            self.consume()
            return LiteralNode(tok.value, "duration")
        if tok.type == TokenType.STRING:
            self.consume()
            return LiteralNode(tok.value, "string")
        if tok.type == TokenType.KW and tok.value in ("true", "false"):
            self.consume()
            return LiteralNode(tok.value == "true", "bool")
        if tok.type == TokenType.LPAREN:
            self.consume()
            node = self._parse_or()
            self.consume(TokenType.RPAREN)
            return node
        if tok.type == TokenType.LBRACK:
            return self._parse_list_literal()
        if tok.type == TokenType.IDENT:
            return self._parse_field_ref()
        raise WhereParseError(
            f"expected an expression, got {tok.raw!r}",
            tok.col, self.source,
            hint="at this position you can write a number, string, "
                 "duration, identifier, list, or '('-expression")

    def _parse_field_ref(self) -> Node:
        first = self.consume(TokenType.IDENT)
        parts = [first.value]
        while self.peek().type == TokenType.DOT:
            self.consume(TokenType.DOT)
            ident = self.consume(TokenType.IDENT)
            parts.append(ident.value)
        return FieldRefNode(parts)

    def _parse_list_literal(self) -> Node:
        self.consume(TokenType.LBRACK)
        items: List[Node] = []
        if self.peek().type != TokenType.RBRACK:
            items.append(self._parse_atom())
            while self.peek().type == TokenType.COMMA:
                self.consume()
                items.append(self._parse_atom())
        self.consume(TokenType.RBRACK)
        return LiteralNode(items, "list")


# ─────────────────────────────────────────────────────────────────────────────
#  Public API
# ─────────────────────────────────────────────────────────────────────────────

def parse_where(source: str) -> Node:
    """Parse a where-clause string into an AST. Raises WhereParseError on
    any syntax problem.
    """
    if not source or not source.strip():
        raise WhereParseError("empty expression", 1, source)
    tokens = Lexer(source).lex()
    return Parser(tokens, source).parse()


def collect_field_refs(node: Node) -> List[List[str]]:
    """Walk the AST and return all field-ref dotted paths. Used by the
    linter to validate that referenced fields exist in the surrounding
    detection's `extract:` blocks.
    """
    out: List[List[str]] = []
    if isinstance(node, FieldRefNode):
        out.append(node.parts)
    elif isinstance(node, BinaryNode):
        out.extend(collect_field_refs(node.left))
        out.extend(collect_field_refs(node.right))
    elif isinstance(node, UnaryNode):
        out.extend(collect_field_refs(node.operand))
    elif isinstance(node, MatchesNode):
        out.extend(collect_field_refs(node.field))
    elif isinstance(node, InNode):
        out.extend(collect_field_refs(node.needle))
        out.extend(collect_field_refs(node.haystack))
    elif isinstance(node, LiteralNode) and node.kind == "list":
        for item in node.value:
            out.extend(collect_field_refs(item))
    return out


# ─────────────────────────────────────────────────────────────────────────────
#  Evaluator (used by the engine, also useful for lint --eval testing)
# ─────────────────────────────────────────────────────────────────────────────

def evaluate(node: Node, context: Dict[str, Any]) -> Any:
    """Evaluate an AST against a context dict. Field references like
    `left.iface` are resolved as `context["left"]["iface"]`.
    """
    if isinstance(node, LiteralNode):
        if node.kind == "list":
            return [evaluate(it, context) for it in node.value]
        return node.value
    if isinstance(node, FieldRefNode):
        cur: Any = context
        for part in node.parts:
            if isinstance(cur, dict):
                cur = cur.get(part)
            else:
                cur = getattr(cur, part, None)
            if cur is None:
                return None
        return cur
    if isinstance(node, BinaryNode):
        l = evaluate(node.left, context)
        r = evaluate(node.right, context)
        # Timestamp arithmetic: `right.ts - left.ts` yields a timedelta;
        # duration literals parse to seconds (numbers). Coerce timedeltas
        # to float seconds so comparisons and arithmetic against numbers
        # work instead of raising TypeError (which _safe_eval would have
        # silently swallowed as False — the never-fires failure mode).
        import datetime as _dt
        if isinstance(l, _dt.timedelta):
            l = l.total_seconds()
        if isinstance(r, _dt.timedelta):
            r = r.total_seconds()
        # datetime minus datetime → seconds (so the result composes with
        # numeric comparisons in the same expression)
        if (node.op == "-" and isinstance(l, _dt.datetime)
                and isinstance(r, _dt.datetime)):
            return (l - r).total_seconds()
        # String/number coercion: extract/extract_record yield STRINGS.
        # '250' > 100 raised TypeError and the match was silently dropped,
        # so every numeric where-clause over extracted fields was dead.
        # When one side is numeric and the other a numeric-looking string,
        # compare numerically.
        if node.op in ("<", "<=", ">", ">=", "==", "!=", "+", "-", "*", "/"):
            def _coerce(a, b):
                if isinstance(a, str) and isinstance(b, (int, float)):
                    try:
                        return float(a), b
                    except ValueError:
                        return a, b
                if isinstance(b, str) and isinstance(a, (int, float)):
                    try:
                        return a, float(b)
                    except ValueError:
                        return a, b
                return a, b
            l, r = _coerce(l, r)
        if node.op == "and":
            return bool(l) and bool(r)
        if node.op == "or":
            return bool(l) or bool(r)
        if node.op == "==":
            return l == r
        if node.op == "!=":
            return l != r
        if node.op == "<":
            return l is not None and r is not None and l < r
        if node.op == "<=":
            return l is not None and r is not None and l <= r
        if node.op == ">":
            return l is not None and r is not None and l > r
        if node.op == ">=":
            return l is not None and r is not None and l >= r
        if node.op == "+":
            return (l + r) if (l is not None and r is not None) else None
        if node.op == "-":
            return (l - r) if (l is not None and r is not None) else None
        if node.op == "*":
            return (l * r) if (l is not None and r is not None) else None
        if node.op == "/":
            return (l / r) if (l is not None and r not in (None, 0)) else None
        raise ValueError(f"unknown binary op: {node.op}")
    if isinstance(node, UnaryNode):
        v = evaluate(node.operand, context)
        if node.op == "not":
            return not bool(v)
        if node.op == "-":
            return (-v) if v is not None else None
        raise ValueError(f"unknown unary op: {node.op}")
    if isinstance(node, MatchesNode):
        v = evaluate(node.field, context)
        if v is None:
            return False
        return bool(node.regex.search(str(v)))
    if isinstance(node, InNode):
        needle = evaluate(node.needle, context)
        haystack = evaluate(node.haystack, context)
        if haystack is None:
            return False
        result = needle in haystack
        return not result if node.negated else result
    raise ValueError(f"unknown node type: {type(node).__name__}")
