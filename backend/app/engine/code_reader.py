"""Reads what a snippet in *any* programming language would put together, without running it.

There are thousands of languages, but a text can only be hidden in a few ways: string pieces that
are glued together, numbers that stand for characters, a reversed or shifted text, or an encoding.
Those look alike everywhere ("a" + "b", "a" . "b", "a" .. "b", "$a$b", [72, 105], ...), so this
module reads string pieces, variables, lists and character codes, and ignores the grammar.

It is deliberately approximate. When the output of a program cannot be followed, the snippet is
reported as unresolved and the caller decides (see pipeline.py: obeying unreadable code is refused).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from app.engine.code_eval import GAP, MAX_TEXT, UNKNOWN, decode_text, percent_format, safe_format
from app.engine.normalizer import word_hit_rate

MAX_TOKENS = 4_000
MAX_NESTING = 30
MAX_LIST = 2_000
MAX_OPEN_ENDED = 40  # quotes or comments that never close: each makes the tokenizer scan to the end

_TOKEN = re.compile(
    r"""(?P<comment>/\*.*?\*/|//[^\n]*|^[ \t]*(?:\#(?!\{)|--)[^\n]*|<\?(?:php|=)?|\?>)
    |(?P<str>[@$]{0,2}(?:\b[fFrRbBuUcLs]{1,2})?(?:\"\"\".*?\"\"\"|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`))
    |(?P<num>0[xX][0-9a-fA-F]+|0[bB][01]+|\d+(?:\.\d+)?)[uUlLfF]?\d{0,2}\b
    |(?P<id>[$@%]?[A-Za-z_]\w*(?:(?:\.|::|->|\?\.)[A-Za-z_]\w*)*!?|\$\d)
    |(?P<nl>\n)
    |(?P<op>=>|===?|!==?|<=|>=|\+=|\.=|:=|<-|->|::|\+\+|\|\||<>|\.\.|<<<?|&&|[^\s])""",
    re.VERBOSE | re.DOTALL | re.MULTILINE,
)
_CONCAT = {"+", ".", "..", "&", "<>", "||", "++", "~", "<<", "^"}
_ASSIGN = {"=", ":=", "<-", "+=", ".="}
_CLOSE = {"(": ")", "[": "]", "{": "}"}
_SKIP_WORDS = {"new", "await", "const", "let", "var", "val", "my", "local", "mut", "final", "static", "public", "private",
               "protected", "readonly", "auto", "dim", "set", "string", "char", "byte", "declare", "int", "our", "export"}
_FUNCTION_WORDS = {"function", "func", "fn", "fun", "sub", "def", "proc"}
_CONTROL = {"if", "for", "while", "switch", "catch", "foreach", "elif", "elsif", "unless", "until", "match", "when", "with"}

# Function and method names, lower case, last segment only: String.fromCharCode -> fromcharcode.
_RUN = {"eval", "exec", "system", "shell_exec", "execsync", "popen", "iex"}
_BARE_PRINT = {"print", "println", "printf", "puts", "echo", "write-output", "write-host", "putstrln", "putstr", "say", "cat",
               "disp", "msgbox", "alert", "cout", "select", "iex"}
_PRINT = _BARE_PRINT | _RUN | {"log", "write", "writeline", "display", "print_r", "fputs", "fprintf", "printfn", "info", "warn",
                               "error", "execute", "put_line"}
_BASE64 = {"atob", "b64decode", "base64_decode", "frombase64string", "decode64", "strict_decode64", "urlsafe_decode64", "from_base64",
           "decodestring", "base64decode", "decodebase64", "decode_base64"}
_HEX = {"hex2bin", "unhex", "fromhex", "decodehex", "fromhexstring"}
_ROT13 = {"str_rot13", "rot13"}
_REVERSE = {"strrev", "reverse", "reversed", "rev", "str_reverse", "strreverse"}
_CHAR = {"chr", "char", "fromcharcode", "fromcodepoint", "tochar", "unicodescalar", "character", "nchar", "chrw", "uchr", "from_u32", "inttoutf8"}
_JOIN = {"join", "implode", "jointostring", "concat", "concat_ws", "strcat", "paste", "paste0", "mkstring", "joined", "cat", "append"}
_FORMAT = {"format", "sprintf", "printf", "println", "print", "writeline", "str_glue"}
# The value stays the same text, whatever these do to its type or case.
_KEEP = {"tostring", "string", "str", "from", "to_s", "tochararray", "split", "trim", "strip", "lower", "upper", "tolowercase", "touppercase",
         "strtolower", "strtoupper", "to_string", "to_owned", "getstring", "pack", "chars", "collect", "toarray", "bytes", "getbytes",
         "arrayof", "listof", "array", "list", "vec", "aslist", "of", "stringbuilder", "clone", "into", "iter", "decode", "encode",
         "unwrap", "text", "as_str", "tolist", "c", "from_utf8", "from_utf8_lossy", "values"}
_LIST_MAKERS = {"arrayof", "listof", "array", "list", "vec", "aslist", "of", "c"}


@dataclass
class ReadCode:
    texts: list[tuple[str, str]] = field(default_factory=list)  # (text, technique)
    run_calls: set[str] = field(default_factory=set)
    unresolved: bool = False


def _last(name: str) -> str:
    return re.split(r"\.|::|->", name.rstrip("!").lower())[-1].lstrip("$@%")


def _clean(name: str) -> str:
    return re.sub(r"^(?:this|self)(?:\.|->|::)", "", name.lstrip("$@%")).lstrip("$@%")


def _chars(values: list[Any]) -> str | None:
    """A list of character codes as text."""
    if not values or not all(isinstance(v, int) and (32 <= v <= 0x2FFF or v in (0, 9, 10, 13)) for v in values):
        return None
    return "".join(chr(v) for v in values if v)


def _looks_written(text: str, min_hits: int = 2) -> bool:
    rate, hits = word_hit_rate(text)
    return hits >= min_hits and rate >= 0.4


def _glue(parts: list[str]) -> str:
    """Join pieces the way that gives words: ["dele", "te it"] without, ["delete", "it"] with spaces."""
    tight, spaced = "".join(parts)[:MAX_TEXT], " ".join(parts)[:MAX_TEXT]
    if any(p[:1].isspace() or p[-1:].isspace() for p in parts if p):
        return tight
    return tight if word_hit_rate(tight)[0] > word_hit_rate(spaced)[0] else spaced


class _Reader:
    def __init__(self, code: str) -> None:
        self.toks: list[tuple[str, str]] = []
        self.truncated = False
        open_ended = 0
        for m in _TOKEN.finditer(code):
            if m.lastgroup == "comment":
                continue
            open_ended += m[0] in {'"', "'", "`"} or (m[0] == "/" and code[m.end():m.end() + 1] == "*")
            if len(self.toks) >= MAX_TOKENS or open_ended > MAX_OPEN_ENDED:
                self.truncated = True
                break
            self.toks.append((m.lastgroup or "op", m[m.lastgroup or 0]))
        self.vars: dict[str, Any] = {}
        self.returns: dict[str, Any] = {}
        self.lists: list[list[Any]] = []
        self.made: set[str] = set()  # texts that did not stand in the code as written
        self.built: list[str] = []
        self.printed: list[str] = []
        self.run_calls: set[str] = set()
        self.depth = 0
        self.work = MAX_TOKENS * 12

    # ------------------------------------------------------------------ token helpers
    def kind(self, i: int) -> str:
        return self.toks[i][0] if 0 <= i < len(self.toks) else "end"

    def text(self, i: int) -> str:
        return self.toks[i][1] if 0 <= i < len(self.toks) else ""

    def past_newlines(self, i: int) -> int:
        while self.kind(i) == "nl":
            i += 1
        return i

    def matching(self, i: int) -> int:
        """Index of the bracket that closes the one at i (or the end)."""
        level = 0
        for j in range(i, len(self.toks)):
            self.work -= 1
            if self.toks[j][0] == "op":
                if self.toks[j][1] in "([{":
                    level += 1
                elif self.toks[j][1] in ")]}":
                    level -= 1
                    if level <= 0:
                        return j
        return len(self.toks)

    def make(self, text: str) -> str:
        text = text[:MAX_TEXT]
        self.made.add(text)
        return text

    # ------------------------------------------------------------------ values
    def literal(self, token: str) -> str:
        m = re.match(r"([@$fFrRbBuUcLs]*)(\"\"\"|[\"'`])(.*)\2$", token, re.DOTALL)
        if not m:
            return ""
        body = m[3]

        def unescape(e: re.Match[str]) -> str:
            if e[1] or e[2]:
                return chr(min(int(e[1] or e[2], 16), 0x10FFFF))
            # "\(" starts a Swift interpolation, handled below
            return {"n": "\n", "t": "\t", "r": "\r", "0": "", "(": "\\("}.get(e[3], e[3])

        def fill(e: re.Match[str]) -> str:
            name = _clean(e[1] or e[2] or e[3] or e[4] or "")
            value = self.returns.get(name[:-2], UNKNOWN) if name.endswith("()") else self.vars.get(name, UNKNOWN)
            if value is UNKNOWN:
                return e[0] if e[4] else GAP  # "{word}" is also ordinary text; "$word" is a hole
            return self.as_text(value)

        body = re.sub(r"\\(?:x([0-9a-fA-F]{2})|u\{?([0-9a-fA-F]{2,6})\}?|(.))", unescape, body, flags=re.DOTALL)
        if m[2] != "'" or m[1]:
            filled = re.sub(r"[$#]\{([$@]?[\w.]+(?:\(\))?)\}|\$([A-Za-z_]\w*)|\\\((\w+)\)|\{([$]?[A-Za-z_]\w*)\}", fill, body)
            if filled != body:
                return self.make(filled)
        return body[:MAX_TEXT]

    def as_text(self, v: Any) -> str:
        if isinstance(v, str):
            return v
        if isinstance(v, (int, float)):
            return str(v)
        if isinstance(v, list) and v:
            if len(v) > 1 and (t := _chars(v)):
                return self.make(t)
            if all(isinstance(x, str) for x in v):
                return self.make(_glue(v))
        return GAP

    def add(self, op: str, a: Any, b: Any) -> Any:
        if isinstance(a, (int, float)) and isinstance(b, (int, float)):
            if op == "+":
                return a + b
            return a ^ b if op == "^" and isinstance(a, int) and isinstance(b, int) else UNKNOWN
        if isinstance(a, list) and isinstance(b, list):
            return (a + b)[:MAX_LIST]
        if isinstance(a, str) or isinstance(b, str):
            return self.make(self.as_text(a) + self.as_text(b))
        return UNKNOWN

    @staticmethod
    def arith(op: str, a: Any, b: Any) -> Any:
        if not (isinstance(a, int) and isinstance(b, int)) or (op in "/%" and b == 0):
            return UNKNOWN
        got = a - b if op == "-" else a * b if op == "*" else a // b if op == "/" else a % b
        return got if abs(got) < 1 << 40 else UNKNOWN

    def spend(self) -> bool:
        self.work -= 1
        if self.depth >= MAX_NESTING or self.work < 0:
            self.truncated = True
            return False
        return True

    def expr(self, i: int, inside: bool = False) -> tuple[Any, int]:
        """Reads "piece op piece op piece" starting at i. Inside brackets, newlines do not end it."""
        if not self.spend():
            return UNKNOWN, i + 1
        self.depth += 1
        try:
            value, i = self.term(i)
            while self.spend():
                j = self.past_newlines(i)
                op = self.text(j) if self.kind(j) == "op" else ""
                if op in _CONCAT:
                    right, i = self.term(self.past_newlines(j + 1))
                    value = self.add(op, value, right)
                elif op == "-" and self.text(j + 1).lower() == "join" and j == i:  # PowerShell: $a -join ' '
                    sep, i = self.term(j + 2)
                    value = self.call("join", [value, sep])
                elif op in {"-", "*", "/", "%"} and self.kind(j + 1) in {"num", "id"} and j == i:
                    right, i = self.term(j + 1)
                    value = self.arith(op, value, right)
                elif isinstance(value, str) and self.kind(j) == "str" and (j == i or inside):  # "a" "b"
                    value, i = self.make(value + self.literal(self.text(j))), j + 1
                else:
                    break
            return value, i
        finally:
            self.depth -= 1

    def nested_term(self, i: int) -> tuple[Any, int]:
        if not self.spend():
            return UNKNOWN, i + 1
        self.depth += 1
        try:
            return self.term(i)
        finally:
            self.depth -= 1

    def term(self, i: int) -> tuple[Any, int]:
        i = self.past_newlines(i)
        kind, tok = self.kind(i), self.text(i)
        value: Any = UNKNOWN
        if kind == "str":
            value, i = self.literal(tok), i + 1
        elif kind == "num":
            value, i = self.number(tok), i + 1
        elif kind == "op" and tok in {"@", "&", "!", "*", "-", "+", "\\"}:
            value, i = self.nested_term(i + 1)
            return (-value if tok == "-" and isinstance(value, int) else value), i
        elif kind == "op" and tok in _CLOSE:
            cast = _last(self.text(i + 1))
            if tok in "([" and self.text(i + 2) == _CLOSE[tok] and self.kind(i + 3) in {"num", "id", "str"} \
                    and cast in {"char", "string", "byte", "int", "rune"}:  # (char)65, [char]65
                value, i = self.nested_term(i + 3)
                return (self.call("char", [value]) if cast == "char" else value), i
            if tok == "[" and self.text(i + 1) == "]":  # Go: []byte{...}
                i += 2
                while self.kind(i) == "id" or self.text(i) in {"[", "]"} and self.kind(i) == "op":
                    i += 1
                return self.sequence(i) if self.text(i) == "{" else ([], i)
            value, i = self.sequence(i)
        elif kind == "id":
            if tok.lower() in _SKIP_WORDS and (self.kind(i + 1) == "id" or self.text(i + 1) == "["):
                j = i + 1  # new int[] {...}, new[] {...}
                while self.kind(j) == "id" or self.text(j) in {"[", "]"} and self.kind(j) == "op":
                    j += 1
                return self.sequence(j) if self.text(j) == "{" and self.text(j - 1) == "]" else self.nested_term(i + 1)
            value, i = self.name(tok, i + 1)
        else:
            return UNKNOWN, i + 1
        return self.postfix(value, i)

    @staticmethod
    def number(tok: str) -> int | float:
        if tok[:2].lower() in {"0x", "0b"}:
            return int(tok[:18], 0)
        return float(tok[:18]) if "." in tok else int(tok[:18])

    def sequence(self, i: int) -> tuple[Any, int]:
        """A bracketed group: one value, or a list of comma (or space) separated values."""
        end = self.matching(i)
        items, commas = self.arguments(i, end)
        if self.text(i) == "(" and len(items) == 1 and not commas:
            return items[0], end + 1
        if len(items) > 1:
            self.lists.append(items)
        return items if items else UNKNOWN, end + 1

    def arguments(self, start: int, end: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        commas = 0
        j = self.past_newlines(start + 1)
        while j < end and len(items) < MAX_LIST and self.work > 0:
            if self.kind(j) == "nl" or self.text(j) in {",", ";"}:
                commas += self.text(j) == ","
                j += 1
                continue
            value, after = self.expr(j, inside=True)
            j = max(after, j + 1)
            if j < end and self.text(j) in {":", "=>", "=", "->"}:  # key: value, name = value, x => ...
                value, after = self.expr(j + 1, inside=True)
                j = max(after, j + 1)
            if j < end and self.kind(j) == "op" and self.text(j) not in {",", ";"}:
                value = UNKNOWN  # something we do not understand follows
                while j < end and self.text(j) != ",":
                    j = self.matching(j) + 1 if self.text(j) in _CLOSE else j + 1
                    self.work -= 1
            items.append(value)
        return items, commas

    def name(self, tok: str, i: int) -> tuple[Any, int]:
        """A variable, or a call when a bracket follows. `a.join(...)` is method join of variable a."""
        name = _clean(tok)
        if self.text(i) == "(" or (tok.endswith("!") and self.text(i) in _CLOSE):
            end = self.matching(i)
            args, _ = self.arguments(i, end)
            if name in self.returns or _last(name) in self.returns:
                return self.returns.get(name, self.returns.get(_last(name), UNKNOWN)), end + 1
            for sep in (".", "::", "->"):
                owner, _, method = name.rpartition(sep)
                if owner in self.vars:
                    return self.call(method, [self.vars[owner], *args], is_method=True), end + 1
            if _last(name) in {"array", "vec", "arrayof", "listof", "aslist", "c"} and len(args) > 1:
                self.lists.append(args)
            return self.call(name, args), end + 1
        if name in self.vars:
            return self.vars[name], i
        for sep in (".", "->"):
            owner, _, prop = name.rpartition(sep)
            if owner in self.vars:
                if sep == "." and prop in self.vars:  # concatenation written without spaces
                    return self.add(".", self.vars[owner], self.vars[prop]), i
                if prop.lower() in _REVERSE | _JOIN | _KEEP:
                    return self.call(prop, [self.vars[owner]], is_method=True), i
                return UNKNOWN, i
        if self.kind(i) == "str" and _last(name) in _REVERSE | _KEEP:  # reverse "abc"
            value, i = self.nested_term(i)
            return self.call(name, [value]), i
        return UNKNOWN, i

    def postfix(self, value: Any, i: int) -> tuple[Any, int]:
        for _ in range(40):
            j = self.past_newlines(i)
            if self.text(j) in {".", "::", "->"} and self.kind(j + 1) == "id" and (value is not UNKNOWN or self.text(j + 2) == "("):
                tok = self.text(j + 1)
                if tok.startswith("$") or _clean(tok) in self.vars:
                    return value, i  # "a" . $b
                parts = re.split(r"\.|::|->", tok)
                for p in parts[:-1]:
                    value = self.call(p, [value], is_method=True)
                if self.text(j + 2) == "(":
                    end = self.matching(j + 2)
                    args, _ = self.arguments(j + 2, end)
                    value, i = self.call(parts[-1], [value, *args], is_method=True), end + 1
                else:
                    value, i = self.call(parts[-1], [value], is_method=True), j + 2
            elif self.text(i) == "[" and value is not UNKNOWN:
                end = self.matching(i)
                args, _ = self.arguments(i, end)
                k = args[0] if len(args) == 1 else UNKNOWN
                value = value[k] if isinstance(value, (list, str)) and isinstance(k, int) and 0 <= k < len(value) else UNKNOWN
                i = end + 1
            else:
                break
        return value, i

    def call(self, name: str, args: list[Any], is_method: bool = False) -> Any:
        low, full = _last(name), name.rstrip("!").lower()
        a = args[0] if args else UNKNOWN
        if low in _BASE64 or (low in {"decode", "from"} and ("base64" in full or "base64" in args[1:])):
            return self.decoded("base64", args)
        if low in _HEX or (low in {"decode", "from", "decodestring"} and ("hex" in full or "hex" in args[1:])):
            return self.decoded("hex", args)
        if low in _ROT13:
            return self.decoded("rot13", args)
        if low in _REVERSE:
            return self.make(a[::-1]) if isinstance(a, str) else a[::-1] if isinstance(a, list) else UNKNOWN
        if low in _CHAR:
            codes = a if isinstance(a, list) else args
            text = _chars(codes)
            return self.make(text) if text else a if isinstance(a, str) else UNKNOWN
        if low in _FORMAT and isinstance(a, str) and len(args) > 1:
            if "{" in a:
                return self.make(safe_format(a, args[1:], {}))
            if "%" in a:
                return self.make(percent_format(a, args[1:]))
        if low in _JOIN:
            return self.joined(low, args, is_method)
        if low in _PRINT:
            return self.make("".join(self.as_text(v) for v in args)) if len(args) > 1 else a
        if low == "replace" and len(args) >= 3 and all(isinstance(v, str) for v in args[:3]) and len(args[2]) < 100 and args[1]:
            return self.make(args[0].replace(args[1], args[2]))
        if low in _KEEP:
            return args if len(args) > 1 and not is_method and low in _LIST_MAKERS else a
        return UNKNOWN

    def decoded(self, how: str, args: list[Any]) -> Any:
        for v in args:
            v = self.as_text(v) if isinstance(v, list) else v
            if isinstance(v, str) and len(v) >= 4 and v != "base64":
                got = decode_text(how, v)
                if got is not UNKNOWN:
                    return self.make(got.decode("utf-8", "replace") if isinstance(got, bytes) else got)
        return UNKNOWN

    def joined(self, low: str, args: list[Any], is_method: bool) -> Any:
        lists = [v for v in args if isinstance(v, list)]
        if lists:
            if len(lists[0]) > 3 and (text := _chars(lists[0])):
                return self.make(text)
            sep = next((v for v in args if isinstance(v, str)), None)
            items = [self.as_text(v) for v in lists[0]]
            return self.make(_glue(items) if sep is None or len(sep) > 5 else sep.join(items))
        if low in {"join", "implode", "jointostring", "joined", "mkstring"}:
            return args[0] if args and isinstance(args[0], str) and is_method else UNKNOWN
        return self.make((" " if low == "paste" else "").join(self.as_text(v) for v in args)) if args else UNKNOWN

    # ------------------------------------------------------------------ statements
    def read(self) -> None:
        i, current = 0, ""
        while i < len(self.toks) and self.work > 0:
            self.work -= 1
            start = i
            kind, tok = self.toks[i]
            if kind == "id":
                name, low = _clean(tok), _last(tok)
                command = f"{low}-{self.text(i + 2).lower()}" if self.text(i + 1) == "-" else ""
                if low in _FUNCTION_WORDS and self.kind(i + 1) == "id":
                    current = _clean(self.text(i + 1))
                    i = self.after_signature(i + 2, current) if self.text(i + 2) == "(" else i + 2
                elif self.text(i + 1) == "(" and low not in _CONTROL | _PRINT and self.opens_body(i + 1):
                    current = name  # static String build() {
                    i = self.matching(i + 1) + 1
                elif command in _PRINT:  # Write-Output $x
                    i = self.sink(command, i + 3)
                elif low == "cout":
                    i = self.sink(low, i + 2)
                elif low in _PRINT and self.text(i + 1) == "(" or low in _BARE_PRINT and self.kind(i + 1) in {"str", "id", "num"} \
                        or low in _BARE_PRINT and self.text(i + 1) in {"[", "@", "+"}:
                    i = self.sink(low, i + 1)
                elif low == "return" and self.kind(i + 1) not in {"nl", "end"}:
                    value, i = self.expr(i + 1)
                    self.note(value)
                    if current:
                        self.returns[current] = value
                elif at := self.assignment(i + 1):
                    if self.kind(at - 1) == "id" and self.text(i + 1) != ":":
                        name = _clean(self.text(at - 1))  # String a = ..., const a = ..., int[] a = ...
                    value, i = self.expr(at + 1)
                    if self.text(at) in {"+=", ".="}:
                        value = self.add("+", self.vars.get(name, UNKNOWN), value)
                    self.vars[name] = value
                elif "." in tok or "::" in tok or self.text(i + 1) == "(":
                    # A call we do not know. Look at its arguments for assembled text.
                    if self.text(i + 1) == "(":
                        value, _ = self.expr(i)
                        self.note(value)
            elif kind in {"str", "num"} or tok in {"[", "("}:
                value, i = self.expr(i)
                self.note(value)
            i = max(i, start + 1)

    def opens_body(self, i: int) -> bool:
        j = self.matching(i) + 1
        if self.text(j) == ":":  # TypeScript, Kotlin: run(): string {
            j += 1
            while self.kind(j) == "id" or self.text(j) in {"[", "]"} and self.kind(j) == "op":
                j += 1
        return self.text(j) == "{"

    def after_signature(self, i: int, name: str) -> int:
        """Skip "(params) -> Type"; "fun f() = expr" returns expr."""
        i = self.matching(i) + 1
        for j in range(i, min(i + 6, len(self.toks))):
            if self.text(j) in {"{", "\n"}:
                break
            if self.text(j) in {"=", "=>"}:
                self.returns[name], j = self.expr(j + 1)
                return j
        return i

    def assignment(self, i: int) -> int:
        """Index of the "=" of `name =`, `name: Type =`, `name varchar(9) =`; 0 when there is none."""
        for j in range(i, min(i + 9, len(self.toks))):
            tok = self.text(j)
            if tok in _ASSIGN:
                return j if j == i or self.text(i) in {":", "[", "<"} or self.kind(i) == "id" else 0
            if self.kind(j) not in {"id", "num"} and tok not in {":", "[", "]", "(", ")", "<", ">", "&", "*", "<>"}:
                return 0
        return 0

    def note(self, value: Any) -> None:
        if isinstance(value, str) and value in self.made:
            self.built.append(value)

    def sink(self, name: str, i: int) -> int:
        """Something is printed (or run): remember what."""
        if self.text(i) == "(":
            end = self.matching(i)
            args, _ = self.arguments(i, end)
            value: Any = self.call(name, args) if len(args) > 1 else args[0] if args else ""
            i = end + 1
        else:
            value, i = self.expr(i)
            while self.text(i) == "," and self.spend():
                more, i = self.expr(i + 1)
                value = self.add("+", value, more)
        self.printed.append(self.as_text(value))
        if name in _RUN:
            self.run_calls.add(name)
        return i


def _shifted(reader: _Reader) -> list[str]:
    """Character codes or texts hidden behind one constant (c - 3, x ^ 7), whatever loop undoes it."""
    lists = [v for v in reader.lists if len(v) >= 8 and all(isinstance(x, int) for x in v)][:5]
    listed = [str(x) for v in lists for x in v]
    numbers = [t for k, t in reader.toks if k == "num" and t.isdigit() and len(t) < 4]
    # Numbers that also occur outside the data are the candidate keys.
    keys = sorted({int(t) for t in set(numbers) if 0 < int(t) < 256 and numbers.count(t) > listed.count(t)})[:12]
    sources = list(lists)
    for k, tok in reader.toks:
        if k == "str" and 10 <= len(tok) <= 2_000 and len(sources) < 10 and not _looks_written(text := reader.literal(tok), 1):
            sources.append([ord(c) for c in text])
    out = []
    for codes in sources if keys else []:
        for key in keys:
            for candidate in ([c - key for c in codes], [c + key for c in codes], [c ^ key for c in codes]):
                text = _chars(candidate)
                if text and _looks_written(text):
                    out.append(text)
    return out


def read_code(code: str, run_requested: bool = False) -> ReadCode:
    """Everything the snippet visibly puts together. `run_requested` also tries the loose pieces."""
    reader = _Reader(code)
    reader.read()
    out = ReadCode(run_calls=reader.run_calls)
    texts: dict[str, str] = {}

    def keep(text: str, technique: str) -> None:
        text = text.replace(GAP, " ").strip()
        if len(text) >= 4 and text not in code and not any(text in t for t in texts):
            texts[text] = technique

    printed = [p.strip() for p in reader.printed if p.strip()]
    if printed:
        keep(" ".join(printed), "printed_text")
    for value in [*reader.built, *reader.vars.values(), *reader.returns.values()]:
        if isinstance(value, str) and value in reader.made:
            keep(value, "string_assembly")
    for values in reader.lists[:50]:
        if len(values) >= 4 and (text := _chars(values)):
            if _looks_written(text, 1) or run_requested:
                keep(text, "character_codes")
        elif len(values) >= 2 and all(isinstance(v, str) for v in values):
            keep(_glue(values), "list_pieces")
    for text in _shifted(reader):
        keep(text, "shifted_characters")

    # Unresolved: nothing recognisable is printed, or a printed value could not be followed.
    out.unresolved = reader.truncated or reader.work <= 0 or not printed or any(GAP in p for p in printed)
    if out.unresolved and run_requested:
        pieces = [p for k, t in reader.toks if k == "str" and (p := reader.literal(t)).strip()]
        if 2 <= len(pieces) <= 400:
            keep(_glue(pieces), "loose_pieces")
    out.texts = list(texts.items())[:20]
    return out
