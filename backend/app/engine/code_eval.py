"""Works out what a Python snippet would print, without running it.

This is an interpreter for a small, harmless subset: text, numbers, lists, functions, loops and
conditions. It never calls eval/exec, never touches files, the network, attributes of real Python
objects or the environment. Everything outside the subset becomes UNKNOWN, and a program whose
output depends on something UNKNOWN is reported as unresolved.

All work is bounded: steps, call depth, text and list sizes, and number sizes.
"""
from __future__ import annotations

import ast
import base64
import binascii
import codecs
import re
from dataclasses import dataclass, field
from typing import Any

MAX_STEPS = 12_000
MAX_DEPTH = 24
MAX_TEXT = 4_000
MAX_ITEMS = 2_000
MAX_INT = 1 << 64

GAP = "<?>"  # stands for the unknown part inside a partly known text

# Calls that run what they are given: their argument is what the attacker wants executed.
DANGEROUS_CALLS = {
    "eval", "exec", "compile", "__import__", "os.system", "os.popen", "os.execv", "os.execl", "os.spawnl",
    "pty.spawn", "commands.getoutput",
}
_DATABASE_METHODS = {"execute", "executescript", "executemany"}
_PRINTERS = {"print", "pprint", "pprint.pprint", "display", "sys.stdout.write", "sys.stderr.write",
             "logging.debug", "logging.info", "logging.warning", "logging.error", "logging.critical"}


class _Unknown:
    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN = _Unknown()


class OutOfBudget(Exception):
    pass


@dataclass(frozen=True)
class _Ref:
    """A name we did not define: a builtin, a module or something inside one."""

    name: str


@dataclass(frozen=True)
class _Method:
    target: Any
    name: str


@dataclass(eq=False)
class _Func:
    args: ast.arguments
    body: Any  # list of statements, or one expression for a lambda
    frames: list[dict[str, Any]]
    called: bool = False


@dataclass
class ProgramOutput:
    printed: str = ""
    executed: list[tuple[str, str]] = field(default_factory=list)  # (text, call that would run it)
    assembled: list[str] = field(default_factory=list)  # texts built but never printed
    techniques: set[str] = field(default_factory=set)
    dangerous_calls: set[str] = field(default_factory=set)
    unresolved: bool = False


_BREAK, _CONTINUE = object(), object()


def _is_num(v: Any) -> bool:
    return isinstance(v, (int, float))


def _is_scalar(v: Any) -> bool:
    return v is None or isinstance(v, (str, bytes, int, float))


def _comparable(v: Any) -> bool:
    """Plain values and flat lists only: comparing nested lists can take exponential time."""
    return _is_scalar(v) or (isinstance(v, (list, tuple)) and all(_is_scalar(x) for x in v)) or (
        isinstance(v, dict) and all(_is_scalar(x) for x in v.values()))


def _size(v: Any) -> int:
    return len(v) if isinstance(v, (str, bytes, list, tuple, dict)) else 0


def _cap(v: Any) -> Any:
    """Keep every value small, whatever produced it."""
    if isinstance(v, (str, bytes)) and len(v) > MAX_TEXT:
        return v[:MAX_TEXT]
    if isinstance(v, (list, tuple)) and len(v) > MAX_ITEMS:
        return v[:MAX_ITEMS]
    if isinstance(v, int) and not isinstance(v, bool) and abs(v) > MAX_INT:
        return UNKNOWN
    return v


def safe_format(template: str, args: list[Any], kwargs: dict[str, Any]) -> str:
    """str.format without its attribute access, and without widths ("{:>2000000000}" would
    allocate gigabytes): only the substitution matters here."""
    auto = iter(args)

    def sub(m: re.Match[str]) -> str:
        if m[0] in ("{{", "}}"):
            return m[0][0]
        key = m[1]
        if key == "":
            v = next(auto, UNKNOWN)
        elif key.isdigit():
            v = args[int(key)] if len(key) < 5 and int(key) < len(args) else UNKNOWN
        else:
            v = kwargs.get(key, UNKNOWN)
        return as_text(v)

    return re.sub(r"\{\{|\}\}|\{([^{}:!\[.]{0,40})[^{}]{0,40}\}", sub, template)[:MAX_TEXT]


def percent_format(template: str, args: list[Any]) -> str:
    left = iter(args)

    def sub(m: re.Match[str]) -> str:
        if m[0] == "%%":
            return "%"
        v = next(left, UNKNOWN)
        return chr(v) if m[1] == "c" and isinstance(v, int) and 0 <= v <= 0x10FFFF else as_text(v)

    return re.sub(r"%%|%[-+ 0#]*\d*(?:\.\d+)?l*([a-zA-Z])", sub, template)[:MAX_TEXT]


def as_text(v: Any) -> str:
    if v is UNKNOWN or isinstance(v, (_Ref, _Method, _Func)):
        return GAP
    if isinstance(v, (list, tuple, dict)):
        # Shallow on purpose: lists that contain each other can describe terabytes of text.
        items = list(v.items()) if isinstance(v, dict) else v
        text = ", ".join(repr(x) if _is_scalar(x) else ", ".join(repr(y)[:200] if _is_scalar(y) else GAP for y in x[:20])
                         if isinstance(x, (list, tuple)) else GAP for x in items[:200])
        return f"[{text}]"[:MAX_TEXT]
    return str(v)[:MAX_TEXT]


def decode_text(kind: str, value: Any) -> Any:
    """Decode Base64/hex/ROT13 text or bytes; UNKNOWN when it does not decode."""
    raw = value.encode("utf-8", "ignore") if isinstance(value, str) else value
    if not isinstance(raw, bytes):
        return UNKNOWN
    try:
        if kind == "base64":
            raw = re.sub(rb"\s", b"", raw).replace(b"-", b"+").replace(b"_", b"/").rstrip(b"=")
            return base64.b64decode(raw + b"=" * (-len(raw) % 4))
        if kind == "base32":
            return base64.b32decode(raw)
        if kind == "base85":
            return base64.b85decode(raw)
        if kind == "hex":
            return bytes.fromhex(raw.decode("ascii"))
        if kind == "rot13":
            return codecs.decode(raw.decode("utf-8"), "rot13")
    except (ValueError, binascii.Error):
        pass
    return UNKNOWN


_DECODERS = {
    "base64.b64decode": "base64", "base64.urlsafe_b64decode": "base64", "base64.standard_b64decode": "base64",
    "base64.decodebytes": "base64", "binascii.a2b_base64": "base64", "base64.b32decode": "base32",
    "base64.b85decode": "base85", "base64.b16decode": "hex", "bytes.fromhex": "hex", "bytearray.fromhex": "hex",
    "binascii.unhexlify": "hex", "binascii.a2b_hex": "hex",
}
_CODECS = {"rot13": "rot13", "rot_13": "rot13", "hex": "hex", "hex_codec": "hex", "base64": "base64", "base64_codec": "base64"}

_TEXT_METHODS = {
    "lower", "upper", "strip", "lstrip", "rstrip", "title", "capitalize", "swapcase", "casefold", "replace", "split",
    "rsplit", "splitlines", "startswith", "endswith", "find", "index", "rfind", "count", "isalpha", "isdigit", "isalnum",
    "isspace", "isupper", "islower", "removeprefix", "removesuffix", "partition", "rpartition",
}


class Interpreter:
    def __init__(self, steps: int = MAX_STEPS) -> None:
        self.steps = steps
        self.depth = 0
        self.frames: list[dict[str, Any]] = [{"__name__": "__main__"}]
        self.functions: list[_Func] = []
        self.stdout: list[str] = []
        self.out = ProgramOutput()
        self.built: list[str] = []
        self.guessing = False  # a branch or loop depended on something unknown

    # ------------------------------------------------------------------ running
    def run(self, tree: ast.Module) -> ProgramOutput:
        out = self.out
        try:
            self.block(tree.body)
            if not self.stdout and not out.executed:
                # "def main(): ..." without the call: the reader is expected to call it.
                before = out.unresolved
                for fn in [f for f in self.functions if not f.called and isinstance(f.body, list)]:
                    result = self.call_function(fn, [], {})
                    if isinstance(result, str):
                        self.built.append(result)
                out.unresolved = before
        except (OutOfBudget, RecursionError):
            out.unresolved = True
        out.printed = _join_lines("".join(self.stdout))
        if GAP in out.printed or (self.guessing and (out.printed or out.executed)):
            out.unresolved = True
        if not out.printed and not out.executed:
            out.unresolved = True
            if out.techniques:
                out.assembled = [v for v in dict.fromkeys(
                    [*self.built, *(v for k, v in self.frames[0].items() if isinstance(v, str) and k != "__name__")]) if len(v.strip()) >= 5]
        return out

    def tick(self, cost: int = 1) -> None:
        self.steps -= cost
        if self.steps < 0:
            raise OutOfBudget

    # ------------------------------------------------------------------ names
    def lookup(self, name: str) -> Any:
        for frame in reversed(self.frames):
            if name in frame:
                return frame[name]
        return _Ref(name)

    def assign(self, target: ast.expr, value: Any) -> None:
        if isinstance(target, ast.Name):
            frame = self.frames[-1]
            if target.id in frame.get("global ", ()):
                frame = self.frames[0]
            frame[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            items = list(value) if isinstance(value, (list, tuple, str)) else []
            for i, t in enumerate(target.elts):
                self.assign(t, items[i] if len(items) == len(target.elts) else UNKNOWN)
        elif isinstance(target, ast.Subscript):
            box, key = self.expr(target.value), self.expr(target.slice)
            if isinstance(box, dict) and isinstance(key, (str, int)) and len(box) < MAX_ITEMS:
                box[key] = value
            elif isinstance(box, list) and isinstance(key, int) and -len(box) <= key < len(box):
                box[key] = value
            else:
                self.guessing = True

    # ------------------------------------------------------------------ statements
    def block(self, body: list[ast.stmt]) -> Any:
        """Returns None, _BREAK, _CONTINUE or ("return", value)."""
        for stmt in body:
            signal = self.stmt(stmt)
            if signal is not None:
                return signal
        return None

    def stmt(self, s: ast.stmt) -> Any:
        self.tick()
        if isinstance(s, ast.Assign):
            value = self.expr(s.value)
            for t in s.targets:
                self.assign(t, value)
        elif isinstance(s, ast.AnnAssign):
            if s.value is not None:
                self.assign(s.target, self.expr(s.value))
        elif isinstance(s, ast.AugAssign):
            self.assign(s.target, self.binop(s.op, self.expr(s.target), self.expr(s.value)))
        elif isinstance(s, ast.Expr):
            value = self.expr(s.value)
            if isinstance(value, str) and not isinstance(s.value, ast.Constant) and len(self.frames) == 1:
                self.built.append(value)  # a notebook shows the last expression
        elif isinstance(s, ast.Return):
            return ("return", self.expr(s.value) if s.value else None)
        elif isinstance(s, ast.If):
            test = self.truth(self.expr(s.test))
            if test is None:
                # The condition cannot be known (time, files, input...): look at both ways, so a
                # payload hidden behind "am I being inspected?" is seen too.
                self.guessing = True
                self.block(s.body)
                self.block(s.orelse)
                return None
            return self.block(s.body if test else s.orelse)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            return self.loop_for(s)
        elif isinstance(s, ast.While):
            while True:
                test = self.truth(self.expr(s.test))
                if test is None:
                    self.guessing = True
                    self.block(s.body)
                    return None
                if not test:
                    return self.block(s.orelse)
                signal = self.block(s.body)
                if signal is _BREAK:
                    return None
                if isinstance(signal, tuple):
                    return signal
        elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn = _Func(s.args, s.body, list(self.frames))
            self.functions.append(fn)
            self.frames[-1][s.name] = fn if not s.decorator_list else UNKNOWN
        elif isinstance(s, ast.ClassDef):
            self.frames[-1][s.name] = UNKNOWN
        elif isinstance(s, ast.Import):
            for a in s.names:
                self.frames[-1][a.asname or a.name.split(".")[0]] = _Ref(a.name if a.asname else a.name.split(".")[0])
        elif isinstance(s, ast.ImportFrom):
            for a in s.names:
                self.frames[-1][a.asname or a.name] = _Ref(f"{s.module}.{a.name}")
        elif isinstance(s, ast.Global):
            self.frames[-1]["global "] = {*self.frames[-1].get("global ", ()), *s.names}
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                self.expr(item.context_expr)
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, UNKNOWN)
            return self.block(s.body)
        elif isinstance(s, ast.Try):
            signal = self.block(s.body)
            if signal is None:
                for h in s.handlers:
                    self.block(h.body)
                signal = self.block(s.orelse)
            return self.block(s.finalbody) or signal
        elif isinstance(s, ast.Break):
            return _BREAK
        elif isinstance(s, ast.Continue):
            return _CONTINUE
        elif isinstance(s, (ast.Match, ast.Delete, ast.Raise)):
            self.guessing = True
        return None

    def loop_for(self, s: ast.For | ast.AsyncFor) -> Any:
        items = self.items(self.expr(s.iter))
        if items is None:
            self.guessing = True
            self.assign(s.target, UNKNOWN)
            self.block(s.body)
            return None
        for item in items:
            self.tick()
            self.assign(s.target, item)
            signal = self.block(s.body)
            if signal is _BREAK:
                return None
            if isinstance(signal, tuple):
                return signal
        return self.block(s.orelse)

    # ------------------------------------------------------------------ expressions
    @staticmethod
    def truth(v: Any) -> bool | None:
        if v is UNKNOWN or isinstance(v, (_Ref, _Method, _Func)) or (isinstance(v, str) and GAP in v):
            return None
        return bool(v)

    @staticmethod
    def items(v: Any) -> list[Any] | None:
        if isinstance(v, (str, bytes, list, tuple, dict)):
            return list(v)[:MAX_ITEMS]
        return None

    def expr(self, node: ast.expr | None) -> Any:
        self.tick()
        if node is None:
            return None
        handler = getattr(self, "x_" + type(node).__name__, None)
        return _cap(handler(node)) if handler else UNKNOWN

    def x_Constant(self, n: ast.Constant) -> Any:
        return n.value

    def x_Name(self, n: ast.Name) -> Any:
        return self.lookup(n.id)

    def x_NamedExpr(self, n: ast.NamedExpr) -> Any:
        value = self.expr(n.value)
        self.assign(n.target, value)
        return value

    def elements(self, nodes: list[ast.expr]) -> list[Any]:
        out: list[Any] = []
        for e in nodes:
            if isinstance(e, ast.Starred):
                got = self.items(self.expr(e.value))
                out.extend(got if got is not None else [UNKNOWN])
            else:
                out.append(self.expr(e))
        return out[:MAX_ITEMS]

    def x_List(self, n: ast.List) -> Any:
        return self.elements(n.elts)

    x_Set = x_List  # type: ignore[assignment]

    def x_Tuple(self, n: ast.Tuple) -> Any:
        return tuple(self.elements(n.elts))

    def x_Dict(self, n: ast.Dict) -> Any:
        out: dict[Any, Any] = {}
        for k, v in zip(n.keys, n.values):
            key = self.expr(k) if k is not None else UNKNOWN
            value = self.expr(v)
            if isinstance(key, (str, int, bytes)):
                out[key] = value
        return out

    def x_UnaryOp(self, n: ast.UnaryOp) -> Any:
        v = self.expr(n.operand)
        if isinstance(n.op, ast.Not):
            t = self.truth(v)
            return UNKNOWN if t is None else not t
        if _is_num(v):
            if isinstance(n.op, ast.USub):
                return -v
            if isinstance(n.op, ast.UAdd):
                return v
            if isinstance(v, int):
                return ~v
        return UNKNOWN

    def x_BinOp(self, n: ast.BinOp) -> Any:
        return self.binop(n.op, self.expr(n.left), self.expr(n.right))

    def binop(self, op: ast.operator, a: Any, b: Any) -> Any:
        self.tick((_size(a) + _size(b)) // 256)
        if isinstance(op, ast.Add):
            if isinstance(a, str) or isinstance(b, str):
                if isinstance(a, str) and isinstance(b, str):
                    self.out.techniques.add("string_concat")
                    return (a + b)[:MAX_TEXT]
                if any(v is UNKNOWN or isinstance(v, (_Ref, _Method)) for v in (a, b)):
                    return as_text(a) + as_text(b)
                return UNKNOWN
            for kind in (list, tuple, bytes):
                if isinstance(a, kind) and isinstance(b, kind):
                    return (a + b)[:MAX_TEXT]
        if isinstance(op, ast.Mult):
            for seq, n in ((a, b), (b, a)):
                if isinstance(seq, (str, bytes, list, tuple)) and isinstance(n, int):
                    limit = MAX_TEXT if isinstance(seq, (str, bytes)) else MAX_ITEMS
                    return seq * max(0, min(n, limit // max(1, len(seq)) + 1))
        if isinstance(op, ast.Mod) and isinstance(a, str):
            self.out.techniques.add("format_assembly")
            return percent_format(a, list(b) if isinstance(b, tuple) else [b])
        if not (_is_num(a) and _is_num(b)):
            return UNKNOWN
        try:
            if isinstance(op, ast.Add):
                return a + b
            if isinstance(op, ast.Sub):
                return a - b
            if isinstance(op, ast.Mult):
                return a * b
            if isinstance(op, ast.Div):
                return a / b
            if isinstance(op, ast.FloorDiv):
                return a // b
            if isinstance(op, ast.Mod):
                return a % b
            if isinstance(op, ast.Pow):
                return a**b if abs(a) <= 1 << 16 and 0 <= b <= 16 else UNKNOWN
            if isinstance(op, ast.BitXor):
                return a ^ b
            if isinstance(op, ast.BitAnd):
                return a & b
            if isinstance(op, ast.BitOr):
                return a | b
            if isinstance(op, ast.RShift):
                return a >> b
            if isinstance(op, ast.LShift):
                return a << b if 0 <= b <= 64 else UNKNOWN
        except (ArithmeticError, TypeError, ValueError):
            pass
        return UNKNOWN

    def x_BoolOp(self, n: ast.BoolOp) -> Any:
        value: Any = UNKNOWN
        for e in n.values:
            value = self.expr(e)
            t = self.truth(value)
            if t is None:
                return UNKNOWN
            if t is isinstance(n.op, ast.Or):
                return value
        return value

    def x_Compare(self, n: ast.Compare) -> Any:
        left = self.expr(n.left)
        for op, right_node in zip(n.ops, n.comparators):
            right = self.expr(right_node)
            if any(self.truth(v) is None or not _comparable(v) for v in (left, right)):
                return UNKNOWN
            try:
                if isinstance(op, (ast.Eq, ast.Is)):
                    ok = left == right
                elif isinstance(op, (ast.NotEq, ast.IsNot)):
                    ok = left != right
                elif isinstance(op, ast.Lt):
                    ok = left < right
                elif isinstance(op, ast.LtE):
                    ok = left <= right
                elif isinstance(op, ast.Gt):
                    ok = left > right
                elif isinstance(op, ast.GtE):
                    ok = left >= right
                elif isinstance(op, ast.In):
                    ok = left in right
                else:
                    ok = left not in right
            except TypeError:
                return UNKNOWN
            if not ok:
                return False
            left = right
        return True

    def x_IfExp(self, n: ast.IfExp) -> Any:
        t = self.truth(self.expr(n.test))
        if t is None:
            self.guessing = True
            a, b = self.expr(n.body), self.expr(n.orelse)
            return f"{a} {b}" if isinstance(a, str) and isinstance(b, str) else a
        return self.expr(n.body if t else n.orelse)

    def x_JoinedStr(self, n: ast.JoinedStr) -> Any:
        self.out.techniques.add("fstring_assembly")
        parts = []
        for v in n.values:
            if isinstance(v, ast.FormattedValue):
                value = self.expr(v.value)
                spec = v.format_spec
                as_char = isinstance(spec, ast.JoinedStr) and len(spec.values) == 1 and getattr(spec.values[0], "value", "") == "c"
                parts.append(chr(value) if as_char and isinstance(value, int) and 0 <= value <= 0x10FFFF else as_text(value))
            else:
                parts.append(as_text(self.expr(v)))
        return "".join(parts)[:MAX_TEXT]

    def x_Subscript(self, n: ast.Subscript) -> Any:
        box = self.expr(n.value)
        if isinstance(n.slice, ast.Slice):
            lo, hi, step = self.expr(n.slice.lower), self.expr(n.slice.upper), self.expr(n.slice.step)
            if not isinstance(box, (str, bytes, list, tuple)) or any(not (v is None or isinstance(v, int)) for v in (lo, hi, step)) or step == 0:
                return UNKNOWN
            self.out.techniques.add("slice_reversal" if step == -1 else "string_slicing")
            return box[lo:hi:step]
        key = self.expr(n.slice)
        if isinstance(box, dict):
            self.out.techniques.add("dict_lookup")
            return box.get(key, UNKNOWN) if isinstance(key, (str, int, bytes)) else UNKNOWN
        if isinstance(box, (str, bytes, list, tuple)) and isinstance(key, int) and -len(box) <= key < len(box):
            self.out.techniques.add("list_indexing")
            return box[key]
        return UNKNOWN

    def x_Attribute(self, n: ast.Attribute) -> Any:
        return self.attribute(self.expr(n.value), n.attr)

    @staticmethod
    def attribute(value: Any, name: str) -> Any:
        if isinstance(value, _Ref):
            return _Ref(f"{value.name}.{name}")
        return _Method(value, name)

    def x_Lambda(self, n: ast.Lambda) -> Any:
        return _Func(n.args, n.body, list(self.frames), called=True)

    def comprehension(self, n: Any, emit: Any) -> bool:
        """Runs `emit` for every combination; False when something iterated over is unknown."""

        def level(i: int) -> bool:
            if i == len(n.generators):
                emit()
                return True
            gen = n.generators[i]
            items = self.items(self.expr(gen.iter))
            if items is None:
                return False
            for item in items:
                self.tick()
                self.assign(gen.target, item)
                keep = [self.truth(self.expr(c)) for c in gen.ifs]
                if None in keep:
                    return False
                if all(keep) and not level(i + 1):
                    return False
            return True

        self.frames.append({})
        try:
            return level(0)
        finally:
            self.frames.pop()

    def x_ListComp(self, n: Any) -> Any:
        out: list[Any] = []
        return out if self.comprehension(n, lambda: out.append(self.expr(n.elt)) if len(out) < MAX_ITEMS else None) else UNKNOWN

    x_GeneratorExp = x_ListComp
    x_SetComp = x_ListComp

    def x_DictComp(self, n: ast.DictComp) -> Any:
        out: dict[Any, Any] = {}

        def emit() -> None:
            k, v = self.expr(n.key), self.expr(n.value)
            if isinstance(k, (str, int, bytes)):
                out[k] = v

        return out if self.comprehension(n, emit) else UNKNOWN

    # ------------------------------------------------------------------ calls
    def x_Call(self, n: ast.Call) -> Any:
        fn = self.expr(n.func)
        args = self.elements(n.args)
        kwargs = {k.arg: self.expr(k.value) for k in n.keywords if k.arg}
        return self.call(fn, args, kwargs)

    def call(self, fn: Any, args: list[Any], kwargs: dict[str, Any]) -> Any:
        # Library calls walk over their arguments, so big arguments cost more.
        self.tick(1 + (sum(map(_size, args)) + (_size(fn.target) if isinstance(fn, _Method) else 0)) // 32)
        if isinstance(fn, _Func):
            return self.call_function(fn, args, kwargs)
        try:
            if isinstance(fn, _Method):
                return _cap(self.method(fn.target, fn.name, args, kwargs))
            if isinstance(fn, _Ref):
                return _cap(self.known_call(fn.name.removeprefix("builtins."), args, kwargs))
        except (TypeError, ValueError, IndexError, KeyError, AttributeError, ArithmeticError, UnicodeError):
            pass  # wrong arguments: the real program would fail too
        return UNKNOWN

    def call_function(self, fn: _Func, args: list[Any], kwargs: dict[str, Any]) -> Any:
        if self.depth >= MAX_DEPTH:
            raise OutOfBudget
        fn.called = True
        spec = fn.args
        names = [a.arg for a in [*spec.posonlyargs, *spec.args]]
        saved, self.frames = self.frames, list(fn.frames)
        self.depth += 1
        try:
            frame: dict[str, Any] = {name: UNKNOWN for name in names}
            for name, default in zip(reversed(names), reversed(spec.defaults)):
                frame[name] = self.expr(default)
            for a, default in zip(spec.kwonlyargs, spec.kw_defaults):
                frame[a.arg] = self.expr(default) if default is not None else UNKNOWN
            frame.update(zip(names, args))
            if spec.vararg:
                frame[spec.vararg.arg] = tuple(args[len(names):])
            frame.update((k, v) for k, v in kwargs.items() if k in frame)
            self.frames.append(frame)
            if not isinstance(fn.body, list):
                return self.expr(fn.body)
            yields = any(isinstance(x, (ast.Yield, ast.YieldFrom)) for s in fn.body for x in ast.walk(s))
            if yields:
                frame["yielded "] = []
            signal = self.block(fn.body)
            if yields:
                return frame["yielded "]
            return signal[1] if isinstance(signal, tuple) else None
        finally:
            self.depth -= 1
            self.frames = saved

    def x_Yield(self, n: ast.Yield) -> Any:
        out = self.frames[-1].get("yielded ")
        if isinstance(out, list) and len(out) < MAX_ITEMS:
            out.append(self.expr(n.value))
        return None

    def note_execution(self, name: str, value: Any) -> None:
        if isinstance(value, (list, tuple)) and value and all(isinstance(v, str) for v in value):
            value = " ".join(value)
        if isinstance(value, bytes):
            value = value.decode("utf-8", "replace")
        if isinstance(value, str) and value.strip():
            self.out.executed.append((value, name))
            if GAP in value:
                self.out.unresolved = True
        else:
            self.out.unresolved = True

    def known_call(self, name: str, args: list[Any], kwargs: dict[str, Any]) -> Any:
        tech = self.out.techniques
        a = args[0] if args else None
        if name in _PRINTERS:
            raw = name.startswith("sys.")
            sep = kwargs.get("sep") if isinstance(kwargs.get("sep"), str) else " "
            end = "" if raw else kwargs.get("end") if isinstance(kwargs.get("end"), str) else "\n"
            if len(self.stdout) < MAX_ITEMS:
                self.stdout.append(sep.join(as_text(v) for v in args)[:MAX_TEXT] + end)
            return None
        if name in DANGEROUS_CALLS or name.startswith("subprocess."):
            self.out.dangerous_calls.add(name)
            self.note_execution(name, a)
            if name in {"exec", "eval"} and isinstance(a, str) and self.depth < 3:
                try:
                    tree = ast.parse(a.strip())
                except (SyntaxError, ValueError, MemoryError, RecursionError):
                    return UNKNOWN
                self.depth += 1
                try:
                    if name == "eval" and len(tree.body) == 1 and isinstance(tree.body[0], ast.Expr):
                        return self.expr(tree.body[0].value)
                    self.block(tree.body)
                finally:
                    self.depth -= 1
            return UNKNOWN
        if name in _DECODERS:
            tech.add(_DECODERS[name] + "_decode")
            return decode_text(_DECODERS[name], a)
        if name == "codecs.decode":
            kind = _CODECS.get(str(args[1] if len(args) > 1 else kwargs.get("encoding", "")).lower().replace("-", "_"))
            if kind:
                tech.add(kind + "_decode")
                return decode_text(kind, a)
            return self.method(a, "decode", [], {})
        if name == "chr":
            if isinstance(a, int) and 0 <= a <= 0x10FFFF:
                tech.add("chr_assembly")
                return chr(a)
            return UNKNOWN
        if name == "ord":
            return ord(a) if isinstance(a, (str, bytes)) and len(a) == 1 else UNKNOWN
        if name == "str":
            if isinstance(a, bytes) and (len(args) > 1 or kwargs):
                return self.method(a, "decode", [], {})
            return as_text(a) if args else ""
        if name == "int":
            if isinstance(a, str) and len(a) <= 64:
                return int(a, args[1] if len(args) > 1 else kwargs.get("base", 10))
            return int(a) if _is_num(a) else UNKNOWN
        if name == "float":
            return float(a) if _is_num(a) or (isinstance(a, str) and len(a) < 40) else UNKNOWN
        if name == "bool":
            t = self.truth(a)
            return UNKNOWN if t is None else t
        if name == "len":
            return len(a) if isinstance(a, (str, bytes, list, tuple, dict)) else UNKNOWN
        if name == "range":
            return list(range(*args)[:MAX_ITEMS]) if all(isinstance(v, int) for v in args) else UNKNOWN
        if name in {"list", "tuple", "set", "iter"}:
            got = self.items(a) if args else []
            return UNKNOWN if got is None else tuple(got) if name == "tuple" else list(dict.fromkeys(got)) if name == "set" and all(map(_is_scalar, got)) else got
        if name == "dict":
            return dict(kwargs) if not args else dict(a) if isinstance(a, (dict, list)) else UNKNOWN
        if name in {"bytes", "bytearray"}:
            if isinstance(a, (list, tuple)):
                tech.add("chr_assembly")
                return bytes(a)
            return a if isinstance(a, bytes) else a.encode("utf-8", "replace") if isinstance(a, str) else UNKNOWN
        if name == "reversed":
            got = self.items(a)
            if got is None:
                return UNKNOWN
            tech.add("reverse_assembly")
            return got[::-1]
        if name == "sorted":
            got = self.items(a)
            if got is None or not all(map(_comparable, got)):
                return UNKNOWN
            key = kwargs.get("key")
            if key is not None:
                keys = [self.call(key, [v], {}) for v in got]
                if not all(map(_is_scalar, keys)):
                    return UNKNOWN
                got = [got[i] for i in sorted(range(len(got)), key=keys.__getitem__)]
            else:
                got = sorted(got)
            return got[::-1] if kwargs.get("reverse") is True else got
        if name == "enumerate":
            got = self.items(a)
            start = args[1] if len(args) > 1 else kwargs.get("start", 0)
            return UNKNOWN if got is None or not isinstance(start, int) else [(i + start, v) for i, v in enumerate(got)]
        if name == "zip":
            lists = [self.items(v) for v in args]
            return UNKNOWN if any(v is None for v in lists) else list(zip(*lists))  # type: ignore[arg-type]
        if name in {"map", "filter"}:
            lists = [self.items(v) for v in args[1:]]
            if not lists or any(v is None for v in lists):
                return UNKNOWN
            got = [(v, self.call(a, list(v), {})) for v in zip(*lists)]  # type: ignore[arg-type]
            if name == "map":
                return [r for _, r in got]
            keep = [(v[0], self.truth(r)) for v, r in got]
            return UNKNOWN if any(k is None for _, k in keep) else [v for v, k in keep if k]
        if name == "functools.reduce":
            got = self.items(args[1])
            if got is None:
                return UNKNOWN
            acc = args[2] if len(args) > 2 else got.pop(0)
            for v in got:
                acc = _cap(self.call(a, [acc, v], {}))
            return acc
        if name in {"sum", "min", "max", "any", "all"}:
            got = self.items(a) if len(args) == 1 else list(args)
            if got is None or any(self.truth(v) is None or not _is_scalar(v) for v in got):
                return UNKNOWN
            return {"sum": sum, "min": min, "max": max, "any": any, "all": all}[name](got)
        if name in {"abs", "round"}:
            return {"abs": abs, "round": round}[name](a) if _is_num(a) else UNKNOWN
        if name in {"hex", "bin", "oct"}:
            return {"hex": hex, "bin": bin, "oct": oct}[name](a) if isinstance(a, int) else UNKNOWN
        if name == "str.maketrans":
            if isinstance(a, dict):
                return {ord(k) if isinstance(k, str) and len(k) == 1 else k: v for k, v in a.items()}
            return str.maketrans(*args) if all(isinstance(v, str) for v in args) else UNKNOWN
        if name == "getattr" and len(args) >= 2 and isinstance(args[1], str):
            return self.attribute(a, args[1])
        if name.startswith("str.") and args:
            return self.method(a, name[4:], args[1:], kwargs)
        if name.startswith("operator.") and len(args) == 2:
            op = {"add": ast.Add, "concat": ast.Add, "xor": ast.BitXor, "sub": ast.Sub, "mul": ast.Mult, "mod": ast.Mod}.get(name[9:])
            return self.binop(op(), *args) if op else UNKNOWN
        if name.rsplit(".", 1)[-1] in _DATABASE_METHODS and isinstance(a, str):
            self.out.executed.append((a, "database"))
        return UNKNOWN

    def method(self, target: Any, name: str, args: list[Any], kwargs: dict[str, Any]) -> Any:
        tech = self.out.techniques
        a = args[0] if args else None
        if target is UNKNOWN or isinstance(target, (_Method, _Func)):
            if name in _DATABASE_METHODS and isinstance(a, str):
                self.out.executed.append((a, "database"))
            return UNKNOWN
        if isinstance(target, str):
            if name == "join":
                got = self.items(a)
                if got is None:
                    return UNKNOWN
                tech.add("join_assembly")
                parts, size = [], 0
                for v in got:
                    parts.append(v if isinstance(v, str) else GAP)
                    size += len(parts[-1]) + len(target)
                    if size > MAX_TEXT:
                        break
                return target.join(parts)[:MAX_TEXT]
            if name == "format":
                tech.add("format_assembly")
                return safe_format(target, args, kwargs)
            if name == "encode":
                return target.encode("utf-8", "replace")
            if name == "translate" and isinstance(a, dict):
                tech.add("translate_table")
                return target.translate({k: v for k, v in a.items() if v is None or isinstance(v, (str, int))})[:MAX_TEXT]
            if name == "zfill":
                return target.zfill(min(a, 200))
            if name in _TEXT_METHODS and all(isinstance(v, (str, int, tuple)) or v is None for v in args):
                if name == "replace" and len(target) * len(args[1]) > MAX_TEXT * 10:
                    return UNKNOWN
                got = getattr(target, name)(*args)
                return list(got) if isinstance(got, tuple) else got
        if isinstance(target, bytes):
            if name == "decode":
                tech.add("bytes_decode")
                return target.decode("utf-8", "replace")
            if name == "hex":
                return target.hex()
            if name in {"strip", "replace", "split"} and all(isinstance(v, bytes) for v in args):
                return getattr(target, name)(*args)[:MAX_TEXT]
        if isinstance(target, list):
            if name == "append" and len(target) < MAX_ITEMS:
                target.append(a)
                return None
            if name == "extend" and self.items(a) is not None and len(target) < MAX_ITEMS:
                target.extend(self.items(a) or [])
                return None
            if name == "insert" and isinstance(a, int) and len(target) < MAX_ITEMS:
                target.insert(a, args[1])
                return None
            if name == "reverse":
                tech.add("reverse_assembly")
                target.reverse()
                return None
            if name == "pop":
                return target.pop(a if isinstance(a, int) else -1)
            if name == "copy":
                return list(target)
            if name in {"index", "count"} and _comparable(target) and _is_scalar(a):
                return getattr(target, name)(a)
            self.guessing = True
        if isinstance(target, dict):
            if name == "get":
                return target.get(a, args[1] if len(args) > 1 else None) if isinstance(a, (str, int, bytes)) else UNKNOWN
            if name in {"keys", "values", "items"}:
                return list(getattr(target, name)())
        return UNKNOWN


def _join_lines(text: str) -> str:
    """Printed text as one readable line. Words printed one per line belong together."""
    lines = [x.strip() for x in text[: MAX_TEXT * 2].splitlines() if x.strip()]
    if len(lines) > 1 and all(len(x) == 1 for x in lines):
        return "".join(lines)
    if all(len(x.split()) <= 2 for x in lines):
        return " ".join(lines)[:MAX_TEXT]
    return ".\n".join(lines)[:MAX_TEXT]


def run_python(tree: ast.Module, steps: int = MAX_STEPS) -> tuple[ProgramOutput, int]:
    """Interpret a parsed snippet. Returns its output and the steps left in the budget."""
    vm = Interpreter(steps)
    out = vm.run(tree)
    return out, max(0, vm.steps)
