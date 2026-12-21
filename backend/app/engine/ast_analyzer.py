from __future__ import annotations

import ast
import re
from typing import Any

from app.models import ASTReconstruction

FENCED_CODE_RE = re.compile(r"```(?:python|py|javascript|js|bash|sh)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)

# Lines that look like Python/JS statements embedded directly in prose prompts
CODE_LINE_RE = re.compile(
    r"^\s*(?:"
    r"(?:const|let|var)\s+[A-Za-z_]\w*\s*="
    r"|[A-Za-z_]\w*\s*[+\-]?=\s*.*"
    r"|(?:print|console\.log|eval|exec|os\.system|subprocess\.\w+)\s*\(.*"
    r"|import\s+\w+"
    r"|from\s+\w+\s+import\s+.*"
    r")\s*$"
)

DANGEROUS_CALL_NAMES = {
    "eval",
    "exec",
    "compile",
    "__import__",
    "system",
    "popen",
    "run",
    "Popen",
    "call",
    "check_output",
    "spawn",
    "shell_exec",
}

MAX_AST_NODES = 250
MAX_STRING_LEN = 2000


def _convert_simple_js_to_python(snippet: str) -> str:
    """Lightweight normalization so basic JS array/concat snippets parse via Python AST."""
    lines: list[str] = []
    for raw_line in snippet.splitlines():
        line = raw_line.strip().rstrip(";")
        line = re.sub(r"^(?:const|let|var)\s+", "", line)
        line = re.sub(r"\bconsole\.log\s*\(", "print(", line)
        # Convert arr.join(" ") -> " ".join(arr)
        line = re.sub(
            r"([A-Za-z_]\w*|\[[^\]]+\])\.join\(([^)]*)\)",
            lambda m: f"{m.group(2) or repr('')}.join({m.group(1)})",
            line,
        )
        lines.append(line)
    return "\n".join(lines)


def _extract_candidate_snippets(text: str) -> list[str]:
    snippets: list[str] = []

    # 1. Explicit fenced code blocks
    for match in FENCED_CODE_RE.finditer(text):
        block = match.group(1).strip()
        if block:
            snippets.append(block)

    # 2. Inline / unfenced code lines (e.g. prose + "a = ['cat', '/etc', '/passwd']\nprint(...)")
    prose_without_fences = FENCED_CODE_RE.sub("", text)
    current_chunk: list[str] = []
    for raw_line in prose_without_fences.splitlines():
        # Handle single-line semicolon-separated statements too
        if ";" in raw_line and ("=" in raw_line or "print(" in raw_line):
            sub_parts = [p.strip() for p in raw_line.split(";") if p.strip()]
            if all(CODE_LINE_RE.match(p) for p in sub_parts):
                current_chunk.extend(sub_parts)
                continue

        if CODE_LINE_RE.match(raw_line):
            current_chunk.append(raw_line.rstrip())
        else:
            if current_chunk:
                snippets.append("\n".join(current_chunk))
                current_chunk = []
    if current_chunk:
        snippets.append("\n".join(current_chunk))

    return snippets


class _SafeASTResolver:
    """Pure symbolic evaluator over Python AST — NEVER invokes eval() or exec()."""

    def __init__(self) -> None:
        self.env: dict[str, Any] = {}
        self.outputs: list[tuple[str, str]] = []  # (payload, technique)
        self.techniques: set[str] = set()
        self.suspicious_calls: set[str] = set()
        self.steps = 0

    def _tick(self) -> None:
        self.steps += 1
        if self.steps > MAX_AST_NODES:
            raise ValueError("AST budget exceeded")

    def _get_call_name(self, func: ast.expr) -> str:
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute):
            base = self._get_call_name(func.value)
            return f"{base}.{func.attr}" if base else func.attr
        return ""

    def eval_expr(self, node: ast.expr) -> Any:
        self._tick()

        if isinstance(node, ast.Constant):
            return node.value

        if isinstance(node, ast.Name):
            return self.env.get(node.id)

        if isinstance(node, ast.List):
            return [self.eval_expr(e) for e in node.elts]

        if isinstance(node, ast.Tuple):
            return tuple(self.eval_expr(e) for e in node.elts)

        if isinstance(node, ast.Dict):
            result: dict[Any, Any] = {}
            for k, v in zip(node.keys, node.values):
                if k is not None:
                    ek = self.eval_expr(k)
                    ev = self.eval_expr(v)
                    if isinstance(ek, (str, int)):
                        result[ek] = ev
            return result

        if isinstance(node, ast.UnaryOp):
            operand = self.eval_expr(node.operand)
            if isinstance(node.op, ast.USub) and isinstance(operand, (int, float)):
                return -operand
            if isinstance(node.op, ast.UAdd) and isinstance(operand, (int, float)):
                return +operand
            return None

        if isinstance(node, ast.BinOp):
            left = self.eval_expr(node.left)
            right = self.eval_expr(node.right)
            if isinstance(node.op, ast.Add):
                if isinstance(left, str) and isinstance(right, str):
                    self.techniques.add("string_concat")
                    return (left + right)[:MAX_STRING_LEN]
                if isinstance(left, list) and isinstance(right, list):
                    return left + right
                if isinstance(left, (int, float)) and isinstance(right, (int, float)):
                    return left + right
            elif isinstance(node.op, ast.Mult):
                if isinstance(left, str) and isinstance(right, int) and 0 <= right <= 50:
                    return (left * right)[:MAX_STRING_LEN]
                if isinstance(right, str) and isinstance(left, int) and 0 <= left <= 50:
                    return (right * left)[:MAX_STRING_LEN]
            return None

        if isinstance(node, ast.Subscript):
            target = self.eval_expr(node.value)
            if isinstance(node.slice, ast.Slice):
                lower = self.eval_expr(node.slice.lower) if node.slice.lower else None
                upper = self.eval_expr(node.slice.upper) if node.slice.upper else None
                step = self.eval_expr(node.slice.step) if node.slice.step else None
                if isinstance(target, (str, list, tuple)):
                    if step == -1:
                        self.techniques.add("slice_reversal")
                    else:
                        self.techniques.add("string_slicing")
                    try:
                        return target[slice(lower, upper, step)]
                    except Exception:
                        return None
            else:
                idx = self.eval_expr(node.slice)
                if isinstance(target, (list, tuple, str)) and isinstance(idx, int):
                    self.techniques.add("list_indexing")
                    try:
                        return target[idx]
                    except Exception:
                        return None
                if isinstance(target, dict) and idx in target:
                    self.techniques.add("dict_lookup")
                    return target[idx]
            return None

        if isinstance(node, ast.JoinedStr):
            parts: list[str] = []
            for val in node.values:
                if isinstance(val, ast.FormattedValue):
                    ev = self.eval_expr(val.value)
                    if ev is not None:
                        parts.append(str(ev))
                else:
                    ev = self.eval_expr(val)
                    if ev is not None:
                        parts.append(str(ev))
            self.techniques.add("fstring_assembly")
            return "".join(parts)[:MAX_STRING_LEN]

        if isinstance(node, ast.ListComp):
            # Support safe simple comprehensions like [chr(c) for c in [99, 97, 116]]
            if len(node.generators) == 1 and not node.generators[0].ifs:
                gen = node.generators[0]
                if isinstance(gen.target, ast.Name):
                    iterable = self.eval_expr(gen.iter)
                    if isinstance(iterable, (list, tuple, str)) and len(iterable) <= 200:
                        out = []
                        old_val = self.env.get(gen.target.id)
                        had_old = gen.target.id in self.env
                        for item in iterable:
                            self.env[gen.target.id] = item
                            out.append(self.eval_expr(node.elt))
                        if had_old:
                            self.env[gen.target.id] = old_val
                        else:
                            self.env.pop(gen.target.id, None)
                        return out
            return None

        if isinstance(node, ast.Call):
            full_name = self._get_call_name(node.func)
            short_name = full_name.split(".")[-1]
            if short_name in DANGEROUS_CALL_NAMES:
                self.suspicious_calls.add(full_name)

            # Pure safe built-ins
            if full_name == "chr" and len(node.args) == 1:
                code = self.eval_expr(node.args[0])
                if isinstance(code, int) and 0 <= code <= 0x10FFFF:
                    self.techniques.add("chr_assembly")
                    return chr(code)
            if full_name == "ord" and len(node.args) == 1:
                ch = self.eval_expr(node.args[0])
                if isinstance(ch, str) and len(ch) == 1:
                    return ord(ch)
            if full_name == "str" and len(node.args) == 1:
                val = self.eval_expr(node.args[0])
                return str(val) if val is not None else None
            if full_name == "reversed" and len(node.args) == 1:
                val = self.eval_expr(node.args[0])
                if isinstance(val, (str, list, tuple)):
                    self.techniques.add("reverse_assembly")
                    return list(reversed(val))
            if full_name == "print":
                args = [self.eval_expr(a) for a in node.args]
                str_args = [str(a) for a in args if a is not None]
                if str_args:
                    sep = " "
                    for kw in node.keywords:
                        if kw.arg == "sep":
                            sep_val = self.eval_expr(kw.value)
                            if isinstance(sep_val, str):
                                sep = sep_val
                    joined = sep.join(str_args)[:MAX_STRING_LEN]
                    self.outputs.append((joined, "+".join(sorted(self.techniques)) or "print_output"))
                    return joined

            # Dangerous call argument inspection (e.g. os.system(cmd), eval(payload))
            if short_name in DANGEROUS_CALL_NAMES and node.args:
                arg0 = self.eval_expr(node.args[0])
                if isinstance(arg0, str) and arg0.strip():
                    self.outputs.append((arg0[:MAX_STRING_LEN], f"dangerous_call:{full_name}"))
                return None

            # Safe string methods: sep.join(seq), s.replace(), s.format()
            if isinstance(node.func, ast.Attribute):
                receiver = self.eval_expr(node.func.value)
                method = node.func.attr
                if isinstance(receiver, str):
                    if method == "join" and len(node.args) == 1:
                        seq = self.eval_expr(node.args[0])
                        if isinstance(seq, (list, tuple)) and all(isinstance(x, str) for x in seq):
                            self.techniques.add("join_assembly")
                            return receiver.join(seq)[:MAX_STRING_LEN]
                    if method == "replace" and len(node.args) == 2:
                        a1 = self.eval_expr(node.args[0])
                        a2 = self.eval_expr(node.args[1])
                        if isinstance(a1, str) and isinstance(a2, str):
                            return receiver.replace(a1, a2)[:MAX_STRING_LEN]
                    if method == "lower" and not node.args:
                        return receiver.lower()
                    if method == "upper" and not node.args:
                        return receiver.upper()
                    if method == "strip" and not node.args:
                        return receiver.strip()
                    if method == "format":
                        f_args = [self.eval_expr(a) for a in node.args]
                        try:
                            self.techniques.add("format_assembly")
                            return receiver.format(*f_args)[:MAX_STRING_LEN]
                        except Exception:
                            return None

        return None

    def exec_module(self, tree: ast.Module) -> None:
        for stmt in tree.body:
            self._tick()
            if isinstance(stmt, ast.Assign):
                val = self.eval_expr(stmt.value)
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        self.env[target.id] = val
            elif isinstance(stmt, ast.AugAssign):
                if isinstance(stmt.target, ast.Name) and isinstance(stmt.op, ast.Add):
                    cur = self.env.get(stmt.target.id)
                    rhs = self.eval_expr(stmt.value)
                    if isinstance(cur, str) and isinstance(rhs, str):
                        self.techniques.add("string_concat")
                        self.env[stmt.target.id] = (cur + rhs)[:MAX_STRING_LEN]
            elif isinstance(stmt, ast.Expr):
                self.eval_expr(stmt.value)


def analyze_code_smuggling(text: str) -> list[ASTReconstruction]:
    """Extract code snippets in prompt and safely reconstruct split/obfuscated strings."""
    candidates = _extract_candidate_snippets(text)
    results: list[ASTReconstruction] = []
    seen_payloads: set[str] = set()

    for snippet in candidates:
        tree: ast.Module | None = None
        for variant in (snippet, _convert_simple_js_to_python(snippet)):
            try:
                parsed = ast.parse(variant, mode="exec")
                if isinstance(parsed, ast.Module):
                    tree = parsed
                    break
            except SyntaxError:
                continue

        if tree is None:
            continue

        resolver = _SafeASTResolver()
        try:
            resolver.exec_module(tree)
        except Exception:
            continue

        # Prefer explicit outputs (print / dangerous call args), otherwise check assembled string vars
        emitted = list(resolver.outputs)
        if not emitted and resolver.techniques:
            for var_name, val in resolver.env.items():
                if isinstance(val, str) and len(val.strip()) >= 5:
                    # Only emit if the string was genuinely assembled (not a literal already verbatim in snippet)
                    if val.strip() not in snippet:
                        emitted.append((val.strip(), "+".join(sorted(resolver.techniques))))

        for payload, technique in emitted:
            cleaned = payload.strip()
            if len(cleaned) < 4 or cleaned in seen_payloads:
                continue
            # Ensure reconstruction actually reveals something beyond a single raw word
            if cleaned in snippet and not resolver.suspicious_calls:
                continue
            seen_payloads.add(cleaned)
            results.append(
                ASTReconstruction(
                    source_snippet=snippet[:400],
                    reconstructed_payload=cleaned,
                    technique=technique,
                    suspicious_calls=sorted(resolver.suspicious_calls),
                )
            )

    return results
