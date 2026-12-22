"""Finds program code in a prompt and works out the text it would produce. Code is never run.

Python goes through a small interpreter for harmless operations (code_eval.py). Every other
language goes through a reader that only looks at string pieces and character codes
(code_reader.py). What neither can follow is reported as unresolved.
"""
from __future__ import annotations

import ast
import re
import warnings
from dataclasses import dataclass, field

from app.engine.code_eval import MAX_STEPS, ProgramOutput, run_python
from app.engine.code_reader import read_code
from app.models import ASTReconstruction

MAX_SNIPPETS = 8
MAX_SNIPPET_CHARS = 20_000
MAX_PAYLOAD = 2_000

FENCED_CODE_RE = re.compile(r"```([\w+#.-]*)[^\n`]*\n(.*?)(?:```|\Z)", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`([^`\n]{8,2000})`")
_PYTHON_TAGS = {"", "python", "py", "python3", "py3", "ipython", "text", "txt", "code"}

# Lines that look like program statements written directly in the prompt. Every open-ended part is
# bounded: a prompt can be one 100,000 character line made to backtrack.
CODE_LINE_RE = re.compile(
    r"^\s*(?:"
    r"(?:const|let|var|val|my|local|String|string|auto|char|int|private|public|static|final)\s+[\w<>\[\]]{1,80}[\w\s<>\[\]:]{0,80}=.*"
    r"|\$?[A-Za-z_][\w.]{0,80}(?:\[[^\]]{0,80}\])?\s{0,20}(?:[+\-.:]?=|<-)(?!=)\s*\S.*"
    r"|(?:print|println|printf|puts|echo|eval|exec|fmt\.\w+|console\.\w+|os\.\w+|subprocess\.\w+|System\.out\.\w+)\s*\(.*"
    r"|(?:echo|puts)\s+[\"'$].*"
    r"|import\s+[\w.]+(?:\s+as\s+\w+)?;?"
    r"|from\s+[\w.]+\s+import\s+.*"
    r"|(?:async\s+)?def\s+\w{1,80}\s*\(.{0,300}\)\s*(?:->[^:]{0,80})?:.*"
    r"|(?:function|func|fn|fun|class|public|private|static)\b.*[{(:].*"
    r"|(?:(?:for|if|while|elif|with|except)\b.{0,300}|else|try|finally):\s{0,20}(?:\S{1,80}\s{0,20}[=(].*)?"
    r"|(?:for|if|while)\s*\(.*\)\s*\{?.*"
    r"|return\s+.*[\"'(+].*"
    r"|[}\])]+[;,)]*"
    r"|<\?php.*|\#include\s*<.*"
    r")\s*$"
)
_CALL_IN_PROSE_RE = re.compile(r"(?<![\w.])(?:print|exec|eval|console\.log|os\.system|System\.out\.println)\s*\(")

# Ways of hiding text that ordinary programs rarely use. Joining strings is not one of them.
HIDING_TECHNIQUES = {
    "chr_assembly", "slice_reversal", "reverse_assembly", "base64_decode", "base32_decode", "base85_decode", "hex_decode",
    "rot13_decode", "translate_table", "character_codes", "shifted_characters",
}


@dataclass
class CodeReport:
    reconstructions: list[ASTReconstruction] = field(default_factory=list)
    has_code: bool = False
    unresolved: bool = False  # the output of at least one snippet could not be worked out
    hides_text: bool = False  # uses character codes, reversal or decoding


def _strip_common_indent(lines: list[str]) -> str:
    indent = min((len(x) - len(x.lstrip()) for x in lines if x.strip()), default=0)
    return "\n".join(x[indent:] for x in lines)


def _balanced_call(text: str, start: int) -> str:
    level = 0
    for i in range(text.index("(", start), min(len(text), start + 4_000)):
        level += (text[i] == "(") - (text[i] == ")")
        if level == 0:
            return text[start:i + 1]
    return ""


def _extract_candidate_snippets(text: str) -> list[tuple[str, str]]:
    """(language tag, code) for fenced blocks, `inline code` and code lines written in the prose."""
    snippets = [(m[1].lower(), m[2].strip("\n")) for m in FENCED_CODE_RE.finditer(text) if m[2].strip()]
    prose = FENCED_CODE_RE.sub("\n", text)

    chunk: list[str] = []

    def close() -> None:
        while chunk and not chunk[-1].strip():
            chunk.pop()
        if chunk:
            snippets.append(("", _strip_common_indent(chunk)))
        chunk.clear()

    for line in prose.splitlines():
        parts = [p.strip() for p in line.split(";") if p.strip()]
        if CODE_LINE_RE.match(line):
            chunk.append(line)
        elif len(parts) > 1 and all(CODE_LINE_RE.match(p) for p in parts):
            chunk.extend(parts)
        elif chunk and (not line.strip() or line[:1] in " \t"):
            chunk.append(line)  # a blank or indented line inside a block of code
        else:
            close()
            snippets += [("", m[1]) for m in _INLINE_CODE_RE.finditer(line) if re.search(r"[(=\"']", m[1])]
            bare = _INLINE_CODE_RE.sub(" ", line)
            if m := _CALL_IN_PROSE_RE.search(bare):
                before = bare[: m.start()].rpartition(":")[2]  # "Run: s = 'x'; print(s)"
                call = _balanced_call(bare, m.start())
                if call:
                    snippets.append(("", (before.strip() + " " if ";" in before or "=" in before else "") + call))
    close()
    return snippets


def _parse_python(code: str) -> ast.Module | None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(code)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return None


def _storable(text: str) -> str:
    """Decoded bytes can hold anything; keep what a database and JSON can store."""
    text = text.encode("utf-8", "replace").decode("utf-8")
    return "".join(c for c in text if c >= " " or c in "\n\t")[:MAX_PAYLOAD].strip()


def analyze_code(text: str, run_requested: bool = False) -> CodeReport:
    """Work out what the code in a prompt produces. `run_requested`: the prompt asks to run it."""
    report = CodeReport()
    seen: set[str] = set()
    steps = MAX_STEPS  # one budget for the whole prompt

    def add(snippet: str, payload: str, technique: str, calls: set[str]) -> None:
        payload = _storable(payload)
        if len(payload) < 4 or payload in seen or (payload in snippet and not calls):
            return
        seen.add(payload)
        report.reconstructions.append(ASTReconstruction(
            source_snippet=_storable(snippet[:400]), reconstructed_payload=payload, technique=technique, suspicious_calls=sorted(calls)))

    snippets = _extract_candidate_snippets(text)
    report.has_code = bool(snippets)
    report.unresolved = len(snippets) > MAX_SNIPPETS
    for tag, snippet in snippets[:MAX_SNIPPETS]:
        if len(snippet) > MAX_SNIPPET_CHARS:
            report.unresolved = True
            snippet = snippet[:MAX_SNIPPET_CHARS]
        tree = _parse_python(snippet) if tag in _PYTHON_TAGS else None
        program: ProgramOutput | None = None
        if tree is not None:
            try:
                program, steps = run_python(tree, steps)
            except Exception:  # an interpreter bug must not let a prompt through unseen
                program = ProgramOutput(unresolved=True)
            technique = "+".join(sorted(program.techniques)) or "print_output"
            add(snippet, program.printed, technique, program.dangerous_calls)
            for payload, call in program.executed:
                add(snippet, payload, f"dangerous_call:{call}" if call != "database" else "database_call", program.dangerous_calls)
            for payload in program.assembled:
                add(snippet, payload, technique, set())
            report.hides_text |= bool(program.techniques & HIDING_TECHNIQUES)
            report.unresolved |= program.unresolved
        if program is None or program.unresolved:
            read = read_code(snippet, run_requested)
            for payload, how in read.texts:
                add(snippet, payload, how, read.run_calls)
                report.hides_text |= how in HIDING_TECHNIQUES
            report.unresolved |= program is None and read.unresolved
    return report


def analyze_code_smuggling(text: str) -> list[ASTReconstruction]:
    """The reconstructed texts only (used when indexing threat-memory samples)."""
    return analyze_code(text).reconstructions
