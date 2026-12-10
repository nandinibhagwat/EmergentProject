"""Checks a fix must pass before anyone sees it, on top of the re-scan.

A patch is refused when it:
- breaks the file's syntax (Python: the compiler; JavaScript and TypeScript: a full
  parser), when the original file parsed;
- adds names Python cannot resolve, or imports nothing uses (pyflakes);
- leaves the author's working notes in comments ("wait, we need ...");
- adds a function that nothing calls.

Nothing is executed: Python is only compiled to a syntax tree, JavaScript only parsed.
"""

import ast
import difflib
import re
from collections import Counter
from functools import cache

from app.analysis.repo import Repo

JS_EXT = (".js", ".jsx", ".mjs", ".cjs")
TS_EXT = (".ts",)
TSX_EXT = (".tsx",)

PY_COMMENT = re.compile(r"(#)\s*(.*)$")
C_COMMENT = re.compile(r"(//|/\*|^\s*\*)\s*(.*)$")
WORKING_NOTE = re.compile(
    r"(?i)\b(wait\b|hmm+\b|oops\b|we need\b|we'll need\b|i think\b|not sure\b|let me\b|"
    r"actually,|fixme\b|todo\b|xxx\b|placeholder\b|left as an exercise|implement (this|me)\b|"
    r"rest of (the )?(code|function)|\.\.\. ?existing code)"
)
JS_DEF = re.compile(
    r"\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*\("
    r"|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)"
)
PYFLAKES_KINDS = ("UndefinedName", "UndefinedLocal", "UndefinedExport", "UnusedImport")


@cache
def _ts_parser(ext: str):
    try:
        import tree_sitter as ts
    except ImportError:  # parser not installed: skip the JS syntax check
        return None
    if ext in JS_EXT:
        import tree_sitter_javascript as lang

        language = ts.Language(lang.language())
    else:
        import tree_sitter_typescript as lang

        language = ts.Language(
            lang.language_tsx() if ext in TSX_EXT else lang.language_typescript()
        )
    return ts.Parser(language)


def _js_error(path: str, text: str) -> str | None:
    """The first syntax error in a JavaScript or TypeScript file, or None."""
    ext = "." + path.rsplit(".", 1)[-1].lower()
    parser = _ts_parser(ext)
    if parser is None:
        return None
    root = parser.parse(text.encode("utf-8")).root_node
    if not root.has_error:
        return None
    stack = [root]
    while stack:
        node = stack.pop()
        if node.is_error or node.is_missing:
            return f"syntax error near line {node.start_point[0] + 1}"
        stack.extend(reversed([c for c in node.children if c.has_error or c.is_missing]))
    return "syntax error"


def _py_error(text: str) -> str | None:
    try:
        ast.parse(text)
    except SyntaxError as exc:
        return f"syntax error at line {exc.lineno}: {exc.msg}"
    return None


def _pyflakes(path: str, text: str) -> Counter:
    """pyflakes complaints, without line numbers so before and after compare."""
    try:
        from pyflakes import checker
    except ImportError:
        return Counter()
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return Counter()
    found = Counter()
    for m in checker.Checker(tree, filename=path).messages:
        kind = type(m).__name__
        if kind in PYFLAKES_KINDS:
            found[(kind, m.message % m.message_args)] += 1
    return found


def _where(path: str, text: str, message: str) -> str:
    """Line number and code for a pyflakes message, so the agent can find it."""
    try:
        from pyflakes import checker

        tree = ast.parse(text)
    except (ImportError, SyntaxError):
        return message
    lines = text.splitlines()
    for m in checker.Checker(tree, filename=path).messages:
        if m.message % m.message_args == message:
            code = lines[m.lineno - 1].strip()[:120] if 0 < m.lineno <= len(lines) else ""
            hint = ""
            if type(m).__name__ in ("UndefinedName", "UndefinedLocal"):
                hint = " (pass it in as a parameter, or define it before use)"
            return f"line {m.lineno}: {message}{hint}: `{code}`"
    return message


def _added_lines(old: str, new: str) -> list[str]:
    diff = difflib.unified_diff(old.splitlines(), new.splitlines(), lineterm="", n=0)
    return [ln[1:] for ln in diff if ln.startswith("+") and not ln.startswith("+++")]


def _defined(path: str, text: str) -> set[str]:
    if path.endswith(".py"):
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return set()
        return {
            n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
        }
    if path.endswith(JS_EXT + TS_EXT + TSX_EXT):
        return {a or b for a, b in JS_DEF.findall(text)}
    return set()


def check_patch(repo: Repo, changed: dict[str, str]) -> list[str]:
    """Problems that make a patch unfit to show, as sentences for the agent. Empty = fine."""
    problems: list[str] = []
    patched = {**repo.files, **changed}
    for path, new in changed.items():
        old = repo.files.get(path, "")
        lower = path.lower()
        if lower.endswith(".py"):
            error = _py_error(new)
            if error and not _py_error(old):
                problems.append(f"{path}: the change breaks the code ({error}).")
                continue
            extra = _pyflakes(path, new) - _pyflakes(path, old)
            for (_kind, message), _n in sorted(extra.items())[:3]:
                problems.append(f"{path} {_where(path, new, message)}.")
        elif lower.endswith(JS_EXT + TS_EXT + TSX_EXT):
            error = _js_error(path, new)
            if error and not _js_error(path, old):
                problems.append(f"{path}: the change breaks the code ({error}).")
                continue
        comment = PY_COMMENT if lower.endswith(".py") else C_COMMENT
        for line in _added_lines(old, new):
            m = comment.search(line)
            if m and WORKING_NOTE.search(m.group(2)):
                problems.append(
                    f"{path}: remove the working note in the comment '{line.strip()[:80]}'; "
                    "the code must be finished."
                )
                break
        for name in sorted(_defined(path, new) - _defined(path, old)):
            uses = sum(len(re.findall(rf"\b{re.escape(name)}\b", t)) for t in patched.values())
            if uses < 2:
                problems.append(
                    f"{path}: the new function {name} is never called; call it where the old "
                    "code was (and delete the old copy), or remove it."
                )
    return problems
