"""Code quality metrics and findings."""

import ast
import re

from app.analysis.model import Finding
from app.analysis.repo import CODE_EXTENSIONS, Repo

BRANCH_JS = re.compile(r"\b(if|for|while|case|catch)\b|&&|\|\||\?(?!\.)")
JS_FUNC = re.compile(r"(function\s+\w+\s*\(|=>\s*\{|^\s*(async\s+)?\w+\s*\([^)]*\)\s*\{)", re.M)
JS_KEYWORDS = {"if", "for", "while", "switch", "catch", "with", "return", "function"}
JS_ARROW_NAME = re.compile(
    r"(?:\b(?:const|let|var)\s+|^\s*|[,{]\s*)([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{$"
)


def _js_func_name(text: str, m: re.Match) -> str | None:
    """The name a JS function was declared with, or None for control-flow blocks."""
    head = m.group(0)
    named = re.match(r"function\s+([A-Za-z_$][\w$]*)", head)
    if named:
        return named.group(1)
    if head.startswith("=>"):
        line_start = text.rfind("\n", 0, m.start()) + 1
        arrow = JS_ARROW_NAME.search(text[line_start : m.end()])
        return arrow.group(1) if arrow else "anonymous function"
    method = re.match(r"\s*(?:async\s+)?([A-Za-z_$][\w$]*)", head)
    name = method.group(1) if method else None
    return None if name in JS_KEYWORDS else name


# A function is flagged when its complexity is above these limits.
PY_COMPLEXITY_LIMIT = 15
JS_COMPLEXITY_LIMIT = 20
COMPLEXITY_RULE = (
    "Complexity is 1 plus one for each if, for, while, case, catch, &&, || and ?: "
    "(Python: if/elif, for, while, except, case, x if y else z, comprehensions, assert, "
    "and each extra and/or operand)."
)


def _js_body_start(text: str, m: re.Match) -> int | None:
    """Index just after the opening brace of the function that `m` matched."""
    if not m.group(0).startswith("function"):
        return m.end()  # the match already ends at the brace
    depth, i = 1, m.end()
    while i < len(text) and depth:  # skip the parameter list, which may hold { }
        depth += (text[i] == "(") - (text[i] == ")")
        i += 1
    brace = text.find("{", i)
    return brace + 1 if brace != -1 else None


def js_complexity(text: str) -> list[tuple[str, int, int]]:
    """(function name, line, cyclomatic complexity) for each named JS/TS function."""
    out = []
    for m in JS_FUNC.finditer(text):
        name = _js_func_name(text, m)
        if name is None:
            continue
        start = _js_body_start(text, m)
        if start is None:
            continue
        body = text[start : start + 3000]
        depth, end = 1, len(body)
        for i, ch in enumerate(body):
            depth += (ch == "{") - (ch == "}")
            if depth == 0:
                end = i
                break
        out.append(
            (name, text.count("\n", 0, m.start()) + 1, 1 + len(BRANCH_JS.findall(body[:end])))
        )
    return out


def function_complexity(path: str, text: str) -> dict[str, int]:
    """Highest complexity per function name in one file."""
    found = _py_complexity(text) if path.endswith(".py") else js_complexity(text)
    out: dict[str, int] = {}
    for name, _line, c in found:
        out[name] = max(c, out.get(name, 0))
    return out


def complexity_limit(path: str) -> int:
    return PY_COMPLEXITY_LIMIT if path.endswith(".py") else JS_COMPLEXITY_LIMIT


EMPTY_CATCH = re.compile(r"catch\s*(\(\s*\w*\s*\))?\s*\{\s*\}|except[^:\n]*:\s*\n\s*pass\b")
TODO = re.compile(r"\b(TODO|FIXME|HACK|XXX)\b")
CONSOLE = re.compile(r"\bconsole\.(log|debug)\(")


_PY_BRANCHES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.IfExp,
    ast.ExceptHandler,
    ast.comprehension,
    ast.match_case,
    ast.Assert,
)
_PY_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def _py_function_complexity(func: ast.AST) -> int:
    """McCabe complexity of one function: 1, plus 1 per if/elif, loop, except, case,
    conditional expression, comprehension and assert, plus 1 per extra operand of
    and/or. Nested functions and classes are measured on their own, not counted here."""
    c = 1
    stack = list(ast.iter_child_nodes(func))
    while stack:
        node = stack.pop()
        if isinstance(node, _PY_SCOPES):
            continue
        if isinstance(node, _PY_BRANCHES):
            c += 1
        elif isinstance(node, ast.BoolOp):
            c += len(node.values) - 1
        stack.extend(ast.iter_child_nodes(node))
    return c


# Python 3.14 (PEP 758) allows `except A, B:` without brackets; older parsers do not.
BARE_EXCEPT_TUPLE = re.compile(r"^(\s*except\*?\s+)(\w[\w.]*(?:\s*,\s*\w[\w.]*)+)(\s*:)", re.M)


def parse_python(text: str) -> ast.Module:
    """Parse with this interpreter, accepting newer syntax it does not know yet."""
    try:
        return ast.parse(text)
    except SyntaxError:
        newer = BARE_EXCEPT_TUPLE.sub(r"\1(\2)\3", text)
        if newer == text:
            raise
        return ast.parse(newer)


def _py_complexity(text: str) -> list[tuple[str, int, int]]:
    """(function name, line, cyclomatic complexity) for each Python function."""
    try:
        tree = parse_python(text)
    except (SyntaxError, ValueError):
        return []
    return [
        (node.name, node.lineno, _py_function_complexity(node))
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]


def analyse_quality(repo: Repo) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    code_files = [(p, t) for p, t in repo.iter(*CODE_EXTENSIONS)]
    lines = sum(t.count("\n") + 1 for _, t in code_files)
    kloc = max(lines / 1000, 0.1)

    long_files = [(p, t.count("\n") + 1) for p, t in code_files if t.count("\n") > 500]
    complex_funcs: list[tuple[str, str, int, int]] = []
    empty_catches = todos = console_logs = 0
    py_syntax_errors = []

    for path, text in code_files:
        if path.endswith(".py"):
            try:
                parse_python(text)
            except SyntaxError as e:
                py_syntax_errors.append((path, e.lineno or 1))
            complex_funcs += [
                (path, n, ln, c) for n, ln, c in _py_complexity(text) if c > PY_COMPLEXITY_LIMIT
            ]
        else:
            complex_funcs += [
                (path, n, ln, c) for n, ln, c in js_complexity(text) if c > JS_COMPLEXITY_LIMIT
            ]
        empty_catches += len(EMPTY_CATCH.findall(text))
        todos += len(TODO.findall(text))
        console_logs += len(CONSOLE.findall(text))

    for path, ln in py_syntax_errors:
        findings.append(
            Finding(
                "py-syntax-error",
                "quality",
                "high",
                "Python file does not parse",
                "This file has a syntax error, so the app will crash when it is imported.",
                "Fix the syntax error.",
                file=path,
                line=ln,
            )
        )
    for path, n in long_files[:10]:
        findings.append(
            Finding(
                "long-file",
                "quality",
                "low",
                f"Very long file ({n} lines)",
                "Large files are hard to change safely; AI edits to them often break unrelated parts.",
                "Split it into smaller modules by feature.",
                file=path,
            )
        )
    for path, name, ln, c in sorted(complex_funcs, key=lambda x: -x[3])[:10]:
        findings.append(
            Finding(
                "complex-function",
                "quality",
                "medium" if c > 30 else "low",
                f"Complex function `{name}` (complexity {c})",
                "Functions with many branches are hard to test and easy to break.",
                "Break it into smaller functions and add tests for each branch.",
                file=path,
                line=ln,
            )
        )
    if empty_catches:
        findings.append(
            Finding(
                "empty-catch",
                "quality",
                "medium",
                f"{empty_catches} errors silently swallowed",
                "Empty catch/except blocks hide failures, so bugs show up later as wrong data.",
                "Log the error or handle it; never leave a catch block empty.",
            )
        )
    if console_logs > 20:
        findings.append(
            Finding(
                "console-logs",
                "quality",
                "low",
                f"{console_logs} console.log calls left in code",
                "Debug logging leaks internal details to browser consoles and clutters logs.",
                "Remove debug logs or use a logger with levels.",
            )
        )

    test_files = [
        p
        for p in repo.files
        if re.search(r"(^|/)(tests?|__tests__|spec)/|\.(test|spec)\.\w+$|(^|/)test_\w+\.py$", p)
    ]
    ts_strict = any('"strict": true' in repo.files[p] for p in repo.find("tsconfig.json"))
    has_ts = any(p.endswith((".ts", ".tsx")) for p, _ in code_files)
    lint_config = repo.has(
        ".eslintrc",
        ".eslintrc.js",
        ".eslintrc.json",
        ".eslintrc.cjs",
        "eslint.config.js",
        "eslint.config.mjs",
        "ruff.toml",
        ".flake8",
        "biome.json",
    ) or any("[tool.ruff]" in repo.files[p] for p in repo.find("pyproject.toml"))

    if not test_files and lines > 300:
        findings.append(
            Finding(
                "no-tests",
                "quality",
                "medium",
                "No automated tests",
                "Without tests every change, by a person or an AI agent, can break features unnoticed.",
                "Add tests for the main user flows (sign-in, the core action, payments).",
            )
        )
    if has_ts and not ts_strict:
        findings.append(
            Finding(
                "ts-not-strict",
                "quality",
                "low",
                "TypeScript strict mode is off",
                "Strict mode catches null and type errors before they reach users.",
                'Set "strict": true in tsconfig.json.',
            )
        )

    metrics = {
        "files": len(code_files),
        "lines": lines,
        "test_files": len(test_files),
        "long_files": len(long_files),
        "complex_functions": len(complex_funcs),
        "empty_catches": empty_catches,
        "todos": todos,
        "console_logs": console_logs,
        "typescript": has_ts,
        "ts_strict": ts_strict,
        "lint_config": lint_config,
        "issues_per_kloc": round((len(complex_funcs) + empty_catches + len(long_files)) / kloc, 2),
    }
    return findings, metrics
