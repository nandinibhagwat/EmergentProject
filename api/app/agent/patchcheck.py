"""Checks a fix must pass before anyone sees it, on top of the re-scan.

A patch is refused when it:
- breaks the file's syntax (Python: the compiler; JavaScript and TypeScript: a full
  parser), when the original file parsed;
- adds names Python cannot resolve, or imports nothing uses (pyflakes);
- leaves the author's working notes in comments ("wait, we need ...");
- adds a function that nothing calls;
- changes what an existing call receives: a value the old code passed becomes a
  fixed literal (`get_links(html, current_url)` -> `get_links(html, "")`), or is
  dropped. A refactor must pass the same values; this is how a "simpler" function
  that quietly stopped working is caught.

Nothing is executed: Python is only compiled to a syntax tree, JavaScript only parsed.
"""

import ast
import difflib
import re
from collections import Counter, defaultdict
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


# --- behaviour: calls must keep receiving the same values -------------------------

JS_LITERAL = {"string", "number", "null", "undefined", "true", "false"}


def _py_literal(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.List | ast.Tuple | ast.Set):
        return not node.elts
    if isinstance(node, ast.Dict):
        return not node.keys
    return False


def _py_built(node: ast.AST) -> bool:
    """A string assembled from values: f-string, "..." + x, "...".format(x), "..." % x."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Mod):
        return any(
            isinstance(side, ast.Constant) and isinstance(side.value, str) or _py_built(side)
            for side in (node.left, node.right)
        )
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return node.func.attr == "format" and isinstance(node.func.value, ast.Constant)
    return False


def _py_calls(text: str) -> dict[str, list[dict]] | None:
    """Calls by callee (last name part): slot -> (source, is a fixed literal)."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    calls: dict[str, list[dict]] = defaultdict(list)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if any(isinstance(a, ast.Starred) for a in node.args) or any(
            k.arg is None for k in node.keywords
        ):
            continue  # *args / **kwargs: the slots cannot be compared
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
        if not name:
            continue
        slots = {i: (ast.unparse(a), _py_literal(a), _py_built(a)) for i, a in enumerate(node.args)}
        slots.update(
            {
                k.arg: (ast.unparse(k.value), _py_literal(k.value), _py_built(k.value))
                for k in node.keywords
            }
        )
        calls[name].append({"text": ast.unparse(node), "slots": slots})
    return calls


def _js_literal(node) -> bool:
    if node.type in JS_LITERAL:
        return True
    if node.type == "identifier" and node.text == b"undefined":
        return True
    if node.type == "template_string":
        return not any(c.type == "template_substitution" for c in node.children)
    if node.type in ("array", "object"):
        return node.named_child_count == 0
    return False


def _js_built(node) -> bool:
    """A string assembled from values: `...${x}` or "..." + x."""
    if node.type == "template_string":
        return any(c.type == "template_substitution" for c in node.children)
    if node.type == "binary_expression":
        return any(c.type in ("string", "template_string") for c in node.children)
    return False


def _js_calls(path: str, text: str) -> dict[str, list[dict]] | None:
    ext = "." + path.rsplit(".", 1)[-1].lower()
    parser = _ts_parser(ext)
    if parser is None:
        return None
    root = parser.parse(text.encode("utf-8")).root_node
    if root.has_error:
        return None
    calls: dict[str, list[dict]] = defaultdict(list)
    stack = [root]
    while stack:
        node = stack.pop()
        stack.extend(node.children)
        if node.type != "call_expression":
            continue
        func = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if func is None or args is None or args.type != "arguments":
            continue
        if func.type == "member_expression":
            prop = func.child_by_field_name("property")
            name = prop.text.decode() if prop is not None else None
        elif func.type == "identifier":
            name = func.text.decode()
        else:
            name = None
        values = [c for c in args.named_children if c.type != "comment"]
        if not name or any(c.type == "spread_element" for c in values):
            continue
        slots = {i: (c.text.decode(), _js_literal(c), _js_built(c)) for i, c in enumerate(values)}
        calls[name].append({"text": node.text.decode(), "slots": slots})
    return calls


def _calls(path: str, text: str) -> dict[str, list[dict]] | None:
    lower = path.lower()
    if lower.endswith(".py"):
        return _py_calls(text)
    if lower.endswith(JS_EXT + TS_EXT + TSX_EXT):
        return _js_calls(path, text)
    return None


def _slot_name(slot) -> str:
    return f"argument {slot + 1}" if isinstance(slot, int) else f"`{slot}=`"


def behaviour_problems(repo: Repo, changed: dict[str, str]) -> list[str]:
    """Calls whose arguments the change altered in a way that changes what the code does.

    For every call to a function the old code also called, a value the old code always
    passed as an expression (a variable, an attribute, another call) must not become a
    fixed literal, and must not be dropped. Literals may be replaced or removed (taking out
    a hard-coded default is how secrets are fixed), and calls to new helpers are free.
    """
    problems: list[str] = []
    for path, new in changed.items():
        old = repo.files.get(path, "")
        before, after = _calls(path, old), _calls(path, new)
        if not before or after is None:
            continue
        old_texts = {c["text"] for cs in before.values() for c in cs}
        for name, new_calls in sorted(after.items()):
            old_calls = before.get(name)
            if not old_calls:
                continue
            for call in new_calls:
                if call["text"] in old_texts:
                    continue  # unchanged call
                issues = []
                common = set.intersection(*(set(c["slots"]) for c in old_calls))
                for slot in sorted(common, key=str):
                    olds = [c["slots"][slot] for c in old_calls]
                    if any(lit for _, lit, _ in olds):
                        continue  # the old code already passed a fixed value here
                    was = olds[0][0]
                    if (
                        slot in call["slots"]
                        and call["slots"][slot][1]
                        and all(built for _, _, built in olds)
                        and len(call["slots"]) > min(len(c["slots"]) for c in old_calls)
                    ):
                        # A string built from values became a fixed string and the values
                        # moved into new arguments: the parameterised-query fix.
                        continue
                    if slot not in call["slots"]:
                        issues.append(f"{_slot_name(slot)} (`{was[:60]}`) is no longer passed")
                    elif call["slots"][slot][1]:
                        now = call["slots"][slot][0]
                        issues.append(
                            f"{_slot_name(slot)} changed from `{was[:60]}` to the fixed value "
                            f"`{now[:40]}`"
                        )
                if issues:
                    example = next(
                        (c["text"] for c in old_calls if c["text"] not in {call["text"]}), ""
                    )
                    problems.append(
                        f"{path}: the change alters what the code does: `{call['text'][:100]}` "
                        f"({'; '.join(issues)}). The old code called "
                        f"`{example[:100]}`. Pass the same values (give a new helper a "
                        "parameter for them) so the feature keeps working."
                    )
                    if len(problems) >= 3:
                        return problems
    return problems
