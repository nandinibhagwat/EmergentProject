"""Secret fixes must not damage unrelated lines: a hidden value can never move, and an
env template only gains or blanks the variables the code now reads."""

from app.agent.fixes import apply_edits, run_fixes, scope_problems
from app.agent.loop import mask_secrets
from app.analysis.model import Finding
from app.analysis.repo import Repo
from tests.test_agent import ScriptedClient, response, tool_use

ENV = (
    "RETENTION_DAYS=30\n"
    "JWT_SECRET=dev-only-9f8a7b6c5d4e3f2a1b0c\n"
    "\n"
    "# Local Grafana login (change before exposing any monitoring service)\n"
    "GRAFANA_ADMIN_USER=admin\n"
)
JWT = (
    "from datetime import datetime\n"
    "\n"
    "# In a real app the key lives in .env\n"
    'SECRET_KEY = "kq83jfa9xz2mvnqp1r"\n'
    'ALGORITHM = "HS256"\n'
)
FILES = {".env.example": ENV, "app/auth/jwt_handler.py": JWT}
TARGET = Finding(
    "hardcoded-jwt-secret",
    "security",
    "high",
    "Token signing secret hard-coded",
    "d",
    "f",
    file="app/auth/jwt_handler.py",
    line=4,
)
CODE_EDIT = {
    "file": "app/auth/jwt_handler.py",
    "find": 'SECRET_KEY = "[masked]"',
    "replace": 'import os\n\nSECRET_KEY = os.environ["JWT_SECRET"]',
}
shown = mask_secrets(".env.example", ENV)
JWT_SHOWN = (
    "JWT_SECRET=[masked]\n\n# Local Grafana login (change before exposing any monitoring service)"
)
assert JWT_SHOWN in shown


def test_a_mask_moved_to_another_line_is_refused():
    repo = Repo.from_dict(FILES)
    moved = {"file": ".env.example", "find": JWT_SHOWN, "replace": "JWT_SECRET=\n\n[masked]"}
    changed, err = apply_edits(repo, [moved])
    assert changed == {} and "not copied unchanged" in err
    kept = {
        "file": ".env.example",
        "find": "RETENTION_DAYS=[masked]\nJWT_SECRET=[masked]",
        "replace": "RETENTION_DAYS=[masked]\nJWT_SECRET=",
    }
    changed, err = apply_edits(repo, [kept])
    assert err is None
    assert changed[".env.example"].startswith("RETENTION_DAYS=30\nJWT_SECRET=\n\n# Local Grafana")


def test_unrelated_env_lines_and_far_code_lines_are_refused():
    repo = Repo.from_dict(FILES)
    comment_gone = {
        ".env.example": ENV.replace(
            "# Local Grafana login (change before exposing any monitoring service)\n", ""
        ).replace("JWT_SECRET=dev-only-9f8a7b6c5d4e3f2a1b0c", "JWT_SECRET="),
        "app/auth/jwt_handler.py": JWT.replace('"kq83jfa9xz2mvnqp1r"', 'os.environ["JWT_SECRET"]'),
    }
    problems = scope_problems(repo, comment_gone, TARGET)
    assert problems and "Local Grafana login" in problems[0]

    other_key = {
        **comment_gone,
        ".env.example": ENV.replace("GRAFANA_ADMIN_USER=admin", "GRAFANA_ADMIN_USER="),
    }
    assert "GRAFANA_ADMIN_USER" in " ".join(scope_problems(repo, other_key, TARGET))

    good = {
        ".env.example": ENV.replace("JWT_SECRET=dev-only-9f8a7b6c5d4e3f2a1b0c", "JWT_SECRET="),
        "app/auth/jwt_handler.py": "import os\n"
        + JWT.replace('"kq83jfa9xz2mvnqp1r"', 'os.environ["JWT_SECRET"]'),
    }
    assert scope_problems(repo, good, TARGET) == []

    far_target = Finding(**{**TARGET.__dict__, "line": 40})
    long = "x = 1\n" * 60
    repo2 = Repo.from_dict({"app/auth/jwt_handler.py": long})
    far = {"app/auth/jwt_handler.py": "y = 2\n" + long[6:]}
    assert "far from the secret" in " ".join(scope_problems(repo2, far, far_target))


def test_mangled_fix_is_rejected_then_the_retry_passes():
    def mangled(req):
        edits = [
            CODE_EDIT,
            {"file": ".env.example", "find": JWT_SHOWN, "replace": "JWT_SECRET=\n\n[masked]"},
        ]
        return response(
            [tool_use("propose_fix", {"issue_id": 0, "summary": "a", "edits": edits}, 1)]
        )

    def comment_changed(req):
        note = req["messages"][-1]["content"][0]
        assert note["is_error"] and "not copied unchanged" in note["content"]
        edits = [
            CODE_EDIT,
            {
                "file": ".env.example",
                "find": JWT_SHOWN,
                "replace": "JWT_SECRET=\n\n# Grafana login",
            },
        ]
        return response(
            [tool_use("propose_fix", {"issue_id": 0, "summary": "b", "edits": edits}, 2)]
        )

    def right(req):
        note = req["messages"][-1]["content"][0]
        assert note["is_error"] and "does not need" in note["content"]
        edits = [
            CODE_EDIT,
            {"file": ".env.example", "find": "JWT_SECRET=[masked]", "replace": "JWT_SECRET="},
        ]
        return response(
            [tool_use("propose_fix", {"issue_id": 0, "summary": "c", "edits": edits}, 3)]
        )

    result = run_fixes(
        ScriptedClient([mangled, comment_changed, right]),
        Repo.from_dict(FILES),
        [TARGET],
        [0],
        fallbacks=False,
    )
    # Two tries are allowed: the second one (changed comment) is refused too, so no fix is kept.
    assert 0 not in result.fixes and "does not need" in result.rejected[0]
    assert len(result.history[0]) == 2
