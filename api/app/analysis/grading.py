"""Scores and letter grades, following the Shipgate plan (section 4)."""

import re

from app.analysis.model import CheckResult, Finding
from app.analysis.text import plural

SEVERITY_WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 2, "info": 0}
# Code that never ships with the app: tests, demo and example apps, docs. Its issues are
# still listed, but they do not lower the security grade.
NOT_SHIPPED = re.compile(
    r"(?i)(^|/)(tests?|__tests__|spec|e2e|fixtures?|examples?|samples?|demos?|docs)/"
    r"|[._-](test|spec)\.\w+$|(^|/)test_[^/]+\.py$|(^|/)conftest\.py$"
)


def ships(f: Finding) -> bool:
    """Whether the finding is in code that runs in the deployed app."""
    return not (f.file and NOT_SHIPPED.search(f.file))


def letter(score: float) -> str:
    return (
        "A"
        if score >= 90
        else "B"
        if score >= 80
        else "C"
        if score >= 70
        else "D"
        if score >= 60
        else "F"
    )


def security_score(findings: list[Finding], exposure: dict[int, float] | None = None) -> float:
    """100 minus severity x confidence x exposure, with caps for critical issues.
    Issues in tests, examples and docs are left out: they never ship."""
    sec = [f for f in findings if f.category == "security" and ships(f)]
    penalty = sum(
        SEVERITY_WEIGHT[f.severity] * f.confidence * (exposure or {}).get(id(f), 1.0) for f in sec
    )
    score = max(0.0, 100.0 - penalty)
    confirmed_critical = [f for f in sec if f.severity == "critical" and f.confidence >= 0.7]
    if confirmed_critical:
        score = min(score, 59.0)
    if any(f.rule_id.startswith("secret-") and f.severity == "critical" for f in sec):
        score = min(score, 40.0)
    return round(score, 1)


def security_note(findings: list[Finding], score: float) -> str:
    """Plain words for how the overall security score relates to the per-area scores."""
    sec = [f for f in findings if f.category == "security" and ships(f)]
    unshipped = sum(1 for f in findings if f.category == "security" and not ships(f))
    aside = (
        f" {plural(unshipped, 'issue')} in tests, examples or docs "
        f"{'is' if unshipped == 1 else 'are'} listed but not counted, because that code "
        "never ships."
        if unshipped
        else ""
    )
    if not sec:
        return ("No security issues found in the code that ships." + aside).strip()
    penalty = round(sum(SEVERITY_WEIGHT[f.severity] * f.confidence for f in sec))
    parts = [
        "Security starts at 100, and every issue in every area takes points off that one total "
        "(critical 40, high 20, medium 8, low 2, scaled by how sure the check is). "
        "Each area score counts only its own issues, so the areas can look better than the total."
    ]
    if penalty >= 100:
        parts.append(
            f"Here the {plural(len(sec), 'security issue')} take{'s' if len(sec) == 1 else ''} off about {penalty} points, so it bottoms out at 0."
        )
    else:
        parts.append(
            f"Here the {plural(len(sec), 'security issue')} take{'s' if len(sec) == 1 else ''}"
            f" off about {penalty} points."
        )
    if (
        any(f.rule_id.startswith("secret-") and f.severity == "critical" for f in sec)
        and score <= 40
    ):
        parts.append("A leaked secret also caps it at 40 until the secret is removed.")
    elif any(f.severity == "critical" and f.confidence >= 0.7 for f in sec) and score <= 59:
        parts.append("A confirmed critical issue also caps it at 59.")
    return " ".join(parts) + aside


def quality_score(
    findings: list[Finding], metrics: dict, smoke_pass_rate: float | None = None
) -> tuple[float, dict]:
    ids = [f.rule_id for f in findings]
    files = max(metrics.get("files", 1), 1)
    correctness = (
        smoke_pass_rate * 100
        if smoke_pass_rate is not None
        else max(0, 100 - 25 * ids.count("py-syntax-error"))
    )
    maintainability = max(
        0, 100 - 5 * metrics.get("complex_functions", 0) - 3 * metrics.get("long_files", 0)
    )
    lint = (
        50
        + (25 if metrics.get("lint_config") else 0)
        + (25 if metrics.get("ts_strict") or not metrics.get("typescript") else 0)
    )
    tests = (
        0 if not metrics.get("test_files") else min(100, 40 + metrics["test_files"] / files * 300)
    )
    errors = max(0, 100 - 10 * metrics.get("empty_catches", 0))
    deps = max(0, 100 - 30 * ids.count("deps-unpinned") - 30 * ids.count("deps-no-lockfile"))
    parts = {
        "correctness": (correctness, 0.30),
        "maintainability": (maintainability, 0.20),
        "lint_and_types": (lint, 0.15),
        "tests": (tests, 0.15),
        "error_handling": (errors, 0.10),
        "dependency_health": (deps, 0.10),
    }
    score = sum(v * w for v, w in parts.values())
    return round(score, 1), {k: round(v, 1) for k, (v, _) in parts.items()}


def deploy_score(checks: list[CheckResult]) -> float:
    total = sum(c.weight for c in checks) or 1
    score = 100.0 * sum(c.weight for c in checks if c.passed) / total
    if any(c.gate and not c.passed for c in checks):
        score = min(score, 30.0)
    return round(score, 1)


def overall(security: float, quality: float, deploy: float) -> float:
    # Security weighs most; a critical security cap also caps the overall grade.
    score = 0.45 * security + 0.25 * quality + 0.30 * deploy
    return round(min(score, security + 20), 1)
