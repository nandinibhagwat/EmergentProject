"""Runs every analyser over a repository snapshot and computes grades."""

from dataclasses import dataclass, field

import httpx

from app.analysis import datarules, deploy, deps, grading, patterns, quality, routes, secrets
from app.analysis.model import SEVERITY_ORDER, CheckResult, Finding, Route
from app.analysis.repo import Repo


@dataclass
class StaticResult:
    findings: list[Finding]
    routes: list[Route]
    checks: list[CheckResult]
    metrics: dict
    scores: dict = field(default_factory=dict)


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    specific = {
        (f.file, f.line)
        for f in findings
        if f.rule_id != "secret-generic" and f.category == "security"
    }
    for f in findings:
        if f.rule_id == "secret-generic" and (f.file, f.line) in specific:
            continue  # a more specific rule already reported this line
        key = (f.rule_id, f.file, f.line, f.evidence)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return sorted(
        out, key=lambda f: (-SEVERITY_ORDER[f.severity], f.category, f.file or "", f.line or 0)
    )


def run_static(
    repo: Repo,
    osv_client: httpx.Client | None = None,
    secret_scorer: secrets.SecretScorer = secrets.heuristic_score,
) -> StaticResult:
    found_routes = routes.extract_routes(repo)
    findings: list[Finding] = []
    findings += secrets.scan_secrets(repo, scorer=secret_scorer)
    findings += routes.check_routes(repo, found_routes)
    findings += patterns.scan_patterns(repo)
    findings += datarules.check_supabase(repo)
    findings += datarules.check_firebase(repo)
    findings += deps.check_dependencies(repo, client=osv_client)
    q_findings, metrics = quality.analyse_quality(repo)
    findings += q_findings
    checks = deploy.run_checks(repo, findings, found_routes)
    findings += deploy.checks_to_findings(checks)
    findings = dedupe(findings)
    metrics["routes"] = len(found_routes)
    metrics["routes_without_auth"] = sum(
        1 for r in found_routes if r.kind == "api" and not r.has_auth
    )
    return StaticResult(findings, found_routes, checks, metrics)


def grade(result: StaticResult, smoke_pass_rate: float | None = None) -> dict:
    sec = grading.security_score(result.findings)
    qual, qual_parts = grading.quality_score(result.findings, result.metrics, smoke_pass_rate)
    dep = grading.deploy_score(result.checks)
    total = grading.overall(sec, qual, dep)
    counts = {s: sum(1 for f in result.findings if f.severity == s) for s in SEVERITY_ORDER}
    shipped = [f for f in result.findings if grading.ships(f)]
    shipped_counts = {s: sum(1 for f in shipped if f.severity == s) for s in SEVERITY_ORDER}
    return {
        "overall": total,
        "grade": grading.letter(total),
        "security": sec,
        "security_grade": grading.letter(sec),
        "quality": qual,
        "quality_grade": grading.letter(qual),
        "quality_parts": qual_parts,
        "deploy": dep,
        "deploy_grade": grading.letter(dep),
        "counts": counts,
        # what the deploy gate counts: tests, examples and docs do not ship
        "shipped_counts": shipped_counts,
    }
