"""Builds the full scan report: findings, features, grades, impact and priorities."""

import hashlib
from dataclasses import asdict

import httpx

from app.analysis import explain, grading
from app.analysis.features import assign_findings, build_feature_graph, feature_key_for_path
from app.analysis.impact import predict_impact
from app.analysis.importance import feature_importance, prioritise
from app.analysis.live import LiveResult
from app.analysis.model import SEVERITY_ORDER
from app.analysis.models import engines
from app.analysis.pipeline import dedupe, run_static
from app.analysis.repo import Repo

REPORT_VERSION = 2
QUALITY_PENALTY = {"critical": 30, "high": 20, "medium": 8, "low": 3, "info": 0}


def fingerprint(f: dict) -> str:
    """Stable identity of a finding across scans (line numbers move, so they are left out)."""
    raw = "|".join(
        [f["rule_id"], f.get("file") or "", (f.get("evidence") or "")[:80], f.get("title", "")]
    )
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def build_report(
    repo: Repo,
    osv_client: httpx.Client | None = None,
    live_runner=None,
    secret_scorer=None,
    triage=None,
) -> dict:
    """`live_runner(routes, tables) -> LiveResult` runs live checks when a verified URL exists.
    `triage(repo, findings) -> TriageResult` is the AI agent that verifies each finding."""
    kwargs = {"secret_scorer": secret_scorer} if secret_scorer else {}
    static = run_static(repo, osv_client=osv_client, **kwargs)
    graph = build_feature_graph(repo, static.routes)

    live: LiveResult | None = None
    if live_runner is not None:
        tables = sorted({t for f in graph.features.values() for t in f.tables})
        live = live_runner(static.routes, tables)
        static.findings = dedupe(static.findings + live.findings)
        # Smoke results may name features the static map lacks (pages found only by crawling).
        for key in live.smoke:
            if key not in graph.features:
                from app.analysis.features import Feature

                graph.features[key] = Feature(
                    key=key, name=key.replace("-", " ").title(), has_page=True
                )

    assign_findings(graph, static.findings, repo)
    for f in static.findings:
        if (
            f.feature is None
            and f.rule_id.startswith("live-")
            and f.evidence
            and f.evidence.startswith("GET ")
        ):
            f.feature = feature_key_for_path(f.evidence.split(" ", 2)[1])

    agent_out = {"enabled": False}
    if triage is not None:
        agent_out = _run_agent(triage, repo, static)

    scores = grading_for(static, live)

    importance = {k: feature_importance(graph, k) for k in graph.features}
    features_out = []
    for key, feat in graph.features.items():
        own = [f for f in static.findings if f.feature == key]
        sec = grading.security_score(own)
        qual = max(
            0.0,
            100
            - sum(
                QUALITY_PENALTY[f.severity] * f.confidence for f in own if f.category != "security"
            ),
        )
        smoke = live.smoke.get(key) if live else None
        broken = bool(smoke and smoke["failed"]) or any(
            f.rule_id in ("py-syntax-error", "live-broken") for f in own
        )
        at_risk = any(f.category == "security" and f.severity in ("critical", "high") for f in own)
        status = "broken" if broken else "at_risk" if at_risk else "ok"
        impacts = predict_impact(graph, key) if status != "ok" else predict_impact(graph, key)[:5]
        features_out.append(
            {
                "key": key,
                "name": feat.name,
                "status": status,
                "routes": feat.routes,
                "files": feat.files[:50],
                "tables": feat.tables,
                "importance": importance[key].score,
                "importance_signals": importance[key].signals,
                "importance_reasons": importance[key].reasons,
                "security": sec,
                "security_grade": grading.letter(sec),
                "quality": round(qual, 1),
                "quality_grade": grading.letter(qual),
                "findings": sum(1 for _ in own),
                "smoke": smoke,
                "impact": [asdict(i) for i in impacts],
            }
        )
    features_out.sort(
        key=lambda x: ({"broken": 0, "at_risk": 1, "ok": 2}[x["status"]], -x["importance"])
    )

    secret_lines = {
        (f.file, f.line)
        for f in static.findings
        if f.file and f.line and explain.family(f.rule_id, f.category)[0] == "Secrets"
    }
    findings_out = []
    for f in static.findings:
        d = f.to_dict()
        d["fingerprint"] = fingerprint(d)
        group, owasp, why, attack = explain.family(f.rule_id, f.category)
        d.update(
            group=group,
            owasp=owasp or None,
            why=why,
            attack=attack or None,
            effort=explain.effort_label(f.rule_id),
            snippet=explain.snippet(repo, f.file, f.line, secret_lines),
        )
        findings_out.append(d)
    security_parts = {}
    for group in explain.SECURITY_GROUPS:
        own = [
            f
            for f in static.findings
            if f.category == "security" and explain.family(f.rule_id, f.category)[0] == group
        ]
        security_parts[group] = {
            "score": grading.security_score(own),
            "count": len(own),
        }
    scores["security_parts"] = security_parts
    scores["security_note"] = grading.security_note(static.findings, scores["security"])
    priorities = prioritise(static.findings, {k: v.score for k, v in importance.items()})
    order = {"fix_now": 0, "fix_soon": 1, "safe_to_skip": 2}
    priorities.sort(
        key=lambda r: (
            order[r["bucket"]],
            -SEVERITY_ORDER[static.findings[r["finding"]].severity],
            -r["priority"],
        )
    )
    top = {r["finding"] for r in priorities[:3] if r["bucket"] != "safe_to_skip"}
    scores["security_after_top3"] = grading.security_score(
        [f for i, f in enumerate(static.findings) if i not in top]
    )

    return {
        "version": REPORT_VERSION,
        "scores": scores,
        "findings": findings_out,
        "features": features_out,
        "graph": {"edges": [asdict(e) for e in graph.edges]},
        "checks": [asdict(c) for c in static.checks],
        "routes": [asdict(r) for r in static.routes],
        "metrics": static.metrics,
        "priorities": priorities,
        "engine": {**engines(), "triage": "agent" if agent_out.get("ran") else "off"},
        "agent": agent_out,
        "live": None
        if live is None
        else {
            "reachable": live.reachable,
            "pass_rate": live.pass_rate,
            "pages": live.pages[:50],
        },
    }


def _run_agent(triage, repo: Repo, static) -> dict:
    """Let the AI agent confirm, downgrade or dismiss each finding, then redo the
    deploy checks so they count only what the agent kept."""
    from app.agent.triage import apply_verdicts
    from app.analysis import deploy

    result = triage(repo, static.findings)
    kept, dismissed = apply_verdicts(static.findings, result)
    code_findings = [f for f in kept if f.category != "deploy"]
    static.checks = deploy.run_checks(repo, code_findings, static.routes)
    static.findings = dedupe(code_findings + deploy.checks_to_findings(static.checks))
    verdicts = [v["verdict"] for v in result.verdicts.values()]
    return {
        "enabled": True,
        "ran": bool(result.verdicts),
        "model": result.model,
        "checked": result.checked,
        "confirmed": verdicts.count("confirm"),
        "downgraded": verdicts.count("downgrade"),
        "dismissed": dismissed,
        "unchecked": result.checked - len(result.verdicts),
        "turns": result.turns,
        "input_tokens": result.input_tokens,
        "output_tokens": result.output_tokens,
        "stopped": result.stopped,
        "error": result.error,
    }


def grading_for(static, live: LiveResult | None) -> dict:
    from app.analysis.pipeline import grade

    return grade(static, smoke_pass_rate=live.pass_rate if live else None)


def compare(previous: dict | None, current: dict) -> dict:
    """What changed since the last scan of the same project."""
    if not previous:
        return {"baseline": True}
    prev = {f["fingerprint"]: f for f in previous.get("findings", [])}
    cur = {f["fingerprint"]: f for f in current.get("findings", [])}
    new = [cur[k] for k in cur.keys() - prev.keys()]
    fixed = [prev[k] for k in prev.keys() - cur.keys()]
    prev_status = {f["key"]: f["status"] for f in previous.get("features", [])}
    regressions = [
        {"feature": f["key"], "name": f["name"], "from": prev_status[f["key"]], "to": f["status"]}
        for f in current.get("features", [])
        if f["key"] in prev_status and prev_status[f["key"]] == "ok" and f["status"] != "ok"
    ]
    improved = [
        {"feature": f["key"], "name": f["name"], "from": prev_status[f["key"]], "to": f["status"]}
        for f in current.get("features", [])
        if f["key"] in prev_status and prev_status[f["key"]] != "ok" and f["status"] == "ok"
    ]
    sev = lambda f: SEVERITY_ORDER[f["severity"]]  # noqa: E731
    return {
        "baseline": False,
        "new": sorted(new, key=sev, reverse=True)[:100],
        "fixed": sorted(fixed, key=sev, reverse=True)[:100],
        "new_counts": {s: sum(1 for f in new if f["severity"] == s) for s in SEVERITY_ORDER},
        "fixed_count": len(fixed),
        "feature_regressions": regressions,
        "feature_improvements": improved,
        "score_change": round(
            current["scores"]["overall"] - previous.get("scores", {}).get("overall", 0), 1
        ),
    }


def gate_verdict(report: dict, diff: dict, policy: dict) -> dict:
    """Pass or block a deploy according to the project's gate policy."""
    reasons = []
    counts = report["scores"]["counts"]
    if policy.get("block_on_critical", True) and counts.get("critical", 0):
        reasons.append(f"{counts['critical']} critical issue(s)")
    min_sec = policy.get("min_security", 60)
    if report["scores"]["security"] < min_sec:
        reasons.append(f"security score {report['scores']['security']} is below {min_sec}")
    if policy.get("block_on_new_high", True) and not diff.get("baseline"):
        new_high = diff["new_counts"].get("high", 0) + diff["new_counts"].get("critical", 0)
        if new_high:
            reasons.append(f"{new_high} new high/critical issue(s) since the last scan")
    if policy.get("block_on_regression", True) and diff.get("feature_regressions"):
        names = ", ".join(r["name"] for r in diff["feature_regressions"][:3])
        reasons.append(f"features that worked before now fail or are at risk: {names}")
    return {"verdict": "block" if reasons else "pass", "reasons": reasons}
