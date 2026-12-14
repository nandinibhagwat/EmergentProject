"""Builds the full scan report: findings, features, grades, impact and priorities."""

import hashlib
import json
import logging
from dataclasses import asdict

import httpx

from app.analysis import explain, grading
from app.analysis.features import assign_findings, build_feature_graph, feature_key_for_path
from app.analysis.grading import NOT_SHIPPED
from app.analysis.impact import predict_impact
from app.analysis.importance import feature_importance, prioritise
from app.analysis.live import LiveResult
from app.analysis.model import SEVERITY_ORDER, Finding
from app.analysis.models import engines
from app.analysis.pipeline import dedupe, run_static
from app.analysis.repo import Repo
from app.analysis.text import plural

REPORT_VERSION = 2
QUALITY_PENALTY = {"critical": 30, "high": 20, "medium": 8, "low": 3, "info": 0}

log = logging.getLogger(__name__)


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
    agent=None,
    earlier: dict | None = None,
    fixes_in_scan: bool = True,
) -> dict:
    """`live_runner(routes, tables) -> LiveResult` runs live checks when a verified URL exists.
    `agent` (app.agent.runner.ShipgateAgent) checks findings, judges features and writes fixes.
    `earlier` ({"report", "when"}) is the last finished scan of the same commit: when the agent
    cannot run now (quota, outage), its verdicts from that scan are kept, and the report says
    so, instead of falling back to the rules for code the agent has already judged."""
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

    agent_out: dict = {"enabled": agent is not None}
    if agent is not None:
        agent_out.update(_run_triage(agent, repo, static, graph, earlier))

    scores = grading_for(static, live)

    importance = {k: feature_importance(graph, k) for k in graph.features}
    feature_result = None
    if agent is not None:
        feature_result = agent.features(repo, graph, {k: v.score for k, v in importance.items()})
        if earlier and not feature_result.importance and not feature_result.links:
            carried = _carry_features(feature_result, earlier, set(graph.features))
            if carried:
                agent_out["features_carried"] = {
                    "when": earlier["when"],
                    "why": feature_result.stats.error or feature_result.stats.stopped,
                }
                feature_result.stats.error = None
        for key, judged in feature_result.importance.items():
            imp = importance[key]
            imp.signals = {**imp.signals, "model_score": imp.score}
            imp.score = float(judged["score"])
            cited = ", ".join(f"{e['file']}:{e['line']}" for e in judged["evidence"])
            why = judged["reason"] + (f" ({cited})" if cited else "")
            if judged.get("rank"):
                why += f" Ranked {judged['rank']} of {judged['of']}."
            imp.reasons = [why] + imp.reasons
            imp.agent = {
                k: judged.get(k) for k in ("handles", "reach", "rank", "of", "points", "evidence")
            }
        _add_stats(agent_out, feature_result.stats)
        agent_out["features_judged"] = len(feature_result.importance)
        agent_out["links_judged"] = len(feature_result.links)
        if graph.features and not feature_result.importance:
            from app.agent.features import failure_reason

            agent_out["features_error"] = failure_reason(feature_result, "feature scores")
            log.warning("feature agent fell back to the model: %s", agent_out["features_error"])
        if len(graph.features) > 1 and not feature_result.links:
            from app.agent.features import failure_reason

            agent_out["links_error"] = failure_reason(feature_result, "links")
            log.warning("link agent fell back to the model: %s", agent_out["links_error"])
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
                "importance_model": importance[key].signals.get("model_score"),
                "importance_agent": getattr(importance[key], "agent", None),
                "importance_by": "agent"
                if feature_result and key in feature_result.importance
                else "model",
                "security": sec,
                "security_grade": grading.letter(sec),
                "quality": round(qual, 1),
                "quality_grade": grading.letter(qual),
                "findings": sum(1 for x in own if x.severity != "info"),
                "smoke": smoke,
                "impact": [asdict(i) for i in impacts],
            }
        )
    if feature_result is not None:
        from app.agent.features import apply_links

        apply_links(features_out, feature_result)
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
        if f.severity == "info":
            # Noted, not a risk where it is: the family's warning text would overstate it.
            why = "Listed for completeness. Where it is now, it does not put users or data at risk."
            attack = ""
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
    scores["security_items_in_top3"] = sum(
        1 for i in top if static.findings[i].category == "security"
    )

    fixes_out = []
    # With the fix queue on, fixes are written after the scan (app/autofix/jobs.py).
    if agent is not None and fixes_in_scan:
        targets = [r["finding"] for r in priorities if r["bucket"] in ("fix_now", "fix_soon")]
        fix_result = agent.fixes(repo, static.findings, targets)
        if earlier and not fix_result.fixes and not fix_result.rejected and fix_result.stats.error:
            if _carry_fixes(fix_result, earlier, findings_out):
                agent_out["fixes_carried"] = {
                    "when": earlier["when"],
                    "why": fix_result.stats.error,
                }
                fix_result.stats.error = None
        _add_stats(agent_out, fix_result.stats)
        for i, fix in fix_result.fixes.items():
            f = static.findings[i]
            fixes_out.append(
                {
                    "finding": i,
                    "fingerprint": findings_out[i]["fingerprint"],
                    "title": f.title,
                    "severity": f.severity,
                    "file": f.file,
                    "line": f.line,
                    **fix,
                }
            )
        order_of = {r["finding"]: n for n, r in enumerate(priorities)}
        fixes_out.sort(key=lambda x: order_of.get(x["finding"], 999))
        agent_out["fixes_written"] = len(fixes_out)
        agent_out["fixes_verified"] = sum(1 for x in fixes_out if x["verified"] is True)
        if targets and not fixes_out and not getattr(fix_result, "rejected", {}):
            from app.agent.features import failure_reason

            agent_out["fixes_error"] = failure_reason(fix_result, "fixes")
            log.warning("fix agent wrote nothing: %s", agent_out["fixes_error"])
        agent_out["fixes_rejected"] = [
            {
                "title": static.findings[i].title,
                "why": why,
                "history": getattr(fix_result, "history", {}).get(i, []),
            }
            for i, why in getattr(fix_result, "rejected", {}).items()
        ]
    if agent is not None:
        agent_out["ran"] = bool(
            agent_out.get("checked_any")
            or agent_out.get("features_judged")
            or agent_out.get("fixes_written")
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
        "engine": _engine(agent_out),
        "agent": agent_out,
        "fixes": fixes_out,
        "live": None
        if live is None
        else {
            "reachable": live.reachable,
            "pass_rate": live.pass_rate,
            "pages": live.pages[:50],
        },
    }


def _add_stats(out: dict, stats) -> None:
    out["turns"] = out.get("turns", 0) + stats.turns
    out["input_tokens"] = out.get("input_tokens", 0) + stats.input_tokens
    out["output_tokens"] = out.get("output_tokens", 0) + stats.output_tokens
    out["seconds"] = round(out.get("seconds", 0) + stats.seconds, 1)
    if stats.error and not out.get("error"):
        out["error"] = stats.error
    if stats.stopped != "done":
        out.setdefault("notes", []).append(stats.stopped)


def _engine(agent_out: dict) -> dict:
    """Which engine decided each part of the report."""
    out = {**engines(), "triage": "agent" if agent_out.get("checked_any") else "off"}
    if agent_out.get("features_judged"):
        out["importance"] = "agent"
    if agent_out.get("links_judged"):
        out["impact"] = "agent"
    out["fixes"] = "agent" if agent_out.get("fixes_written") else "off"
    return out


def _carry_triage(result, findings: list[Finding], earlier: dict, note: str | None = None) -> bool:
    """Fill a triage with the verdicts the agent gave the same commit before."""
    rep, when = earlier["report"], earlier["when"]
    note = note or f"(Kept from the AI agent's check of this same commit on {when}.) "
    before = {
        f["fingerprint"]: f
        for f in rep.get("findings", [])
        if f.get("agent") and f["rule_id"] != "agent-found"
    }
    dismissed = {
        (d["rule_id"], d.get("file"), d.get("line")): d
        for d in (rep.get("agent") or {}).get("dismissed") or []
    }
    for i, f in enumerate(findings):
        old = before.get(fingerprint(f.to_dict()))
        if old:
            result.verdicts[i] = {
                "verdict": old["agent"]["verdict"],
                "severity": old["severity"],
                "reason": note + old["agent"]["reason"],
                "evidence": old["agent"].get("evidence") or [],
            }
            continue
        gone = dismissed.get((f.rule_id, f.file, f.line))
        if gone:
            result.verdicts[i] = {
                "verdict": "dismiss",
                "severity": f.severity,
                "reason": note + gone["reason"],
                "evidence": gone.get("evidence") or [],
            }
    for f in rep.get("findings", []):
        if f["rule_id"] == "agent-found" and f.get("agent"):
            result.new_issues.append(
                Finding(
                    "agent-found",
                    f["category"],
                    f["severity"],
                    f["title"],
                    f.get("detail") or "",
                    f.get("fix") or "",
                    file=f.get("file"),
                    line=f.get("line"),
                    confidence=f.get("confidence", 0.8),
                    agent={**f["agent"], "reason": note + f["agent"]["reason"]},
                )
            )
    return bool(result.verdicts or result.new_issues)


def _carry_features(result, earlier: dict, keys: set[str]) -> bool:
    """Fill failed feature judgements with the agent's scores and links for this commit."""
    feats = [f for f in earlier["report"].get("features", []) if f["key"] in keys]
    note = f" (Kept from the AI agent's check of this same commit on {earlier['when']}.)"
    for f in feats:
        if f.get("importance_by") == "agent" and f.get("importance_reasons"):
            judged = f.get("importance_agent") or {}
            result.importance[f["key"]] = {
                "score": f["importance"],
                "reason": f["importance_reasons"][0] + note,
                "evidence": [],
                **{k: judged.get(k) for k in ("handles", "reach", "points")},
            }
        for link in f.get("impact", []):
            if link.get("by") == "agent" and link["feature"] in keys:
                result.links[(f["key"], link["feature"])] = {
                    "probability": link["probability"],
                    "reason": (link.get("reasons") or [""])[0] + note,
                    "evidence": [],
                }
    return bool(result.importance or result.links)


def _carry_fixes(result, earlier: dict, findings_out: list[dict]) -> bool:
    """Keep the fixes written for this commit before, matched to findings by fingerprint."""
    index = {d["fingerprint"]: i for i, d in enumerate(findings_out)}
    keep = {
        "summary",
        "diff",
        "files",
        "verified",
        "check",
        "attempts",
        "history",
        "follow_up",
        "edits",
        "tradeoffs",
        "approval_key",
    }
    for fix in earlier["report"].get("fixes", []):
        i = index.get(fix.get("fingerprint"))
        if i is not None:
            result.fixes[i] = {
                **{k: fix.get(k) for k in keep},
                "check": f"{fix.get('check') or ''} (Written for this same commit on "
                f"{earlier['when']}.)".strip(),
            }
    return bool(result.fixes)


def _run_triage(agent, repo: Repo, static, graph, earlier: dict | None = None) -> dict:
    """Let the AI agent confirm, downgrade or dismiss each finding and add what the
    rules missed, then redo the deploy checks so they count only what it kept."""
    from app.agent.triage import apply_verdicts
    from app.analysis import deploy

    version = triage_version()
    reused = None
    pre = _reusable_triage(static.findings, earlier, version)
    if pre is not None:
        # Same commit, same instructions: the earlier verdicts stand, so the grade does not
        # move between two scans of identical code. Only findings the agent never judged
        # (a rule changed since) are checked now; the code was already investigated.
        result = agent.triage(
            repo, static.findings, static.routes, skip=set(pre.verdicts), investigate=False
        )
        judged_now = len(result.verdicts)
        result.verdicts = {**pre.verdicts, **result.verdicts}
        result.new_issues = pre.new_issues + result.new_issues
        result.checked += len(pre.verdicts)
        before = earlier["report"].get("agent") or {}
        result.to_review = before.get("files_to_review") or 0
        result.reviewed = before.get("files_reviewed") or 0
        result.second_look_rejected = before.get("second_look_rejected") or []
        if not judged_now:
            result.model = before.get("model") or result.model
        reused = {
            "when": earlier["when"],
            "kept": len(pre.verdicts) + len(pre.new_issues),
            "judged_now": judged_now,
        }
    else:
        result = agent.triage(repo, static.findings, static.routes)
    carried = None
    if earlier and not result.verdicts and not result.new_issues and result.stats.error:
        if _carry_triage(result, static.findings, earlier):
            carried = {"when": earlier["when"], "why": result.stats.error}
            result.model = (earlier["report"].get("agent") or {}).get("model") or result.model
            result.stats.error = None
    kept, dismissed = apply_verdicts(static.findings, result)
    assign_findings(graph, result.new_issues, repo)
    code_findings = [f for f in kept if f.category != "deploy"]
    static.checks = deploy.run_checks(repo, code_findings, static.routes)
    static.findings = dedupe(code_findings + deploy.checks_to_findings(static.checks))
    verdicts = [v["verdict"] for v in result.verdicts.values()]
    out = {
        "model": result.model
        if carried or (reused and not reused["judged_now"])
        else getattr(agent.client, "used_model", None) or result.model,
        "checked": result.checked,
        "checked_any": bool(result.verdicts or result.new_issues),
        "confirmed": verdicts.count("confirm"),
        "downgraded": verdicts.count("downgrade"),
        "dismissed": dismissed,
        "found": len(result.new_issues),
        "unchecked": result.checked - len(result.verdicts),
        "files_to_review": result.to_review,
        "files_reviewed": result.reviewed,
        "stopped": result.stats.stopped,
        "error": result.stats.error,
        "carried": carried,
        "reused": reused,
        "triage_version": version,
        "second_look_rejected": result.second_look_rejected,
    }
    _add_stats(out, result.stats)
    return out


def triage_version() -> str:
    """A hash of the triage instructions and tools, the second look's included: earlier
    verdicts are reused only when they were given under the same instructions."""
    from app.agent import triage

    blob = (
        triage.SYSTEM
        + triage.SECOND_LOOK_PROMPT
        + json.dumps([triage.TOOLS, triage.CHECK_TOOL], sort_keys=True, default=str)
    )
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


def _reusable_triage(findings: list[Finding], earlier: dict | None, version: str):
    """The verdicts an earlier scan of this commit gave under the same instructions."""
    from app.agent.triage import TriageResult

    if not earlier:
        return None
    before = earlier["report"].get("agent") or {}
    if before.get("triage_version") != version or before.get("error"):
        return None
    pre = TriageResult(model=before.get("model") or "")
    note = f"(Same verdict as the AI agent's check of this same commit on {earlier['when']}.) "
    _carry_triage(pre, findings, earlier, note)
    return pre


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
        "new_counts": {
            s: sum(
                1 for f in new if f["severity"] == s and not NOT_SHIPPED.search(f.get("file") or "")
            )
            for s in SEVERITY_ORDER
        },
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
    counts = report["scores"].get("shipped_counts") or report["scores"]["counts"]
    if policy.get("block_on_critical", True) and counts.get("critical", 0):
        reasons.append(plural(counts["critical"], "critical issue"))
    if policy.get("block_on_secret", True):
        secrets = [
            f
            for f in report["findings"]
            if f.get("group") == "Secrets"
            and f["severity"] in ("critical", "high")
            and not NOT_SHIPPED.search(f.get("file") or "")
        ]
        if secrets:
            reasons.append(
                f"{plural(len(secrets), 'hard-coded secret')} at high severity or above"
                f" ({secrets[0]['title']})"
            )
    min_sec = policy.get("min_security", 60)
    if report["scores"]["security"] < min_sec:
        reasons.append(f"security score {report['scores']['security']} is below {min_sec}")
    if policy.get("block_on_new_high", True) and not diff.get("baseline"):
        new_high = diff["new_counts"].get("high", 0) + diff["new_counts"].get("critical", 0)
        if new_high:
            reasons.append(f"{plural(new_high, 'new high or critical issue')} since the last scan")
    if policy.get("block_on_regression", True) and diff.get("feature_regressions"):
        names = ", ".join(r["name"] for r in diff["feature_regressions"][:3])
        reasons.append(f"features that worked before now fail or are at risk: {names}")
    return {"verdict": "block" if reasons else "pass", "reasons": reasons}
