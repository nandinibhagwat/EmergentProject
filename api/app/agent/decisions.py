"""Every decision the AI agent made in a scan, as rows for the fine-tuning dataset.

One row per decision: the stage (triage, importance, link, fix), what the agent was
shown (the finding or feature and the code it cited, with secrets masked), what it
decided, which model decided it and a hash of the instructions it ran under. Users
later mark each row as right or wrong in the app; those answers are the labels.
"""

import hashlib
import json

from app.agent.loop import mask_secrets
from app.analysis.repo import Repo

STAGES = ("triage", "importance", "link", "fix")
CONTEXT_LINES = 6
MAX_TEXT = 6000


def prompt_hashes() -> dict[str, str]:
    """A short hash of each stage's instructions and tools, so rows from different
    prompt versions are never mixed up in training."""
    from app.agent import features, fixes, triage

    def h(system: str, tools: list) -> str:
        blob = system + json.dumps(tools, sort_keys=True, default=str)
        return hashlib.sha256(blob.encode()).hexdigest()[:16]

    feat = h(features.SYSTEM, features.TOOLS)
    return {
        "triage": h(triage.SYSTEM, triage.TOOLS),
        "importance": feat,
        "link": feat,
        "fix": h(fixes.SYSTEM, fixes.TOOLS),
    }


def _code(repo: Repo, file: str | None, line: int | None) -> str | None:
    """The lines around file:line, numbered, with secrets masked."""
    if not file or file not in repo.files or not line:
        return None
    lines = mask_secrets(file, repo.files[file]).splitlines()
    lo, hi = max(1, line - CONTEXT_LINES), min(len(lines), line + CONTEXT_LINES)
    return "\n".join(f"{n:>5} | {lines[n - 1]}" for n in range(lo, hi + 1))[:MAX_TEXT]


def _cited(repo: Repo, evidence: list[dict] | None) -> list[dict]:
    out = []
    for e in (evidence or [])[:4]:
        file, line = e.get("file"), e.get("line")
        out.append({"file": file, "line": line, "code": _code(repo, file, line)})
    return out


def collect(report: dict, repo: Repo) -> list[dict]:
    """The scan's agent decisions as {stage, item, input, output, model, prompt_hash}."""
    agent = report.get("agent") or {}
    if not agent.get("ran"):
        return []
    hashes = prompt_hashes()
    model = (agent.get("model") or "") or None
    rows: list[dict] = []

    # Results kept from an earlier scan of the same commit were logged with that scan.
    skip = {
        stage
        for key, stages in (
            ("carried", ("triage",)),
            ("features_carried", ("importance", "link")),
            ("fixes_carried", ("fix",)),
        )
        if agent.get(key)
        for stage in stages
    }

    def add(stage: str, item: str, given: dict, decided: dict) -> None:
        if stage in skip:
            return
        rows.append(
            {
                "stage": stage,
                "item": item[:200],
                "input": given,
                "output": decided,
                "model": model,
                "prompt_hash": hashes[stage],
            }
        )

    for f in report.get("findings", []):
        verdict = f.get("agent")
        if not verdict:
            continue
        given = {
            "rule_id": f["rule_id"],
            "title": f["title"],
            "severity": verdict.get("from_severity") or f["severity"],
            "file": f.get("file"),
            "line": f.get("line"),
            "detail": f.get("detail"),
            "code": _code(repo, f.get("file"), f.get("line")),
        }
        if f["rule_id"] == "agent-found":
            add(
                "triage",
                "found:" + f["fingerprint"],
                {"file": f.get("file"), "line": f.get("line"), "code": given["code"]},
                {
                    "verdict": "found",
                    "title": f["title"],
                    "severity": f["severity"],
                    "detail": f.get("detail"),
                    "evidence": _cited(repo, verdict.get("evidence")),
                },
            )
            continue
        add(
            "triage",
            f["fingerprint"],
            given,
            {
                "verdict": verdict["verdict"],
                "severity": f["severity"],
                "reason": verdict.get("reason"),
                "evidence": _cited(repo, verdict.get("evidence")),
            },
        )
    for d in agent.get("dismissed") or []:
        item = f"dismissed:{d['rule_id']}:{d.get('file')}:{d.get('line')}"
        add(
            "triage",
            item,
            {
                "rule_id": d["rule_id"],
                "title": d["title"],
                "severity": d["severity"],
                "file": d.get("file"),
                "line": d.get("line"),
                "code": _code(repo, d.get("file"), d.get("line")),
            },
            {
                "verdict": "dismiss",
                "reason": d.get("reason"),
                "evidence": _cited(repo, d.get("evidence")),
            },
        )

    for feat in report.get("features", []):
        if feat.get("importance_by") == "agent":
            judged = feat.get("importance_agent") or {}
            add(
                "importance",
                feat["key"],
                {
                    "name": feat["name"],
                    "routes": feat["routes"][:30],
                    "files": feat["files"][:30],
                    "model_score": feat.get("importance_model"),
                },
                {
                    "score": feat["importance"],
                    "rank": judged.get("rank"),
                    "of": judged.get("of"),
                    "points": judged.get("points"),
                    "reason": (feat.get("importance_reasons") or [None])[0],
                    "evidence": _cited(repo, judged.get("evidence")),
                },
            )
        for link in feat.get("impact", []):
            if link.get("by") != "agent":
                continue
            add(
                "link",
                f"{feat['key']}->{link['feature']}",
                {"source": feat["key"], "target": link["feature"]},
                {
                    "probability": link["probability"],
                    "model_probability": link.get("model_probability"),
                    "reason": (link.get("reasons") or [None])[0],
                },
            )

    for fix in report.get("fixes", []):
        add(
            "fix",
            fix["fingerprint"],
            {
                "title": fix["title"],
                "severity": fix["severity"],
                "file": fix.get("file"),
                "line": fix.get("line"),
                "code": _code(repo, fix.get("file"), fix.get("line")),
            },
            {
                "summary": fix.get("summary"),
                "diff": mask_secrets("patch.diff", fix.get("diff") or "")[:MAX_TEXT],
                "verified": fix.get("verified"),
                "check": fix.get("check"),
                "attempts": fix.get("attempts"),
                "history": fix.get("history"),
            },
        )
    return rows
