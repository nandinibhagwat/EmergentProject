"""Feature agent: judges how much each feature matters to the business and what else
breaks when it breaks, from the code itself.

The trained models give it a first guess (importance score, likely impact links).
The agent reads the code and records its own judgement with cited lines; that
judgement replaces the model's in the report, and the model's guess is kept next
to it for comparison.
"""

import json
from dataclasses import dataclass, field

from app.agent.loop import (
    EVIDENCE_SCHEMA,
    READ_TOOLS,
    UNTRUSTED,
    LoopStats,
    RepoTools,
    run_loop,
    scanned_app,
)
from app.analysis.features import FeatureGraph
from app.analysis.impact import predict_impact
from app.analysis.repo import Repo

MAX_FEATURES = 25
MAX_LINKS = 60

SYSTEM = f"""You are the product analyst. You get the app's features (grouped by the \
scanner from routes and files) with a first guess from small trained models: an \
importance score and the features likely to break when each one breaks.

1. Read each feature's code (routes, files, tables) with read_file until you can say \
what it does for the app's users and business: does it take money, sign people in, \
hold personal data, do the app's main job, or is it a static or marketing page? Who \
reaches it: everyone, signed-in users, admins, or only internal jobs?
2. Then call score_features ONCE with every feature, most important first. Split a \
budget of 100 points between them by how much of the app's value would be lost if \
that feature broke for a day. This is a comparison between the features of this app, \
so the points must add up to 100, go down the list from most to least important, and \
differ unless two features truly matter equally. Example for a small shop: checkout \
40, product catalogue 30, accounts 18, blog 8, about page 4. Sign-in matters because \
of what it protects: it rarely matters more than the app's main job. For each feature \
give what it handles, who reaches it, a one sentence reason a founder understands \
(about this app, by its name), and lines you read in the feature's own files.
3. Call record_link for each feature that would break or misbehave if another one \
broke, with a probability from 0 to 1 and the lines that show the dependency (a call \
to its API, a shared table, a shared module). Use probability 0 to reject a link the \
model guessed that the code does not support.

Cite only lines you have read in this session. When the features are scored and the \
links recorded, reply with one sentence and stop. {UNTRUSTED}"""

HANDLES = ["money", "sign_in", "personal_data", "main_job", "user_content", "admin", "static"]
REACH = ["everyone", "signed_in_users", "admins", "internal"]

TOOLS = READ_TOOLS + [
    {
        "name": "score_features",
        "description": (
            "Rank every feature, most important first, splitting 100 points between them."
        ),
        "strict": True,
        "input_schema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "ranking": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "feature": {"type": "string", "description": "The feature key."},
                            "points": {
                                "type": "integer",
                                "description": "Its share of the 100 points.",
                            },
                            "handles": {
                                "type": "array",
                                "items": {"type": "string", "enum": HANDLES},
                            },
                            "reach": {"type": "string", "enum": REACH},
                            "reason": {"type": "string"},
                            "evidence": EVIDENCE_SCHEMA,
                        },
                        "required": ["feature", "points", "reason", "evidence"],
                    },
                }
            },
            "required": ["ranking"],
        },
    },
    {
        "name": "record_link",
        "description": "Record how likely `target` is to break when `source` breaks.",
        "strict": True,
        "input_schema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "source": {"type": "string", "description": "Feature key that breaks first."},
                "target": {"type": "string", "description": "Feature key that may break."},
                "probability": {"type": "number", "description": "0 to 1."},
                "reason": {"type": "string"},
                "evidence": EVIDENCE_SCHEMA,
            },
            "required": ["source", "target", "probability", "reason", "evidence"],
        },
    },
]


def _left(result: "FeatureResult", keys: list[str]) -> str | None:
    """Said back to the model when it stops before scoring the features."""
    if result.importance:
        return None
    return (
        "You have not scored the features yet. Read any feature you have not read, then call "
        f"score_features once with all {len(keys)} features ({', '.join(keys)}), most "
        "important first, points adding up to 100, each citing a line you read in its files."
    )


def failure_reason(result: "FeatureResult", what: str) -> str:
    """Why the agent produced no `what` (scores or links), in words for the report."""
    st = result.stats
    if st.error:
        return st.error
    if st.last_tool_error:
        return f"its last attempt failed: {st.last_tool_error}"
    if st.stopped not in ("done", ""):
        return f"it stopped before recording {what} ({st.stopped})"
    return f"the model ended without recording any {what}"


def points_to_importance(points: float, count: int) -> float:
    """The agent's share of the budget on the report's 0-100 importance scale: a feature
    worth an average share scores 50, one worth twice the average (or more) scores 100."""
    if count <= 0:
        return 0.0
    return round(min(100.0, points * count / 2), 1)


def check_ranking(ranking, allowed: set[str], project: str) -> str | None:
    """Why a ranking cannot be accepted as it is, or None."""
    keys = [r.get("feature") for r in ranking if isinstance(r, dict)]
    unknown = sorted(k for k in keys if k not in allowed)
    missing = sorted(allowed - set(keys))
    if unknown or missing or len(keys) != len(set(keys)):
        return (
            "List every feature exactly once."
            + (f" Unknown: {', '.join(map(str, unknown))}." if unknown else "")
            + (f" Missing: {', '.join(missing)}." if missing else "")
        )
    points = [r.get("points") for r in ranking]
    if not all(isinstance(p, int) and p >= 0 for p in points):
        return "Points must be whole numbers, 0 or more."
    if not 95 <= sum(points) <= 105:
        return f"The points add up to {sum(points)}; split exactly 100 between the features."
    if any(a < b for a, b in zip(points, points[1:], strict=False)):
        return "List the features from most to least points."
    if len(points) >= 3 and len(set(points)) == 1:
        return "Every feature got the same points; compare them and split the budget."
    if project.lower() != "shipgate":
        for r in ranking:
            if "shipgate" in str(r.get("reason", "")).lower():
                return f"Describe {project} in the reasons, not Shipgate (the scanner)."
    return None


@dataclass
class FeatureResult:
    importance: dict[str, dict] = field(default_factory=dict)
    links: dict[tuple[str, str], dict] = field(default_factory=dict)
    stats: LoopStats = field(default_factory=LoopStats)


def run_features(
    client,
    repo: Repo,
    graph: FeatureGraph,
    model_importance: dict[str, float],
    model: str = "claude-opus-5-5",
    effort: str = "high",
    max_turns: int = 30,
    time_budget_s: float = 150,
    fallbacks: bool = True,
    project: str = "the app",
) -> FeatureResult:
    tools = RepoTools(repo)
    result = FeatureResult()
    keys = sorted(graph.features, key=lambda k: -model_importance.get(k, 0))[:MAX_FEATURES]
    if not keys:
        return result
    allowed = set(keys)

    def score(args: dict) -> tuple[str, bool]:
        ranking = args.get("ranking") or []
        problem = check_ranking(ranking, allowed, project)
        if problem:
            return f"Not recorded: {problem}", True
        unread = []
        for r in ranking:
            own = set(graph.features[r["feature"]].files)
            cited = tools.valid_evidence(r.get("evidence"))
            if not any(e["file"] in own for e in cited) or not str(r.get("reason")).strip():
                unread.append(f"{r['feature']} (e.g. {', '.join(sorted(own)[:2])})")
        if unread:
            return (
                "Not recorded: read each feature's own code, then cite at least one line "
                "from its files with a reason. Missing for: " + "; ".join(unread),
                True,
            )
        total = sum(r["points"] for r in ranking)
        for rank, r in enumerate(ranking, 1):
            key = r["feature"]
            share = r["points"] * 100 / total
            result.importance[key] = {
                "score": points_to_importance(share, len(ranking)),
                "points": round(share, 1),
                "rank": rank,
                "of": len(ranking),
                "reason": str(r["reason"]).strip()[:400],
                "evidence": tools.valid_evidence(r.get("evidence")),
                "handles": [h for h in r.get("handles") or [] if h in HANDLES],
                "reach": r.get("reach") if r.get("reach") in REACH else None,
                "model_score": round(model_importance.get(key, 0)),
            }
        return "Recorded. Now record the links.", False

    def link(args: dict) -> tuple[str, bool]:
        evidence = tools.valid_evidence(args.get("evidence"))
        src, dst = args.get("source"), args.get("target")
        if src not in graph.features or dst not in graph.features or src == dst:
            return "source and target must be two different feature keys.", True
        if len(result.links) >= MAX_LINKS:
            return f"Not recorded: at most {MAX_LINKS} links.", True
        p = max(0.0, min(1.0, float(args.get("probability", 0))))
        if p > 0 and not evidence:
            return (
                "Not recorded: cite the lines you read that show the dependency."
                + tools.unseen_note(args.get("evidence")),
                True,
            )
        result.links[(src, dst)] = {
            "probability": round(p, 2),
            "reason": str(args.get("reason") or "").strip()[:400],
            "evidence": evidence,
        }
        return "Recorded.", False

    def handle(name: str, args: dict) -> tuple[str, bool]:
        out = tools.dispatch(name, args)
        if out is not None:
            return out, False
        if name == "score_features":
            return score(args)
        if name == "record_link":
            return link(args)
        return f"Unknown tool {name}.", True

    briefs = []
    for k in keys:
        f = graph.features[k]
        briefs.append(
            {
                "feature": k,
                "name": f.name,
                "routes": f.routes[:12],
                "files": f.files[:15],
                "tables": f.tables[:10],
                "model_importance": round(model_importance.get(k, 0)),
                "model_impact": [
                    {"breaks": i.feature, "probability": i.probability}
                    for i in predict_impact(graph, k)[:6]
                ],
            }
        )
    result.stats = run_loop(
        client,
        model=model,
        effort=effort,
        system=scanned_app(project) + "\n\n" + SYSTEM,
        tools=TOOLS,
        first_message="Features with the models' first guess:\n" + json.dumps(briefs, indent=1),
        handle_tool=handle,
        unfinished=lambda: _left(result, keys),
        max_turns=max_turns,
        time_budget_s=time_budget_s,
        fallbacks=fallbacks,
    )
    return result


def apply_links(features_out: list[dict], result: FeatureResult) -> None:
    """Replace the model's impact guesses with the agent's judgement where it gave one."""
    names = {f["key"]: f["name"] for f in features_out}
    for feat in features_out:
        impacts = {i["feature"]: i for i in feat["impact"]}
        for i in impacts.values():
            i.setdefault("by", "model")
        for (src, dst), link in result.links.items():
            if src != feat["key"]:
                continue
            cited = ", ".join(f"{e['file']}:{e['line']}" for e in link["evidence"])
            reason = link["reason"] + (f" ({cited})" if cited else "")
            if link["probability"] < 0.05:
                impacts.pop(dst, None)
                continue
            current = impacts.get(dst)
            impacts[dst] = {
                "feature": dst,
                "probability": link["probability"],
                "path": [src, dst],
                "reasons": [reason] + (current["reasons"] if current else []),
                "by": "agent",
                "model_probability": current["probability"] if current else None,
            }
        feat["impact"] = sorted(
            (i for i in impacts.values() if i["feature"] in names),
            key=lambda i: -i["probability"],
        )
