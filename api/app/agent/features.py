"""Feature agent: judges how much each feature matters to the business and what else
breaks when it breaks, from the code itself.

The trained models give it a first guess (importance score, likely impact links).
The agent reads the code and records its own judgement with cited lines; that
judgement replaces the model's in the report, and the model's guess is kept next
to it for comparison.
"""

import json
from dataclasses import dataclass, field

from app.agent.loop import EVIDENCE_SCHEMA, READ_TOOLS, UNTRUSTED, LoopStats, RepoTools, run_loop
from app.analysis.features import FeatureGraph
from app.analysis.impact import predict_impact
from app.analysis.repo import Repo

MAX_FEATURES = 25
MAX_LINKS = 60

SYSTEM = f"""You are the product analyst of Shipgate, a tool that tells founders whether \
their web app is safe to ship. You get the app's features (grouped by the scanner from \
routes and files) with a first guess from small trained models: an importance score \
and the features likely to break when each one breaks.

For every feature:
1. Read its code (routes, files, tables) with read_file until you can say what it \
does for the business: does it take money, sign people in, hold personal data, do the \
product's main job, or is it a static or marketing page? Who reaches it: everyone, \
signed-in users, admins, or only internal jobs?
2. Call record_feature with what it handles, who reaches it, and an importance from \
0 to 100 on this scale:
   90-100: the business stops without it (payments, sign-in for a signed-in product)
   65-89: the product's main job, or it holds users' personal data
   35-64: a supporting flow users notice when it breaks (settings, exports, search)
   10-34: helpful extras (dashboards, history, admin tools)
   0-9: static or marketing pages, health checks
   Give a precise number inside the band, judged on its own merits: do not rank the \
features 100, 90, 80, and do not round to tens. Give a one sentence reason a founder \
understands, the lines you read that show it (at least one in the feature's own \
files), and if your score is more than 15 away from the model's, say why the model \
is wrong.
3. Call record_link for each feature that would break or misbehave if this one \
broke, with a probability from 0 to 1 and the lines that show the dependency \
(a call to its API, a shared table, a shared module). Use probability 0 to reject \
a link the model guessed that the code does not support.

Cite only lines you have read in this session. When every feature is recorded, reply \
with one sentence and stop. {UNTRUSTED}"""

HANDLES = ["money", "sign_in", "personal_data", "main_job", "user_content", "admin", "static"]
REACH = ["everyone", "signed_in_users", "admins", "internal"]

TOOLS = READ_TOOLS + [
    {
        "name": "record_feature",
        "description": "Record how much one feature matters to the business.",
        "strict": True,
        "input_schema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "feature": {"type": "string", "description": "The feature key."},
                "handles": {
                    "type": "array",
                    "items": {"type": "string", "enum": HANDLES},
                    "description": "What the feature deals with, from the code you read.",
                },
                "reach": {"type": "string", "enum": REACH},
                "importance": {"type": "integer", "description": "0 to 100, on the scale."},
                "reason": {"type": "string"},
                "why_not_model": {
                    "type": "string",
                    "description": "Why the model's score is wrong, when yours is >15 away.",
                },
                "evidence": EVIDENCE_SCHEMA,
            },
            "required": ["feature", "handles", "reach", "importance", "reason", "evidence"],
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
) -> FeatureResult:
    tools = RepoTools(repo)
    result = FeatureResult()
    keys = sorted(graph.features, key=lambda k: -model_importance.get(k, 0))[:MAX_FEATURES]
    if not keys:
        return result
    allowed = set(keys)

    def handle(name: str, args: dict) -> tuple[str, bool]:
        out = tools.dispatch(name, args)
        if out is not None:
            return out, False
        evidence = tools.valid_evidence(args.get("evidence"))
        reason = str(args.get("reason") or "").strip()[:400]
        if name == "record_feature":
            key = args.get("feature")
            if key not in allowed:
                return f"{key} is not one of the features.", True
            own_files = set(graph.features[key].files)
            if not any(e["file"] in own_files for e in evidence):
                some = ", ".join(sorted(own_files)[:4])
                return (
                    "Not recorded: read the feature's own code and cite at least one line from "
                    f"its files ({some})." + tools.unseen_note(args.get("evidence")),
                    True,
                )
            if not reason:
                return "Not recorded: give the reason for the score.", True
            score = max(0, min(100, int(args.get("importance", 0))))
            model_score = round(model_importance.get(key, 0))
            why_not = str(args.get("why_not_model") or "").strip()[:300]
            if abs(score - model_score) > 15 and len(why_not) < 20:
                return (
                    f"Not recorded: your score {score} is far from the model's {model_score}. "
                    "Say in why_not_model what in the code the model missed.",
                    True,
                )
            result.importance[key] = {
                "score": score,
                "reason": reason,
                "evidence": evidence,
                "handles": [h for h in args.get("handles") or [] if h in HANDLES],
                "reach": args.get("reach") if args.get("reach") in REACH else None,
                "model_score": model_score,
                "why_not_model": why_not or None,
            }
            return f"Recorded. {len(allowed - result.importance.keys())} feature(s) left.", False
        if name == "record_link":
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
                "reason": reason,
                "evidence": evidence,
            }
            return "Recorded.", False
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
        system=SYSTEM,
        tools=TOOLS,
        first_message="Features with the models' first guess:\n" + json.dumps(briefs, indent=1),
        handle_tool=handle,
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
