"""The Shipgate agent (triage, features, fixes), driven by a scripted stand-in for the
Anthropic client. No network calls are made."""

import json
from types import SimpleNamespace as NS

from app.agent.fixes import apply_edits
from app.agent.runner import ShipgateAgent, make_runner
from app.agent.triage import mask_secrets
from app.analysis.markdown import report_markdown
from app.analysis.repo import Repo
from app.analysis.report import build_report
from tests.samples import FAKE_STRIPE

CI = (
    "jobs:\n  test:\n    services:\n      postgres:\n        image: postgres:16\n"
    "    env:\n      DATABASE_URL: postgresql://app:Hunter2Secret@db.acme-prod.net:5432/app\n"
)
SERVER = (
    "const express = require('express');\nconst app = express();\n"
    "app.get('/api/items', async (req, res) => {\n"
    "  const q = await pool.query(`SELECT * FROM items WHERE id = ${req.query.id}`);\n"
    "  res.json(q.rows);\n});\n"
    "app.post('/api/orders', async (req, res) => {\n"
    "  await pool.query('INSERT INTO orders (item) VALUES ($1)', [req.body.item]);\n"
    "  res.json({ ok: true });\n});\n"
)
FILES = {".github/workflows/ci.yml": CI, "server.js": SERVER, "package.json": '{"name":"x"}'}


def tool_use(name, args, i):
    return NS(type="tool_use", id=f"tu_{name}_{i}", name=name, input=args)


def response(blocks, stop="tool_use"):
    return NS(
        content=blocks,
        stop_reason=stop,
        usage=NS(input_tokens=1000, output_tokens=200, cache_read_input_tokens=0),
    )


DONE = response([NS(type="text", text="Done.")], "end_turn")
# The feature agent is reminded twice when it stops without scoring, so skipping it
# takes three 'done' answers.
NO_FEATURES = [DONE, DONE, DONE]


class ScriptedClient:
    """Plays back one response per call, then answers 'done' to every later call."""

    def __init__(self, turns):
        self.turns = list(turns)
        self.requests = []
        self.beta = NS(messages=NS(create=self.create))

    def create(self, **kwargs):
        self.requests.append(kwargs)
        if not self.turns:
            return DONE
        step = self.turns.pop(0)
        return step(kwargs) if callable(step) else step


def first_payload(request):
    return json.loads(request["messages"][0]["content"].split("\n", 1)[1])


def agent(turns) -> ShipgateAgent:
    return ShipgateAgent(client=ScriptedClient(turns), fallbacks=False)


def test_secret_values_are_masked_but_hosts_stay():
    masked = mask_secrets("ci.yml", CI)
    assert "Hunter2Secret" not in masked and "db.acme-prod.net" in masked
    env = mask_secrets(".env", f"STRIPE_KEY={FAKE_STRIPE}\n")
    assert FAKE_STRIPE not in env and "STRIPE_KEY=" in env


def test_triage_dismisses_confirms_and_finds_new_issues():
    ids = {}

    def turn1(req):
        payload = first_payload(req)
        ids.update({c["rule"]: c["finding_id"] for c in payload["candidates"]})
        assert any(r["route"] == "POST /api/orders" for r in payload["routes"])
        return response(
            [
                tool_use("read_file", {"path": ".github/workflows/ci.yml"}, 1),
                tool_use("search_code", {"text": "req.query.id"}, 2),
                tool_use("read_file", {"path": "server.js"}, 6),
            ]
        )

    def turn2(req):
        results = req["messages"][-1]["content"]
        assert "Hunter2Secret" not in results[0]["content"]
        assert "server.js:4" in results[1]["content"]
        db = next(v for k, v in ids.items() if k.startswith("secret-db-url"))
        return response(
            [
                tool_use(
                    "record_verdict",
                    {
                        "finding_id": db,
                        "verdict": "dismiss",
                        "severity": "info",
                        "reason": "Only used by the CI test job's throwaway database.",
                        "evidence": [{"file": ".github/workflows/ci.yml", "line": 7}],
                    },
                    3,
                ),
                tool_use(
                    "record_verdict",
                    {
                        "finding_id": ids["sql-injection-concat"],
                        "verdict": "confirm",
                        "severity": "high",
                        "reason": "req.query.id goes straight into the SQL string.",
                        "evidence": [{"file": "server.js", "line": 4}],
                    },
                    4,
                ),
                tool_use(
                    "report_issue",
                    {
                        "title": "Orders accept any item without checking it exists",
                        "category": "quality",
                        "severity": "medium",
                        "detail": "POST /api/orders inserts req.body.item unchecked.",
                        "fix": "Check the item exists before creating an order.",
                        "evidence": [{"file": "server.js", "line": 7}],
                    },
                    5,
                ),
            ]
        )

    report = build_report(Repo.from_dict(FILES), agent=agent([turn1, turn2]))
    a = report["agent"]
    assert a["ran"] and report["engine"]["triage"] == "agent"
    assert [d["rule_id"] for d in a["dismissed"]] == ["secret-db-url-password"]
    assert not any(f["rule_id"] == "secret-db-url-password" for f in report["findings"])
    sql = next(f for f in report["findings"] if f["rule_id"] == "sql-injection-concat")
    assert sql["agent"]["verdict"] == "confirm"
    found = next(f for f in report["findings"] if f["rule_id"] == "agent-found")
    assert found["agent"]["verdict"] == "found" and found["line"] == 7
    assert report["scores"]["counts"]["critical"] == 0  # the dismissed secret no longer counts
    md = report_markdown(report, "x", {})
    assert "Dismissed by the AI agent" in md and "Confirmed by the AI agent" in md

    # Every decision of a real report can be collected for the fine-tuning set.
    from app.agent.decisions import collect

    rows = collect(report, Repo.from_dict(FILES))
    assert {r["stage"] for r in rows} == {"triage"} and len(rows) >= 3


def test_dismissal_without_evidence_is_refused():
    ids = {}

    def turn1(req):
        ids.update({c["rule"]: c["finding_id"] for c in first_payload(req)["candidates"]})
        return response(
            [
                tool_use(
                    "record_verdict",
                    {
                        "finding_id": ids["sql-injection-concat"],
                        "verdict": "dismiss",
                        "severity": "info",
                        "reason": "Looks fine.",
                        "evidence": [{"file": "server.js", "line": 999}],
                    },
                    1,
                )
            ]
        )

    def turn2(req):
        result = req["messages"][-1]["content"][0]
        assert result["is_error"] and "must cite" in result["content"]
        return DONE

    report = build_report(Repo.from_dict(FILES), agent=agent([turn1, turn2]))
    assert any(f["rule_id"] == "sql-injection-concat" for f in report["findings"])
    assert report["agent"]["dismissed"] == []


def test_feature_agent_ranks_features_with_a_shared_budget():
    model_score = {}

    def read_turn(req):
        assert '"leaky"' in req["system"] and "never describe" in req["system"]
        payload = first_payload(req)
        model_score.update({f["feature"]: f["model_importance"] for f in payload})
        assert {"item", "order"} <= model_score.keys(), model_score
        return response([tool_use("read_file", {"path": "server.js"}, 0)])

    def entry(key, points, line, reason="Takes customer orders: leaky earns nothing without it."):
        return {
            "feature": key,
            "points": points,
            "handles": ["money"] if key == "order" else ["main_job"],
            "reach": "everyone",
            "reason": reason,
            "evidence": [{"file": "server.js", "line": line}],
        }

    others = lambda: [k for k in model_score if k not in ("order", "item")]  # noqa: E731

    def ranking(order_pts, item_pts, reason=None):
        rest = others()
        left = 100 - order_pts - item_pts
        tail = [entry(k, left // len(rest) if rest else 0, 1) for k in rest]
        if rest:
            tail[0]["points"] += left - sum(t["points"] for t in tail)
        if not rest:
            order_pts += left
        first = entry("order", order_pts, 7, reason) if reason else entry("order", order_pts, 7)
        return [first, entry("item", item_pts, 3)] + tail

    def bad_turn(req):
        return response(
            [
                tool_use("score_features", {"ranking": ranking(10, 60)}, 1),  # not in order
                tool_use(
                    "score_features",
                    {"ranking": ranking(60, 30, "The core product job of Shipgate.")},
                    2,
                ),
            ]
        )

    def good_turn(req):
        results = req["messages"][-1]["content"]
        assert results[0]["is_error"] and "most to least" in results[0]["content"]
        assert results[1]["is_error"] and "not Shipgate" in results[1]["content"]
        return response(
            [
                tool_use("score_features", {"ranking": ranking(60, 30)}, 3),
                tool_use(
                    "record_link",
                    {
                        "source": "item",
                        "target": "order",
                        "probability": 0.7,
                        "reason": "Orders reference items by id.",
                        "evidence": [{"file": "server.js", "line": 8}],
                    },
                    4,
                ),
            ]
        )

    # Triage gets no verdicts (its first call answers 'done'), then the feature agent runs.
    runner = agent([DONE, read_turn, bad_turn, good_turn])
    runner.project = "leaky"
    report = build_report(Repo.from_dict(FILES), agent=runner)
    feats = {f["key"]: f for f in report["features"]}
    n = len(model_score)
    order_pts = 60 if n > 2 else 70
    assert feats["order"]["importance"] == min(100, order_pts * n / 2)
    assert feats["item"]["importance"] == min(100, 30 * n / 2)
    assert feats["order"]["importance_by"] == "agent"
    assert round(feats["order"]["importance_model"]) == model_score["order"]
    assert feats["order"]["importance_agent"]["rank"] == 1
    assert "Ranked 1 of" in feats["order"]["importance_reasons"][0]
    link = next(i for i in feats["item"]["impact"] if i["feature"] == "order")
    assert link["probability"] == 0.7 and link["by"] == "agent"
    assert report["engine"]["importance"] == "agent" and report["engine"]["impact"] == "agent"
    md = report_markdown(report, "x", {})
    assert "Why the AI agent scored them this way" in md and "; model " in md


def test_fix_agent_patch_is_verified_by_rescan():
    state = {}

    def turn1(req):
        issue = next(i for i in first_payload(req) if "SQL" in i["title"])
        state["iid"] = issue["issue_id"]
        bad = {
            "issue_id": issue["issue_id"],
            "summary": "Rename the variable.",
            "edits": [{"file": "server.js", "find": "const q =", "replace": "const rows ="}],
        }
        return response([tool_use("propose_fix", bad, 1)])

    def turn2(req):
        note = req["messages"][-1]["content"][0]
        assert note["is_error"] and "still finds" in note["content"]
        good = {
            "issue_id": state["iid"],
            "summary": "Pass the id as a query parameter instead of building the SQL string.",
            "edits": [
                {
                    "file": "server.js",
                    "find": "pool.query(`SELECT * FROM items WHERE id = ${req.query.id}`)",
                    "replace": "pool.query('SELECT * FROM items WHERE id = $1', [req.query.id])",
                }
            ],
        }
        return response([tool_use("propose_fix", good, 2)])

    report = build_report(Repo.from_dict(FILES), agent=agent([DONE, *NO_FEATURES, turn1, turn2]))
    fix = next(x for x in report["fixes"] if "SQL" in x["title"])
    assert fix["verified"] is True and fix["attempts"] == 2
    assert "pool.query('SELECT * FROM items WHERE id = $1', [req.query.id])" in fix["diff"]
    assert report["engine"]["fixes"] == "agent"
    assert "Hunter2Secret" not in json.dumps(report)
    md = report_markdown(report, "x", {})
    assert "## Fixes written by the AI agent" in md and "proven by re-scan" in md


def test_edits_can_replace_a_masked_secret_but_never_write_one():
    repo = Repo.from_dict({"db.js": "const url = 'postgres://u:S3cretPass9@db.acme.net/app';\n"})
    shown = mask_secrets("db.js", repo.files["db.js"]).strip()
    changed, err = apply_edits(
        repo, [{"file": "db.js", "find": shown, "replace": "const url = process.env.DATABASE_URL;"}]
    )
    assert err is None and "S3cretPass9" not in changed["db.js"]
    _, err = apply_edits(repo, [{"file": "db.js", "find": "const url", "replace": "[masked]"}])
    assert err and "not copied unchanged" in err
    # Keeping a hidden value where it was (e.g. appending a line after it) is allowed.
    env = Repo.from_dict({".env.example": "DATABASE_URL=postgres://u:S3cretPass9@db/app\n"})
    find = mask_secrets(".env.example", env.files[".env.example"]).strip()
    changed, err = apply_edits(
        env, [{"file": ".env.example", "find": find, "replace": find + "\nSECRET_KEY="}]
    )
    assert err is None
    assert changed[".env.example"] == "DATABASE_URL=postgres://u:S3cretPass9@db/app\nSECRET_KEY=\n"


def test_scan_finishes_when_the_agent_fails():
    def boom(**_):
        raise TimeoutError()

    broken = ShipgateAgent(client=NS(beta=NS(messages=NS(create=boom))), fallbacks=False)
    report = build_report(Repo.from_dict(FILES), agent=broken)
    assert report["agent"]["ran"] is False and "unavailable" in report["agent"]["error"]
    assert report["engine"]["triage"] == "off" and report["fixes"] == []
    assert any(f["rule_id"] == "sql-injection-concat" for f in report["findings"])


def test_agent_is_off_without_an_api_key():
    assert make_runner(NS(agent_enabled=True, anthropic_api_key=None)) is None
