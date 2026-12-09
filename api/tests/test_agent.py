"""The triage agent, driven by a scripted stand-in for the Anthropic client."""

from types import SimpleNamespace as NS

from app.agent.triage import mask_secrets, run_triage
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
)
FILES = {".github/workflows/ci.yml": CI, "server.js": SERVER, "package.json": '{"name":"x"}'}


def tool_use(name, args, i):
    return NS(type="tool_use", id=f"tu_{i}", name=name, input=args)


def response(blocks, stop="tool_use"):
    return NS(
        content=blocks,
        stop_reason=stop,
        usage=NS(input_tokens=1000, output_tokens=200, cache_read_input_tokens=0),
    )


class ScriptedClient:
    """Plays back one response per turn and records what the agent was shown."""

    def __init__(self, turns):
        self.turns = list(turns)
        self.requests = []
        self.beta = NS(messages=NS(create=self.create))

    def create(self, **kwargs):
        self.requests.append(kwargs)
        step = self.turns.pop(0)
        return step(kwargs) if callable(step) else step


def candidate_ids(request):
    import json

    text = request["messages"][0]["content"]
    data = json.loads(text.split("\n", 1)[1])
    return {c["rule"]: c["finding_id"] for c in data["candidates"]}


def test_secret_values_are_masked_but_hosts_stay():
    masked = mask_secrets("ci.yml", CI)
    assert "Hunter2Secret" not in masked and "db.acme-prod.net" in masked
    env = mask_secrets(".env", f"STRIPE_KEY={FAKE_STRIPE}\n")
    assert FAKE_STRIPE not in env and "STRIPE_KEY=" in env


def test_agent_dismisses_confirms_and_never_sees_secrets():
    ids = {}

    def turn1(req):
        ids.update(candidate_ids(req))
        return response(
            [
                tool_use("read_file", {"path": ".github/workflows/ci.yml"}, 1),
                tool_use("search_code", {"text": "req.query.id"}, 2),
            ]
        )

    def turn2(req):
        results = req["messages"][-1]["content"]
        assert "Hunter2Secret" not in results[0]["content"]
        assert "server.js:4" in results[1]["content"]
        db = next(v for k, v in ids.items() if k.startswith("secret-db-url"))
        sql = ids["sql-injection-concat"]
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
                        "finding_id": sql,
                        "verdict": "confirm",
                        "severity": "high",
                        "reason": "req.query.id goes straight into the SQL string.",
                        "evidence": [{"file": "server.js", "line": 4}],
                    },
                    4,
                ),
            ]
        )

    def triage(repo, findings):
        client = ScriptedClient(
            [turn1, turn2, response([NS(type="text", text="done")], "end_turn")]
        )
        return run_triage(client, repo, findings, fallbacks=False)

    report = build_report(Repo.from_dict(FILES), triage=triage)
    agent = report["agent"]
    assert agent["ran"] and report["engine"]["triage"] == "agent"
    assert [d["rule_id"] for d in agent["dismissed"]] == ["secret-db-url-password"]
    assert not any(f["rule_id"] == "secret-db-url-password" for f in report["findings"])
    sql = next(f for f in report["findings"] if f["rule_id"] == "sql-injection-concat")
    assert sql["agent"]["verdict"] == "confirm"
    assert report["scores"]["counts"]["critical"] == 0  # the dismissed secret no longer counts
    md = report_markdown(report, "x", {})
    assert "Dismissed by the AI agent" in md and "Confirmed by the AI agent" in md


def test_dismissal_without_evidence_is_refused():
    ids = {}

    def turn1(req):
        ids.update(candidate_ids(req))
        sql = ids["sql-injection-concat"]
        return response(
            [
                tool_use(
                    "record_verdict",
                    {
                        "finding_id": sql,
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
        return response([NS(type="text", text="I could not prove it.")], "end_turn")

    def triage(repo, findings):
        return run_triage(ScriptedClient([turn1, turn2]), repo, findings, fallbacks=False)

    report = build_report(Repo.from_dict(FILES), triage=triage)
    assert any(f["rule_id"] == "sql-injection-concat" for f in report["findings"])
    assert report["agent"]["dismissed"] == []


def test_scan_finishes_when_the_agent_fails():
    class Broken:
        beta = NS(messages=NS(create=lambda **_: (_ for _ in ()).throw(TimeoutError())))

    def triage(repo, findings):
        return run_triage(Broken(), repo, findings, fallbacks=False)

    report = build_report(Repo.from_dict(FILES), triage=triage)
    assert report["agent"]["ran"] is False and "unavailable" in report["agent"]["error"]
    assert report["engine"]["triage"] == "off"
    assert any(f["rule_id"] == "sql-injection-concat" for f in report["findings"])


def test_agent_is_off_without_an_api_key():
    from app.agent.triage import make_runner

    settings = NS(agent_enabled=True, anthropic_api_key=None)
    assert make_runner(settings) is None
