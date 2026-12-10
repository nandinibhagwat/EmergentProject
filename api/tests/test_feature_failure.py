"""When the AI agent cannot judge the features, the report says why instead of
quietly showing the trained model's numbers."""

import httpx

from app.agent.runner import ShipgateAgent
from app.analysis.markdown import report_markdown
from app.analysis.repo import Repo
from app.analysis.report import build_report
from tests.test_agent import DONE, FILES, agent, first_payload, response, tool_use
from tests.test_gemini import FakeGemini, client_for, gemini_reply


def test_agent_reminded_after_stopping_early_then_scores():
    keys = []

    def read(req):
        keys.extend(f["feature"] for f in first_payload(req))
        return response([tool_use("read_file", {"path": "server.js"}, 0)])

    def stops(req):
        return DONE

    def scores(req):
        reminder = req["messages"][-1]["content"]
        assert isinstance(reminder, str) and "not scored the features" in reminder
        pts = [100 - 10 * (len(keys) - 1)] + [10] * (len(keys) - 1)
        ranking = [
            {
                "feature": k,
                "points": p,
                "reason": "Seen in server.js.",
                "evidence": [{"file": "server.js", "line": 3}],
            }
            for k, p in zip(keys, pts, strict=True)
        ]
        return response([tool_use("score_features", {"ranking": ranking}, 1)])

    report = build_report(Repo.from_dict(FILES), agent=agent([DONE, read, stops, scores]))
    assert report["engine"]["importance"] == "agent"
    assert "features_error" not in report["agent"]


def test_refused_scores_are_reported_as_the_reason():
    def bad(req):
        ranking = [{"feature": "order", "points": 100, "reason": "x", "evidence": []}]
        return response([tool_use("score_features", {"ranking": ranking}, 1)])

    report = build_report(Repo.from_dict(FILES), agent=agent([DONE, bad]))
    err = report["agent"]["features_error"]
    assert report["engine"]["importance"] == "model"
    assert err.startswith("its last attempt failed: Not recorded: List every feature")
    md = report_markdown(report, "x", {})
    assert "feature importance: **trained AI model** (AI agent failed, see below)" in md
    assert "**The AI agent could not judge feature importance**" in md and "Missing:" in md


def test_gemini_quota_or_malformed_call_is_the_reason():
    quota = httpx.Response(
        429, json={"error": {"status": "RESOURCE_EXHAUSTED", "message": "Quota exceeded"}}
    )
    malformed = {
        "candidates": [{"content": {"parts": []}, "finishReason": "MALFORMED_FUNCTION_CALL"}],
        "usageMetadata": {},
    }
    # triage: done; features: malformed call, then done twice after the reminders
    fake = FakeGemini([gemini_reply([{"text": "Done."}]), malformed, malformed, malformed])
    runner = ShipgateAgent(client=client_for(fake, fallbacks=()), model="m", fallbacks=False)
    report = build_report(Repo.from_dict(FILES), agent=runner)
    assert "MALFORMED_FUNCTION_CALL" in report["agent"]["features_error"]
    assert "could not be read" in fake.bodies[2]["contents"][-1]["parts"][0]["text"]

    fake = FakeGemini([gemini_reply([{"text": "Done."}])] + [quota] * 20)
    runner = ShipgateAgent(
        client=client_for(fake, fallbacks=(), max_retries=0), model="m", fallbacks=False
    )
    report = build_report(Repo.from_dict(FILES), agent=runner)
    assert "429 RESOURCE_EXHAUSTED" in report["agent"]["features_error"]
    assert "429 RESOURCE_EXHAUSTED" in report["agent"]["links_error"]
