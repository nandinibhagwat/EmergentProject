"""The agent running on Google Gemini, through a mocked HTTP transport. No network."""

import json
from types import SimpleNamespace as NS

import httpx

from app.agent.gemini import GeminiClient, GeminiError
from app.agent.runner import ShipgateAgent, make_runner, provider
from app.analysis.repo import Repo
from app.analysis.report import build_report
from tests.test_agent import FILES

TEST_KEY = "test-gemini-key"


def gemini_reply(parts, finish="STOP"):
    return {
        "candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": finish}],
        "usageMetadata": {
            "promptTokenCount": 900,
            "candidatesTokenCount": 100,
            "thoughtsTokenCount": 50,
        },
    }


class FakeGemini:
    """Answers generateContent requests from a script and keeps every request body."""

    def __init__(self, script):
        self.script = list(script)
        self.bodies = []
        self.urls = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        assert request.headers["x-goog-api-key"] == TEST_KEY
        assert "key=" not in str(request.url)
        self.urls.append(str(request.url))
        body = json.loads(request.content)
        self.bodies.append(body)
        step = self.script.pop(0) if self.script else gemini_reply([{"text": "Done."}])
        if callable(step):
            step = step(body)
        if isinstance(step, httpx.Response):
            return step
        return httpx.Response(200, json=step)


def client_for(fake, **kw) -> GeminiClient:
    http = httpx.Client(transport=httpx.MockTransport(fake))
    return GeminiClient(TEST_KEY, http=http, sleep=lambda s: None, **kw)


def test_triage_runs_on_gemini_and_replays_signed_calls():
    ids = {}

    def turn1(body):
        payload = json.loads(body["contents"][0]["parts"][0]["text"].split("\n", 1)[1])
        ids.update({c["rule"]: c["finding_id"] for c in payload["candidates"]})
        tools = body["tools"][0]["functionDeclarations"]
        assert {"read_file", "record_verdict", "report_issue"} <= {t["name"] for t in tools}
        assert "additionalProperties" not in json.dumps(tools)
        assert body["systemInstruction"]["parts"][0]["text"]
        return gemini_reply(
            [
                {
                    "functionCall": {"name": "read_file", "args": {"path": "server.js"}},
                    "thoughtSignature": "sig-1",
                }
            ]
        )

    def turn2(body):
        model_turn, tool_turn = body["contents"][-2], body["contents"][-1]
        assert model_turn["role"] == "model"
        assert model_turn["parts"][0]["thoughtSignature"] == "sig-1"
        reply = tool_turn["parts"][0]["functionResponse"]
        assert reply["name"] == "read_file" and "pool.query" in reply["response"]["result"]
        return gemini_reply(
            [
                {
                    "functionCall": {
                        "name": "record_verdict",
                        "args": {
                            "finding_id": ids["sql-injection-concat"],
                            "verdict": "confirm",
                            "severity": "high",
                            "reason": "req.query.id goes straight into the SQL string.",
                            "evidence": [{"file": "server.js", "line": 4}],
                        },
                    },
                    "thoughtSignature": "sig-2",
                }
            ]
        )

    fake = FakeGemini([turn1, turn2])
    agent = ShipgateAgent(client=client_for(fake), model="gemini-3.8-flash", fallbacks=False)
    report = build_report(Repo.from_dict(FILES), agent=agent)
    assert fake.urls[0].endswith("/models/gemini-3.8-flash:generateContent")
    a = report["agent"]
    assert a["ran"] and a["model"] == "gemini-3.8-flash" and a["confirmed"] == 1
    sql = next(f for f in report["findings"] if f["rule_id"] == "sql-injection-concat")
    assert sql["agent"]["verdict"] == "confirm"
    assert a["input_tokens"] >= 900 and a["output_tokens"] >= 150


def test_rate_limits_are_retried_then_reported():
    limited = httpx.Response(
        429,
        json={
            "error": {
                "status": "RESOURCE_EXHAUSTED",
                "details": [{"@type": "RetryInfo", "retryDelay": "3s"}],
            }
        },
    )
    waits = []
    fake = FakeGemini([limited, gemini_reply([{"text": "Hello"}])])
    client = GeminiClient(
        TEST_KEY, http=httpx.Client(transport=httpx.MockTransport(fake)), sleep=waits.append
    )
    out = client.beta.messages.create(model="m", messages=[{"role": "user", "content": "hi"}])
    assert out.stop_reason == "end_turn" and out.content[0].text == "Hello"
    assert waits == [3.5]

    always = FakeGemini([limited] * 10)
    client = client_for(always, max_retries=2)
    try:
        client.beta.messages.create(model="m", messages=[{"role": "user", "content": "hi"}])
        raise AssertionError("expected GeminiError")
    except GeminiError as exc:
        assert "429" in str(exc) and TEST_KEY not in str(exc)
    assert len(always.bodies) == 3


def test_blocked_answers_become_refusals():
    fake = FakeGemini([{"promptFeedback": {"blockReason": "SAFETY"}}, gemini_reply([], "SAFETY")])
    client = client_for(fake)
    msg = [{"role": "user", "content": "hi"}]
    assert client.beta.messages.create(model="m", messages=msg).stop_reason == "refusal"
    assert client.beta.messages.create(model="m", messages=msg).stop_reason == "refusal"


def test_provider_choice():
    s = NS(agent_enabled=True, anthropic_api_key=None, gemini_api_key=None, agent_provider="auto")
    assert provider(s) is None and make_runner(s) is None
    s.gemini_api_key = "  g-key  "
    s.gemini_model = "gemini-3.8-flash"
    s.agent_model = "claude-opus-5-5"
    s.agent_effort, s.agent_max_findings, s.agent_max_turns = "high", 30, 40
    s.agent_time_budget_seconds = 300
    assert provider(s) == "gemini"
    runner = make_runner(s)
    assert isinstance(runner.client, GeminiClient) and runner.model == "gemini-3.8-flash"
    assert runner.fallbacks is False
    s.anthropic_api_key = "a-key"
    assert provider(s) == "anthropic"
    s.agent_provider = "gemini"
    assert provider(s) == "gemini"
    s.agent_enabled = False
    assert provider(s) is None
