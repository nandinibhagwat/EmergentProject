"""Google Gemini as the agent's model.

`GeminiClient` answers the same `client.beta.messages.create(...)` call the agent loop
makes, so the loop, the tools and the tests stay the same whichever provider runs.
It turns the Messages-shaped request into a Gemini `generateContent` request and the
reply back into content blocks (`text` and `tool_use`).

Gemini 3 models sign their function calls (`thoughtSignature`) and need those parts
sent back unchanged on the next turn, so each returned block keeps the raw part.
"""

import json
import logging
import re
import time
from types import SimpleNamespace

import httpx

log = logging.getLogger(__name__)

API_BASE = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_MODEL = "gemini-3.8-flash"

# JSON Schema keywords Gemini's function declarations do not take.
_DROP_KEYS = {"additionalProperties", "strict", "$schema", "examples"}
# Finish reasons that mean the model would not answer.
_REFUSED = {"SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "IMAGE_SAFETY"}


class GeminiError(RuntimeError):
    """A Gemini call that failed after retries. The message never contains the key."""


def _schema(node):
    """Copy a JSON schema without the keywords Gemini rejects."""
    if isinstance(node, dict):
        return {k: _schema(v) for k, v in node.items() if k not in _DROP_KEYS}
    if isinstance(node, list):
        return [_schema(v) for v in node]
    return node


def _block_value(block, name, default=None):
    if isinstance(block, dict):
        return block.get(name, default)
    return getattr(block, name, default)


def _text_of(content) -> str:
    if isinstance(content, str):
        return content
    parts = []
    for item in content or []:
        text = _block_value(item, "text")
        if isinstance(text, str):
            parts.append(text)
    return "\n".join(parts)


def _retry_seconds(response: httpx.Response, attempt: int) -> float:
    """Gemini says how long to wait in RetryInfo ("23s"); otherwise back off."""
    try:
        for detail in response.json().get("error", {}).get("details", []):
            delay = detail.get("retryDelay")
            if isinstance(delay, str) and (m := re.fullmatch(r"(\d+(?:\.\d+)?)s", delay)):
                return min(float(m.group(1)) + 0.5, 60.0)
    except (ValueError, AttributeError):
        pass
    if value := response.headers.get("retry-after"):
        try:
            return min(float(value), 60.0)
        except ValueError:
            pass
    return min(2.0 * 2**attempt, 30.0)


class _Messages:
    def __init__(self, client: "GeminiClient"):
        self._client = client

    def create(self, **kwargs):
        return self._client.create(**kwargs)


class GeminiClient:
    """A small Gemini REST client shaped like the Anthropic SDK's `client.beta.messages`."""

    def __init__(
        self,
        api_key: str,
        *,
        timeout: float = 120,
        max_retries: int = 3,
        http: httpx.Client | None = None,
        sleep=time.sleep,
    ):
        self._key = api_key
        self._http = http or httpx.Client(timeout=timeout)
        self._max_retries = max_retries
        self._sleep = sleep
        self._calls = 0
        self.beta = SimpleNamespace(messages=_Messages(self))
        self.messages = self.beta.messages

    # --- request ------------------------------------------------------------------

    def _contents(self, messages: list) -> list[dict]:
        names: dict[str, tuple[str, bool]] = {}  # tool_use_id -> (function name, Gemini gave an id)
        contents = []
        for message in messages:
            role = message["role"]
            content = message["content"]
            parts: list[dict] = []
            if isinstance(content, str):
                parts.append({"text": content})
            elif role == "assistant":
                for block in content:
                    raw = _block_value(block, "raw_part")
                    kind = _block_value(block, "type")
                    if kind == "tool_use":
                        names[_block_value(block, "id")] = (
                            _block_value(block, "name"),
                            bool(_block_value(block, "gemini_id")),
                        )
                    if raw is not None:
                        parts.append(raw)
                    elif kind == "text" and _block_value(block, "text"):
                        parts.append({"text": _block_value(block, "text")})
                    elif kind == "tool_use":
                        parts.append(
                            {
                                "functionCall": {
                                    "name": _block_value(block, "name"),
                                    "args": _block_value(block, "input") or {},
                                }
                            }
                        )
            else:
                for block in content:
                    kind = _block_value(block, "type")
                    if kind == "tool_result":
                        use_id = _block_value(block, "tool_use_id")
                        name, has_id = names.get(use_id, ("tool", False))
                        text = _text_of(_block_value(block, "content"))
                        key = "error" if _block_value(block, "is_error") else "result"
                        reply = {"name": name, "response": {key: text}}
                        if has_id:
                            reply["id"] = use_id
                        parts.append({"functionResponse": reply})
                    elif kind == "text":
                        parts.append({"text": _block_value(block, "text") or ""})
            if parts:
                contents.append(
                    {"role": "model" if role == "assistant" else "user", "parts": parts}
                )
        return contents

    def _body(self, *, system, tools, messages, max_tokens) -> dict:
        body: dict = {"contents": self._contents(messages)}
        system_text = _text_of(system) if not isinstance(system, str) else system
        if system_text:
            body["systemInstruction"] = {"parts": [{"text": system_text}]}
        if tools:
            body["tools"] = [
                {
                    "functionDeclarations": [
                        {
                            "name": t["name"],
                            "description": t.get("description", ""),
                            "parameters": _schema(t.get("input_schema", {"type": "object"})),
                        }
                        for t in tools
                    ]
                }
            ]
            body["toolConfig"] = {"functionCallingConfig": {"mode": "AUTO"}}
        if max_tokens:
            body["generationConfig"] = {"maxOutputTokens": int(max_tokens)}
        return body

    def _post(self, model: str, body: dict) -> dict:
        url = f"{API_BASE}/models/{model}:generateContent"
        headers = {"x-goog-api-key": self._key, "content-type": "application/json"}
        attempt = 0
        while True:
            try:
                response = self._http.post(url, headers=headers, content=json.dumps(body))
            except httpx.HTTPError as exc:
                if attempt >= self._max_retries:
                    raise GeminiError(f"Gemini unreachable ({type(exc).__name__})") from None
                self._sleep(min(2.0 * 2**attempt, 30.0))
                attempt += 1
                continue
            if response.status_code == 200:
                return response.json()
            retryable = response.status_code == 429 or response.status_code >= 500
            if retryable and attempt < self._max_retries:
                wait = _retry_seconds(response, attempt)
                log.info("Gemini answered %s; retrying in %.0fs", response.status_code, wait)
                self._sleep(wait)
                attempt += 1
                continue
            try:
                status = response.json().get("error", {}).get("status", "")
            except ValueError:
                status = ""
            raise GeminiError(f"Gemini returned {response.status_code} {status}".strip())

    # --- response -----------------------------------------------------------------

    def _reply(self, data: dict):
        meta = data.get("usageMetadata") or {}
        usage = SimpleNamespace(
            input_tokens=int(meta.get("promptTokenCount") or 0),
            output_tokens=int(meta.get("candidatesTokenCount") or 0)
            + int(meta.get("thoughtsTokenCount") or 0),
            cache_read_input_tokens=0,
        )
        candidates = data.get("candidates") or []
        if not candidates:
            # The prompt itself was blocked (promptFeedback.blockReason).
            return SimpleNamespace(content=[], stop_reason="refusal", usage=usage)
        candidate = candidates[0]
        blocks = []
        for part in (candidate.get("content") or {}).get("parts") or []:
            if "functionCall" in part:
                call = part["functionCall"]
                self._calls += 1
                gemini_id = call.get("id")
                blocks.append(
                    SimpleNamespace(
                        type="tool_use",
                        id=gemini_id or f"call_{self._calls}",
                        gemini_id=gemini_id,
                        name=call.get("name", ""),
                        input=call.get("args") if isinstance(call.get("args"), dict) else {},
                        raw_part=part,
                    )
                )
            elif "text" in part and not part.get("thought"):
                blocks.append(SimpleNamespace(type="text", text=part["text"], raw_part=part))
            else:
                # Thought summaries and signatures: no visible content, but sent back.
                blocks.append(SimpleNamespace(type="gemini_part", raw_part=part))
        finish = candidate.get("finishReason", "STOP")
        if finish in _REFUSED and not any(b.type == "tool_use" for b in blocks):
            stop = "refusal"
        elif any(b.type == "tool_use" for b in blocks):
            stop = "tool_use"
        elif finish == "MAX_TOKENS":
            stop = "max_tokens"
        else:
            stop = "end_turn"
        return SimpleNamespace(content=blocks, stop_reason=stop, usage=usage)

    def create(self, *, model, messages, system="", tools=None, max_tokens=None, **_ignored):
        """Messages-API-shaped call. Anthropic-only options (thinking, effort, caching,
        betas, fallbacks) are ignored: Gemini picks its own thinking depth."""
        body = self._body(system=system, tools=tools, messages=messages, max_tokens=max_tokens)
        return self._reply(self._post(model, body))
