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
# Flash-Lite has the largest free daily quota (Flash's free tier allows about 20 calls a
# day, less than one scan), so it is the default and the first model to fall back to.
DEFAULT_MODEL = "gemini-3.5-flash-lite"
FALLBACK_MODELS = ("gemini-3.5-flash-lite", "gemini-3.1-flash-lite", "gemini-3.6-flash")
# Google's documented placeholder for function calls replayed to a model that did not
# sign them (history moved from another model).
FOREIGN_SIGNATURE = "skip_thought_signature_validator"
_SECRETISH = re.compile(r"\b(?:AQ\.[\w.-]{10,}|AIza[\w-]{20,})")

# JSON Schema keywords Gemini's function declarations do not take.
_DROP_KEYS = {"additionalProperties", "strict", "$schema", "examples"}
# Finish reasons that mean the model would not answer.
_REFUSED = {"SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "IMAGE_SAFETY"}


class GeminiError(RuntimeError):
    """A Gemini call that failed after retries. The message never contains the key, so
    it is safe to show in the report (`public_message`)."""

    def __init__(self, message: str):
        super().__init__(message)
        self.public_message = message


def _clean(text: str, key: str = "") -> str:
    text = " ".join(str(text or "").split())
    if key:
        text = text.replace(key, "[key]")
    text = _SECRETISH.sub("[key]", text)
    return text[:300]


def _error_info(response: httpx.Response) -> tuple[str, str, bool]:
    """(Google status, message, daily quota used up) from an error response."""
    try:
        error = response.json().get("error", {}) or {}
    except ValueError:
        return "", response.text[:300], False
    per_day = False
    for detail in error.get("details", []) or []:
        for v in detail.get("violations", []) or []:
            if "perday" in str(v.get("quotaId", "")).lower():
                per_day = True
    message = str(error.get("message", ""))
    if "per day" in message.lower() or "perday" in message.lower():
        per_day = True
    return str(error.get("status", "")), message, per_day


def _plain_error(code: int, status: str, message: str, per_day: bool) -> str:
    """The provider's error in a few plain words, without links or billing text."""
    if code == 429 and per_day:
        return "daily free quota used up (429)"
    if code == 429:
        return "too many requests right now (429)"
    if code >= 500:
        return f"Google's service is busy or failing ({code})"
    if code == 404:
        return "model not available"
    if code in (401, 403):
        return "the API key was refused"
    return f"{code} {status} {message.split('.')[0][:120]}".strip()


def _schema(node):
    """Copy a JSON schema without the keywords Gemini rejects, with its type names in the
    API's own spelling (OBJECT, STRING, ...)."""
    if isinstance(node, dict):
        out = {k: _schema(v) for k, v in node.items() if k not in _DROP_KEYS}
        if isinstance(out.get("type"), str):
            out["type"] = out["type"].upper()
        return out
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
    """A small Gemini REST client shaped like the Anthropic SDK's `client.beta.messages`.

    When a model is missing or its daily quota is used up, it moves to the next model in
    FALLBACK_MODELS and stays there; `used_model` says which model answered last."""

    def __init__(
        self,
        api_key: str,
        *,
        timeout: float = 120,
        max_retries: int = 4,
        fallbacks: tuple[str, ...] = FALLBACK_MODELS,
        http: httpx.Client | None = None,
        sleep=time.sleep,
    ):
        self._key = api_key
        self._http = http or httpx.Client(timeout=timeout)
        self._max_retries = max_retries
        self._fallbacks = tuple(fallbacks)
        self._sleep = sleep
        self._calls = 0
        self._unusable: dict[str, str] = {}  # model -> why it was skipped
        self.used_model: str | None = None
        self.beta = SimpleNamespace(messages=_Messages(self))
        self.messages = self.beta.messages

    # --- request ------------------------------------------------------------------

    @staticmethod
    def _replay(raw: dict, made_by: str | None, target: str) -> dict | None:
        """A model part as it is sent back. Parts made by another model lose their
        signature (function calls get Google's placeholder) and thought parts."""
        if made_by in (None, target):
            return raw
        if raw.get("thought"):
            return None
        part = {k: v for k, v in raw.items() if k != "thoughtSignature"}
        if "functionCall" in part:
            part["thoughtSignature"] = FOREIGN_SIGNATURE
        return part if any(k in part for k in ("text", "functionCall")) else None

    def _contents(self, messages: list, target: str) -> list[dict]:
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
                        part = self._replay(raw, _block_value(block, "gemini_model"), target)
                        if part is not None:
                            parts.append(part)
                    elif kind == "text" and _block_value(block, "text"):
                        parts.append({"text": _block_value(block, "text")})
                    elif kind == "tool_use":
                        parts.append(
                            {
                                "functionCall": {
                                    "name": _block_value(block, "name"),
                                    "args": _block_value(block, "input") or {},
                                },
                                "thoughtSignature": FOREIGN_SIGNATURE,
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
                gemini_role = "model" if role == "assistant" else "user"
                contents.append({"role": gemini_role, "parts": parts})
        return contents

    def _body(self, *, target, system, tools, messages, max_tokens) -> dict:
        body: dict = {"contents": self._contents(messages, target)}
        system_text = system if isinstance(system, str) else _text_of(system)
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

    def _post(self, model: str, body: dict) -> tuple[dict | None, str | None, bool]:
        """(reply, error, try another model). Retries rate limits and server errors."""
        url = f"{API_BASE}/models/{model}:generateContent"
        headers = {"x-goog-api-key": self._key, "content-type": "application/json"}
        attempt = 0
        while True:
            try:
                response = self._http.post(url, headers=headers, content=json.dumps(body))
            except httpx.HTTPError as exc:
                if attempt >= self._max_retries:
                    return None, f"could not reach Gemini ({type(exc).__name__})", False
                self._sleep(min(2.0 * 2**attempt, 30.0))
                attempt += 1
                continue
            if response.status_code == 200:
                return response.json(), None, False
            status, message, per_day = _error_info(response)
            log.warning(
                "Gemini error %s",
                _clean(f"{model}: {response.status_code} {status} {message}", self._key),
            )
            error = f"{model}: {_plain_error(response.status_code, status, message, per_day)}"
            if response.status_code == 404 or (response.status_code == 429 and per_day):
                return None, error, True  # this model is missing or done for today
            retryable = response.status_code == 429 or response.status_code >= 500
            if retryable and attempt < self._max_retries:
                self._sleep(_retry_seconds(response, attempt))
                attempt += 1
                continue
            # Still busy or rate-limited after the retries: another model may have room.
            return None, error, retryable

    # --- response -----------------------------------------------------------------

    def _reply(self, data: dict, model: str):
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
                        gemini_model=model,
                    )
                )
            elif "text" in part and not part.get("thought"):
                blocks.append(
                    SimpleNamespace(
                        type="text", text=part["text"], raw_part=part, gemini_model=model
                    )
                )
            else:
                # Thought summaries and signatures: no visible content, but sent back.
                blocks.append(
                    SimpleNamespace(type="gemini_part", raw_part=part, gemini_model=model)
                )
        finish = candidate.get("finishReason", "STOP")
        malformed = None
        if finish in ("MALFORMED_FUNCTION_CALL", "UNEXPECTED_TOOL_CALL"):
            malformed = f"Gemini finish reason {finish}"
            message = candidate.get("finishMessage")
            if message:
                malformed += f": {_clean(message)[:200]}"
        if finish in _REFUSED and not any(b.type == "tool_use" for b in blocks):
            stop = "refusal"
        elif any(b.type == "tool_use" for b in blocks):
            stop = "tool_use"
        elif finish == "MAX_TOKENS":
            stop = "max_tokens"
        else:
            stop = "end_turn"
        return SimpleNamespace(content=blocks, stop_reason=stop, usage=usage, malformed=malformed)

    def create(self, *, model, messages, system="", tools=None, max_tokens=None, **_ignored):
        """Messages-API-shaped call. Anthropic-only options (thinking, effort, caching,
        betas, fallbacks) are ignored: Gemini picks its own thinking depth."""
        order = [self.used_model or model, model, *self._fallbacks]
        tried = []
        for name in dict.fromkeys(m for m in order if m):
            if name in self._unusable:
                continue
            body = self._body(
                target=name, system=system, tools=tools, messages=messages, max_tokens=max_tokens
            )
            data, error, move_on = self._post(name, body)
            if data is not None:
                self.used_model = name
                return self._reply(data, name)
            tried.append(error)
            if not move_on:
                break
            self._unusable[name] = error
        raise GeminiError("; ".join(tried) or "no Gemini model left to try")
