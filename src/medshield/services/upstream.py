import json

import httpx

from medshield.core.config import Settings
from medshield.core.errors import UpstreamError, UpstreamTimeoutError

CONNECT_TIMEOUT_SECONDS = 5.0


class UpstreamConfigError(Exception):
    pass


def mock_chat_completion(request: httpx.Request) -> httpx.Response:
    """In-process stand-in for an OpenAI-compatible provider. Echoes the last user
    message so placeholder restoration is visible end to end."""
    body = json.loads(request.content)
    last_user = next((m for m in reversed(body["messages"]) if m["role"] == "user"), None)
    content = last_user["content"] if last_user else ""
    if isinstance(content, list):
        content = " ".join(part.get("text", "") for part in content)
    return httpx.Response(
        200,
        json={
            "id": "chatcmpl-mock",
            "object": "chat.completion",
            "created": 0,
            "model": body.get("model"),
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": f"Mock reply. You said: {content}"},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        },
    )


class UpstreamClient:
    """One pooled HTTP client for the configured provider, created at startup.
    The URL and credentials come only from server settings, never from callers."""

    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None):
        api_key = settings.llm_api_key.get_secret_value() if settings.llm_api_key else ""
        if settings.llm_provider == "openai" and not api_key:
            raise UpstreamConfigError("LLM_API_KEY is required when LLM_PROVIDER=openai")
        if settings.llm_provider == "mock" and transport is None:
            transport = httpx.MockTransport(mock_chat_completion)

        self.model = settings.llm_model
        self._client = httpx.AsyncClient(
            base_url=settings.llm_base_url,
            headers={"Authorization": f"Bearer {api_key}"} if api_key else {},
            timeout=httpx.Timeout(settings.llm_timeout_seconds, connect=CONNECT_TIMEOUT_SECONDS),
            transport=transport,
            follow_redirects=False,
        )

    async def chat_completions(self, payload: dict) -> dict:
        try:
            response = await self._client.post("/chat/completions", json=payload)
        except httpx.TimeoutException as exc:
            raise UpstreamTimeoutError("Upstream provider timed out") from exc
        except httpx.HTTPError as exc:
            raise UpstreamError("Upstream provider is unreachable") from exc

        if not response.is_success:
            raise UpstreamError(f"Upstream provider returned HTTP {response.status_code}")
        try:
            data = response.json()
        except ValueError as exc:
            raise UpstreamError("Upstream provider returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise UpstreamError("Upstream provider returned an unexpected response")
        return data

    async def aclose(self) -> None:
        await self._client.aclose()
