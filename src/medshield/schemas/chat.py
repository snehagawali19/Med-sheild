from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

# Top-level parameters forwarded upstream. Anything else is rejected, because fields
# such as `tools`, `user` or `metadata` can carry text MedShield does not scan.
FORWARDED_PARAMS = frozenset(
    {
        "temperature",
        "top_p",
        "max_tokens",
        "max_completion_tokens",
        "n",
        "presence_penalty",
        "frequency_penalty",
        "seed",
    }
)


class ChatMessage(BaseModel):
    # Extra fields are captured, not dropped, so the proxy can reject them explicitly.
    model_config = ConfigDict(extra="allow")

    role: Literal["system", "developer", "user", "assistant"]
    content: str | list[dict[str, Any]] | None = None


class ChatCompletionRequest(BaseModel):
    """OpenAI-compatible request body. `model` is accepted for client compatibility;
    the gateway always uses the server-configured model."""

    model_config = ConfigDict(extra="allow")

    model: str
    messages: list[ChatMessage] = Field(min_length=1, max_length=100)
    stream: bool = False
