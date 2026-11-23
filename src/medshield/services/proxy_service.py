from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass

from starlette.concurrency import run_in_threadpool

from medshield.core.errors import UnsupportedContentError, UpstreamError
from medshield.schemas.chat import FORWARDED_PARAMS, ChatCompletionRequest, ChatMessage
from medshield.schemas.detection import EntityType
from medshield.schemas.policy import Action, RedactionPolicy
from medshield.services.detector import PIIDetector
from medshield.services.tokenizer import PLACEHOLDER_RE, PlaceholderVault
from medshield.services.upstream import UpstreamClient


@dataclass(frozen=True)
class ProxyOutcome:
    response: dict
    entity_counts: dict[str, int]
    output_redaction_counts: dict[str, int]


async def proxy_chat_completion(
    request: ChatCompletionRequest,
    *,
    detector: PIIDetector,
    upstream: UpstreamClient,
    policy: RedactionPolicy,
) -> ProxyOutcome:
    _reject_unsupported(request)

    # One vault for the whole request so a name gets the same placeholder in every message.
    vault = PlaceholderVault(_texts(request.messages))
    messages, entity_counts = await run_in_threadpool(
        _sanitize_messages, request.messages, vault, policy, detector
    )

    payload = {**(request.model_extra or {}), "model": upstream.model, "messages": messages}
    response = await upstream.chat_completions(payload)

    choices = _validated_choices(response)
    output_counts = await run_in_threadpool(_process_choices, choices, vault, policy, detector)
    return ProxyOutcome(response, entity_counts, output_counts)


def _reject_unsupported(request: ChatCompletionRequest) -> None:
    if request.stream:
        raise UnsupportedContentError("Streaming is not supported yet; set stream to false")

    unknown = sorted(set(request.model_extra or {}) - FORWARDED_PARAMS)
    if unknown:
        raise UnsupportedContentError(f"Unsupported request parameters: {', '.join(unknown)}")

    for i, message in enumerate(request.messages):
        if message.model_extra:
            fields = ", ".join(sorted(message.model_extra))
            raise UnsupportedContentError(f"messages[{i}] has unsupported fields: {fields}")
        if isinstance(message.content, list):
            for part in message.content:
                if part.get("type") != "text" or not isinstance(part.get("text"), str):
                    raise UnsupportedContentError(
                        f"messages[{i}] contains content MedShield cannot scan; "
                        "only text is supported"
                    )


def _texts(messages: list[ChatMessage]) -> Iterator[str]:
    for message in messages:
        if isinstance(message.content, str):
            yield message.content
        elif isinstance(message.content, list):
            yield from (part["text"] for part in message.content)


def _sanitize_messages(
    messages: list[ChatMessage],
    vault: PlaceholderVault,
    policy: RedactionPolicy,
    detector: PIIDetector,
) -> tuple[list[dict], dict[str, int]]:
    counts: Counter[str] = Counter()

    def sanitize(text: str) -> str:
        result = vault.tokenize(text, detector.analyze(text, policy), policy)
        counts.update(result.entity_counts)
        return result.sanitized_text

    sanitized = []
    for message in messages:
        content = message.content
        if isinstance(content, str):
            content = sanitize(content)
        elif isinstance(content, list):
            content = [{"type": "text", "text": sanitize(part["text"])} for part in content]
        sanitized.append({"role": message.role, "content": content})
    return sanitized, dict(counts)


def _validated_choices(response: dict) -> list[dict]:
    choices = response.get("choices")
    if not isinstance(choices, list) or not choices:
        raise UpstreamError("Upstream provider returned an unexpected response")
    for choice in choices:
        message = choice.get("message") if isinstance(choice, dict) else None
        if not isinstance(message, dict) or not isinstance(message.get("content"), str | None):
            raise UpstreamError("Upstream provider returned an unexpected response")
    return choices


def _process_choices(
    choices: list[dict],
    vault: PlaceholderVault,
    policy: RedactionPolicy,
    detector: PIIDetector,
) -> dict[str, int]:
    counts: Counter[str] = Counter()
    for choice in choices:
        message = choice["message"]
        if isinstance(message["content"], str):
            message["content"], redacted = _sanitize_output(
                message["content"], vault, policy, detector
            )
            counts.update(redacted)
    return dict(counts)


def _sanitize_output(
    text: str, vault: PlaceholderVault, policy: RedactionPolicy, detector: PIIDetector
) -> tuple[str, dict[str, int]]:
    """Redact sensitive values the LLM produced on its own, then restore our placeholders.
    Detection runs before restoration so restored originals are never re-detected,
    and findings that overlap a placeholder are ignored."""
    placeholders = [m.span() for m in PLACEHOLDER_RE.finditer(text)]
    unmapped = [
        f
        for f in detector.analyze(text, policy)
        if not any(f.start < end and start < f.end for start, end in placeholders)
    ]
    if not unmapped or policy.unmapped_output == "allow":
        return vault.restore(text), {}

    redact_all = policy.model_copy(update={"actions": dict.fromkeys(EntityType, Action.REDACT)})
    result = vault.tokenize(text, unmapped, redact_all)
    return vault.restore(result.sanitized_text), result.entity_counts
