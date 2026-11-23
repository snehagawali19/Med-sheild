import logging
import time
from typing import Annotated

from fastapi import APIRouter, Depends

from medshield.api.dependencies import (
    get_audit,
    get_detector,
    get_policies,
    get_upstream,
    require_role,
)
from medshield.core.errors import AuditUnavailableError, MedShieldError
from medshield.schemas.auth import Role
from medshield.schemas.chat import ChatCompletionRequest
from medshield.services.audit_service import AuditEvent, AuditService
from medshield.services.detector import PIIDetector
from medshield.services.policy_service import PolicyService
from medshield.services.proxy_service import proxy_chat_completion
from medshield.services.upstream import UpstreamClient

router = APIRouter(tags=["gateway"])
logger = logging.getLogger(__name__)


def _elapsed_ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 2)


@router.post(
    "/v1/chat/completions",
    dependencies=[Depends(require_role(Role.SERVICE, Role.ADMIN))],
)
async def chat_completions(
    body: ChatCompletionRequest,
    detector: Annotated[PIIDetector, Depends(get_detector)],
    upstream: Annotated[UpstreamClient, Depends(get_upstream)],
    audit: Annotated[AuditService, Depends(get_audit)],
    policies: Annotated[PolicyService, Depends(get_policies)],
) -> dict:
    """OpenAI-compatible chat completion with PII/PHI redaction."""
    start = time.perf_counter()
    active = await policies.get_active()
    try:
        outcome = await proxy_chat_completion(
            body, detector=detector, upstream=upstream, policy=active.rules
        )
    except MedShieldError as exc:
        try:
            await audit.append(
                AuditEvent(
                    event_type="llm_request_failed",
                    status_code=exc.status_code,
                    duration_ms=_elapsed_ms(start),
                    model=upstream.model,
                    error_code=exc.code,
                    policy_version=active.version,
                )
            )
        except AuditUnavailableError:
            logger.error("Failed to persist audit event for an error response")
        raise

    # Fail closed: if this write fails, the client does not receive the LLM response.
    await audit.append(
        AuditEvent(
            event_type="llm_request_completed",
            status_code=200,
            duration_ms=_elapsed_ms(start),
            model=upstream.model,
            entity_counts=outcome.entity_counts,
            output_redaction_counts=outcome.output_redaction_counts,
            policy_version=active.version,
        )
    )
    return outcome.response
