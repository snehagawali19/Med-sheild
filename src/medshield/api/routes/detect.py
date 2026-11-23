from collections import Counter
from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from medshield.api.dependencies import get_detector, get_policies, require_role
from medshield.schemas.auth import Role
from medshield.schemas.detection import Finding
from medshield.schemas.policy import RedactionPolicy
from medshield.services.detector import PIIDetector
from medshield.services.policy_service import PolicyService
from medshield.services.tokenizer import PlaceholderVault

router = APIRouter(
    prefix="/api/v1",
    tags=["debug"],
    dependencies=[Depends(require_role(Role.SERVICE, Role.ADMIN))],
)


class TextRequest(BaseModel):
    text: str = Field(max_length=100_000)


class DetectResponse(BaseModel):
    findings: list[Finding]
    entity_counts: dict[str, int]


class RedactResponse(BaseModel):
    sanitized_text: str
    entity_counts: dict[str, int]


async def _analyze(
    text: str, detector: PIIDetector, policies: PolicyService
) -> tuple[list[Finding], RedactionPolicy]:
    active = await policies.get_active()
    findings = await run_in_threadpool(detector.analyze, text, active.rules)
    return findings, active.rules


@router.post("/detect")
async def detect(
    body: TextRequest,
    detector: Annotated[PIIDetector, Depends(get_detector)],
    policies: Annotated[PolicyService, Depends(get_policies)],
) -> DetectResponse:
    """Returns entity types and offsets, never the matched text."""
    findings, _policy = await _analyze(body.text, detector, policies)
    counts = Counter(f.entity_type.value for f in findings)
    return DetectResponse(findings=findings, entity_counts=dict(counts))


@router.post("/redact")
async def redact(
    body: TextRequest,
    detector: Annotated[PIIDetector, Depends(get_detector)],
    policies: Annotated[PolicyService, Depends(get_policies)],
) -> RedactResponse:
    """Shows what an upstream LLM would receive under the active policy."""
    findings, policy = await _analyze(body.text, detector, policies)
    result = PlaceholderVault([body.text]).tokenize(body.text, findings, policy)
    return RedactResponse(sanitized_text=result.sanitized_text, entity_counts=result.entity_counts)
