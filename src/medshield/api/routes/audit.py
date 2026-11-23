from typing import Annotated

from fastapi import APIRouter, Depends, Query

from medshield.api.dependencies import get_audit, require_role
from medshield.schemas.audit import AuditListResponse, AuditVerifyResponse
from medshield.schemas.auth import Role
from medshield.services.audit_service import AuditService

router = APIRouter(
    prefix="/api/v1/audit",
    tags=["audit"],
    dependencies=[Depends(require_role(Role.ADMIN))],
)


@router.get("/events")
async def list_events(
    audit: Annotated[AuditService, Depends(get_audit)],
    limit: int = Query(default=20, ge=1, le=100),
    after_id: int | None = Query(default=None, ge=0),
    event_type: str | None = Query(default=None),
) -> AuditListResponse:
    events, next_cursor = await audit.list_events(
        limit=limit, after_id=after_id, event_type=event_type
    )
    return AuditListResponse(events=events, next_cursor=next_cursor)


@router.post("/verify")
async def verify_chain(
    audit: Annotated[AuditService, Depends(get_audit)],
) -> AuditVerifyResponse:
    return await audit.verify()
