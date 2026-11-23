from pydantic import BaseModel, Field


class AuditEventOut(BaseModel):
    id: int
    request_id: str
    event_type: str
    status_code: int
    duration_ms: float
    model: str | None
    entity_counts: dict[str, int]
    output_redaction_counts: dict[str, int]
    error_code: str | None
    policy_version: int | None
    created_at: str
    hmac_key_version: str
    previous_signature: str
    signature: str


class AuditListResponse(BaseModel):
    events: list[AuditEventOut]
    next_cursor: int | None = None


class AuditVerifyResponse(BaseModel):
    valid: bool
    events_checked: int
    first_bad_id: int | None = None
    reason: str | None = None


class AuditListQuery(BaseModel):
    limit: int = Field(default=20, ge=1, le=100)
    after_id: int | None = Field(default=None, ge=0)
    event_type: str | None = None
