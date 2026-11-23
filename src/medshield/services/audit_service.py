import hashlib
import hmac
import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime

from sqlalchemy import Select, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from medshield.core.errors import AuditUnavailableError
from medshield.core.logging import request_id_var
from medshield.db.models import AuditEventRow
from medshield.schemas.audit import AuditEventOut, AuditVerifyResponse

logger = logging.getLogger("medshield.audit")

GENESIS_SIGNATURE = ""


@dataclass(frozen=True)
class AuditEvent:
    """Metadata only. A fixed set of typed fields means prompt text, responses
    or placeholder mappings have nowhere to go."""

    event_type: str
    status_code: int
    duration_ms: float
    model: str | None = None
    entity_counts: dict[str, int] = field(default_factory=dict)
    output_redaction_counts: dict[str, int] = field(default_factory=dict)
    error_code: str | None = None
    request_id: str | None = None
    policy_version: int | None = None


def canonical_bytes(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sign(key: bytes, previous_signature: str, payload: dict) -> str:
    message = previous_signature.encode() + b"\n" + canonical_bytes(payload)
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def _payload_from_row(row: AuditEventRow) -> dict:
    return {
        "created_at": row.created_at,
        "duration_ms": row.duration_ms,
        "entity_counts": row.entity_counts or {},
        "error_code": row.error_code,
        "event_type": row.event_type,
        "hmac_key_version": row.hmac_key_version,
        "model": row.model,
        "output_redaction_counts": row.output_redaction_counts or {},
        "policy_version": row.policy_version,
        "request_id": row.request_id,
        "status_code": row.status_code,
    }


def _row_to_out(row: AuditEventRow) -> AuditEventOut:
    return AuditEventOut(
        id=row.id,
        request_id=row.request_id,
        event_type=row.event_type,
        status_code=row.status_code,
        duration_ms=row.duration_ms,
        model=row.model,
        entity_counts=row.entity_counts or {},
        output_redaction_counts=row.output_redaction_counts or {},
        error_code=row.error_code,
        policy_version=row.policy_version,
        created_at=row.created_at,
        hmac_key_version=row.hmac_key_version,
        previous_signature=row.previous_signature,
        signature=row.signature,
    )


class AuditService:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        hmac_key: str,
        key_version: str = "v1",
    ):
        if not hmac_key:
            raise ValueError("audit HMAC key must not be empty")
        self._sessions = session_factory
        self._key = hmac_key.encode()
        self._key_version = key_version

    async def append(self, event: AuditEvent) -> AuditEventRow:
        request_id = event.request_id or request_id_var.get()
        created_at = datetime.now(UTC).isoformat()
        payload = {
            "created_at": created_at,
            "duration_ms": event.duration_ms,
            "entity_counts": event.entity_counts,
            "error_code": event.error_code,
            "event_type": event.event_type,
            "hmac_key_version": self._key_version,
            "model": event.model,
            "output_redaction_counts": event.output_redaction_counts,
            "policy_version": event.policy_version,
            "request_id": request_id,
            "status_code": event.status_code,
        }
        logger.info(event.event_type, extra={"audit": asdict(event) | {"request_id": request_id}})

        try:
            async with self._sessions() as session:
                async with session.begin():
                    last = await session.scalar(
                        select(AuditEventRow).order_by(AuditEventRow.id.desc()).limit(1)
                    )
                    previous = last.signature if last is not None else GENESIS_SIGNATURE
                    row = AuditEventRow(
                        request_id=request_id,
                        event_type=event.event_type,
                        status_code=event.status_code,
                        duration_ms=event.duration_ms,
                        model=event.model,
                        entity_counts=event.entity_counts,
                        output_redaction_counts=event.output_redaction_counts,
                        error_code=event.error_code,
                        policy_version=event.policy_version,
                        created_at=created_at,
                        hmac_key_version=self._key_version,
                        previous_signature=previous,
                        signature=sign(self._key, previous, payload),
                    )
                    session.add(row)
                await session.refresh(row)
                return row
        except IntegrityError as exc:
            raise AuditUnavailableError("Audit chain write conflicted") from exc
        except SQLAlchemyError as exc:
            raise AuditUnavailableError("Audit record could not be written") from exc

    async def list_events(
        self, *, limit: int, after_id: int | None = None, event_type: str | None = None
    ) -> tuple[list[AuditEventOut], int | None]:
        stmt: Select[tuple[AuditEventRow]] = select(AuditEventRow).order_by(AuditEventRow.id)
        if after_id is not None:
            stmt = stmt.where(AuditEventRow.id > after_id)
        if event_type:
            stmt = stmt.where(AuditEventRow.event_type == event_type)
        stmt = stmt.limit(limit + 1)
        try:
            async with self._sessions() as session:
                rows = list(await session.scalars(stmt))
        except SQLAlchemyError as exc:
            raise AuditUnavailableError("Audit records could not be read") from exc

        page = rows[:limit]
        next_cursor = page[-1].id if len(rows) > limit else None
        return [_row_to_out(r) for r in page], next_cursor

    async def verify(self) -> AuditVerifyResponse:
        try:
            async with self._sessions() as session:
                rows = list(await session.scalars(select(AuditEventRow).order_by(AuditEventRow.id)))
        except SQLAlchemyError as exc:
            raise AuditUnavailableError("Audit records could not be read") from exc

        expected_previous = GENESIS_SIGNATURE
        for index, row in enumerate(rows):
            if row.previous_signature != expected_previous:
                return AuditVerifyResponse(
                    valid=False,
                    events_checked=index,
                    first_bad_id=row.id,
                    reason="chain_break",
                )
            expected = sign(self._key, row.previous_signature, _payload_from_row(row))
            if not hmac.compare_digest(expected, row.signature):
                return AuditVerifyResponse(
                    valid=False,
                    events_checked=index,
                    first_bad_id=row.id,
                    reason="signature_mismatch",
                )
            expected_previous = row.signature
        return AuditVerifyResponse(valid=True, events_checked=len(rows))
