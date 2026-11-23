from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from medshield.core.errors import NotFoundError, PolicyUnavailableError
from medshield.db.models import PolicyRow
from medshield.schemas.policy import DEFAULT_POLICY, PolicyOut, PolicyUpdate, RedactionPolicy

DEFAULT_POLICY_NAME = "healthcare-default"


@dataclass(frozen=True)
class ActivePolicy:
    id: int
    name: str
    version: int
    rules: RedactionPolicy


def _rules_from_row(row: PolicyRow) -> RedactionPolicy:
    return RedactionPolicy(
        enabled_entities=row.enabled_entities,
        thresholds=row.thresholds,
        actions=row.actions,
        unmapped_output=row.unmapped_output,
    )


def _to_out(row: PolicyRow) -> PolicyOut:
    return PolicyOut(
        id=row.id,
        name=row.name,
        version=row.version,
        is_active=row.is_active,
        updated_at=row.updated_at,
        enabled_entities=row.enabled_entities,
        thresholds=row.thresholds,
        actions=row.actions,
        unmapped_output=row.unmapped_output,
    )


def _rule_columns(rules: RedactionPolicy) -> dict:
    return {
        "enabled_entities": [e.value for e in rules.enabled_entities],
        "thresholds": {k.value: v for k, v in rules.thresholds.items()},
        "actions": {k.value: a.value for k, a in rules.actions.items()},
        "unmapped_output": rules.unmapped_output,
    }


class PolicyService:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]):
        self._sessions = session_factory

    async def seed_default(self) -> None:
        try:
            async with self._sessions() as session:
                async with session.begin():
                    existing = await session.scalar(select(PolicyRow.id).limit(1))
                    if existing is not None:
                        return
                    session.add(
                        PolicyRow(
                            name=DEFAULT_POLICY_NAME,
                            version=1,
                            is_active=True,
                            updated_at=datetime.now(UTC).isoformat(),
                            **_rule_columns(DEFAULT_POLICY),
                        )
                    )
        except SQLAlchemyError as exc:
            raise PolicyUnavailableError("Redaction policies could not be initialised") from exc

    async def get_active(self) -> ActivePolicy:
        try:
            async with self._sessions() as session:
                row = await session.scalar(select(PolicyRow).where(PolicyRow.is_active.is_(True)))
        except SQLAlchemyError as exc:
            raise PolicyUnavailableError("Redaction policy could not be loaded") from exc
        if row is None:
            raise PolicyUnavailableError("No active redaction policy is configured")
        return ActivePolicy(
            id=row.id, name=row.name, version=row.version, rules=_rules_from_row(row)
        )

    async def list_policies(self) -> list[PolicyOut]:
        try:
            async with self._sessions() as session:
                rows = list(await session.scalars(select(PolicyRow).order_by(PolicyRow.id)))
        except SQLAlchemyError as exc:
            raise PolicyUnavailableError("Redaction policies could not be read") from exc
        return [_to_out(r) for r in rows]

    async def get(self, policy_id: int) -> PolicyOut:
        row = await self._get_row(policy_id)
        return _to_out(row)

    async def update(self, policy_id: int, body: PolicyUpdate) -> PolicyOut:
        try:
            async with self._sessions() as session:
                async with session.begin():
                    row = await session.get(PolicyRow, policy_id)
                    if row is None:
                        raise NotFoundError("Redaction policy not found")
                    if body.is_active:
                        await session.execute(
                            update(PolicyRow)
                            .where(PolicyRow.id != policy_id)
                            .values(is_active=False)
                        )
                    row.version += 1
                    row.is_active = body.is_active
                    row.updated_at = datetime.now(UTC).isoformat()
                    for key, value in _rule_columns(body).items():
                        setattr(row, key, value)
                await session.refresh(row)
                return _to_out(row)
        except (NotFoundError, PolicyUnavailableError):
            raise
        except SQLAlchemyError as exc:
            raise PolicyUnavailableError("Redaction policy could not be updated") from exc

    async def _get_row(self, policy_id: int) -> PolicyRow:
        try:
            async with self._sessions() as session:
                row = await session.get(PolicyRow, policy_id)
        except SQLAlchemyError as exc:
            raise PolicyUnavailableError("Redaction policy could not be read") from exc
        if row is None:
            raise NotFoundError("Redaction policy not found")
        return row
