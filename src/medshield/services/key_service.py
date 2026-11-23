import hashlib
import secrets
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from medshield.db.models import ApiKeyRow
from medshield.schemas.auth import Principal, Role

PREFIX_LEN = 12


def hash_key(plaintext: str) -> str:
    """SHA-256 is enough here: keys are 256 bits of random data, not user passwords.
    A slow hash such as bcrypt is for low-entropy secrets that can be guessed."""
    return hashlib.sha256(plaintext.encode()).hexdigest()


def generate_key() -> str:
    return "msh_" + secrets.token_urlsafe(32)


class KeyService:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]):
        self._sessions = session_factory

    async def create(self, *, name: str, role: Role) -> tuple[str, ApiKeyRow]:
        plaintext = generate_key()
        row = ApiKeyRow(
            name=name,
            key_prefix=plaintext[:PREFIX_LEN],
            key_hash=hash_key(plaintext),
            role=role.value,
            is_active=True,
            created_at=datetime.now(UTC).isoformat(),
            revoked_at=None,
        )
        async with self._sessions() as session:
            async with session.begin():
                session.add(row)
            await session.refresh(row)
        return plaintext, row

    async def authenticate(self, plaintext: str) -> Principal | None:
        digest = hash_key(plaintext)
        async with self._sessions() as session:
            row = await session.scalar(select(ApiKeyRow).where(ApiKeyRow.key_hash == digest))
        if row is None or not row.is_active:
            return None
        return Principal(
            key_id=row.id, name=row.name, role=Role(row.role), key_prefix=row.key_prefix
        )

    async def revoke(self, key_id: int) -> bool:
        async with self._sessions() as session:
            async with session.begin():
                row = await session.get(ApiKeyRow, key_id)
                if row is None or not row.is_active:
                    return False
                row.is_active = False
                row.revoked_at = datetime.now(UTC).isoformat()
        return True
