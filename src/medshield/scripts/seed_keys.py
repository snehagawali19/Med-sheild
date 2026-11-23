"""Create or revoke API keys. The plaintext key is printed once and never stored.

uv run python -m medshield.scripts.seed_keys --name local-admin --role admin
uv run python -m medshield.scripts.seed_keys --revoke-id 1
"""

from __future__ import annotations

import argparse
import asyncio

from medshield.core.config import get_settings
from medshield.db.session import create_engine_from_url, create_tables, session_factory_for
from medshield.schemas.auth import Role
from medshield.services.key_service import KeyService


async def _create(name: str, role: Role) -> None:
    settings = get_settings()
    engine = create_engine_from_url(settings.database_url)
    try:
        await create_tables(engine)
        keys = KeyService(session_factory_for(engine))
        plaintext, row = await keys.create(name=name, role=role)
        print("Save this key now; it cannot be recovered from the database.")
        print(f"id={row.id} name={row.name} role={row.role} prefix={row.key_prefix}")
        print(plaintext)
    finally:
        await engine.dispose()


async def _revoke(key_id: int) -> None:
    settings = get_settings()
    engine = create_engine_from_url(settings.database_url)
    try:
        keys = KeyService(session_factory_for(engine))
        revoked = await keys.revoke(key_id)
        print("revoked" if revoked else "not found or already revoked")
    finally:
        await engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description="Create or revoke MedShield API keys")
    parser.add_argument("--name", default="local")
    parser.add_argument("--role", choices=[r.value for r in Role], default=Role.ADMIN.value)
    parser.add_argument("--revoke-id", type=int)
    args = parser.parse_args()
    if args.revoke_id is not None:
        asyncio.run(_revoke(args.revoke_id))
    else:
        asyncio.run(_create(args.name, Role(args.role)))


if __name__ == "__main__":
    main()
