from dataclasses import dataclass
from enum import StrEnum


class Role(StrEnum):
    SERVICE = "service"
    ADMIN = "admin"


@dataclass(frozen=True)
class Principal:
    """Authenticated caller. Never includes the plaintext API key."""

    key_id: int
    name: str
    role: Role
    key_prefix: str
