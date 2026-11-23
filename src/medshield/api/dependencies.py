from collections.abc import Callable, Coroutine
from typing import Annotated, Any

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from medshield.core.errors import (
    AuditUnavailableError,
    AuthenticationError,
    DetectorUnavailableError,
    ForbiddenError,
    PolicyUnavailableError,
    UpstreamUnavailableError,
)
from medshield.schemas.auth import Principal, Role
from medshield.services.audit_service import AuditService
from medshield.services.detector import PIIDetector
from medshield.services.key_service import KeyService
from medshield.services.policy_service import PolicyService
from medshield.services.upstream import UpstreamClient

bearer_scheme = HTTPBearer(auto_error=False)

RoleChecker = Callable[..., Coroutine[Any, Any, Principal]]


def get_detector(request: Request) -> PIIDetector:
    detector = getattr(request.app.state, "detector", None)
    if detector is None:
        raise DetectorUnavailableError("PII detection is unavailable")
    return detector


def get_upstream(request: Request) -> UpstreamClient:
    upstream = getattr(request.app.state, "upstream", None)
    if upstream is None:
        raise UpstreamUnavailableError("Upstream LLM provider is not configured")
    return upstream


def get_audit(request: Request) -> AuditService:
    audit = getattr(request.app.state, "audit", None)
    if audit is None:
        raise AuditUnavailableError("Audit logging is not configured")
    return audit


def get_policies(request: Request) -> PolicyService:
    policies = getattr(request.app.state, "policies", None)
    if policies is None:
        raise PolicyUnavailableError("Redaction policy service is not configured")
    return policies


def get_keys(request: Request) -> KeyService:
    keys = getattr(request.app.state, "keys", None)
    if keys is None:
        raise AuthenticationError("Missing or invalid API key")
    return keys


async def require_api_key(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    keys: Annotated[KeyService, Depends(get_keys)],
) -> Principal:
    if not credentials:
        raise AuthenticationError("Missing or invalid API key")
    principal = await keys.authenticate(credentials.credentials)
    if principal is None:
        raise AuthenticationError("Missing or invalid API key")
    return principal


def require_role(*allowed: Role) -> RoleChecker:
    async def _check(principal: Annotated[Principal, Depends(require_api_key)]) -> Principal:
        if principal.role not in allowed:
            raise ForbiddenError("Insufficient permissions")
        return principal

    return _check
