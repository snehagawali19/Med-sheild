from typing import Annotated

from fastapi import APIRouter, Depends

from medshield.api.dependencies import get_policies, require_role
from medshield.schemas.auth import Role
from medshield.schemas.policy import PolicyOut, PolicyUpdate
from medshield.services.policy_service import PolicyService

router = APIRouter(
    prefix="/api/v1/policies",
    tags=["policies"],
    dependencies=[Depends(require_role(Role.ADMIN))],
)


@router.get("")
async def list_policies(
    policies: Annotated[PolicyService, Depends(get_policies)],
) -> list[PolicyOut]:
    return await policies.list_policies()


@router.get("/{policy_id}")
async def get_policy(
    policy_id: int, policies: Annotated[PolicyService, Depends(get_policies)]
) -> PolicyOut:
    return await policies.get(policy_id)


@router.put("/{policy_id}")
async def update_policy(
    policy_id: int,
    body: PolicyUpdate,
    policies: Annotated[PolicyService, Depends(get_policies)],
) -> PolicyOut:
    return await policies.update(policy_id, body)
