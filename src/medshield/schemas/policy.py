from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, model_validator

from medshield.schemas.detection import EntityType


class Action(StrEnum):
    TOKENIZE = "tokenize"  # reversible placeholder, restored in the response
    REDACT = "redact"  # irreversible: [REDACTED_PERSON]
    MASK = "mask"  # irreversible: keep the last 4 characters


class RedactionPolicy(BaseModel):
    """Which entities to detect, the minimum confidence for each, and what to do
    with them. The live copy is stored in the database; DEFAULT_POLICY is the seed."""

    enabled_entities: list[EntityType]
    thresholds: dict[EntityType, float]
    actions: dict[EntityType, Action] = {}
    # Sensitive values in the LLM's reply that MedShield never issued a placeholder for.
    unmapped_output: Literal["redact", "allow"] = "redact"

    @model_validator(mode="after")
    def _check(self) -> "RedactionPolicy":
        missing = set(self.enabled_entities) - set(self.thresholds)
        if missing:
            raise ValueError(f"missing thresholds for: {sorted(missing)}")
        if any(not 0 <= t <= 1 for t in self.thresholds.values()):
            raise ValueError("thresholds must be between 0 and 1")
        return self

    def action_for(self, entity: EntityType) -> Action:
        return self.actions.get(entity, Action.TOKENIZE)


class PolicyUpdate(RedactionPolicy):
    is_active: bool = True


class PolicyOut(RedactionPolicy):
    id: int
    name: str
    version: int
    is_active: bool
    updated_at: str


DEFAULT_POLICY = RedactionPolicy(
    enabled_entities=list(EntityType),
    thresholds={
        EntityType.PERSON: 0.5,
        EntityType.EMAIL_ADDRESS: 0.5,
        # Presidio's phone recognizer starts at 0.4 and only rises with context words.
        EntityType.PHONE_NUMBER: 0.4,
        EntityType.PATIENT_ID: 0.7,
        EntityType.MEDICAL_RECORD_NUMBER: 0.7,
    },
    actions={
        EntityType.PERSON: Action.TOKENIZE,
        EntityType.EMAIL_ADDRESS: Action.TOKENIZE,
        EntityType.PHONE_NUMBER: Action.REDACT,
        EntityType.PATIENT_ID: Action.TOKENIZE,
        EntityType.MEDICAL_RECORD_NUMBER: Action.TOKENIZE,
    },
)
