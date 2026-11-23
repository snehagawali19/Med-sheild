from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator


class EntityType(StrEnum):
    PERSON = "PERSON"
    EMAIL_ADDRESS = "EMAIL_ADDRESS"
    PHONE_NUMBER = "PHONE_NUMBER"
    PATIENT_ID = "PATIENT_ID"
    MEDICAL_RECORD_NUMBER = "MEDICAL_RECORD_NUMBER"


class Finding(BaseModel):
    """A detected sensitive span. Holds offsets only, never the matched text,
    so a Finding is always safe to log or return."""

    model_config = ConfigDict(frozen=True)

    entity_type: EntityType
    start: int = Field(ge=0)
    end: int = Field(gt=0)
    score: float = Field(ge=0, le=1)

    @model_validator(mode="after")
    def _check_span(self) -> "Finding":
        if self.end <= self.start:
            raise ValueError("end must be greater than start")
        return self
