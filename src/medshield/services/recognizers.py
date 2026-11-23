from presidio_analyzer import Pattern, PatternRecognizer

from medshield.schemas.detection import EntityType

# Formats are deliberately strict: an exact prefix plus an exact digit count,
# bounded by \b so longer numbers ("MR-1234567") and embedded ones ("XMR-123456") don't match.
MRN_REGEX = r"\bMR-\d{6}\b"
PATIENT_ID_REGEX = r"\bPT-\d{8}\b"


def build_custom_recognizers() -> list[PatternRecognizer]:
    mrn = PatternRecognizer(
        supported_entity=EntityType.MEDICAL_RECORD_NUMBER.value,
        name="MedShieldMrnRecognizer",
        patterns=[Pattern(name="mrn_prefixed", regex=MRN_REGEX, score=0.85)],
        context=["mrn", "medical record", "record number", "chart"],
    )
    patient_id = PatternRecognizer(
        supported_entity=EntityType.PATIENT_ID.value,
        name="MedShieldPatientIdRecognizer",
        patterns=[Pattern(name="patient_id_prefixed", regex=PATIENT_ID_REGEX, score=0.85)],
        context=["patient", "patient id", "pid"],
    )
    return [mrn, patient_id]
