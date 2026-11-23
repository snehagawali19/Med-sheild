"""All names, emails and IDs below are synthetic."""

import pytest
from pydantic import ValidationError

from medshield.core.errors import DetectorUnavailableError
from medshield.schemas.detection import EntityType, Finding
from medshield.schemas.policy import DEFAULT_POLICY, RedactionPolicy
from medshield.services.detector import PIIDetector


def spans(text: str, findings: list[Finding]) -> set[tuple[str, str]]:
    return {(f.entity_type.value, text[f.start : f.end]) for f in findings}


@pytest.mark.parametrize(
    ("text", "entity", "value"),
    [
        ("Please summarise the notes for Sarah Johnson.", "PERSON", "Sarah Johnson"),
        ("Contact her at sarah.j@example.com today.", "EMAIL_ADDRESS", "sarah.j@example.com"),
        ("Call the patient on (415) 555-0132.", "PHONE_NUMBER", "(415) 555-0132"),
        ("Medical record MRN MR-583921 was updated.", "MEDICAL_RECORD_NUMBER", "MR-583921"),
        ("Patient ID PT-20481937 was admitted.", "PATIENT_ID", "PT-20481937"),
    ],
)
def test_detects_each_supported_entity(detector, text, entity, value):
    assert (entity, value) in spans(text, detector.analyze(text, DEFAULT_POLICY))


def test_prefixed_ids_detected_without_context_words(detector):
    text = "Reference MR-583921 and PT-20481937."
    found = spans(text, detector.analyze(text, DEFAULT_POLICY))
    assert ("MEDICAL_RECORD_NUMBER", "MR-583921") in found
    assert ("PATIENT_ID", "PT-20481937") in found


@pytest.mark.parametrize(
    "text",
    [
        "Order 583921 shipped on time.",  # bare number, no prefix
        "Code MR-58392 is too short.",  # 5 digits
        "Code MR-5839210 is too long.",  # 7 digits
        "Serial XMR-583921 is a part number.",  # prefix embedded in a longer token
        "Ticket PT-2048193 is too short.",  # 7 digits
    ],
)
def test_hard_negatives_are_not_ids(detector, text):
    found = {f.entity_type for f in detector.analyze(text, DEFAULT_POLICY)}
    assert EntityType.MEDICAL_RECORD_NUMBER not in found
    assert EntityType.PATIENT_ID not in found


def test_repeated_entities_each_detected(detector):
    text = "MR-583921 was merged into MR-583921 and MR-104422."
    mrns = [
        f
        for f in detector.analyze(text, DEFAULT_POLICY)
        if f.entity_type == EntityType.MEDICAL_RECORD_NUMBER
    ]
    assert [text[f.start : f.end] for f in mrns] == ["MR-583921", "MR-583921", "MR-104422"]


def test_multiple_entity_types_in_one_text(detector):
    text = "Sarah Johnson (sarah.j@example.com), MRN MR-583921, patient PT-20481937."
    found = {f.entity_type for f in detector.analyze(text, DEFAULT_POLICY)}
    assert {
        EntityType.PERSON,
        EntityType.EMAIL_ADDRESS,
        EntityType.MEDICAL_RECORD_NUMBER,
        EntityType.PATIENT_ID,
    } <= found


def test_findings_sorted_and_within_text(detector):
    text = "PT-20481937 belongs to Sarah Johnson, MRN MR-583921."
    findings = detector.analyze(text, DEFAULT_POLICY)
    assert findings == sorted(findings, key=lambda f: (f.start, f.end))
    assert all(0 <= f.start < f.end <= len(text) for f in findings)


def test_no_pii_returns_nothing(detector):
    assert (
        detector.analyze("The weather is mild and the clinic opens at nine.", DEFAULT_POLICY) == []
    )


@pytest.mark.parametrize("text", ["", "   ", "\n\t"])
def test_empty_text_returns_nothing(detector, text):
    assert detector.analyze(text, DEFAULT_POLICY) == []


def test_disabled_entity_is_not_reported(detector):
    policy = RedactionPolicy(
        enabled_entities=[EntityType.EMAIL_ADDRESS],
        thresholds={EntityType.EMAIL_ADDRESS: 0.5},
    )
    text = "Sarah Johnson, sarah.j@example.com, MR-583921"
    found = {f.entity_type for f in detector.analyze(text, policy)}
    assert found == {EntityType.EMAIL_ADDRESS}


def mrn_policy(threshold: float) -> RedactionPolicy:
    return RedactionPolicy(
        enabled_entities=[EntityType.MEDICAL_RECORD_NUMBER],
        thresholds={EntityType.MEDICAL_RECORD_NUMBER: threshold},
    )


def test_threshold_filters_low_confidence(detector):
    # No context words, so the MRN keeps its base pattern score of 0.85.
    text = "Reference MR-583921 here."
    assert detector.analyze(text, mrn_policy(0.8))
    assert detector.analyze(text, mrn_policy(0.9)) == []


def test_context_words_raise_confidence(detector):
    plain = detector.analyze("Reference MR-583921 here.", mrn_policy(0.0))
    with_context = detector.analyze("The patient's MRN is MR-583921.", mrn_policy(0.0))
    assert with_context[0].score > plain[0].score


def test_policy_requires_threshold_for_every_enabled_entity():
    with pytest.raises(ValidationError):
        RedactionPolicy(enabled_entities=[EntityType.PERSON], thresholds={})


def test_policy_rejects_out_of_range_threshold():
    with pytest.raises(ValidationError):
        RedactionPolicy(enabled_entities=[EntityType.PERSON], thresholds={EntityType.PERSON: 1.5})


def test_missing_model_fails_closed_without_downloading():
    with pytest.raises(DetectorUnavailableError):
        PIIDetector("en_model_that_does_not_exist")
