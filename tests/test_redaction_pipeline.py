"""Detector + tokenizer together, using the real spaCy model."""

from medshield.schemas.policy import DEFAULT_POLICY
from medshield.services.tokenizer import PlaceholderVault
from tests.conftest import AUTH

TEXT = (
    "Summarize the record for Sarah Johnson, email sarah@example.com, "
    "phone (415) 555-0132, MRN MR-583921, patient PT-20481937."
)
SENSITIVE = ["Sarah Johnson", "sarah@example.com", "555-0132", "MR-583921", "PT-20481937"]


def test_pipeline_sanitizes_every_value(detector):
    vault = PlaceholderVault([TEXT])
    result = vault.tokenize(TEXT, detector.analyze(TEXT, DEFAULT_POLICY), DEFAULT_POLICY)

    for value in SENSITIVE:
        assert value not in result.sanitized_text
    assert "[REDACTED_PHONE]" in result.sanitized_text
    assert set(result.entity_counts) == {
        "PERSON",
        "EMAIL_ADDRESS",
        "PHONE_NUMBER",
        "MEDICAL_RECORD_NUMBER",
        "PATIENT_ID",
    }


def test_pipeline_restores_tokenized_values_but_not_redacted(detector):
    vault = PlaceholderVault([TEXT])
    sanitized = vault.tokenize(TEXT, detector.analyze(TEXT, DEFAULT_POLICY), DEFAULT_POLICY)
    restored = vault.restore(sanitized.sanitized_text)

    assert "Sarah Johnson" in restored and "MR-583921" in restored
    assert "555-0132" not in restored


def test_redact_endpoint_requires_a_key(client):
    response = client.post("/api/v1/redact", json={"text": TEXT})
    assert response.status_code == 401


def test_redact_endpoint_returns_sanitized_text(client):
    response = client.post("/api/v1/redact", json={"text": TEXT}, headers=AUTH)
    assert response.status_code == 200
    for value in SENSITIVE:
        assert value not in response.text
    assert "[[MSH_" in response.json()["sanitized_text"]
