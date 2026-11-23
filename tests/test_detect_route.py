from fastapi.testclient import TestClient

from medshield.main import create_app
from medshield.schemas.detection import EntityType
from medshield.schemas.policy import DEFAULT_POLICY
from tests.conftest import ADMIN_AUTH, AUTH, make_settings, seed_test_keys
from tests.test_policies import policy_payload


def test_detect_requires_a_key(client):
    response = client.post("/api/v1/detect", json={"text": "Sarah Johnson"})
    assert response.status_code == 401


def test_detect_returns_types_and_offsets_only(client):
    text = "Sarah Johnson, MRN MR-583921"
    response = client.post("/api/v1/detect", json={"text": text}, headers=AUTH)

    assert response.status_code == 200
    body = response.json()
    assert body["entity_counts"]["MEDICAL_RECORD_NUMBER"] == 1
    assert "MR-583921" not in response.text
    assert "Sarah" not in response.text


def test_detect_rejects_missing_text(client):
    response = client.post("/api/v1/detect", json={}, headers=AUTH)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


def test_unavailable_detector_fails_closed(db_path):
    settings = make_settings(db_path, spacy_model="en_model_that_does_not_exist")
    with TestClient(create_app(settings)) as c:
        seed_test_keys(db_path)
        ready = c.get("/health/ready")
        detect = c.post("/api/v1/detect", json={"text": "Sarah Johnson"}, headers=AUTH)

    assert ready.status_code == 503
    assert ready.json()["checks"]["detector_loaded"] is False
    assert detect.status_code == 503
    assert detect.json()["error"]["code"] == "detector_unavailable"


def test_detect_follows_the_active_policy(gateway):
    enabled = [e.value for e in EntityType if e is not EntityType.PERSON]
    thresholds = {
        k.value: v for k, v in DEFAULT_POLICY.thresholds.items() if k is not EntityType.PERSON
    }
    actions = {
        k.value: a.value for k, a in DEFAULT_POLICY.actions.items() if k is not EntityType.PERSON
    }
    gateway.put(
        "/api/v1/policies/1",
        headers=ADMIN_AUTH,
        json=policy_payload(enabled_entities=enabled, thresholds=thresholds, actions=actions),
    )
    response = gateway.post(
        "/api/v1/detect",
        json={"text": "Sarah Johnson, MRN MR-583921"},
        headers=AUTH,
    )
    assert response.status_code == 200
    assert "PERSON" not in response.json()["entity_counts"]
    assert response.json()["entity_counts"]["MEDICAL_RECORD_NUMBER"] == 1
