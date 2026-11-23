"""Policy changes take effect on the next request, with no restart.
All names and IDs are synthetic."""

from medshield.schemas.detection import EntityType
from medshield.schemas.policy import DEFAULT_POLICY
from tests.conftest import ADMIN_AUTH, AUTH, chat


def policy_payload(**overrides) -> dict:
    body = DEFAULT_POLICY.model_dump(mode="json")
    body["is_active"] = True
    body.update(overrides)
    return body


def test_default_policy_is_seeded(gateway):
    response = gateway.get("/api/v1/policies", headers=ADMIN_AUTH)
    assert response.status_code == 200
    policies = response.json()
    assert len(policies) == 1
    assert policies[0]["name"] == "healthcare-default"
    assert policies[0]["version"] == 1
    assert policies[0]["actions"]["PHONE_NUMBER"] == "redact"


def test_service_role_cannot_change_policies(gateway):
    listed = gateway.get("/api/v1/policies", headers=AUTH)
    updated = gateway.put("/api/v1/policies/1", headers=AUTH, json=policy_payload())
    assert listed.status_code == 403
    assert updated.status_code == 403


def test_changing_an_action_affects_the_next_request(gateway, provider):
    first = chat(gateway)
    assert "[REDACTED_PHONE]" in first.json()["choices"][0]["message"]["content"]
    assert "555-0132" not in first.json()["choices"][0]["message"]["content"]

    actions = {**DEFAULT_POLICY.model_dump(mode="json")["actions"], "PHONE_NUMBER": "tokenize"}
    updated = gateway.put(
        "/api/v1/policies/1", headers=ADMIN_AUTH, json=policy_payload(actions=actions)
    )
    assert updated.status_code == 200
    assert updated.json()["version"] == 2

    second = chat(gateway)
    content = second.json()["choices"][0]["message"]["content"]
    assert "[REDACTED_PHONE]" not in content
    assert "555-0132" in content
    sent = provider.last_payload["messages"][0]["content"]
    assert "555-0132" not in sent
    assert "[REDACTED_PHONE]" not in sent
    assert "PHONE_" in sent


def test_disabling_an_entity_lets_it_reach_the_provider(gateway, provider):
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

    chat(gateway)
    sent = provider.requests[-1].content.decode()
    assert "Sarah Johnson" in sent
    assert "MR-583921" not in sent


def test_audit_records_the_policy_version(gateway):
    chat(gateway)
    gateway.put(
        "/api/v1/policies/1",
        headers=ADMIN_AUTH,
        json=policy_payload(),
    )
    chat(gateway)
    events = gateway.get("/api/v1/audit/events", headers=ADMIN_AUTH).json()["events"]
    versions = [e["policy_version"] for e in events]
    assert versions == [1, 2]


def test_invalid_threshold_is_rejected(gateway):
    thresholds = {**DEFAULT_POLICY.model_dump(mode="json")["thresholds"], "PERSON": 1.5}
    response = gateway.put(
        "/api/v1/policies/1", headers=ADMIN_AUTH, json=policy_payload(thresholds=thresholds)
    )
    assert response.status_code == 422
    assert gateway.get("/api/v1/policies/1", headers=ADMIN_AUTH).json()["version"] == 1


def test_unknown_policy_returns_404(gateway):
    response = gateway.get("/api/v1/policies/99", headers=ADMIN_AUTH)
    assert response.status_code == 404


def test_no_active_policy_fails_closed(gateway, provider):
    gateway.put("/api/v1/policies/1", headers=ADMIN_AUTH, json=policy_payload(is_active=False))
    response = chat(gateway)
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "policy_unavailable"
    assert provider.requests == []
