"""Phase 10 release checks. Names and keys in this file are synthetic."""

from tests.conftest import AUTH, SERVICE_KEY, UPSTREAM_KEY, chat
from tests.test_policies import policy_payload


def test_client_cannot_choose_the_upstream_url(gateway, provider):
    response = chat(gateway, base_url="http://127.0.0.1:9")
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "unsupported_content"
    assert provider.requests == []


def test_client_api_key_is_not_echoed_on_errors(gateway):
    response = chat(gateway, stream=True)
    text = response.text
    assert SERVICE_KEY not in text
    assert UPSTREAM_KEY not in text
    assert response.status_code == 400


def test_missing_key_cannot_read_policies_or_audit(gateway):
    assert gateway.get("/api/v1/policies").status_code == 401
    assert gateway.get("/api/v1/audit/events").status_code == 401
    assert gateway.post("/api/v1/audit/verify").status_code == 401


def test_service_key_cannot_change_policy(gateway):
    response = gateway.put("/api/v1/policies/1", headers=AUTH, json=policy_payload())
    assert response.status_code == 403
