"""Gateway tests. A recording fake provider captures exactly what MedShield sends
upstream, so tests assert on the outbound request, not just the HTTP status.
All names, emails and IDs are synthetic."""

import json
import logging

import httpx
import pytest
from fastapi.testclient import TestClient

from medshield.main import create_app
from medshield.services.upstream import UpstreamClient
from tests.conftest import (
    AUTH,
    SENSITIVE,
    SERVICE_KEY,
    UPSTREAM_KEY,
    chat,
    make_settings,
    seed_test_keys,
)

# --- What the upstream receives ---------------------------------------------------


def test_upstream_never_receives_sensitive_values(gateway, provider):
    response = chat(gateway)

    assert response.status_code == 200
    sent = provider.requests[0].content.decode()
    for value in SENSITIVE:
        assert value not in sent
    assert "[[MSH_" in sent and "[REDACTED_PHONE]" in sent


def test_every_message_is_sanitized_not_just_the_last(gateway, provider):
    messages = [
        {"role": "system", "content": "You assist Dr. Omar Diaz (omar.diaz@example.org)."},
        {"role": "user", "content": "Patient PT-20481937 has a question."},
        {"role": "assistant", "content": "What does MR-583921 need?"},
        {"role": "user", "content": "A follow-up."},
    ]
    chat(gateway, messages)

    sent = provider.requests[0].content.decode()
    for value in ["omar.diaz@example.org", "PT-20481937", "MR-583921"]:
        assert value not in sent
    assert [m["role"] for m in provider.last_payload["messages"]] == [
        "system",
        "user",
        "assistant",
        "user",
    ]


def test_repeated_name_uses_same_placeholder_across_messages(gateway, provider):
    messages = [
        {"role": "user", "content": "Patient MR-583921 was admitted."},
        {"role": "user", "content": "Discharge MR-583921 tomorrow."},
    ]
    chat(gateway, messages)

    first, second = (m["content"] for m in provider.last_payload["messages"])
    token = first.split()[1]
    assert token.startswith("[[MSH_") and token in second


def test_text_content_parts_are_sanitized(gateway, provider):
    messages = [{"role": "user", "content": [{"type": "text", "text": "MRN MR-583921"}]}]
    response = chat(gateway, messages)

    assert response.status_code == 200
    part = provider.last_payload["messages"][0]["content"][0]
    assert part["type"] == "text" and "MR-583921" not in part["text"]


def test_server_credentials_and_url_are_used(gateway, provider):
    chat(gateway)

    request = provider.requests[0]
    assert str(request.url) == "https://llm.test/v1/chat/completions"
    assert request.headers["Authorization"] == f"Bearer {UPSTREAM_KEY}"
    assert SERVICE_KEY not in str(request.headers)


def test_server_model_overrides_client_model(gateway, provider):
    chat(gateway)
    assert provider.last_payload["model"] == "test-model"


def test_allowed_parameters_are_forwarded(gateway, provider):
    chat(gateway, temperature=0.2, max_tokens=50)
    assert provider.last_payload["temperature"] == 0.2
    assert provider.last_payload["max_tokens"] == 50


# --- What the client receives -----------------------------------------------------


def test_client_receives_restored_values(gateway):
    response = chat(gateway)

    content = response.json()["choices"][0]["message"]["content"]
    assert "Sarah Johnson" in content and "MR-583921" in content and "PT-20481937" in content
    assert "[REDACTED_PHONE]" in content
    assert "[[MSH_" not in content


def test_response_keeps_provider_shape(gateway):
    body = chat(gateway).json()
    assert body["id"] == "chatcmpl-test"
    assert body["usage"]["total_tokens"] == 2
    assert body["choices"][0]["finish_reason"] == "stop"


def test_new_pii_invented_by_llm_is_redacted(gateway, provider):
    provider.reply = "Please email emily.carter@example.org about it."
    response = chat(gateway)

    content = response.json()["choices"][0]["message"]["content"]
    assert "emily.carter@example.org" not in content
    assert "[REDACTED_EMAIL]" in content


def test_unknown_placeholder_from_llm_is_left_alone(gateway, provider):
    provider.reply = "See [[MSH_ABCDEF_PERSON_099]]."
    response = chat(gateway)
    assert response.json()["choices"][0]["message"]["content"] == "See [[MSH_ABCDEF_PERSON_099]]."


def test_each_request_gets_a_fresh_namespace(gateway, provider):
    chat(gateway)
    chat(gateway)
    first, second = (json.loads(r.content)["messages"][0]["content"] for r in provider.requests)
    namespace = lambda text: text.split("[[MSH_")[1][:6]  # noqa: E731
    assert namespace(first) != namespace(second)


# --- Rejections: nothing reaches the provider --------------------------------------


@pytest.mark.parametrize(
    ("headers", "label"),
    [
        ({}, "missing"),
        ({"Authorization": "Bearer wrong-key"}, "wrong"),
        ({"Authorization": "Basic x"}, "scheme"),
    ],
)
def test_bad_credentials_rejected(gateway, provider, headers, label):
    response = chat(gateway, headers=headers)
    assert response.status_code == 401, label
    assert response.headers["WWW-Authenticate"] == "Bearer"
    assert provider.requests == []


def test_unknown_key_is_rejected_when_database_has_no_keys(detector, provider, db_path):
    settings = make_settings(db_path)
    upstream = UpstreamClient(settings, transport=httpx.MockTransport(provider.handle))
    with TestClient(create_app(settings, detector=detector, upstream=upstream)) as client:
        assert chat(client).status_code == 401
    assert provider.requests == []


@pytest.mark.parametrize(
    ("extra", "messages"),
    [
        ({"stream": True}, None),
        ({"tools": [{"type": "function"}]}, None),
        ({"user": "sarah@example.com"}, None),
        ({}, [{"role": "user", "content": "hi", "name": "Sarah"}]),
        ({}, [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "x"}}]}]),
    ],
    ids=["stream", "tools", "user-field", "message-name", "image"],
)
def test_unscannable_requests_rejected(gateway, provider, extra, messages):
    response = chat(gateway, messages, **extra)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "unsupported_content"
    assert provider.requests == []


@pytest.mark.parametrize(
    "body",
    [
        {"model": "m", "messages": []},
        {"model": "m"},
        {"model": "m", "messages": [{"role": "tool", "content": "x"}]},
    ],
    ids=["empty-messages", "no-messages", "tool-role"],
)
def test_malformed_requests_rejected(gateway, provider, body):
    response = gateway.post("/v1/chat/completions", json=body, headers=AUTH)
    assert response.status_code == 422
    assert provider.requests == []


def test_detector_down_fails_closed(provider, db_path):
    settings = make_settings(db_path, spacy_model="en_model_that_does_not_exist")
    upstream = UpstreamClient(settings, transport=httpx.MockTransport(provider.handle))
    with TestClient(create_app(settings, upstream=upstream)) as client:
        seed_test_keys(db_path)
        response = chat(client)
    assert response.status_code == 503
    assert provider.requests == []


# --- Provider failures --------------------------------------------------------------


def test_provider_timeout_returns_504(gateway, provider):
    provider.raise_exc = httpx.ReadTimeout("timed out")
    response = chat(gateway)
    assert response.status_code == 504
    assert response.json()["error"]["code"] == "upstream_timeout"


def test_provider_unreachable_returns_502(gateway, provider):
    provider.raise_exc = httpx.ConnectError("refused")
    assert chat(gateway).status_code == 502


def test_provider_error_body_is_not_leaked(gateway, provider):
    provider.status_code = 500
    provider.raw_body = b'{"error": "internal detail: prompt was [[MSH_...]] secret-xyz"}'
    response = chat(gateway)

    assert response.status_code == 502
    assert "secret-xyz" not in response.text
    assert "HTTP 500" in response.json()["error"]["message"]


@pytest.mark.parametrize(
    "raw",
    [b"not json", b"[]", b'{"choices": []}', b'{"choices": [{"message": {"content": 5}}]}'],
    ids=["invalid-json", "not-object", "no-choices", "bad-content"],
)
def test_malformed_provider_response_returns_502(gateway, provider, raw):
    provider.raw_body = raw
    response = chat(gateway)
    assert response.status_code == 502
    assert response.json()["error"]["code"] == "upstream_error"


# --- Audit stub -------------------------------------------------------------------------


def _audit_lines(caplog) -> list[str]:
    formatter = logging.getLogger().handlers[0]
    return [formatter.format(r) for r in caplog.records if r.name == "medshield.audit"]


def test_audit_event_has_counts_but_no_values(gateway, caplog):
    with caplog.at_level(logging.INFO, logger="medshield.audit"):
        chat(gateway)

    lines = _audit_lines(caplog)
    assert len(lines) == 1
    event = json.loads(lines[0])["audit"]
    assert event["event_type"] == "llm_request_completed"
    assert event["entity_counts"]["MEDICAL_RECORD_NUMBER"] == 1
    for value in SENSITIVE:
        assert value not in lines[0]


def test_failed_request_is_audited(gateway, provider, caplog):
    provider.raise_exc = httpx.ReadTimeout("timed out")
    with caplog.at_level(logging.INFO, logger="medshield.audit"):
        chat(gateway)

    event = json.loads(_audit_lines(caplog)[0])["audit"]
    assert event["event_type"] == "llm_request_failed"
    assert event["error_code"] == "upstream_timeout"


# --- Built-in mock provider and configuration ---------------------------------------------


def test_builtin_mock_provider_round_trip(detector, db_path):
    settings = make_settings(db_path, llm_provider="mock", llm_api_key=None)
    with TestClient(create_app(settings, detector=detector)) as client:
        seed_test_keys(db_path)
        response = chat(client)

    assert response.status_code == 200
    content = response.json()["choices"][0]["message"]["content"]
    assert "Sarah Johnson" in content and "MR-583921" in content


def test_openai_without_api_key_is_not_ready(detector, db_path):
    settings = make_settings(db_path, llm_api_key=None)
    with TestClient(create_app(settings, detector=detector)) as client:
        seed_test_keys(db_path)
        ready = client.get("/health/ready")
        response = chat(client)

    assert ready.status_code == 503
    assert ready.json()["checks"]["upstream_configured"] is False
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "upstream_unavailable"
