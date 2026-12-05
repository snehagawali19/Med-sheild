"""Phase 10 checklist. Names, emails and keys here are synthetic."""

import json
import logging
import sqlite3

from medshield.core.logging import JsonFormatter
from tests.conftest import ADMIN_AUTH, AUTH, SENSITIVE, SERVICE_KEY, UPSTREAM_KEY, chat
from tests.test_policies import policy_payload


def test_responses_are_not_cached_and_not_sniffed(gateway):
    response = gateway.get("/health/live")
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Request-ID"]


def test_invalid_and_revoked_keys_cannot_call_the_gateway(gateway, db_path, provider):
    missing = chat(gateway, headers={})
    assert missing.status_code == 401
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE api_keys SET is_active = 0 WHERE role = 'service'")
    conn.commit()
    conn.close()
    revoked = chat(gateway)
    assert revoked.status_code == 401
    assert provider.requests == []


def test_access_log_and_audit_table_omit_prompt_values(gateway, db_path, caplog):
    with caplog.at_level(logging.INFO):
        chat(gateway, headers={**AUTH, "X-Request-ID": "sec-1"})
    for record in caplog.records:
        line = JsonFormatter().format(record)
        for value in SENSITIVE:
            assert value not in line
    conn = sqlite3.connect(db_path)
    dumped = " ".join(str(row) for row in conn.execute("SELECT * FROM audit_events").fetchall())
    conn.close()
    for value in SENSITIVE:
        assert value not in dumped
    assert SERVICE_KEY not in dumped
    assert UPSTREAM_KEY not in dumped


def test_json_formatter_drops_unknown_extra_fields():
    record = logging.LogRecord("medshield", logging.INFO, __file__, 0, "ok", (), None)
    record.method = "POST"
    record.patient = "Sarah Johnson"
    record.prompt = "MR-583921"
    payload = json.loads(JsonFormatter().format(record))
    assert payload["method"] == "POST"
    assert "patient" not in payload
    assert "prompt" not in payload
    assert "Sarah" not in json.dumps(payload)
    assert "MR-583921" not in json.dumps(payload)


def test_client_cannot_point_upstream_at_localhost(gateway, provider):
    response = chat(gateway, base_url="http://127.0.0.1:9", llm_api_key="sk-evil")
    assert response.status_code == 400
    assert provider.requests == []
    assert "sk-evil" not in response.text


def test_invented_output_pii_is_redacted(gateway, provider):
    provider.reply = "Email emily.carter@example.org for details."
    content = chat(gateway).json()["choices"][0]["message"]["content"]
    assert "emily.carter@example.org" not in content
    assert "[REDACTED_" in content or "EMAIL" in content


def test_service_role_cannot_change_policies_or_read_audit(gateway):
    assert gateway.get("/api/v1/audit/events", headers=AUTH).status_code == 403
    assert gateway.put("/api/v1/policies/1", headers=AUTH, json=policy_payload()).status_code == 403
    listed = gateway.get("/api/v1/audit/events", headers=ADMIN_AUTH)
    assert listed.status_code == 200
