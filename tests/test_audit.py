"""HMAC-chained audit log. All names and IDs in fixtures are synthetic."""

import sqlite3

import httpx
import pytest
from fastapi.testclient import TestClient

from medshield.core.errors import AuditUnavailableError
from medshield.main import create_app
from medshield.services.audit_service import AuditEvent, canonical_bytes, sign
from medshield.services.upstream import UpstreamClient
from tests.conftest import ADMIN_AUTH, AUTH, SENSITIVE, chat, make_settings, seed_test_keys

FORBIDDEN_COLUMNS = {
    "prompt",
    "response",
    "content",
    "body",
    "mapping",
    "original",
    "secret",
    "api_key",
}


class FailingAudit:
    async def append(self, event: AuditEvent) -> None:
        raise AuditUnavailableError("disk full")


def columns(db_path) -> set[str]:
    conn = sqlite3.connect(db_path)
    try:
        return {row[1] for row in conn.execute("PRAGMA table_info(audit_events)")}
    finally:
        conn.close()


def fetchall(db_path, sql: str, params=()):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def execute(db_path, sql: str, params=()):
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(sql, params)
        conn.commit()
    finally:
        conn.close()


def test_canonical_bytes_are_stable_regardless_of_key_order():
    assert canonical_bytes({"b": 1, "a": 2}) == canonical_bytes({"a": 2, "b": 1})
    assert canonical_bytes({"a": 1}) == b'{"a":1}'


def test_sign_changes_when_payload_or_previous_changes():
    key = b"k" * 32
    payload = {"event_type": "x", "status_code": 200}
    first = sign(key, "", payload)
    assert first != sign(key, "abcd", payload)
    assert first != sign(key, "", {**payload, "status_code": 201})
    assert first == sign(key, "", payload)


def test_schema_has_no_place_for_sensitive_fields(gateway, db_path):
    chat(gateway)
    names = columns(db_path)
    assert "signature" in names and "previous_signature" in names
    assert not (FORBIDDEN_COLUMNS & names)


def test_successful_request_is_persisted_without_values(gateway, db_path):
    response = chat(gateway, headers={**AUTH, "X-Request-ID": "req-audit-1"})
    assert response.status_code == 200

    rows = fetchall(db_path, "SELECT * FROM audit_events")
    assert len(rows) == 1
    row = rows[0]
    assert row["event_type"] == "llm_request_completed"
    assert row["request_id"] == "req-audit-1"
    assert row["previous_signature"] == ""
    assert len(row["signature"]) == 64
    blob = " ".join(str(v) for v in row)
    for value in SENSITIVE:
        assert value not in blob


def test_failed_request_is_persisted(gateway, provider, db_path):
    provider.raise_exc = httpx.ReadTimeout("timed out")
    chat(gateway)
    rows = fetchall(db_path, "SELECT event_type, error_code, status_code FROM audit_events")
    assert rows[0]["event_type"] == "llm_request_failed"
    assert rows[0]["error_code"] == "upstream_timeout"
    assert rows[0]["status_code"] == 504


def test_chain_links_each_record_to_the_previous(gateway, db_path):
    chat(gateway)
    chat(gateway)
    rows = fetchall(
        db_path, "SELECT id, previous_signature, signature FROM audit_events ORDER BY id"
    )
    assert rows[0]["previous_signature"] == ""
    assert rows[1]["previous_signature"] == rows[0]["signature"]
    assert rows[0]["signature"] != rows[1]["signature"]


def test_verify_passes_on_an_untouched_chain(gateway):
    chat(gateway)
    chat(gateway)
    response = gateway.post("/api/v1/audit/verify", headers=ADMIN_AUTH)
    assert response.status_code == 200
    assert response.json() == {
        "valid": True,
        "events_checked": 2,
        "first_bad_id": None,
        "reason": None,
    }


def test_modified_row_fails_verification(gateway, db_path):
    chat(gateway)
    execute(db_path, "UPDATE audit_events SET status_code = 999 WHERE id = 1")
    body = gateway.post("/api/v1/audit/verify", headers=ADMIN_AUTH).json()
    assert body["valid"] is False
    assert body["reason"] == "signature_mismatch"
    assert body["first_bad_id"] == 1


def test_deleting_the_last_row_is_not_detected(gateway, db_path):
    """Known limitation: verify() cannot see a truncated tail."""
    chat(gateway)
    chat(gateway)
    last_id = fetchall(db_path, "SELECT id FROM audit_events ORDER BY id DESC LIMIT 1")[0]["id"]
    execute(db_path, "DELETE FROM audit_events WHERE id = ?", (last_id,))
    body = gateway.post("/api/v1/audit/verify", headers=ADMIN_AUTH).json()
    assert body["valid"] is True
    assert body["events_checked"] == 1


def test_deleted_middle_row_fails_verification(gateway, db_path):
    chat(gateway)
    chat(gateway)
    chat(gateway)
    execute(db_path, "DELETE FROM audit_events WHERE id = 2")
    body = gateway.post("/api/v1/audit/verify", headers=ADMIN_AUTH).json()
    assert body["valid"] is False
    assert body["reason"] == "chain_break"


def test_reordered_signatures_fail_verification(gateway, db_path):
    chat(gateway)
    chat(gateway)
    rows = fetchall(db_path, "SELECT id, signature FROM audit_events ORDER BY id")
    execute(
        db_path,
        "UPDATE audit_events SET signature = ? WHERE id = ?",
        (rows[1]["signature"], rows[0]["id"]),
    )
    execute(
        db_path,
        "UPDATE audit_events SET signature = ? WHERE id = ?",
        (rows[0]["signature"], rows[1]["id"]),
    )
    body = gateway.post("/api/v1/audit/verify", headers=ADMIN_AUTH).json()
    assert body["valid"] is False


def test_forged_row_without_the_key_fails_verification(gateway, db_path):
    chat(gateway)
    previous = fetchall(db_path, "SELECT signature FROM audit_events")[0]["signature"]
    execute(
        db_path,
        """
        INSERT INTO audit_events (
            request_id, event_type, status_code, duration_ms, model,
            entity_counts, output_redaction_counts, error_code, created_at,
            hmac_key_version, previous_signature, signature
        ) VALUES ('forged', 'llm_request_completed', 200, 1.0, 'x',
                  '{}', '{}', NULL, '2026-01-01T00:00:00+00:00',
                  'v1', ?, '0' * 64)
        """,
        (previous,),
    )
    body = gateway.post("/api/v1/audit/verify", headers=ADMIN_AUTH).json()
    assert body["valid"] is False
    assert body["reason"] == "signature_mismatch"


def test_two_rows_cannot_share_the_same_predecessor(gateway, db_path):
    chat(gateway)
    with pytest.raises(sqlite3.IntegrityError):
        execute(
            db_path,
            """
            INSERT INTO audit_events (
                request_id, event_type, status_code, duration_ms,
                entity_counts, output_redaction_counts, created_at,
                hmac_key_version, previous_signature, signature
            ) VALUES ('fork', 'llm_request_completed', 200, 1.0,
                      '{}', '{}', '2026-01-01T00:00:00+00:00',
                      'v1', '', 'deadbeef')
            """,
        )


def test_list_events_paginates_and_filters(gateway):
    chat(gateway)
    chat(gateway)
    first = gateway.get("/api/v1/audit/events", headers=ADMIN_AUTH, params={"limit": 1})
    assert first.status_code == 200
    body = first.json()
    assert len(body["events"]) == 1
    assert body["next_cursor"] == 1

    second = gateway.get(
        "/api/v1/audit/events",
        headers=ADMIN_AUTH,
        params={"limit": 10, "after_id": body["next_cursor"]},
    )
    assert [e["id"] for e in second.json()["events"]] == [2]
    assert second.json()["next_cursor"] is None

    failed = gateway.get(
        "/api/v1/audit/events",
        headers=ADMIN_AUTH,
        params={"event_type": "llm_request_failed"},
    )
    assert failed.json()["events"] == []


def test_audit_endpoints_require_a_key(gateway):
    assert gateway.get("/api/v1/audit/events").status_code == 401
    assert gateway.post("/api/v1/audit/verify").status_code == 401


def test_list_does_not_include_sensitive_values(gateway):
    chat(gateway)
    text = gateway.get("/api/v1/audit/events", headers=ADMIN_AUTH).text
    for value in SENSITIVE:
        assert value not in text


def test_missing_hmac_key_is_not_ready(detector, db_path, provider):
    settings = make_settings(db_path, audit_hmac_key=None)
    upstream = UpstreamClient(settings, transport=httpx.MockTransport(provider.handle))
    with TestClient(create_app(settings, detector=detector, upstream=upstream)) as client:
        seed_test_keys(db_path)
        ready = client.get("/health/ready")
        response = chat(client)
    assert ready.status_code == 503
    assert ready.json()["checks"]["audit_configured"] is False
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "audit_unavailable"


def test_failed_audit_write_does_not_return_the_llm_response(detector, provider, db_path):
    settings = make_settings(db_path)
    upstream = UpstreamClient(settings, transport=httpx.MockTransport(provider.handle))
    with TestClient(
        create_app(settings, detector=detector, upstream=upstream, audit=FailingAudit())
    ) as client:
        seed_test_keys(db_path)
        response = chat(client)
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "audit_unavailable"
    assert provider.requests  # the LLM was called, but the client never got the reply
    assert "Sarah" not in response.text
