"""API-key hashing and role checks. Keys in this file are synthetic test values."""

import hashlib
import sqlite3

from medshield.services.key_service import generate_key, hash_key
from tests.conftest import ADMIN_AUTH, AUTH, SERVICE_KEY, chat


def test_plaintext_key_is_never_stored(gateway, db_path):
    chat(gateway)
    conn = sqlite3.connect(db_path)
    rows = conn.execute("SELECT key_hash, key_prefix FROM api_keys").fetchall()
    conn.close()
    stored = " ".join(f"{h} {p}" for h, p in rows)
    assert SERVICE_KEY not in stored
    assert hashlib.sha256(SERVICE_KEY.encode()).hexdigest() in stored


def test_generated_keys_are_long_and_unpredictable():
    first, second = generate_key(), generate_key()
    assert first.startswith("msh_") and second.startswith("msh_")
    assert first != second
    assert len(first) >= 32


def test_hash_key_is_sha256_hex():
    assert hash_key("abc") == hashlib.sha256(b"abc").hexdigest()
    assert len(hash_key("abc")) == 64


def test_service_role_can_call_the_gateway(gateway, provider):
    assert chat(gateway).status_code == 200
    assert provider.requests


def test_admin_role_can_call_the_gateway(gateway):
    assert chat(gateway, headers=ADMIN_AUTH).status_code == 200


def test_service_role_cannot_read_audit(gateway):
    chat(gateway)
    response = gateway.get("/api/v1/audit/events", headers=AUTH)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "forbidden"


def test_service_role_cannot_verify_audit(gateway):
    response = gateway.post("/api/v1/audit/verify", headers=AUTH)
    assert response.status_code == 403


def test_admin_role_can_read_and_verify_audit(gateway):
    chat(gateway)
    listed = gateway.get("/api/v1/audit/events", headers=ADMIN_AUTH)
    verified = gateway.post("/api/v1/audit/verify", headers=ADMIN_AUTH)
    assert listed.status_code == 200
    assert listed.json()["events"]
    assert verified.json()["valid"] is True


def test_revoked_key_is_rejected(gateway, db_path, provider):
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE api_keys SET is_active = 0 WHERE role = 'service'")
    conn.commit()
    conn.close()

    response = chat(gateway)
    assert response.status_code == 401
    assert provider.requests == []


def test_401_and_403_are_distinct(gateway):
    missing = chat(gateway, headers={})
    forbidden = gateway.get("/api/v1/audit/events", headers=AUTH)
    assert missing.status_code == 401
    assert forbidden.status_code == 403
    assert missing.json()["error"]["code"] == "unauthorized"
    assert forbidden.json()["error"]["code"] == "forbidden"
