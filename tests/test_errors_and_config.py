import json
import logging

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from medshield.core.config import Settings
from medshield.main import create_app


def test_oversized_request_rejected(client):
    response = client.post("/health/live", content=b"x" * 2_000)
    assert response.status_code == 413
    body = response.json()["error"]
    assert body["code"] == "payload_too_large"
    assert body["request_id"] == response.headers["X-Request-ID"]


def test_unhandled_error_is_sanitized(settings):
    app = create_app(settings)

    @app.get("/boom")
    async def boom():
        raise RuntimeError("secret patient name Jordan Example")

    with TestClient(app, raise_server_exceptions=False) as c:
        response = c.get("/boom")

    assert response.status_code == 500
    assert response.json()["error"]["code"] == "internal_error"
    assert "Jordan" not in response.text


def test_access_log_never_contains_body(client, caplog):
    with caplog.at_level(logging.INFO, logger="medshield.access"):
        client.post("/health/live", content=b"Jordan Example MR-583921")

    formatter = logging.getLogger().handlers[0]
    formatted = [formatter.format(r) for r in caplog.records if r.name == "medshield.access"]
    assert formatted, "expected an access log line"
    for line in formatted:
        assert "Jordan" not in line
        assert json.loads(line)["path"] == "/health/live"


def test_invalid_config_rejected():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, max_request_bytes=0)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, app_env="staging")
