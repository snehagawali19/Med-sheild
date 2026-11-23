from fastapi.testclient import TestClient

from medshield.main import create_app
from tests.conftest import make_settings


def test_live_returns_ok(client):
    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_ready_after_startup(client):
    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json()["status"] == "ready"
    assert response.json()["checks"] == {
        "startup_complete": True,
        "detector_loaded": True,
        "upstream_configured": True,
        "database_reachable": True,
        "audit_configured": True,
        "policies_loaded": True,
    }


def test_not_ready_before_startup(settings):
    # Without the context manager the lifespan never runs, like a pod that is still booting.
    client = TestClient(create_app(settings))
    response = client.get("/health/ready")
    assert response.status_code == 503


def test_request_id_is_generated(client):
    response = client.get("/health/live")
    assert len(response.headers["X-Request-ID"]) == 32


def test_request_id_is_propagated(client):
    response = client.get("/health/live", headers={"X-Request-ID": "trace-123"})
    assert response.headers["X-Request-ID"] == "trace-123"


def test_docs_available(client):
    assert client.get("/docs").status_code == 200


def test_docs_disabled_in_production(detector, db_path):
    settings = make_settings(db_path, app_env="production")
    with TestClient(create_app(settings, detector=detector)) as c:
        assert c.get("/docs").status_code == 404
        assert c.get("/openapi.json").status_code == 404
        assert c.get("/health/live").status_code == 200
