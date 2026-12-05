from pathlib import Path

from fastapi.testclient import TestClient

from medshield.api.routes.ui import WEB_DIR
from medshield.main import create_app
from tests.conftest import make_settings

ROOT = Path(__file__).resolve().parents[1]


def test_vercel_default_entrypoint_assigns_app():
    text = (ROOT / "src" / "main.py").read_text(encoding="utf-8")
    assert "app = create_app()" in text


def test_console_assets_are_packaged():
    assert (WEB_DIR / "index.html").is_file()
    assert (WEB_DIR / "styles.css").is_file()
    assert (WEB_DIR / "app.js").is_file()


def test_console_is_served_without_a_key(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "MedShield" in response.text
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Frame-Options"] == "DENY"


def test_console_static_files(client):
    css = client.get("/ui/styles.css")
    js = client.get("/ui/app.js")
    assert css.status_code == 200
    assert "text/css" in css.headers["content-type"]
    assert js.status_code == 200
    assert "javascript" in js.headers["content-type"] or "ecmascript" in js.headers["content-type"]


def test_console_still_served_when_docs_are_off(detector, db_path):
    settings = make_settings(db_path, app_env="production")
    with TestClient(create_app(settings, detector=detector)) as client:
        assert client.get("/docs").status_code == 404
        page = client.get("/")
        assert page.status_code == 200
        assert "MedShield" in page.text
