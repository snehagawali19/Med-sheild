"""Inspect Docker files. These tests do not start Docker or WSL."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_dockerfile_does_not_copy_secrets():
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY .env" not in text
    assert "uv.lock" in text
    assert "uv sync --frozen" in text


def test_dockerfile_runs_as_non_root():
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "USER medshield" in text
    assert "useradd" in text
    last_user = [line for line in text.splitlines() if line.startswith("USER ")][-1]
    assert last_user == "USER medshield"


def test_compose_waits_for_healthy_postgres():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    db = compose["services"]["db"]
    api = compose["services"]["api"]

    assert db["image"].startswith("postgres:")
    assert "healthcheck" in db
    assert db["healthcheck"]["test"][1].startswith("pg_isready")
    assert api["depends_on"]["db"]["condition"] == "service_healthy"
    assert "medshield_pg" in db["volumes"][0]
    assert "ports" not in db


def test_compose_does_not_bake_secrets_and_uses_asyncpg():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    env = compose["services"]["api"]["environment"]
    assert "postgresql+asyncpg://" in env["DATABASE_URL"]
    assert "${POSTGRES_PASSWORD}" in env["DATABASE_URL"]
    assert env["AUDIT_HMAC_KEY"].startswith("${AUDIT_HMAC_KEY")
    dumped = yaml.safe_dump(compose)
    assert "replace-with-a-locally-generated-secret" not in dumped
    assert "sk-" not in dumped


def test_dockerignore_keeps_env_and_venv_out_of_the_build():
    text = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    for name in (".env", ".venv", "tests", "*.db"):
        assert name in text
