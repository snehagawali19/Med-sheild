import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from medshield.core.config import Settings
from medshield.main import create_app
from medshield.services.detector import PIIDetector
from medshield.services.upstream import UpstreamClient

TEST_HMAC_KEY = "test-hmac-key-not-for-production-use"
SERVICE_KEY = "msh_test_service_key_aaaaaaaaaaaaaaaaaaaaaaaa"
ADMIN_KEY = "msh_test_admin_key_bbbbbbbbbbbbbbbbbbbbbbbbbbbb"
UPSTREAM_KEY = "test-upstream-key"
AUTH = {"Authorization": f"Bearer {SERVICE_KEY}"}
ADMIN_AUTH = {"Authorization": f"Bearer {ADMIN_KEY}"}

PROMPT = (
    "Summarize the record for Sarah Johnson, email sarah@example.com, "
    "phone (415) 555-0132, MRN MR-583921, patient PT-20481937."
)
SENSITIVE = ["Sarah Johnson", "sarah@example.com", "555-0132", "MR-583921", "PT-20481937"]


def sqlite_url(path: Path) -> str:
    return "sqlite+aiosqlite:///" + path.as_posix()


def seed_test_keys(
    db_path: Path, *, include_service: bool = True, include_admin: bool = True
) -> None:
    conn = sqlite3.connect(db_path)
    now = datetime.now(UTC).isoformat()
    rows = []
    if include_service:
        rows.append(("test-service", SERVICE_KEY, "service"))
    if include_admin:
        rows.append(("test-admin", ADMIN_KEY, "admin"))
    for name, plaintext, role in rows:
        conn.execute(
            """
            INSERT INTO api_keys (name, key_prefix, key_hash, role, is_active, created_at)
            VALUES (?, ?, ?, ?, 1, ?)
            """,
            (
                name,
                plaintext[:12],
                hashlib.sha256(plaintext.encode()).hexdigest(),
                role,
                now,
            ),
        )
    conn.commit()
    conn.close()


class FakeProvider:
    """Records every request. Echoes the last user message unless told otherwise."""

    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.reply: str | None = None
        self.status_code = 200
        self.raw_body: bytes | None = None
        self.raise_exc: Exception | None = None

    @property
    def last_payload(self) -> dict:
        return json.loads(self.requests[-1].content)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.raise_exc:
            raise self.raise_exc
        if self.raw_body is not None:
            return httpx.Response(self.status_code, content=self.raw_body)
        body = json.loads(request.content)
        content = self.reply
        if content is None:
            last = next(m["content"] for m in reversed(body["messages"]) if m["role"] == "user")
            if isinstance(last, list):
                last = " ".join(part["text"] for part in last)
            content = "Echo: " + last
        return httpx.Response(
            self.status_code,
            json={
                "id": "chatcmpl-test",
                "object": "chat.completion",
                "model": body["model"],
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": content},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            },
        )


def make_settings(db_path, **overrides) -> Settings:
    values = {
        "app_env": "test",
        "max_request_bytes": 20_000,
        "llm_provider": "openai",
        "llm_base_url": "https://llm.test/v1",
        "llm_api_key": UPSTREAM_KEY,
        "llm_model": "test-model",
        "database_url": sqlite_url(db_path),
        "audit_hmac_key": TEST_HMAC_KEY,
    }
    return Settings(_env_file=None, **(values | overrides))


def chat(client: TestClient, messages: list[dict] | None = None, headers=AUTH, **extra):
    body = {"model": "anything", "messages": messages or [{"role": "user", "content": PROMPT}]}
    return client.post("/v1/chat/completions", json=body | extra, headers=headers)


@pytest.fixture(scope="session")
def detector() -> PIIDetector:
    return PIIDetector("en_core_web_sm")


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "medshield.db"


@pytest.fixture
def settings(db_path: Path) -> Settings:
    return Settings(
        _env_file=None,
        app_env="test",
        max_request_bytes=1_000,
        database_url=sqlite_url(db_path),
        audit_hmac_key=TEST_HMAC_KEY,
    )


@pytest.fixture
def client(settings: Settings, detector: PIIDetector, db_path: Path):
    with TestClient(create_app(settings, detector=detector)) as c:
        seed_test_keys(db_path)
        yield c


@pytest.fixture
def provider() -> FakeProvider:
    return FakeProvider()


@pytest.fixture
def gateway(detector, provider, db_path):
    settings = make_settings(db_path)
    upstream = UpstreamClient(settings, transport=httpx.MockTransport(provider.handle))
    with TestClient(create_app(settings, detector=detector, upstream=upstream)) as c:
        seed_test_keys(db_path)
        yield c
