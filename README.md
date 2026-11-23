# MedShield

OpenAI-compatible gateway that sits in front of LLM APIs, redacts PII/PHI before the prompt leaves your network, restores approved placeholders for the caller, and writes a metadata-only HMAC-chained audit log.

Clients keep calling `POST /v1/chat/completions`. The configured model never sees values MedShield successfully detects.

This is an engineering control, not a HIPAA or DPDP certification. Detection can miss entities. Tokenize still returns original values to an authorized client. The threat model is **vendor leakage**, not hiding data from the calling application. See [SECURITY.md](SECURITY.md).

## How a request moves

```text
Client application
       |
       |  Authorization: Bearer msh_...
       v
MedShield
  1. Authenticate API key (SHA-256 lookup) and check role
  2. Load the active redaction policy
  3. Detect PERSON, EMAIL, PHONE, MRN (MR-######), patient ID (PT-########)
  4. Tokenize, redact, or mask per policy
       |
       v
Configured LLM (mock or OpenAI-compatible)
  Receives placeholders, not original values
       |
       v
MedShield
  5. Redact unmapped PII the model invented
  6. Restore this request's placeholders
  7. Append an HMAC-chained audit event (counts and status only)
       |
       v
Client receives the completion
```

Example prompt: `Summarize the record for Sarah Johnson, email sarah@example.com, MRN MR-583921.`

Upstream receives placeholders such as `[[MSH_A1B2C3_PERSON_001]]`. The authorized client gets names restored. The audit row stores entity counts, never the name.

## Requirements

- Python 3.12+
- [uv](https://docs.astral.sh/uv/)
- On Windows, spaCy needs the [Microsoft Visual C++ Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist)

## Quick start

```bash
cp .env.example .env
```

Set `AUDIT_HMAC_KEY`:

```bash
uv run python -c "import secrets; print(secrets.token_hex(32))"
```

```bash
uv sync
uv run python -m medshield.scripts.seed_keys --name local-admin --role admin
uv run uvicorn medshield.main:app --reload --host 127.0.0.1 --port 8000
```

Save the printed key. It is shown once.

```bash
curl -s http://127.0.0.1:8000/health/ready
```

```bash
curl -s http://127.0.0.1:8000/v1/chat/completions \
  -H "Authorization: Bearer msh_..." \
  -H "Content-Type: application/json" \
  -d '{
    "model": "gpt-6-luna",
    "messages": [
      {
        "role": "user",
        "content": "Summarize the record for Sarah Johnson, email sarah@example.com, MRN MR-583921."
      }
    ]
  }'
```

Create a service key for application traffic:

```bash
uv run python -m medshield.scripts.seed_keys --name local-service --role service
```

Default `DATABASE_URL` is SQLite. Schema is created with SQLAlchemy `create_all` (no Alembic). After a model change, delete `medshield.db` and restart.

## Configuration

| Variable | Purpose |
|---|---|
| `APP_ENV` | `development`, `test`, or `production` (`production` disables `/docs`) |
| `LOG_LEVEL` | Logging level |
| `MAX_REQUEST_BYTES` | Reject larger bodies with 413 |
| `SPACY_MODEL` | Default `en_core_web_sm` |
| `LLM_PROVIDER` | `mock` (default) or `openai` |
| `LLM_BASE_URL` | OpenAI-compatible base URL; never taken from the request |
| `LLM_MODEL` | Model the gateway actually calls |
| `LLM_API_KEY` | Required when `LLM_PROVIDER=openai` |
| `LLM_TIMEOUT_SECONDS` | Upstream timeout |
| `DATABASE_URL` | SQLite locally; Compose overrides with Postgres |
| `AUDIT_HMAC_KEY` | Required to serve traffic |
| `AUDIT_HMAC_KEY_VERSION` | Stored on each audit row |
| `POSTGRES_PASSWORD` | Compose db service only |

Keep `LLM_PROVIDER=mock` for development and tests. Use a real provider only with synthetic data.

## HTTP API

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/health/live` | none | Process is up |
| `GET` | `/health/ready` | none | Detector, database, audit, policy, upstream (503 if not) |
| `POST` | `/v1/chat/completions` | `service` or `admin` | Redacting chat proxy |
| `GET` | `/api/v1/audit/events` | `admin` | Cursor-paginated metadata |
| `POST` | `/api/v1/audit/verify` | `admin` | Recompute the HMAC chain |
| `GET` | `/api/v1/policies` | `admin` | List policies |
| `GET` | `/api/v1/policies/{id}` | `admin` | Read one policy |
| `PUT` | `/api/v1/policies/{id}` | `admin` | Update rules; increment version |
| `POST` | `/api/v1/detect` | `service` or `admin` | Offsets and types only |
| `POST` | `/api/v1/redact` | `service` or `admin` | What the upstream would receive |

Unsupported chat fields (`stream`, `tools`, `user`, `metadata`, non-text content) return 400.

Default policy `healthcare-default` v1 tokenizes person, email, patient ID, and MRN; redacts phones. Unmapped LLM output is redacted unless `unmapped_output` is `allow`.

## Tests

```bash
uv run pytest
uv run pytest tests/security -q
uv run ruff check .
```

Tests use a temporary SQLite database and an in-process mock LLM. They do not call OpenAI or start Docker.

## Evaluation

```bash
uv run python -m medshield.scripts.evaluate
```

Synthetic notes only. Writes `evals/REPORT.md` and `evals/results/latest.json`. Matching is strict span + entity type. Latency is mock-provider overhead, not OpenAI latency.

## Docker

```bash
# .env must set POSTGRES_PASSWORD and AUDIT_HMAC_KEY
docker compose up --build
docker compose exec api python -m medshield.scripts.seed_keys --name local-admin --role admin
```

The image is non-root, installs from `uv.lock`, and does not copy `.env`. Compose waits for `pg_isready` and does not publish Postgres to the host. Seed keys **inside** the API container.

## Limitations

Documented in more detail in [SECURITY.md](SECURITY.md):

- Missed PII still reaches the upstream model.
- HMAC verify does not notice deletion of the last audit row.
- No Alembic, rate limiting, streaming, HMAC key rotation, or auditor role.
- Evaluation numbers are for the synthetic set on the machine that ran the script.
- Compose files are in the repo; claim a containerized run only if you have actually started it.

Keep real PHI out of `.env`, logs, and eval data. Use synthetic records.
