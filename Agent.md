# MedShield — Complete From-Scratch Build Guide Using Cursor

> **Purpose:** A single end-to-end handbook for building the MedShield project from a blank folder in Cursor through a working, tested, containerized PII/PHI redaction gateway with audit logging, access control, and evaluation evidence.
>
> **State of this document:** This is a roadmap and set of implementation prompts—not proof that the application has already been built or tested. Follow the phases in order and keep real PHI out of development and evaluation data.
>
> **Upstream default:** Use a mock provider for all automated tests. For an optional real-provider demonstration, the current default recommendation is the OpenAI API with `gpt-6-luna`, configured through environment variables. Confirm account model access and current pricing before running a live test.

## 1. Where the project appears in your uploaded project list

MedShield corresponds to **Project #17: PII Redaction and Compliance Gateway**, under **Platform and Reliability**, on page 3 of the uploaded document *20 Forward Deployed Engineer Projects*.

The source list describes it as:

> “Sits in front of LLM calls, redacts sensitive data, and logs for audit.”

The list's stack is **Presidio, FastAPI proxy**. Your résumé expands the project with Python, spaCy, PostgreSQL, Docker, HMAC-signed audit logs, configurable redaction policies, role-based access controls, response placeholder restoration, and detection/latency evaluation.

**Project title:** MedShield: PII/PHI Redaction and Compliance Gateway for LLM Applications

**Build objective:** Implement the capabilities already listed on your résumé rather than stopping at a basic Presidio demonstration.

## 2. What MedShield should do

MedShield is a privacy layer between a client application and an LLM provider. The client submits a request; the gateway detects sensitive entities, replaces them with placeholders, sends the sanitized request upstream, processes the response, restores approved placeholders for the authorized client, and writes a metadata-only audit event.

### High-level architecture

```text
Client application
       |
       v
MedShield FastAPI gateway
  1. Authenticate request
  2. Load active policy
  3. Detect PII/PHI
  4. Tokenize / redact / mask
       |
       v
Configured LLM provider
  Receives sanitized input
       |
       v
Response processing
  1. Handle unexpected sensitive output
  2. Restore permitted placeholders
  3. Return the response
       |
       +------------------------------+
       |                              |
       v                              v
PostgreSQL                      HMAC integrity
Policies, API-key metadata,     Signed / chained audit
metadata-only audit events      records
```

The basic approach is supported by Microsoft Presidio's Analyzer and Anonymizer, which detect entities and anonymize them using configurable operators. Custom recognizers can extend detection beyond built-in entity types.

### Example request and response

Original request sent by a client:

```json
{
  "model": "demo-model",
  "messages": [
    {
      "role": "user",
      "content": "Summarize the record for Sarah Johnson, email sarah@example.com, MRN MR-583921."
    }
  ]
}
```

Example sanitized request forwarded to the LLM:

```json
{
  "model": "demo-model",
  "messages": [
    {
      "role": "user",
      "content": "Summarize the record for [[MSH_PERSON_001]], email [[MSH_EMAIL_001]], MRN [[MSH_MRN_001]]."
    }
  ]
}
```

Example provider response:

```json
{
  "choices": [
    {
      "message": {
        "role": "assistant",
        "content": "The record for [[MSH_PERSON_001]] is available under MRN [[MSH_MRN_001]]."
      }
    }
  ]
}
```

Example response returned to the authorized client:

```json
{
  "choices": [
    {
      "message": {
        "role": "assistant",
        "content": "The record for Sarah Johnson is available under MRN MR-583921."
      }
    }
  ]
}
```

These are illustrative synthetic values. The implementation must make placeholders unique per request, handle repeated entities consistently, and never persist the mapping in ordinary audit logs.

**Security limitation:** This example restores original values to an authorized client; it does not mean that sensitive data never reaches that client. MedShield protects the upstream model from prompt data it successfully detects and sanitizes. It cannot automatically guarantee complete detection or regulatory compliance.

## 3. Recommended technology stack

| Component | Technology | Purpose |
|---|---|---|
| Language | Python 3.12 | Main application |
| API | FastAPI + Uvicorn | Reverse-proxy gateway |
| Detection | Microsoft Presidio + spaCy | PII/PHI detection and NER |
| Custom detection | Presidio `PatternRecognizer` | Patient IDs and medical record IDs |
| HTTP proxy | HTTPX | Forward requests to an LLM |
| Validation/configuration | Pydantic + pydantic-settings | Validate payloads and load configuration |
| Database | PostgreSQL | Audit events, API keys and policy configurations |
| ORM/migrations | SQLAlchemy + Alembic | Database access and schema migrations |
| Authentication | API keys with role-based authorization | Control access |
| Integrity | Python `hmac` + SHA-256 | Verify audit records |
| Containers | Docker + Docker Compose | Reproducible local deployment |
| Testing | pytest + HTTPX test tools | Unit and integration tests |

Python 3.12 is a sensible starting point for this project. Check the current Presidio installation documentation before setup in case compatibility information changes.


### Default upstream decision: OpenAI API + GPT-6 Luna

For the first live demonstration, use the **OpenAI API** with model ID **`gpt-6-luna`** and the OpenAI-compatible Chat Completions endpoint. OpenAI's current model documentation describes GPT-6 Luna as an efficient model for focused, high-volume tasks and lists `v1/chat/completions` as a supported endpoint. Model access, price, API limits, and product availability can change, so verify the live catalog before using it.

Why this is a practical default for MedShield:

1. **The gateway, not the LLM, is the main engineering deliverable.** Presidio and your custom recognizers perform detection; the LLM generates a response from the sanitized text. A cost-efficient model is a reasonable starting point.
2. **The real-provider path is straightforward to demonstrate.** You can inspect the outbound request and prove that the upstream receives placeholders rather than the synthetic original values.
3. **It avoids local-model infrastructure during the first build.** You do not need to configure GPU serving or model hosting before implementing privacy, proxying, audit, and policy behavior.
4. **The architecture stays portable.** Keep provider choice, base URL, model name, credentials, and timeouts in configuration. The detection and audit services must not depend on a specific provider.

Use this initial configuration for a manual live smoke test:

```dotenv
LLM_PROVIDER=openai
LLM_BASE_URL=https://api.openai.com/v1
LLM_MODEL=gpt-6-luna
LLM_API_KEY=
LLM_TIMEOUT_SECONDS=30
```

Leave `LLM_API_KEY` blank in templates and fill it only in your untracked local `.env` file if you decide to run a live test. Do not commit credentials. If this model is unavailable to your API account, set `LLM_MODEL` to a model explicitly available in your account and documented for the endpoint you implement. Do not hardcode the model name throughout the codebase.

**Cost reminder:** ChatGPT subscriptions and API usage have separate billing systems. Check the current API pricing and configure usage/spending limits before a live smoke test. A working ChatGPT subscription does not itself prove that the API is enabled or prepaid.

**Privacy reminder:** Use synthetic data only with the live provider. Do not send real patient records or other sensitive production data to the demonstration. API data controls and retention terms vary by product and account configuration; review the current official data-controls documentation before any real deployment. Redaction can miss sensitive entities and must not be treated as a compliance guarantee.

For all unit and integration tests, use the mock provider and disable real network access. The real provider should only be reached by an explicitly triggered manual smoke test.

### Useful official references

- Microsoft Presidio installation: https://microsoft.github.io/presidio/installation/
- Presidio Analyzer: https://microsoft.github.io/presidio/analyzer/
- Presidio text anonymization: https://microsoft.github.io/presidio/text_anonymization/
- Cursor Agent mode: https://prod.cursor.com/help/ai-features/agent
- Cursor project rules: https://prod.cursor.com/docs/rules
- Python HMAC documentation: https://docs.python.org/3/library/hmac.html
- Docker Compose startup order and health checks: https://docs.docker.com/compose/how-tos/startup-order/
- OWASP GenAI Top 10: https://genai.owasp.org/
- OpenAI API model catalog: https://developers.openai.com/api/docs/models
- GPT-6 Luna API model details: https://developers.openai.com/api/docs/models/gpt-6-luna
- OpenAI API pricing: https://openai.com/api/pricing/
- OpenAI API and ChatGPT billing distinction: https://help.openai.com/en/articles/9039756-managing-billing-for-chatgpt-and-the-api-platform
- OpenAI API data controls: https://platform.openai.com/docs/guides/your-data

## 4. Prepare the development environment

### 4.1 Create the project in Cursor

Install Cursor if needed, create a folder named `medshield`, and open the full folder in Cursor.

In the integrated terminal, initialize the Python project:

```bash
uv init --python 3.12
```

Install core dependencies:

```bash
uv add fastapi "uvicorn[standard]" httpx pydantic-settings
uv add sqlalchemy asyncpg alembic
uv add presidio-analyzer presidio-anonymizer spacy
```

Install development dependencies:

```bash
uv add --dev pytest pytest-asyncio respx ruff
```

Install an English spaCy model:

```bash
uv run python -m spacy download en_core_web_sm
```

Start with the small English model for easier local development. Later, compare it with another model against your synthetic test dataset; do not assume a larger model is always better for every entity type.

If you do not have `uv`, you can use Python's built-in `venv` and install corresponding packages through `pip`.

### 4.1.1 Create `.env.example`, `.env`, and local secrets

Keep `.env.example` committed with empty or unmistakably fake values. Copy it to `.env` for local development, and make sure `.env` is ignored by Git. The application should default to a mock upstream during initial development.

Suggested `.env.example` starter:

```dotenv
APP_ENV=development
APP_HOST=0.0.0.0
APP_PORT=8000

DATABASE_URL=postgresql+asyncpg://medshield:medshield_dev_only@localhost:5432/medshield

# Start in mock mode. Enable OpenAI only for a manual live smoke test.
LLM_PROVIDER=mock
LLM_BASE_URL=https://api.openai.com/v1
LLM_MODEL=gpt-6-luna
LLM_API_KEY=
LLM_TIMEOUT_SECONDS=30

# Replace locally; never commit the real secret.
AUDIT_HMAC_KEY=replace-with-a-locally-generated-secret
AUDIT_HMAC_KEY_VERSION=v1

MAX_REQUEST_BYTES=1000000
PRESIDIO_LANGUAGE=en
```

The values in this example are local-development defaults. Use stronger secrets and an appropriate secret manager for deployed environments. The `DATABASE_URL` username and password above are development-only credentials.

Generate a development HMAC key with Python and copy the output into your ignored `.env` file:

```bash
uv run python -c "import secrets; print(secrets.token_hex(32))"
```

Do not use the same secret for audit signing and any other purpose. Never print secrets into application logs or commit them to Git. Add `.env`, `.venv/`, `__pycache__/`, `.pytest_cache/`, `.ruff_cache/`, local evaluation outputs if sensitive, and any private key files to `.gitignore`.

Before continuing, verify that `.env` is not tracked:

```bash
git status --short
```

If the repository is initialized with Git, confirm that `.env` does not appear as a file to commit. If a secret was committed, removing it from a later commit is not enough—rotate it.

### 4.2 Use Cursor Agent mode in small phases

Use Cursor's Plan mode for architecture or large feature proposals. Review the plan, then use Agent mode to implement one phase at a time. Run tests after each phase and inspect the changes before continuing.

Do **not** ask Cursor to generate the complete production system in one giant prompt. Build a tested baseline, then add security and proxy capabilities incrementally.

## 5. Create the project structure

Ask Cursor to create and maintain a structure similar to this:

```text
medshield/
├── AGENTS.md
├── pyproject.toml
├── uv.lock
├── .env.example
├── .gitignore
├── Dockerfile
├── docker-compose.yml
├── alembic.ini
│
├── alembic/
│   └── versions/
│
├── src/
│   └── medshield/
│       ├── __init__.py
│       ├── main.py
│       ├── api/
│       │   ├── dependencies.py
│       │   └── routes/
│       │       ├── health.py
│       │       ├── proxy.py
│       │       ├── policies.py
│       │       ├── audit.py
│       │       └── api_keys.py
│       ├── core/
│       │   ├── config.py
│       │   └── security.py
│       ├── db/
│       │   ├── session.py
│       │   └── models.py
│       ├── schemas/
│       │   ├── proxy.py
│       │   ├── policy.py
│       │   └── audit.py
│       └── services/
│           ├── detector.py
│           ├── tokenizer.py
│           ├── proxy_service.py
│           ├── policy_service.py
│           └── audit_service.py
├── tests/
│   ├── unit/
│   ├── integration/
│   └── security/
├── evals/
│   ├── data/
│   └── results/
├── scripts/
│   └── evaluate.py
└── docs/
    └── architecture.md
```

The structure can evolve as the implementation develops. Keep API routes separate from detection, tokenization, authentication, database, proxy and audit logic.

## 6. Persistent Cursor instructions: `AGENTS.md`

Create `AGENTS.md` at the repository root and use these instructions:

```markdown
# MedShield Project Instructions

Build MedShield, a Python FastAPI privacy gateway for LLM applications.

## Technology
- Python 3.12
- FastAPI and Pydantic
- Microsoft Presidio Analyzer and Anonymizer
- spaCy with an explicitly installed NLP model
- HTTPX for outbound LLM requests
- PostgreSQL, SQLAlchemy and Alembic
- pytest for testing
- Docker Compose for local deployment

## Architecture
- Keep API routes, detection, tokenization, proxying, policy management, authentication and audit logging in separate modules.
- Initialize expensive NLP components once through application lifespan management.
- Use typed schemas and explicit error handling.
- Keep network and database operations appropriately asynchronous.
- Never accept an arbitrary upstream URL from an unauthenticated request.

## Privacy and security
- Never log raw prompts, raw model responses, API secrets or reversible placeholder mappings.
- Use synthetic sensitive data for tests and demonstrations.
- Use configurable detection thresholds and policy-controlled actions.
- Do not silently bypass redaction when detection or policy loading fails.
- Enforce roles on every protected endpoint.
- Store only API-key hashes in the database.
- Keep the audit HMAC key separate from audit records.
- Verify audit integrity using constant-time signature comparison.
- Treat detected PII/PHI as potentially incomplete; do not promise perfect detection or legal compliance.

## Quality requirements
- Add unit tests for every new detection and security feature.
- Add integration tests for the gateway.
- Add tests for unauthorized access, provider failure, malformed input and audit integrity.
- Do not mark a feature complete until its tests pass.
- Keep dependency versions reproducible with a lockfile.
- Update README and API documentation when behavior changes.
```

Cursor supports `AGENTS.md` and project rules for preserving coding instructions across tasks.

# 7. Complete implementation roadmap

Implement the phases in order. Every phase includes a goal, requirements, a Cursor prompt and a success criterion.

## Phase 1 — Build and run the FastAPI skeleton

**Objective:** Get a working API running before adding security or LLM integration logic.

Create the application entry point, settings, routers and health checks.

| Endpoint | Expected behavior |
|---|---|
| `GET /health/live` | Confirms that the application process is running |
| `GET /health/ready` | Checks whether required dependencies are ready |
| `GET /docs` | Displays interactive API documentation |

Read configuration from environment variables rather than hardcoding credentials. Create `.env.example` for the database URL, provider URL, provider API key, audit HMAC key and security settings. Ensure `.env` is ignored by Git.

### Cursor prompt — Phase 1

```text
Implement Phase 1 of MedShield only.

Create a minimal FastAPI application using the existing project structure and AGENTS.md instructions.

Requirements:
1. Add typed application configuration using pydantic-settings.
2. Add main.py and health routes for /health/live and /health/ready.
3. Configure structured application logging with request IDs, while ensuring that request or response bodies and secrets are never logged.
4. Add a centralized exception-handling pattern.
5. Add tests for both health endpoints and basic configuration validation.
6. Add .env.example and .gitignore if missing.
7. Do not implement the LLM proxy, authentication, or database features yet.

Run the tests and report the files created, commands executed, and any remaining failures. Do not claim success if the tests fail.
```

Run the application:

```bash
uv run uvicorn medshield.main:app --reload --app-dir src
```

**Success criterion:** `/health/live` returns HTTP 200, and `/docs` loads in the browser.

## Phase 2 — Implement the PII/PHI detection engine

**Objective:** Detect sensitive spans and assign entity types and confidence scores without involving the LLM provider.

Build `services/detector.py` around Microsoft Presidio.

### Detection requirements

| Entity | Detection approach |
|---|---|
| Person names | Presidio NER using spaCy |
| Email addresses | Presidio built-in recognizer |
| Phone numbers | Presidio built-in recognizer |
| Patient identifiers | Custom Presidio recognizers |
| Medical record numbers (MRNs) | Custom pattern recognizers with contextual words |
| Dates of birth and other relevant date fields | Built-in detection plus context rules where appropriate |

Presidio supports built-in recognizers and custom regular-expression-based recognizers. Context-assisted recognition can help distinguish identifiers from ordinary text.

Example internal interface:

```python
results = detector.analyze(
    text="Contact Sarah at sarah@example.com",
    policy=active_policy,
)
```

Each result should contain the character start and end offsets, entity type and confidence score. Sensitive values should not be sent to ordinary application logs.

### Cursor prompt — Phase 2

```text
Implement Phase 2: MedShield's PII/PHI detection engine.

Use Microsoft Presidio Analyzer and spaCy. Initialize the NLP engine once during application startup rather than once per request.

Implement:
1. Built-in detection for PERSON, EMAIL_ADDRESS and PHONE_NUMBER.
2. Custom PatternRecognizer implementations for PATIENT_ID and MEDICAL_RECORD_NUMBER using contextual terms and conservative patterns.
3. A typed detection result model containing character offsets, entity type and score.
4. Per-entity configurable confidence thresholds.
5. A detector service that receives text and a policy configuration and returns accepted findings.
6. Unit tests for positive cases, negative cases, repeated entities, malformed identifiers and confidence thresholds.
7. Clear handling of missing NLP models or detector initialization failure.

Use synthetic examples exclusively. Do not save or log raw sensitive values.

Keep detection separate from replacement. Run all tests and document the supported model and custom-recognizer limitations.
```

**Success criterion:** Tests demonstrate detection for each supported entity, and ordinary text such as non-sensitive numbers does not automatically become an MRN.

Do not proceed until the detection engine works independently.

## Phase 3 — Build placeholder generation and restoration

**Objective:** Replace sensitive entities while maintaining an in-memory mapping that can reverse substitutions for the matching request.

Create `services/tokenizer.py`.

Example interface:

```python
tokenized = tokenizer.tokenize(
    text=original_text,
    findings=findings,
    policy=active_policy,
)
```

The result should contain sanitized text, an ephemeral placeholder-to-original mapping, entity counts by type, and metadata needed for audit logging.

### Important implementation details

1. **Generate unique placeholders.** Example format: `[[MSH_7F32_PERSON_001]]`, `[[MSH_7F32_EMAIL_001]]`, `[[MSH_7F32_MRN_001]]`. Generate the actual namespace securely and prevent collisions with input text.
2. **Keep repeated entities consistent.** If the same entity appears multiple times in one request, normally reuse its placeholder in that request. Never share the mapping across unrelated requests.
3. **Handle overlapping detections.** Different recognizers may identify overlapping spans. Define deterministic overlap resolution based on validated spans, confidence and policy priority, using offsets into the original text.
4. **Restore exact placeholders only.** Restore only exact generated tokens from the current request's mapping; do not broadly substitute every occurrence of an original value.
5. **Do not store the map.** Keep it in request-scoped memory and discard it when the request finishes. Never place it in audit tables, logs or exception details.
6. **Support configurable anonymization actions.** Include `tokenize`, `redact` and `mask`. Irreversible redaction must stay irreversible.

Presidio's anonymizer supports operators such as replacement, masking and redaction. A MedShield request-specific mapping can control the approved restoration behavior.

### Cursor prompt — Phase 3

```text
Implement Phase 3: reversible request-scoped tokenization.

Create services/tokenizer.py with a typed tokenization result containing sanitized_text, an in-memory placeholder mapping and entity counts.

Requirements:
1. Replace accepted detection spans with unique request-scoped placeholders.
2. Preserve consistent placeholders for repeated occurrences of the same entity within one request.
3. Handle overlaps deterministically and ensure offsets refer to the original input.
4. Implement exact placeholder restoration.
5. Support tokenize, redact and mask actions controlled by policy.
6. Never persist placeholder mappings or put original values in logs.
7. Prevent cross-request mapping reuse and placeholder collisions.
8. Add tests for repeated names, adjacent spans, overlaps, Unicode, empty inputs, invalid offsets, mapping isolation and unknown placeholders.

Do not modify the gateway or provider integration yet. Run all tests and explain how the tokenizer prevents cross-request restoration.
```

**Success criterion:** Text containing sensitive values can be sanitized and then restored correctly using only that request's mapping.

## Phase 4 — Build the OpenAI-compatible reverse proxy

**Objective:** Intercept LLM requests, sanitize them, forward them to a provider and handle responses.

Implement:

```text
POST /v1/chat/completions
```

The endpoint should accept an OpenAI-compatible chat-completion payload.

### Request-processing pipeline

1. Authenticate the client.
2. Validate the request and enforce payload-size limits.
3. Load the active redaction policy.
4. Sanitize every supported text field in the messages, not just the last user message.
5. Forward the sanitized payload to a configured upstream provider.
6. Receive the provider response.
7. Apply response safety policy, including handling unexpected PII that was not represented by a known placeholder.
8. Restore permitted placeholders from the current request's mapping.
9. Write a metadata-only audit event.
10. Return the response while preserving the expected API structure.

Use HTTPX for outbound requests. The provider credentials must come from MedShield's server-side configuration, not the client. The upstream base URL must be trusted and configured on the server; never accept arbitrary upstream URLs from unauthenticated requests.

### First-version scope

- Support non-streaming text chat completions first.
- Reject `stream: true` explicitly until correct streaming redaction and placeholder restoration are implemented.
- Reject or safely handle unsupported multimodal content rather than silently passing unscanned images, audio or other data to the provider.
- Use a fixed upstream base URL from server configuration.
- Enforce connection/read timeouts and maximum request sizes.
- Return sanitized errors without dumping upstream payloads or secrets.
- Never silently fall back to the original prompt if the detector, policy loader or sanitizer fails.

Example configuration:

```dotenv
LLM_BASE_URL=https://your-provider.example/v1
LLM_API_KEY=your_provider_secret
```

The hostname is illustrative. Replace it with the documented API base URL for the provider you use. Test with a mock provider before connecting a real LLM account.

### Cursor prompt — Phase 4

```text
Implement Phase 4: the non-streaming OpenAI-compatible LLM reverse proxy.

Create the POST /v1/chat/completions endpoint and a separate proxy service.

Requirements:
1. Validate incoming JSON using typed Pydantic models.
2. Authenticate using MedShield's client credentials; do not forward client credentials upstream.
3. Sanitize all supported text content in all messages using the detector and tokenizer.
4. Preserve unrelated model parameters and the expected provider response structure.
5. Use an HTTPX async client with configured timeouts and a trusted server-side upstream base URL.
6. Reject streaming requests explicitly with a clear error until streaming support is implemented.
7. Reject unsupported content types or multimodal fields rather than bypassing detection.
8. Detect or safely handle previously unmapped sensitive output before restoring known placeholders.
9. Ensure all placeholder restoration is request-scoped.
10. Never log raw prompts, responses, credentials or placeholder mappings.
11. Write metadata-only audit events for success and failure.
12. Add integration tests using a mocked upstream provider, including provider timeout, provider error, malformed request, unsupported content and placeholder restoration.

Do not require a real LLM API key for the test suite. Run all tests and report the remaining limitations.
```

**Success criterion:** The client receives a valid provider-shaped response, while the upstream test server demonstrably sees sanitized content. Test the outbound request itself, not merely the gateway's HTTP status.

## Phase 5 — Add PostgreSQL and tamper-evident audit logging

**Objective:** Implement the audit system described on the résumé.

Use PostgreSQL with SQLAlchemy and Alembic migrations.

### Recommended tables

| Table | Purpose |
|---|---|
| `api_keys` | Hashed client API keys, role and active status |
| `redaction_policies` | Configurable entity rules and thresholds |
| `audit_events` | Metadata for gateway operations |
| `audit_chain_state` | Current chain head and related integrity state |

You can add `users` or `service_accounts` tables later if you need more detailed identity management.

### Safe audit event example

```json
{
  "event_type": "llm_request_completed",
  "request_id": "req-demo-001",
  "actor_role": "service",
  "model": "demo-model",
  "entity_counts": {
    "PERSON": 1,
    "EMAIL_ADDRESS": 1,
    "MEDICAL_RECORD_NUMBER": 1
  },
  "policy_version": 1,
  "status_code": 200,
  "duration_ms": 142
}
```

This is illustrative. Do not save actual prompts, original patient identifiers, provider API keys or placeholder restoration maps.

### HMAC signing and chaining

Calculate an HMAC signature over a deterministic serialization of the audit record. For stronger tamper evidence, chain each record to the prior record's signature.

Conceptually:

```text
canonical_event = deterministic_json(event_metadata)

signature = HMAC_SHA256(
    audit_secret,
    previous_signature + canonical_event
)
```

The exact byte encoding and concatenation rules must be unambiguous and identical during signing and verification.

The audit service should:

- Sign records with a server-side secret kept separately from the database.
- Store the signature and previous-signature value.
- Append records consistently using transactions and appropriate concurrency control.
- Validate signatures using `hmac.compare_digest`.
- Provide a verification operation to detect modified, missing or reordered chain entries.
- Support a documented key-version and rotation strategy.

HMAC detects tampering only while the signing key remains protected. A database administrator who can also access the signing key could forge records. A stronger production design would keep secrets in a dedicated secret manager and export audit checkpoints to independently controlled storage.

### Audit endpoints

```text
GET  /api/v1/audit/events
POST /api/v1/audit/verify
```

Add pagination, filtering and role checks. Verification should report pass/fail and safe diagnostics without exposing secrets.

### Cursor prompt — Phase 5

```text
Implement Phase 5: PostgreSQL persistence and tamper-evident audit logging.

Use SQLAlchemy, Alembic and PostgreSQL.

Create migrations and models for API keys, redaction policies, audit events and audit chain state.

Requirements:
1. Create a metadata-only audit event schema. Prompts, responses, original entity values, mappings and secrets must never be stored.
2. Sign canonicalized event data using HMAC-SHA256.
3. Chain signatures to the previous event to detect deletion, modification and reordering.
4. Use a transaction and appropriate database locking when updating the chain head, so concurrent writers cannot fork the chain.
5. Include an audit key version and document key rotation limitations.
6. Verify signatures with hmac.compare_digest.
7. Add paginated audit retrieval and a chain-verification endpoint.
8. Implement Alembic upgrade and rollback guidance.
9. Test record insertion, verification, modified metadata, missing records, reordered records, concurrent writes and unavailable database errors.
10. Keep the audit secret outside the database and use synthetic test data.

Run migrations against a local test database and run the complete test suite.
```

**Success criterion:** A valid chain verifies; modifying or deleting a committed audit event causes integrity verification to fail.

## Phase 6 — Implement authentication and role-based access control

**Objective:** Ensure callers can only perform operations authorized for their role.

Implement an API-key authentication service. Store hashes rather than plaintext keys. Generate high-entropy random keys, show each key only when created, and support revocation.

### Example authorization matrix

| Operation | Service | Auditor | Admin |
|---|:---:|:---:|:---:|
| Submit an LLM request | Yes | No | Optional |
| Read audit events | No | Yes | Yes |
| Verify audit integrity | No | Yes | Yes |
| Read redaction policies | Optional | Optional | Yes |
| Change redaction policies | No | No | Yes |
| Manage API keys | No | No | Yes |

Make permissions configurable if needed, but enforce them on the server rather than merely hiding UI elements.

### Security tests

Test that:

- Missing or invalid API keys receive HTTP 401.
- Authenticated callers with insufficient privileges receive HTTP 403.
- Revoked keys stop working.
- One tenant or service cannot read another tenant's audit events if multi-tenancy is implemented.
- Admin-only configuration endpoints reject service and auditor keys.

### Cursor prompt — Phase 6

```text
Implement Phase 6: API-key authentication and RBAC.

Create the API-key service and reusable FastAPI dependencies.

Requirements:
1. Generate cryptographically random high-entropy API keys.
2. Persist only key hashes and safe metadata, never plaintext keys.
3. Support key creation, revocation, active status and role assignment.
4. Create explicit service, auditor and admin permission policies.
5. Protect LLM invocation, audit retrieval, verification, policy administration and key management endpoints.
6. Return HTTP 401 for missing/invalid credentials and HTTP 403 for insufficient permissions.
7. Use a separate bootstrap mechanism for the initial administrator; do not hardcode credentials.
8. Test role restrictions and revocation.
9. Avoid returning raw database errors, secrets or internal policy data to callers.

Update API documentation and run the full test suite.
```

**Success criterion:** Demonstrate two roles performing different operations and show that unauthorized actions are rejected.

## Phase 7 — Build configurable redaction policies

**Objective:** Make MedShield adjustable for different customer environments without changing Python source code for every policy.

A policy should specify:

- Enabled entity types.
- Per-entity confidence thresholds.
- Action for each type: tokenize, redact or mask.
- Handling of unexpected sensitive output.
- Maximum allowed input size.
- Policy identifier and version.

Example policy:

```json
{
  "name": "healthcare-default",
  "version": 1,
  "enabled_entities": [
    "PERSON",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "PATIENT_ID",
    "MEDICAL_RECORD_NUMBER"
  ],
  "thresholds": {
    "PERSON": 0.5,
    "EMAIL_ADDRESS": 0.5,
    "PHONE_NUMBER": 0.5,
    "PATIENT_ID": 0.7,
    "MEDICAL_RECORD_NUMBER": 0.7
  },
  "actions": {
    "PERSON": "tokenize",
    "EMAIL_ADDRESS": "tokenize",
    "PHONE_NUMBER": "redact",
    "PATIENT_ID": "tokenize",
    "MEDICAL_RECORD_NUMBER": "tokenize"
  },
  "unmapped_sensitive_output": "redact"
}
```

These thresholds are illustrative starting values, not validated recommendations. Tune them against your evaluation dataset.

### Policy endpoints

```text
GET    /api/v1/policies
POST   /api/v1/policies
GET    /api/v1/policies/{policy_id}
PUT    /api/v1/policies/{policy_id}
```

Validate policy data and preserve version history. Every audit event must record which policy version was used for the request.

### Cursor prompt — Phase 7

```text
Implement Phase 7: configurable redaction policy management.

Store policies in PostgreSQL and expose CRUD routes protected by RBAC.

Requirements:
1. Support enabled entity types, per-type thresholds, tokenization/redaction/masking actions, request size limits and response handling.
2. Validate entity names, thresholds and action values.
3. Version policy changes and record who changed a policy.
4. Prevent unauthorized modification.
5. Ensure every proxied request uses a well-defined policy version.
6. Define safe behavior when policy configuration is unavailable or invalid. Never silently bypass redaction.
7. Add tests proving changes in policy affect actual redaction behavior.
8. Document defaults and the distinction between supported entity types and guaranteed detection.

Run migrations and all tests.
```

**Success criterion:** Change a policy through the API and verify the next request follows the new rules without code changes or application restarts.

## Phase 8 — Dockerize the complete system

**Objective:** Enable another developer or interviewer to run MedShield through a documented local setup.

Create a `Dockerfile` and `docker-compose.yml` containing:

- The MedShield API.
- A PostgreSQL service.
- A health check for PostgreSQL.
- Persistent database storage.
- Environment-based application settings.
- A migration workflow.

Docker Compose can wait for dependencies marked `service_healthy`, instead of merely waiting for a container process to start.

Start locally:

```bash
docker compose up --build
```

Open:

```text
http://localhost:8000/docs
```

### Deployment checks

- The API starts only after its database is ready.
- The database survives a container restart.
- Migrations are applied deterministically.
- Secrets are not copied into the image.
- `.env` is not committed to Git.
- The application runs without root privileges where practical.
- Database ports and admin endpoints are not unnecessarily exposed.
- Container logs do not contain request or response bodies.

### Cursor prompt — Phase 8

```text
Implement Phase 8: Docker deployment for MedShield.

Create a production-conscious Dockerfile and Docker Compose configuration for the FastAPI app and PostgreSQL.

Requirements:
1. Pin application dependencies through the existing lockfile.
2. Add PostgreSQL persistent storage and a readiness health check.
3. Ensure application startup accounts for database readiness.
4. Define a repeatable Alembic migration workflow.
5. Provide environment variables through deployment configuration.
6. Never bake credentials or .env files into the Docker image.
7. Run the application as a non-root user when practical.
8. Add safe health checks and clean shutdown behavior.
9. Document docker compose up --build and the complete local setup.
10. Run database migrations, integration tests and a Docker smoke test.

Do not describe the deployment as HIPAA-certified or production-compliant.
```

**Success criterion:** A clean checkout can start the application and database, apply migrations, and pass smoke tests.

## Phase 9 — Evaluate detection accuracy and latency

**Objective:** Create reproducible evidence for the résumé claims about precision, recall and latency overhead.

Build a synthetic annotated dataset under `evals/data/` containing:

- Person names.
- Phone numbers.
- Email addresses.
- Patient IDs.
- Medical record numbers.
- Repeated entities.
- No-PII examples.
- Hard negatives such as ordinary numeric sequences that resemble identifiers.
- Examples containing overlapping potential detections.

Never use real patient records in the test dataset.

### Detection metrics

Compare Presidio detections with annotated ground truth. Initially, define a true positive as a detection whose type and span match the annotation according to a documented matching rule.

\[
\text{Precision}=\frac{TP}{TP+FP}
\]

\[
\text{Recall}=\frac{TP}{TP+FN}
\]

\[
F1=2\cdot\frac{\text{Precision}\cdot\text{Recall}}{\text{Precision}+\text{Recall}}
\]

Calculate these metrics for each entity type and overall. Start with a consistent strict-span matching rule and document it in the report.

High precision alone is insufficient: missed PII/PHI can expose sensitive values to an upstream provider. Low precision also matters because over-redaction can degrade model usefulness.

### Latency methodology

Use a deterministic local mock provider with a fixed response. Compare:

1. A direct request to the mock provider.
2. The same request through MedShield.

Measure gateway processing time and total end-to-end time, including database audit writes. Test both warm-up and steady-state requests.

| Metric | What it demonstrates |
|---|---|
| Detection precision | How often detections were correct |
| Detection recall | How many annotated entities were found |
| F1 score | Combined precision/recall measure |
| Median gateway latency | Typical request overhead |
| P95 gateway latency | Slower-tail request overhead |
| Error rate | Failed or rejected requests |
| Redaction counts | Which entities the system detects and processes |

Use multiple runs and sufficient synthetic examples. Document dataset size and machine configuration. Do not invent benchmark results or use mock-provider speed as a claim about actual LLM latency.

### Cursor prompt — Phase 9

```text
Implement Phase 9: a reproducible MedShield evaluation harness.

Requirements:
1. Create a synthetic annotated dataset with person, email, phone, patient-ID and MRN examples plus hard negatives.
2. Record ground-truth character offsets and entity types.
3. Implement a script to compare Presidio detections with annotations.
4. Calculate TP, FP, FN, precision, recall and F1 using a documented strict-span matching rule.
5. Report per-entity and aggregate results.
6. Benchmark direct calls to a deterministic local mock provider against identical calls through MedShield.
7. Report median and P95 latency, redaction processing time, end-to-end time and errors.
8. Use repeatable seeds and explicit dataset and machine metadata.
9. Save machine-readable JSON results and a readable Markdown report.
10. Do not fabricate measurements, use real PHI, or claim legal compliance based on these tests.

Add tests for metric calculation and benchmark reporting. Run a small demonstration evaluation and show its actual results.
```

**Success criterion:** Running the evaluation script produces real accuracy measurements and latency results from your implementation.

## Phase 10 — Final security testing and documentation

Before considering the project complete, ask Cursor for a security-focused review. Include tests for:

- Invalid and revoked API keys.
- Prompt bodies not appearing in application logs.
- Sensitive values absent from audit tables.
- Placeholder restoration isolated between requests.
- Failed detector or database connections.
- Provider timeouts and malformed provider responses.
- Large inputs and unsupported content.
- Audit-record tampering and chain verification.
- Unauthorized policy changes.
- Policy version changes and their audit records.

Also review denial-of-service controls, provider URL restrictions, outbound authentication, dependency vulnerabilities and how to handle new PII invented by the LLM.

The OWASP GenAI Top 10 identifies sensitive information disclosure as a major LLM application risk. This gateway reduces one important route to disclosure but cannot eliminate every privacy risk.

### Cursor prompt — Phase 10

```text
Conduct the final security and release review of MedShield.

Inspect the actual codebase and run the complete test suite.

Review:
1. Authentication and role authorization.
2. Prompt, response, secret and placeholder leakage in logs and database records.
3. Detection failures and fail-closed policy behavior.
4. Upstream URL control, request-size limits, timeouts and unsupported content.
5. Placeholder isolation and restoration correctness.
6. HMAC signing, key separation, concurrency and chain verification.
7. SQL access, migrations and exposed database ports.
8. Dependency locking and secret handling.
9. API error behavior and health checks.
10. Documentation accuracy.

Add tests for any discovered gaps, fix issues where appropriate, and document unresolved risks explicitly.

Update README.md with architecture, setup, environment variables, Docker instructions, API examples, tests, evaluation commands and known limitations. Do not claim HIPAA certification or complete PII/PHI detection.

Run the full suite again and report the actual results, remaining failures and remaining limitations.
```

## 8. Planned API surface

The following endpoints are the planned interface, not claims that they have already been implemented.

| Method and endpoint | Purpose | Access |
|---|---|---|
| `GET /health/live` | Liveness check | Public or internal |
| `GET /health/ready` | Readiness check | Public or internal |
| `POST /v1/chat/completions` | Sanitize and proxy an LLM request | Service/admin |
| `GET /api/v1/policies` | List policies | Authorized role |
| `POST /api/v1/policies` | Create a policy | Admin |
| `PUT /api/v1/policies/{policy_id}` | Update a policy | Admin |
| `POST /api/v1/api-keys` | Create API keys | Admin |
| `POST /api/v1/api-keys/{key_id}/revoke` | Revoke a key | Admin |
| `GET /api/v1/audit/events` | Read audit metadata | Auditor/admin |
| `POST /api/v1/audit/verify` | Verify audit integrity | Auditor/admin |

## 9. Recommended implementation checkpoints

### Checkpoint A — Basic functionality (Phases 1–4)

- FastAPI starts.
- Entity detection and placeholder replacement work.
- A mock upstream receives sanitized input.
- The client receives a correctly processed response.

### Checkpoint B — Security and governance (Phases 5–7)

- PostgreSQL stores policies and audit metadata.
- HMAC verification detects tampering.
- Keys, roles and configurable policies behave as expected.

### Checkpoint C — Reproducible deployment (Phase 8)

- A clean environment can run MedShield using Docker Compose.

### Checkpoint D — Measured and documented (Phases 9–10)

- Synthetic evaluation results are available.
- Security tests pass or known failures are documented.
- Benchmark reports and project documentation are reproducible.

## 10. How to demonstrate each résumé claim

| Résumé claim | Evidence the project should contain |
|---|---|
| FastAPI reverse proxy | Working endpoint and integration test with a mock or configured provider |
| PII/PHI detection | Presidio detector, custom recognizers and entity-specific tests |
| Placeholder restoration | Request-scoped mapping and round-trip tests |
| PostgreSQL audit logging | Database models, migrations and metadata-only event records |
| HMAC-signed records | Signing and integrity-verification implementation, including tampering tests |
| Configurable policies | Policy APIs and tests showing behavior changes |
| Role-based access control | Multiple roles and unauthorized-access tests |
| Docker | Working Compose deployment and startup checks |
| Precision and recall | Reproducible synthetic-dataset evaluation report |
| Latency overhead | Measured results with methodology and environment documented |

## 11. Compliance and security wording

Prefer the phrase **“designed to support HIPAA- and GDPR-aligned data protection”** rather than claiming “HIPAA-compliant” merely because redaction, RBAC and audit logs have been implemented. Actual compliance depends on the full deployment, operational controls, data handling, access procedures and applicable legal requirements.

Detection cannot be assumed complete. Models and recognizers can miss sensitive entities, and responses may contain new sensitive information not found in the original prompt. Use cautious failure behavior, response inspection, synthetic testing, explicit limitations and ongoing evaluation.


## 12. Everyday build loop in Cursor

Use this loop for every phase rather than asking Cursor to build the entire application in one prompt:

1. Open the repository root in Cursor so the agent can read `AGENTS.md`, `pyproject.toml`, and the current source tree.
2. Ask Cursor to implement **one phase only**, using that phase's prompt in this guide.
3. Review the plan and changed files before accepting broad changes. Be especially careful with authentication, token maps, provider URL configuration, database migrations, and audit code.
4. Run tests and lint locally. Ask Cursor to diagnose actual failing test output rather than guessing.
5. Inspect `git diff`; make sure no `.env`, API key, real sensitive data, or prompt/response logging was added.
6. Commit a working checkpoint before beginning the next phase.

Useful commands after the relevant files exist:

```bash
# Run the whole test suite
uv run pytest -q

# Run security tests separately
uv run pytest tests/security -q

# Check style / common Python mistakes
uv run ruff check .

# Apply automatic safe formatting where configured
uv run ruff format .

# Run the development server
uv run uvicorn medshield.main:app --reload --app-dir src
```

Do not expect all commands to pass before their phases are implemented. Add them to the normal loop as the project grows.

## 13. End-to-end manual smoke test

Run a live-provider test only after the mock-provider proxy and security tests pass. Use synthetic content such as `Jordan Example`, `jordan@example.com`, and `MR-583921`; do not use real people or patient records.

The live smoke test should:

1. Confirm the provider is configured as `openai` and the key is present without printing the key.
2. Submit a request containing synthetic sensitive values to MedShield—not directly to OpenAI.
3. Inspect the actual outbound HTTP request captured by a test transport or safe diagnostic hook. Verify the original sensitive synthetic strings have been replaced in the upstream payload.
4. Confirm the client response shape is valid and that only the current request's exact placeholders are restored.
5. Confirm the corresponding audit event contains metadata only and no original prompt, provider response, key, or reversible mapping.
6. Record elapsed time and status without writing the prompt or response to logs.

Ask Cursor to implement this as an explicit opt-in command, for example `uv run python scripts/smoke_test_upstream.py`. It should refuse to run unless `LLM_PROVIDER=openai` is explicitly configured, should print safe status and timing only, and should use a synthetic fixture embedded in the script. The test suite must never require this command or a real provider key.

A minimal mock-provider integration test is more important than the live call: it must assert what the mock upstream **received**, not simply assert that MedShield returned HTTP 200.

## 14. Acceptance checklist before calling the project complete

Use this checklist only when the implementation really exists; do not check an item merely because Cursor generated code for it.

- [ ] A clean environment can install the locked dependencies.
- [ ] FastAPI liveness and readiness endpoints work as documented.
- [ ] Presidio and spaCy initialize once and fail safely if unavailable.
- [ ] Synthetic positive and hard-negative tests cover every supported entity type.
- [ ] Custom patient-ID and MRN recognizers have context and false-positive tests.
- [ ] Repeated entities, overlapping spans, Unicode and malformed offsets are handled.
- [ ] Placeholder maps are request-scoped, are not logged or persisted, and cannot restore across requests.
- [ ] The mock upstream receives sanitized content and never needs internet access.
- [ ] The proxy rejects streaming and unsupported multimodal content until explicitly implemented.
- [ ] Provider URL is server-configured and cannot be supplied by a client to create an SSRF path.
- [ ] Provider credentials are not forwarded from the client and never appear in logs or errors.
- [ ] PostgreSQL migrations can be applied from a clean database.
- [ ] Audit events contain metadata only.
- [ ] HMAC verification detects modified, deleted, or reordered records under the documented chain model.
- [ ] Concurrent audit writes have tests proving the chain cannot fork.
- [ ] RBAC tests prove unauthorized callers cannot access protected operations.
- [ ] Policy changes are versioned and the applied policy version is recorded.
- [ ] Docker Compose starts the app and database reproducibly, with readiness handled correctly.
- [ ] Evaluation reports actual per-entity precision/recall/F1 values and documented latency measures.
- [ ] Full test suite and lint results have been run and recorded.
- [ ] README explains setup, architecture, configuration, tests, known limitations and evaluation.
- [ ] No secrets, real PII/PHI, or raw prompts/responses were committed.
- [ ] README and résumé claims match the features actually implemented and measured.

## 15. Troubleshooting guide

| Symptom | Likely cause | Next check |
|---|---|---|
| `ModuleNotFoundError: medshield` | Wrong source layout or app command | Run the server with `--app-dir src`; verify package `__init__.py` and project configuration. |
| Presidio says the spaCy model is missing | NLP model was not installed in the active environment | Run `uv run python -m spacy download en_core_web_sm` and check which Python environment Cursor is using. |
| Database connection fails during startup | PostgreSQL is not ready, URL is incorrect, or credentials do not match Compose | Check `DATABASE_URL`, container health and migration output. Do not log the full URL if it contains credentials. |
| OpenAI returns authentication/permission/model errors | API key is missing/invalid, API billing isn't enabled, or the model isn't available to the account | Check API Platform credential and billing settings and the current model catalog; never paste a key into chat or Git. |
| Tests unexpectedly call the internet | Provider abstraction/test configuration leaks into tests | Configure tests to require a mock provider and block outbound network calls in automated tests. |
| MRN recognizer finds ordinary numbers | Pattern is too broad or lacks contextual signals | Tighten the regex, require relevant context, add hard negatives, and remeasure precision/recall. |
| Correct entities are missed | Entity coverage, threshold, locale, or text normalization may be insufficient | Inspect synthetic annotated errors; change recognizers and thresholds based on evidence rather than assuming perfect detection. |
| Placeholder restored in the wrong request | Shared mutable mapping or broad string replacement | Make mapping request-scoped and restore exact generated tokens only; add concurrent-request isolation tests. |
| Audit verification fails after simultaneous requests | Chain-head update isn't serialized or canonicalization differs | Lock/update the chain head within a transaction and define stable canonical bytes for signing/verification. |
| Docker works only after repeated restarts | Application starts before the database is ready | Add Compose health checks and dependency readiness handling; still provide application-level retry/backoff or clear failure. |

## 16. Final source links and verification date

The model choice and API endpoint notes above were checked against the official OpenAI API model catalog and GPT-6 Luna model documentation on **25 October 2026**. These details can change; re-check the sources before deployment.

- Models catalog: <https://developers.openai.com/api/docs/models>
- GPT-6 Luna: <https://developers.openai.com/api/docs/models/gpt-6-luna>
- Model selection: <https://developers.openai.com/api/docs/guides/model-selection>
- API pricing: <https://openai.com/api/pricing/>
- Separate ChatGPT/API billing: <https://help.openai.com/en/articles/9039756-managing-billing-for-chatgpt-and-the-api-platform>
- API data controls: <https://platform.openai.com/docs/guides/your-data>
- Presidio installation: <https://microsoft.github.io/presidio/installation/>
- Presidio Analyzer: <https://microsoft.github.io/presidio/analyzer/>
- Presidio anonymization: <https://microsoft.github.io/presidio/text_anonymization/>
- Python HMAC: <https://docs.python.org/3/library/hmac.html>
- Docker Compose startup order: <https://docs.docker.com/compose/how-tos/startup-order/>
- OWASP GenAI Top 10: <https://genai.owasp.org/>

## 17. What to do first

1. Open Cursor and create the `medshield` folder.
2. Add the `AGENTS.md` instructions from Section 6.
3. Complete **Phase 1** using its Cursor prompt.
4. Run the tests and verify `/health/live` and `/docs`.
5. Move to the next phase only after the current phase passes its tests.

This sequence takes the project from the project-list description to an implemented, containerized gateway with reproducible security and performance evidence.
