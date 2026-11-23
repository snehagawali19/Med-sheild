# Security notes

This document is the Phase 10 review of what MedShield actually does and what it does not. It is not a penetration-test report and not a compliance certification.

## Threat model

MedShield sits between a trusted caller and an LLM vendor. It is designed to stop **detected** PII/PHI from reaching the configured upstream. It does not hide data from the authorized client (tokenize restores originals). It cannot guarantee that every sensitive span is detected.

## Controls that are in place

- Fail closed: missing detector, policy, audit HMAC key, or audit write → 503. Unscannable content → 400.
- Upstream URL, model, and vendor API key come from server settings, never from the request body.
- API keys are high-entropy, stored as SHA-256, shown once, and can be revoked. Roles: `service` (LLM + debug detect/redact), `admin` (those plus audit and policies).
- Audit events are metadata only (counts, status, policy version). HMAC-SHA256 chain with canonical JSON and `UNIQUE(previous_signature)`.
- Placeholder maps are request-scoped and never persisted. `Finding` objects store offsets, not matched text.
- JSON logs emit an allow-list of extras. Validation errors report field paths, not values. Upstream error bodies are not proxied.
- Request bodies over `MAX_REQUEST_BYTES` are rejected (Content-Length and actual bytes read).
- OpenAPI `/docs` is disabled when `APP_ENV=production`.
- Docker image is non-root and does not copy `.env`. Compose does not publish Postgres to the host.

## Unresolved risks

1. **Detection is probabilistic.** Missed PERSON (and any other) spans still go upstream. `en_core_web_sm` on the synthetic eval set is the weak entity; see `evals/REPORT.md`.
2. **HMAC verify does not detect deleting the last audit row.** The remaining prefix still verifies. Middle-row deletion and payload edits are detected. Test: `test_deleting_the_last_row_is_not_detected`.
3. **No Alembic.** Schema is `create_all`. Existing SQLite files are not migrated.
4. **No rate limiting or streaming.** A caller with a valid key can send large volumes of allowed-size requests. `stream: true` is rejected.
5. **No HMAC key rotation.** `AUDIT_HMAC_KEY_VERSION` is stored but a new key cannot verify old rows.
6. **Two roles only.** No auditor-only role, no tenants, no HTTP API for key create/revoke (CLI only).
7. **Compose has not been run as a required gate in this repo.** Files exist; do not treat them as a verified production deploy.
8. **Debug `/detect` and `/redact` require a key but still accept arbitrary text.** They return offsets or sanitized text, not originals. Keep them off public networks or restrict further.
9. **SQLite `create_all` and file DB** are for local use. Postgres is the intended durable store.
10. **No dependency CVE scanning in CI.** `uv.lock` pins versions; re-audit before a real deployment.

Prefer “designed to support HIPAA- and GDPR-aligned data protection” over “HIPAA-compliant.”
