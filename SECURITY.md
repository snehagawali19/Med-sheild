# Security notes

Phase 10 review of what MedShield actually does. Not a pentest report and not a compliance certification.

## Threat model

MedShield sits between a **trusted caller** and an **LLM vendor**. It is built to stop **detected** PII/PHI from reaching the configured upstream. Tokenize still restores originals to that caller. Detection is not complete.

## Controls

- Fail closed: missing detector, policy, audit HMAC key, or audit write → 503. Unscannable content → 400.
- Upstream URL, model, and vendor API key come from server settings, never from the request body.
- API keys are high-entropy, stored as SHA-256, shown once, revocable. Roles: `service` (chat + detect/redact), `admin` (those plus audit and policies).
- Audit events are metadata only. HMAC-SHA256 chain, canonical JSON, `UNIQUE(previous_signature)`.
- Placeholder maps are request-scoped and never persisted. `Finding` holds offsets, not matched text.
- JSON logs emit an allow-list of extras. Unknown `extra=` fields are dropped. Validation errors report field paths. Upstream error bodies are not proxied.
- Bodies over `MAX_REQUEST_BYTES` are rejected (declared Content-Length and bytes read).
- Responses send `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`.
- OpenAPI `/docs` is off when `APP_ENV=production`. The local console at `/` still loads; it never stores keys on the server. The browser keeps the pasted key in `sessionStorage`.
- Docker image is non-root and does not copy `.env`. Compose does not publish Postgres.

## Unresolved risks

1. **Detection is probabilistic.** Missed spans still go upstream. On the synthetic eval (n=33 notes, 39 gold spans) PERSON is the weak class; prefixed IDs/email/phone scored 1.0 because those patterns are ours. See `evals/REPORT.md`. That set is too small to claim real-world recall.
2. **HMAC verify does not detect deleting the last audit row.** Middle-row deletion and payload edits are detected. Test: `test_deleting_the_last_row_is_not_detected`.
3. **No Alembic.** Schema is `create_all`. Existing SQLite files are not migrated.
4. **No rate limiting or streaming.** A valid key can send many allowed-size requests. `stream: true` is 400.
5. **No HMAC key rotation.** `AUDIT_HMAC_KEY_VERSION` is stored; a new key cannot verify old rows.
6. **Two roles only.** No auditor-only role, no tenants, key create/revoke is CLI only.
7. **Compose is not a verified production deploy** until `docker compose up` has actually been run.
8. **`/detect` and `/redact` require a key but still accept arbitrary text.** They return offsets or sanitized text, not originals.
9. **SQLite is local-only.** Postgres is the intended durable store.
10. **No CI CVE scan.** `uv.lock` pins versions; re-audit before a real deployment.

Prefer “designed to support HIPAA- and GDPR-aligned data protection” over “HIPAA-compliant.”
