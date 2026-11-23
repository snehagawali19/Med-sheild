# MedShield evaluation report

Synthetic data only. Not a HIPAA or DPDP assessment. Numbers below were
produced by `uv run python -m medshield.scripts.evaluate` on the machine
described in metadata. Re-run the command instead of editing this file.

## Matching rule

A predicted finding is a true positive only when entity_type, start, and end match a gold span exactly. Duplicate identical spans match one-to-one. Type mismatches and off-by-one offsets count as FP+FN.

- Dataset examples: 29
- Gold spans: 37
- Predicted spans: 39
- Generated at: 2026-11-23T10:37:34.542269+00:00
- Python: 3.12.15 on Windows-11-10.0.26200-SP0

## Detection accuracy

| Scope | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| overall | 35 | 4 | 2 | 0.8974 | 0.9459 | 0.9211 |
| EMAIL_ADDRESS | 7 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| MEDICAL_RECORD_NUMBER | 9 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| PATIENT_ID | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| PERSON | 11 | 4 | 2 | 0.7333 | 0.8462 | 0.7857 |
| PHONE_NUMBER | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |

Mismatched examples: 3 of 29 (overlap-001, hardneg-004, long-001).
Mismatch entity types: PERSON.
Span tuples are in `evals/results/latest.json`.

## Latency (mock upstream)

Upstream is an in-process mock. These numbers measure MedShield overhead, not OpenAI latency.

Warm-up requests discarded: 5. Measured runs: 30.

| Path | n | errors | median ms | p95 ms | mean ms |
|---|---:|---:|---:|---:|---:|
| Detection only (Presidio/spaCy) | 30 | 0 | 7.25 | 11.45 | 7.73 |
| Direct mock provider | 30 | 0 | 0.5 | 0.64 | 0.52 |
| Through MedShield (detect + audit + mock) | 30 | 0 | 50.76 | 64.97 | 53.82 |

Median gateway overhead vs direct mock: **50.26 ms**.
P95 gateway overhead vs direct mock: **64.33 ms**.

## Entity counts on the dataset

{
  "PERSON": 15,
  "EMAIL_ADDRESS": 7,
  "PHONE_NUMBER": 4,
  "MEDICAL_RECORD_NUMBER": 9,
  "PATIENT_ID": 4
}

## How to reproduce

```bash
uv run python -m medshield.scripts.evaluate
```

