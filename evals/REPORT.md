# MedShield evaluation report

Synthetic data only. Not a HIPAA or DPDP assessment. Numbers below were
produced by `uv run python -m medshield.scripts.evaluate` on the machine
described in metadata. Re-run the command instead of editing this file.

## Matching rule

A predicted finding is a true positive only when entity_type, start, and end match a gold span exactly. Duplicate identical spans match one-to-one. Type mismatches and off-by-one offsets count as FP+FN.

- Dataset examples: 33
- Gold spans: 39
- Predicted spans: 41
- Generated at: 2026-12-05T16:39:55.778936+00:00
- Python: 3.12.15 on Windows-11-10.0.26300-SP0

## Detection accuracy

| Scope | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| overall | 37 | 4 | 2 | 0.9024 | 0.9487 | 0.9250 |
| EMAIL_ADDRESS | 7 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| MEDICAL_RECORD_NUMBER | 9 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| PATIENT_ID | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| PERSON | 12 | 4 | 2 | 0.7500 | 0.8571 | 0.8000 |
| PHONE_NUMBER | 5 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |

Mismatched examples: 3 of 33 (overlap-001, hardneg-004, long-001).
Mismatch entity types: PERSON.
Span tuples are in `evals/results/latest.json`.

## Latency (mock upstream)

Upstream is an in-process mock. These numbers measure MedShield overhead, not OpenAI latency.

Warm-up requests discarded: 5. Measured runs: 30.

| Path | n | errors | median ms | p95 ms | mean ms |
|---|---:|---:|---:|---:|---:|
| Detection only (Presidio/spaCy) | 30 | 0 | 8.49 | 13.42 | 8.65 |
| Direct mock provider | 30 | 0 | 0.76 | 1.07 | 0.81 |
| Through MedShield (detect + audit + mock) | 30 | 0 | 45.37 | 60.77 | 48.38 |

Median gateway overhead vs direct mock: **44.61 ms**.
P95 gateway overhead vs direct mock: **59.7 ms**.

## Entity counts on the dataset

{
  "PERSON": 16,
  "EMAIL_ADDRESS": 7,
  "PHONE_NUMBER": 5,
  "MEDICAL_RECORD_NUMBER": 9,
  "PATIENT_ID": 4
}

## How to reproduce

```bash
uv run python -m medshield.scripts.evaluate
```

