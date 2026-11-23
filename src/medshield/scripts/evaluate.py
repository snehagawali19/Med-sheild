"""Run detection accuracy and mock-provider latency evaluation.

uv run python -m medshield.scripts.evaluate

Uses synthetic notes only. Does not call a live LLM. Writes JSON and Markdown
under evals/results/ and a snapshot report at evals/REPORT.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sqlite3
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from medshield.core.config import Settings
from medshield.evals.metrics import Span, match_strict, per_entity_counts, quantile
from medshield.evals.synthetic import gold_spans, materialize_dataset
from medshield.main import create_app
from medshield.schemas.policy import DEFAULT_POLICY
from medshield.services.detector import PIIDetector
from medshield.services.upstream import UpstreamClient, mock_chat_completion

ROOT = Path(__file__).resolve().parents[3]
DATA_PATH = ROOT / "evals" / "data" / "synthetic.json"
RESULTS_DIR = ROOT / "evals" / "results"
SNAPSHOT_REPORT = ROOT / "evals" / "REPORT.md"

EVAL_HMAC_KEY = "eval-hmac-key-not-for-production"
EVAL_SERVICE_KEY = "msh_eval_service_key_aaaaaaaaaaaaaaaaaaaaaaaa"
WARMUP = 5
DEFAULT_RUNS = 30


def repo_root() -> Path:
    return ROOT


def write_dataset(path: Path = DATA_PATH) -> dict:
    dataset = materialize_dataset()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(dataset, indent=2) + "\n", encoding="utf-8")
    return dataset


def load_dataset(path: Path = DATA_PATH) -> dict:
    if not path.exists():
        return write_dataset(path)
    return json.loads(path.read_text(encoding="utf-8"))


def predicted_spans(detector: PIIDetector, text: str) -> list[Span]:
    return [
        Span(entity_type=f.entity_type.value, start=f.start, end=f.end)
        for f in detector.analyze(text, DEFAULT_POLICY)
    ]


def _sqlite_url(path: Path) -> str:
    return "sqlite+aiosqlite:///" + path.as_posix()


def _seed_service_key(db_path: Path) -> None:
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        INSERT INTO api_keys (name, key_prefix, key_hash, role, is_active, created_at)
        VALUES (?, ?, ?, 'service', 1, ?)
        """,
        (
            "eval-service",
            EVAL_SERVICE_KEY[:12],
            hashlib.sha256(EVAL_SERVICE_KEY.encode()).hexdigest(),
            datetime.now(UTC).isoformat(),
        ),
    )
    conn.commit()
    conn.close()


def evaluate_detection(detector: PIIDetector, dataset: dict) -> dict:
    all_gold: list[Span] = []
    all_pred: list[Span] = []
    per_example = []
    mismatches = []

    for example in dataset["examples"]:
        gold = gold_spans(example)
        pred = predicted_spans(detector, example["text"])
        counts = match_strict(gold, pred)
        all_gold.extend(gold)
        all_pred.extend(pred)
        row = {
            "id": example["id"],
            "category": example["category"],
            **counts.as_dict(),
            "gold": len(gold),
            "predicted": len(pred),
        }
        per_example.append(row)
        if counts.fp or counts.fn:
            gold_keys = {(s.entity_type, s.start, s.end) for s in gold}
            pred_keys = {(s.entity_type, s.start, s.end) for s in pred}
            mismatches.append(
                {
                    "id": example["id"],
                    "false_positives": sorted(pred_keys - gold_keys),
                    "false_negatives": sorted(gold_keys - pred_keys),
                }
            )

    overall = match_strict(all_gold, all_pred)
    by_entity = {
        name: counts.as_dict() for name, counts in per_entity_counts(all_gold, all_pred).items()
    }
    return {
        "matching_rule": dataset.get("matching_rule", "strict_span"),
        "matching_rule_description": dataset.get("matching_rule_description", ""),
        "example_count": len(dataset["examples"]),
        "gold_spans": len(all_gold),
        "predicted_spans": len(all_pred),
        "overall": overall.as_dict(),
        "by_entity": by_entity,
        "per_example": per_example,
        "mismatches": mismatches,
    }


def _payload(text: str) -> dict:
    return {"model": "eval-model", "messages": [{"role": "user", "content": text}]}


def _direct_once(client: httpx.Client, text: str) -> tuple[float, int]:
    start = time.perf_counter()
    response = client.post("/chat/completions", json=_payload(text))
    return (time.perf_counter() - start) * 1000, response.status_code


def _gateway_once(client: TestClient, text: str) -> tuple[float, int, dict]:
    start = time.perf_counter()
    response = client.post(
        "/v1/chat/completions",
        json=_payload(text),
        headers={"Authorization": f"Bearer {EVAL_SERVICE_KEY}"},
    )
    elapsed = (time.perf_counter() - start) * 1000
    body = (
        response.json()
        if response.headers.get("content-type", "").startswith("application/json")
        else {}
    )
    return elapsed, response.status_code, body if isinstance(body, dict) else {}


def _summary(samples_ms: list[float], errors: int, n: int) -> dict:
    return {
        "n": n,
        "errors": errors,
        "error_rate": round(errors / n, 4) if n else 0.0,
        "median_ms": round(quantile(samples_ms, 0.5), 2) if samples_ms else None,
        "p95_ms": round(quantile(samples_ms, 0.95), 2) if samples_ms else None,
        "mean_ms": round(sum(samples_ms) / len(samples_ms), 2) if samples_ms else None,
        "min_ms": round(min(samples_ms), 2) if samples_ms else None,
        "max_ms": round(max(samples_ms), 2) if samples_ms else None,
    }


def evaluate_latency(detector: PIIDetector, dataset: dict, runs: int) -> dict:
    texts = [ex["text"] for ex in dataset["examples"]]
    cycle = [texts[i % len(texts)] for i in range(WARMUP + runs)]

    detect_ms: list[float] = []
    for text in cycle[WARMUP:]:
        start = time.perf_counter()
        detector.analyze(text, DEFAULT_POLICY)
        detect_ms.append((time.perf_counter() - start) * 1000)

    with httpx.Client(
        transport=httpx.MockTransport(mock_chat_completion),
        base_url="https://eval.invalid/v1",
    ) as direct:
        for text in cycle[:WARMUP]:
            _direct_once(direct, text)
        direct_ms: list[float] = []
        direct_errors = 0
        for text in cycle[WARMUP:]:
            elapsed, status = _direct_once(direct, text)
            if status != 200:
                direct_errors += 1
            else:
                direct_ms.append(elapsed)

    db_file = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    db_path = Path(db_file.name)
    db_file.close()
    settings = Settings(
        _env_file=None,
        app_env="test",
        llm_provider="mock",
        llm_model="eval-model",
        database_url=_sqlite_url(db_path),
        audit_hmac_key=EVAL_HMAC_KEY,
    )
    upstream = UpstreamClient(settings, transport=httpx.MockTransport(mock_chat_completion))
    redaction_counts: dict[str, int] = {}
    try:
        with TestClient(create_app(settings, detector=detector, upstream=upstream)) as gateway:
            _seed_service_key(db_path)
            for text in cycle[:WARMUP]:
                _gateway_once(gateway, text)
            gateway_ms: list[float] = []
            gateway_errors = 0
            for text in cycle[WARMUP:]:
                elapsed, status, _body = _gateway_once(gateway, text)
                if status != 200:
                    gateway_errors += 1
                else:
                    gateway_ms.append(elapsed)
    finally:
        db_path.unlink(missing_ok=True)

    # Re-run a short authenticated admin read is unnecessary; collect counts from detector.
    for text in texts:
        for finding in detector.analyze(text, DEFAULT_POLICY):
            key = finding.entity_type.value
            redaction_counts[key] = redaction_counts.get(key, 0) + 1

    overhead = None
    if gateway_ms and direct_ms:
        overhead = {
            "median_ms": round(quantile(gateway_ms, 0.5) - quantile(direct_ms, 0.5), 2),
            "p95_ms": round(quantile(gateway_ms, 0.95) - quantile(direct_ms, 0.95), 2),
        }

    return {
        "warmup": WARMUP,
        "measured_runs": runs,
        "note": (
            "Upstream is an in-process mock. These numbers measure MedShield "
            "overhead, not OpenAI latency."
        ),
        "detection_only": _summary(detect_ms, 0, len(detect_ms)),
        "direct_mock": _summary(direct_ms, direct_errors, runs),
        "through_medshield": _summary(gateway_ms, gateway_errors, runs),
        "gateway_minus_direct": overhead,
        "entity_counts_on_dataset": redaction_counts,
    }


def machine_metadata() -> dict:
    return {
        "timestamp": datetime.now(UTC).isoformat(),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "processor": platform.processor() or platform.machine(),
        "cpu_count": os.cpu_count(),
        "spacy_model": "en_core_web_sm",
        "seed": 0,
    }


def render_markdown(result: dict) -> str:
    det = result["detection"]
    lat = result["latency"]
    overall = det["overall"]
    lines = [
        "# MedShield evaluation report",
        "",
        "Synthetic data only. Not a HIPAA or DPDP assessment. Numbers below were",
        "produced by `uv run python -m medshield.scripts.evaluate` on the machine",
        "described in metadata. Re-run the command instead of editing this file.",
        "",
        "## Matching rule",
        "",
        det["matching_rule_description"],
        "",
        f"- Dataset examples: {det['example_count']}",
        f"- Gold spans: {det['gold_spans']}",
        f"- Predicted spans: {det['predicted_spans']}",
        f"- Generated at: {result['metadata']['timestamp']}",
        f"- Python: {result['metadata']['python']} on {result['metadata']['platform']}",
        "",
        "## Detection accuracy",
        "",
        "| Scope | TP | FP | FN | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|",
        _score_row("overall", overall),
    ]
    for name, scores in det["by_entity"].items():
        lines.append(_score_row(name, scores))
    mismatch_ids = ", ".join(m["id"] for m in det["mismatches"]) or "none"
    mismatch_types = sorted(
        {
            span[0]
            for item in det["mismatches"]
            for span in item["false_positives"] + item["false_negatives"]
        }
    )
    type_note = (
        f"Mismatch entity types: {', '.join(mismatch_types)}."
        if mismatch_types
        else "No span mismatches."
    )
    lines += [
        "",
        f"Mismatched examples: {len(det['mismatches'])} of {det['example_count']}"
        f" ({mismatch_ids}).",
        type_note,
        "Span tuples are in `evals/results/latest.json`.",
        "",
        "## Latency (mock upstream)",
        "",
        lat["note"],
        "",
        f"Warm-up requests discarded: {lat['warmup']}. Measured runs: {lat['measured_runs']}.",
        "",
        "| Path | n | errors | median ms | p95 ms | mean ms |",
        "|---|---:|---:|---:|---:|---:|",
        _lat_row("Detection only (Presidio/spaCy)", lat["detection_only"]),
        _lat_row("Direct mock provider", lat["direct_mock"]),
        _lat_row("Through MedShield (detect + audit + mock)", lat["through_medshield"]),
        "",
    ]
    overhead = lat.get("gateway_minus_direct") or {}
    if overhead:
        lines += [
            f"Median gateway overhead vs direct mock: **{overhead['median_ms']} ms**.",
            f"P95 gateway overhead vs direct mock: **{overhead['p95_ms']} ms**.",
            "",
        ]
    lines += [
        "## Entity counts on the dataset",
        "",
        json.dumps(lat["entity_counts_on_dataset"], indent=2),
        "",
        "## How to reproduce",
        "",
        "```bash",
        "uv run python -m medshield.scripts.evaluate",
        "```",
        "",
    ]
    return "\n".join(lines) + "\n"


def _score_row(name: str, scores: dict) -> str:
    return (
        f"| {name} | {scores['tp']} | {scores['fp']} | {scores['fn']} | "
        f"{scores['precision']:.4f} | {scores['recall']:.4f} | {scores['f1']:.4f} |"
    )


def _lat_row(name: str, stats: dict) -> str:
    return (
        f"| {name} | {stats['n']} | {stats['errors']} | "
        f"{stats['median_ms']} | {stats['p95_ms']} | {stats['mean_ms']} |"
    )


def run(runs: int) -> dict:
    dataset = write_dataset()
    detector = PIIDetector("en_core_web_sm")
    result = {
        "metadata": machine_metadata(),
        "detection": evaluate_detection(detector, dataset),
        "latency": evaluate_latency(detector, dataset, runs=runs),
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (RESULTS_DIR / "latest.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    markdown = render_markdown(result)
    (RESULTS_DIR / "latest.md").write_text(markdown, encoding="utf-8")
    SNAPSHOT_REPORT.write_text(markdown, encoding="utf-8")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate MedShield detection and latency")
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS)
    args = parser.parse_args()
    result = run(runs=args.runs)
    overall = result["detection"]["overall"]
    print(
        f"detection P={overall['precision']} R={overall['recall']} F1={overall['f1']} "
        f"wrote {SNAPSHOT_REPORT}"
    )


if __name__ == "__main__":
    main()
