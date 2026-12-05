"""Metric helpers for Phase 9. Dataset names are synthetic."""

import json

from medshield.evals.metrics import Span, match_strict, per_entity_counts, quantile
from medshield.evals.synthetic import gold_spans, materialize_dataset
from medshield.scripts.evaluate import predicted_spans, render_markdown, write_dataset


def test_perfect_match_is_one():
    gold = [Span("PERSON", 0, 5)]
    assert match_strict(gold, gold).as_dict() == {
        "tp": 1,
        "fp": 0,
        "fn": 0,
        "precision": 1.0,
        "recall": 1.0,
        "f1": 1.0,
    }


def test_extra_prediction_is_false_positive():
    gold = [Span("PERSON", 0, 5)]
    pred = [Span("PERSON", 0, 5), Span("EMAIL_ADDRESS", 6, 10)]
    counts = match_strict(gold, pred)
    assert (counts.tp, counts.fp, counts.fn) == (1, 1, 0)
    assert counts.precision == 0.5
    assert counts.recall == 1.0


def test_miss_is_false_negative():
    gold = [Span("PERSON", 0, 5), Span("PERSON", 6, 10)]
    pred = [Span("PERSON", 0, 5)]
    counts = match_strict(gold, pred)
    assert (counts.tp, counts.fp, counts.fn) == (1, 0, 1)
    assert counts.recall == 0.5


def test_type_or_offset_mismatch_is_not_a_true_positive():
    gold = [Span("PERSON", 0, 5)]
    wrong_type = match_strict(gold, [Span("EMAIL_ADDRESS", 0, 5)])
    off_by_one = match_strict(gold, [Span("PERSON", 0, 6)])
    assert (wrong_type.tp, wrong_type.fp, wrong_type.fn) == (0, 1, 1)
    assert (off_by_one.tp, off_by_one.fp, off_by_one.fn) == (0, 1, 1)


def test_duplicate_spans_match_one_to_one():
    gold = [Span("PERSON", 0, 4), Span("PERSON", 0, 4)]
    pred = [Span("PERSON", 0, 4)]
    counts = match_strict(gold, pred)
    assert (counts.tp, counts.fp, counts.fn) == (1, 0, 1)


def test_empty_gold_and_empty_pred_is_perfect():
    counts = match_strict([], [])
    assert counts.precision == 1.0
    assert counts.recall == 1.0
    assert counts.f1 == 1.0


def test_per_entity_splits_counts():
    gold = [Span("PERSON", 0, 5), Span("EMAIL_ADDRESS", 6, 10)]
    pred = [Span("PERSON", 0, 5)]
    by_type = per_entity_counts(gold, pred)
    assert by_type["PERSON"].tp == 1
    assert by_type["EMAIL_ADDRESS"].fn == 1
    assert by_type["EMAIL_ADDRESS"].tp == 0


def test_quantile_median_and_p95():
    values = [float(i) for i in range(1, 101)]
    assert quantile(values, 0.5) == 50.5
    assert quantile(values, 0) == 1
    assert quantile(values, 1) == 100
    assert quantile([3.0], 0.95) == 3.0


def test_dataset_gold_spans_match_surface_text():
    dataset = materialize_dataset()
    assert len(dataset["examples"]) >= 20
    categories = {ex["category"] for ex in dataset["examples"]}
    assert {
        "person",
        "email",
        "phone",
        "mrn",
        "patient_id",
        "no_pii",
        "hard_negative",
        "overlap",
        "mixed",
        "repeated",
    } <= categories
    for example in dataset["examples"]:
        text = example["text"]
        for entity in example["entities"]:
            assert text[entity["start"] : entity["end"]] == entity["text"]
            assert entity["entity_type"]
        assert gold_spans(example) or example["category"] in {"no_pii", "hard_negative"}


def test_write_dataset_round_trips(tmp_path):
    path = tmp_path / "synthetic.json"
    write_dataset(path)
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert loaded["matching_rule"] == "strict_span"
    assert loaded["examples"][0]["id"]


def test_report_documents_strict_span_and_mock_latency():
    markdown = render_markdown(
        {
            "metadata": {
                "timestamp": "2026-01-01T00:00:00+00:00",
                "python": "3.12.0",
                "platform": "test",
            },
            "detection": {
                "matching_rule_description": "strict span",
                "example_count": 1,
                "gold_spans": 1,
                "predicted_spans": 1,
                "overall": {
                    "tp": 1,
                    "fp": 0,
                    "fn": 0,
                    "precision": 1.0,
                    "recall": 1.0,
                    "f1": 1.0,
                },
                "by_entity": {},
                "mismatches": [],
            },
            "latency": {
                "note": "mock only",
                "warmup": 1,
                "measured_runs": 1,
                "detection_only": {
                    "n": 1,
                    "errors": 0,
                    "median_ms": 1,
                    "p95_ms": 1,
                    "mean_ms": 1,
                },
                "direct_mock": {
                    "n": 1,
                    "errors": 0,
                    "median_ms": 1,
                    "p95_ms": 1,
                    "mean_ms": 1,
                },
                "through_medshield": {
                    "n": 1,
                    "errors": 0,
                    "median_ms": 2,
                    "p95_ms": 2,
                    "mean_ms": 2,
                },
                "gateway_minus_direct": {"median_ms": 1, "p95_ms": 1},
                "entity_counts_on_dataset": {},
            },
        }
    )
    assert "strict span" in markdown
    assert "mock only" in markdown
    assert "uv run python -m medshield.scripts.evaluate" in markdown


def test_predicted_spans_are_inside_the_text(detector):
    text = "Sarah Johnson, MRN MR-583921"
    spans = predicted_spans(detector, text)
    assert spans
    for span in spans:
        assert 0 <= span.start < span.end <= len(text)
