from collections import Counter, defaultdict
from dataclasses import dataclass

from medshield.schemas.detection import EntityType

ENTITY_TYPES = tuple(e.value for e in EntityType)


@dataclass(frozen=True)
class Span:
    entity_type: str
    start: int
    end: int


@dataclass(frozen=True)
class Counts:
    tp: int
    fp: int
    fn: int

    @property
    def precision(self) -> float:
        if self.tp + self.fp == 0:
            return 1.0 if self.fn == 0 else 0.0
        return self.tp / (self.tp + self.fp)

    @property
    def recall(self) -> float:
        if self.tp + self.fn == 0:
            return 1.0 if self.fp == 0 else 0.0
        return self.tp / (self.tp + self.fn)

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        if p + r == 0:
            return 0.0
        return 2 * p * r / (p + r)

    def as_dict(self) -> dict:
        return {
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
        }


def match_strict(gold: list[Span], predicted: list[Span]) -> Counts:
    """True positive = same entity_type and exact [start, end).

    Overlap-only matches are not TPs. That under-credits sloppy NER on
    purpose: a missed or shifted PERSON span can still leak to the vendor.

    Duplicate identical spans are matched one-to-one, so two gold mentions of
    the same value need two matching predictions.
    """
    gold_keys = Counter((s.entity_type, s.start, s.end) for s in gold)
    pred_keys = Counter((s.entity_type, s.start, s.end) for s in predicted)
    tp = sum(min(gold_keys[k], pred_keys[k]) for k in gold_keys)
    return Counts(tp=tp, fp=len(predicted) - tp, fn=len(gold) - tp)


def per_entity_counts(gold: list[Span], predicted: list[Span]) -> dict[str, Counts]:
    by_type_gold: dict[str, list[Span]] = defaultdict(list)
    by_type_pred: dict[str, list[Span]] = defaultdict(list)
    for span in gold:
        by_type_gold[span.entity_type].append(span)
    for span in predicted:
        by_type_pred[span.entity_type].append(span)
    types = sorted(set(by_type_gold) | set(by_type_pred) | set(ENTITY_TYPES))
    return {t: match_strict(by_type_gold[t], by_type_pred[t]) for t in types}


def quantile(values: list[float], q: float) -> float:
    """Linear interpolation between nearest ranks. `q` is in [0, 1]."""
    if not values:
        raise ValueError("quantile of empty list")
    if not 0 <= q <= 1:
        raise ValueError("q must be between 0 and 1")
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = q * (len(ordered) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    weight = pos - lo
    return ordered[lo] * (1 - weight) + ordered[hi] * weight
