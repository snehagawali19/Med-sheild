import re
import secrets
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from medshield.schemas.detection import EntityType, Finding
from medshield.schemas.policy import Action, RedactionPolicy

LABELS = {
    EntityType.PERSON: "PERSON",
    EntityType.EMAIL_ADDRESS: "EMAIL",
    EntityType.PHONE_NUMBER: "PHONE",
    EntityType.PATIENT_ID: "PATIENT_ID",
    EntityType.MEDICAL_RECORD_NUMBER: "MRN",
}

NAMESPACE_RE = re.compile(r"[0-9A-F]{6}")
PLACEHOLDER_RE = re.compile(r"\[\[MSH_[0-9A-F]{6}_[A-Z_]+_\d{3,}\]\]")
MASK_VISIBLE_CHARS = 4


def _random_namespace() -> str:
    return secrets.token_hex(3).upper()


@dataclass(frozen=True)
class TokenizeResult:
    """Safe to log: contains no original values."""

    sanitized_text: str
    entity_counts: dict[str, int]


def resolve_overlaps(findings: Iterable[Finding]) -> list[Finding]:
    """When spans overlap, keep the highest score, then the longest span.
    Remaining ties break on position and type so the result is deterministic."""
    ranked = sorted(
        findings, key=lambda f: (-f.score, -(f.end - f.start), f.start, f.entity_type.value)
    )
    accepted: list[Finding] = []
    for f in ranked:
        if all(f.end <= a.start or f.start >= a.end for a in accepted):
            accepted.append(f)
    return sorted(accepted, key=lambda f: f.start)


def mask(value: str) -> str:
    if len(value) <= MASK_VISIBLE_CHARS:
        return "*" * len(value)
    return "*" * (len(value) - MASK_VISIBLE_CHARS) + value[-MASK_VISIBLE_CHARS:]


class PlaceholderVault:
    """Request-scoped placeholder mapping. Create one per request, pass every text
    of that request to the constructor (for collision checks), and drop it when
    the request ends. The mapping is never exposed, logged or persisted."""

    def __init__(
        self,
        texts: Iterable[str] = (),
        *,
        namespace_factory: Callable[[], str] = _random_namespace,
    ):
        texts = list(texts)
        for _ in range(10):
            namespace = namespace_factory()
            if not NAMESPACE_RE.fullmatch(namespace):
                raise ValueError("namespace must be 6 uppercase hex characters")
            if not any(f"MSH_{namespace}_" in t for t in texts):
                break
        else:
            raise RuntimeError("could not generate a collision-free placeholder namespace")

        self.namespace = namespace
        self._to_original: dict[str, str] = {}
        self._to_placeholder: dict[tuple[EntityType, str], str] = {}
        self._counters: Counter[EntityType] = Counter()

    def __repr__(self) -> str:
        return (
            f"PlaceholderVault(namespace={self.namespace}, placeholders={len(self._to_original)})"
        )

    def tokenize(
        self, text: str, findings: Iterable[Finding], policy: RedactionPolicy
    ) -> TokenizeResult:
        findings = list(findings)
        if any(f.end > len(text) for f in findings):
            raise ValueError("finding offsets fall outside the text")

        parts: list[str] = []
        counts: Counter[str] = Counter()
        cursor = 0
        for f in resolve_overlaps(findings):
            parts.append(text[cursor : f.start])
            original = text[f.start : f.end]
            parts.append(
                self._replacement(f.entity_type, original, policy.action_for(f.entity_type))
            )
            counts[f.entity_type.value] += 1
            cursor = f.end
        parts.append(text[cursor:])
        return TokenizeResult(sanitized_text="".join(parts), entity_counts=dict(counts))

    def restore(self, text: str) -> str:
        """Replace only exact placeholders issued by this vault. Anything else,
        including placeholders from other requests, is left untouched."""
        return PLACEHOLDER_RE.sub(lambda m: self._to_original.get(m.group(0), m.group(0)), text)

    def _replacement(self, entity: EntityType, original: str, action: Action) -> str:
        label = LABELS[entity]
        if action is Action.REDACT:
            return f"[REDACTED_{label}]"
        if action is Action.MASK:
            return mask(original)

        key = (entity, original)
        if key not in self._to_placeholder:
            self._counters[entity] += 1
            placeholder = f"[[MSH_{self.namespace}_{label}_{self._counters[entity]:03d}]]"
            self._to_placeholder[key] = placeholder
            self._to_original[placeholder] = original
        return self._to_placeholder[key]
