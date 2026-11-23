import logging

from medshield.core.errors import DetectorUnavailableError
from medshield.schemas.detection import EntityType, Finding
from medshield.schemas.policy import RedactionPolicy

logger = logging.getLogger(__name__)

LANGUAGE = "en"


class PIIDetector:
    """Wraps Presidio. Built once at startup because loading spaCy takes seconds.

    `analyze` is CPU-bound and synchronous; async callers must run it in a
    thread pool so it doesn't block the event loop."""

    def __init__(self, spacy_model: str):
        # Imported here so a broken spaCy install surfaces as DetectorUnavailableError
        # instead of crashing the whole module import.
        try:
            import spacy
            from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
            from presidio_analyzer.nlp_engine import NlpEngineProvider

            from medshield.services.recognizers import build_custom_recognizers
        except ImportError as exc:
            raise DetectorUnavailableError("NLP dependencies failed to load") from exc

        # Presidio downloads missing models at runtime; a privacy gateway must not
        # make surprise network calls, so fail closed instead.
        if not spacy.util.is_package(spacy_model):
            raise DetectorUnavailableError(f"spaCy model '{spacy_model}' is not installed")

        nlp_engine = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": LANGUAGE, "model_name": spacy_model}],
            }
        ).create_engine()

        registry = RecognizerRegistry(supported_languages=[LANGUAGE])
        registry.load_predefined_recognizers(languages=[LANGUAGE], nlp_engine=nlp_engine)
        for recognizer in build_custom_recognizers():
            registry.add_recognizer(recognizer)

        self._engine = AnalyzerEngine(
            registry=registry, nlp_engine=nlp_engine, supported_languages=[LANGUAGE]
        )
        self.spacy_model = spacy_model
        logger.info("PII detector initialised")

    def analyze(self, text: str, policy: RedactionPolicy) -> list[Finding]:
        if not text.strip() or not policy.enabled_entities:
            return []

        results = self._engine.analyze(
            text=text,
            language=LANGUAGE,
            entities=[e.value for e in policy.enabled_entities],
        )

        findings = []
        for r in results:
            entity = EntityType(r.entity_type)
            if r.score >= policy.thresholds[entity]:
                findings.append(
                    Finding(entity_type=entity, start=r.start, end=r.end, score=round(r.score, 4))
                )
        return sorted(findings, key=lambda f: (f.start, f.end))
