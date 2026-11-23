"""Tokenizer unit tests use hand-built findings, so they run without spaCy
and test exactly one thing: replacement and restoration."""

import re

import pytest
from pydantic import ValidationError

from medshield.schemas.detection import EntityType, Finding
from medshield.schemas.policy import DEFAULT_POLICY, Action, RedactionPolicy
from medshield.services.tokenizer import PlaceholderVault, mask, resolve_overlaps

P = EntityType.PERSON
E = EntityType.EMAIL_ADDRESS
PH = EntityType.PHONE_NUMBER
MRN = EntityType.MEDICAL_RECORD_NUMBER

TOKENIZE_ALL = RedactionPolicy(
    enabled_entities=list(EntityType), thresholds=dict.fromkeys(EntityType, 0.5)
)


def find(text: str, value: str, entity: EntityType, score: float = 0.9, nth: int = 0) -> Finding:
    start = -1
    for _ in range(nth + 1):
        start = text.index(value, start + 1)
    return Finding(entity_type=entity, start=start, end=start + len(value), score=score)


def fixed_namespace(*values: str):
    it = iter(values)
    return lambda: next(it)


def test_placeholder_format():
    text = "Patient Sarah Johnson"
    vault = PlaceholderVault([text], namespace_factory=fixed_namespace("7F32A1"))
    result = vault.tokenize(text, [find(text, "Sarah Johnson", P)], TOKENIZE_ALL)
    assert result.sanitized_text == "Patient [[MSH_7F32A1_PERSON_001]]"
    assert result.entity_counts == {"PERSON": 1}


def test_round_trip_restores_original():
    text = "Sarah Johnson, sarah@example.com, MRN MR-583921"
    findings = [
        find(text, "Sarah Johnson", P),
        find(text, "sarah@example.com", E),
        find(text, "MR-583921", MRN),
    ]
    vault = PlaceholderVault([text])
    sanitized = vault.tokenize(text, findings, TOKENIZE_ALL).sanitized_text

    for value in ("Sarah", "sarah@example.com", "MR-583921"):
        assert value not in sanitized
    assert vault.restore(sanitized) == text


def test_repeated_value_reuses_placeholder():
    text = "Sarah Johnson called. Later Sarah Johnson emailed."
    findings = [find(text, "Sarah Johnson", P, nth=0), find(text, "Sarah Johnson", P, nth=1)]
    vault = PlaceholderVault([text])
    result = vault.tokenize(text, findings, TOKENIZE_ALL)

    placeholders = re.findall(r"\[\[MSH_\w+?\]\]", result.sanitized_text)
    assert len(placeholders) == 2 and placeholders[0] == placeholders[1]
    assert result.entity_counts == {"PERSON": 2}


def test_different_values_get_numbered_placeholders():
    text = "Sarah Johnson and Omar Diaz"
    findings = [find(text, "Sarah Johnson", P), find(text, "Omar Diaz", P)]
    vault = PlaceholderVault([text], namespace_factory=fixed_namespace("ABC123"))
    result = vault.tokenize(text, findings, TOKENIZE_ALL)
    assert result.sanitized_text == "[[MSH_ABC123_PERSON_001]] and [[MSH_ABC123_PERSON_002]]"


def test_same_vault_is_consistent_across_messages():
    first, second = "I am Sarah Johnson.", "Remind Sarah Johnson tomorrow."
    vault = PlaceholderVault([first, second])
    a = vault.tokenize(first, [find(first, "Sarah Johnson", P)], TOKENIZE_ALL)
    b = vault.tokenize(second, [find(second, "Sarah Johnson", P)], TOKENIZE_ALL)
    token = re.search(r"\[\[.*?\]\]", a.sanitized_text).group(0)
    assert token in b.sanitized_text


def test_restore_handles_placeholder_repeated_in_llm_output():
    text = "Sarah Johnson"
    vault = PlaceholderVault([text])
    token = vault.tokenize(text, [find(text, text, P)], TOKENIZE_ALL).sanitized_text
    assert (
        vault.restore(f"{token} is fine. Tell {token}.")
        == "Sarah Johnson is fine. Tell Sarah Johnson."
    )


def test_restore_leaves_unknown_placeholders_untouched():
    text = "Sarah Johnson"
    vault = PlaceholderVault([text], namespace_factory=fixed_namespace("AAAAAA"))
    vault.tokenize(text, [find(text, text, P)], TOKENIZE_ALL)
    invented = "[[MSH_AAAAAA_PERSON_002]] and [[MSH_AAAAAA_EMAIL_001]]"
    assert vault.restore(invented) == invented


def test_vaults_are_isolated_between_requests():
    text = "Sarah Johnson"
    vault_a = PlaceholderVault([text])
    vault_b = PlaceholderVault([text])
    token_a = vault_a.tokenize(text, [find(text, text, P)], TOKENIZE_ALL).sanitized_text

    assert vault_b.restore(token_a) == token_a
    assert vault_a.restore(token_a) == "Sarah Johnson"


def test_vaults_with_same_namespace_still_isolated():
    text = "Sarah Johnson"
    vault_a = PlaceholderVault([text], namespace_factory=fixed_namespace("5A3E00"))
    vault_b = PlaceholderVault([text], namespace_factory=fixed_namespace("5A3E00"))
    token = vault_a.tokenize(text, [find(text, text, P)], TOKENIZE_ALL).sanitized_text
    assert vault_b.restore(token) == token
    assert vault_a.restore(token) == "Sarah Johnson"


def test_invalid_namespace_rejected():
    with pytest.raises(ValueError):
        PlaceholderVault([], namespace_factory=fixed_namespace("not-hex"))


def test_namespace_avoids_collision_with_input():
    text = "User typed [[MSH_AAAAAA_PERSON_001]] on purpose"
    vault = PlaceholderVault([text], namespace_factory=fixed_namespace("AAAAAA", "BBBBBB"))
    assert vault.namespace == "BBBBBB"
    assert vault.restore(text) == text


def test_redact_is_irreversible():
    text = "Call (415) 555-0132"
    vault = PlaceholderVault([text])
    result = vault.tokenize(text, [find(text, "(415) 555-0132", PH)], DEFAULT_POLICY)
    assert result.sanitized_text == "Call [REDACTED_PHONE]"
    assert vault.restore(result.sanitized_text) == "Call [REDACTED_PHONE]"


def test_mask_keeps_last_four():
    policy = TOKENIZE_ALL.model_copy(update={"actions": {PH: Action.MASK}})
    text = "Call (415) 555-0132"
    vault = PlaceholderVault([text])
    result = vault.tokenize(text, [find(text, "(415) 555-0132", PH)], policy)
    assert result.sanitized_text == "Call **********0132"
    assert vault.restore(result.sanitized_text) == result.sanitized_text


@pytest.mark.parametrize(
    ("value", "masked"), [("abcdef", "**cdef"), ("abcd", "****"), ("ab", "**")]
)
def test_mask_short_values(value, masked):
    assert mask(value) == masked


def test_mixed_actions_in_one_text():
    text = "Sarah Johnson at (415) 555-0132"
    findings = [find(text, "Sarah Johnson", P), find(text, "(415) 555-0132", PH)]
    vault = PlaceholderVault([text], namespace_factory=fixed_namespace("C0FFEE"))
    result = vault.tokenize(text, findings, DEFAULT_POLICY)
    assert result.sanitized_text == "[[MSH_C0FFEE_PERSON_001]] at [REDACTED_PHONE]"
    assert vault.restore(result.sanitized_text) == "Sarah Johnson at [REDACTED_PHONE]"


def test_overlap_higher_score_wins():
    text = "Contact sarah@example.com"
    email = find(text, "sarah@example.com", E, score=1.0)
    person = find(text, "sarah", P, score=0.6)
    assert resolve_overlaps([person, email]) == [email]


def test_overlap_equal_score_longer_span_wins():
    text = "Dr Sarah Johnson"
    short = find(text, "Sarah", P, score=0.85)
    long = find(text, "Sarah Johnson", P, score=0.85)
    assert resolve_overlaps([short, long]) == [long]


def test_overlap_resolution_is_order_independent():
    a = Finding(entity_type=MRN, start=0, end=9, score=0.9)
    b = Finding(entity_type=P, start=0, end=9, score=0.9)
    assert resolve_overlaps([a, b]) == resolve_overlaps([b, a])


def test_adjacent_spans_are_both_replaced():
    text = "SarahJohnson"
    findings = [
        Finding(entity_type=P, start=0, end=5, score=0.9),
        Finding(entity_type=P, start=5, end=12, score=0.9),
    ]
    vault = PlaceholderVault([text], namespace_factory=fixed_namespace("AD0000"))
    result = vault.tokenize(text, findings, TOKENIZE_ALL)
    assert result.sanitized_text == "[[MSH_AD0000_PERSON_001]][[MSH_AD0000_PERSON_002]]"
    assert vault.restore(result.sanitized_text) == text


def test_unicode_text_round_trips():
    text = "Patient José Müller 👋 MRN MR-583921 ✅"
    findings = [find(text, "José Müller", P), find(text, "MR-583921", MRN)]
    vault = PlaceholderVault([text])
    sanitized = vault.tokenize(text, findings, TOKENIZE_ALL).sanitized_text
    assert "José" not in sanitized and "👋" in sanitized and "✅" in sanitized
    assert vault.restore(sanitized) == text


def test_empty_text_and_no_findings():
    vault = PlaceholderVault([""])
    assert vault.tokenize("", [], TOKENIZE_ALL).sanitized_text == ""
    assert vault.tokenize("nothing here", [], TOKENIZE_ALL).sanitized_text == "nothing here"


def test_offsets_outside_text_are_rejected():
    vault = PlaceholderVault(["short"])
    bad = Finding(entity_type=P, start=2, end=50, score=0.9)
    with pytest.raises(ValueError):
        vault.tokenize("short", [bad], TOKENIZE_ALL)


def test_finding_rejects_inverted_span():
    with pytest.raises(ValidationError):
        Finding(entity_type=P, start=5, end=5, score=0.9)


def test_vault_repr_never_shows_originals():
    text = "Sarah Johnson"
    vault = PlaceholderVault([text])
    vault.tokenize(text, [find(text, text, P)], TOKENIZE_ALL)
    assert "Sarah" not in repr(vault)
    assert "Sarah" not in str(vault)


def test_policy_defaults_unlisted_entities_to_tokenize():
    assert TOKENIZE_ALL.action_for(P) is Action.TOKENIZE


def test_policy_rejects_unknown_action():
    with pytest.raises(ValidationError):
        RedactionPolicy(enabled_entities=[P], thresholds={P: 0.5}, actions={P: "delete_everything"})
