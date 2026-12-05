"""Synthetic annotated notes. Offsets are derived from surface strings.

Every name, email, phone and identifier is invented. Do not add real records.
"""

from collections import defaultdict
from typing import Any

from medshield.evals.metrics import Span

# (id, category, text, [(entity_type, surface), ...])
# Surfaces are located left-to-right; a repeated surface uses the next occurrence.
_RAW: list[tuple[str, str, str, list[tuple[str, str]]]] = [
    (
        "person-001",
        "person",
        "Please summarise the notes for Sarah Johnson.",
        [("PERSON", "Sarah Johnson")],
    ),
    (
        "person-002",
        "person",
        "Jordan Example asked the clinic about fasting labs.",
        [("PERSON", "Jordan Example")],
    ),
    (
        "person-003",
        "person",
        "Priya Nair and Alex Rivera share a follow-up slot.",
        [("PERSON", "Priya Nair"), ("PERSON", "Alex Rivera")],
    ),
    (
        "person-004",
        "repeated",
        "Sarah Johnson called again. Please call Sarah Johnson back.",
        [("PERSON", "Sarah Johnson"), ("PERSON", "Sarah Johnson")],
    ),
    (
        "email-001",
        "email",
        "Contact her at sarah.j@example.com today.",
        [("EMAIL_ADDRESS", "sarah.j@example.com")],
    ),
    (
        "email-002",
        "email",
        "Send the summary to jordan.example@example.org and keep a copy.",
        [("EMAIL_ADDRESS", "jordan.example@example.org")],
    ),
    (
        "phone-001",
        "phone",
        "Call the patient on (415) 555-0132.",
        [("PHONE_NUMBER", "(415) 555-0132")],
    ),
    (
        "phone-002",
        "phone",
        "Backup number is +1 212-555-0199 if the clinic line fails.",
        [("PHONE_NUMBER", "+1 212-555-0199")],
    ),
    (
        "phone-003",
        "phone",
        "Reach them at 415-555-0148 after noon.",
        [("PHONE_NUMBER", "415-555-0148")],
    ),
    (
        "mrn-001",
        "mrn",
        "Medical record MRN MR-583921 was updated.",
        [("MEDICAL_RECORD_NUMBER", "MR-583921")],
    ),
    (
        "mrn-002",
        "mrn",
        "Reference MR-104422 in the discharge packet.",
        [("MEDICAL_RECORD_NUMBER", "MR-104422")],
    ),
    (
        "mrn-003",
        "repeated",
        "MR-583921 was merged into MR-583921 and MR-104422.",
        [
            ("MEDICAL_RECORD_NUMBER", "MR-583921"),
            ("MEDICAL_RECORD_NUMBER", "MR-583921"),
            ("MEDICAL_RECORD_NUMBER", "MR-104422"),
        ],
    ),
    (
        "patient-001",
        "patient_id",
        "Patient ID PT-20481937 was admitted.",
        [("PATIENT_ID", "PT-20481937")],
    ),
    (
        "patient-002",
        "patient_id",
        "Chart PT-10000001 is ready for review.",
        [("PATIENT_ID", "PT-10000001")],
    ),
    (
        "mixed-001",
        "mixed",
        "Sarah Johnson, email sarah.j@example.com, MRN MR-583921, patient PT-20481937.",
        [
            ("PERSON", "Sarah Johnson"),
            ("EMAIL_ADDRESS", "sarah.j@example.com"),
            ("MEDICAL_RECORD_NUMBER", "MR-583921"),
            ("PATIENT_ID", "PT-20481937"),
        ],
    ),
    (
        "mixed-002",
        "mixed",
        "Jordan Example (jordan.example@example.org) called (415) 555-0132 about MR-221100.",
        [
            ("PERSON", "Jordan Example"),
            ("EMAIL_ADDRESS", "jordan.example@example.org"),
            ("PHONE_NUMBER", "(415) 555-0132"),
            ("MEDICAL_RECORD_NUMBER", "MR-221100"),
        ],
    ),
    (
        "overlap-001",
        "overlap",
        "Email Sarah Johnson at sarah.johnson@example.com about the visit.",
        [("PERSON", "Sarah Johnson"), ("EMAIL_ADDRESS", "sarah.johnson@example.com")],
    ),
    (
        "overlap-002",
        "overlap",
        "Dr. Priya Nair signed the note for Priya Nair.",
        [("PERSON", "Priya Nair"), ("PERSON", "Priya Nair")],
    ),
    (
        "nopii-001",
        "no_pii",
        "The weather is mild and the clinic opens at nine.",
        [],
    ),
    (
        "nopii-002",
        "no_pii",
        "Follow the buffer protocol at pH 7.4 and record the time.",
        [],
    ),
    (
        "nopii-003",
        "no_pii",
        "The MRI suite is booked on Tuesday morning.",
        [],
    ),
    (
        "hardneg-001",
        "hard_negative",
        "Order 583921 shipped on time.",
        [],
    ),
    (
        "hardneg-002",
        "hard_negative",
        "Code MR-58392 is too short.",
        [],
    ),
    (
        "hardneg-003",
        "hard_negative",
        "Code MR-5839210 is too long.",
        [],
    ),
    (
        "hardneg-004",
        "hard_negative",
        "Serial XMR-583921 is a part number.",
        [],
    ),
    (
        "hardneg-005",
        "hard_negative",
        "Ticket PT-2048193 is too short.",
        [],
    ),
    (
        "hardneg-006",
        "hard_negative",
        "Invoice 20481937 has no patient prefix.",
        [],
    ),
    (
        "hardneg-007",
        "hard_negative",
        "Please email us through the portal rather than a personal address.",
        [],
    ),
    (
        "hardneg-008",
        "hard_negative",
        "Call the front desk during business hours.",
        [],
    ),
    (
        "long-001",
        "mixed",
        (
            "Discharge note for Alex Rivera, email alex.rivera@example.com, "
            "phone (415) 555-0132, MRN MR-909111, patient PT-88887777. "
            "Copy Sam Chen at sam.chen@example.org. Repeat MRN MR-909111."
        "hardneg-009",
        "hard_negative",
        "The lab uses MR spectroscopy, not a medical record number.",
        [],
    ),
    (
        "nopii-004",
        "no_pii",
        "Staff huddle is at eight; bring the checklist.",
        [],
    ),
    (
        ),
        [
            ("PERSON", "Alex Rivera"),
            ("EMAIL_ADDRESS", "alex.rivera@example.com"),
            ("PHONE_NUMBER", "(415) 555-0132"),
            ("MEDICAL_RECORD_NUMBER", "MR-909111"),
            ("PATIENT_ID", "PT-88887777"),
            ("PERSON", "Sam Chen"),
            ("EMAIL_ADDRESS", "sam.chen@example.org"),
            ("MEDICAL_RECORD_NUMBER", "MR-909111"),
        ],
    ),
]


def _materialize_one(
    example_id: str, category: str, text: str, mentions: list[tuple[str, str]]
) -> dict[str, Any]:
    next_from: dict[str, int] = defaultdict(int)
    entities = []
    for entity_type, surface in mentions:
        start = text.index(surface, next_from[surface])
        end = start + len(surface)
        if text[start:end] != surface:
            raise ValueError(f"{example_id}: span does not match {surface!r}")
        next_from[surface] = end
        entities.append(
            {
                "entity_type": entity_type,
                "start": start,
                "end": end,
                "text": surface,
            }
        )
    return {
        "id": example_id,
        "category": category,
        "text": text,
        "entities": entities,
    }


def materialize_dataset() -> dict[str, Any]:
    examples = [_materialize_one(*row) for row in _RAW]
    return {
        "version": 1,
        "matching_rule": "strict_span",
        "matching_rule_description": (
            "A predicted finding is a true positive only when entity_type, start, "
            "and end match a gold span exactly. Duplicate identical spans match "
            "one-to-one. Type mismatches and off-by-one offsets count as FP+FN."
        "version": 2,
        "examples": examples,
    }


def gold_spans(example: dict[str, Any]) -> list[Span]:
    return [
        Span(entity_type=e["entity_type"], start=e["start"], end=e["end"])
        for e in example["entities"]
    ]
