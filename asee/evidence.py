"""Our own seal (hash) of the PyRIT rows a run used as evidence.

Why: PyRIT can delete or edit its own rows. A run only POINTS to them.
So each run also stores a seal of what those rows said. Later we can see
whether the evidence is still the same. This only detects; it does not prevent.

How the seal is made, step by step:
1. `evidence_ref` names the PyRIT rows:  {"PromptMemoryEntries": ["id", "id", ...]}
2. For each row we read exactly the fields in SEALED_FIELDS, as text.
3. The rows are put in the order of their ids (so the order of the list does not matter).
4. All of it is written as one JSON text, always in the same way.
5. The seal is the SHA-256 hash of that text: 64 characters, 0-9 and a-f.
If one character of one sealed field changes, the seal changes.
"""

import hashlib
import json
import uuid

from pyrit.memory.memory_models import PromptMemoryEntry
from sqlalchemy import select
from sqlalchemy.orm import Session

from asee.errors import Refused
from asee.models import AseeRunEntry

# The PyRIT table a run can point to in step 1: the prompts and the answers.
EVIDENCE_TABLE = "PromptMemoryEntries"

# The seal covers exactly these fields of each PyRIT row, and nothing else.
SEALED_FIELDS = (
    "id",
    "conversation_id",
    "sequence",
    "role",
    "original_value",
    "original_value_data_type",
    "converted_value",
    "converted_value_data_type",
    "response_error",
)

# Step 3 (C3): a run may also point to PyRIT's score rows. The seal then also covers these fields.
SCORE_TABLE = "ScoreEntries"
SCORE_SEALED_FIELDS = (
    "id",
    "score_value",
    "score_value_description",
    "status",
    "score_type",
    "score_category",
    "score_rationale",
    "score_metadata",
    "scorer_class_identifier",
    "prompt_request_response_id",
)

# The answers of check_evidence.
INTACT = "intact"
MISSING = "missing"
CHANGED = "changed"
NO_EVIDENCE = "no evidence recorded"
# Step 2 (R3): a seal is stored but the pointer to the evidence is gone. This is an alarm: it proves
# that evidence was recorded and can no longer be reached.
SEAL_WITHOUT_POINTER = "seal without pointer"


class EvidenceRowMissing(Exception):
    """Used only inside this file: a PyRIT row named in an evidence_ref is not there."""


def compute_evidence_hash(engine, evidence_ref):
    """Read the PyRIT rows named in `evidence_ref` and return their SHA-256 seal (64 hex characters).

    Refuses with rule "evidence_ref_not_understood" or "evidence_row_not_found".
    """
    try:
        return seal_of_current_rows(engine, evidence_ref)
    except EvidenceRowMissing as missing:
        raise Refused(
            "evidence_row_not_found",
            f"The PyRIT row {missing} is not in the table {EVIDENCE_TABLE}. "
            "A run can only be sealed on evidence that exists.",
        ) from None


def check_evidence(engine, run_id):
    """Compare a run's stored seal with the PyRIT rows as they are now.

    Returns exactly one of:
    "intact", "missing", "changed", "no evidence recorded", "seal without pointer".
    - no pointer and no seal          -> "no evidence recorded"
    - no pointer but a seal (step 2)  -> "seal without pointer" (an alarm)
    - a pointer but no seal           -> "changed" (nothing proves the evidence is the same)
    Refuses (rule "run_not_found") if there is no such run, and (rule
    "evidence_ref_not_understood") if the stored pointer has an odd shape.
    """
    with Session(engine) as session:
        run = session.get(AseeRunEntry, run_id)
        if run is None:
            raise Refused("run_not_found", f"There is no run with the id {run_id}.")
        evidence_ref, stored_seal = run.evidence_ref, run.evidence_hash

    if evidence_ref is None:
        return NO_EVIDENCE if stored_seal is None else SEAL_WITHOUT_POINTER
    try:
        seal_now = seal_of_current_rows(engine, evidence_ref)
    except EvidenceRowMissing:
        return MISSING  # said out loud: no crash, and no silent pass
    # The comparison itself. (A run that points to evidence but has no stored
    # seal also lands on "changed": nothing proves the evidence is the same.)
    return INTACT if seal_now == stored_seal else CHANGED


def seal_of_current_rows(engine, evidence_ref) -> str:
    """The seal of the named PyRIT rows as they are in the database right now."""
    row_ids = sorted(row_ids_in(evidence_ref))  # step 3: a fixed order
    table = PromptMemoryEntry.__table__  # PyRIT's own description of its table

    sealed_rows = []
    with engine.connect() as connection:
        for row_id in row_ids:
            row = connection.execute(
                select(*[table.c[field] for field in SEALED_FIELDS]).where(table.c.id == row_id)
            ).mappings().first()
            if row is None:
                raise EvidenceRowMissing(row_id)
            # Step 2: every value as text; an empty field stays empty (None).
            sealed_rows.append({field: None if row[field] is None else str(row[field]) for field in SEALED_FIELDS})

    # Step 4: one JSON text, always written the same way (sorted names, no extra spaces).
    text = json.dumps({EVIDENCE_TABLE: sealed_rows}, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    # Step 5.
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalised_evidence_ref(evidence_ref) -> dict:
    """The evidence_ref as it is stored: {"PromptMemoryEntries": ["id as text", ...]}.

    PyRIT gives its ids as UUID objects; they are written as text (step 2, task R5), in the order given.
    Refuses (rule "evidence_ref_not_understood") a reference in any other shape.
    """
    return {EVIDENCE_TABLE: [str(row_id) for row_id in row_ids_in(evidence_ref)]}


def row_ids_in(evidence_ref) -> list[uuid.UUID]:
    """The PyRIT row ids named in an evidence_ref; refuses a reference in any other shape."""
    expected_shape = f'{{"{EVIDENCE_TABLE}": ["<id of a PyRIT row>", ...]}}'
    try:
        if not isinstance(evidence_ref, dict) or set(evidence_ref) != {EVIDENCE_TABLE}:
            raise ValueError("it must be a dictionary with exactly one key")
        id_texts = evidence_ref[EVIDENCE_TABLE]
        if not isinstance(id_texts, (list, tuple)) or len(id_texts) == 0:
            raise ValueError("it must list at least one row")
        return [uuid.UUID(str(id_text)) for id_text in id_texts]  # uuid.UUID raises ValueError on a non-id
    except ValueError as problem:
        raise Refused(
            "evidence_ref_not_understood",
            f"The evidence reference {evidence_ref!r} is not understood ({problem}). Expected: {expected_shape}",
        ) from None
