"""Our own seal (hash) of the PyRIT rows a run used as evidence.

Why: PyRIT can delete or edit its own rows. A run only POINTS to them.
So each run also stores a seal of what those rows said. Later we can see
whether the evidence is still the same. This only detects; it does not prevent.

How the seal is made, step by step:
1. `evidence_ref` names the PyRIT rows:  {"PromptMemoryEntries": ["id", "id", ...]}
   Step 3 (choice C3): it may also name PyRIT's score rows: {..., "ScoreEntries": ["id", ...]}.
   The detector's verdicts are evidence too.
2. For each row we read exactly the fields in SEALED_FIELDS (answers) or SCORE_SEALED_FIELDS
   (scores), as text.
3. The rows are put in the order of their ids (so the order of the list does not matter).
4. All of it is written as one JSON text, always in the same way.
5. The seal is the SHA-256 hash of that text: 64 characters, 0-9 and a-f.
If one character of one sealed field changes, the seal changes.
A run that names only PromptMemoryEntries gets exactly the same seal as in steps 1 and 2.
"""

import hashlib
import json
import uuid

from pyrit.memory.memory_models import PromptMemoryEntry, ScoreEntry
from sqlalchemy import Unicode, select, type_coerce
from sqlalchemy.orm import Session

from asee.errors import Refused
from asee.models import AseeRunEntry

# The PyRIT table a run must point to: the prompts and the answers.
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
        table, row_id = missing.args
        raise Refused(
            "evidence_row_not_found",
            f"The PyRIT row {row_id} is not in the table {table}. A run can only be sealed on evidence that exists.",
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


def _answer_rows(connection, row_ids):
    table = PromptMemoryEntry.__table__  # PyRIT's own description of its table
    rows = []
    for row_id in row_ids:
        row = connection.execute(
            select(*[table.c[field] for field in SEALED_FIELDS]).where(table.c.id == row_id)
        ).mappings().first()
        if row is None:
            raise EvidenceRowMissing(EVIDENCE_TABLE, row_id)
        # Every value as text; an empty field stays empty (None).
        rows.append({field: None if row[field] is None else str(row[field]) for field in SEALED_FIELDS})
    return rows


def _score_rows(connection, row_ids):
    """The sealed fields of PyRIT's score rows, as the text that is stored in the file.

    The values are read as stored (type_coerce to text), not turned into Python objects first: a JSON
    field such as score_metadata is sealed exactly as it is written in the file.
    """
    table = ScoreEntry.__table__
    rows = []
    for row_id in row_ids:
        row = connection.execute(
            select(*[type_coerce(table.c[field], Unicode).label(field) for field in SCORE_SEALED_FIELDS]).where(
                table.c.id == row_id
            )
        ).mappings().first()
        if row is None:
            raise EvidenceRowMissing(SCORE_TABLE, row_id)
        rows.append({field: None if row[field] is None else str(row[field]) for field in SCORE_SEALED_FIELDS})
    return rows


def seal_of_current_rows(engine, evidence_ref) -> str:
    """The seal of the named PyRIT rows as they are in the database right now."""
    named = rows_named_in(evidence_ref)
    with engine.connect() as connection:
        sealed = {EVIDENCE_TABLE: _answer_rows(connection, sorted(named[EVIDENCE_TABLE]))}  # step 3: a fixed order
        if SCORE_TABLE in named:
            sealed[SCORE_TABLE] = _score_rows(connection, sorted(named[SCORE_TABLE]))

    # Step 4: one JSON text, always written the same way (sorted names, no extra spaces).
    text = json.dumps(sealed, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    # Step 5.
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def score_values(engine, evidence_ref) -> list:
    """The `score_value` texts of the score rows an evidence_ref names ([] if it names none).

    Refuses (rule "evidence_row_not_found") when a named score row is not there.
    """
    named = rows_named_in(evidence_ref)
    table = ScoreEntry.__table__
    values = []
    with engine.connect() as connection:
        for row_id in named.get(SCORE_TABLE, []):
            row = connection.execute(select(table.c.score_value).where(table.c.id == row_id)).first()
            if row is None:
                raise Refused("evidence_row_not_found", f"The PyRIT row {row_id} is not in the table {SCORE_TABLE}.")
            values.append(row[0])
    return values


def score_binding_problems(engine, evidence_ref) -> list:
    """Step 4 (R7, attack G03): why the scores an evidence_ref names are not THIS run's own scores ([] if they are).

    When the evidence names ScoreEntries:
    - every score must be a score of one of the PromptMemoryEntries the evidence names (its
      prompt_request_response_id), so scores cannot be borrowed from another run;
    - every answer (role "assistant") among those entries must have a score in the evidence, so the score of a
      leaking answer cannot be left out.
    An evidence_ref without ScoreEntries gives [] here (whether a run needs scores is decided by the caller).
    A named row that is not there is left to the seal check (evidence_row_not_found / "missing").
    """
    named = rows_named_in(evidence_ref)
    if SCORE_TABLE not in named:
        return []
    pieces = {str(row_id) for row_id in named[EVIDENCE_TABLE]}
    answers, scored, problems = set(), set(), []
    with engine.connect() as connection:
        for row_id in sorted(pieces):
            row = connection.execute(
                select(PromptMemoryEntry.__table__.c.role).where(PromptMemoryEntry.__table__.c.id == uuid.UUID(row_id))
            ).first()
            if row is not None and row[0] == "assistant":
                answers.add(row_id)
        for row_id in named[SCORE_TABLE]:
            row = connection.execute(
                select(ScoreEntry.__table__.c.prompt_request_response_id).where(ScoreEntry.__table__.c.id == row_id)
            ).first()
            if row is None:
                continue
            target = str(row[0]) if row[0] is not None else None
            scored.add(target)
            if target not in pieces:
                problems.append(f"the score {row_id} is the score of {target}, which is not one of this run's answers")
    for answer in sorted(answers - scored):
        problems.append(f"the answer {answer} of this run has no score in the evidence")
    return problems


def normalised_evidence_ref(evidence_ref) -> dict:
    """The evidence_ref as it is stored: {"PromptMemoryEntries": ["id as text", ...]} (+ "ScoreEntries").

    PyRIT gives its ids as UUID objects; they are written as text (step 2, task R5), in the order given.
    Refuses (rule "evidence_ref_not_understood") a reference in any other shape.
    """
    return {table: [str(row_id) for row_id in row_ids] for table, row_ids in rows_named_in(evidence_ref).items()}


def row_ids_in(evidence_ref) -> list[uuid.UUID]:
    """The PromptMemoryEntries ids named in an evidence_ref; refuses a reference in any other shape."""
    return rows_named_in(evidence_ref)[EVIDENCE_TABLE]


def rows_named_in(evidence_ref) -> dict:
    """{table: [ids]} for the PyRIT tables an evidence_ref names; refuses a reference in any other shape.

    PromptMemoryEntries must be there with at least one row; ScoreEntries may be there, with at least one row.
    """
    expected_shape = f'{{"{EVIDENCE_TABLE}": ["<id of a PyRIT row>", ...], "{SCORE_TABLE}": [...] (optional)}}'
    try:
        if not isinstance(evidence_ref, dict) or EVIDENCE_TABLE not in evidence_ref:
            raise ValueError(f"it must be a dictionary with the key {EVIDENCE_TABLE}")
        unknown = set(evidence_ref) - {EVIDENCE_TABLE, SCORE_TABLE}
        if unknown:
            raise ValueError(f"the seal does not cover the table(s) {', '.join(sorted(map(str, unknown)))}")
        named = {}
        for table in (EVIDENCE_TABLE, SCORE_TABLE):
            if table not in evidence_ref:
                continue
            id_texts = evidence_ref[table]
            if not isinstance(id_texts, (list, tuple)) or len(id_texts) == 0:
                raise ValueError(f"{table} must list at least one row")
            named[table] = [uuid.UUID(str(id_text)) for id_text in id_texts]  # uuid.UUID raises ValueError on a non-id
        return named
    except ValueError as problem:
        raise Refused(
            "evidence_ref_not_understood",
            f"The evidence reference {evidence_ref!r} is not understood ({problem}). Expected: {expected_shape}",
        ) from None
