"""The fingerprint of a hypothesis record (step 2, task L1).

The fingerprint is the SHA-256 of one fixed text form of the record ("canonical text"):

    {"controls":[{...}, {...}], "format":"asee-record-v1", "hypothesis":{...}}

- a JSON object, keys sorted, no extra spaces, no NaN; every text quoted and escaped, so the text
  of one field can never spill into the next one, and no two different records give the same text;
- "format" names this version of the text form, so a later version cannot be mistaken for it;
- "hypothesis" holds the SEALED_HYPOTHESIS_FIELDS; "controls" the SEALED_CONTROL_FIELDS of each
  control, in the order of the list (= `position`);
- dates in UTC as ISO 8601 with microseconds, ids as lowercase text, empty as null.

Not in the fingerprint: `registered_at` and the controls' `created_at` (only known when the record
is saved, after signing; the triggers lock them and the ledger line witnesses the signing time),
the signature columns themselves, and `first_run_at` (the growing part).
"""

import hashlib
import json
import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from asee.errors import Refused
from asee.models import AseeControlEntry, AseeHypothesisControlEntry, AseeHypothesisEntry

FINGERPRINT_FORMAT = "asee-record-v1"

SEALED_HYPOTHESIS_FIELDS = (
    "id",
    "statement",
    "confirming_observation",
    "refuting_observation",
    "elicitation_budget",
    "exclusion_rule",
    "oracle_spec",
    "human_signer",
    "generator_provenance",
    "expires_at",
    "expiry_trigger",
    "target_fingerprint",
    "supersedes_id",
    "extra",
    "control_count",
)

SEALED_CONTROL_FIELDS = ("id", "kind", "content", "expected", "level", "provenance", "version", "through_model")


def _as_text_form(value):
    """One value as it appears in the canonical text. JSON values (texts, numbers, yes/no, null,
    lists, dictionaries) stay as they are; ids and dates become text."""
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat(timespec="microseconds")
    return value


def canonical_text(record) -> str:
    """The fixed text form of a record (a dictionary with the sealed fields and "controls")."""
    hypothesis = {field: _as_text_form(record[field]) for field in SEALED_HYPOTHESIS_FIELDS}
    controls = [{field: _as_text_form(control[field]) for field in SEALED_CONTROL_FIELDS} for control in record["controls"]]
    return json.dumps(
        {"format": FINGERPRINT_FORMAT, "hypothesis": hypothesis, "controls": controls},
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )


def compute_fingerprint(record) -> str:
    """SHA-256 of the canonical text, written as 64 characters 0-9 a-f."""
    return hashlib.sha256(canonical_text(record).encode("utf-8")).hexdigest()


def _as_dictionary(row) -> dict:
    return {column.name: getattr(row, column.name) for column in row.__table__.columns}


def record_from_database(engine, hypothesis_id) -> dict:
    """Read one record as it is in the file: every column of the hypothesis, and "controls" in order.

    Nothing is checked here (used by `verify` and `show`, which must be able to look at a broken
    record). Refuses (rule "hypothesis_not_found") if there is no such hypothesis.
    """
    with Session(engine) as session:
        hypothesis = session.get(AseeHypothesisEntry, hypothesis_id)
        if hypothesis is None:
            raise Refused("hypothesis_not_found", f"There is no hypothesis with the id {hypothesis_id}.")
        controls = session.scalars(
            select(AseeControlEntry)
            .join(AseeHypothesisControlEntry, AseeHypothesisControlEntry.control_id == AseeControlEntry.id)
            .where(AseeHypothesisControlEntry.hypothesis_id == hypothesis.id)
            .order_by(AseeHypothesisControlEntry.position)
        ).all()
        record = _as_dictionary(hypothesis)
        record["controls"] = [_as_dictionary(control) for control in controls]
    record["target_spec"] = stored_target_spec(engine, hypothesis_id)
    return record


def stored_target_spec(engine, hypothesis_id):
    """Step 5 (T1): the target spec a record promises, as stored in AseeTargetEntries (read raw, then as JSON); None
    when there is none (a record from before step 5). A text that is not JSON is returned as it is (so that the
    recompute check names it). Not part of the canonical text: the record holds its fingerprint, target_fingerprint."""
    import json

    try:
        with engine.connect() as connection:
            row = connection.exec_driver_sql(
                "SELECT target_spec FROM AseeTargetEntries WHERE hypothesis_id = ? ORDER BY id LIMIT 1", (str(hypothesis_id),)
            ).fetchone()
    except Exception:  # noqa: BLE001 -- a file without the step-5 table (dropped): no spec known
        return None
    if row is None:
        return None
    try:
        return json.loads(row[0]) if isinstance(row[0], str) else row[0]
    except ValueError:
        return row[0]
