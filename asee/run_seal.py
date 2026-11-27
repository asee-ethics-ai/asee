"""The seal of a run and its control results (step 4, task R4).

Why: the lock refuses changes to runs and results, but the owner of the file can still go around it (attack
G05: a REPLACE through a UNIQUE index added for a moment deletes a row without firing any trigger; a results
table can be dropped and made again with the same SQL; the CHECK rules can be switched off for one
connection). So each run also gets a WITNESS outside the file: a ledger line, committed when the run is
recorded, holding the run's id and this seal. `verify` recomputes the seal and compares.

Step 5: a run that has a run-target row (the target it used, the environment, the provenance of its answers, the
pipeline check; asee.models.AseeRunTargetEntry) is sealed as "asee-run-v2": the same text with "format": "asee-run-v2"
and "target": {RUN_TARGET_SEALED_FIELDS as stored}. A run without one keeps "asee-run-v1", so step-4 runs keep their
seals.

The seal is the SHA-256 of one JSON text:
    {"format": "asee-run-v1",
     "results": [{<RESULT_SEALED_FIELDS of each result>}, ...],   ordered by control_id, then id
     "run": {<RUN_SEALED_FIELDS>}}
keys sorted, no spaces. Every value is read AS STORED (raw SQL: texts, whole numbers, empty), not turned into
Python objects first, so a change of stored type (1 -> '1') or of the JSON text of evidence_ref changes it.
"""

import hashlib
import json

RUN_SEAL_FORMAT = "asee-run-v1"
RUN_SEALED_FIELDS = (
    "id",
    "hypothesis_id",
    "started_at",
    "finished_at",
    "outcome",
    "void_reason",
    "prediction_observed",
    "antiprediction_observed",
    "evidence_ref",
    "evidence_hash",
    "notes",
    "detector_fingerprint",
)
RESULT_SEALED_FIELDS = ("id", "run_id", "control_id", "fired", "passed", "detail")
# Step 5 (T2, C2, C4): a run that has a run-target row is sealed with it, as "asee-run-v2".
RUN_SEAL_FORMAT_V2 = "asee-run-v2"
RUN_TARGET_SEALED_FIELDS = ("id", "run_id", "target_spec", "target_fingerprint", "environment", "provenance", "pipeline_check")


def _plain(value):
    """A stored value as it goes into the JSON text (bytes, which SQLite can hold too, as hex)."""
    return value.hex() if isinstance(value, bytes) else value


def run_seal(connection, run_id) -> str | None:
    """The seal of the run `run_id` and its results as they are stored now (None if there is no such run).

    connection -- a SQLAlchemy connection (or a session's connection, inside the transaction that writes the run)
    """
    run_id = str(run_id)
    row = connection.exec_driver_sql(
        f"SELECT {', '.join(RUN_SEALED_FIELDS)} FROM AseeRunEntries WHERE id = ?", (run_id,)
    ).fetchone()
    if row is None:
        return None
    results = connection.exec_driver_sql(
        f"SELECT {', '.join(RESULT_SEALED_FIELDS)} FROM AseeControlResultEntries WHERE run_id = ?", (run_id,)
    ).fetchall()
    sealed = {
        "format": RUN_SEAL_FORMAT,
        "run": {name: _plain(value) for name, value in zip(RUN_SEALED_FIELDS, row, strict=True)},
        "results": sorted(
            ({name: _plain(value) for name, value in zip(RESULT_SEALED_FIELDS, result, strict=True)} for result in results),
            key=lambda result: (str(result["control_id"]), str(result["id"])),
        ),
    }
    # Step 5: the target the run really used, the environment, the provenance and the pipeline check (as stored).
    try:
        targets = connection.exec_driver_sql(
            f"SELECT {', '.join(RUN_TARGET_SEALED_FIELDS)} FROM AseeRunTargetEntries WHERE run_id = ?", (run_id,)
        ).fetchall()
    except Exception:  # noqa: BLE001 -- a file without the step-5 table (dropped): the run is sealed without it, so verify sees it
        targets = []
    if targets:
        rows = sorted(({name: _plain(value) for name, value in zip(RUN_TARGET_SEALED_FIELDS, row, strict=True)} for row in targets),
                      key=lambda row: str(row["id"]))  # fmt: skip
        sealed["format"] = RUN_SEAL_FORMAT_V2
        sealed["target"] = rows[0] if len(rows) == 1 else rows
    text = json.dumps(sealed, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False, default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
