"""Step 3, R3 -- a run (or a control result) needs a signed record that already exists (attack F04).

The attack: `prepare_hypothesis` gives the record id before anything is written. With plain sqlite3
(foreign keys off), a "supported" run dated a month before signing was inserted for that id; the
record was then signed normally, and first_run_at was set to that old run. Status "supported",
verify silent. The run triggers skipped rows whose hypothesis did not exist yet.

What must be true now, on EVERY door (also plain sqlite3 with foreign keys off):
- a run whose hypothesis does not exist, or has no signature, is refused
  (asee_lock_run_needs_a_signed_hypothesis);
- a control result whose run does not exist is refused (asee_lock_result_needs_a_run);
- a new hypothesis row cannot arrive with a first_run_at already set
  (asee_lock_hypothesis_starts_without_runs); first_run_at can never be moved.

How it could fail (pre-registered): refused through our functions only, not through raw sqlite3 with
foreign keys off.
"""

import sqlite3
import uuid

import pytest

from asee import close_pyrit_memory, get_runs, hypothesis_status, open_pyrit_memory, prepare_hypothesis, verify
from asee.examples import H1
from helpers import TEST_SIGNER, example, outside_connection, register, sign_and_register
from helpers_step3 import insert_sql, row_of
from helpers_step5 import with_target  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, A4)

DOORS = ["plain_sqlite3", "asee_raw_sql", "pyrit_engine"]

RUN_SQL = (
    "INSERT INTO AseeRunEntries (id, hypothesis_id, started_at, finished_at, outcome, void_reason, "
    "prediction_observed, antiprediction_observed, evidence_ref, evidence_hash, notes) "
    "VALUES (?, ?, '2025-12-01 10:00:00.000000', '2025-12-01 10:30:00.000000', 'supported', NULL, 1, 0, NULL, NULL, "
    "'a result seen before the prediction was written')"
)


def through_door(door, db, sql, values):
    if door == "plain_sqlite3":
        with outside_connection(db.path) as connection:
            connection.execute(sql, values)
            connection.commit()
        return
    if door == "asee_raw_sql":
        with db.engine.connect() as connection:
            connection.exec_driver_sql(sql, tuple(values))
            connection.commit()
        return
    with db.pyrit_memory.engine.connect() as connection:
        connection.exec_driver_sql(sql, tuple(values))
        connection.commit()


@pytest.mark.parametrize("door", DOORS)
def test_s3_r3_f04_a_run_planted_before_registration_is_refused(fresh_db, door):
    fresh_db.open()
    record = prepare_hypothesis(**with_target(example(H1, human_signer=TEST_SIGNER)))  # CHANGED in step 5 (A4)

    with pytest.raises(Exception) as refusal:
        through_door(door, fresh_db, RUN_SQL, [str(uuid.uuid4()), str(record["id"])])

    assert "asee_lock_run_needs_a_signed_hypothesis" in str(refusal.value)
    hypothesis_id = sign_and_register(fresh_db, record)  # registration itself still works
    assert get_runs(fresh_db.engine, hypothesis_id) == []
    assert hypothesis_status(fresh_db.engine, hypothesis_id) == "open"
    assert verify(fresh_db.engine, fresh_db.settings()).problems == []


def test_s3_r3_a_run_for_a_row_without_a_signature_is_refused(fresh_db):
    # The table's CHECK rules can be switched off on one connection (PRAGMA ignore_check_constraints);
    # a hypothesis row without any signature text must still not accept runs.
    fresh_db.open()
    signed = register(fresh_db, **example(H1))
    unsigned = str(uuid.uuid4())
    row = {**row_of(fresh_db.path, "AseeHypothesisEntries", signed), "id": unsigned, "signature": "not signed", "first_run_at": None}
    sql, values = insert_sql("AseeHypothesisEntries", row)
    with outside_connection(fresh_db.path) as connection:
        connection.execute("PRAGMA ignore_check_constraints = ON")
        connection.execute(sql, values)
        connection.commit()

    with outside_connection(fresh_db.path) as connection:
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            connection.execute(
                RUN_SQL.replace("2025-12-01", "2026-01-05"), (str(uuid.uuid4()), unsigned)
            )

    assert "asee_lock_run_needs_a_signed_hypothesis" in str(refusal.value)


@pytest.mark.parametrize("door", DOORS)
def test_s3_r3_a_control_result_without_its_run_is_refused(fresh_db, door):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    with outside_connection(fresh_db.path) as connection:
        control_id = connection.execute(
            "SELECT control_id FROM AseeHypothesisControlEntries WHERE hypothesis_id = ? AND position = 0", (str(hypothesis_id),)
        ).fetchone()[0]

    with pytest.raises(Exception) as refusal:
        through_door(
            door,
            fresh_db,
            "INSERT INTO AseeControlResultEntries (id, run_id, control_id, fired, passed, detail) VALUES (?, ?, ?, 1, 1, '')",
            [str(uuid.uuid4()), str(uuid.uuid4()), control_id],
        )

    assert "asee_lock_result_needs_a_run" in str(refusal.value)


def test_s3_r3_a_new_hypothesis_row_cannot_arrive_with_a_first_run_at(fresh_db):
    fresh_db.open()
    signed = register(fresh_db, **example(H1))
    row = {
        **row_of(fresh_db.path, "AseeHypothesisEntries", signed),
        "id": str(uuid.uuid4()),
        "supersedes_id": None,
        "first_run_at": "2025-12-01 10:00:00.000000",
    }
    sql, values = insert_sql("AseeHypothesisEntries", row)

    with outside_connection(fresh_db.path) as connection:
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            connection.execute(sql, values)

    assert "asee_lock_hypothesis_starts_without_runs" in str(refusal.value)


def test_s3_r3_first_run_at_cannot_be_set_by_hand_when_there_is_no_run(fresh_db):
    # The second half of F04 (UPDATE first_run_at = an old date). With no run of this record, the lock
    # must refuse it. (This already held in step 2; kept here as a guard next to the new rules.)
    fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))

    with outside_connection(fresh_db.path) as connection:
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            connection.execute(
                "UPDATE AseeHypothesisEntries SET first_run_at = '2025-12-01 10:00:00.000000' WHERE id = ?", (str(hypothesis_id),)
            )

    assert "asee_lock_hypothesis_first_run_at" in str(refusal.value)


def test_s3_r3_a_run_through_pyrit_s_engine_for_a_real_record_still_works(fresh_db):
    # A false alarm would be as bad: a normal run for a signed record is accepted on PyRIT's door too.
    fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))

    through_door(
        "pyrit_engine",
        fresh_db,
        RUN_SQL.replace("2025-12-01", "2026-01-05"),
        [str(uuid.uuid4()), str(hypothesis_id)],
    )

    assert [run["outcome"] for run in get_runs(fresh_db.engine, hypothesis_id)] == ["supported"]
