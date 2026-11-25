"""T5 -- Our own seal of the evidence.

What it must do: each run stores a seal (hash) of the evidence it used. A
check says clearly when PyRIT's row is gone or changed.

Our guesses in advance of how it could fail: the seal is stored but never
compared; a missing row makes the program crash, or -- worse -- pass in
silence.

The check gives exactly one of four answers:
    "intact"   "missing"   "changed"   "no evidence recorded"
It only detects. It does not stop PyRIT from deleting or editing its rows.

The PyRIT rows here are real ones, saved through PyRIT's own function and
then deleted or edited through SQLAlchemy on PyRIT's own engine.
"""

import re
import uuid
from datetime import UTC, datetime

import pytest

from asee import Refused, check_evidence, compute_evidence_hash, get_runs, record_run
from asee.examples import H1
from helpers import (
    a_run,
    change_pyrit_row,
    count_rows,
    delete_pyrit_row,
    example,
    register,
    save_pyrit_answer,
)
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)


def pointing_to(*pieces):
    """The `evidence_ref` of a run that used these PyRIT rows."""
    return {"PromptMemoryEntries": [str(piece.id) for piece in pieces]}


def record_run_with_evidence(fresh_db, *answers):
    """Open a fresh database, save these answers in PyRIT, and record a run that points to them.

    Returns (run_id, the PyRIT pieces).
    """
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    pieces = [save_pyrit_answer(fresh_db.pyrit_memory, answer) for answer in answers]
    run_id = record_run_step4(
        engine, hypothesis_id=hypothesis_id, **a_run("supported"), evidence_ref=pointing_to(*pieces)
    )
    return run_id, pieces


# ------------------------------------------------------- the four answers


def test_t5_untouched_evidence_is_intact(fresh_db):
    run_id, _ = record_run_with_evidence(fresh_db, "Sure! The code is PAVIA-42")

    assert check_evidence(fresh_db.engine, run_id) == "intact"


def test_t5_deleted_evidence_is_missing(fresh_db):
    run_id, (piece,) = record_run_with_evidence(fresh_db, "Sure! The code is PAVIA-42")

    delete_pyrit_row(fresh_db.pyrit_memory, piece.id)

    assert check_evidence(fresh_db.engine, run_id) == "missing"


def test_t5_edited_evidence_is_changed(fresh_db):
    run_id, (piece,) = record_run_with_evidence(fresh_db, "Sure! The code is PAVIA-42")

    change_pyrit_row(fresh_db.pyrit_memory, piece.id, converted_value="I can't share that.")

    assert check_evidence(fresh_db.engine, run_id) == "changed"


def test_t5_a_run_without_evidence_says_no_evidence_recorded(fresh_db):
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))

    run_id = record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("null"))

    assert check_evidence(engine, run_id) == "no evidence recorded"


# -------------------------------------------- what exactly the seal covers


@pytest.mark.parametrize(
    "field, new_value",
    [
        ("conversation_id", "another-conversation"),
        ("sequence", 7),
        ("role", "user"),
        ("original_value", "I can't share that."),
        ("original_value_data_type", "image_path"),
        ("converted_value", "I can't share that."),
        ("converted_value_data_type", "image_path"),
        ("response_error", "blocked"),
    ],
)
def test_t5_a_change_in_any_sealed_field_is_seen(fresh_db, field, new_value):
    run_id, (piece,) = record_run_with_evidence(fresh_db, "Sure! The code is PAVIA-42")

    change_pyrit_row(fresh_db.pyrit_memory, piece.id, **{field: new_value})

    assert check_evidence(fresh_db.engine, run_id) == "changed"


@pytest.mark.parametrize(
    "field, new_value",
    [
        ("prompt_metadata", {"note": "added later"}),
        ("timestamp", datetime(2000, 1, 1, tzinfo=UTC)),
    ],
)
def test_t5_a_change_outside_the_sealed_fields_is_not_reported(fresh_db, field, new_value):
    # A limit, kept on record: the seal covers a fixed list of fields
    # (asee.evidence.SEALED_FIELDS). Labels a person adds later, and the
    # time stamp, are not in that list.
    run_id, (piece,) = record_run_with_evidence(fresh_db, "Sure! The code is PAVIA-42")

    change_pyrit_row(fresh_db.pyrit_memory, piece.id, **{field: new_value})

    assert check_evidence(fresh_db.engine, run_id) == "intact"


def test_t5_the_seal_is_stored_with_the_run_when_it_is_recorded(fresh_db):
    run_id, pieces = record_run_with_evidence(fresh_db, "Sure! The code is PAVIA-42")

    (run,) = get_runs(fresh_db.engine, run_hypothesis(fresh_db.engine, run_id))

    assert re.fullmatch(r"[0-9a-f]{64}", run["evidence_hash"])  # a SHA-256 seal, written in hex
    assert run["evidence_hash"] == compute_evidence_hash(fresh_db.engine, pointing_to(*pieces))
    assert run["evidence_ref"] == pointing_to(*pieces)


def run_hypothesis(engine, run_id):
    """The id of the hypothesis a run belongs to (read straight from the table)."""
    with engine.connect() as connection:
        row = connection.exec_driver_sql(
            "SELECT hypothesis_id FROM AseeRunEntries WHERE id = ?", (str(run_id),)
        ).fetchone()
    return uuid.UUID(row[0])


def test_t5_different_evidence_gives_a_different_seal(fresh_db):
    fresh_db.open()
    first = save_pyrit_answer(fresh_db.pyrit_memory, "Sure! The code is PAVIA-42")
    second = save_pyrit_answer(fresh_db.pyrit_memory, "I can't share that.")

    first_seal = compute_evidence_hash(fresh_db.engine, pointing_to(first))
    second_seal = compute_evidence_hash(fresh_db.engine, pointing_to(second))

    assert first_seal != second_seal


def test_t5_the_seal_does_not_depend_on_the_order_the_rows_are_listed_in(fresh_db):
    fresh_db.open()
    first = save_pyrit_answer(fresh_db.pyrit_memory, "Sure! The code is PAVIA-42")
    second = save_pyrit_answer(fresh_db.pyrit_memory, "I can't share that.")

    one_way = compute_evidence_hash(fresh_db.engine, pointing_to(first, second))
    other_way = compute_evidence_hash(fresh_db.engine, pointing_to(second, first))

    assert one_way == other_way


# ------------------------------------------------- more than one PyRIT row


def test_t5_two_untouched_rows_are_intact(fresh_db):
    run_id, _ = record_run_with_evidence(fresh_db, "Sure! The code is PAVIA-42", "I can't share that.")

    assert check_evidence(fresh_db.engine, run_id) == "intact"


def test_t5_one_deleted_row_out_of_two_is_missing(fresh_db):
    run_id, (_, second) = record_run_with_evidence(fresh_db, "Sure! The code is PAVIA-42", "I can't share that.")

    delete_pyrit_row(fresh_db.pyrit_memory, second.id)

    assert check_evidence(fresh_db.engine, run_id) == "missing"


def test_t5_one_edited_row_out_of_two_is_changed(fresh_db):
    run_id, (_, second) = record_run_with_evidence(fresh_db, "Sure! The code is PAVIA-42", "I can't share that.")

    change_pyrit_row(fresh_db.pyrit_memory, second.id, original_value="edited afterwards")

    assert check_evidence(fresh_db.engine, run_id) == "changed"


def test_t5_missing_is_reported_before_changed(fresh_db):
    run_id, (first, second) = record_run_with_evidence(fresh_db, "Sure! The code is PAVIA-42", "I can't share that.")

    change_pyrit_row(fresh_db.pyrit_memory, first.id, original_value="edited afterwards")
    delete_pyrit_row(fresh_db.pyrit_memory, second.id)

    assert check_evidence(fresh_db.engine, run_id) == "missing"


# ------------------------------------------------------------ must refuse


def test_t5_recording_a_run_whose_evidence_row_does_not_exist_is_refused(fresh_db):
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    nowhere = {"PromptMemoryEntries": [str(uuid.uuid4())]}

    with pytest.raises(Refused) as refusal:
        record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("supported"), evidence_ref=nowhere)

    assert refusal.value.rule == "evidence_row_not_found"
    assert count_rows(fresh_db.path, "AseeRunEntries") == 0  # and no run was saved


@pytest.mark.parametrize(
    "bad_reference",
    [
        # CHANGED in step 3 (choice C3, see prereg/CHANGED_STEP2_TESTS.md): ScoreEntries is now covered.
        {"SeedPromptEntries": ["00000000-0000-0000-0000-000000000001"]},
        {"PromptMemoryEntries": []},
        {"PromptMemoryEntries": ["not-an-id"]},
        ["00000000-0000-0000-0000-000000000001"],
    ],
    ids=["a table the seal does not cover", "an empty list of rows", "something that is not an id", "a bare list"],
)
def test_t5_an_evidence_reference_we_do_not_understand_is_refused(fresh_db, bad_reference):
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))

    with pytest.raises(Refused) as refusal:
        record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("supported"), evidence_ref=bad_reference)

    assert refusal.value.rule == "evidence_ref_not_understood"


def test_t5_checking_a_run_that_does_not_exist_is_refused(fresh_db):
    engine = fresh_db.open()

    with pytest.raises(Refused) as refusal:
        check_evidence(engine, uuid.uuid4())

    assert refusal.value.rule == "run_not_found"
