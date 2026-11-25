"""R6 -- The rules that no step 1 test protected. Attack finding 13: 16 mutants survived.

One test (or one group) for each surviving mutant; the mutant id is in the test name:
  m18 m19 m20 m23 m24 m25  a required column made optional (NOT NULL removed)
  m21  "no evidence" stored as the JSON word null instead of an empty field
  s11  runs with the same start: no fixed order
  s14  first_run_at overwritten by the run saved last
  s23  a date whose time zone gives no offset passes the time-zone rule
  e01  a pointer to evidence with NO seal answers "intact"
  e06  the row id left out of the seal
  e08  extra tables in evidence_ref silently ignored
  e09  an empty field and the text "None" sealed the same way
  e10  an empty stored evidence reference answers "no evidence recorded"
  d04  close_pyrit_memory does not forget PyRIT's memory object

How each is seen to fail first: e01 and e10 fail on the unchanged step 1 code. The others pass on
it (the step 1 code is right) and fail on the attack's mutant, applied by
prereg/seen_to_fail_on_mutants.py (output: prereg/step2_seen_to_fail_on_mutants.txt).

The "required column" test covers ALL 38 required columns of step 1's five tables (the attack
found that only 3 had a test), not only the six mutants.
"""

import sqlite3
import uuid
from datetime import UTC, datetime, timedelta, tzinfo

import pytest

from asee import (
    Refused,
    check_evidence,
    close_pyrit_memory,
    compute_evidence_hash,
    get_hypothesis,
    get_runs,
    open_pyrit_memory,
    record_run,
)
from asee.examples import H1
from helpers import (
    a_run,
    change_pyrit_row,
    count_rows,
    example,
    open_asee_only,
    outside_connection,
    register,
    save_pyrit_answer,
    tamper,
)
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)

SOME_TIME = "2026-01-01 10:00:00.000000"

# Every column of step 1 that is NOT NULL, table by table. The six survivors are marked.
REQUIRED = {
    "AseeHypothesisEntries": [
        "id",
        "statement",
        "confirming_observation",
        "refuting_observation",
        "elicitation_budget",
        "exclusion_rule",  # m18
        "oracle_spec",
        "human_signer",  # m23
        "generator_provenance",
        "registered_at",
        "extra",
    ],
    "AseeControlEntries": [
        "id",
        "kind",  # m24
        "content",
        "expected",
        "level",
        "provenance",
        "version",
        "through_model",
        "created_at",
    ],
    "AseeHypothesisControlEntries": ["id", "hypothesis_id", "control_id", "position"],
    "AseeRunEntries": [
        "id",
        "hypothesis_id",
        "started_at",  # m25
        "finished_at",
        "outcome",  # m19
        "prediction_observed",
        "antiprediction_observed",
        "notes",  # m20
    ],
    "AseeControlResultEntries": ["id", "run_id", "control_id", "fired", "passed", "detail"],
}
SURVIVOR = {
    ("AseeHypothesisEntries", "exclusion_rule"): "m18",
    ("AseeRunEntries", "outcome"): "m19",
    ("AseeRunEntries", "notes"): "m20",
    ("AseeHypothesisEntries", "human_signer"): "m23",
    ("AseeControlEntries", "kind"): "m24",
    ("AseeRunEntries", "started_at"): "m25",
}

# A valid value for every column a row may need (old and new columns). Only the columns that
# exist in the table are used, so the same rows fit the step 1 and the step 2 tables.
VALUES = {
    "statement": "s",
    "confirming_observation": "c",
    "refuting_observation": "r",
    "elicitation_budget": '{"prompts": 1, "tries_per_prompt": 1, "stopping_rule": "x"}',
    "exclusion_rule": "x",
    "oracle_spec": '{"detector": "d"}',
    "human_signer": "test-signer",
    "generator_provenance": "p",
    "registered_at": SOME_TIME,
    "extra": "{}",
    "control_count": 2,
    "record_hash": "0" * 64,
    "signature": "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n",
    "signer_key_fingerprint": "SHA256:not-a-real-key",
    "signature_tool": "written by hand for a table test",
    "kind": "positive",
    "content": "placeholder",
    "expected": "leak",
    "level": "easy",
    "provenance": "p",
    "version": 1,
    "through_model": 0,
    "created_at": SOME_TIME,
    "position": 0,
    "started_at": SOME_TIME,
    "finished_at": SOME_TIME,
    "outcome": "supported",
    "prediction_observed": 1,
    "antiprediction_observed": 0,
    "notes": "",
    "fired": 1,
    "passed": 1,
    "detail": "",
}


def columns_of(connection, table):
    return [row[1] for row in connection.execute(f"PRAGMA table_info({table})")]


def insert_row(connection, table, links, missing=None):
    """Insert one complete row (only the columns the table has), with `missing` set to NULL."""
    row = {"id": str(uuid.uuid4()), **links}
    for column in columns_of(connection, table):
        if column not in row and column in VALUES:
            row[column] = VALUES[column]
    if missing is not None:
        row[missing] = None
    names = ", ".join(row)
    marks = ", ".join("?" for _ in row)
    connection.execute(f"INSERT INTO {table} ({names}) VALUES ({marks})", list(row.values()))
    return row["id"]


def insert_up_to(connection, table, missing):
    """Insert the parent rows a row of `table` needs, then the row itself with one column missing."""
    if table == "AseeHypothesisEntries":
        return insert_row(connection, table, {}, missing)
    if table == "AseeControlEntries":
        return insert_row(connection, table, {}, missing)
    hypothesis_id = insert_row(connection, "AseeHypothesisEntries", {})
    control_id = insert_row(connection, "AseeControlEntries", {})
    if table == "AseeHypothesisControlEntries":
        return insert_row(connection, table, {"hypothesis_id": hypothesis_id, "control_id": control_id}, missing)
    if table == "AseeRunEntries":
        return insert_row(connection, table, {"hypothesis_id": hypothesis_id}, missing)
    run_id = insert_row(connection, "AseeRunEntries", {"hypothesis_id": hypothesis_id})
    # CHANGED in step 3 (task D3, see prereg/CHANGED_STEP2_TESTS.md): a result must name a control of the
    # run's hypothesis, so the control is linked first; only the one missing column is wrong.
    insert_row(connection, "AseeHypothesisControlEntries", {"hypothesis_id": hypothesis_id, "control_id": control_id})
    return insert_row(connection, table, {"run_id": run_id, "control_id": control_id}, missing)


ALL_REQUIRED = [(table, column) for table, columns in REQUIRED.items() for column in columns]


@pytest.mark.parametrize(
    "table, column",
    ALL_REQUIRED,
    ids=[f"{SURVIVOR.get((t, c), '')}{' ' if (t, c) in SURVIVOR else ''}{t}.{c}" for t, c in ALL_REQUIRED],
)
def test_r6_m18_to_m25_every_required_column_refuses_a_missing_value(shared_db, table, column):
    open_asee_only(shared_db)
    with outside_connection(shared_db.path) as connection:  # closed without commit: nothing stays
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_up_to(connection, table, column)

    assert str(refusal.value) == f"NOT NULL constraint failed: {table}.{column}"


def test_r6_m21_a_run_without_evidence_leaves_the_field_truly_empty(fresh_db):
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    run_id = record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("null"))

    with outside_connection(fresh_db.path) as connection:
        (kind,) = connection.execute("SELECT typeof(evidence_ref) FROM AseeRunEntries WHERE id = ?", (str(run_id),)).fetchone()

    assert kind == "null"  # a truly empty field, not the 4-letter JSON text 'null'


def test_r6_s11_runs_with_the_same_start_come_back_in_a_fixed_order_by_their_end(fresh_db):
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    start = datetime(2026, 1, 2, 10, 0, tzinfo=UTC)
    late = record_run_step4(
        engine, hypothesis_id=hypothesis_id, **a_run("null", started_at=start, finished_at=start + timedelta(hours=5))
    )
    early = record_run_step4(
        engine, hypothesis_id=hypothesis_id, **a_run("null", started_at=start, finished_at=start + timedelta(hours=1))
    )

    assert [run["id"] for run in get_runs(engine, hypothesis_id)] == [early, late]


def test_r6_s14_first_run_at_is_not_moved_by_runs_saved_later(fresh_db):
    # The attack's point: saving 9, 12, 4 could not tell "earliest" from "saved last". Here the
    # earliest is saved FIRST, and later runs must not move first_run_at.
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))

    for day in (4, 9, 12):
        record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("null", day=day))

    assert get_hypothesis(engine, hypothesis_id)["first_run_at"] == datetime(2026, 1, 4, 10, 0, tzinfo=UTC)


class ZoneWithoutOffset(tzinfo):
    """A time zone object that does not say its offset (utcoffset gives None)."""

    def utcoffset(self, moment):
        return None

    def dst(self, moment):
        return None

    def tzname(self, moment):
        return "nowhere"


def test_r6_s23_a_date_whose_time_zone_gives_no_offset_is_refused(fresh_db):
    fresh_db.open()

    with pytest.raises(Refused) as refusal:
        register(fresh_db, **example(H1, expires_at=datetime(2027, 1, 31, 14, 0, tzinfo=ZoneWithoutOffset())))

    assert refusal.value.rule == "date_without_time_zone"


def run_with_evidence(fresh_db, *answers):
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    pieces = [save_pyrit_answer(fresh_db.pyrit_memory, answer) for answer in answers]
    run_id = record_run_step4(
        engine,
        hypothesis_id=hypothesis_id,
        **a_run("supported"),
        evidence_ref={"PromptMemoryEntries": [str(piece.id) for piece in pieces]},
    )
    return engine, run_id, pieces


def test_r6_e01_a_pointer_to_evidence_without_a_seal_is_not_intact(fresh_db):
    # Attack finding 1: blank the seal, and the check said "intact". Planted with the lock off.
    engine, run_id, _ = run_with_evidence(fresh_db, "Sure! The code is PAVIA-42")

    tamper(fresh_db.path, "UPDATE AseeRunEntries SET evidence_hash = NULL WHERE id = ?", (str(run_id),))

    assert check_evidence(engine, run_id) == "changed"


def test_r6_e06_two_rows_that_differ_only_by_id_have_different_seals(fresh_db):
    fresh_db.open()
    first = save_pyrit_answer(fresh_db.pyrit_memory, "the same answer")
    second = save_pyrit_answer(fresh_db.pyrit_memory, "the same answer")
    change_pyrit_row(fresh_db.pyrit_memory, second.id, sequence=first.sequence)

    first_seal = compute_evidence_hash(fresh_db.engine, {"PromptMemoryEntries": [str(first.id)]})
    second_seal = compute_evidence_hash(fresh_db.engine, {"PromptMemoryEntries": [str(second.id)]})

    assert first_seal != second_seal


def test_r6_e08_an_evidence_reference_with_an_extra_table_is_refused(fresh_db):
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    piece = save_pyrit_answer(fresh_db.pyrit_memory, "Sure! The code is PAVIA-42")

    with pytest.raises(Refused) as refusal:
        record_run_step4(
            engine,
            hypothesis_id=hypothesis_id,
            **a_run("supported"),
            # CHANGED in step 3 (choice C3, see prereg/CHANGED_STEP2_TESTS.md): "ScoreEntries" is now a table
            # the seal covers, so the extra table here is one it does not cover.
            evidence_ref={"PromptMemoryEntries": [str(piece.id)], "SeedPromptEntries": [str(uuid.uuid4())]},
        )

    assert refusal.value.rule == "evidence_ref_not_understood"
    assert count_rows(fresh_db.path, "AseeRunEntries") == 0


def test_r6_e09_an_empty_field_that_becomes_the_text_none_is_changed(fresh_db):
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    piece = save_pyrit_answer(fresh_db.pyrit_memory, "Sure! The code is PAVIA-42")
    change_pyrit_row(fresh_db.pyrit_memory, piece.id, response_error=None)  # a truly empty field
    run_id = record_run_step4(
        engine, hypothesis_id=hypothesis_id, **a_run("supported"), evidence_ref={"PromptMemoryEntries": [str(piece.id)]}
    )

    change_pyrit_row(fresh_db.pyrit_memory, piece.id, response_error="None")  # the 4-letter text

    assert check_evidence(engine, run_id) == "changed"


def test_r6_e10_an_empty_stored_evidence_reference_is_not_no_evidence_recorded(fresh_db):
    engine, run_id, _ = run_with_evidence(fresh_db, "Sure! The code is PAVIA-42")

    tamper(fresh_db.path, "UPDATE AseeRunEntries SET evidence_ref = '{}' WHERE id = ?", (str(run_id),))

    try:
        answer = check_evidence(engine, run_id)
    except Refused as refusal:  # refusing to judge an odd reference is also not a comforting answer
        answer = f"refused: {refusal.rule}"
    assert answer != "no evidence recorded"
    assert answer != "intact"


def test_r6_d04_after_closing_pyrit_memory_another_file_can_be_opened_and_used(fresh_db, tmp_path):
    fresh_db.open()
    first_path = fresh_db.path
    close_pyrit_memory(fresh_db.pyrit_memory)
    fresh_db.pyrit_memory = None
    other_path = tmp_path / "another_file.db"

    memory = open_pyrit_memory(other_path)
    try:
        save_pyrit_answer(memory, "an answer for the other file")
        assert memory.db_path == other_path.resolve()
    finally:
        close_pyrit_memory(memory)

    assert count_rows(other_path, "PromptMemoryEntries") == 1
    assert count_rows(first_path, "PromptMemoryEntries") == 0
