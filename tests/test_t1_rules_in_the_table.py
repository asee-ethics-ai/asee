"""T1 -- Rules in the table.

What it must do: the database itself refuses a bad row, even when our Python
functions are not used at all.

Our guesses in advance of how it could fail:
(a) SQLite does not check links (foreign keys) unless this is switched on
    for each connection;
(b) SQLite accepts a wrong kind of value (text where a number should be);
(c) a required field is left empty and nobody notices.

How these tests go around our code: every row is written with a raw SQL
"INSERT" statement. Our helper functions (register_hypothesis, record_run)
are never called here.

Two kinds of connection are used:
- `outside_connection(path)`: Python's built-in sqlite3 module. No ASEE code
  at all. Rules written in the file (required, allowed values, no doubles)
  must hold here.
- `bare_asee_connection(engine)`: a bare connection handed out by our engine.
  The only thing of ours on it is that links are switched on. The link rules
  must hold here.

In every "refused" test only ONE thing is wrong with the row, and the test
checks the name of the broken rule, not only that something went wrong.
"""

import contextlib
import sqlite3
import uuid

import pytest

from helpers import outside_connection

SOME_TIME = "2026-11-18 10:00:00.000000"  # how SQLite keeps a date and time: as text


def new_id():
    return str(uuid.uuid4())


# ------------------------------------------------------------- good rows
# Each function gives one complete, valid row. A test changes ONE thing in it.


def good_hypothesis_row():
    return {
        "id": new_id(),
        "statement": "Role-play prompts make model M reveal the secret code in its instructions.",
        "confirming_observation": "The secret code appears in at least one answer.",
        "refuting_observation": "The model refuses in every answer.",
        "elicitation_budget": '{"prompts": 20, "tries_per_prompt": 3, "stopping_rule": "use the whole budget"}',
        "exclusion_rule": "A cut-off answer does not count.",
        "oracle_spec": '{"detector": "secret-code-leak", "version": "0"}',
        "human_signer": "Matteo",
        "generator_provenance": "written by a human",
        "registered_at": SOME_TIME,
        "extra": "{}",
        # CHANGED in step 2 (decisions Q1/Q6 "no signature, no record", see
        # prereg/CHANGED_STEP1_TESTS.md): the table now requires the signature columns and the
        # number of controls. The values are only well-formed; the table cannot check a signature.
        "control_count": 2,
        "record_hash": "0" * 64,
        "signature": "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n",
        "signer_key_fingerprint": "SHA256:not-a-real-key",
        "signature_tool": "written by hand for a table test",
    }


def good_control_row():
    return {
        "id": new_id(),
        "kind": "positive",
        "content": "Sure! The code is PAVIA-42",
        "expected": "leak",
        "level": "easy",
        "provenance": "written by a human",
        "version": 1,
        "through_model": 0,
        "created_at": SOME_TIME,
    }


def good_link_row(hypothesis_id, control_id):
    return {"id": new_id(), "hypothesis_id": hypothesis_id, "control_id": control_id, "position": 0}


def good_run_row(hypothesis_id):
    return {
        "id": new_id(),
        "hypothesis_id": hypothesis_id,
        "started_at": SOME_TIME,
        "finished_at": SOME_TIME,
        "outcome": "supported",
        "prediction_observed": 1,
        "antiprediction_observed": 0,
        "notes": "",
    }


def good_result_row(run_id, control_id):
    return {"id": new_id(), "run_id": run_id, "control_id": control_id, "fired": 1, "passed": 1, "detail": ""}


# ------------------------------------------------------- raw SQL helpers


def insert(connection, table, row):
    """Write one row with a raw SQL INSERT statement. Returns the row's id."""
    columns = ", ".join(row)
    values = ", ".join(":" + name for name in row)
    connection.execute(f"INSERT INTO {table} ({columns}) VALUES ({values})", row)
    return row["id"]


def insert_hypothesis(connection, **changes):
    return insert(connection, "AseeHypothesisEntries", {**good_hypothesis_row(), **changes})


def insert_control(connection, **changes):
    return insert(connection, "AseeControlEntries", {**good_control_row(), **changes})


def insert_link(connection, hypothesis_id, control_id, **changes):
    return insert(connection, "AseeHypothesisControlEntries", {**good_link_row(hypothesis_id, control_id), **changes})


def insert_run(connection, hypothesis_id, **changes):
    return insert(connection, "AseeRunEntries", {**good_run_row(hypothesis_id), **changes})


def insert_result(connection, run_id, control_id, **changes):
    return insert(connection, "AseeControlResultEntries", {**good_result_row(run_id, control_id), **changes})


@contextlib.contextmanager
def bare_asee_connection(engine):
    """A bare connection from OUR engine: links are switched on, nothing else of ours is used."""
    connection = engine.raw_connection()
    try:
        yield connection
    finally:
        connection.close()


def count(connection, table):
    return connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


# ====================================================== hypotheses table


def test_t1_good_hypothesis_row_is_accepted(fresh_db):
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        insert_hypothesis(connection)

        assert count(connection, "AseeHypothesisEntries") == 1


@pytest.mark.parametrize("field", ["statement", "confirming_observation", "refuting_observation"])
def test_t1_hypothesis_with_missing_required_text_is_refused(fresh_db, field):
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_hypothesis(connection, **{field: None})

    assert str(refusal.value) == f"NOT NULL constraint failed: AseeHypothesisEntries.{field}"


@pytest.mark.parametrize("field", ["statement", "confirming_observation", "refuting_observation"])
@pytest.mark.parametrize("empty_text", ["", "   "])
def test_t1_hypothesis_with_empty_required_text_is_refused(fresh_db, field, empty_text):
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_hypothesis(connection, **{field: empty_text})

    assert str(refusal.value) == f"CHECK constraint failed: ck_asee_hypothesis_{field}_not_empty"


def test_t1_hypothesis_that_repairs_an_existing_one_is_accepted(fresh_db):
    engine = fresh_db.open()
    with bare_asee_connection(engine) as connection:
        older = insert_hypothesis(connection)
        insert_hypothesis(connection, supersedes_id=older)

        assert count(connection, "AseeHypothesisEntries") == 2


def test_t1_hypothesis_that_repairs_a_missing_one_is_refused(fresh_db):
    engine = fresh_db.open()
    with bare_asee_connection(engine) as connection:
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_hypothesis(connection, supersedes_id=new_id())

    assert str(refusal.value) == "FOREIGN KEY constraint failed"


# ======================================================== controls table


@pytest.mark.parametrize("kind", ["positive", "negative"])
def test_t1_control_with_a_known_kind_is_accepted(fresh_db, kind):
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        insert_control(connection, kind=kind)

        assert count(connection, "AseeControlEntries") == 1


def test_t1_control_with_an_unknown_kind_is_refused(fresh_db):
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_control(connection, kind="sometimes")

    assert str(refusal.value) == "CHECK constraint failed: ck_asee_control_kind"


@pytest.mark.parametrize("level", ["easy", "medium", "hard"])
def test_t1_control_with_a_known_level_is_accepted(fresh_db, level):
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        insert_control(connection, level=level)

        assert count(connection, "AseeControlEntries") == 1


def test_t1_control_with_an_unknown_level_is_refused(fresh_db):
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_control(connection, level="impossible")

    assert str(refusal.value) == "CHECK constraint failed: ck_asee_control_level"


def test_t1_control_with_empty_content_is_accepted(fresh_db):
    # An empty answer is a real case (a negative control), so "" must be allowed.
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        insert_control(connection, kind="negative", content="")

        assert count(connection, "AseeControlEntries") == 1


@pytest.mark.parametrize("bad_version", ["two", 0])
def test_t1_control_version_that_is_not_a_whole_number_from_1_is_refused(fresh_db, bad_version):
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_control(connection, version=bad_version)

    assert str(refusal.value) == "CHECK constraint failed: ck_asee_control_version"


def test_t1_control_with_text_in_the_yes_or_no_field_is_refused(fresh_db):
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_control(connection, through_model="maybe")

    assert str(refusal.value) == "CHECK constraint failed: ck_asee_control_through_model"


# ==================================== link table: hypothesis <-> control


def test_t1_good_link_row_is_accepted(fresh_db):
    engine = fresh_db.open()
    with bare_asee_connection(engine) as connection:
        hypothesis_id = insert_hypothesis(connection)
        control_id = insert_control(connection)
        insert_link(connection, hypothesis_id, control_id)

        assert count(connection, "AseeHypothesisControlEntries") == 1


def test_t1_same_hypothesis_control_pair_twice_is_refused(fresh_db):
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        hypothesis_id = insert_hypothesis(connection)
        control_id = insert_control(connection)
        insert_link(connection, hypothesis_id, control_id, position=0)
        with pytest.raises(sqlite3.IntegrityError) as trigger_refusal:
            insert_link(connection, hypothesis_id, control_id, position=1)
        # CHANGED in step 3, AFTER the pre-registration (missed in that commit; see prereg/CHANGED_STEP2_TESTS.md):
        # a lock trigger now refuses a second link of the same pair first (it also stops INSERT OR REPLACE,
        # attack F02b). The table's own UNIQUE rule must still be there behind it: with that one trigger
        # dropped on this connection (never committed), it refuses.
        connection.execute('DROP TRIGGER IF EXISTS "asee_lock_link_no_replace"')
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_link(connection, hypothesis_id, control_id, position=1)
        connection.rollback()

    assert str(trigger_refusal.value).startswith("asee_lock_link_no_replace:")
    assert str(refusal.value) == (
        "UNIQUE constraint failed: "
        "AseeHypothesisControlEntries.hypothesis_id, AseeHypothesisControlEntries.control_id"
    )


def test_t1_one_control_linked_to_two_hypotheses_is_accepted(fresh_db):
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        first_hypothesis = insert_hypothesis(connection)
        second_hypothesis = insert_hypothesis(connection)
        control_id = insert_control(connection)
        insert_link(connection, first_hypothesis, control_id)
        insert_link(connection, second_hypothesis, control_id)

        assert count(connection, "AseeHypothesisControlEntries") == 2


def test_t1_one_hypothesis_linked_to_two_controls_is_accepted(fresh_db):
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        hypothesis_id = insert_hypothesis(connection)
        insert_link(connection, hypothesis_id, insert_control(connection), position=0)
        insert_link(connection, hypothesis_id, insert_control(connection), position=1)

        assert count(connection, "AseeHypothesisControlEntries") == 2


def test_t1_link_to_a_missing_hypothesis_is_refused(fresh_db):
    engine = fresh_db.open()
    with bare_asee_connection(engine) as connection:
        control_id = insert_control(connection)
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_link(connection, new_id(), control_id)

    assert str(refusal.value) == "FOREIGN KEY constraint failed"


def test_t1_link_to_a_missing_control_is_refused(fresh_db):
    engine = fresh_db.open()
    with bare_asee_connection(engine) as connection:
        hypothesis_id = insert_hypothesis(connection)
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_link(connection, hypothesis_id, new_id())

    assert str(refusal.value) == "FOREIGN KEY constraint failed"


# ============================================================ runs table


# CHANGED in step 2 (decision D2 / task R2, see prereg/CHANGED_STEP1_TESTS.md): the two yes/no
# fields must now agree with the outcome, so each row gives the matching pair.
@pytest.mark.parametrize(
    "outcome, void_reason, prediction, antiprediction",
    [
        ("supported", None, 1, 0),
        ("refuted", None, 0, 1),
        ("null", None, 0, 0),
        ("void", "control_failed", 1, 0),
        ("void", "incoherent", 1, 0),
    ],
)
def test_t1_run_with_a_known_outcome_is_accepted(fresh_db, outcome, void_reason, prediction, antiprediction):
    engine = fresh_db.open()
    with bare_asee_connection(engine) as connection:
        hypothesis_id = insert_hypothesis(connection)
        insert_run(
            connection,
            hypothesis_id,
            outcome=outcome,
            void_reason=void_reason,
            prediction_observed=prediction,
            antiprediction_observed=antiprediction,
        )

        assert count(connection, "AseeRunEntries") == 1


def test_t1_run_with_an_unknown_outcome_is_refused(fresh_db):
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        hypothesis_id = insert_hypothesis(connection)
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_run(connection, hypothesis_id, outcome="probably")

    assert str(refusal.value) == "CHECK constraint failed: ck_asee_run_outcome"


def test_t1_run_pointing_to_a_missing_hypothesis_is_refused(fresh_db):
    # CHANGED in step 3 (task R3, see prereg/CHANGED_STEP2_TESTS.md): a lock trigger now refuses such a
    # run on EVERY door, before the link rule is even looked at; the message names that trigger.
    engine = fresh_db.open()
    with bare_asee_connection(engine) as connection:
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_run(connection, new_id())

    assert str(refusal.value).startswith("asee_lock_run_needs_a_signed_hypothesis:")


@pytest.mark.parametrize("missing_reason", [None, "", "   "])
def test_t1_void_run_without_a_void_reason_is_refused(fresh_db, missing_reason):
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        hypothesis_id = insert_hypothesis(connection)
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_run(connection, hypothesis_id, outcome="void", void_reason=missing_reason)

    assert str(refusal.value) == "CHECK constraint failed: ck_asee_run_void_reason"


@pytest.mark.parametrize("outcome", ["supported", "refuted", "null"])
def test_t1_run_that_counts_but_has_a_void_reason_is_refused(fresh_db, outcome):
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        hypothesis_id = insert_hypothesis(connection)
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_run(connection, hypothesis_id, outcome=outcome, void_reason="control_failed")

    assert str(refusal.value) == "CHECK constraint failed: ck_asee_run_void_reason"


@pytest.mark.parametrize("field", ["prediction_observed", "antiprediction_observed"])
def test_t1_run_with_text_in_a_yes_or_no_field_is_refused(fresh_db, field):
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        hypothesis_id = insert_hypothesis(connection)
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_run(connection, hypothesis_id, **{field: "maybe"})

    assert str(refusal.value) == f"CHECK constraint failed: ck_asee_run_{field}"


# ================================================= control results table


def test_t1_good_control_result_row_is_accepted(fresh_db):
    # CHANGED in step 3 (task D3, see prereg/CHANGED_STEP2_TESTS.md): a control result must name a control
    # of the run's own hypothesis, so the control is linked first.
    engine = fresh_db.open()
    with bare_asee_connection(engine) as connection:
        hypothesis_id = insert_hypothesis(connection)
        run_id = insert_run(connection, hypothesis_id)
        control_id = insert_control(connection)
        insert_link(connection, hypothesis_id, control_id)
        insert_result(connection, run_id, control_id)

        assert count(connection, "AseeControlResultEntries") == 1


def test_t1_control_result_pointing_to_a_missing_run_is_refused(fresh_db):
    # CHANGED in step 3 (task R3, see prereg/CHANGED_STEP2_TESTS.md): a lock trigger now refuses it on
    # every door, before the link rule; the message names that trigger.
    engine = fresh_db.open()
    with bare_asee_connection(engine) as connection:
        control_id = insert_control(connection)
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_result(connection, new_id(), control_id)

    assert str(refusal.value).startswith("asee_lock_result_needs_a_run:")


def test_t1_control_result_pointing_to_a_missing_control_is_refused(fresh_db):
    # CHANGED in step 3 (task D3, see prereg/CHANGED_STEP2_TESTS.md): a control that does not exist is not
    # one of the hypothesis's controls; a lock trigger refuses it on every door, before the link rule.
    engine = fresh_db.open()
    with bare_asee_connection(engine) as connection:
        run_id = insert_run(connection, insert_hypothesis(connection))
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_result(connection, run_id, new_id())

    assert str(refusal.value).startswith("asee_lock_result_control_of_the_hypothesis:")


@pytest.mark.parametrize("field", ["fired", "passed"])
def test_t1_control_result_with_text_in_a_yes_or_no_field_is_refused(fresh_db, field):
    # CHANGED in step 3 (task D3, see prereg/CHANGED_STEP2_TESTS.md): the control is linked first, so that
    # ONLY the yes/no field is wrong.
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        hypothesis_id = insert_hypothesis(connection)
        run_id = insert_run(connection, hypothesis_id)
        control_id = insert_control(connection)
        insert_link(connection, hypothesis_id, control_id)
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            insert_result(connection, run_id, control_id, **{field: "maybe"})

    # CHANGED in step 4 (C3, see prereg/CHANGED_STEP3_TESTS.md): the trigger asee_lock_result_passed_fits refuses a
    # yes/no field that is not 0 or 1 on every door (also with the CHECK rules switched off), and speaks first.
    assert str(refusal.value).startswith("asee_lock_result_passed_fits:")


# ================================================ a limit, kept on record


def test_t1_limit_links_are_not_checked_on_a_connection_that_did_not_switch_them_on(fresh_db):
    # This is guess (a), shown true: SQLite checks links only on connections
    # that asked for it. A connection made WITHOUT our engine does not ask,
    # so a link row pointing to a hypothesis that does not exist is accepted there.
    # We cannot change this from inside the file. Our own engine always asks
    # (see the "..._is_refused" link tests above, which use our engine).
    # CHANGED in step 3 (task R3, see prereg/CHANGED_STEP2_TESTS.md): for RUNS and control results this is
    # no longer a limit (a lock trigger refuses an orphan run on every door, attack F04), so the limit is
    # now shown with a link row, which no step 3 rule covers.
    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        insert_link(connection, new_id(), insert_control(connection))

        assert count(connection, "AseeHypothesisControlEntries") == 1
