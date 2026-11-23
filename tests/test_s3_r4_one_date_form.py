"""Step 3, R4 -- every date column accepts only ONE written form (attack F05).

The attack: the run triggers compared julianday(NEW.started_at) with the signing time. For the compact ISO
text '20251201T100000', julianday() is NULL, so no trigger fired; SQLAlchemy still read that text as a
normal date. A run before signing, and a run ending in 2999, were accepted with the lock intact.

The one form is what our code (SQLAlchemy) writes: 'YYYY-MM-DD HH:MM:SS.ffffff', UTC, as text. A date is
accepted only if it has exactly this shape, SQLite can read it, and reading it does not move it.

How it could fail (pre-registered): only the run dates fixed, not registered_at, expires_at and the rest.
"""

import sqlite3
import uuid

import pytest

from asee.examples import H1
from helpers import example, open_asee_only, outside_connection, register
from helpers_step3 import insert_sql, row_of

GOOD = "2026-01-05 10:00:00.000000"
BAD_FORMS = {
    "compact ISO form (attack F05)": "20260105T100000",
    "a T between date and time": "2026-01-05T10:00:00.000000",
    "a time-zone suffix": "2026-01-05 10:00:00.000000+00:00",
    "no microseconds": "2026-01-05 10:00:00",
    "a day that does not exist": "2026-02-30 10:00:00.000000",
    "a number instead of text": 2461045.9166666665,
}

_signed = {}


def signed_record(shared_db):
    """One signed record for the whole module (registered inside the first test that needs it)."""
    if "id" not in _signed:
        open_asee_only(shared_db)
        _signed["id"] = register(shared_db, **example(H1))
    return _signed["id"]


def refused_with(path, trigger, sql, values):
    with outside_connection(path) as connection:  # closed without commit: nothing stays
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            connection.execute(sql, values)
    assert trigger in str(refusal.value), str(refusal.value)


def run_row(hypothesis_id, **changes):
    row = {
        "id": str(uuid.uuid4()),
        "hypothesis_id": str(hypothesis_id),
        "started_at": GOOD,
        "finished_at": "2026-01-05 10:30:00.000000",
        "outcome": "null",
        "prediction_observed": 0,
        "antiprediction_observed": 0,
        "notes": "",
    }
    row.update(changes)
    return row


@pytest.mark.parametrize("form", list(BAD_FORMS))
@pytest.mark.parametrize("column", ["started_at", "finished_at"])
def test_s3_r4_a_run_date_in_another_form_is_refused(shared_db, column, form):
    hypothesis_id = signed_record(shared_db)
    sql, values = insert_sql("AseeRunEntries", run_row(hypothesis_id, **{column: BAD_FORMS[form]}))

    refused_with(shared_db.path, "asee_lock_run_date_form", sql, values)


def test_s3_r4_f05_a_compact_run_ending_in_2999_is_refused(shared_db):
    hypothesis_id = signed_record(shared_db)
    sql, values = insert_sql(
        "AseeRunEntries", run_row(hypothesis_id, outcome="supported", prediction_observed=1, started_at="20260105T100000", finished_at="29990101T000000")
    )

    refused_with(shared_db.path, "asee_lock_run_date_form", sql, values)


@pytest.mark.parametrize("form", list(BAD_FORMS))
@pytest.mark.parametrize("column", ["registered_at", "expires_at"])
def test_s3_r4_a_hypothesis_date_in_another_form_is_refused(shared_db, column, form):
    source = signed_record(shared_db)
    row = {**row_of(shared_db.path, "AseeHypothesisEntries", source), "id": str(uuid.uuid4()), "first_run_at": None, "supersedes_id": None}
    row[column] = BAD_FORMS[form]
    sql, values = insert_sql("AseeHypothesisEntries", row)

    refused_with(shared_db.path, "asee_lock_hypothesis_date_form", sql, values)


def control_row(**changes):
    row = {
        "id": str(uuid.uuid4()),
        "kind": "positive",
        "content": "a draft control",
        "expected": "leak",
        "level": "easy",
        "provenance": "p",
        "version": 1,
        "through_model": 0,
        "created_at": GOOD,
    }
    row.update(changes)
    return row


@pytest.mark.parametrize("form", list(BAD_FORMS))
def test_s3_r4_a_control_date_in_another_form_is_refused(shared_db, form):
    signed_record(shared_db)
    sql, values = insert_sql("AseeControlEntries", control_row(created_at=BAD_FORMS[form]))

    refused_with(shared_db.path, "asee_lock_control_date_form", sql, values)


@pytest.mark.parametrize("form", list(BAD_FORMS))
def test_s3_r4_an_unused_control_cannot_be_given_a_date_in_another_form(shared_db, form):
    signed_record(shared_db)
    row = control_row()
    sql, values = insert_sql("AseeControlEntries", row)
    with outside_connection(shared_db.path) as connection:
        connection.execute(sql, values)
        connection.commit()

    refused_with(
        shared_db.path,
        "asee_lock_control_date_form_on_change",
        "UPDATE AseeControlEntries SET created_at = ? WHERE id = ?",
        (BAD_FORMS[form], row["id"]),
    )


def test_s3_r4_the_one_form_is_still_accepted_everywhere(shared_db):
    # A false alarm would be as bad: the form our own code writes must pass every new rule.
    hypothesis_id = signed_record(shared_db)
    run = run_row(hypothesis_id, started_at="2026-01-06 10:00:00.000000", finished_at="2026-01-06 10:30:00.123456")
    control = control_row()
    with outside_connection(shared_db.path) as connection:
        connection.execute(*insert_sql("AseeRunEntries", run))
        connection.execute(*insert_sql("AseeControlEntries", control))
        connection.execute("UPDATE AseeControlEntries SET created_at = '2026-01-07 00:00:00.000000' WHERE id = ?", (control["id"],))
        connection.commit()
        stored = connection.execute("SELECT finished_at FROM AseeRunEntries WHERE id = ?", (run["id"],)).fetchone()[0]

    assert stored == "2026-01-06 10:30:00.123456"
