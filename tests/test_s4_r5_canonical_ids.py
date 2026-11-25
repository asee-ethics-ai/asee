"""Step 4, R5 -- one written form for every id (attack G06).

G06: an upper-case copy of a signed record's id is a NEW text for every trigger, but PyRIT's CustomUUID
reads it back as the SAME UUID. A forged, unsigned row with id = upper(V) and supersedes_id = V made the
signed record V "superseded" and blocked its runs, and verify passed.

What must be true:
- every id column of every ASEE table accepts only lower-case, dashed UUID text, on every door (plain
  sqlite3 with the CHECK rules off, PyRIT's engine), for a new row; an unused control cannot take a
  non-canonical id by UPDATE either;
- G06 is refused; the victim stays "open" and takes runs;
- verify names any id in another form (planted with the lock off): id_not_canonical.

How it could fail (pre-registered): fixed for the hypothesis table only.
"""

import sqlite3
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from asee import hypothesis_status, verify
from asee.examples import H1
from helpers import a_run, example, outside_connection, register, tamper
from helpers_step3 import codes, insert_sql, plain_insert_hypothesis_copy, row_of
from helpers_step4 import record_run_step4


@pytest.fixture
def victim(fresh_db):
    fresh_db.open()
    return register(fresh_db, **example(H1))


def test_s4_r5_g06_an_upper_case_alias_that_claims_to_supersede_is_refused(fresh_db, victim):
    with pytest.raises(sqlite3.IntegrityError) as refusal:
        plain_insert_hypothesis_copy(fresh_db.path, victim, id=str(victim).upper(), supersedes_id=str(victim),
                                     statement="FORGED ROW, never signed")  # fmt: skip

    assert "asee_lock_hypothesis_id_form" in str(refusal.value)
    assert hypothesis_status(fresh_db.engine, victim) == "open"
    record_run_step4(fresh_db.engine, hypothesis_id=victim, **a_run("null"))
    assert hypothesis_status(fresh_db.engine, victim) == "no finding"


def forms(an_id):
    return {"upper case": an_id.upper(), "no dashes": an_id.replace("-", ""), "braces": "{" + an_id + "}",
            "urn": "urn:uuid:" + an_id, "one letter upper": an_id[:-1] + an_id[-1].upper() if an_id[-1].isalpha() else an_id[:-1] + "A"}  # fmt: skip


def fresh_rows(fresh_db, victim):
    """One valid NEW row per table (canonical ids), ready to insert with plain sqlite3."""
    hypothesis = row_of(fresh_db.path, "AseeHypothesisEntries", victim)
    with outside_connection(fresh_db.path) as connection:
        control_id = connection.execute("SELECT control_id FROM AseeHypothesisControlEntries WHERE hypothesis_id = ? AND position = 0",
                                        (str(victim),)).fetchone()[0]  # fmt: skip
    control = row_of(fresh_db.path, "AseeControlEntries", control_id)
    run_id = record_run_step4(fresh_db.engine, hypothesis_id=victim, **a_run("void"))
    return {
        "AseeHypothesisEntries": {**hypothesis, "id": str(uuid.uuid4()), "supersedes_id": None},
        "AseeControlEntries": {**control, "id": str(uuid.uuid4())},
        "AseeHypothesisControlEntries": {"id": str(uuid.uuid4()), "hypothesis_id": str(uuid.uuid4()), "control_id": str(uuid.uuid4()), "position": 0},
        "AseeRunEntries": {**row_of(fresh_db.path, "AseeRunEntries", run_id), "id": str(uuid.uuid4()),
                           "started_at": "2026-01-02 10:00:00.000000", "finished_at": "2026-01-02 10:30:00.000000"},
        "AseeControlResultEntries": {"id": str(uuid.uuid4()), "run_id": str(run_id), "control_id": control_id, "fired": 1, "passed": 1, "detail": ""},
    }


ID_COLUMNS = [
    ("AseeHypothesisEntries", "id"),
    ("AseeHypothesisEntries", "supersedes_id"),
    ("AseeControlEntries", "id"),
    ("AseeHypothesisControlEntries", "id"),
    ("AseeHypothesisControlEntries", "hypothesis_id"),
    ("AseeHypothesisControlEntries", "control_id"),
    ("AseeRunEntries", "id"),
    ("AseeRunEntries", "hypothesis_id"),
    ("AseeControlResultEntries", "id"),
    ("AseeControlResultEntries", "run_id"),
    ("AseeControlResultEntries", "control_id"),
]
TRIGGER = {"AseeHypothesisEntries": "asee_lock_hypothesis_id_form", "AseeControlEntries": "asee_lock_control_id_form",
           "AseeHypothesisControlEntries": "asee_lock_link_id_form", "AseeRunEntries": "asee_lock_run_id_form",
           "AseeControlResultEntries": "asee_lock_result_id_form"}  # fmt: skip


@pytest.mark.parametrize("form", ["upper case", "no dashes", "braces"])
@pytest.mark.parametrize("table, column", ID_COLUMNS, ids=[f"{t}.{c}" for t, c in ID_COLUMNS])
def test_s4_r5_every_id_column_refuses_another_form_on_plain_sqlite3(fresh_db, victim, table, column, form):
    row = fresh_rows(fresh_db, victim)[table]
    base = str(victim) if row.get(column) is None else row[column]
    row[column] = forms(base)[form]
    sql, values = insert_sql(table, row)

    with outside_connection(fresh_db.path) as connection:
        connection.execute("PRAGMA ignore_check_constraints = ON")
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            connection.execute(sql, values)

    assert TRIGGER[table] in str(refusal.value)


@pytest.mark.parametrize("table", list(TRIGGER))
def test_s4_r5_pyrit_s_engine_is_refused_too(fresh_db, victim, table):
    row = fresh_rows(fresh_db, victim)[table]
    row["id"] = row["id"].upper()
    names = list(row)

    with pytest.raises(IntegrityError) as refusal:
        with fresh_db.pyrit_memory.engine.begin() as connection:
            connection.execute(text(f"INSERT INTO {table} ({', '.join(names)}) VALUES ({', '.join(':' + n for n in names)})"), row)

    assert TRIGGER[table] in str(refusal.value)


def test_s4_r5_an_unused_control_cannot_take_a_non_canonical_id(fresh_db, victim):
    row = fresh_rows(fresh_db, victim)["AseeControlEntries"]
    sql, values = insert_sql("AseeControlEntries", row)
    with outside_connection(fresh_db.path) as connection:
        connection.execute(sql, values)  # an unused control, canonical id: accepted
        connection.commit()
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            connection.execute("UPDATE AseeControlEntries SET id = ? WHERE id = ?", (row["id"].upper(), row["id"]))

    assert "asee_lock_control_id_form_on_change" in str(refusal.value)


def test_s4_r5_canonical_ids_still_go_in(fresh_db, victim):
    rows = fresh_rows(fresh_db, victim)
    sql, values = insert_sql("AseeControlEntries", rows["AseeControlEntries"])
    with outside_connection(fresh_db.path) as connection:
        connection.execute(sql, values)
        connection.commit()


@pytest.mark.parametrize("table, column", ID_COLUMNS, ids=[f"{t}.{c}" for t, c in ID_COLUMNS])
def test_s4_r5_verify_names_an_id_in_another_form_planted_with_the_lock_off(fresh_db, victim, table, column):
    record_run_step4(fresh_db.engine, hypothesis_id=victim, **a_run("void"))
    if column == "supersedes_id":
        sql, parameters = "UPDATE AseeHypothesisEntries SET supersedes_id = ? WHERE id = ?", (str(victim).upper(), str(victim))
    else:
        with outside_connection(fresh_db.path) as connection:
            (value,) = connection.execute(f"SELECT {column} FROM {table} LIMIT 1").fetchone()
        sql, parameters = f"UPDATE {table} SET {column} = ? WHERE {column} = ?", (value.upper(), value)
        if table == "AseeHypothesisEntries":  # change only the hypothesis row, not the rows that point to it
            sql += " AND rowid = (SELECT rowid FROM AseeHypothesisEntries LIMIT 1)"

    tamper(fresh_db.path, sql, parameters)

    assert "id_not_canonical" in codes(verify(fresh_db.engine, fresh_db.settings()))
