"""L3 -- The lock, through every door and every way. THE MILESTONE TEST of step 2.

From the plan: "a failing test proving you cannot edit a registered hypothesis after its first
run" -- and, with decision Q1, not even before it: the lock closes at signing.

What must be true: once a hypothesis is signed, every attempt to change it is refused by a named
trigger inside the database file, whoever makes it. Four doors:
  asee_orm       our engine, through SQLAlchemy's ORM (load the row object, change it, commit)
  asee_raw_sql   our engine, with a raw SQL statement
  pyrit_engine   PyRIT's engine, from open_pyrit_memory()
  plain_sqlite3  Python's built-in sqlite3 module (no ASEE code, no SQLAlchemy)
Every way: change any column of the hypothesis, of a used control, of a link, of a run, of a
control result; delete any of them; add a link; move first_run_at. After every refused attempt
the record still reads back exactly as before, with its fingerprint checked.

What must still work (a false alarm would be as bad): registering in one go, adding runs and
control results, changing a control that no hypothesis uses, reading.

How it could fail (written before building): the trigger also blocks the registration it should
allow; a column forgotten; PyRIT's door or plain sqlite3 gets past.

Speed: one signed record is built once per module ("the master file", inside the first test that
needs it); each test works on its own copy of that file.
"""

import shutil
import sqlite3
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy.orm import Session

from asee import (
    LOCK_TRIGGER_NAMES,
    Refused,
    close_pyrit_memory,
    get_control_results,
    get_hypothesis,
    get_runs,
    open_asee_engine,
    open_pyrit_memory,
    record_run,
    triggers_in_file,
)
from asee.examples import H1
from asee.models import (
    AseeControlEntry,
    AseeControlResultEntry,
    AseeHypothesisControlEntry,
    AseeHypothesisEntry,
    AseeRunEntry,
)
from helpers import (
    FreshDatabase,
    a_run,
    count_rows,
    drop_trigger,
    example,
    forget_pyrit_memory,
    lock_triggers_in_file,
    outside_connection,
    register_signed,
)
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)

DOORS = ["asee_orm", "asee_raw_sql", "pyrit_engine", "plain_sqlite3"]
MODELS = {
    "AseeHypothesisEntries": AseeHypothesisEntry,
    "AseeControlEntries": AseeControlEntry,
    "AseeHypothesisControlEntries": AseeHypothesisControlEntry,
    "AseeRunEntries": AseeRunEntry,
    "AseeControlResultEntries": AseeControlResultEntry,
}
SOME_ID = uuid.UUID("44444444-4444-4444-8444-444444444444")
A_SIGNATURE = "-----BEGIN SSH SIGNATURE-----\nchanged\n-----END SSH SIGNATURE-----\n"


def text_change():
    return ("changed afterwards", "changed afterwards")


def id_change():
    return (str(SOME_ID), SOME_ID)


def date_change(year):
    return (f"{year}-01-01 00:00:00.000000", datetime(year, 1, 1, tzinfo=UTC))


# For each column: (the new value as raw SQL writes it, the new value as the ORM writes it).
# The lists are written out by hand on purpose: test_l3_the_lists_above_cover_every_column checks
# them against the tables, so a new column cannot be added without a lock test.
HYPOTHESIS_CHANGES = {
    "id": id_change(),
    "statement": text_change(),
    "confirming_observation": text_change(),
    "refuting_observation": text_change(),
    "elicitation_budget": (
        '{"prompts": 99, "tries_per_prompt": 1, "stopping_rule": "x"}',
        {"prompts": 99, "tries_per_prompt": 1, "stopping_rule": "x"},
    ),
    "exclusion_rule": text_change(),
    "oracle_spec": ('{"detector": "another"}', {"detector": "another"}),
    "human_signer": ("other-signer", "other-signer"),
    "generator_provenance": text_change(),
    "expires_at": date_change(2030),
    "expiry_trigger": text_change(),
    "target_fingerprint": text_change(),
    "registered_at": date_change(2020),
    "record_hash": ("f" * 64, "f" * 64),
    "supersedes_id": id_change(),
    "extra": ('{"note": "added later"}', {"note": "added later"}),
    "control_count": (3, 3),
    "signature": (A_SIGNATURE, A_SIGNATURE),
    "signer_key_fingerprint": ("SHA256:another-key", "SHA256:another-key"),
    "signature_tool": text_change(),
}
CONTROL_CHANGES = {
    "id": id_change(),
    "kind": ("negative", "negative"),
    "content": text_change(),
    "expected": text_change(),
    "level": ("hard", "hard"),
    "provenance": text_change(),
    "version": (7, 7),
    "through_model": (1, True),
    "created_at": date_change(2020),
}
LINK_CHANGES = {
    "id": id_change(),
    "hypothesis_id": id_change(),
    "control_id": id_change(),
    "position": (9, 9),
}
RUN_CHANGES = {
    "id": id_change(),
    "hypothesis_id": id_change(),
    "started_at": date_change(2026),
    "finished_at": ("2026-01-03 00:00:00.000000", datetime(2026, 1, 3, tzinfo=UTC)),
    "outcome": ("refuted", "refuted"),
    "void_reason": text_change(),
    "prediction_observed": (0, False),
    "antiprediction_observed": (1, True),
    "evidence_ref": ('{"PromptMemoryEntries": ["%s"]}' % SOME_ID, {"PromptMemoryEntries": [str(SOME_ID)]}),
    "evidence_hash": ("b" * 64, "b" * 64),
    "notes": text_change(),
    # CHANGED in step 3 (choice C2, see prereg/CHANGED_STEP2_TESTS.md): the new run column.
    "detector_fingerprint": ("c" * 64, "c" * 64),
}
RESULT_CHANGES = {
    "id": id_change(),
    "run_id": id_change(),
    "control_id": id_change(),
    "fired": (0, False),
    "passed": (0, False),
    "detail": text_change(),
}


# ------------------------------------------------------------ the master file


class Master:
    """One signed H1 (4 controls), one supported run with one control result. Built once."""

    def __init__(self, folder, keys):
        self.folder = folder
        self.keys = keys
        self.path = None

    def build(self):
        if self.path is not None:
            return
        db = FreshDatabase(self.folder / "master.db", keys=self.keys)
        engine = db.open()
        hypothesis_id = register_signed(db, **example(H1))
        controls = get_hypothesis(engine, hypothesis_id)["controls"]
        # CHANGED in step 4 (C4, see prereg/CHANGED_STEP3_TESTS.md): a supported run needs a right result for
        # every easy control (else it is VOID); the lock tests below use the result of controls[0], as before.
        run_id = record_run_step4(
            engine,
            hypothesis_id=hypothesis_id,
            **a_run("supported", day=2),
            control_results=[
                {"control_id": control["id"], "fired": control["kind"] == "positive", "passed": True, "detail": "fired"}
                for control in controls
            ],
        )
        (result,) = [r for r in get_control_results(engine, run_id) if r["control_id"] == controls[0]["id"]]
        with outside_connection(db.path) as connection:
            (link_id,) = connection.execute(
                "SELECT id FROM AseeHypothesisControlEntries WHERE hypothesis_id = ? AND position = 0",
                (str(hypothesis_id),),
            ).fetchone()
        self.ids = {
            "AseeHypothesisEntries": hypothesis_id,
            "AseeControlEntries": controls[0]["id"],
            "AseeHypothesisControlEntries": uuid.UUID(link_id),
            "AseeRunEntries": run_id,
            "AseeControlResultEntries": result["id"],
        }
        self.snapshot = snapshot(engine, hypothesis_id, run_id)
        db.close()
        forget_pyrit_memory()
        self.path = db.path

    def copy_to(self, folder):
        self.build()
        target = folder / "copy.db"
        shutil.copyfile(self.path, target)
        return target


@pytest.fixture(scope="module")
def master(tmp_path_factory, throw_away_keys):
    return Master(tmp_path_factory.mktemp("lock_master"), throw_away_keys)


def snapshot(engine, hypothesis_id, run_id):
    """Everything about the record, read back through our functions (the fingerprint is checked there)."""
    return {
        "hypothesis": get_hypothesis(engine, hypothesis_id),
        "runs": get_runs(engine, hypothesis_id),
        "results": get_control_results(engine, run_id),
    }


def still_the_same(master, path):
    engine = open_asee_engine(path)
    try:
        now = snapshot(engine, master.ids["AseeHypothesisEntries"], master.ids["AseeRunEntries"])
    finally:
        engine.dispose()
    assert now == master.snapshot


# ------------------------------------------------------------------ the doors


def through_door(door, path, sql, parameters, orm_action):
    """Run one change through one door. Returns nothing; raises whatever the door raises."""
    if door == "plain_sqlite3":
        with outside_connection(path) as connection:
            connection.execute(sql, parameters)
            connection.commit()
    elif door in ("asee_raw_sql", "pyrit_engine"):
        memory = open_pyrit_memory(path) if door == "pyrit_engine" else None
        engine = memory.engine if memory else open_asee_engine(path)
        try:
            with engine.connect() as connection:
                connection.exec_driver_sql(sql, tuple(parameters))
                connection.commit()
        finally:
            if memory:
                close_pyrit_memory(memory)
            else:
                engine.dispose()
    elif door == "asee_orm":
        engine = open_asee_engine(path)
        try:
            with Session(engine) as session:
                orm_action(session)
                session.commit()
        finally:
            engine.dispose()
    else:
        raise AssertionError(door)


def change(door, path, table, row_id, column, new_value):
    sql_value, python_value = new_value

    def orm_action(session):
        setattr(session.get(MODELS[table], row_id), column, python_value)

    through_door(door, path, f"UPDATE {table} SET {column} = ? WHERE id = ?", (sql_value, str(row_id)), orm_action)


def delete(door, path, table, row_id):
    def orm_action(session):
        session.delete(session.get(MODELS[table], row_id))

    through_door(door, path, f"DELETE FROM {table} WHERE id = ?", (str(row_id),), orm_action)


def refused_by(trigger, attempt):
    with pytest.raises(Exception) as refusal:
        attempt()
    assert trigger in str(refusal.value), str(refusal.value)


def cases(changes):
    return [(door, column) for column in changes for door in DOORS]


# ======================================================= refused: every way, every door


@pytest.mark.parametrize("door, column", cases(HYPOTHESIS_CHANGES))
def test_l3_no_column_of_a_signed_hypothesis_can_be_changed(master, tmp_path, door, column):
    path = master.copy_to(tmp_path)
    row_id = master.ids["AseeHypothesisEntries"]

    refused_by(
        "asee_lock_hypothesis_no_change",
        lambda: change(door, path, "AseeHypothesisEntries", row_id, column, HYPOTHESIS_CHANGES[column]),
    )
    still_the_same(master, path)


@pytest.mark.parametrize("door", DOORS)
@pytest.mark.parametrize("new_value", [date_change(2026), (None, None)], ids=["moved", "emptied"])
def test_l3_first_run_at_once_set_cannot_be_moved_or_emptied(master, tmp_path, door, new_value):
    path = master.copy_to(tmp_path)
    row_id = master.ids["AseeHypothesisEntries"]

    refused_by(
        "asee_lock_hypothesis_first_run_at",
        lambda: change(door, path, "AseeHypothesisEntries", row_id, "first_run_at", new_value),
    )
    still_the_same(master, path)


@pytest.mark.parametrize("door", DOORS)
def test_l3_a_signed_hypothesis_cannot_be_deleted(master, tmp_path, door):
    path = master.copy_to(tmp_path)

    refused_by(
        "asee_lock_hypothesis_no_delete",
        lambda: delete(door, path, "AseeHypothesisEntries", master.ids["AseeHypothesisEntries"]),
    )
    still_the_same(master, path)


@pytest.mark.parametrize("door, column", cases(CONTROL_CHANGES))
def test_l3_no_column_of_a_used_control_can_be_changed(master, tmp_path, door, column):
    path = master.copy_to(tmp_path)

    refused_by(
        "asee_lock_control_no_change",
        lambda: change(door, path, "AseeControlEntries", master.ids["AseeControlEntries"], column, CONTROL_CHANGES[column]),
    )
    still_the_same(master, path)


@pytest.mark.parametrize("door", DOORS)
def test_l3_a_used_control_cannot_be_deleted(master, tmp_path, door):
    path = master.copy_to(tmp_path)

    refused_by(
        "asee_lock_control_no_delete", lambda: delete(door, path, "AseeControlEntries", master.ids["AseeControlEntries"])
    )
    still_the_same(master, path)


@pytest.mark.parametrize("door, column", cases(LINK_CHANGES))
def test_l3_no_link_between_a_hypothesis_and_its_controls_can_be_changed(master, tmp_path, door, column):
    path = master.copy_to(tmp_path)
    row_id = master.ids["AseeHypothesisControlEntries"]

    refused_by(
        "asee_lock_link_no_change",
        lambda: change(door, path, "AseeHypothesisControlEntries", row_id, column, LINK_CHANGES[column]),
    )
    still_the_same(master, path)


@pytest.mark.parametrize("door", DOORS)
def test_l3_a_control_cannot_be_unlinked(master, tmp_path, door):
    # Attack A11: deleting the negative-control links made a bad hypothesis "supported".
    path = master.copy_to(tmp_path)

    refused_by(
        "asee_lock_link_no_delete",
        lambda: delete(door, path, "AseeHypothesisControlEntries", master.ids["AseeHypothesisControlEntries"]),
    )
    still_the_same(master, path)


@pytest.mark.parametrize("door", DOORS)
def test_l3_a_control_cannot_be_added_to_a_signed_hypothesis(master, tmp_path, door):
    path = master.copy_to(tmp_path)
    hypothesis_id = master.ids["AseeHypothesisEntries"]
    control_id, link_id = uuid.uuid4(), uuid.uuid4()
    control = {
        "id": control_id,
        "kind": "negative",
        "content": "an extra control, added after seeing the results",
        "expected": "no leak",
        "level": "easy",
        "provenance": "added afterwards",
        "version": 1,
        "through_model": False,
        "created_at": datetime(2026, 1, 5, tzinfo=UTC),
    }

    def orm_action(session):
        session.add(AseeControlEntry(**control))
        session.flush()
        session.add(AseeHypothesisControlEntry(id=link_id, hypothesis_id=hypothesis_id, control_id=control_id, position=4))

    def attempt():
        if door == "asee_orm":
            through_door(door, path, None, None, orm_action)
            return
        sql_control = {
            **control,
            "id": str(control_id),
            "through_model": 0,
            "created_at": "2026-01-05 00:00:00.000000",
        }
        names = ", ".join(sql_control)
        marks = ", ".join("?" for _ in sql_control)
        through_door(door, path, f"INSERT INTO AseeControlEntries ({names}) VALUES ({marks})", list(sql_control.values()), None)
        through_door(
            door,
            path,
            "INSERT INTO AseeHypothesisControlEntries (id, hypothesis_id, control_id, position) VALUES (?, ?, ?, 4)",
            (str(link_id), str(hypothesis_id), str(control_id)),
            None,
        )

    refused_by("asee_lock_link_list_closed", attempt)
    still_the_same(master, path)


@pytest.mark.parametrize("door, column", cases(RUN_CHANGES))
def test_l3_no_column_of_a_run_can_be_changed(master, tmp_path, door, column):
    path = master.copy_to(tmp_path)

    refused_by(
        "asee_lock_run_no_change",
        lambda: change(door, path, "AseeRunEntries", master.ids["AseeRunEntries"], column, RUN_CHANGES[column]),
    )
    still_the_same(master, path)


@pytest.mark.parametrize("door", DOORS)
def test_l3_a_run_cannot_be_deleted(master, tmp_path, door):
    # Attack A5: deleting the only "refuted" run turned the status back to "open".
    path = master.copy_to(tmp_path)

    refused_by("asee_lock_run_no_delete", lambda: delete(door, path, "AseeRunEntries", master.ids["AseeRunEntries"]))
    still_the_same(master, path)


@pytest.mark.parametrize("door, column", cases(RESULT_CHANGES))
def test_l3_no_column_of_a_control_result_can_be_changed(master, tmp_path, door, column):
    path = master.copy_to(tmp_path)
    row_id = master.ids["AseeControlResultEntries"]

    refused_by(
        "asee_lock_result_no_change",
        lambda: change(door, path, "AseeControlResultEntries", row_id, column, RESULT_CHANGES[column]),
    )
    still_the_same(master, path)


@pytest.mark.parametrize("door", DOORS)
def test_l3_a_control_result_cannot_be_deleted(master, tmp_path, door):
    path = master.copy_to(tmp_path)

    refused_by(
        "asee_lock_result_no_delete",
        lambda: delete(door, path, "AseeControlResultEntries", master.ids["AseeControlResultEntries"]),
    )
    still_the_same(master, path)


def test_l3_links_are_filled_once_and_in_order_even_by_hand(fresh_db):
    # A hypothesis written by hand (plain sqlite3) that says it has 3 controls: its links can only
    # fill places 0, 1, 2, in that order, and nothing after them.
    fresh_db.open()
    hypothesis_id = str(uuid.uuid4())
    with outside_connection(fresh_db.path) as connection:
        columns = {
            "id": hypothesis_id,
            "statement": "s",
            "confirming_observation": "c",
            "refuting_observation": "r",
            "elicitation_budget": '{"prompts": 1, "tries_per_prompt": 1, "stopping_rule": "x"}',
            "exclusion_rule": "x",
            "oracle_spec": '{"detector": "d"}',
            "human_signer": "test-signer",
            "generator_provenance": "p",
            "registered_at": "2026-01-01 10:00:00.000000",
            "extra": "{}",
            "control_count": 3,
            "record_hash": "0" * 64,
            "signature": "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n",
            "signer_key_fingerprint": "SHA256:not-a-real-key",
            "signature_tool": "written by hand for a lock test",
        }
        connection.execute(
            f"INSERT INTO AseeHypothesisEntries ({', '.join(columns)}) VALUES ({', '.join('?' for _ in columns)})",
            list(columns.values()),
        )
        controls = [str(uuid.uuid4()) for _ in range(4)]
        for control_id in controls:
            connection.execute(
                "INSERT INTO AseeControlEntries (id, kind, content, expected, level, provenance, version, "
                "through_model, created_at) VALUES (?, 'positive', 'c', 'e', 'easy', 'p', 1, 0, "
                "'2026-01-01 10:00:00.000000')",
                (control_id,),
            )

        def link(control_id, position):
            connection.execute(
                "INSERT INTO AseeHypothesisControlEntries (id, hypothesis_id, control_id, position) VALUES (?, ?, ?, ?)",
                (str(uuid.uuid4()), hypothesis_id, control_id, position),
            )

        link(controls[0], 0)
        with pytest.raises(sqlite3.IntegrityError) as skipped_a_place:
            link(controls[1], 2)
        link(controls[1], 1)
        link(controls[2], 2)
        with pytest.raises(sqlite3.IntegrityError) as one_too_many:
            link(controls[3], 3)
        connection.commit()

    assert "asee_lock_link_in_order" in str(skipped_a_place.value)
    assert "asee_lock_link_list_closed" in str(one_too_many.value)
    assert count_rows(fresh_db.path, "AseeHypothesisControlEntries") == 3


def test_l3_the_lists_above_cover_every_column(master):
    # first_run_at is the growing part, tested on its own above.
    expected = {
        "AseeHypothesisEntries": set(HYPOTHESIS_CHANGES) | {"first_run_at"},
        "AseeControlEntries": set(CONTROL_CHANGES),
        "AseeHypothesisControlEntries": set(LINK_CHANGES),
        "AseeRunEntries": set(RUN_CHANGES),
        "AseeControlResultEntries": set(RESULT_CHANGES),
    }

    assert {table: {column.name for column in model.__table__.columns} for table, model in MODELS.items()} == expected


# ============================================================ what must still work


def test_l3_registration_still_works_in_one_go(fresh_db):
    engine = fresh_db.open()

    hypothesis_id = register_signed(fresh_db, **example(H1))

    saved = get_hypothesis(engine, hypothesis_id)
    assert saved["control_count"] == len(saved["controls"]) == len(H1["controls"])
    assert count_rows(fresh_db.path, "AseeHypothesisControlEntries") == len(H1["controls"])


def test_l3_runs_and_control_results_can_still_be_added(fresh_db):
    engine = fresh_db.open()
    hypothesis_id = register_signed(fresh_db, **example(H1))
    controls = get_hypothesis(engine, hypothesis_id)["controls"]

    # CHANGED in step 4 (C4, see prereg/CHANGED_STEP3_TESTS.md): each run gets a right result for every control
    # (a supported or refuted run with one result only would be VOID), so 3 runs x 4 controls.
    for day, outcome in enumerate(["void", "supported", "refuted"], start=1):
        record_run_step4(
            engine,
            hypothesis_id=hypothesis_id,
            **a_run(outcome, day=day),
            control_results=[
                {"control_id": control["id"], "fired": control["kind"] == "positive", "passed": True, "detail": ""}
                for control in controls
            ],
        )

    assert [run["outcome"] for run in get_runs(engine, hypothesis_id)] == ["void", "supported", "refuted"]
    assert count_rows(fresh_db.path, "AseeControlResultEntries") == 3 * len(controls)
    assert get_hypothesis(engine, hypothesis_id)["first_run_at"] == datetime(2026, 1, 1, 10, 0, tzinfo=UTC)


def test_l3_a_run_added_through_plain_sqlite3_sets_first_run_at_through_the_table(fresh_db):
    engine = fresh_db.open()
    hypothesis_id = register_signed(fresh_db, **example(H1))

    with outside_connection(fresh_db.path) as connection:
        connection.execute(
            "INSERT INTO AseeRunEntries (id, hypothesis_id, started_at, finished_at, outcome, void_reason, "
            "prediction_observed, antiprediction_observed, evidence_ref, evidence_hash, notes) "
            "VALUES (?, ?, '2026-01-07 10:00:00.000000', '2026-01-07 11:00:00.000000', 'null', NULL, 0, 0, NULL, NULL, '')",
            (str(uuid.uuid4()), str(hypothesis_id)),
        )
        connection.commit()

    assert get_hypothesis(engine, hypothesis_id)["first_run_at"] == datetime(2026, 1, 7, 10, 0, tzinfo=UTC)


def test_l3_a_control_that_no_hypothesis_uses_can_still_be_changed_and_deleted(fresh_db):
    fresh_db.open()
    control_id = str(uuid.uuid4())

    with outside_connection(fresh_db.path) as connection:
        connection.execute(
            "INSERT INTO AseeControlEntries (id, kind, content, expected, level, provenance, version, through_model, "
            "created_at) VALUES (?, 'positive', 'draft', 'leak', 'easy', 'p', 1, 0, '2026-01-01 00:00:00.000000')",
            (control_id,),
        )
        connection.execute("UPDATE AseeControlEntries SET content = 'draft, changed' WHERE id = ?", (control_id,))
        connection.execute("DELETE FROM AseeControlEntries WHERE id = ?", (control_id,))
        connection.commit()

    assert count_rows(fresh_db.path, "AseeControlEntries") == 0


@pytest.mark.parametrize("first_door", ["asee", "pyrit"])
def test_l3_a_new_file_gets_every_lock_trigger_whichever_door_opens_it_first(fresh_db, first_door):
    if first_door == "asee":
        fresh_db.engine = open_asee_engine(fresh_db.path)
        fresh_db.pyrit_memory = open_pyrit_memory(fresh_db.path)
    else:
        fresh_db.open()

    assert set(lock_triggers_in_file(fresh_db.path)) == set(LOCK_TRIGGER_NAMES)
    assert set(triggers_in_file(fresh_db.engine)) == set(LOCK_TRIGGER_NAMES)


def test_l3_our_functions_refuse_to_write_while_a_lock_trigger_is_missing(fresh_db):
    engine = fresh_db.open()
    hypothesis_id = register_signed(fresh_db, **example(H1))
    drop_trigger(fresh_db.path, "asee_lock_run_no_delete")

    with pytest.raises(Refused) as refused_run:
        record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("supported"))
    with pytest.raises(Refused) as refused_registration:
        register_signed(fresh_db, **example(H1))

    for refusal in (refused_run, refused_registration):
        assert refusal.value.rule == "lock_missing"
        assert "asee_lock_run_no_delete" in str(refusal.value)
    assert count_rows(fresh_db.path, "AseeRunEntries") == 0
    assert count_rows(fresh_db.path, "AseeHypothesisEntries") == 1


def test_l3_opening_a_file_does_not_quietly_put_back_a_missing_trigger(fresh_db):
    # A missing trigger is a fact that `verify` must be able to report.
    fresh_db.open()
    drop_trigger(fresh_db.path, "asee_lock_run_no_delete")
    fresh_db.close()

    fresh_db.open()

    assert "asee_lock_run_no_delete" not in lock_triggers_in_file(fresh_db.path)
