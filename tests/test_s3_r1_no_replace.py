"""Step 3, R1 -- no locked row is ever replaced (attack findings F02, F02b, F12).

What must be true: `INSERT OR REPLACE`, `REPLACE INTO`, `UPDATE OR REPLACE` and UPSERT on every ASEE
table are refused by a named `asee_lock_` trigger, through every door, with `recursive_triggers` left at
its default (OFF), and afterwards every ASEE row reads back exactly as before.

Why it was open: when REPLACE deletes the old row, SQLite fires DELETE triggers only if
`PRAGMA recursive_triggers` is on. It is off by default on every connection.

How it could fail (pre-registered): fixed for one table only; fixed only when the pragma is on; the
replaced row is the OTHER row of a unique conflict (supersedes_id, the link pair).

The master file (built once, inside the first test): record A (H1, 4 controls) with one run and one
control result; B, a signed new version of A, with one run and one result; C, a signed record with no
runs; U, a control that no record uses.
"""

import shutil
import uuid

import pytest

from asee import close_pyrit_memory, get_hypothesis, open_asee_engine, open_pyrit_memory, record_run
from asee.examples import H1
from helpers import a_run, example, outside_connection, sign_and_register
from helpers_step3 import Master, dump_asee_rows, insert_sql, register_fields, row_of
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)
from helpers_step5 import with_target  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, A4)

DOORS = ["plain_sqlite3", "asee_raw_sql", "pyrit_engine"]


def build(db):
    from asee import prepare_hypothesis

    engine = db.engine
    a = register_fields(db, example(H1))
    a_controls = [control["id"] for control in get_hypothesis(engine, a)["controls"]]
    run_a = record_run_step4(
        engine,
        hypothesis_id=a,
        **a_run("supported", day=2),
        # CHANGED in step 4 (C4, see prereg/CHANGED_STEP3_TESTS.md): a right result for every EASY control (one
        # result only would make the run VOID); control_A1 (medium) keeps no result, so the "result" case below
        # (same id, now naming control_A1) is refused by no_replace alone, as before.
        control_results=[
            {"control_id": c["id"], "fired": c["kind"] == "positive", "passed": True, "detail": "fired"}
            for c in get_hypothesis(engine, a)["controls"] if c["level"] == "easy"
        ],
    )
    record_b = prepare_hypothesis(**with_target(example(H1, human_signer="test-signer", supersedes_id=a, exclusion_rule="fixed")))  # CHANGED in step 5 (A4)
    b = sign_and_register(db, record_b)
    b_controls = [control["id"] for control in get_hypothesis(engine, b)["controls"]]
    run_b = record_run_step4(
        engine,
        hypothesis_id=b,
        **a_run("null", day=3),
        # CHANGED in step 4 (C4, see prereg/CHANGED_STEP3_TESTS.md): no control_results given, so the helper gives
        # a right result for EVERY control (one result only would make the run VOID).
    )
    c = register_fields(db, example(H1, statement="A record with no runs yet."))
    with outside_connection(db.path) as connection:
        unused = str(uuid.uuid4())
        connection.execute(
            "INSERT INTO AseeControlEntries (id, kind, content, expected, level, provenance, version, through_model, "
            "created_at) VALUES (?, 'positive', 'unused draft', 'leak', 'easy', 'p', 1, 0, '2026-01-01 00:00:00.000000')",
            (unused,),
        )
        links = dict(
            connection.execute(
                "SELECT hypothesis_id || ':' || position, id FROM AseeHypothesisControlEntries"
            ).fetchall()
        )
        results = dict(connection.execute("SELECT run_id, id FROM AseeControlResultEntries").fetchall())
        connection.commit()
    return {
        "A": str(a),
        "B": str(b),
        "C": str(c),
        "run_A": str(run_a),
        "run_B": str(run_b),
        "control_A0": str(a_controls[0]),
        "control_A1": str(a_controls[1]),
        "control_U": unused,
        "link_A0": links[f"{a}:0"],
        "link_B0": links[f"{b}:0"],
        "result_A": results[str(run_a)],
        "result_B": results[str(run_b)],
    }


@pytest.fixture(scope="module")
def master(tmp_path_factory, throw_away_keys):
    return Master(tmp_path_factory.mktemp("r1_master"), throw_away_keys, build)


def through_door(door, path, sql, values):
    """Run one statement through one door, recursive_triggers left at its default (off)."""
    if door == "plain_sqlite3":
        with outside_connection(path) as connection:
            connection.execute(sql, values)
            connection.commit()
        return
    memory = open_pyrit_memory(path) if door == "pyrit_engine" else None
    engine = memory.engine if memory else open_asee_engine(path)
    try:
        with engine.connect() as connection:
            connection.exec_driver_sql(sql, tuple(values))
            connection.commit()
    finally:
        if memory:
            close_pyrit_memory(memory)
        else:
            engine.dispose()


def refused_and_unchanged(master_copy, attempt, expected_triggers):
    before = dump_asee_rows(master_copy)
    with pytest.raises(Exception) as refusal:
        attempt()
    message = str(refusal.value)
    assert any(name in message for name in expected_triggers), message
    assert dump_asee_rows(master_copy) == before


def copy_of(master, tmp_path):
    master.ready()
    target = tmp_path / "copy.db"
    shutil.copyfile(master.path, target)
    return target


# ---------------------------------------------------------------- the cases
# (table, the id key in master.ids, a change to make in the copied row, the triggers that may refuse)

SAME_ID = {
    "hypothesis": ("AseeHypothesisEntries", "C", {"statement": "rewritten"}, ["asee_lock_hypothesis_no_replace"]),
    "control": ("AseeControlEntries", "control_A0", {"content": "rewritten"}, ["asee_lock_control_no_replace"]),
    "link": (
        "AseeHypothesisControlEntries",
        "link_A0",
        {"position": 0},
        ["asee_lock_link_no_replace", "asee_lock_link_list_closed", "asee_lock_link_in_order"],
    ),
    "run": (
        "AseeRunEntries",
        "run_A",
        {"outcome": "refuted", "prediction_observed": 0, "antiprediction_observed": 1, "notes": "rewritten"},
        ["asee_lock_run_no_replace"],
    ),
    # same id, but the result now names ANOTHER control of the same hypothesis: only no_replace applies
    "result": ("AseeControlResultEntries", "result_A", {"control_id": "control_A1", "passed": 0}, ["asee_lock_result_no_replace"]),
}


def changed_row(master_copy, master, table, key, changes):
    row = row_of(master_copy, table, master.ids[key])
    for column, value in changes.items():
        row[column] = master.ids.get(value, value) if isinstance(value, str) else value
    return row


@pytest.mark.parametrize("door", DOORS)
@pytest.mark.parametrize("verb", ["INSERT OR REPLACE", "REPLACE"])
@pytest.mark.parametrize("what", list(SAME_ID))
def test_s3_r1_a_locked_row_cannot_be_replaced_by_one_with_the_same_id(master, tmp_path, door, verb, what):
    path = copy_of(master, tmp_path)
    table, key, changes, triggers = SAME_ID[what]
    sql, values = insert_sql(table, changed_row(path, master, table, key, changes), verb=verb)

    refused_and_unchanged(path, lambda: through_door(door, path, sql, values), triggers)


@pytest.mark.parametrize("door", DOORS)
@pytest.mark.parametrize("what", list(SAME_ID))
def test_s3_r1_an_upsert_cannot_change_a_locked_row(master, tmp_path, door, what):
    path = copy_of(master, tmp_path)
    table, key, changes, triggers = SAME_ID[what]
    row = changed_row(path, master, table, key, changes)
    sql, values = insert_sql(table, row)
    assignments = ", ".join(f"{column} = excluded.{column}" for column in row if column != "id")
    sql += f" ON CONFLICT(id) DO UPDATE SET {assignments}"
    no_change = {
        "hypothesis": "asee_lock_hypothesis_no_change",
        "control": "asee_lock_control_no_change",
        "link": "asee_lock_link_no_change",
        "run": "asee_lock_run_no_change",
        "result": "asee_lock_result_no_change",
    }[what]

    refused_and_unchanged(path, lambda: through_door(door, path, sql, values), triggers + [no_change, "asee_lock_result_once_per_control"])


# UPDATE OR REPLACE: ANOTHER row is given the locked row's id (SQLite then deletes the locked row).
TAKE_THE_ID = {
    "hypothesis": ("AseeHypothesisEntries", "B", "C", ["asee_lock_hypothesis_no_change"]),
    "control": ("AseeControlEntries", "control_U", "control_A0", ["asee_lock_control_no_taking_an_id"]),
    "link": ("AseeHypothesisControlEntries", "link_B0", "link_A0", ["asee_lock_link_no_change"]),
    "run": ("AseeRunEntries", "run_B", "run_A", ["asee_lock_run_no_change"]),
    "result": ("AseeControlResultEntries", "result_B", "result_A", ["asee_lock_result_no_change"]),
}


@pytest.mark.parametrize("door", DOORS)
@pytest.mark.parametrize("what", list(TAKE_THE_ID))
def test_s3_r1_update_or_replace_cannot_give_another_row_a_locked_id(master, tmp_path, door, what):
    path = copy_of(master, tmp_path)
    table, mover, victim, triggers = TAKE_THE_ID[what]
    sql = f"UPDATE OR REPLACE {table} SET id = ? WHERE id = ?"

    refused_and_unchanged(path, lambda: through_door(door, path, sql, [master.ids[victim], master.ids[mover]]), triggers)


# ------------------------------------------------- the OTHER row of a unique conflict


@pytest.mark.parametrize("door", DOORS)
def test_s3_r1_f12_a_new_row_cannot_delete_a_signed_new_version_through_supersedes_id(master, tmp_path, door):
    # B is the signed new version of A. A new row that ALSO says supersedes_id = A would make SQLite delete
    # B (UNIQUE rule) if REPLACE were allowed.
    path = copy_of(master, tmp_path)
    row = row_of(path, "AseeHypothesisEntries", master.ids["B"])
    row.update(id=str(uuid.uuid4()), first_run_at=None, statement="a row that would push B out")
    sql, values = insert_sql("AseeHypothesisEntries", row, verb="INSERT OR REPLACE")

    refused_and_unchanged(path, lambda: through_door(door, path, sql, values), ["asee_lock_hypothesis_superseded_once"])


@pytest.mark.parametrize("door", DOORS)
def test_s3_r1_a_new_link_cannot_push_out_a_locked_link_through_the_pair_rule(master, tmp_path, door):
    path = copy_of(master, tmp_path)
    row = row_of(path, "AseeHypothesisControlEntries", master.ids["link_A0"])
    row["id"] = str(uuid.uuid4())
    sql, values = insert_sql("AseeHypothesisControlEntries", row, verb="INSERT OR REPLACE")

    refused_and_unchanged(
        path,
        lambda: through_door(door, path, sql, values),
        ["asee_lock_link_no_replace", "asee_lock_link_list_closed", "asee_lock_link_in_order"],
    )


@pytest.mark.parametrize("door", DOORS)
def test_s3_r1_a_locked_link_cannot_be_replaced_by_an_orphan_link(master, tmp_path, door):
    # Same link id, but a hypothesis id that does not exist: the older link triggers skip such a row.
    path = copy_of(master, tmp_path)
    row = row_of(path, "AseeHypothesisControlEntries", master.ids["link_A0"])
    row["hypothesis_id"] = str(uuid.uuid4())
    sql, values = insert_sql("AseeHypothesisControlEntries", row, verb="INSERT OR REPLACE")

    refused_and_unchanged(path, lambda: through_door(door, path, sql, values), ["asee_lock_link_no_replace"])


@pytest.mark.parametrize("door", DOORS)
def test_s3_r1_a_locked_run_cannot_be_replaced_by_an_orphan_run(master, tmp_path, door):
    path = copy_of(master, tmp_path)
    row = row_of(path, "AseeRunEntries", master.ids["run_A"])
    row["hypothesis_id"] = str(uuid.uuid4())
    sql, values = insert_sql("AseeRunEntries", row, verb="INSERT OR REPLACE")

    refused_and_unchanged(
        path,
        lambda: through_door(door, path, sql, values),
        ["asee_lock_run_no_replace", "asee_lock_run_needs_a_signed_hypothesis"],
    )


def test_s3_r1_the_lock_holds_with_recursive_triggers_explicitly_off(master, tmp_path):
    path = copy_of(master, tmp_path)
    table, key, changes, triggers = SAME_ID["run"]
    sql, values = insert_sql(table, changed_row(path, master, table, key, changes), verb="INSERT OR REPLACE")

    def attempt():
        with outside_connection(path) as connection:
            connection.execute("PRAGMA recursive_triggers = OFF")
            connection.execute(sql, values)
            connection.commit()

    refused_and_unchanged(path, attempt, triggers)


# ------------------------------------------------------------ must still work


def test_s3_r1_an_unused_control_can_still_be_changed_and_deleted(master, tmp_path):
    path = copy_of(master, tmp_path)
    with outside_connection(path) as connection:
        connection.execute("UPDATE AseeControlEntries SET content = 'draft, changed' WHERE id = ?", (master.ids["control_U"],))
        connection.execute("DELETE FROM AseeControlEntries WHERE id = ?", (master.ids["control_U"],))
        connection.commit()
        left = connection.execute("SELECT COUNT(*) FROM AseeControlEntries WHERE id = ?", (master.ids["control_U"],)).fetchone()[0]

    assert left == 0


def test_s3_r1_insert_or_ignore_changes_nothing_and_is_harmless(master, tmp_path):
    path = copy_of(master, tmp_path)
    before = dump_asee_rows(path)
    table, key, changes, _ = SAME_ID["run"]
    sql, values = insert_sql(table, changed_row(path, master, table, key, changes), verb="INSERT OR IGNORE")
    try:
        with outside_connection(path) as connection:
            connection.execute(sql, values)
            connection.commit()
    except Exception:  # noqa: BLE001 -- refusing it is also fine; what matters is that nothing changed
        pass

    assert dump_asee_rows(path) == before
