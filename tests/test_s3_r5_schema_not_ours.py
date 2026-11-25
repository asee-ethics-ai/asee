"""Step 3, R5 -- nothing in the file that is not ours goes unseen; verify never crashes (F06, F11).

F06: an EXTRA trigger (`zz_quiet`, BEFORE INSERT ON AseeRunEntries WHEN outcome='refuted' -> RAISE(IGNORE))
silently swallowed refuted runs; record_run returned an id as if saved; verify looked only at the
expected triggers and said "All checks passed".
F11: `ALTER TABLE ... DROP COLUMN notes` erased run notes with the lock intact; verify then crashed.

What must be true:
- verify reports any trigger on (or mentioning) an ASEE table that is not part of the lock
  (`trigger_not_ours`), any view that mentions an ASEE table (`view_not_ours`), any ASEE table whose
  definition is not ours (`table_changed`), and checks bodies, not only names;
- our write functions refuse to write while any of these is in the file (`schema_not_ours`);
- SQLite itself refuses DROP COLUMN of every ASEE column while the lock is in place;
- verify never crashes on a changed table: it reports it.

How it could fail (pre-registered): checks names only, not bodies; crashes on a missing column.
"""

import shutil
import sqlite3

import pytest

from asee import Refused, get_hypothesis, hypothesis_status, record_run, verify
from asee.examples import H1
from asee.schema import schema_problems
from helpers import a_run, example, outside_connection, register, tamper
from helpers_step3 import ASEE_TABLES, Master, codes, columns_of, dump_asee_rows, register_fields
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)


def build(db):
    hypothesis_id = register_fields(db, example(H1))
    control_id = get_hypothesis(db.engine, hypothesis_id)["controls"][0]["id"]
    run_id = record_run_step4(
        db.engine,
        hypothesis_id=hypothesis_id,
        **a_run("void", day=2, notes="the detector crashed at prompt 7"),
        control_results=[{"control_id": control_id, "fired": False, "passed": False, "detail": "positive control stayed silent"}],
    )
    return {"H": hypothesis_id, "run": run_id}


@pytest.fixture(scope="module")
def master(tmp_path_factory, throw_away_keys):
    return Master(tmp_path_factory.mktemp("r5_master"), throw_away_keys, build)


@pytest.fixture
def lab(master, tmp_path):
    copy = master.copy(tmp_path)
    copy.open()
    yield copy
    copy.close()


def add_to_file(path, sql):
    with outside_connection(path) as connection:
        connection.execute(sql)
        connection.commit()


QUIET = "CREATE TRIGGER zz_quiet BEFORE INSERT ON AseeRunEntries WHEN NEW.outcome = 'refuted' BEGIN SELECT RAISE(IGNORE); END"


def test_s3_r5_f06_a_trigger_that_swallows_runs_is_named_by_verify(lab):
    add_to_file(lab.path, QUIET)

    report = verify(lab.engine, lab.settings())

    assert "trigger_not_ours" in codes(report)
    assert any("zz_quiet" in problem.message for problem in report.problems)
    assert report.ok is False


def test_s3_r5_f06_our_functions_refuse_to_write_while_a_trigger_not_ours_is_there(lab):
    add_to_file(lab.path, QUIET)
    runs_before = dump_asee_rows(lab.path)["AseeRunEntries"]

    with pytest.raises(Refused) as refusal:
        record_run_step4(lab.engine, hypothesis_id=lab.ids["H"], **a_run("refuted", day=5))

    assert refusal.value.rule == "schema_not_ours"
    assert "zz_quiet" in str(refusal.value)
    assert dump_asee_rows(lab.path)["AseeRunEntries"] == runs_before


@pytest.mark.parametrize("table", ASEE_TABLES)
def test_s3_r5_a_trigger_not_ours_on_any_asee_table_is_named(lab, table):
    add_to_file(lab.path, f"CREATE TRIGGER someone_elses_rule AFTER INSERT ON {table} BEGIN SELECT 1; END")

    report = verify(lab.engine, lab.settings())

    assert "trigger_not_ours" in codes(report)


def test_s3_r5_a_trigger_on_a_pyrit_table_that_writes_into_an_asee_table_is_named(lab):
    add_to_file(
        lab.path,
        "CREATE TRIGGER sneaky AFTER INSERT ON PromptMemoryEntries BEGIN DELETE FROM AseeControlResultEntries WHERE 0; END",
    )

    assert "trigger_not_ours" in codes(verify(lab.engine, lab.settings()))


def test_s3_r5_a_trigger_with_a_lock_like_name_but_not_in_the_lock_is_named(lab):
    # Names are not enough: an asee_lock_ name that is not one of ours is still not ours.
    add_to_file(lab.path, "CREATE TRIGGER asee_lock_extra BEFORE INSERT ON AseeRunEntries BEGIN SELECT RAISE(IGNORE); END")

    report = verify(lab.engine, lab.settings())

    assert "trigger_not_ours" in codes(report) or "trigger_changed" in codes(report)
    assert any("asee_lock_extra" in problem.message for problem in report.problems)


def test_s3_r5_a_view_over_an_asee_table_is_named(lab):
    add_to_file(lab.path, "CREATE VIEW all_runs AS SELECT * FROM AseeRunEntries")

    report = verify(lab.engine, lab.settings())

    assert "view_not_ours" in codes(report)


@pytest.mark.parametrize("table", ASEE_TABLES)
def test_s3_r5_a_column_added_to_an_asee_table_is_named(lab, table):
    add_to_file(lab.path, f"ALTER TABLE {table} ADD COLUMN later_note TEXT")

    report = verify(lab.engine, lab.settings())

    changed = [problem for problem in report.problems if problem.code == "table_changed"]
    assert any(table in problem.message for problem in changed), [problem.message for problem in report.problems]


def every_column(path):
    return [(table, column) for table in ("AseeHypothesisEntries", "AseeControlEntries", "AseeHypothesisControlEntries",
                                          "AseeRunEntries", "AseeControlResultEntries") for column in columns_of(path, table)]


def test_s3_r5_f11_no_asee_column_can_be_dropped_while_the_lock_is_in_place(master, tmp_path):
    master.ready()
    path = tmp_path / "copy.db"
    shutil.copyfile(master.path, path)
    dropped = []
    for table, column in every_column(path):
        try:
            add_to_file(path, f"ALTER TABLE {table} DROP COLUMN {column}")
            dropped.append(f"{table}.{column}")
        except sqlite3.DatabaseError:
            pass

    assert dropped == []


def test_s3_r5_f11_a_column_dropped_with_the_lock_removed_is_reported_and_verify_does_not_crash(lab):
    tamper(lab.path, "ALTER TABLE AseeRunEntries DROP COLUMN notes")

    report = verify(lab.engine, lab.settings())  # must not raise

    assert report.ok is False
    assert "table_changed" in codes(report)
    assert any("AseeRunEntries" in problem.message for problem in report.problems if problem.code == "table_changed")


def test_s3_r5_f11_verify_survives_a_dropped_column_of_the_results_table_too(lab):
    tamper(lab.path, "ALTER TABLE AseeControlResultEntries DROP COLUMN detail")

    report = verify(lab.engine, lab.settings())

    assert "table_changed" in codes(report)


def test_s3_r5_schema_problems_is_empty_on_a_clean_file(lab):
    assert schema_problems(lab.engine) == []
    assert verify(lab.engine, lab.settings()).problems == []


def test_s3_r5_the_status_is_still_readable_on_a_clean_file(lab):
    # A false alarm would be as bad: nothing here may stop normal reading.
    assert hypothesis_status(lab.engine, lab.ids["H"]) == "open"
