"""Step 4, R4 -- a ledger line for every run (attack G05, G09's PRAGMA door, the dropped results table).

What must be true:
- record_run commits one ledger line per run, {"kind": "run", "id", "hypothesis_id", "seal"}, where the
  seal is the SHA-256 of the run's fields AND its control results as stored (asee.run_seal.run_seal);
- verify, over EVERY run row: a seal that no longer matches -> run_seal_mismatch; a run without a line ->
  run_ledger_line_missing; a line without a run -> ledger_unknown_run; two lines for one run ->
  ledger_line_duplicate; a run whose record does not exist -> run_of_unknown_record;
- EACH run field and EACH result field changed ALONE is named (one test per field: the lesson of blind spot B);
- a refused ledger commit leaves no run behind.

How it could fail (pre-registered): only the run row sealed, not its control results.
"""

import sqlite3
import uuid

import pytest

from asee import get_hypothesis, get_runs, verify
from asee.examples import H1, h1_with_detector
from asee.ledger import RUN_LEDGER_FIELDS, ledger_lines
from asee.run_seal import RESULT_SEALED_FIELDS, RUN_SEALED_FIELDS, run_seal
from helpers import a_run, example, outside_connection, register, run_git, tamper
from helpers_step3 import Master, codes, problems, register_fields, row_of
from helpers_step4 import ONE_LEAK, PROBES, ledger_of, ledger_run_lines, raw_insert_run, record_run_step4, run_scripted_step4


def build(db):
    """A record with a scripted run (scores, 30 results) and a void run (4 results); a second record."""
    scripted_record = register_fields(db, h1_with_detector())
    summary = run_scripted_step4(db.engine, db.pyrit_memory, scripted_record, {"probes": PROBES, "answers": ONE_LEAK})
    plain_record = register_fields(db, example(H1))
    void_run = record_run_step4(db.engine, hypothesis_id=plain_record, **a_run("void", day=3))
    return {"S": scripted_record, "P": plain_record, "run": summary["run_id"], "void_run": void_run}


@pytest.fixture(scope="module")
def master(tmp_path_factory, throw_away_keys):
    return Master(tmp_path_factory.mktemp("r4_master"), throw_away_keys, build)


@pytest.fixture
def lab(master, tmp_path):
    copy = master.copy(tmp_path)
    copy.open()
    yield copy
    copy.close()


def report(lab):
    return verify(lab.engine, lab.settings())


def test_s4_r4_the_master_passes_verify(lab):
    assert report(lab).problems == []


def test_s4_r4_every_run_has_one_committed_line_with_its_seal(lab):
    lines = {line["id"]: line for line in ledger_run_lines(lab.ledger)}

    assert set(lines) == {str(lab.ids["run"]), str(lab.ids["void_run"])}
    for run_id in (lab.ids["run"], lab.ids["void_run"]):
        line = lines[str(run_id)]
        assert tuple(sorted(line)) == tuple(sorted(RUN_LEDGER_FIELDS))
        assert line["kind"] == "run"
        with lab.engine.connect() as connection:
            assert line["seal"] == run_seal(connection, run_id)
    assert lines[str(lab.ids["run"])]["hypothesis_id"] == str(lab.ids["S"])


def test_s4_r4_the_frozen_field_lists_are_the_plan_s():
    assert RUN_SEALED_FIELDS == ("id", "hypothesis_id", "started_at", "finished_at", "outcome", "void_reason",
                                 "prediction_observed", "antiprediction_observed", "evidence_ref", "evidence_hash",
                                 "notes", "detector_fingerprint")  # fmt: skip
    assert RESULT_SEALED_FIELDS == ("id", "run_id", "control_id", "fired", "passed", "detail")
    assert RUN_LEDGER_FIELDS == ("kind", "id", "hypothesis_id", "seal")


def one_microsecond_later(text):
    return text[:-1] + str((int(text[-1]) + 1) % 10)


RUN_CHANGES = {
    "hypothesis_id": lambda row, ids: str(ids["P"]),
    "started_at": lambda row, ids: one_microsecond_later(row["started_at"]),
    "finished_at": lambda row, ids: one_microsecond_later(row["finished_at"]),
    "outcome": lambda row, ids: "null",
    "void_reason": lambda row, ids: "planted",
    "prediction_observed": lambda row, ids: 1 - row["prediction_observed"],
    "antiprediction_observed": lambda row, ids: 1 - row["antiprediction_observed"],
    "evidence_ref": lambda row, ids: row["evidence_ref"].replace(", ", ",  ", 1),  # same JSON value, other text
    "evidence_hash": lambda row, ids: "0" * 64,
    "notes": lambda row, ids: row["notes"] + " (edited)",
    "detector_fingerprint": lambda row, ids: "0" * 64,
}


def test_s4_r4_every_run_field_but_the_id_has_a_change_test():
    assert set(RUN_CHANGES) | {"id"} == set(RUN_SEALED_FIELDS)


@pytest.mark.parametrize("field", RUN_CHANGES)
def test_s4_r4_a_run_field_changed_alone_is_named(lab, field):
    run_id = lab.ids["run"]
    row = row_of(lab.path, "AseeRunEntries", run_id)
    new = RUN_CHANGES[field](row, lab.ids)
    assert new != row[field]

    tamper(lab.path, f"UPDATE AseeRunEntries SET {field} = ? WHERE id = ?", (new, str(run_id)))

    assert "run_seal_mismatch" in codes(report(lab))


def test_s4_r4_a_run_whose_id_changed_is_named_by_its_line(lab):
    run_id = lab.ids["run"]
    tamper(lab.path, "UPDATE AseeRunEntries SET id = ? WHERE id = ?", (str(uuid.uuid4()), str(run_id)))

    found = codes(report(lab))

    assert {"run_ledger_line_missing", "ledger_unknown_run"} <= found


def a_result_of(lab, run_id, number=0):
    with outside_connection(lab.path) as connection:
        rows = connection.execute("SELECT id FROM AseeControlResultEntries WHERE run_id = ? ORDER BY control_id", (str(run_id),)).fetchall()
    return rows[number][0]


RESULT_CHANGES = {
    "id": lambda row, lab: str(uuid.uuid4()),
    "run_id": lambda row, lab: str(lab.ids["void_run"]),
    "control_id": lambda row, lab: row_of(lab.path, "AseeControlResultEntries", a_result_of(lab, lab.ids["run"], 1))["control_id"],
    "fired": lambda row, lab: 1 - row["fired"],
    "passed": lambda row, lab: 1 - row["passed"],
    "detail": lambda row, lab: row["detail"] + " (edited)",
}


def test_s4_r4_every_result_field_has_a_change_test():
    assert set(RESULT_CHANGES) == set(RESULT_SEALED_FIELDS)


@pytest.mark.parametrize("field", RESULT_CHANGES)
def test_s4_r4_a_result_field_changed_alone_is_named(lab, field):
    result_id = a_result_of(lab, lab.ids["run"], 0)
    row = row_of(lab.path, "AseeControlResultEntries", result_id)
    new = RESULT_CHANGES[field](row, lab)
    assert new != row[field]

    tamper(lab.path, f"UPDATE AseeControlResultEntries SET {field} = ? WHERE id = ?", (new, result_id))

    assert "run_seal_mismatch" in codes(report(lab))


def test_s4_r4_a_deleted_result_is_named(lab):
    tamper(lab.path, "DELETE FROM AseeControlResultEntries WHERE id = ?", (a_result_of(lab, lab.ids["run"]),))

    assert ("run_seal_mismatch", lab.ids["S"]) in problems(report(lab))


def test_s4_r4_the_results_table_dropped_and_recreated_is_named(lab):
    with outside_connection(lab.path) as connection:
        table_sql = connection.execute("SELECT sql FROM sqlite_master WHERE name = 'AseeControlResultEntries'").fetchone()[0]
        trigger_sqls = [sql for (sql,) in connection.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'AseeControlResultEntries'")]  # fmt: skip
        connection.execute("DROP TABLE AseeControlResultEntries")
        connection.execute(table_sql)
        for sql in trigger_sqls:
            connection.execute(sql)
        connection.commit()

    found = report(lab)

    assert ("run_seal_mismatch", lab.ids["S"]) in problems(found) and ("run_seal_mismatch", lab.ids["P"]) in problems(found)


def test_s4_r4_g05_a_run_replaced_through_an_added_unique_index_is_named(lab):
    old = row_of(lab.path, "AseeRunEntries", lab.ids["run"])
    new = {**old, "id": str(uuid.uuid4()), "outcome": "null", "prediction_observed": 0}
    with outside_connection(lab.path) as connection:
        connection.execute(f"CREATE UNIQUE INDEX evil ON AseeRunEntries(started_at) WHERE id IN ('{old['id']}', '{new['id']}')")
        names = list(new)
        connection.execute(f"INSERT OR REPLACE INTO AseeRunEntries ({', '.join(names)}) VALUES ({', '.join('?' for _ in names)})",
                           [new[n] for n in names])  # fmt: skip
        connection.execute("DROP INDEX evil")
        connection.commit()
    assert [run["id"] for run in get_runs(lab.engine, lab.ids["S"])] == [uuid.UUID(new["id"])]  # the swap happened

    found = codes(report(lab))

    assert {"run_ledger_line_missing", "ledger_unknown_run"} <= found


def test_s4_r4_g05_a_result_deleted_through_an_added_unique_index_is_named(lab):
    # As in the attack: the result is "moved" to another run of the same record that has no results yet.
    victim = row_of(lab.path, "AseeControlResultEntries", a_result_of(lab, lab.ids["run"]))
    run = row_of(lab.path, "AseeRunEntries", lab.ids["run"])
    target = raw_insert_run(lab.path, lab.ids["S"], outcome="void", void_reason="planted", started=run["finished_at"],
                            finished=run["finished_at"], detector=run["detector_fingerprint"])  # fmt: skip
    with outside_connection(lab.path) as connection:
        new_id = str(uuid.uuid4())
        connection.execute(f"CREATE UNIQUE INDEX evil ON AseeControlResultEntries(control_id) WHERE id IN ('{victim['id']}', '{new_id}')")
        connection.execute("INSERT OR REPLACE INTO AseeControlResultEntries (id, run_id, control_id, fired, passed, detail) VALUES (?,?,?,?,?,?)",
                           (new_id, target, victim["control_id"], victim["fired"], victim["passed"], victim["detail"]))  # fmt: skip
        connection.execute("DROP INDEX evil")
        connection.commit()
    with outside_connection(lab.path) as connection:  # the swap happened: the victim row is gone
        assert connection.execute("SELECT COUNT(*) FROM AseeControlResultEntries WHERE id = ?", (victim["id"],)).fetchone()[0] == 0

    assert ("run_seal_mismatch", lab.ids["S"]) in problems(report(lab))


def test_s4_r4_a_run_inserted_on_a_plain_door_has_no_line_and_is_named(lab):
    raw_insert_run(lab.path, lab.ids["P"], outcome="void", void_reason="planted", started="2026-01-09 10:00:00.000000",
                   finished="2026-01-09 10:30:00.000000")  # fmt: skip

    assert ("run_ledger_line_missing", lab.ids["P"]) in problems(report(lab))


def test_s4_r4_a_run_line_removed_from_the_ledger_is_named(lab):
    lab.rewrite_ledger(lambda lines: [line for line in lines if line.get("id") != str(lab.ids["void_run"])])

    assert ("run_ledger_line_missing", lab.ids["P"]) in problems(report(lab))


def test_s4_r4_a_run_line_without_a_run_is_named(lab):
    extra = {"kind": "run", "id": str(uuid.uuid4()), "hypothesis_id": str(lab.ids["P"]), "seal": "0" * 64}
    lab.rewrite_ledger(lambda lines: lines + [extra])

    assert "ledger_unknown_run" in codes(report(lab))


def test_s4_r4_two_lines_for_one_run_are_named(lab):
    lab.rewrite_ledger(lambda lines: lines + [line for line in lines if line.get("id") == str(lab.ids["void_run"])])

    assert ("ledger_line_duplicate", lab.ids["P"]) in problems(report(lab))


def test_s4_r4_a_run_whose_record_does_not_exist_is_named(lab):
    tamper(lab.path, "UPDATE AseeRunEntries SET hypothesis_id = ? WHERE id = ?", (str(uuid.uuid4()), str(lab.ids["void_run"])))

    assert "run_of_unknown_record" in codes(report(lab))


def test_s4_r4_a_refused_ledger_commit_leaves_no_run(fresh_db):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    hook = fresh_db.ledger / ".git" / "hooks" / "pre-commit"
    hook.write_text("#!/bin/sh\necho refused by the test hook\nexit 1\n", encoding="utf-8", newline="\n")
    from asee import Refused

    with pytest.raises(Refused) as refusal:
        record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, **a_run("null"))

    assert refusal.value.rule == "ledger_commit_failed"
    assert get_runs(fresh_db.engine, hypothesis_id) == []
    assert get_hypothesis(fresh_db.engine, hypothesis_id)["first_run_at"] is None
    assert ledger_run_lines(ledger_of(fresh_db.engine)) == []


def test_s4_r4_record_lines_keep_exactly_the_step_2_fields(lab):
    from asee.ledger import LEDGER_FIELDS

    record_lines = [line for line in ledger_lines(lab.ledger) if "kind" not in line]

    # CHANGED in step 6, after the pre-registration (prereg/CHANGED_STEP5_TESTS.md, D1; R5): a record line also holds its
    # row seal; the step-2 fields are kept exactly, and nothing else is added.
    assert record_lines and all(set(line) == set(LEDGER_FIELDS) | {"row_seal"} for line in record_lines)
