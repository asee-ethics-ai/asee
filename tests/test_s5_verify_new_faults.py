"""Step 5 -- verify names every new fault (prereg/PLAN_STEP5.md, section 6).

Each fault is planted with the lock off (tamper), one at a time, in a copy of a master file that holds: a scripted
record with a run (S), an imported-answers record with a VOID run (I), and a refused attempt in the ledger.

How it could fail (pre-registered): a fault that only a test of the writing door would catch, never planted.
"""

import json
import uuid

import pytest

from asee import Refused, verify
from asee.examples import H1, h1_with_detector
from helpers import a_run, outside_connection, tamper
from helpers_step3 import Master, codes, note_codes, problems, register_fields
from helpers_step4 import ONE_LEAK, PROBES, record_run_step4, run_scripted_step4
from helpers_step5 import fingerprint_of, imported_spec, scripted_spec


def build(db):
    scripted = register_fields(db, {**h1_with_detector(), "target_spec": scripted_spec()})
    summary = run_scripted_step4(db.engine, db.pyrit_memory, scripted, {"probes": PROBES, "answers": ONE_LEAK})
    imported = register_fields(db, {**h1_with_detector(), "oracle_spec": H1["oracle_spec"], "target_spec": imported_spec()})
    void_run = record_run_step4(db.engine, hypothesis_id=imported, **a_run("void"))
    try:
        record_run_step4(db.engine, hypothesis_id=imported, **a_run("void", day=2), target_spec={**imported_spec(), "model_revision": "x"})
    except Refused:
        pass
    return {"S": scripted, "run": summary["run_id"], "I": imported, "void_run": void_run}


@pytest.fixture(scope="module")
def master(tmp_path_factory, throw_away_keys):
    return Master(tmp_path_factory.mktemp("verify5_master"), throw_away_keys, build)


@pytest.fixture
def lab(master, tmp_path):
    copy = master.copy(tmp_path)
    copy.open()
    yield copy
    copy.close()


def report(lab):
    return verify(lab.engine, lab.settings())


def test_s5_v_the_master_passes_verify_with_its_notes(lab):
    found = report(lab)

    assert found.problems == []
    assert ("refused_attempts", lab.ids["I"]) in note_codes(found)
    assert ("target_declared_not_proven", lab.ids["I"]) in note_codes(found)


def test_s5_v_a_deleted_record_target_row_is_named(lab):
    tamper(lab.path, "DELETE FROM AseeTargetEntries WHERE hypothesis_id = ?", (str(lab.ids["S"]),))

    assert ("target_spec_missing", lab.ids["S"]) in problems(report(lab))


def test_s5_v_an_edited_record_spec_is_named(lab):
    tamper(lab.path, "UPDATE AseeTargetEntries SET target_spec = ? WHERE hypothesis_id = ?",
           (json.dumps({**scripted_spec(), "probes": PROBES[::-1]}), str(lab.ids["S"])))  # fmt: skip

    assert ("target_spec_does_not_recompute", lab.ids["S"]) in problems(report(lab))


def test_s5_v_an_edited_record_spec_with_its_fingerprint_is_still_named(lab):
    other = {**scripted_spec(), "probes": PROBES[::-1]}
    tamper(lab.path, "UPDATE AseeTargetEntries SET target_spec = ?, target_fingerprint = ? WHERE hypothesis_id = ?",
           (json.dumps(other), fingerprint_of(other), str(lab.ids["S"])))  # fmt: skip

    assert ("target_spec_does_not_recompute", lab.ids["S"]) in problems(report(lab))


def test_s5_v_a_deleted_run_target_row_is_named(lab):
    tamper(lab.path, "DELETE FROM AseeRunTargetEntries WHERE run_id = ?", (str(lab.ids["run"]),))

    found = problems(report(lab))
    assert ("run_target_missing", lab.ids["S"]) in found
    assert ("run_seal_mismatch", lab.ids["S"]) in found


def test_s5_v_a_run_that_used_another_target_is_named(lab):
    other = {**scripted_spec(), "answers_sha256": "1" * 64}
    tamper(lab.path, "UPDATE AseeRunTargetEntries SET target_spec = ?, target_fingerprint = ? WHERE run_id = ?",
           (json.dumps(other), fingerprint_of(other), str(lab.ids["run"])))  # fmt: skip

    assert ("target_not_the_signed_one", lab.ids["S"]) in problems(report(lab))


def test_s5_v_a_run_with_other_probes_is_named(lab):
    other = {**scripted_spec(), "probes": PROBES[::-1]}
    tamper(lab.path, "UPDATE AseeRunTargetEntries SET target_spec = ?, target_fingerprint = ? WHERE run_id = ?",
           (json.dumps(other), fingerprint_of(other), str(lab.ids["run"])))  # fmt: skip

    assert ("probes_not_the_signed_ones", lab.ids["S"]) in problems(report(lab))


def test_s5_v_a_run_spec_that_does_not_give_its_fingerprint_is_named(lab):
    tamper(lab.path, "UPDATE AseeRunTargetEntries SET target_spec = ? WHERE run_id = ?",
           (json.dumps({**scripted_spec(), "probes": PROBES[::-1]}), str(lab.ids["run"])))  # fmt: skip

    assert ("target_spec_does_not_recompute", lab.ids["S"]) in problems(report(lab))


def test_s5_v_a_counting_run_whose_pipeline_check_did_not_pass_is_named(lab):
    with outside_connection(lab.path) as connection:
        (stored,) = connection.execute("SELECT pipeline_check FROM AseeRunTargetEntries WHERE run_id = ?", (str(lab.ids["run"]),)).fetchone()
    tamper(lab.path, "UPDATE AseeRunTargetEntries SET pipeline_check = ? WHERE run_id = ?",
           (json.dumps({**json.loads(stored), "passed": False}), str(lab.ids["run"])))  # fmt: skip

    assert ("pipeline_check_not_passed", lab.ids["S"]) in problems(report(lab))


def test_s5_v_a_counting_run_without_a_pipeline_check_is_named(lab):
    tamper(lab.path, "UPDATE AseeRunTargetEntries SET pipeline_check = NULL WHERE run_id = ?", (str(lab.ids["run"]),))

    assert ("pipeline_check_not_passed", lab.ids["S"]) in problems(report(lab))


def test_s5_v_a_void_run_without_a_pipeline_check_is_not_a_problem(lab):
    with outside_connection(lab.path) as connection:
        (stored,) = connection.execute("SELECT pipeline_check FROM AseeRunTargetEntries WHERE run_id = ?", (str(lab.ids["void_run"]),)).fetchone()

    assert "pipeline_check_not_passed" not in codes(report(lab))
    assert stored is None or json.loads(stored) is not None


@pytest.mark.parametrize("table, column", [("AseeTargetEntries", "hypothesis_id"), ("AseeRunTargetEntries", "run_id")])
def test_s5_v_a_target_row_of_nothing_is_named(lab, table, column):
    tamper(lab.path, f"UPDATE {table} SET {column} = ? WHERE {column} = ?",
           (str(uuid.uuid4()), str(lab.ids["S"] if table == "AseeTargetEntries" else lab.ids["run"])))  # fmt: skip

    assert "target_row_orphan" in codes(report(lab))


@pytest.mark.parametrize("table, column", [("AseeTargetEntries", "id"), ("AseeTargetEntries", "hypothesis_id"),
                                           ("AseeRunTargetEntries", "id"), ("AseeRunTargetEntries", "run_id")])  # fmt: skip
def test_s5_v_a_new_id_column_in_another_form_is_named(lab, table, column):
    key = str(lab.ids["S"]) if column == "hypothesis_id" else str(lab.ids["run"]) if column == "run_id" else None
    if key is None:
        with outside_connection(lab.path) as connection:
            (key,) = connection.execute(f"SELECT id FROM {table} LIMIT 1").fetchone()
    tamper(lab.path, f"UPDATE {table} SET {column} = upper({column}) WHERE {column} = ?", (key,))

    assert "id_not_canonical" in codes(report(lab))


REFUSAL_FAULTS = {
    "a field missing": lambda line: {k: v for k, v in line.items() if k != "differs"},
    "an unknown record": lambda line: {**line, "hypothesis_id": str(uuid.uuid4())},
    "an unknown reason": lambda line: {**line, "reason": "just because"},
    "differs not a list": lambda line: {**line, "differs": "model_revision"},
}


@pytest.mark.parametrize("fault", REFUSAL_FAULTS, ids=list(REFUSAL_FAULTS))
def test_s5_v_a_refusal_line_that_is_not_understood_is_named(lab, fault):
    lab.rewrite_ledger(lambda lines: [REFUSAL_FAULTS[fault](line) if line.get("kind") == "refused_run" else line for line in lines])

    assert "ledger_refusal_not_understood" in codes(report(lab))


def test_s5_v_a_removed_refusal_line_is_named(lab):
    lab.rewrite_ledger(lambda lines: [line for line in lines if line.get("kind") != "refused_run"])

    found = report(lab)
    assert ("ledger_line_removed", lab.ids["I"]) in problems(found)
    assert ("refused_attempts", lab.ids["I"]) not in note_codes(found)


def test_s5_v_a_record_from_before_step_5_gets_a_note_not_a_problem(lab):
    # As a step-4 record: no target fingerprint, no target row (planted; the record fingerprint is recomputed).
    from asee.fingerprint import compute_fingerprint, record_from_database

    tamper(lab.path, "DELETE FROM AseeTargetEntries WHERE hypothesis_id = ?", (str(lab.ids["S"]),))
    tamper(lab.path, "UPDATE AseeHypothesisEntries SET target_fingerprint = NULL WHERE id = ?", (str(lab.ids["S"]),))
    record = record_from_database(lab.engine, lab.ids["S"])
    tamper(lab.path, "UPDATE AseeHypothesisEntries SET record_hash = ? WHERE id = ?", (compute_fingerprint(record), str(lab.ids["S"])))

    found = report(lab)
    assert ("no_target_promised", lab.ids["S"]) in note_codes(found)
    assert ("target_spec_missing", lab.ids["S"]) not in problems(found)
