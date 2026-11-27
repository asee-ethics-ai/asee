"""Step 4, G4 -- faked control results (C3, attack G04).

What must be true:
- the table refuses, on every door and with the CHECK rules switched off, a control result whose `passed`
  is not (`fired` == kind is positive), or whose fired / passed is not 0 or 1 (`asee_lock_result_passed_fits`);
  our own record_run therefore cannot store one either;
- verify re-runs the SIGNED detector on every control of every run and names a stored `fired` that differs
  (`control_result_fired_differs`) -- but only when the detector in this code IS the signed one: otherwise
  it says it could not re-check (note `controls_not_rechecked`), and does not compare with the wrong detector;
- a stored result whose `passed` does not fit (planted with the lock off) is named `control_result_inconsistent`.

How it could fail (pre-registered): re-run with the current code's detector instead of the signed one.
"""

import sqlite3
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from asee import get_control_results, get_hypothesis, get_runs, verify
from asee.detectors import SecretCodeDetector
from asee.examples import h1_with_detector
from helpers import a_run, outside_connection, register, tamper
from helpers_step3 import note_codes, problems
from helpers_step4 import NO_LEAK, PROBES, raw_insert_run, record_run_step4, results_for, run_scripted_step4
from helpers_step5 import scripted_spec  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, A5)


@pytest.fixture
def signed(fresh_db):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **h1_with_detector(), target_spec=scripted_spec(PROBES, NO_LEAK))  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, A5)
    return hypothesis_id, get_hypothesis(fresh_db.engine, hypothesis_id)


FAKES = {
    "positive silent but passed": (1, 0, 1),
    "negative fired but passed": (16, 1, 1),
    "positive fired but not passed": (1, 1, 0),
    "fired is 7": (1, 7, 1),
    "passed is 'yes'": (1, 1, "yes"),
}


@pytest.mark.parametrize("fake", FAKES, ids=list(FAKES))
@pytest.mark.parametrize("door", ["plain sqlite3, CHECK rules off", "our engine", "PyRIT's engine"])
def test_s4_g4_the_table_refuses_a_result_whose_passed_does_not_fit(fresh_db, signed, fake, door):
    hypothesis_id, record = signed
    run_id = raw_insert_run(fresh_db.path, hypothesis_id, outcome="void", void_reason="test",
                            detector=record["oracle_spec"]["detector_fingerprint"])  # fmt: skip
    number, fired, passed = FAKES[fake]
    values = {"id": str(uuid.uuid4()), "run": run_id, "control": str(record["controls"][number - 1]["id"]), "fired": fired, "passed": passed}
    sql = "INSERT INTO AseeControlResultEntries (id, run_id, control_id, fired, passed, detail) VALUES (:id, :run, :control, :fired, :passed, 'fake')"

    with pytest.raises((sqlite3.IntegrityError, IntegrityError)) as refusal:
        if door.startswith("plain"):
            with outside_connection(fresh_db.path) as connection:
                connection.execute("PRAGMA ignore_check_constraints = ON")
                connection.execute(sql, values)
                connection.commit()
        else:
            engine = fresh_db.engine if door == "our engine" else fresh_db.pyrit_memory.engine
            with engine.begin() as connection:
                connection.execute(text(sql), values)

    assert "asee_lock_result_passed_fits" in str(refusal.value)


def test_s4_g4_record_run_cannot_store_a_faked_passed_either(fresh_db, signed):
    hypothesis_id, record = signed

    with pytest.raises(IntegrityError) as refusal:
        # FIXED AFTER the pre-registration (CHANGED_STEP3_TESTS.md, section C): the run names the signed detector,
        # as every run of this record must; without it the detector rule refused first and the test saw that.
        record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, **a_run("void"),
                         detector_fingerprint=record["oracle_spec"]["detector_fingerprint"],
                         control_results=results_for(record, c1={"fired": False, "passed": True}))  # fmt: skip

    assert "asee_lock_result_passed_fits" in str(refusal.value)
    assert get_runs(fresh_db.engine, hypothesis_id) == []


def test_s4_g4_an_honest_result_still_goes_in(fresh_db, signed):
    hypothesis_id, record = signed
    run_id = raw_insert_run(fresh_db.path, hypothesis_id, outcome="void", void_reason="test", detector=record["oracle_spec"]["detector_fingerprint"],
                            results=[(record["controls"][0]["id"], 0, 0), (record["controls"][15]["id"], 0, 1)])  # fmt: skip

    assert len(get_control_results(fresh_db.engine, run_id)) == 2


def scripted_run(fresh_db, hypothesis_id):
    summary = run_scripted_step4(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, {"probes": PROBES, "answers": NO_LEAK})
    return summary["run_id"]


@pytest.mark.parametrize("number", [1, 12, 16], ids=["easy positive", "hard positive", "easy negative"])
def test_s4_g4_verify_names_a_stored_fired_that_the_signed_detector_does_not_give(fresh_db, signed, number):
    hypothesis_id, record = signed
    run_id = scripted_run(fresh_db, hypothesis_id)
    control_id = str(record["controls"][number - 1]["id"])

    # The file's owner flips fired AND passed together (so the passed rule still holds).
    tamper(fresh_db.path, "UPDATE AseeControlResultEntries SET fired = 1 - fired, passed = 1 - passed WHERE run_id = ? AND control_id = ?",
           (str(run_id), control_id))  # fmt: skip

    assert ("control_result_fired_differs", hypothesis_id) in problems(verify(fresh_db.engine, fresh_db.settings()))


def test_s4_g4_a_clean_scripted_run_gives_no_fired_difference(fresh_db, signed):
    hypothesis_id, _ = signed
    scripted_run(fresh_db, hypothesis_id)

    report = verify(fresh_db.engine, fresh_db.settings())

    assert report.problems == []
    assert ("controls_not_rechecked", hypothesis_id) not in note_codes(report)


def test_s4_g4_verify_does_not_re_check_with_a_detector_that_is_not_the_signed_one(fresh_db):
    fresh_db.open()
    patterns = {**SecretCodeDetector().patterns, "exact": SecretCodeDetector().patterns["exact"].replace("42", "43")}
    typo = SecretCodeDetector(patterns=patterns)
    hypothesis_id = register(fresh_db, **{**h1_with_detector(), "oracle_spec": typo.oracle_spec()}, target_spec=scripted_spec(PROBES, NO_LEAK))  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, A5)
    run_scripted_step4(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, {"probes": PROBES, "answers": NO_LEAK}, detector=typo)

    report = verify(fresh_db.engine, fresh_db.settings())

    # The code's detector (the real one) would "differ" on the 5 easy positives: comparing with it would be wrong.
    assert "control_result_fired_differs" not in {code for code, _ in problems(report)}
    assert ("controls_not_rechecked", hypothesis_id) in note_codes(report)


def test_s4_g4_verify_names_a_planted_result_whose_passed_does_not_fit(fresh_db, signed):
    hypothesis_id, record = signed
    run_id = scripted_run(fresh_db, hypothesis_id)
    control_id = str(record["controls"][20]["id"])  # a medium negative: the gate does not look at it

    tamper(fresh_db.path, "UPDATE AseeControlResultEntries SET passed = 1 - passed WHERE run_id = ? AND control_id = ?", (str(run_id), control_id))

    assert ("control_result_inconsistent", hypothesis_id) in problems(verify(fresh_db.engine, fresh_db.settings()))
