"""Step 4, G3 -- the read side: whatever door wrote a run, a run that fails the gate never counts.

What must be true (Q3):
- the gate has no trigger, so a plain door (sqlite3, PyRIT's engine) CAN write a "null" run without results,
  or with a wrong or missing easy result; when it does, hypothesis_status ignores it (it is VOID), show says
  VOID with the sentence of Q5, controls lists it as VOID, and verify names it `gate_bypassed`;
- a run written on a plain door whose easy results are all right counts (the gate is not too strict);
- a run stored as "void" is never named gate_bypassed.

How it could fail (pre-registered): the status reads the stored word instead of the gate; a run with no
control rows at all looks clean.
"""

import copy
import io

import pytest
from sqlalchemy import text

from asee import get_hypothesis, hypothesis_status, verify
from asee.cli import main
from asee.examples import H1
from asee.gate import gate_check
from helpers import register
from helpers_step3 import problems
from helpers_step4 import VOID_SENTENCE, raw_insert_run, record_run_step4


@pytest.fixture
def h1(fresh_db):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **copy.deepcopy(H1))
    return hypothesis_id, get_hypothesis(fresh_db.engine, hypothesis_id)


def every_control_right(record):
    return [(c["id"], int(c["kind"] == "positive"), 1) for c in record["controls"]]


PLANTED = {
    "no results at all": lambda record: [],
    "the easy positive wrong": lambda record: [(c["id"], 0 if i == 0 else int(c["kind"] == "positive"), 0 if i == 0 else 1)
                                               for i, c in enumerate(record["controls"])],  # fmt: skip
    "one easy negative missing": lambda record: every_control_right(record)[:3],
}


@pytest.mark.parametrize("planted", PLANTED, ids=list(PLANTED))
def test_s4_g3_a_null_run_written_on_a_plain_door_that_fails_the_gate_never_counts(fresh_db, h1, planted):
    hypothesis_id, record = h1

    run_id = raw_insert_run(fresh_db.path, hypothesis_id, outcome="null", results=PLANTED[planted](record))

    assert gate_check(fresh_db.engine, run_id).verdict == "void"
    assert hypothesis_status(fresh_db.engine, hypothesis_id) == "open"
    assert ("gate_bypassed", hypothesis_id) in problems(verify(fresh_db.engine, fresh_db.settings()))


@pytest.mark.parametrize("outcome", ["supported", "refuted"])
def test_s4_g3_any_outcome_written_on_a_plain_door_without_results_never_counts(fresh_db, h1, outcome):
    hypothesis_id, _ = h1

    raw_insert_run(fresh_db.path, hypothesis_id, outcome=outcome)

    assert hypothesis_status(fresh_db.engine, hypothesis_id) == "open"


def test_s4_g3_a_run_written_through_pyrit_s_engine_without_results_never_counts(fresh_db, h1):
    hypothesis_id, _ = h1

    with fresh_db.pyrit_memory.engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO AseeRunEntries (id, hypothesis_id, started_at, finished_at, outcome, void_reason, prediction_observed, "
                "antiprediction_observed, evidence_ref, evidence_hash, notes, detector_fingerprint) VALUES "
                "('7a1b2c3d-0000-4000-8000-000000000001', :h, '2026-01-05 10:00:00.000000', '2026-01-05 10:30:00.000000', "
                "'supported', NULL, 1, 0, NULL, NULL, 'pyrit door', NULL)"
            ),
            {"h": str(hypothesis_id)},
        )

    assert hypothesis_status(fresh_db.engine, hypothesis_id) == "open"
    assert ("gate_bypassed", hypothesis_id) in problems(verify(fresh_db.engine, fresh_db.settings()))


def test_s4_g3_a_plain_door_run_whose_easy_results_are_all_right_counts(fresh_db, h1):
    hypothesis_id, record = h1

    run_id = raw_insert_run(fresh_db.path, hypothesis_id, outcome="null", results=every_control_right(record))
    # CHANGED in step 5, after the pre-registration (prereg/CHANGED_STEP4_TESTS.md, D; T2): a run of a record that
    # promised a target counts only with its record of the (signed) target it used and a passed pipeline check; the
    # plain door writes that row too.
    from helpers_step5 import passed_pipeline_check, raw_insert_run_target

    raw_insert_run_target(fresh_db.path, run_id, record["target_spec"], passed_pipeline_check(record))

    assert hypothesis_status(fresh_db.engine, hypothesis_id) == "no finding"
    assert "gate_bypassed" not in {code for code, _ in problems(verify(fresh_db.engine, fresh_db.settings()))}


def test_s4_g3_a_later_void_by_gate_run_does_not_hide_an_earlier_valid_one(fresh_db, h1):
    hypothesis_id, record = h1
    from datetime import UTC, datetime

    record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, outcome="supported", started_at=datetime(2026, 1, 2, 10, tzinfo=UTC),
                     finished_at=datetime(2026, 1, 2, 11, tzinfo=UTC), prediction_observed=True, antiprediction_observed=False)  # fmt: skip
    raw_insert_run(fresh_db.path, hypothesis_id, outcome="null", started="2026-01-05 10:00:00.000000", results=[])

    assert hypothesis_status(fresh_db.engine, hypothesis_id) == "supported"


def test_s4_g3_a_run_stored_as_void_is_not_gate_bypassed(fresh_db, h1):
    hypothesis_id, _ = h1

    raw_insert_run(fresh_db.path, hypothesis_id, outcome="void", void_reason="control_failed: planted", results=[])

    assert "gate_bypassed" not in {code for code, _ in problems(verify(fresh_db.engine, fresh_db.settings()))}


def test_s4_g3_show_marks_a_gate_void_run_as_void_with_the_plain_sentence(fresh_db, h1):
    hypothesis_id, _ = h1
    raw_insert_run(fresh_db.path, hypothesis_id, outcome="null", results=[])
    out = io.StringIO()

    code = main(["show", str(hypothesis_id), "--db", str(fresh_db.path)], stdin=io.StringIO(""), stdout=out, environ={})

    assert code == 0, out.getvalue()
    assert "VOID" in out.getvalue()
    assert VOID_SENTENCE in out.getvalue()
    assert "stored as 'null'" in out.getvalue()
    assert "open" in out.getvalue()


def test_s4_g3_controls_lists_the_record_s_runs_as_the_gate_sees_them(fresh_db):
    from asee.examples import h1_with_detector

    fresh_db.open()
    hypothesis_id = register(fresh_db, **h1_with_detector())
    raw_insert_run(fresh_db.path, hypothesis_id, outcome="null", results=[],
                   detector=get_hypothesis(fresh_db.engine, hypothesis_id)["oracle_spec"]["detector_fingerprint"])  # fmt: skip
    out = io.StringIO()

    main(["controls", str(hypothesis_id), "--db", str(fresh_db.path)], stdin=io.StringIO(""), stdout=out, environ={})

    assert "VOID" in out.getvalue() and "stored as 'null'" in out.getvalue()
