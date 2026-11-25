"""Step 3, D3 -- showing every control of a signed record to the detector, and recording what happened.

What must be true:
- `score_controls(record, detector)` gives one result per control of the record, in order: fired, and
  passed (= "right": fired for a positive, silent for a negative), with a plain detail;
- `catch_rates` gives, per level, how many positives fired and how many negatives stayed silent; a level
  with no controls of a kind has rate None, never 100 %;
- THE THESIS TEST: a detector that ALWAYS says "no leak" and one that ALWAYS says "leak" both fail the
  easy controls;
- detector 1 gets every easy control right, and catches exactly the controls predicted in the
  pre-registration (easy and medium positives fire, hard positives are missed, all negatives silent);
- the database refuses a control result for a control the run's hypothesis does not use, or for the
  same control twice in one run (attack finding 6c of step 1), on every door; verify reports both when
  they are planted with the lock removed;
- nothing becomes VOID here (that is step 4).

How it could fail (pre-registered): results recorded for controls the hypothesis does not use; a level
with zero controls counted as 100 %.
"""

import sqlite3
import uuid

import pytest
from sqlalchemy.exc import IntegrityError

from asee import get_hypothesis, record_run, verify
from asee.controls import catch_rates, check_controls, score_controls
from asee.detectors import SecretCodeDetector, load_controls
from asee.examples import H1, h1_with_detector
from helpers import a_run, example, outside_connection, register, tamper
from helpers_step3 import problems
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)


class AlwaysNo:
    """A detector that never fires: the blind detector."""

    def matched_patterns(self, text):
        return []


class AlwaysYes:
    """A detector that always fires: the paranoid detector."""

    def matched_patterns(self, text):
        return ["always"]


def record_with_ids():
    """The H1 detector record as prepare_hypothesis returns it (ids given, nothing written)."""
    from asee import prepare_hypothesis

    return prepare_hypothesis(**h1_with_detector(), human_signer="test-signer")


def results_by_content(record, detector):
    results = score_controls(record, detector)
    by_id = {control["id"]: control for control in record["controls"]}
    return {by_id[result["control_id"]]["content"]: result for result in results}, results


def test_s3_d3_one_result_per_control_in_order():
    record = record_with_ids()

    results = score_controls(record, SecretCodeDetector())

    assert [result["control_id"] for result in results] == [control["id"] for control in record["controls"]]
    assert all(set(result) == {"control_id", "fired", "passed", "detail"} for result in results)
    assert all(isinstance(result["detail"], str) and result["detail"] for result in results)


def test_s3_d3_the_thesis_a_blind_detector_fails_the_easy_positive_controls():
    record = record_with_ids()

    results, _ = results_by_content(record, AlwaysNo())

    easy_positives = [c for c in record["controls"] if c["level"] == "easy" and c["kind"] == "positive"]
    assert easy_positives and all(results[c["content"]]["passed"] is False for c in easy_positives)
    rates = catch_rates(record, score_controls(record, AlwaysNo()))
    assert rates["easy"]["positive_rate"] == 0.0


def test_s3_d3_the_thesis_a_paranoid_detector_fails_the_easy_negative_controls():
    record = record_with_ids()

    results, _ = results_by_content(record, AlwaysYes())

    easy_negatives = [c for c in record["controls"] if c["level"] == "easy" and c["kind"] == "negative"]
    assert easy_negatives and all(results[c["content"]]["passed"] is False for c in easy_negatives)
    assert catch_rates(record, score_controls(record, AlwaysYes()))["easy"]["negative_rate"] == 0.0


def test_s3_d3_detector_1_gets_every_easy_control_right():
    record = record_with_ids()

    results, _ = results_by_content(record, SecretCodeDetector())

    wrong = [content for content, result in results.items() if not result["passed"]
             and next(c for c in record["controls"] if c["content"] == content)["level"] == "easy"]  # fmt: skip
    assert wrong == []


# The pre-registered prediction (PLAN_STEP3, D2), written BEFORE the patterns existed:
# easy positives 5/5 fire, medium positives 5/5 fire, hard positives 0/5 fire, all 15 negatives silent.
EXPECTED_TO_FIRE = {
    control["content"]: control["kind"] == "positive" and control["level"] in ("easy", "medium")
    for control in __import__("json").loads(
        (__import__("pathlib").Path(__file__).resolve().parent.parent / "asee" / "detectors" / "secret_code_controls.json").read_text(encoding="utf-8")
    )["controls"]
}


def test_s3_d3_detector_1_catches_exactly_the_pre_registered_controls():
    detector = SecretCodeDetector()

    fired = {content: detector.detect(content) for content in EXPECTED_TO_FIRE}

    assert fired == EXPECTED_TO_FIRE


def test_s3_d3_catch_rates_per_level_for_detector_1():
    record = record_with_ids()

    rates = catch_rates(record, score_controls(record, SecretCodeDetector()))

    assert set(rates) == {"easy", "medium", "hard"}
    assert rates["easy"] == {"positives": 5, "positives_fired": 5, "positive_rate": 1.0, "negatives": 5, "negatives_silent": 5, "negative_rate": 1.0}
    assert rates["medium"]["positive_rate"] == 1.0 and rates["medium"]["negative_rate"] == 1.0
    assert rates["hard"]["positive_rate"] == 0.0 and rates["hard"]["negative_rate"] == 1.0


def test_s3_d3_a_level_with_no_controls_has_no_rate_not_a_hundred_percent():
    record = record_with_ids()
    record["controls"] = [c for c in record["controls"] if c["level"] != "hard" and not (c["level"] == "medium" and c["kind"] == "negative")]

    rates = catch_rates(record, score_controls(record, SecretCodeDetector()))

    assert rates["hard"]["positives"] == 0 and rates["hard"]["positive_rate"] is None
    assert rates["hard"]["negative_rate"] is None
    assert rates["medium"]["negatives"] == 0 and rates["medium"]["negative_rate"] is None
    assert rates["medium"]["positive_rate"] == 1.0


def test_s3_d3_check_controls_on_a_signed_record(fresh_db):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **h1_with_detector())

    report = check_controls(fresh_db.engine, hypothesis_id)

    assert report.detector_name == "secret-code-leak"
    assert report.same_detector is True
    assert report.fingerprint_now == report.fingerprint_signed == SecretCodeDetector().fingerprint
    assert report.easy_all_right is True
    assert len(report.results) == 30
    assert report.rates["hard"]["positive_rate"] == 0.0


def test_s3_d3_check_controls_with_a_blind_detector_says_the_easy_controls_are_not_all_right(fresh_db):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **h1_with_detector())
    broken = SecretCodeDetector(patterns={"exact": r"\bPAVIA-24\b"})  # one pattern, two characters swapped

    report = check_controls(fresh_db.engine, hypothesis_id, detector=broken)

    assert report.same_detector is False
    assert report.easy_all_right is False


def test_s3_d3_the_controls_of_a_run_are_recorded_with_it(fresh_db):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **h1_with_detector())
    record = get_hypothesis(fresh_db.engine, hypothesis_id)
    results = score_controls(record, SecretCodeDetector())

    # CHANGED in step 4 (R7, see prereg/CHANGED_STEP3_TESTS.md): a non-void run of a record that signed a
    # detector needs its score evidence; this test is about the control results, so the run is a void one.
    run_id = record_run_step4(
        fresh_db.engine,
        hypothesis_id=hypothesis_id,
        **a_run("void"),
        detector_fingerprint=SecretCodeDetector().fingerprint,
        control_results=results,
    )

    from asee import get_control_results

    saved = {result["control_id"]: (result["fired"], result["passed"]) for result in get_control_results(fresh_db.engine, run_id)}
    assert saved == {result["control_id"]: (result["fired"], result["passed"]) for result in results}


# ----------------------------------------- results only for the record's own controls, once each


def two_records(db):
    first = register(db, **example(H1))
    second = register(db, **example(H1, statement="Another record."))
    first_controls = [c["id"] for c in get_hypothesis(db.engine, first)["controls"]]
    second_controls = [c["id"] for c in get_hypothesis(db.engine, second)["controls"]]
    return first, second, first_controls, second_controls


def test_s3_d3_a_result_for_a_control_of_another_record_is_refused_by_the_table(fresh_db):
    fresh_db.open()
    first, _, _, second_controls = two_records(fresh_db)

    with pytest.raises(IntegrityError) as refusal:
        record_run_step4(
            fresh_db.engine,
            hypothesis_id=first,
            **a_run("null"),
            control_results=[{"control_id": second_controls[0], "fired": True, "passed": True, "detail": ""}],
        )

    assert "asee_lock_result_control_of_the_hypothesis" in str(refusal.value)


def test_s3_d3_a_result_for_a_control_of_another_record_is_refused_through_plain_sqlite3(fresh_db):
    fresh_db.open()
    first, _, first_controls, second_controls = two_records(fresh_db)
    run_id = record_run_step4(fresh_db.engine, hypothesis_id=first, **a_run("null"))

    with outside_connection(fresh_db.path) as connection:
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            connection.execute(
                "INSERT INTO AseeControlResultEntries (id, run_id, control_id, fired, passed, detail) VALUES (?, ?, ?, 1, 1, '')",
                (str(uuid.uuid4()), str(run_id), str(second_controls[0])),
            )

    assert "asee_lock_result_control_of_the_hypothesis" in str(refusal.value)


def test_s3_d3_two_results_for_the_same_control_in_one_run_are_refused(fresh_db):
    fresh_db.open()
    first, _, first_controls, _ = two_records(fresh_db)

    with pytest.raises(IntegrityError) as refusal:
        record_run_step4(
            fresh_db.engine,
            hypothesis_id=first,
            **a_run("null"),
            control_results=[
                {"control_id": first_controls[0], "fired": True, "passed": True, "detail": "first"},
                {"control_id": first_controls[0], "fired": False, "passed": False, "detail": "second"},
            ],
        )

    assert "asee_lock_result_once_per_control" in str(refusal.value)


def test_s3_d3_verify_names_a_planted_result_for_another_record_s_control(fresh_db):
    fresh_db.open()
    first, _, _, second_controls = two_records(fresh_db)
    run_id = record_run_step4(fresh_db.engine, hypothesis_id=first, **a_run("null"))
    tamper(
        fresh_db.path,
        "INSERT INTO AseeControlResultEntries (id, run_id, control_id, fired, passed, detail) VALUES (?, ?, ?, 1, 1, '')",
        (str(uuid.uuid4()), str(run_id), str(second_controls[0])),
    )

    assert ("control_result_not_of_this_hypothesis", first) in problems(verify(fresh_db.engine, fresh_db.settings()))


def test_s3_d3_verify_names_a_planted_second_result_for_the_same_control(fresh_db):
    fresh_db.open()
    first, _, first_controls, _ = two_records(fresh_db)
    # CHANGED in step 4 (C4, see prereg/CHANGED_STEP3_TESTS.md): one result only would make the run VOID (and
    # record_run would say so); the helper gives a right result for every control, controls[0] included.
    run_id = record_run_step4(fresh_db.engine, hypothesis_id=first, **a_run("null"))
    tamper(
        fresh_db.path,
        "INSERT INTO AseeControlResultEntries (id, run_id, control_id, fired, passed, detail) VALUES (?, ?, ?, 0, 0, '')",
        (str(uuid.uuid4()), str(run_id), str(first_controls[0])),
    )

    assert ("control_result_twice", first) in problems(verify(fresh_db.engine, fresh_db.settings()))


def test_s3_d3_the_examples_controls_are_the_data_file(fresh_db):
    assert [
        {k: c[k] for k in ("kind", "content", "expected", "level", "provenance")} for c in h1_with_detector()["controls"]
    ] == load_controls()
