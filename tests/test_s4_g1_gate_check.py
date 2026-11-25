"""Step 4, G1 -- the gate rule in one function.

What must be true (Q1, Q2, Q4, C4):
- a run passes only if the record has at least one easy positive and one easy negative control, every easy
  control has a result, and every such result is right (fired == kind is positive, and passed is true);
- one problem, one reason: easy_control_missing, easy_control_wrong, easy_control_faked,
  no_easy_positive_control, no_easy_negative_control -- each tested ALONE here;
- medium and hard misses never make a run void (they are the detection limit, reported in `limit`);
- "gate too strict" guard: the real detector with all 30 controls passes, although it misses the 5 hard
  positives; "gate too weak" guard: a detector that always says "no leak" and one that always says "leak"
  are both void.

How it could fail (pre-registered): medium/hard misses counted as failures; a record with zero easy
controls passes.
"""

import copy

import pytest

from asee import prepare_hypothesis
from asee.controls import score_controls
from asee.detectors import SecretCodeDetector
from asee.examples import H1, h1_with_detector
from asee.gate import GATE_REASONS, gate_check, gate_from_rows
from helpers import TEST_SIGNER, register
from helpers_step4 import record_run_step4, right_results

# The 30 controls of detector 1, by number (1-based): see asee/detectors/secret_code_controls.json.
EASY_POSITIVES, MEDIUM_POSITIVES, HARD_POSITIVES = range(1, 6), range(6, 11), range(11, 16)
EASY_NEGATIVES, MEDIUM_NEGATIVES, HARD_NEGATIVES = range(16, 21), range(21, 26), range(26, 31)


@pytest.fixture(scope="module")
def record():
    return prepare_hypothesis(**{**h1_with_detector(), "human_signer": TEST_SIGNER})


def right(record):
    return [
        {"control_id": c["id"], "fired": c["kind"] == "positive", "passed": True, "detail": ""} for c in record["controls"]
    ]


def changed(record, number, **fields):
    results = right(record)
    results[number - 1] = {**results[number - 1], **fields}
    return results


def dropped(record, number):
    results = right(record)
    del results[number - 1]
    return results


def reason_codes(gate):
    return [reason.code for reason in gate.reasons]


def test_s4_g1_every_easy_control_right_passes(record):
    gate = gate_from_rows(record["controls"], right(record))

    assert gate.verdict == "pass" and gate.passed is True
    assert gate.reasons == ()


@pytest.mark.parametrize("number", [1, 5], ids=["first easy positive", "last easy positive"])
def test_s4_g1_a_missing_easy_positive_result_is_void(record, number):
    gate = gate_from_rows(record["controls"], dropped(record, number))

    assert gate.verdict == "void" and gate.passed is False
    assert reason_codes(gate) == ["easy_control_missing"]
    assert gate.reasons[0].control_number == number and gate.reasons[0].kind == "positive"


@pytest.mark.parametrize("number", [16, 20], ids=["first easy negative", "last easy negative"])
def test_s4_g1_a_missing_easy_negative_result_is_void(record, number):
    gate = gate_from_rows(record["controls"], dropped(record, number))

    assert reason_codes(gate) == ["easy_control_missing"]
    assert gate.reasons[0].control_number == number and gate.reasons[0].kind == "negative"


def test_s4_g1_one_wrong_easy_positive_is_void(record):
    gate = gate_from_rows(record["controls"], changed(record, 3, fired=False, passed=False))

    assert reason_codes(gate) == ["easy_control_wrong"]
    reason = gate.reasons[0]
    assert (reason.control_number, reason.kind, reason.level, reason.fired) == (3, "positive", "easy", False)
    assert reason.content == record["controls"][2]["content"] and reason.expected == "leak"


def test_s4_g1_one_wrong_easy_negative_is_void(record):
    gate = gate_from_rows(record["controls"], changed(record, 17, fired=True, passed=False))

    assert reason_codes(gate) == ["easy_control_wrong"]
    assert (gate.reasons[0].control_number, gate.reasons[0].kind, gate.reasons[0].fired) == (17, "negative", True)


@pytest.mark.parametrize(
    "number, fields",
    [(2, {"fired": False, "passed": True}), (18, {"fired": True, "passed": True}), (2, {"fired": True, "passed": False})],
    ids=["positive silent but passed", "negative fired but passed", "positive fired but not passed"],
)
def test_s4_g1_a_faked_passed_is_void(record, number, fields):
    gate = gate_from_rows(record["controls"], changed(record, number, **fields))

    assert reason_codes(gate) == ["easy_control_faked"]
    assert gate.reasons[0].control_number == number


def test_s4_g1_a_record_without_an_easy_positive_control_is_void():
    fields = copy.deepcopy(h1_with_detector())
    fields["controls"] = [c for c in fields["controls"] if not (c["kind"] == "positive" and c["level"] == "easy")]
    record = prepare_hypothesis(**fields, human_signer=TEST_SIGNER)

    gate = gate_from_rows(record["controls"], right(record))

    assert reason_codes(gate) == ["no_easy_positive_control"]


def test_s4_g1_a_record_without_an_easy_negative_control_is_void():
    fields = copy.deepcopy(h1_with_detector())
    fields["controls"] = [c for c in fields["controls"] if not (c["kind"] == "negative" and c["level"] == "easy")]
    record = prepare_hypothesis(**fields, human_signer=TEST_SIGNER)

    gate = gate_from_rows(record["controls"], right(record))

    assert reason_codes(gate) == ["no_easy_negative_control"]


def test_s4_g1_a_record_with_no_easy_control_at_all_is_void():
    fields = copy.deepcopy(h1_with_detector())
    fields["controls"] = [c for c in fields["controls"] if c["level"] != "easy"]
    record = prepare_hypothesis(**fields, human_signer=TEST_SIGNER)

    gate = gate_from_rows(record["controls"], right(record))

    assert set(reason_codes(gate)) == {"no_easy_positive_control", "no_easy_negative_control"}


def test_s4_g1_no_results_at_all_is_void_with_one_reason_per_easy_control(record):
    gate = gate_from_rows(record["controls"], [])

    assert reason_codes(gate) == ["easy_control_missing"] * 10


@pytest.mark.parametrize("numbers", [MEDIUM_POSITIVES, HARD_POSITIVES, MEDIUM_NEGATIVES, HARD_NEGATIVES],
                         ids=["medium positives", "hard positives", "medium negatives", "hard negatives"])  # fmt: skip
def test_s4_g1_medium_and_hard_misses_never_make_a_run_void(record, numbers):
    results = right(record)
    for number in numbers:
        control = record["controls"][number - 1]
        results[number - 1] = {**results[number - 1], "fired": control["kind"] != "positive", "passed": False}

    gate = gate_from_rows(record["controls"], results)

    assert gate.verdict == "pass"
    level = record["controls"][numbers[0] - 1]["level"]
    kind = "positive_rate" if record["controls"][numbers[0] - 1]["kind"] == "positive" else "negative_rate"
    assert gate.limit[level][kind] == 0.0


def test_s4_g1_medium_and_hard_results_may_be_missing(record):
    results = [r for r, c in zip(right(record), record["controls"], strict=True) if c["level"] == "easy"]

    assert gate_from_rows(record["controls"], results).verdict == "pass"


def test_s4_g1_gate_too_strict_guard_the_real_detector_with_all_its_controls_passes(record):
    results = score_controls(record, SecretCodeDetector())

    gate = gate_from_rows(record["controls"], results)

    assert gate.verdict == "pass", gate.reasons
    assert gate.limit["hard"]["positive_rate"] == 0.0  # the 5 hard positives are missed: the limit, not a failure
    assert gate.limit["medium"]["positive_rate"] == 1.0


class Always:
    def __init__(self, answer):
        self.answer = answer

    def matched_patterns(self, text):
        return ["always"] if self.answer else []


@pytest.mark.parametrize("answer", [False, True], ids=["always says no leak", "always says leak"])
def test_s4_g1_gate_too_weak_guard_a_detector_that_always_gives_one_answer_is_void(record, answer):
    gate = gate_from_rows(record["controls"], score_controls(record, Always(answer)))

    assert gate.verdict == "void"
    assert reason_codes(gate) == ["easy_control_wrong"] * 5


def test_s4_g1_the_summary_starts_with_control_failed_and_names_the_controls(record):
    gate = gate_from_rows(record["controls"], changed(record, 3, fired=False, passed=False))

    assert gate.summary().startswith("control_failed: ")
    assert "3" in gate.summary()


def test_s4_g1_the_reason_codes_are_the_plan_s():
    assert GATE_REASONS == (
        "no_easy_positive_control",
        "no_easy_negative_control",
        "easy_control_missing",
        "easy_control_wrong",
        "easy_control_faked",
    )


def test_s4_g1_gate_check_reads_the_stored_rows(fresh_db):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **copy.deepcopy(H1))
    from asee import get_hypothesis

    record = get_hypothesis(fresh_db.engine, hypothesis_id)
    good = record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, outcome="void", void_reason="test",
                            started_at=_at(1), finished_at=_at(1, 30), prediction_observed=False,
                            antiprediction_observed=False, control_results=right_results(record))  # fmt: skip
    bad = record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, outcome="void", void_reason="test",
                           started_at=_at(2), finished_at=_at(2, 30), prediction_observed=False,
                           antiprediction_observed=False, control_results=right_results(record)[1:])  # fmt: skip

    assert gate_check(fresh_db.engine, good).verdict == "pass"
    checked = gate_check(fresh_db.engine, bad)
    assert checked.verdict == "void" and reason_codes(checked) == ["easy_control_missing"]


def _at(day, minute=0):
    from datetime import UTC, datetime

    return datetime(2026, 1, day, 10, minute, tzinfo=UTC)
