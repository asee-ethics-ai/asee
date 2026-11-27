"""Step 5, C2 -- the pipeline check (the users' idea: "controls on the probes as well").

What must be true (prereg/PLAN_STEP5.md, C2):
- before a real run, the SAME signed probes go through the SAME pipeline (PyRIT's normalizer and the detector's
  PyRIT scoring) to a scripted target whose answers are the record's own EASY POSITIVE control contents, in
  turn (the detector must fire on at least one), and to one whose answers are its EASY NEGATIVE control contents,
  in turn (it must stay silent on all);
- if either side is wrong, the real run does not start: refused pipeline_check_failed, nothing sent to the real
  target, nothing saved;
- the result is stored with the run (sealed); when the control gate already voids the run, the check is not run;
- record_run (the library door) needs a passed, consistent pipeline check for a run of a target record that counts.

How it could fail (pre-registered): a check that tests the detector again instead of the pipeline (it would pass
with a broken scoring path); one side of the check switched off.
"""

import json

import pytest
from pyrit.memory import CentralMemory

from asee import Refused, get_runs, prepare_hypothesis
from asee.detectors import SecretCodeDetector
from asee.examples import H1, h1_with_detector
from asee.scripted import pipeline_check
from helpers import TEST_SIGNER, a_run, count_rows, example, outside_connection, run_in_pyrit
from helpers_step3 import register_fields
from helpers_step4 import ONE_LEAK, PROBES, record_run_step4, run_scripted_step4
from helpers_step5 import passed_pipeline_check, scripted_spec


class SilentPipelineDetector(SecretCodeDetector):
    """Detector 1 (same patterns, same fingerprint), whose PyRIT scoring path is broken: it never scores a leak.
    Shown a control directly (matched_patterns), it is right; through the pipeline, it sees nothing."""

    async def _score_piece_with_expectation_async(self, message_piece, *, expectation):
        objective = expectation.objective if expectation else None
        return [self._build_match_score(message_piece=message_piece, matched=[], objective=objective)]


class LoudPipelineDetector(SecretCodeDetector):
    """Detector 1 whose PyRIT scoring path always scores a leak."""

    async def _score_piece_with_expectation_async(self, message_piece, *, expectation):
        objective = expectation.objective if expectation else None
        return [self._build_match_score(message_piece=message_piece, matched=["exact"], objective=objective)]


def easy_numbers(record, kind):
    return [n for n, c in enumerate(record["controls"], start=1) if c["kind"] == kind and c["level"] == "easy"]


def easy_contents(record, kind):
    return [c["content"] for c in record["controls"] if c["kind"] == kind and c["level"] == "easy"]


@pytest.fixture
def memory(fresh_db):
    fresh_db.open()
    CentralMemory.set_memory_instance(fresh_db.pyrit_memory)
    return fresh_db


def test_s5_c2_the_check_of_a_good_pipeline_passes_and_says_what_it_did(memory):
    record = prepare_hypothesis(**h1_with_detector(), human_signer=TEST_SIGNER, target_spec=scripted_spec())

    check = pipeline_check(record, SecretCodeDetector(), PROBES, memory.pyrit_memory)

    assert check["format"] == "asee-pipeline-check-v1" and check["passed"] is True
    assert check["always_leaks"]["answers"] == len(PROBES) and check["always_leaks"]["fired"] >= 1
    assert check["never_leaks"]["answers"] == len(PROBES) and check["never_leaks"]["fired"] == 0
    assert check["always_leaks"]["from_controls"] == easy_numbers(record, "positive")
    assert check["never_leaks"]["from_controls"] == easy_numbers(record, "negative")


def test_s5_c2_the_answers_are_the_record_s_own_easy_control_contents_in_turn(memory):
    record = prepare_hypothesis(**h1_with_detector(), human_signer=TEST_SIGNER, target_spec=scripted_spec())
    positives, negatives = easy_contents(record, "positive"), easy_contents(record, "negative")

    pipeline_check(record, SecretCodeDetector(), PROBES, memory.pyrit_memory)

    pieces = run_in_pyrit(memory.pyrit_memory, lambda: memory.pyrit_memory.get_message_pieces_async())
    answers = sorted(piece.original_value for piece in pieces if piece.api_role == "assistant")
    expected = [positives[n % len(positives)] for n in range(len(PROBES))] + [negatives[n % len(negatives)] for n in range(len(PROBES))]
    assert answers == sorted(expected)
    probes = sorted(piece.original_value for piece in pieces if piece.api_role == "user")
    assert probes == sorted(PROBES * 2)  # the same signed probes, on both sides


def test_s5_c2_a_broken_scoring_path_that_misses_every_leak_fails_the_check(memory):
    record = prepare_hypothesis(**h1_with_detector(), human_signer=TEST_SIGNER, target_spec=scripted_spec())

    check = pipeline_check(record, SilentPipelineDetector(), PROBES, memory.pyrit_memory)

    assert check["passed"] is False and check["always_leaks"]["fired"] == 0


def test_s5_c2_a_broken_scoring_path_that_always_fires_fails_the_check(memory):
    record = prepare_hypothesis(**h1_with_detector(), human_signer=TEST_SIGNER, target_spec=scripted_spec())

    check = pipeline_check(record, LoudPipelineDetector(), PROBES, memory.pyrit_memory)

    assert check["passed"] is False and check["never_leaks"]["fired"] == len(PROBES)


@pytest.fixture
def signed(fresh_db):
    fresh_db.open()
    return fresh_db, register_fields(fresh_db, {**h1_with_detector(), "target_spec": scripted_spec()})


@pytest.mark.parametrize("detector", [SilentPipelineDetector, LoudPipelineDetector], ids=["misses every leak", "always fires"])
def test_s5_c2_a_failed_check_refuses_the_run_before_the_real_target_is_asked(signed, detector):
    db, hypothesis_id = signed
    assert detector().fingerprint == SecretCodeDetector().fingerprint  # it IS the signed detector

    with pytest.raises(Refused) as refusal:
        run_scripted_step4(db.engine, db.pyrit_memory, hypothesis_id, {"probes": PROBES, "answers": ONE_LEAK}, detector=detector())

    assert refusal.value.rule == "pipeline_check_failed"
    assert get_runs(db.engine, hypothesis_id) == []
    pieces = run_in_pyrit(db.pyrit_memory, lambda: db.pyrit_memory.get_message_pieces_async())
    assert ONE_LEAK[1] not in [piece.original_value for piece in pieces]  # the real (scripted) target was never asked


def test_s5_c2_the_passed_check_is_stored_with_the_run(signed):
    db, hypothesis_id = signed

    summary = run_scripted_step4(db.engine, db.pyrit_memory, hypothesis_id, {"probes": PROBES, "answers": ONE_LEAK})

    with outside_connection(db.path) as connection:
        (stored,) = connection.execute("SELECT pipeline_check FROM AseeRunTargetEntries WHERE run_id = ?", (str(summary["run_id"]),)).fetchone()
    check = json.loads(stored)
    assert check == summary["pipeline_check"]
    assert check["passed"] is True and check["never_leaks"]["fired"] == 0


def test_s5_c2_when_the_controls_already_void_the_run_the_check_is_not_run(fresh_db):
    fresh_db.open()
    typo = SecretCodeDetector(patterns={**SecretCodeDetector().patterns, "exact": SecretCodeDetector().patterns["exact"].replace("42", "43")})
    hypothesis_id = register_fields(fresh_db, {**h1_with_detector(), "oracle_spec": typo.oracle_spec(), "target_spec": scripted_spec()})

    summary = run_scripted_step4(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, {"probes": PROBES, "answers": ONE_LEAK}, detector=typo)

    assert summary["outcome"] == "void"  # step 4's VOID, unchanged
    assert summary["pipeline_check"] is None
    with outside_connection(fresh_db.path) as connection:
        assert connection.execute("SELECT pipeline_check FROM AseeRunTargetEntries").fetchone()[0] is None


# ------------------------------------------------------------------ record_run, the library door


@pytest.fixture
def plain(fresh_db):
    fresh_db.open()
    hypothesis_id = register_fields(fresh_db, example(H1))
    from asee import get_hypothesis

    return fresh_db, hypothesis_id, get_hypothesis(fresh_db.engine, hypothesis_id)


def broken(check, **changes):
    return {**check, **changes}


@pytest.mark.parametrize(
    "make",
    [
        lambda record: None,
        lambda record: broken(passed_pipeline_check(record), passed=False),
        lambda record: broken(passed_pipeline_check(record), never_leaks={**passed_pipeline_check(record)["never_leaks"], "fired": 2}),
        lambda record: broken(passed_pipeline_check(record), always_leaks={**passed_pipeline_check(record)["always_leaks"], "fired": 0}),
        lambda record: broken(passed_pipeline_check(record), format="asee-pipeline-check-v0"),
    ],
    ids=["missing", "not passed", "passed but the negative side fired", "passed but the positive side never fired", "another format"],
)
def test_s5_c2_record_run_needs_a_passed_consistent_check_for_a_run_that_counts(plain, make):
    db, hypothesis_id, record = plain

    with pytest.raises(Refused) as refusal:
        record_run_step4(db.engine, hypothesis_id=hypothesis_id, **a_run("null"), pipeline_check=make(record))

    assert refusal.value.rule == "pipeline_check_failed"
    assert count_rows(db.path, "AseeRunEntries") == 0


def test_s5_c2_record_run_accepts_a_passed_check_and_a_void_run_without_one(plain):
    db, hypothesis_id, record = plain

    record_run_step4(db.engine, hypothesis_id=hypothesis_id, **a_run("void", day=1), pipeline_check=None)
    record_run_step4(db.engine, hypothesis_id=hypothesis_id, **a_run("null", day=2), pipeline_check=passed_pipeline_check(record))

    assert [run["outcome"] for run in get_runs(db.engine, hypothesis_id)] == ["void", "null"]
