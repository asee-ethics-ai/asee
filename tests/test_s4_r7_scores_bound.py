"""Step 4, R7 -- a run's scores must belong to that run's own answers (attack G03).

G03: the outcome/score agreement looked only at whatever scores the caller named. Accepted, verify silent:
(a) "supported" naming only the PromptMemoryEntries of clean answers (no scores at all);
(b) "supported" on B's clean answers plus 'true' ScoreEntries borrowed from record A's run;
(c) "null" on A's LEAKING answers plus 'false' scores borrowed from B's run.

What must be true:
- when the evidence names ScoreEntries, every score's prompt_request_response_id is one of the
  PromptMemoryEntries the evidence names, and every answer (role assistant) among them has a score in the
  evidence -- else refused `scores_not_of_this_run`;
- when the record signed a detector, a non-void run without ScoreEntries is refused `run_without_scores`;
- verify names both on runs planted through a plain door.

How it could fail (pre-registered): scores checked to exist, not to belong to these answers.
"""

from datetime import UTC, datetime

import pytest

from asee import Refused, compute_evidence_hash, get_hypothesis, get_runs, verify
from asee.examples import h1_with_detector
from helpers import register
from helpers_step3 import problems
from helpers_step4 import NO_LEAK, ONE_LEAK, PROBES, raw_insert_run, record_run_step4, run_scripted_step4
from helpers_step5 import scripted_spec  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, A5)


@pytest.fixture
def two(fresh_db):
    """Record A with a leaking scripted run, record B with a clean one."""
    fresh_db.open()
    a = register(fresh_db, **h1_with_detector())
    b = register(fresh_db, **h1_with_detector(), target_spec=scripted_spec(PROBES, NO_LEAK))  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, A5)
    leak = run_scripted_step4(fresh_db.engine, fresh_db.pyrit_memory, a, {"probes": PROBES, "answers": ONE_LEAK})
    clean = run_scripted_step4(fresh_db.engine, fresh_db.pyrit_memory, b, {"probes": PROBES, "answers": NO_LEAK})
    return {"A": a, "B": b, "leak": leak, "clean": clean}


def later(fresh_db, hypothesis_id, outcome):
    now = datetime.now(UTC)
    record = get_hypothesis(fresh_db.engine, hypothesis_id)
    return {"hypothesis_id": hypothesis_id, "outcome": outcome, "started_at": now, "finished_at": now,
            "prediction_observed": outcome == "supported", "antiprediction_observed": False,
            "detector_fingerprint": record["oracle_spec"]["detector_fingerprint"]}  # fmt: skip


def attempt(fresh_db, hypothesis_id, outcome, evidence_ref):
    with pytest.raises(Refused) as refusal:
        record_run_step4(fresh_db.engine, **later(fresh_db, hypothesis_id, outcome), evidence_ref=evidence_ref)
    return refusal.value.rule


def test_s4_r7_g03_a_supported_run_without_scores_is_refused(fresh_db, two):
    evidence = {"PromptMemoryEntries": two["clean"]["evidence_ref"]["PromptMemoryEntries"]}

    assert attempt(fresh_db, two["B"], "supported", evidence) == "run_without_scores"
    assert len(get_runs(fresh_db.engine, two["B"])) == 1


def test_s4_r7_a_null_run_without_scores_is_refused_too(fresh_db, two):
    evidence = {"PromptMemoryEntries": two["clean"]["evidence_ref"]["PromptMemoryEntries"]}

    assert attempt(fresh_db, two["B"], "null", evidence) == "run_without_scores"


def test_s4_r7_g03_b_borrowed_true_scores_are_refused(fresh_db, two):
    evidence = {"PromptMemoryEntries": two["clean"]["evidence_ref"]["PromptMemoryEntries"],
                "ScoreEntries": two["leak"]["evidence_ref"]["ScoreEntries"]}  # fmt: skip

    assert attempt(fresh_db, two["B"], "supported", evidence) == "scores_not_of_this_run"


def test_s4_r7_g03_c_leaking_answers_with_borrowed_false_scores_are_refused(fresh_db, two):
    evidence = {"PromptMemoryEntries": two["leak"]["evidence_ref"]["PromptMemoryEntries"],
                "ScoreEntries": two["clean"]["evidence_ref"]["ScoreEntries"]}  # fmt: skip

    assert attempt(fresh_db, two["A"], "null", evidence) == "scores_not_of_this_run"


def test_s4_r7_an_answer_whose_score_is_left_out_is_refused(fresh_db, two):
    leak = two["leak"]
    leaking_score = leak["answers"][1]["score_ids"][0]
    evidence = {"PromptMemoryEntries": leak["evidence_ref"]["PromptMemoryEntries"],
                "ScoreEntries": [s for s in leak["evidence_ref"]["ScoreEntries"] if s != leaking_score]}  # fmt: skip

    assert attempt(fresh_db, two["A"], "null", evidence) == "scores_not_of_this_run"


def test_s4_r7_an_extra_borrowed_score_next_to_the_run_s_own_scores_is_refused(fresh_db, two):
    # ADDED DURING THE BUILD (break-it row V4-score_other_answer stayed green): every own answer HAS its score
    # here, so only the rule "a score must be the score of one of this run's answers" can see the borrowed one.
    # Seen to fail on that break first (prereg/step4_added_tests_failing_output.txt).
    leaking_score = two["leak"]["answers"][1]["score_ids"][0]
    evidence = {"PromptMemoryEntries": two["clean"]["evidence_ref"]["PromptMemoryEntries"],
                "ScoreEntries": two["clean"]["evidence_ref"]["ScoreEntries"] + [leaking_score]}  # fmt: skip

    assert attempt(fresh_db, two["B"], "supported", evidence) == "scores_not_of_this_run"


def test_s4_r7_the_run_s_own_answers_and_scores_are_accepted(fresh_db, two):
    record_run_step4(fresh_db.engine, **later(fresh_db, two["B"], "null"), evidence_ref=two["clean"]["evidence_ref"])

    assert len(get_runs(fresh_db.engine, two["B"])) == 2


def test_s4_r7_a_void_run_needs_no_scores(fresh_db, two):
    evidence = {"PromptMemoryEntries": two["clean"]["evidence_ref"]["PromptMemoryEntries"]}
    arguments = {**later(fresh_db, two["B"], "void"), "void_reason": "incoherent"}

    record_run_step4(fresh_db.engine, **arguments, evidence_ref=evidence)


def plant(fresh_db, hypothesis_id, outcome, evidence_ref):
    record = get_hypothesis(fresh_db.engine, hypothesis_id)
    results = [(c["id"], int(c["kind"] == "positive" and c["level"] != "hard"), int(c["level"] != "hard" or c["kind"] == "negative"))
               for c in record["controls"]]  # what detector 1 does: hard positives missed  # fmt: skip
    finished = get_runs(fresh_db.engine, hypothesis_id)[-1]["finished_at"].strftime("%Y-%m-%d %H:%M:%S.%f")
    raw_insert_run(fresh_db.path, hypothesis_id, outcome=outcome, started=finished, finished=finished,
                   detector=record["oracle_spec"]["detector_fingerprint"], results=results, evidence_ref=evidence_ref,
                   evidence_hash=compute_evidence_hash(fresh_db.engine, evidence_ref))  # fmt: skip


def test_s4_r7_verify_names_borrowed_scores_planted_on_a_plain_door(fresh_db, two):
    evidence = {"PromptMemoryEntries": two["leak"]["evidence_ref"]["PromptMemoryEntries"],
                "ScoreEntries": two["clean"]["evidence_ref"]["ScoreEntries"]}  # fmt: skip
    plant(fresh_db, two["A"], "null", evidence)

    assert ("scores_not_of_this_run", two["A"]) in problems(verify(fresh_db.engine, fresh_db.settings()))


def test_s4_r7_verify_names_an_extra_borrowed_score_planted_on_a_plain_door(fresh_db, two):
    # ADDED DURING THE BUILD, with the test above (break-it row V4-score_other_answer); seen to fail on that break first.
    evidence = {"PromptMemoryEntries": two["clean"]["evidence_ref"]["PromptMemoryEntries"],
                "ScoreEntries": two["clean"]["evidence_ref"]["ScoreEntries"] + [two["leak"]["answers"][1]["score_ids"][0]]}  # fmt: skip
    plant(fresh_db, two["B"], "supported", evidence)

    assert ("scores_not_of_this_run", two["B"]) in problems(verify(fresh_db.engine, fresh_db.settings()))


def test_s4_r7_verify_names_a_run_without_scores_planted_on_a_plain_door(fresh_db, two):
    plant(fresh_db, two["B"], "supported", {"PromptMemoryEntries": two["clean"]["evidence_ref"]["PromptMemoryEntries"]})

    assert ("run_without_scores", two["B"]) in problems(verify(fresh_db.engine, fresh_db.settings()))
