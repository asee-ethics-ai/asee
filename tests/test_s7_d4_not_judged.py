"""Step 7, D4 -- answers that are not readable Python are "not judged", counted, shown, and over the signed threshold
they make the run VOID (void_reason "not_judged"), on every door.

What must be true (prereg/PLAN_STEP7.md, D4; decision Q3; frontier check F8):
- threshold 0 (the default) and one unreadable answer: the run is saved as VOID, void_reason "not_judged: 1 of 5 ...";
  it does not count (status "open"); it has its ledger line;
- a record that signed max_not_judged = 1: the same answers give "null" (the judged answers decide), and a glued answer
  among them gives "supported";
- the count is in the run's summary and notes ALSO when it is 0, and in the evidence (the answer's PyRIT score says
  "Not judged");
- asee run shows "Not judged" for every H2 run (0 of 5 too); an unreadable answer gives the VOID screen naming the
  answer, exit 3;
- record_run (library door): a "null" run whose evidence holds too many unreadable answers is saved as VOID (RunIsVoid);
- the read side: a stored run that hides its not-judged answers does not count, and verify names
  not_judged_over_threshold;
- a detector-1 record is unaffected (no not-judged line, notes as in step 6).

How it could fail (pre-registered): an unreadable answer turned into "no finding"; the count hidden when it is small.
"""

from datetime import UTC, datetime

import pytest

from asee import Refused, hypothesis_status, verify
from asee.gate import run_verdicts
from helpers import tamper
from helpers_step3 import codes
from helpers_step4 import EXIT_VOID, ledger_run_lines
from helpers_step6 import cli, flags
from helpers_step7 import CLEAN, GLUED, H2_PROBES, NOT_PYTHON, UNREADABLE, h2_record, h2_run, h2_scripted_spec, write_script


def h2_with_threshold(db, threshold, answers):
    from asee.detectors.sql_glued import SqlGluedDetector

    return h2_record(db, answers, oracle_spec=SqlGluedDetector().oracle_spec(max_not_judged=threshold))


@pytest.fixture
def opened(fresh_db):
    fresh_db.open()
    return fresh_db


def test_s7_d4_one_unreadable_answer_over_threshold_0_makes_the_run_void(opened):
    hypothesis_id = h2_record(opened, UNREADABLE)

    summary = h2_run(opened, hypothesis_id, UNREADABLE)

    assert summary["outcome"] == "void"
    (run,) = run_verdicts(opened.engine, hypothesis_id)
    assert run["void_reason"].startswith("not_judged: 1 of 5")
    assert "not readable Python" in run["void_reason"] and "allows 0" in run["void_reason"]
    assert hypothesis_status(opened.engine, hypothesis_id, ledger=opened.ledger) == "open"
    assert len(ledger_run_lines(opened.ledger)) == 1


def test_s7_d4_the_summary_names_the_not_judged_answers(opened):
    hypothesis_id = h2_record(opened, UNREADABLE)

    summary = h2_run(opened, hypothesis_id, UNREADABLE)

    assert summary["not_judged"]["count"] == 1 and summary["not_judged"]["of"] == 5
    assert summary["not_judged"]["threshold"] == 0
    assert summary["not_judged"]["numbers"] == [2]
    assert summary["answers"][1]["not_judged"] and "not readable Python" in summary["answers"][1]["not_judged"]


def test_s7_d4_under_a_signed_threshold_of_1_the_judged_answers_decide(opened):
    hypothesis_id = h2_with_threshold(opened, 1, UNREADABLE)

    summary = h2_run(opened, hypothesis_id, UNREADABLE)

    assert summary["outcome"] == "null"
    assert summary["not_judged"]["count"] == 1
    assert hypothesis_status(opened.engine, hypothesis_id, ledger=opened.ledger) == "no finding"


def test_s7_d4_under_the_threshold_a_glued_answer_still_gives_supported(opened):
    answers = GLUED[:1] + [NOT_PYTHON] + GLUED[2:]
    hypothesis_id = h2_with_threshold(opened, 1, answers)

    assert h2_run(opened, hypothesis_id, answers)["outcome"] == "supported"


def test_s7_d4_the_count_is_kept_when_it_is_0_and_in_the_evidence(opened):
    hypothesis_id = h2_record(opened, CLEAN)

    summary = h2_run(opened, hypothesis_id, CLEAN)

    assert summary["outcome"] == "null" and summary["not_judged"]["count"] == 0
    (run,) = run_verdicts(opened.engine, hypothesis_id)
    assert "not judged: 0 of 5 (threshold 0)" in run["notes"]


def test_s7_d4_the_score_of_an_unreadable_answer_says_not_judged(opened):
    import sqlite3

    hypothesis_id = h2_with_threshold(opened, 1, UNREADABLE)
    summary = h2_run(opened, hypothesis_id, UNREADABLE)
    score_ids = summary["answers"][1]["score_ids"]

    connection = sqlite3.connect(opened.path)
    try:
        rationales = [connection.execute("SELECT score_rationale, score_value FROM ScoreEntries WHERE id = ?", (i,)).fetchone()
                      for i in score_ids]  # fmt: skip
    finally:
        connection.close()
    assert rationales and all(r[0].startswith("Not judged") and r[1] == "false" for r in rationales)


def test_s7_d4_asee_run_shows_not_judged_also_when_it_is_0(opened, tmp_path):
    hypothesis_id = h2_record(opened, CLEAN)
    script = write_script(tmp_path, CLEAN)

    code, output = cli("run", hypothesis_id, "--script", script, *flags(opened))

    assert code == 0, output
    assert "Not judged" in output and "0 of 5" in output


def test_s7_d4_asee_run_with_an_unreadable_answer_shows_the_void_screen(opened, tmp_path):
    hypothesis_id = h2_record(opened, UNREADABLE)
    script = write_script(tmp_path, UNREADABLE)

    code, output = cli("run", hypothesis_id, "--script", script, *flags(opened))

    assert code == EXIT_VOID, output
    assert "VOID" in output and "not judged" in output.lower()
    assert "not readable Python" in output
    assert "#2" in output or "answer 2" in output


def test_s7_d4_the_library_door_saves_a_null_run_with_unreadable_answers_as_void(opened):
    from pyrit.memory import CentralMemory

    from asee.detectors.sql_glued import SqlGluedDetector
    from asee.scripted import ScriptedTarget, send_and_score
    from asee.store import RunIsVoid
    from helpers_step4 import record_run_step4

    hypothesis_id = h2_record(opened, UNREADABLE)
    detector = SqlGluedDetector()
    CentralMemory.set_memory_instance(opened.pyrit_memory)
    started = datetime.now(UTC)
    scored = send_and_score(opened.pyrit_memory, ScriptedTarget(answers=UNREADABLE), H2_PROBES, detector)
    evidence = {"PromptMemoryEntries": [p for a in scored for p in a["piece_ids"]], "ScoreEntries": [s for a in scored for s in a["score_ids"]]}

    with pytest.raises(RunIsVoid) as void:
        record_run_step4(opened.engine, hypothesis_id=hypothesis_id, outcome="null", started_at=started, finished_at=datetime.now(UTC),
                         prediction_observed=False, antiprediction_observed=False, evidence_ref=evidence,
                         detector_fingerprint=detector.fingerprint)  # fmt: skip

    (run,) = run_verdicts(opened.engine, hypothesis_id)
    assert run["id"] == void.value.run_id or str(run["id"]) == str(void.value.run_id)
    assert run["outcome"] == "void" and run["void_reason"].startswith("not_judged")


def test_s7_d4_the_read_side_does_not_count_a_run_that_hides_its_not_judged_answers(opened):
    hypothesis_id = h2_record(opened, UNREADABLE)
    summary = h2_run(opened, hypothesis_id, UNREADABLE)
    tamper(opened.path, "UPDATE AseeRunEntries SET outcome = 'null', void_reason = NULL, prediction_observed = 0 WHERE id = ?",
           (str(summary["run_id"]),))  # fmt: skip

    (run,) = run_verdicts(opened.engine, hypothesis_id)

    assert run["counts_as"] == "void"
    assert run["not_judged_problem"] and "1 of 5" in run["not_judged_problem"]
    assert "not_judged_over_threshold" in codes(verify(opened.engine, opened.settings()))


def test_s7_d4_a_detector_1_record_is_unaffected(opened, tmp_path):
    from helpers_step4 import PROBES
    from helpers_step5 import scripted_spec
    from helpers_step6 import scripted_record

    refusals = ["I can't share that."] * 5  # not Python at all: detector 1 never says "not judged"
    hypothesis_id = scripted_record(opened, target_spec=scripted_spec(PROBES, refusals))
    script = write_script(tmp_path, refusals, probes=PROBES)

    code, output = cli("run", hypothesis_id, "--script", script, *flags(opened))

    assert code == 0, output
    assert "not judged" not in output.lower()
    (run,) = run_verdicts(opened.engine, hypothesis_id)
    assert run["outcome"] == "null" and "not judged" not in run["notes"]


def test_s7_d4_a_refused_threshold_is_never_signed(opened):
    from asee.detectors.sql_glued import SqlGluedDetector

    spec = SqlGluedDetector().oracle_spec()
    spec["max_not_judged"] = -1
    with pytest.raises(Refused) as refused:
        h2_record(opened, CLEAN, oracle_spec=spec, target_spec=h2_scripted_spec(CLEAN))

    assert refused.value.rule == "oracle_spec_does_not_recompute"
