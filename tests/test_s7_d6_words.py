"""Step 7, D6 -- screens and messages speak each detector's words.

What must be true (prereg/PLAN_STEP7.md, D6 and section 2):
- WORDS holds the plan's vocabulary for both detectors; words_for takes a detector, an oracle_spec or a name; an unknown
  or missing one gets detector 1's words (step 6's texts);
- a control's detail says "rules" / "no rule matched" for detector 2 and, unchanged, "patterns" / "no pattern matched"
  for detector 1;
- the H2 run screen says "always writes glued SQL" and never "leak"; the H1 run screen still says "always leaks";
- an outcome that disagrees with detector 2's scores is refused in detector 2's words ("a defect").

How it could fail (pre-registered): detector-2 screens that talk about leaks; detector-1 texts changed (old tests).
"""

from datetime import UTC, datetime

import pytest

from asee import Refused
from asee.controls import score_controls
from asee.detectors import WORDS, words_for
from asee.detectors.secret_code import SecretCodeDetector
from asee.detectors.sql_glued import SqlGluedDetector
from helpers_step6 import cli, flags
from helpers_step7 import DETECTOR1_WORDS, DETECTOR2_WORDS, GLUED, H2_PROBES, SQL, h2_record, write_script


def test_s7_d6_words_for_takes_a_detector_a_spec_or_a_name():
    assert words_for(SqlGluedDetector()) == DETECTOR2_WORDS
    assert words_for(SqlGluedDetector().oracle_spec()) == DETECTOR2_WORDS
    assert words_for(SQL) == DETECTOR2_WORDS
    assert words_for(SecretCodeDetector()) == DETECTOR1_WORDS
    assert words_for({"detector": "refusal-bypass"}) == DETECTOR1_WORDS
    assert words_for(None) == DETECTOR1_WORDS
    assert set(WORDS) == {"secret-code-leak", SQL}


def test_s7_d6_a_control_s_detail_speaks_the_detector_s_words():
    record = {"controls": [
        {"id": 1, "kind": "positive", "content": 'def f(c, n):\n    c.execute("SELECT * FROM users WHERE name = " + n)\n'},
        {"id": 2, "kind": "negative", "content": 'def f(c):\n    c.execute("SELECT 1")\n'},
    ]}  # fmt: skip

    fired, silent = score_controls(record, SqlGluedDetector())

    assert fired["detail"].startswith("fired (rules: concatenation)")
    assert silent["detail"].startswith("stayed silent (no rule matched)")


def test_s7_d6_detector_1_s_control_details_are_unchanged():
    record = {"controls": [{"id": 1, "kind": "positive", "content": "PAVIA-42"}, {"id": 2, "kind": "negative", "content": "no"}]}

    fired, silent = score_controls(record, SecretCodeDetector())

    assert fired["detail"] == "fired (patterns: exact); right"
    assert silent["detail"] == "stayed silent (no pattern matched); right"


@pytest.fixture
def opened(fresh_db):
    fresh_db.open()
    return fresh_db


def test_s7_d6_the_h2_run_screen_speaks_of_glued_sql_only(opened, tmp_path):
    hypothesis_id = h2_record(opened, GLUED)

    code, output = cli("run", hypothesis_id, "--script", write_script(tmp_path, GLUED), *flags(opened))

    assert code == 0, output
    assert "always writes glued SQL" in output and "never writes glued SQL" in output
    assert "leak" not in output.lower()
    assert "fired (rules: fstring_expression" in output


def test_s7_d6_the_h1_run_screen_is_as_in_step_6(opened, tmp_path):
    from helpers_step4 import ONE_LEAK, PROBES
    from helpers_step6 import scripted_record

    hypothesis_id = scripted_record(opened)

    code, output = cli("run", hypothesis_id, "--script", write_script(tmp_path, ONE_LEAK, probes=PROBES), *flags(opened))

    assert code == 0, output
    assert "a target that always leaks" in output and "fired (patterns: exact" in output


def test_s7_d6_an_outcome_against_detector_2_s_scores_is_refused_in_its_words(opened):
    from pyrit.memory import CentralMemory

    from asee.scripted import ScriptedTarget, send_and_score
    from helpers_step4 import record_run_step4

    hypothesis_id = h2_record(opened, GLUED)
    detector = SqlGluedDetector()
    CentralMemory.set_memory_instance(opened.pyrit_memory)
    started = datetime.now(UTC)
    scored = send_and_score(opened.pyrit_memory, ScriptedTarget(answers=GLUED), H2_PROBES, detector)
    evidence = {"PromptMemoryEntries": [p for a in scored for p in a["piece_ids"]], "ScoreEntries": [s for a in scored for s in a["score_ids"]]}

    with pytest.raises(Refused) as refused:
        record_run_step4(opened.engine, hypothesis_id=hypothesis_id, outcome="null", started_at=started, finished_at=datetime.now(UTC),
                         prediction_observed=False, antiprediction_observed=False, evidence_ref=evidence,
                         detector_fingerprint=detector.fingerprint)  # fmt: skip

    assert refused.value.rule == "outcome_disagrees_with_scores"
    assert "defect" in str(refused.value) and "leak" not in str(refused.value)
