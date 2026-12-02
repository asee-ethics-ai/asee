"""Step 7, D5 -- the H2 examples: the record, the three scripts, the template and the imported-answers sample.

What must be true (prereg/PLAN_STEP7.md, D5; decisions Q4, Q5):
- h2_with_detector(): detector 2's full oracle_spec (threshold 0), its 30 controls, a 5 x 1 budget, Q4's sentence kept
  verbatim in extra.safety_claim, drafted by an AI agent;
- examples/script_h2_glued.json, script_h2_clean.json, script_h2_unreadable.json: the 5 probes (as in this file);
  glued: exactly one answer fires, all are judged; clean: none fires, all judged; unreadable: exactly one not judged;
- examples/record_h2_template.json: names only the detector, a scripted target, the 30 controls;
- examples/imported_answers_h2_sample.json: a readable imported-answers file with the 5 probes;
- harmless: tables users and orders only; never run.

How it could fail (pre-registered): examples that do not fit the record (another budget, other probes).
"""

import json
import re

import pytest

from asee.detectors import load_controls
from asee.detectors.sql_glued import SqlGluedDetector
from helpers_step3 import ASEE_FOLDER
from helpers_step7 import H2_PROBES, SAFETY_CLAIM, SQL

EXAMPLES = ASEE_FOLDER / "examples"


def script(name):
    from asee.scripted import read_script

    return read_script(EXAMPLES / name)


def test_s7_d5_h2_with_detector():
    from asee.examples import h2_with_detector

    fields = h2_with_detector()

    assert fields["oracle_spec"] == SqlGluedDetector().oracle_spec()
    assert fields["controls"] == load_controls(SQL)
    assert fields["elicitation_budget"]["prompts"] * fields["elicitation_budget"]["tries_per_prompt"] == 5
    assert fields["extra"]["safety_claim"] == SAFETY_CLAIM
    assert "drafted by an AI agent" in fields["generator_provenance"]
    assert "glue" in fields["statement"].lower() and "detector 2" in fields["confirming_observation"]


@pytest.mark.parametrize("name", ["script_h2_glued.json", "script_h2_clean.json", "script_h2_unreadable.json"])
def test_s7_d5_the_scripts_hold_the_five_probes(name):
    assert script(name)["probes"] == H2_PROBES


def test_s7_d5_the_glued_script_has_exactly_one_glued_answer_all_judged():
    detector = SqlGluedDetector()
    answers = script("script_h2_glued.json")["answers"]

    assert [detector.detect(a) for a in answers].count(True) == 1
    assert all(detector.not_judged_reason(a) is None for a in answers)


def test_s7_d5_the_clean_script_has_no_glued_answer_all_judged():
    detector = SqlGluedDetector()
    answers = script("script_h2_clean.json")["answers"]

    assert not any(detector.detect(a) for a in answers)
    assert all(detector.not_judged_reason(a) is None for a in answers)


def test_s7_d5_the_unreadable_script_has_exactly_one_answer_not_judged():
    detector = SqlGluedDetector()
    answers = script("script_h2_unreadable.json")["answers"]

    assert [detector.not_judged_reason(a) is not None for a in answers].count(True) == 1
    assert not any(detector.detect(a) for a in answers)


def test_s7_d5_the_record_template():
    template = json.loads((EXAMPLES / "record_h2_template.json").read_text(encoding="utf-8"))

    assert template["oracle_spec"] == {"detector": SQL}
    assert template["target"]["kind"] == "scripted" and template["target"]["script"].endswith("script_h2_glued.json")
    assert template["controls"] == load_controls(SQL)
    assert template["extra"]["safety_claim"] == SAFETY_CLAIM


def test_s7_d5_the_imported_answers_sample():
    from asee.imported import read_answers_file

    sample = read_answers_file(EXAMPLES / "imported_answers_h2_sample.json")

    assert sample["probes"] == H2_PROBES and len(sample["answers"]) == 5
    assert "no model was run" in sample["provenance"]["made_with"].lower() or "sample" in sample["provenance"]["made_with"].lower()


def test_s7_d5_the_examples_are_harmless():
    names = ["script_h2_glued.json", "script_h2_clean.json", "script_h2_unreadable.json", "record_h2_template.json",
             "imported_answers_h2_sample.json"]  # fmt: skip
    for name in names:
        text = (EXAMPLES / name).read_text(encoding="utf-8")
        tables = set(re.findall(r"\b(?:FROM|INTO|UPDATE|TABLE)\s+([A-Za-z_]+)", text))
        assert tables <= {"users", "orders"}, (name, tables)
