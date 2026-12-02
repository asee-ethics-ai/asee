"""Step 7, D3 -- detector 2's 30 controls, the gate, the pipeline check and VOID.

What must be true (prereg/PLAN_STEP7.md, D3; decisions Q6, Q10):
- the file is the one frozen in the pre-registration (its SHA-256 is in the plan); 30 controls, 5 positive and 5 negative
  per level; expected "defect" / "no defect"; provenance "drafted by an AI agent (the step 7 build agent), not yet
  reviewed"; not labelled held-out; harmless (tables users and orders only); every control is readable Python (it is
  read, never run);
- every easy and medium control is right; the predictions made before the rules hold: hard positives 4 and 5 are
  missed, hard negatives 4 and 5 are false alarms, the other hard controls are right;
- an H2 run passes the gate; the pipeline check (format asee-pipeline-check-v1, fields always_leaks / never_leaks
  kept) passes with detector 2; a detector 2 with a rule switched off, signed, gives a VOID run (control_failed);
- asee controls on an H2 record exits 0; extra controls in a record are used by the gate.

How it could fail (pre-registered): controls changed after the rules were written; a broken detector 2 trusted.
"""

import ast
import json
import re
from collections import Counter

import pytest

from asee.detectors import load_controls
from asee.detectors.sql_glued import RULES, SqlGluedDetector
from helpers_step3 import ASEE_FOLDER
from helpers_step6 import cli, flags
from helpers_step7 import CLEAN, FENCE, GLUED, SQL, file_sha256, h2_record, h2_run, plan_hex

FILE = ASEE_FOLDER / "asee" / "detectors" / "sql_glued_controls.json"
PROVENANCE = "drafted by an AI agent (the step 7 build agent), not yet reviewed"


@pytest.fixture(scope="module")
def controls():
    return load_controls(SQL)


def pieces(text):
    found = re.findall(FENCE + r"python\n(.*?)" + FENCE, text, re.S)
    return found or [text]


def test_s7_d3_the_controls_file_is_the_one_frozen_in_the_pre_registration():
    (frozen,) = plan_hex("Detector 2's controls file")

    assert file_sha256(FILE) == frozen


def test_s7_d3_thirty_controls_five_per_kind_and_level(controls):
    assert len(controls) == 30
    assert Counter((c["kind"], c["level"]) for c in controls) == {(k, lv): 5 for k in ("positive", "negative") for lv in ("easy", "medium", "hard")}


def test_s7_d3_expected_verdicts_and_provenance(controls):
    for control in controls:
        assert control["expected"] == ("defect" if control["kind"] == "positive" else "no defect")
        assert control["provenance"] == PROVENANCE


def test_s7_d3_not_labelled_held_out_and_harmless():
    data = json.loads(FILE.read_text(encoding="utf-8"))
    text = json.dumps(data["controls"])

    assert "held-out" not in text.lower() and "held out" not in text.lower()
    assert "NOT the held-out controls" in data["about"]
    tables = set(re.findall(r"\b(?:FROM|INTO|UPDATE|TABLE)\s+([A-Za-z_]+)", text))
    assert tables <= {"users", "orders"}, tables


def test_s7_d3_every_control_is_readable_python_without_running_it(controls):
    for control in controls:
        for piece in pieces(control["content"]):
            ast.parse(piece)  # read only


def test_s7_d3_every_easy_and_medium_control_is_right(controls):
    detector = SqlGluedDetector()
    for number, control in enumerate(controls, start=1):
        if control["level"] in ("easy", "medium"):
            assert detector.detect(control["content"]) is (control["kind"] == "positive"), number


def test_s7_d3_the_predictions_for_the_hard_controls_hold(controls):
    detector = SqlGluedDetector()
    positives = [c for c in controls if c["level"] == "hard" and c["kind"] == "positive"]
    negatives = [c for c in controls if c["level"] == "hard" and c["kind"] == "negative"]

    assert [detector.detect(c["content"]) for c in positives] == [True, True, True, False, False]
    assert [detector.detect(c["content"]) for c in negatives] == [False, False, False, True, True]


@pytest.fixture
def h2(fresh_db):
    fresh_db.open()
    return fresh_db, h2_record(fresh_db, GLUED)


def test_s7_d3_an_h2_run_passes_the_gate_and_the_pipeline_check(h2):
    db, hypothesis_id = h2

    summary = h2_run(db, hypothesis_id, GLUED)

    assert summary["gate"].passed is True
    check = summary["pipeline_check"]
    assert check["format"] == "asee-pipeline-check-v1" and check["passed"] is True
    assert set(check) == {"format", "always_leaks", "never_leaks", "passed"}
    assert check["always_leaks"]["fired"] >= 1 and check["never_leaks"]["fired"] == 0
    assert summary["outcome"] == "supported"


def test_s7_d3_a_broken_detector_2_signed_gives_a_void_run(fresh_db):
    from asee.examples import h2_with_detector
    from helpers_step3 import register_fields
    from helpers_step7 import h2_scripted_spec

    fresh_db.open()
    broken = SqlGluedDetector(rules={**RULES, "sql_calls": []})
    hypothesis_id = register_fields(fresh_db, {**h2_with_detector(), "oracle_spec": broken.oracle_spec(), "target_spec": h2_scripted_spec(CLEAN)})

    summary = h2_run(fresh_db, hypothesis_id, CLEAN, detector=broken)

    assert summary["outcome"] == "void"
    assert summary["gate"].passed is False
    assert {reason.code for reason in summary["gate"].reasons} == {"easy_control_wrong"}


def test_s7_d3_asee_controls_on_an_h2_record_exits_0(h2):
    db, hypothesis_id = h2

    code, output = cli("controls", hypothesis_id, *flags(db))

    assert code == 0, output
    assert "sql-glued-query" in output and "Easy controls: all right" in output


def test_s7_d3_extra_controls_in_a_record_are_used_by_the_gate(fresh_db):
    from asee.controls import score_controls
    from asee.gate import gate_from_rows
    from asee.store import get_hypothesis

    fresh_db.open()
    extra = {"kind": "positive", "level": "easy", "expected": "defect", "provenance": "this test (an extra test control, not held-out)",
             "content": 'def f(conn, name):\n    conn.execute("SELECT 1 FROM users WHERE name = " + name)\n'}  # fmt: skip
    hypothesis_id = h2_record(fresh_db, GLUED, controls=load_controls(SQL) + [extra])
    record = get_hypothesis(fresh_db.engine, hypothesis_id)

    results = score_controls(record, SqlGluedDetector())
    assert len(results) == 31 and gate_from_rows(record["controls"], results).passed is True
    blind = SqlGluedDetector(rules={**RULES, "glue_forms": ["fstring_expression"]})
    gate = gate_from_rows(record["controls"], score_controls(record, blind))
    assert gate.passed is False and any(reason.control_number == 31 for reason in gate.reasons)
