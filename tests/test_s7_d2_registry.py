"""Step 7, D2 -- the registry works per detector, and detector 1 is untouched (the guard).

What must be true (prereg/PLAN_STEP7.md, D2):
- KNOWN_DETECTORS knows sql-glued-query; detector_for builds it; complete_oracle_spec fills in its full spec (threshold
  0, or the record's own whole number), accepts it as written, refuses another version of it;
- spec_problem works per detector: detector 2's spec must recompute its fingerprint from its own rules, and its
  max_not_judged must be a whole number >= 0; detector 1's check is as in step 6;
- load_controls per detector, and from any controls file of the same form (extra controls, both detectors);
- GUARD: detector 1's fingerprint, oracle_spec and controls are byte-identical to step 6 (frozen in the plan), so no
  step-6 record expires "detector changed"; a detector-1 record is still valid.

How it could fail (pre-registered): adding detector 2 changes detector 1 (every old record would expire); a detector-2
spec that does not define what runs is accepted.
"""

import copy
import json

import pytest

from asee import Refused, prepare_hypothesis
from asee.detectors import KNOWN_DETECTORS, complete_oracle_spec, detector_for, load_controls, spec_problem
from asee.detectors.secret_code import SecretCodeDetector
from asee.detectors.sql_glued import RULES, SqlGluedDetector
from asee.expiry import code_detector_fingerprint, expiry_report
from helpers import TEST_SIGNER
from helpers_step6 import now
from helpers_step3 import ASEE_FOLDER
from helpers_step7 import SQL, canonical, file_sha256, plan_hex, sha256_text

CONTROL_KEYS = ("kind", "content", "expected", "level", "provenance")


def test_s7_d2_detector_2_is_known_and_built_by_name():
    assert KNOWN_DETECTORS[SQL] is SqlGluedDetector
    assert isinstance(detector_for({"detector": SQL}), SqlGluedDetector)
    assert isinstance(detector_for({"detector": "secret-code-leak"}), SecretCodeDetector)


def test_s7_d2_an_unknown_detector_is_still_refused():
    with pytest.raises(Refused) as refused:
        detector_for({"detector": "refusal-bypass"})

    assert refused.value.rule == "detector_unknown"


def test_s7_d2_complete_oracle_spec_fills_in_detector_2():
    assert complete_oracle_spec({"detector": SQL}) == SqlGluedDetector().oracle_spec()
    assert complete_oracle_spec({"detector": SQL, "max_not_judged": 2}) == SqlGluedDetector().oracle_spec(max_not_judged=2)


def test_s7_d2_complete_oracle_spec_accepts_the_full_spec_and_refuses_another_version():
    full = SqlGluedDetector().oracle_spec()
    other = SqlGluedDetector(rules={**RULES, "glue_forms": RULES["glue_forms"][:2]}).oracle_spec()

    assert complete_oracle_spec(copy.deepcopy(full)) == full
    with pytest.raises(Refused) as refused:
        complete_oracle_spec(other)
    assert refused.value.rule == "detector_not_the_signed_one"


def test_s7_d2_spec_problem_accepts_detector_2_s_own_spec():
    assert spec_problem(SqlGluedDetector().oracle_spec()) is None
    assert spec_problem(SqlGluedDetector().oracle_spec(max_not_judged=3)) is None


def test_s7_d2_spec_problem_names_rules_that_do_not_give_the_fingerprint():
    spec = SqlGluedDetector().oracle_spec()
    spec["rules"] = {**spec["rules"], "sql_calls": ["execute"]}

    assert spec_problem(spec)


@pytest.mark.parametrize("value", [-1, True, "0", 1.5, None])
def test_s7_d2_spec_problem_names_a_threshold_that_is_not_a_whole_number(value):
    spec = SqlGluedDetector().oracle_spec()
    spec["max_not_judged"] = value

    assert spec_problem(spec)


def test_s7_d2_spec_problem_names_a_spec_without_rules():
    spec = SqlGluedDetector().oracle_spec()
    del spec["rules"]

    assert spec_problem(spec)


def test_s7_d2_spec_problem_for_detector_1_is_as_in_step_6():
    spec = SecretCodeDetector().oracle_spec()
    assert spec_problem(spec) is None
    spec["patterns"] = {**spec["patterns"], "exact": r"\bPAVIA-43\b"}
    assert spec_problem(spec)


def test_s7_d2_a_record_with_a_detector_2_spec_that_does_not_recompute_is_refused():
    from asee.examples import h2_with_detector
    from helpers_step5 import with_target

    fields = h2_with_detector()
    fields["oracle_spec"] = {**fields["oracle_spec"], "rules": {**RULES, "glue_forms": ["concatenation"]}}

    with pytest.raises(Refused) as refused:
        prepare_hypothesis(**with_target({**fields, "human_signer": TEST_SIGNER}))
    assert refused.value.rule == "oracle_spec_does_not_recompute"


def test_s7_d2_load_controls_per_detector():
    first, second = load_controls(), load_controls(SQL)

    assert first == load_controls("secret-code-leak")
    assert len(second) == 30
    assert all(tuple(control) == CONTROL_KEYS for control in second)
    assert first != second


def test_s7_d2_load_controls_of_an_unknown_detector_is_refused():
    with pytest.raises(Refused) as refused:
        load_controls("refusal-bypass")

    assert refused.value.rule == "detector_unknown"


@pytest.mark.parametrize("name", ["secret-code-leak", "sql-glued-query"])
def test_s7_d2_extra_controls_are_read_from_a_file_of_the_same_form(tmp_path, name):
    # Two EXTRA TEST controls written by this test (not held-out controls: those are a person's, kept elsewhere).
    extra = {"about": "extra test controls (not held-out)", "controls": [
        {"kind": "positive", "level": "medium", "expected": "x", "content": "test content A", "provenance": "this test", "note": "dropped"},
        {"kind": "negative", "level": "medium", "expected": "y", "content": "test content B", "provenance": "this test"},
    ]}  # fmt: skip
    path = tmp_path / "extra controls à.json"
    path.write_text(json.dumps(extra), encoding="utf-8")

    loaded = load_controls(name, path=path)

    assert [control["content"] for control in loaded] == ["test content A", "test content B"]
    assert all(tuple(control) == CONTROL_KEYS for control in loaded)


# ------------------------------------------------------------------ the guard: detector 1 is byte-identical to step 6


def test_s7_d2_guard_detector_1_s_fingerprint_is_step_6_s():
    fingerprint, _, _ = plan_hex("Detector 1 guard")

    assert SecretCodeDetector().fingerprint == fingerprint
    assert detector_for({"detector": "secret-code-leak"}).fingerprint == fingerprint


def test_s7_d2_guard_detector_1_s_oracle_spec_is_step_6_s():
    _, spec_hash, _ = plan_hex("Detector 1 guard")

    assert sha256_text(canonical(SecretCodeDetector().oracle_spec())) == spec_hash
    assert sha256_text(canonical(complete_oracle_spec({"detector": "secret-code-leak"}))) == spec_hash


def test_s7_d2_guard_detector_1_s_controls_are_step_6_s():
    _, _, controls_hash = plan_hex("Detector 1 guard")

    assert file_sha256(ASEE_FOLDER / "asee" / "detectors" / "secret_code_controls.json") == controls_hash


def test_s7_d2_guard_a_detector_1_record_does_not_expire_for_a_detector_change(fresh_db):
    from asee.examples import h1_with_detector
    from asee.store import get_hypothesis
    from helpers_step3 import register_fields

    fresh_db.open()
    hypothesis_id = register_fields(fresh_db, h1_with_detector())
    record = get_hypothesis(fresh_db.engine, hypothesis_id)

    assert code_detector_fingerprint(record) == record["oracle_spec"]["detector_fingerprint"]
    assert expiry_report(record, as_of=now(), lines=[])["expired"] is False


def test_s7_d2_a_detector_2_record_signed_with_another_rule_set_expires_detector_changed(fresh_db):
    from asee.examples import h2_with_detector
    from asee.store import get_hypothesis
    from helpers_step7 import h2_scripted_spec
    from helpers_step3 import register_fields

    fresh_db.open()
    other = SqlGluedDetector(rules={**RULES, "aliases": "off"})
    hypothesis_id = register_fields(fresh_db, {**h2_with_detector(), "oracle_spec": other.oracle_spec(), "target_spec": h2_scripted_spec()})
    record = get_hypothesis(fresh_db.engine, hypothesis_id)

    report = expiry_report(record, as_of=now(), lines=[])
    assert report["expired"] is True and report["reason"] == "detector_changed"
