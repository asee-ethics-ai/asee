"""Step 3, R7 -- the field-list guard compares with the PLAN, not with the code (attack F15).

F15: the step 2 guard `test_l1_the_plan_and_the_test_name_the_same_sealed_fields` compared the TEST's
list with the CODE's list. When both lost `exclusion_rule` together (in the attack copy), it stayed green.
Here the lists are read from the approved plan text itself (prereg/PLAN_STEP2.md), so the code and
the tests cannot shrink together unseen.

How it could fail (pre-registered): the frozen list is copied from the code.
"""

import re
from pathlib import Path

import test_l1_fingerprint
import test_l3_lock_every_door
from asee.evidence import SEALED_FIELDS
from asee.fingerprint import SEALED_CONTROL_FIELDS, SEALED_HYPOTHESIS_FIELDS
from asee.ledger import LEDGER_FIELDS

PREREG = Path(__file__).resolve().parent.parent / "prereg"


def backticked_names(text):
    return re.findall(r"`(\w+)`", text)


def plan_section(file_name, start, end):
    text = (PREREG / file_name).read_text(encoding="utf-8")
    match = re.search(re.escape(start) + r"(.*?)" + re.escape(end), text, re.S)
    assert match, f"the plan text '{start}' ... '{end}' was not found in {file_name}"
    return match.group(1)


def plan_sealed_hypothesis_fields():
    return backticked_names(plan_section("PLAN_STEP2.md", "- Sealed hypothesis fields:", "- Sealed control fields"))


def plan_sealed_control_fields():
    return backticked_names(plan_section("PLAN_STEP2.md", "- Sealed control fields, in the list order (= `position`):", "- Dates as ISO"))


def plan_ledger_fields():
    return backticked_names(plan_section("PLAN_STEP2.md", "gets one JSON line per\nregistration:", ". It is committed"))


def test_s3_r7_the_plan_names_fifteen_hypothesis_fields_and_eight_control_fields():
    # A check of the reading itself: the plan's lists, as approved, have these sizes.
    assert len(plan_sealed_hypothesis_fields()) == 15
    assert "exclusion_rule" in plan_sealed_hypothesis_fields()
    assert len(plan_sealed_control_fields()) == 8
    assert plan_ledger_fields() == ["id", "fingerprint", "signer", "registered_at", "key"]


def test_s3_r7_the_code_seals_exactly_the_plan_s_hypothesis_fields():
    assert set(SEALED_HYPOTHESIS_FIELDS) == set(plan_sealed_hypothesis_fields())


def test_s3_r7_the_code_seals_exactly_the_plan_s_control_fields():
    assert set(SEALED_CONTROL_FIELDS) == set(plan_sealed_control_fields())


def test_s3_r7_the_fingerprint_tests_change_exactly_the_plan_s_fields():
    assert set(test_l1_fingerprint.HYPOTHESIS_CHANGES) == set(plan_sealed_hypothesis_fields())
    assert set(test_l1_fingerprint.CONTROL_CHANGES) == set(plan_sealed_control_fields())


def test_s3_r7_verify_compares_exactly_the_plan_s_ledger_fields():
    assert list(LEDGER_FIELDS) == plan_ledger_fields()


def test_s3_r7_the_evidence_seal_covers_exactly_the_step_1_plan_s_fields():
    # PLAN_STEP1 / CHOICES_STEP1: the seal covers nine fields of each PyRIT row.
    assert SEALED_FIELDS == (
        "id",
        "conversation_id",
        "sequence",
        "role",
        "original_value",
        "original_value_data_type",
        "converted_value",
        "converted_value_data_type",
        "response_error",
    )


def test_s3_r7_the_lock_tests_still_change_every_sealed_hypothesis_field():
    assert set(plan_sealed_hypothesis_fields()) <= set(test_l3_lock_every_door.HYPOTHESIS_CHANGES)
