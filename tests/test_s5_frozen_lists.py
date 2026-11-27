"""Step 5 -- the code's lists are the plan's lists (read from prereg/PLAN_STEP5.md, section 2).

As in step 4: every list is read from the approved plan text itself, never copied from the code (attack F15).
"""

import re
from pathlib import Path

from asee import target
from asee.ledger import REFUSAL_LEDGER_FIELDS, RUN_LEDGER_FIELDS
from asee.lock import LOCK_TRIGGER_NAMES
from asee.models import AseeBase
from asee.run_seal import RUN_TARGET_SEALED_FIELDS
from asee.verify import NOTE_CODES, PROBLEM_CODES
from helpers_step3 import ALL_TRIGGERS, STEP5_NEW_TRIGGERS

PLAN = (Path(__file__).resolve().parent.parent / "prereg" / "PLAN_STEP5.md").read_text(encoding="utf-8")


def bullet_text(start):
    match = re.search(r"^- " + re.escape(start) + r"(.*?)(?=^- |^## )", PLAN, re.S | re.M)
    assert match, f"the plan bullet '{start}' was not found"
    return match.group(1)


def bullet(start):
    """The backticked lower-case names of the bullet of section 2 that starts with `start`."""
    return re.findall(r"`([a-z_][a-z0-9_]*)`", bullet_text(start))


def test_s5_the_plan_s_lists_are_read_as_expected():
    assert len(bullet("Target spec format:")) == 8
    assert len(bullet("Target kinds")) == 3
    assert len(bullet("New lock triggers:")) == 12
    assert len(bullet("New refusal rules of our functions:")) == 12
    assert len(bullet("New verify problem codes:")) == 8
    assert len(bullet("New verify note codes:")) == 3
    assert bullet("Declared, not proven, kind scripted:") == []


def test_s5_the_target_spec_fields_kinds_and_left_out_keys_are_the_plan_s():
    assert "`asee-target-v1`" in bullet_text("Target spec format:") and target.TARGET_SPEC_FORMAT == "asee-target-v1"
    assert list(target.TARGET_SPEC_FIELDS) == bullet("Target spec format:")
    assert list(target.TARGET_KINDS) == bullet("Target kinds")
    # CORRECTED during the build (a test bug): the bullet's own words "left out of `target`" hold the backticked word
    # `target`, which is not one of the keys.
    assert list(target.IDENTIFIER_LEFT_OUT) == [name for name in bullet("PyRIT identifier keys left out") if name != "target"]


def test_s5_the_declared_not_proven_lists_are_the_plan_s():
    assert list(target.DECLARED_NOT_PROVEN["scripted"]) == []
    assert list(target.DECLARED_NOT_PROVEN["pyrit_target"]) == bullet("Declared, not proven, kind pyrit_target:")
    assert list(target.DECLARED_NOT_PROVEN["imported_answers"]) == bullet("Declared, not proven, kind imported_answers:")
    assert set(target.DECLARED_NOT_PROVEN) == set(target.TARGET_KINDS)


def test_s5_the_other_formats_are_the_plan_s():
    assert "`asee-answers-v1`" in bullet_text("Answers hash format:") and target.ANSWERS_FORMAT == "asee-answers-v1"
    assert "`asee-imported-answers-v1`" in bullet_text("Imported answers file format:")
    assert "`asee-pipeline-check-v1`" in bullet_text("Pipeline check format:") and target.PIPELINE_CHECK_FORMAT == "asee-pipeline-check-v1"
    assert list(target.PIPELINE_CHECK_FIELDS) == bullet("Pipeline check format:")
    assert list(target.ENVIRONMENT_FIELDS) == bullet("Environment fields")


def test_s5_the_run_target_seal_fields_are_the_plan_s():
    assert list(RUN_TARGET_SEALED_FIELDS) == bullet("Run target fields, sealed")
    assert "`asee-run-v2`" in bullet_text("Run seal format of a run that has a run-target row:")


def test_s5_the_refusal_ledger_line_is_the_plan_s_and_run_lines_are_unchanged():
    names = bullet("Refusal ledger line")
    assert list(REFUSAL_LEDGER_FIELDS) == names[:-1]
    assert names[-1] == "refused_run"
    assert RUN_LEDGER_FIELDS == ("kind", "id", "hypothesis_id", "seal")


def test_s5_the_new_tables_are_the_plan_s():
    tables = re.findall(r"`(Asee[A-Za-z]+)`", bullet_text("New tables"))
    assert tables == ["AseeTargetEntries", "AseeRunTargetEntries"]
    assert set(tables) <= set(AseeBase.metadata.tables)


def test_s5_the_lock_has_every_new_trigger_and_the_tests_list_them():
    new = bullet("New lock triggers:")
    assert list(STEP5_NEW_TRIGGERS) == new
    assert set(new) <= set(LOCK_TRIGGER_NAMES)
    assert set(LOCK_TRIGGER_NAMES) == set(ALL_TRIGGERS)


def test_s5_verify_knows_every_new_problem_and_note_code():
    assert set(bullet("New verify problem codes:")) <= set(PROBLEM_CODES)
    assert set(bullet("New verify note codes:")) <= set(NOTE_CODES)


def test_s5_the_labels_and_the_new_status_are_written_in_the_plan():
    assert "`in doubt`" in bullet_text("New status of a record (R1):")
    labels = bullet_text("Labels (exact words):")
    for label in ('"PROVEN"', '"declared, not proven"', '"no target promised (record from before step 5)"', '"not checked against the ledger"'):
        assert label in labels
    assert target.PROVEN_LABEL == "PROVEN"
    assert target.DECLARED_LABEL == "declared, not proven"
    assert target.NO_TARGET_LABEL == "no target promised (record from before step 5)"
