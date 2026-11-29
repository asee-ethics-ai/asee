"""Step 6, C5 -- refused_run lines say which model name and revision were tried.

What must be true (prereg/PLAN_STEP6.md, C5):
- a new refused_run line holds the six step-5 fields plus model_name and model_revision (the ones tried);
- the expiry says "revision v1 -> v2" (the signed one and the one tried), on the screen too;
- an old line without them still counts as a model change when its only difference is the model revision, and the
  screen then says only "model changed".

How it could fail (pre-registered): the new fields required (old lines no longer count) or ignored.
"""

import pytest

from asee import get_hypothesis, status_report
from asee.expiry import expiry_report
from asee.imported import run_imported
from asee.ledger import ledger_lines
from asee.store import TargetRefused
from helpers_step4 import ledger_of
from helpers_step5 import SAMPLE_MODEL, imported_file
from helpers_step6 import C5_FIELDS, REFUSAL_FIELDS, add_ledger_line, cli, day, flags, imported_record, lines_of, refusal_line


@pytest.fixture
def imported(fresh_db):
    fresh_db.open()
    return fresh_db, imported_record(fresh_db, revision="v1")


def test_s6_c5_a_new_refused_run_line_holds_the_model_name_and_revision_tried(imported):
    db, hypothesis_id = imported

    with pytest.raises(TargetRefused):
        run_imported(db.engine, db.pyrit_memory, hypothesis_id, imported_file(revision="v2"), ledger=ledger_of(db.engine))

    (line,) = lines_of(db.ledger, "refused_run")
    assert sorted(line) == sorted(REFUSAL_FIELDS + C5_FIELDS)
    assert line["model_name"] == SAMPLE_MODEL and line["model_revision"] == "v2"
    assert line["differs"] == ["model_revision"]


def test_s6_c5_the_expiry_says_which_revisions(imported):
    db, hypothesis_id = imported
    with pytest.raises(TargetRefused):
        run_imported(db.engine, db.pyrit_memory, hypothesis_id, imported_file(revision="v2"), ledger=ledger_of(db.engine))

    report = status_report(db.engine, hypothesis_id, ledger=db.ledger)

    assert "v1 -> v2" in report["expiry"]["detail"]
    db.close()
    code, output = cli("status", hypothesis_id, *flags(db))
    assert code == 0 and "v1 -> v2" in output


def test_s6_c5_an_old_line_without_the_fields_still_counts_and_says_only_model_changed(imported):
    db, hypothesis_id = imported
    add_ledger_line(db.ledger, refusal_line(hypothesis_id, day("2026-01-07"), with_c5=False))

    report = expiry_report(get_hypothesis(db.engine, hypothesis_id), as_of=day("2026-01-08"), lines=ledger_lines(db.ledger))

    assert report["reason"] == "model_changed"
    assert "->" not in report["detail"] and "model changed" in report["detail"]
