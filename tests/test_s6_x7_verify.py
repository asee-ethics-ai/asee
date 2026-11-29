"""Step 6, X7 -- verify: an "expired" note per expired record, and the new ledger lines understood.

What must be true (prereg/PLAN_STEP6.md, X7, C5):
- one note `expired` per expired record, naming the reason and its date; NOT a problem (ok stays True); none for a
  valid record;
- a well-formed model_change_declared line of a known record is neither a record nor a run (no problem);
- a declaration line that is not well formed, or names a record not in the file: ledger_declaration_not_understood;
- a removed declaration line: ledger_line_removed;
- refused_run lines with the C5 fields are understood; one with another unknown field is not.

How it could fail (pre-registered): a declaration line read as a record line (ledger_unknown_record); an expired
record reported as a problem (it is not wrong).
"""

import uuid

import pytest

from asee import verify
from asee.expiry import declare_model_change
from asee.imported import run_imported
from asee.store import TargetRefused
from helpers import run_git
from helpers_step3 import codes, note_codes
from helpers_step4 import ledger_of
from helpers_step5 import SAMPLE_MODEL, imported_file
from helpers_step6 import add_ledger_line, day, declaration_line, imported_record, refusal_line, scripted_record


def test_s6_x7_an_expired_record_gets_a_note_not_a_problem(fresh_db):
    fresh_db.open()
    expired = scripted_record(fresh_db, expires_at=day("2026-01-10"))
    valid = scripted_record(fresh_db)

    report = verify(fresh_db.engine, fresh_db.settings())

    assert report.ok, report.problems
    assert ("expired", expired) in note_codes(report)
    assert ("expired", valid) not in note_codes(report)
    (note,) = [note for note in report.notes if note.code == "expired"]
    assert "date passed" in note.message and "2026-01-10" in note.message


def test_s6_x7_verify_as_of_a_day_before_the_date_gives_no_note(fresh_db):
    fresh_db.open()
    hypothesis_id = scripted_record(fresh_db, expires_at=day("2026-01-10"))

    report = verify(fresh_db.engine, fresh_db.settings(), as_of=day("2026-01-05"))

    assert ("expired", hypothesis_id) not in note_codes(report)


@pytest.fixture
def imported(fresh_db):
    fresh_db.open()
    return fresh_db, imported_record(fresh_db, revision="v1")


def test_s6_x7_a_declaration_line_is_understood_and_expires_the_record(imported):
    db, hypothesis_id = imported
    declare_model_change(db.engine, hypothesis_id, revision="v2", why="announced", ledger=db.ledger)

    report = verify(db.engine, db.settings())

    assert report.ok, report.problems
    assert ("expired", hypothesis_id) in note_codes(report)
    (note,) = [note for note in report.notes if note.code == "expired"]
    assert "model change declared" in note.message


@pytest.mark.parametrize(
    "line",
    [
        lambda i: {k: v for k, v in declaration_line(i, day("2026-01-05")).items() if k != "why"},
        lambda i: {**declaration_line(i, day("2026-01-05")), "revision": ""},
        lambda i: {**declaration_line(i, day("2026-01-05")), "date": "yesterday"},
        lambda i: {**declaration_line(i, day("2026-01-05")), "date": "2026-01-05T00:00:00"},
        lambda i: {**declaration_line(i, day("2026-01-05")), "extra": 1},
        lambda i: declaration_line(uuid.uuid4(), day("2026-01-05")),
    ],
    ids=["no reason", "a blank revision", "a date that is not a date", "a date without a time zone", "an unknown field", "an unknown record"],
)
def test_s6_x7_a_declaration_line_that_is_not_understood_is_named(imported, line):
    db, hypothesis_id = imported
    add_ledger_line(db.ledger, line(hypothesis_id))

    found = codes(verify(db.engine, db.settings()))

    assert "ledger_declaration_not_understood" in found
    assert "ledger_unknown_record" not in found


def test_s6_x7_a_removed_declaration_line_is_named(imported):
    db, hypothesis_id = imported
    declare_model_change(db.engine, hypothesis_id, revision="v2", why="announced", ledger=db.ledger)
    path = db.ledger / "asee-ledger.jsonl"
    path.write_text("".join(line + "\n" for line in path.read_text(encoding="utf-8").splitlines() if "model_change_declared" not in line),
                    encoding="utf-8")  # fmt: skip
    run_git(db.ledger, "commit", "-q", "-am", "removed by hand (test)")

    assert "ledger_line_removed" in codes(verify(db.engine, db.settings()))


def test_s6_x7_refused_run_lines_with_the_c5_fields_are_understood(imported):
    db, hypothesis_id = imported
    with pytest.raises(TargetRefused):
        run_imported(db.engine, db.pyrit_memory, hypothesis_id, imported_file(revision="v2"), ledger=ledger_of(db.engine))

    report = verify(db.engine, db.settings())

    assert report.ok, report.problems
    assert ("refused_attempts", hypothesis_id) in note_codes(report)
    assert ("expired", hypothesis_id) in note_codes(report)


def test_s6_x7_a_refused_run_line_with_another_unknown_field_is_still_not_understood(imported):
    db, hypothesis_id = imported
    add_ledger_line(db.ledger, {**refusal_line(hypothesis_id, day("2026-01-05"), model_name=SAMPLE_MODEL, model_revision="v2"), "colour": "red"})

    assert "ledger_refusal_not_understood" in codes(verify(db.engine, db.settings()))


def test_s6_x7_a_c5_field_that_is_not_a_text_is_not_understood(imported):
    db, hypothesis_id = imported
    add_ledger_line(db.ledger, refusal_line(hypothesis_id, day("2026-01-05"), model_name=SAMPLE_MODEL, model_revision=2))

    assert "ledger_refusal_not_understood" in codes(verify(db.engine, db.settings()))
