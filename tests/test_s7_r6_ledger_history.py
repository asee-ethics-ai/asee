"""Step 7, R6 -- status, show and the expiry read every line the ledger EVER held (step-6 weakness H).

What must be true (prereg/PLAN_STEP7.md, part R6):
- attack H, reproduced first: a record (imported answers, revision v1) -> a run with v1 answers (no finding) -> a v2
  answers file refused (a refused_run line) -> that line deleted by an ORDINARY new commit -> the status must NOT be a
  clean outcome: it is "in doubt", with the reason "a ledger line of this record was removed";
- the same for a removed model_change_declared line;
- the expiry still sees the removed line (model changed), and a new run is refused (record_expired);
- asee status and asee show print the reason;
- a line removed for ANOTHER record does not put this one in doubt; a ledger whose lines were never removed keeps the
  status ("no finding");
- verify keeps naming ledger_line_removed, and its expired note sees the removed line too.

How it could fail (pre-registered): a record always "in doubt"; another record's removed line counted.
"""

import pytest

from asee import Refused, hypothesis_status, status_report, verify
from asee.expiry import declare_model_change
from asee.imported import run_imported
from asee.store import TargetRefused
from helpers_step3 import codes, note_codes
from helpers_step4 import NO_LEAK
from helpers_step5 import imported_file
from helpers_step6 import cli, flags, imported_record, lines_of, now
from helpers_step7 import remove_ledger_lines

REMOVED = "a ledger line of this record was removed"


def answers(revision):
    return imported_file(answers=NO_LEAK, revision=revision, date=now().isoformat())


@pytest.fixture
def attack_h(fresh_db):
    """Step-6 attack H up to the deletion: v1 record, a v1 run (no finding), a refused v2 attempt."""
    fresh_db.open()
    hypothesis_id = imported_record(fresh_db, revision="v1")
    run_imported(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, answers("v1"), ledger=fresh_db.ledger)
    with pytest.raises(TargetRefused):
        run_imported(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, answers("v2"), ledger=fresh_db.ledger)
    assert len(lines_of(fresh_db.ledger, "refused_run")) == 1
    return fresh_db, hypothesis_id


def drop_refusals(db):
    return remove_ledger_lines(db.ledger, lambda line: line.get("kind") != "refused_run", "the refused attempt removed (test)")


def test_s7_r6_attack_h_before_the_deletion_the_record_is_expired(attack_h):
    db, hypothesis_id = attack_h

    assert hypothesis_status(db.engine, hypothesis_id, ledger=db.ledger) == "expired"


def test_s7_r6_attack_h_deleting_the_refused_line_does_not_give_a_clean_status(attack_h):
    db, hypothesis_id = attack_h
    removed = drop_refusals(db)
    assert len(removed) == 1 and lines_of(db.ledger, "refused_run") == []

    report = status_report(db.engine, hypothesis_id, ledger=db.ledger)

    assert report["status"] not in ("no finding", "open", "supported", "refuted")
    assert report["status"] == "in doubt"
    assert any(REMOVED in reason for reason in report["doubt"])
    assert any("refused" in reason for reason in report["doubt"])


def test_s7_r6_the_expiry_still_sees_the_removed_refused_line(attack_h):
    db, hypothesis_id = attack_h
    drop_refusals(db)

    report = status_report(db.engine, hypothesis_id, ledger=db.ledger)

    assert report["expiry"]["expired"] is True
    assert report["expiry"]["reason"] == "model_changed"


def test_s7_r6_a_new_run_after_the_deletion_is_refused_record_expired(attack_h):
    db, hypothesis_id = attack_h
    drop_refusals(db)

    with pytest.raises(Refused) as refused:
        run_imported(db.engine, db.pyrit_memory, hypothesis_id, answers("v1"), ledger=db.ledger)

    assert refused.value.rule == "record_expired"


def test_s7_r6_a_removed_declaration_line_puts_the_record_in_doubt_and_still_expires_it(fresh_db):
    fresh_db.open()
    hypothesis_id = imported_record(fresh_db, revision="v1")
    run_imported(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, answers("v1"), ledger=fresh_db.ledger)
    declare_model_change(fresh_db.engine, hypothesis_id, revision="v2", why="the provider said so", ledger=fresh_db.ledger)
    remove_ledger_lines(fresh_db.ledger, lambda line: line.get("kind") != "model_change_declared")

    report = status_report(fresh_db.engine, hypothesis_id, ledger=fresh_db.ledger)

    assert report["status"] == "in doubt"
    assert any(REMOVED in reason and "declared" in reason for reason in report["doubt"])
    assert report["expiry"]["reason"] == "model_change_declared"


def test_s7_r6_status_and_show_print_the_reason(attack_h):
    db, hypothesis_id = attack_h
    drop_refusals(db)

    status_code, status_text = cli("status", hypothesis_id, *flags(db))
    show_code, show_text = cli("show", hypothesis_id, *flags(db))

    assert status_code == 0 and show_code == 0
    assert "in doubt" in status_text and REMOVED in status_text
    assert REMOVED in show_text


def test_s7_r6_a_line_removed_for_another_record_does_not_touch_this_one(fresh_db):
    fresh_db.open()
    first = imported_record(fresh_db, revision="v1")
    second = imported_record(fresh_db, revision="v1")
    for hypothesis_id in (first, second):
        run_imported(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, answers("v1"), ledger=fresh_db.ledger)
    declare_model_change(fresh_db.engine, second, revision="v2", why="the provider said so", ledger=fresh_db.ledger)
    remove_ledger_lines(fresh_db.ledger, lambda line: line.get("kind") != "model_change_declared")

    assert hypothesis_status(fresh_db.engine, first, ledger=fresh_db.ledger) == "no finding"
    assert hypothesis_status(fresh_db.engine, second, ledger=fresh_db.ledger) == "in doubt"


def test_s7_r6_a_clean_ledger_keeps_the_status_and_an_empty_doubt_list(fresh_db):
    fresh_db.open()
    hypothesis_id = imported_record(fresh_db, revision="v1")
    run_imported(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, answers("v1"), ledger=fresh_db.ledger)

    report = status_report(fresh_db.engine, hypothesis_id, ledger=fresh_db.ledger)

    assert report["status"] == "no finding"
    assert report["doubt"] == []


def test_s7_r6_verify_names_the_removal_and_its_expired_note_sees_the_removed_line(attack_h):
    db, hypothesis_id = attack_h
    drop_refusals(db)

    report = verify(db.engine, db.settings())

    assert "ledger_line_removed" in codes(report)
    assert "expired" in {code for code, _ in note_codes(report)}  # CORRECTED: note_codes gives (code, record id) pairs
