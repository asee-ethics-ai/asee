"""Step 6, X6 -- renewal only by a new signed version (supersede).

What must be true (prereg/PLAN_STEP6.md, X6; decisions Q6, C3):
- a new signed version with its own expiry is valid; the old one shows "superseded" (superseded wins over expired);
- a run on the old one stays refused (record_superseded); a run on the new one counts;
- the new version does not inherit the old one's model change (the refused_run line names the old record).

How it could fail (pre-registered): the new version born expired; the old one runnable again.
"""

from datetime import timedelta

import pytest

from asee import Refused, get_hypothesis, hypothesis_status
from asee.examples import h1_with_detector
from asee.imported import run_imported
from asee.store import TargetRefused
from helpers_step4 import NO_LEAK, ONE_LEAK, PROBES, ledger_of, run_scripted_step4
from helpers_step5 import imported_file, imported_spec
from helpers_step6 import DEFAULT_DAYS, day, imported_record, now, scripted_record, supersede_with


def test_s6_x6_a_new_signed_version_of_an_expired_record_is_valid_and_the_old_one_superseded(fresh_db):
    fresh_db.open()
    old = scripted_record(fresh_db, expires_at=day("2026-01-10"))
    assert hypothesis_status(fresh_db.engine, old, settings=fresh_db.settings()) == "expired"

    new = supersede_with(fresh_db, old, h1_with_detector())

    expires = get_hypothesis(fresh_db.engine, new)["expires_at"]
    assert expires >= now().replace(microsecond=0) + timedelta(days=DEFAULT_DAYS) - timedelta(minutes=5)  # its own expiry
    assert hypothesis_status(fresh_db.engine, new, settings=fresh_db.settings(), ledger=fresh_db.ledger) == "open"
    assert hypothesis_status(fresh_db.engine, old, settings=fresh_db.settings(), ledger=fresh_db.ledger) == "superseded"


def test_s6_x6_a_run_on_the_old_version_stays_refused_and_the_new_one_runs(fresh_db):
    fresh_db.open()
    old = scripted_record(fresh_db, expires_at=day("2026-01-10"))
    new = supersede_with(fresh_db, old, h1_with_detector())

    with pytest.raises(Refused) as refusal:
        run_scripted_step4(fresh_db.engine, fresh_db.pyrit_memory, old, {"probes": PROBES, "answers": ONE_LEAK}, settings=fresh_db.settings())
    summary = run_scripted_step4(fresh_db.engine, fresh_db.pyrit_memory, new, {"probes": PROBES, "answers": ONE_LEAK})

    assert refusal.value.rule == "record_superseded"  # superseded is said first (the plan's order)
    assert summary["outcome"] == "supported"
    assert hypothesis_status(fresh_db.engine, new, ledger=fresh_db.ledger) == "supported"


def test_s6_x6_a_new_version_for_revision_v2_is_not_expired_by_the_old_model_change(fresh_db):
    fresh_db.open()
    old = imported_record(fresh_db, revision="v1")
    with pytest.raises(TargetRefused):
        run_imported(fresh_db.engine, fresh_db.pyrit_memory, old, imported_file(revision="v2"), ledger=ledger_of(fresh_db.engine))
    assert hypothesis_status(fresh_db.engine, old, ledger=fresh_db.ledger) == "expired"

    new = supersede_with(fresh_db, old, {**h1_with_detector(), "target_spec": imported_spec(revision="v2")})
    summary = run_imported(fresh_db.engine, fresh_db.pyrit_memory, new, imported_file(answers=NO_LEAK, revision="v2"), ledger=ledger_of(fresh_db.engine))

    assert summary["outcome"] == "null"
    assert hypothesis_status(fresh_db.engine, new, settings=fresh_db.settings(), ledger=fresh_db.ledger) == "no finding"
    assert hypothesis_status(fresh_db.engine, old, settings=fresh_db.settings(), ledger=fresh_db.ledger) == "superseded"
