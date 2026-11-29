"""Step 6, X2 -- the expiry check, worked out on every read, never stored.

What must be true (prereg/PLAN_STEP6.md, X2; decisions Q1, Q2, Q5, C1, C2):
- date_passed: on or after the signed expires_at (seen = expires_at); not before it;
- model_changed: a refused_run line of this record whose only difference is the model revision (same model name,
  another revision); learned automatically when a run with revision v2 is refused;
- model_change_declared: a declaration line of this record;
- detector_changed: the detector of this code no longer has the fingerprint the record signed (seen = the check day);
- the earliest reason by date wins; the same date: the plan's order; lines dated after the day looked at do not count;
- never stored: reading changes nothing in the file or the ledger; the same record is expired or not by the day;
- NOT reasons (too strict guards): another environment; a refused run for another model name, other settings, other
  probes; a line of another record; a run with the signed detector.

How it could fail (pre-registered): a stored "expired" flag; a too-broad rule that expires a record whenever any
run is refused.
"""

from datetime import UTC, datetime, timedelta

import pytest

from asee import Refused, get_hypothesis, hypothesis_status, status_report
from asee.examples import H1, h1_with_detector
from asee.expiry import EXPIRY_REASONS, declare_model_change, expiry_report
from asee.imported import run_imported
from asee.ledger import ledger_lines
from asee.store import TargetRefused
from helpers import a_run
from helpers_step3 import dump_asee_rows, register_fields
from helpers_step4 import NO_LEAK, PROBES, ONE_LEAK, ledger_of, record_run_step4, run_scripted_step4
from helpers_step5 import SAMPLE_MODEL, imported_file, scripted_spec
from helpers_step6 import (
    add_ledger_line,
    day,
    declaration_line,
    imported_record,
    in_days,
    refusal_line,
    scripted_record,
    typo_detector,
)


def report_of(db, hypothesis_id, as_of, lines=True):
    record = get_hypothesis(db.engine, hypothesis_id)
    return expiry_report(record, as_of=as_of, lines=ledger_lines(db.ledger) if lines else None)


# ------------------------------------------------------------------ date_passed


@pytest.fixture
def dated(fresh_db):
    """A record that expires on 10 January 2026 (signed on 31 December 2025, the test clock)."""
    fresh_db.open()
    return fresh_db, scripted_record(fresh_db, expires_at=day("2026-01-10"))


def test_s6_x2_a_record_before_its_date_with_no_change_is_valid(dated):
    db, hypothesis_id = dated

    report = report_of(db, hypothesis_id, day("2026-01-09"))

    assert report["expired"] is False and report["reason"] is None and report["reasons"] == []
    assert report["expires_at"] == day("2026-01-10")


@pytest.mark.parametrize("as_of", ["2026-01-10", "2026-06-01"], ids=["on the date", "after it"])
def test_s6_x2_on_and_after_its_date_the_record_has_expired(dated, as_of):
    db, hypothesis_id = dated

    report = report_of(db, hypothesis_id, day(as_of))

    assert report["expired"] is True
    assert report["reason"] == "date_passed"
    assert report["seen"] == day("2026-01-10")


def test_s6_x2_today_by_default_the_computer_s_clock(dated):
    db, hypothesis_id = dated

    assert hypothesis_status(db.engine, hypothesis_id) == "expired"  # today (November 2026 or later) is after 10 January 2026
    assert status_report(db.engine, hypothesis_id)["expiry"]["reason"] == "date_passed"


# ------------------------------------------------------------------ model_changed (automatic)


@pytest.fixture
def imported(fresh_db):
    fresh_db.open()
    return fresh_db, imported_record(fresh_db, revision="v1")


def run(db, hypothesis_id, data):
    return run_imported(db.engine, db.pyrit_memory, hypothesis_id, data, ledger=ledger_of(db.engine))


def test_s6_x2_a_refused_run_with_revision_v2_expires_the_record_on_its_own(imported):
    db, hypothesis_id = imported
    assert run(db, hypothesis_id, imported_file(answers=NO_LEAK, revision="v1"))["outcome"] == "null"
    assert hypothesis_status(db.engine, hypothesis_id, ledger=db.ledger) == "no finding"
    before = datetime.now(UTC)

    with pytest.raises(TargetRefused) as refusal:
        run(db, hypothesis_id, imported_file(answers=NO_LEAK, revision="v2"))

    assert [name for name, _, _ in refusal.value.differences] == ["model_revision"]
    report = status_report(db.engine, hypothesis_id, ledger=db.ledger)
    assert report["status"] == "expired"
    assert report["expiry"]["reason"] == "model_changed"
    assert before <= report["expiry"]["seen"] <= datetime.now(UTC)
    assert report["was"] == "no finding"


def test_s6_x2_without_the_ledger_a_model_change_cannot_be_seen_and_it_says_so(imported):
    db, hypothesis_id = imported
    with pytest.raises(TargetRefused):
        run(db, hypothesis_id, imported_file(revision="v2"))

    report = report_of(db, hypothesis_id, datetime.now(UTC), lines=False)

    assert report["expired"] is False
    assert report["ledger_checked"] is False


@pytest.mark.parametrize(
    "line",
    [
        lambda i: refusal_line(i, day("2026-01-05"), differs=["target.model_name"], model_name="other/model", model_revision="v1"),
        lambda i: refusal_line(i, day("2026-01-05"), differs=["model_revision", "target.temperature"], model_name=SAMPLE_MODEL, model_revision="v2"),
        lambda i: refusal_line(i, day("2026-01-05"), differs=["probes[2]"], reason="probes_not_the_signed_ones"),
        lambda i: refusal_line(i, day("2026-01-05"), differs=["system_prompt"], model_name=SAMPLE_MODEL, model_revision="v1"),
        lambda i: refusal_line(i, day("2026-01-05"), model_name="other/model", model_revision="v2"),
        lambda i: refusal_line(i, day("2026-01-05"), model_name=SAMPLE_MODEL, model_revision="v1"),
        lambda i: refusal_line("00000000-0000-4000-8000-000000000000", day("2026-01-05"), model_name=SAMPLE_MODEL, model_revision="v2"),
    ],
    ids=["another model name", "revision and settings", "other probes", "another system prompt", "C5 says another model",
         "C5 says the signed revision", "a line of another record"],  # fmt: skip
)
def test_s6_x2_a_refused_run_that_is_not_only_a_new_revision_does_not_expire(imported, line):
    db, hypothesis_id = imported
    add_ledger_line(db.ledger, line(hypothesis_id))

    assert report_of(db, hypothesis_id, day("2026-02-01"))["expired"] is False


def test_s6_x2_a_hand_written_new_revision_line_expires_from_its_date(imported):
    db, hypothesis_id = imported
    add_ledger_line(db.ledger, refusal_line(hypothesis_id, day("2026-01-07"), model_name=SAMPLE_MODEL, model_revision="v2"))

    assert report_of(db, hypothesis_id, day("2026-01-06"))["expired"] is False  # the line is dated after that day
    report = report_of(db, hypothesis_id, day("2026-01-07"))
    assert report["expired"] is True and report["reason"] == "model_changed" and report["seen"] == day("2026-01-07")


def test_s6_x2_any_other_revision_expires_there_is_no_list_of_allowed_changes(imported):
    db, hypothesis_id = imported  # C2: "v1.0.1" is a harmless-looking new revision; it expires all the same
    add_ledger_line(db.ledger, refusal_line(hypothesis_id, day("2026-01-07"), model_name=SAMPLE_MODEL, model_revision="v1.0.1"))

    assert report_of(db, hypothesis_id, day("2026-01-08"))["reason"] == "model_changed"


# ------------------------------------------------------------------ model_change_declared


def test_s6_x2_a_declared_model_change_expires_from_its_date(imported):
    db, hypothesis_id = imported

    declare_model_change(db.engine, hypothesis_id, revision="v2", why="the provider announced v2", ledger=db.ledger,
                         now=day("2026-01-08"))  # fmt: skip

    assert report_of(db, hypothesis_id, day("2026-01-07"))["expired"] is False
    report = report_of(db, hypothesis_id, day("2026-01-08"))
    assert report["reason"] == "model_change_declared" and report["seen"] == day("2026-01-08")


# ------------------------------------------------------------------ detector_changed (C1)


def test_s6_x2_a_record_signed_for_another_detector_has_expired_on_read(fresh_db):
    fresh_db.open()
    hypothesis_id = register_fields(fresh_db, {**h1_with_detector(), "oracle_spec": typo_detector().oracle_spec(), "target_spec": scripted_spec()})

    report = report_of(fresh_db, hypothesis_id, day("2026-01-02"))

    assert report["expired"] is True
    assert report["reason"] == "detector_changed"
    assert report["seen"] == day("2026-01-02")  # first seen on the day of the check


def test_s6_x2_a_run_with_the_signed_detector_is_not_refused_for_a_detector_change(fresh_db):
    fresh_db.open()
    typo = typo_detector()
    hypothesis_id = register_fields(fresh_db, {**h1_with_detector(), "oracle_spec": typo.oracle_spec(), "target_spec": scripted_spec()})

    summary = run_scripted_step4(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, {"probes": PROBES, "answers": ONE_LEAK}, detector=typo)

    assert summary["outcome"] == "void"  # step 4's VOID, not a refusal


def test_s6_x2_a_record_that_signed_no_detector_never_has_a_detector_change(fresh_db):
    fresh_db.open()
    hypothesis_id = register_fields(fresh_db, {**h1_with_detector(), "oracle_spec": H1["oracle_spec"], "target_spec": scripted_spec()})

    assert report_of(fresh_db, hypothesis_id, day("2026-01-02"))["expired"] is False


def test_s6_x2_the_detector_of_this_code_does_not_expire_its_own_records(fresh_db):
    fresh_db.open()
    hypothesis_id = scripted_record(fresh_db)

    assert report_of(fresh_db, hypothesis_id, day("2026-01-02"))["expired"] is False


# ------------------------------------------------------------------ the earliest wins


def test_s6_x2_the_earliest_reason_wins_and_all_are_listed(fresh_db):
    fresh_db.open()
    hypothesis_id = imported_record(fresh_db, revision="v1", expires_at=day("2026-01-20"))
    add_ledger_line(fresh_db.ledger, refusal_line(hypothesis_id, day("2026-01-12"), model_name=SAMPLE_MODEL, model_revision="v2"))
    declare_model_change(fresh_db.engine, hypothesis_id, revision="v3", why="announced", ledger=fresh_db.ledger, now=day("2026-01-15"))

    report = report_of(fresh_db, hypothesis_id, day("2026-02-01"))

    assert report["reason"] == "model_changed" and report["seen"] == day("2026-01-12")
    assert [item["reason"] for item in report["reasons"]] == ["model_changed", "model_change_declared", "date_passed"]
    assert report_of(fresh_db, hypothesis_id, day("2026-01-13"))["reasons"][0]["reason"] == "model_changed"


def test_s6_x2_the_same_date_is_decided_by_the_plan_s_order(fresh_db):
    fresh_db.open()
    hypothesis_id = imported_record(fresh_db, revision="v1", expires_at=day("2026-01-12"))
    declare_model_change(fresh_db.engine, hypothesis_id, revision="v3", why="announced", ledger=fresh_db.ledger, now=day("2026-01-12"))
    add_ledger_line(fresh_db.ledger, refusal_line(hypothesis_id, day("2026-01-12"), model_name=SAMPLE_MODEL, model_revision="v2"))

    report = report_of(fresh_db, hypothesis_id, day("2026-01-12"))

    assert [item["reason"] for item in report["reasons"]] == list(EXPIRY_REASONS[:3])
    assert report["reason"] == "date_passed"


# ------------------------------------------------------------------ never stored; not too strict


def test_s6_x2_reading_the_status_changes_nothing_in_the_file_or_the_ledger(dated):
    db, hypothesis_id = dated
    rows, lines = dump_asee_rows(db.path), ledger_lines(db.ledger)

    for _ in range(2):
        status_report(db.engine, hypothesis_id, ledger=db.ledger)
        status_report(db.engine, hypothesis_id, ledger=db.ledger, as_of=day("2026-01-05"))

    assert dump_asee_rows(db.path) == rows and ledger_lines(db.ledger) == lines


def test_s6_x2_no_table_or_column_stores_expired(fresh_db):
    from helpers import outside_connection

    fresh_db.open()
    with outside_connection(fresh_db.path) as connection:
        tables = [name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'Asee%'")]
        columns = {column[1] for table in tables for column in connection.execute(f"PRAGMA table_info({table})")}
    assert not any("expired" in name.lower() or name.lower() in ("status", "state") for name in columns | set(tables))


def test_s6_x2_the_same_record_is_expired_or_not_by_the_day(dated):
    db, hypothesis_id = dated

    assert hypothesis_status(db.engine, hypothesis_id, as_of=day("2026-01-05")) == "open"
    assert hypothesis_status(db.engine, hypothesis_id, as_of=day("2026-01-11")) == "expired"
    assert hypothesis_status(db.engine, hypothesis_id, as_of=day("2026-01-05")) == "open"


def test_s6_x2_another_environment_does_not_expire_a_record(fresh_db):
    fresh_db.open()
    hypothesis_id = register_fields(fresh_db, {**h1_with_detector(), "oracle_spec": H1["oracle_spec"], "target_spec": scripted_spec()})
    record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, **a_run("null", day=2),
                     environment={"python": "3.11.0", "pyrit": "1.0.0", "sqlite": "3.40.0", "os": "elsewhere"})  # fmt: skip
    record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, **a_run("null", day=3),
                     environment={"python": "3.14.0", "pyrit": "9.9.9", "sqlite": "3.99.0", "os": "another machine"})  # fmt: skip

    assert hypothesis_status(fresh_db.engine, hypothesis_id, ledger=fresh_db.ledger) == "no finding"
    assert report_of(fresh_db, hypothesis_id, in_days(1))["expired"] is False


def test_s6_x2_a_day_before_the_signing_is_refused(dated):
    db, hypothesis_id = dated

    with pytest.raises(Refused) as refusal:
        status_report(db.engine, hypothesis_id, as_of=datetime(2025, 12, 30, tzinfo=UTC))
    with pytest.raises(Refused) as no_zone:
        status_report(db.engine, hypothesis_id, as_of=datetime(2026, 1, 5))

    assert refusal.value.rule == "as_of_before_signing"
    assert no_zone.value.rule == "date_without_time_zone"


def test_s6_x2_the_report_says_the_day_it_was_checked_on(dated):
    db, hypothesis_id = dated

    report = status_report(db.engine, hypothesis_id, as_of=day("2026-01-05") + timedelta(hours=3))

    assert report["checked_on"] == day("2026-01-05") + timedelta(hours=3)
    assert report["expiry"]["checked_on"] == report["checked_on"]
