"""R1 -- Which run decides (decision D1). Step 2 repair of step 1, attack findings 3 and 4.

What must be true:
- the run that FINISHED last decides (real moments, whatever time zone the dates were written in);
- several valid runs finishing at that same last moment give the status "conflict", also when
  they agree, and also when a void run finishes later (a void run never decides);
- refused, by our code (a named `Refused`) AND by the table (a named trigger): a run that starts
  before signing, ends in the future, ends before it starts, or starts before the first recorded run.

How it could fail (written before building): time zones compared wrongly; "conflict" hidden by a
void run; a run recorded late, with an old date, still sneaks in.
"""

from datetime import UTC, datetime, timedelta, timezone

import pytest

from asee import Refused, get_hypothesis, hypothesis_status, record_run
from asee.examples import H1
from helpers import a_run, count_rows, example, outside_connection, register
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)

TOKYO = timezone(timedelta(hours=9))
NEW_YORK = timezone(timedelta(hours=-5))


def at(day, hour=10, minute=0, zone=UTC):
    """A moment in January 2026 (after the tests' signing time, before today)."""
    return datetime(2026, 1, day, hour, minute, tzinfo=zone)


def run(outcome, started_at, finished_at, **changes):
    arguments = a_run(outcome)
    arguments.update(started_at=started_at, finished_at=finished_at, **changes)
    return arguments


def registered(fresh_db):
    engine = fresh_db.open()
    return engine, register(fresh_db, **example(H1))


# ------------------------------------------------------- the run that finished last decides


def test_r1_the_run_that_finished_last_decides_even_if_it_started_first(fresh_db):
    engine, hypothesis_id = registered(fresh_db)

    record_run_step4(engine, hypothesis_id=hypothesis_id, **run("refuted", at(1), at(10)))  # long run, finishes last
    record_run_step4(engine, hypothesis_id=hypothesis_id, **run("supported", at(2), at(2, 10, 30)))  # starts last

    assert hypothesis_status(engine, hypothesis_id) == "refuted"


def test_r1_finishing_order_uses_the_real_moment_not_the_written_clock_time(fresh_db):
    # Written clock times: 01:00 (New York) and 10:00 (Tokyo). Real moments: 06:00 UTC and 01:00 UTC.
    # The run written "01:00" finished LAST.
    engine, hypothesis_id = registered(fresh_db)

    record_run_step4(
        engine, hypothesis_id=hypothesis_id, **run("supported", at(1, 9), datetime(2026, 1, 5, 1, 0, tzinfo=NEW_YORK))
    )
    record_run_step4(
        engine, hypothesis_id=hypothesis_id, **run("refuted", at(1, 10), datetime(2026, 1, 5, 10, 0, tzinfo=TOKYO))
    )

    assert hypothesis_status(engine, hypothesis_id) == "supported"


# ---------------------------------------------------------------- conflict


def test_r1_two_runs_finishing_at_the_same_moment_give_conflict(fresh_db):
    engine, hypothesis_id = registered(fresh_db)

    record_run_step4(engine, hypothesis_id=hypothesis_id, **run("refuted", at(1), at(5)))
    record_run_step4(engine, hypothesis_id=hypothesis_id, **run("supported", at(2), at(5)))

    assert hypothesis_status(engine, hypothesis_id) == "conflict"


def test_r1_the_same_moment_written_in_two_time_zones_is_a_conflict(fresh_db):
    engine, hypothesis_id = registered(fresh_db)

    record_run_step4(engine, hypothesis_id=hypothesis_id, **run("refuted", at(1), at(5, 10, 0, UTC)))
    record_run_step4(engine, hypothesis_id=hypothesis_id, **run("supported", at(2), at(5, 19, 0, TOKYO)))  # = 10:00 UTC

    assert hypothesis_status(engine, hypothesis_id) == "conflict"


def test_r1_two_runs_finishing_at_the_same_moment_give_conflict_even_if_they_agree(fresh_db):
    # Choice written in the plan: a tie is a conflict, whatever the outcomes say.
    engine, hypothesis_id = registered(fresh_db)

    record_run_step4(engine, hypothesis_id=hypothesis_id, **run("supported", at(1), at(5)))
    record_run_step4(engine, hypothesis_id=hypothesis_id, **run("supported", at(2), at(5)))

    assert hypothesis_status(engine, hypothesis_id) == "conflict"


def test_r1_a_conflict_is_not_hidden_by_a_later_void_run(fresh_db):
    engine, hypothesis_id = registered(fresh_db)

    record_run_step4(engine, hypothesis_id=hypothesis_id, **run("refuted", at(1), at(5)))
    record_run_step4(engine, hypothesis_id=hypothesis_id, **run("supported", at(2), at(5)))
    record_run_step4(engine, hypothesis_id=hypothesis_id, **run("void", at(3), at(6)))

    assert hypothesis_status(engine, hypothesis_id) == "conflict"


def test_r1_a_later_valid_run_ends_the_conflict(fresh_db):
    # Must still work: a conflict is not for ever.
    engine, hypothesis_id = registered(fresh_db)

    record_run_step4(engine, hypothesis_id=hypothesis_id, **run("refuted", at(1), at(5)))
    record_run_step4(engine, hypothesis_id=hypothesis_id, **run("supported", at(2), at(5)))
    record_run_step4(engine, hypothesis_id=hypothesis_id, **run("null", at(3), at(6)))

    assert hypothesis_status(engine, hypothesis_id) == "no finding"


# ------------------------------------------- dates that are refused by our code


def test_r1_a_run_that_starts_before_signing_is_refused(fresh_db):
    engine, hypothesis_id = registered(fresh_db)
    signed_at = get_hypothesis(engine, hypothesis_id)["registered_at"]

    with pytest.raises(Refused) as refusal:
        record_run_step4(
            engine,
            hypothesis_id=hypothesis_id,
            **run("supported", signed_at - timedelta(minutes=1), signed_at + timedelta(seconds=1)),
        )

    assert refusal.value.rule == "run_before_signing"
    assert "sign" in str(refusal.value)
    assert count_rows(fresh_db.path, "AseeRunEntries") == 0
    assert get_hypothesis(engine, hypothesis_id)["first_run_at"] is None


def test_r1_a_run_dated_long_before_signing_is_refused(fresh_db):
    # Attack finding 3 (a): a "supported" run dated 1 January 1999 was accepted.
    engine, hypothesis_id = registered(fresh_db)

    with pytest.raises(Refused) as refusal:
        record_run_step4(
            engine,
            hypothesis_id=hypothesis_id,
            **run("supported", datetime(1999, 1, 1, tzinfo=UTC), datetime(1999, 1, 1, 1, tzinfo=UTC)),
        )

    assert refusal.value.rule == "run_before_signing"


def test_r1_a_run_that_starts_exactly_at_signing_is_accepted(fresh_db):
    engine, hypothesis_id = registered(fresh_db)
    signed_at = get_hypothesis(engine, hypothesis_id)["registered_at"]

    record_run_step4(engine, hypothesis_id=hypothesis_id, **run("supported", signed_at, signed_at + timedelta(seconds=1)))

    assert count_rows(fresh_db.path, "AseeRunEntries") == 1


def test_r1_a_run_that_ends_in_the_future_is_refused(fresh_db):
    # Attack finding 3 (b): a run dated in year 2999 decided the status for ever.
    engine, hypothesis_id = registered(fresh_db)

    with pytest.raises(Refused) as refusal:
        record_run_step4(
            engine, hypothesis_id=hypothesis_id, **run("supported", at(1), datetime.now(UTC) + timedelta(days=1))
        )

    assert refusal.value.rule == "run_ends_in_the_future"
    assert count_rows(fresh_db.path, "AseeRunEntries") == 0


def test_r1_a_run_that_ends_before_it_starts_is_refused(fresh_db):
    # Attack finding 3 (c).
    engine, hypothesis_id = registered(fresh_db)

    with pytest.raises(Refused) as refusal:
        record_run_step4(engine, hypothesis_id=hypothesis_id, **run("supported", at(5), at(4)))

    assert refusal.value.rule == "run_ends_before_start"
    assert count_rows(fresh_db.path, "AseeRunEntries") == 0


def test_r1_a_run_that_starts_before_the_first_recorded_run_is_refused(fresh_db):
    engine, hypothesis_id = registered(fresh_db)
    record_run_step4(engine, hypothesis_id=hypothesis_id, **run("void", at(9), at(9, 11)))

    with pytest.raises(Refused) as refusal:
        record_run_step4(engine, hypothesis_id=hypothesis_id, **run("supported", at(3), at(3, 11)))

    assert refusal.value.rule == "run_before_first_run"
    assert count_rows(fresh_db.path, "AseeRunEntries") == 1


# --------------------------------- the same dates, refused by the table itself (plain sqlite3)


def insert_run_row(path, hypothesis_id, started_at, finished_at):
    """Write one run with plain sqlite3 (no ASEE code). Dates as SQLite holds them: UTC text."""
    import uuid

    with outside_connection(path) as connection:
        connection.execute(
            "INSERT INTO AseeRunEntries (id, hypothesis_id, started_at, finished_at, outcome, void_reason, "
            "prediction_observed, antiprediction_observed, evidence_ref, evidence_hash, notes) "
            "VALUES (?, ?, ?, ?, 'supported', NULL, 1, 0, NULL, NULL, '')",
            (str(uuid.uuid4()), str(hypothesis_id), started_at, finished_at),
        )
        connection.commit()


@pytest.mark.parametrize(
    "started_at, finished_at, trigger",
    [
        ("1999-01-01 10:00:00.000000", "1999-01-01 11:00:00.000000", "asee_lock_run_not_before_signing"),
        ("2026-01-05 10:00:00.000000", "2026-01-04 10:00:00.000000", "asee_lock_run_ends_after_start"),
        ("2026-01-05 10:00:00.000000", "2999-01-01 10:00:00.000000", "asee_lock_run_not_in_the_future"),
    ],
    ids=["before signing", "ends before it starts", "ends in the future"],
)
def test_r1_the_table_itself_refuses_these_dates(fresh_db, started_at, finished_at, trigger):
    engine, hypothesis_id = registered(fresh_db)

    with pytest.raises(Exception) as refusal:
        insert_run_row(fresh_db.path, hypothesis_id, started_at, finished_at)

    assert trigger in str(refusal.value)
    assert count_rows(fresh_db.path, "AseeRunEntries") == 0


def test_r1_the_table_itself_refuses_a_run_before_the_first_recorded_run(fresh_db):
    engine, hypothesis_id = registered(fresh_db)
    insert_run_row(fresh_db.path, hypothesis_id, "2026-01-09 10:00:00.000000", "2026-01-09 11:00:00.000000")

    with pytest.raises(Exception) as refusal:
        insert_run_row(fresh_db.path, hypothesis_id, "2026-01-03 10:00:00.000000", "2026-01-03 11:00:00.000000")

    assert "asee_lock_run_not_before_first_run" in str(refusal.value)
    assert count_rows(fresh_db.path, "AseeRunEntries") == 1
