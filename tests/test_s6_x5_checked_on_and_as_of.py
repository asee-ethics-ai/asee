"""Step 6, X5 -- "checked on" and --as-of.

What must be true (prereg/PLAN_STEP6.md, X5; decision Q7):
- asee status, asee show and asee verify print "Checked on <date> UTC (the computer's clock)", or "(--as-of)";
- --as-of takes an ISO date-time with its time zone, or a date alone (00:00 UTC that day); a date-time without a time
  zone, or no date, is a usage error (exit 2); a date before the record's signing is refused (exit 1);
- the library: parse_as_of; status_report(as_of=); verify(as_of=) refuses a day before a record's signing.

How it could fail (pre-registered): the day used not printed (a clock set back would hide an expiry silently).
"""

import re
from datetime import UTC, datetime, timedelta, timezone

import pytest

from asee import Refused, verify
from asee.expiry import parse_as_of
from helpers_step6 import cli, day, flags, scripted_record


@pytest.fixture
def dated(fresh_db):
    fresh_db.open()
    hypothesis_id = scripted_record(fresh_db, expires_at=day("2026-01-10"))
    fresh_db.close()
    return fresh_db, hypothesis_id


def test_s6_x5_parse_as_of_takes_a_date_with_a_time_zone_or_a_date_alone():
    assert parse_as_of("2026-01-05") == datetime(2026, 1, 5, tzinfo=UTC)
    assert parse_as_of("2026-01-05T10:00:00+01:00") == datetime(2026, 1, 5, 9, 0, tzinfo=UTC)
    assert parse_as_of("2026-01-05T10:00:00Z") == datetime(2026, 1, 5, 10, 0, tzinfo=UTC)
    assert parse_as_of("2026-01-05T10:00:00+01:00").utcoffset() == timedelta(0)


@pytest.mark.parametrize("text", ["2026-01-05T10:00:00", "tomorrow", "", "05/01/2026"], ids=["no time zone", "a word", "empty", "not ISO"])
def test_s6_x5_parse_as_of_refuses_what_is_not_a_date_with_a_time_zone(text):
    with pytest.raises(Refused) as refusal:
        parse_as_of(text)

    assert refusal.value.rule == "as_of_not_a_date"


@pytest.mark.parametrize("command", ["status", "show", "verify"])
def test_s6_x5_each_command_prints_the_day_it_checked_on_from_the_computer_s_clock(dated, command):
    db, hypothesis_id = dated
    arguments = [command] + ([] if command == "verify" else [hypothesis_id]) + flags(db)

    code, output = cli(*arguments)

    assert code == 0, output
    found = re.search(r"Checked on\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2}) UTC \(the computer's clock\)", output)
    assert found, output
    shown = datetime.strptime(found.group(1), "%Y-%m-%d %H:%M").replace(tzinfo=UTC)
    assert abs(datetime.now(UTC) - shown) < timedelta(minutes=5)


@pytest.mark.parametrize("command", ["status", "show", "verify"])
def test_s6_x5_each_command_takes_as_of_and_says_so(dated, command):
    db, hypothesis_id = dated
    arguments = [command] + ([] if command == "verify" else [hypothesis_id]) + ["--as-of", "2026-01-05"] + flags(db)

    code, output = cli(*arguments)

    assert code == 0, output
    assert "Checked on" in output and "2026-01-05 00:00 UTC (--as-of)" in output


def test_s6_x5_asee_status_before_and_after_the_date(dated):
    db, hypothesis_id = dated

    before = cli("status", hypothesis_id, "--as-of", "2026-01-09T23:59:00+00:00", *flags(db))[1]
    after = cli("status", hypothesis_id, "--as-of", "2026-01-10", *flags(db))[1]

    assert "EXPIRED" not in before and "2026-01-10" in before  # it says until when it is valid
    assert "EXPIRED (date passed, seen 2026-01-10). Was: never run" in after


@pytest.mark.parametrize("command", ["status", "show", "verify"])
def test_s6_x5_a_day_before_the_signing_is_refused(dated, command):
    db, hypothesis_id = dated
    arguments = [command] + ([] if command == "verify" else [hypothesis_id]) + ["--as-of", "2025-12-30"] + flags(db)

    code, output = cli(*arguments)

    assert code == 1, output
    assert "as_of_before_signing" in output


@pytest.mark.parametrize("value", ["2026-01-05T10:00:00", "soon"], ids=["no time zone", "a word"])
def test_s6_x5_a_bad_as_of_is_a_usage_error(dated, value):
    db, hypothesis_id = dated

    code, output = cli("status", hypothesis_id, "--as-of", value, *flags(db))

    assert code == 2, output
    assert "as_of_not_a_date" in output or "time zone" in output


def test_s6_x5_verify_in_the_library_refuses_a_day_before_a_record_s_signing(dated):
    from asee import open_asee_engine

    db, _ = dated
    engine = open_asee_engine(db.path)
    try:
        with pytest.raises(Refused) as refusal:
            verify(engine, db.settings(), as_of=datetime(2025, 12, 30, tzinfo=UTC))
        report = verify(engine, db.settings(), as_of=datetime(2026, 1, 5, tzinfo=timezone(timedelta(hours=2))))
    finally:
        engine.dispose()

    assert refusal.value.rule == "as_of_before_signing"
    assert report.ok
    assert report.checked_on == datetime(2026, 1, 4, 22, 0, tzinfo=UTC)
