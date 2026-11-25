"""Tests ADDED DURING THE BUILD -- they are NOT part of the pre-registration commit.

Why they exist: while building, one more way to fail guess T3 ("a date
shifts by an hour, time zones") was found. A date written WITHOUT a time
zone (for example 14:00, meaning Rome time) would be stored as if it were
14:00 UTC: silently one hour off. PyRIT's date type does this on purpose
("naive values are taken as UTC"). So our functions refuse a date that does
not say its time zone.

These tests were still written before their code, and were seen to fail
first: see prereg/added_tests_failing_output.txt. The matching "must accept"
tests are in test_t3 (dates WITH a time zone) and test_t4 (runs).
"""

from datetime import datetime

import pytest

from asee import Refused, record_run
from asee.examples import H1
from helpers import a_run, count_rows, example, register
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)

NO_TIME_ZONE = datetime(2027, 1, 31, 14, 0)  # 14:00 -- but where? It does not say.


def test_added_registration_with_an_expiry_date_without_time_zone_is_refused(fresh_db):
    engine = fresh_db.open()

    with pytest.raises(Refused) as refusal:
        register(fresh_db, **example(H1, expires_at=NO_TIME_ZONE))

    assert refusal.value.rule == "date_without_time_zone"
    assert "expires_at" in str(refusal.value)
    assert count_rows(fresh_db.path, "AseeHypothesisEntries") == 0


@pytest.mark.parametrize("field", ["started_at", "finished_at"])
def test_added_run_with_a_date_without_time_zone_is_refused(fresh_db, field):
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))

    with pytest.raises(Refused) as refusal:
        record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("null", **{field: NO_TIME_ZONE}))

    assert refusal.value.rule == "date_without_time_zone"
    assert field in str(refusal.value)
    assert count_rows(fresh_db.path, "AseeRunEntries") == 0
