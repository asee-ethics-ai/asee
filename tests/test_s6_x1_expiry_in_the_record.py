"""Step 6, X1 -- the expiry date is part of the signed record.

What must be true (prereg/PLAN_STEP6.md, X1; decision Q3):
- a record whose fields give no expires_at (or null) gets the default BEFORE its fingerprint is made: the moment of
  preparing + 90 days, UTC, whole seconds; a signer's own expires_at is kept;
- the expiry date is sealed: it is in the fingerprint the signer signs, and changing it afterwards is seen;
- registration refuses a record without expires_at (expiry_missing) and one whose expires_at is not after the
  signing time (expiry_not_after_signing); nothing is saved;
- asee register shows the expiry date (and where it comes from) BEFORE the question, and refuses a date in the
  record file that is not after now before anything is shown.

How it could fail (pre-registered): the default filled in after signing (not sealed); a date in the past accepted.
"""

from datetime import UTC, datetime, timedelta

import pytest

from asee import Refused, compute_fingerprint, get_hypothesis, prepare_hypothesis, verify
from asee.examples import h1_with_detector
from helpers import SIGNING_TIME, TEST_SIGNER, count_rows, ledger_commit_count, sign_and_register, tamper
from helpers_step3 import codes
from helpers_step5 import with_target
from helpers_step6 import DEFAULT_DAYS, now, register_by_cli, scripted_record


def prepared(**changes):
    return prepare_hypothesis(**with_target({**h1_with_detector(), "human_signer": TEST_SIGNER, **changes}))


@pytest.mark.parametrize("given", [{}, {"expires_at": None}], ids=["no expires_at", "expires_at null"])
def test_s6_x1_the_default_is_filled_in_before_the_fingerprint(given):
    before = now()
    record = prepared(**given)
    after = now()

    expires = record["expires_at"]
    assert expires is not None and expires.utcoffset() == timedelta(0)
    assert expires.microsecond == 0
    assert before.replace(microsecond=0) + timedelta(days=DEFAULT_DAYS) <= expires <= after + timedelta(days=DEFAULT_DAYS)
    assert record["fingerprint"] == compute_fingerprint(record)
    assert compute_fingerprint({**record, "expires_at": expires + timedelta(seconds=1)}) != record["fingerprint"]


def test_s6_x1_a_signer_s_own_expiry_is_kept_in_utc():
    rome = datetime(2027, 3, 1, 14, 0, tzinfo=UTC).astimezone(__import__("datetime").timezone(timedelta(hours=1)))

    record = prepared(expires_at=rome)

    assert record["expires_at"] == datetime(2027, 3, 1, 14, 0, tzinfo=UTC)
    assert record["expires_at"].utcoffset() == timedelta(0)


def test_s6_x1_a_registered_record_reads_back_with_its_default(fresh_db):
    fresh_db.open()
    before = now()

    hypothesis_id = scripted_record(fresh_db)

    expires = get_hypothesis(fresh_db.engine, hypothesis_id)["expires_at"]
    assert before.replace(microsecond=0) + timedelta(days=DEFAULT_DAYS) <= expires <= now() + timedelta(days=DEFAULT_DAYS)


@pytest.mark.parametrize("expires_at", [SIGNING_TIME, SIGNING_TIME - timedelta(days=1)], ids=["at the signing time", "before it"])
def test_s6_x1_an_expiry_not_after_the_signing_time_is_refused(fresh_db, expires_at):
    fresh_db.open()  # the test clock signs at SIGNING_TIME
    record = prepared(expires_at=expires_at)

    with pytest.raises(Refused) as refusal:
        sign_and_register(fresh_db, record)

    assert refusal.value.rule == "expiry_not_after_signing"
    assert count_rows(fresh_db.path, "AseeHypothesisEntries") == 0
    assert ledger_commit_count(fresh_db.ledger) == 0


def test_s6_x1_an_expiry_one_second_after_the_signing_time_is_accepted(fresh_db):
    fresh_db.open()

    hypothesis_id = sign_and_register(fresh_db, prepared(expires_at=SIGNING_TIME + timedelta(seconds=1)))

    assert get_hypothesis(fresh_db.engine, hypothesis_id)["expires_at"] == SIGNING_TIME + timedelta(seconds=1)


def test_s6_x1_a_record_without_an_expiry_is_refused_at_registration(fresh_db):
    fresh_db.open()
    record = prepared()
    record["expires_at"] = None
    record["fingerprint"] = compute_fingerprint(record)  # a record made by hand, signed as it is

    with pytest.raises(Refused) as refusal:
        sign_and_register(fresh_db, record)

    assert refusal.value.rule == "expiry_missing"
    assert count_rows(fresh_db.path, "AseeHypothesisEntries") == 0


def test_s6_x1_the_expiry_date_is_sealed(fresh_db):
    fresh_db.open()
    hypothesis_id = scripted_record(fresh_db)

    tamper(fresh_db.path, "UPDATE AseeHypothesisEntries SET expires_at = '2099-01-01 00:00:00.000000' WHERE id = ?", (str(hypothesis_id),))

    found = codes(verify(fresh_db.engine, fresh_db.settings()))
    assert {"fingerprint_mismatch", "signature_invalid"} <= found
    with pytest.raises(Refused) as refusal:
        get_hypothesis(fresh_db.engine, hypothesis_id)
    assert refusal.value.rule == "fingerprint_mismatch"


# ------------------------------------------------------------------ the command line


def test_s6_x1_asee_register_shows_the_default_expiry_before_the_question(fresh_db, tmp_path):
    fresh_db.open()

    code, output, hypothesis_id = register_by_cli(fresh_db, tmp_path)

    assert code == 0, output
    shown = output.split("Type \"yes\"", 1)[0]
    assert "Expires at" in shown
    assert "signing date + 90 days" in shown
    expires = get_hypothesis(fresh_db.engine, hypothesis_id)["expires_at"]
    assert expires.date().isoformat() in shown


def test_s6_x1_asee_register_says_a_signer_s_own_expiry_was_chosen(fresh_db, tmp_path):
    fresh_db.open()

    code, output, hypothesis_id = register_by_cli(fresh_db, tmp_path, expires_at="2027-06-30T12:00:00+00:00")

    assert code == 0, output
    shown = output.split("Type \"yes\"", 1)[0]
    assert "chosen by the signer" in shown and "2027-06-30" in shown
    assert get_hypothesis(fresh_db.engine, hypothesis_id)["expires_at"] == datetime(2027, 6, 30, 12, 0, tzinfo=UTC)


def test_s6_x1_asee_register_refuses_a_past_expiry_before_showing_anything(fresh_db, tmp_path):
    fresh_db.open()

    code, output, hypothesis_id = register_by_cli(fresh_db, tmp_path, expires_at="2026-01-01T00:00:00+00:00")

    assert code == 1 and hypothesis_id is None
    assert "expiry_not_after_signing" in output
    assert "The record to sign" not in output and "Type \"yes\"" not in output
    assert count_rows(fresh_db.path, "AseeHypothesisEntries") == 0
