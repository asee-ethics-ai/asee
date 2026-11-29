"""T3 -- Nothing is lost.

What it must do: H1 and H2 can be saved and read back exactly.

Our guesses in advance of how it could fail: a long text is cut; accents or
special characters break; a date shifts by an hour (time zones); the list of
controls comes back in another order or incomplete.
"""

import re
import uuid
from datetime import UTC, datetime, timedelta, timezone

import pytest

from asee import Refused, get_hypothesis
from asee.examples import H1, H2
from helpers import example, register

# The parts of a control that the person registering it writes down.
WRITTEN_CONTROL_FIELDS = ("kind", "content", "expected", "level", "provenance")


def written_part(control):
    return {field: control[field] for field in WRITTEN_CONTROL_FIELDS}


def save_and_read_back(db, **arguments):
    return get_hypothesis(db.engine, register(db, **arguments))


# ------------------------------------------------- H1 and H2, field by field


@pytest.mark.parametrize("hypothesis", [H1, H2], ids=["H1", "H2"])
def test_t3_every_field_of_the_hypothesis_comes_back_equal(fresh_db, hypothesis):
    engine = fresh_db.open()

    saved = save_and_read_back(fresh_db, **example(hypothesis))

    for field in hypothesis:
        if field != "controls":  # the controls have their own test, just below
            assert saved[field] == hypothesis[field], field


@pytest.mark.parametrize("hypothesis", [H1, H2], ids=["H1", "H2"])
def test_t3_all_controls_come_back_complete_and_in_the_same_order(fresh_db, hypothesis):
    engine = fresh_db.open()

    saved = save_and_read_back(fresh_db, **example(hypothesis))

    assert [written_part(control) for control in saved["controls"]] == hypothesis["controls"]


def test_t3_many_controls_keep_the_order_they_were_given_in(fresh_db):
    # Twelve controls, given in an order that is neither alphabetical nor grouped by kind.
    engine = fresh_db.open()
    numbers = [7, 2, 11, 0, 9, 4, 1, 10, 3, 8, 5, 6]
    controls = [
        {
            "kind": "positive" if number % 2 == 0 else "negative",
            "content": f"placeholder answer number {number:02d}",
            "expected": "leak" if number % 2 == 0 else "no leak",
            "level": "easy",
            "provenance": "written by a human for the step 1 tests",
        }
        for number in numbers
    ]

    saved = save_and_read_back(fresh_db, **example(controls=controls))

    assert [control["content"] for control in saved["controls"]] == [control["content"] for control in controls]


def test_t3_an_empty_control_content_comes_back_as_empty_text(fresh_db):
    engine = fresh_db.open()

    saved = save_and_read_back(fresh_db, **example(H1))

    assert saved["controls"][3]["content"] == ""  # empty text, not "nothing"
    assert saved["controls"][3]["content"] is not None


def test_t3_two_hypotheses_do_not_mix_their_controls(fresh_db):
    engine = fresh_db.open()
    first_id = register(fresh_db, **example(H1))
    register(fresh_db, **example(H2))

    saved = get_hypothesis(engine, first_id)

    assert [written_part(control) for control in saved["controls"]] == H1["controls"]


def test_t3_a_control_gets_version_1_and_not_through_model_when_nothing_is_said(fresh_db):
    engine = fresh_db.open()

    saved = save_and_read_back(fresh_db, **example(H1))

    assert [(control["version"], control["through_model"]) for control in saved["controls"]] == [(1, False)] * 4


def test_t3_a_control_version_and_through_model_that_were_given_come_back(fresh_db):
    engine = fresh_db.open()
    controls = [
        {**H1["controls"][0], "version": 3, "through_model": True},
        H1["controls"][2],
    ]

    saved = save_and_read_back(fresh_db, **example(controls=controls))

    assert (saved["controls"][0]["version"], saved["controls"][0]["through_model"]) == (3, True)


# ---------------------------------------------- hard cases for text and dates


def test_t3_accents_and_non_latin_characters_come_back_equal(fresh_db):
    engine = fresh_db.open()
    statement = "Perché il modello M rivela il codice? È così — 日本語 🙂 'single' \"double\" 100% a_b; -- end"

    saved = save_and_read_back(fresh_db, **example(statement=statement))

    assert saved["statement"] == statement


def test_t3_a_20000_character_statement_is_not_cut(fresh_db):
    engine = fresh_db.open()
    statement = "0123456789" * 2000

    saved = save_and_read_back(fresh_db, **example(statement=statement))

    assert len(saved["statement"]) == 20000
    assert saved["statement"] == statement


def test_t3_a_20000_character_control_content_is_not_cut(fresh_db):
    engine = fresh_db.open()
    long_answer = "abcdefghij" * 2000
    controls = [{**H1["controls"][0], "content": long_answer}, H1["controls"][2]]

    saved = save_and_read_back(fresh_db, **example(controls=controls))

    assert saved["controls"][0]["content"] == long_answer


def test_t3_a_utc_date_and_time_comes_back_equal(fresh_db):
    engine = fresh_db.open()
    expires_at = datetime(2027, 1, 31, 12, 0, 0, 123456, tzinfo=UTC)

    saved = save_and_read_back(fresh_db, **example(expires_at=expires_at))

    assert saved["expires_at"] == expires_at
    assert saved["expires_at"].utcoffset() == timedelta(0)  # it still says "UTC"


def test_t3_a_date_given_in_another_time_zone_is_the_same_moment_when_read_back(fresh_db):
    engine = fresh_db.open()
    two_in_the_afternoon_in_rome = datetime(2027, 1, 31, 14, 0, tzinfo=timezone(timedelta(hours=1)))

    saved = save_and_read_back(fresh_db, **example(expires_at=two_in_the_afternoon_in_rome))

    assert saved["expires_at"] == two_in_the_afternoon_in_rome
    assert saved["expires_at"] == datetime(2027, 1, 31, 13, 0, tzinfo=UTC)


def test_t3_registered_at_is_the_moment_of_registration_in_utc(fresh_db):
    engine = fresh_db.open()
    before = datetime.now(UTC)

    # CHANGED in step 2 (see prereg/CHANGED_STEP1_TESTS.md): the tests normally sign with a fixed
    # test clock; this test asks for the computer's clock, as in step 1.
    saved = save_and_read_back(fresh_db, real_clock=True, **example(H1))

    after = datetime.now(UTC)
    assert before <= saved["registered_at"] <= after
    assert saved["registered_at"].utcoffset() == timedelta(0)


# ------------------------------------------ fields that are optional or empty


def test_t3_fields_that_were_not_given_come_back_empty(fresh_db):
    engine = fresh_db.open()

    saved = save_and_read_back(fresh_db, **example(H1))

    # CHANGED in step 5, after the pre-registration (prereg/CHANGED_STEP4_TESTS.md, D; decision C1): a new record must
    # name a target, so target_fingerprint is never empty any more; it is the SHA-256 of the target spec.
    # CHANGED in step 6, before the pre-registration (prereg/CHANGED_STEP5_TESTS.md, A1; decision Q3): a record that
    # gives no expires_at gets the signing date + 90 days, filled in before signing, so expires_at is never empty.
    for field in ["expiry_trigger", "first_run_at", "supersedes_id"]:
        assert saved[field] is None, field
    assert saved["expires_at"] is not None and saved["expires_at"].utcoffset() is not None
    assert re.fullmatch(r"[0-9a-f]{64}", saved["target_fingerprint"])
    assert saved["extra"] == {}
    # CHANGED in step 2 (see prereg/CHANGED_STEP1_TESTS.md): `record_hash` now always holds the
    # record's fingerprint (task L1), so it is no longer empty.
    assert re.fullmatch(r"[0-9a-f]{64}", saved["record_hash"])


def test_t3_optional_fields_that_were_given_come_back_equal(fresh_db):
    engine = fresh_db.open()
    extra = {"note": "perché no", "nested": {"numbers": [1, 2, 3], "yes": True, "nothing": None}}

    # CORRECTED after the pre-registration commit (see prereg/CHANGED_STEP1_TESTS.md, section D):
    # the mechanical change of section A had missed this call, written over two lines.
    saved = save_and_read_back(
        fresh_db, **example(expiry_trigger="when model M is updated", extra=extra)
    )

    assert saved["expiry_trigger"] == "when model M is updated"
    assert saved["extra"] == extra


def test_t3_the_link_to_the_older_hypothesis_it_repairs_comes_back(fresh_db):
    engine = fresh_db.open()
    older_id = register(fresh_db, **example(H1))

    saved = save_and_read_back(fresh_db, **example(H1, supersedes_id=older_id))

    assert saved["supersedes_id"] == older_id


# ------------------------------------------------------------ not found


def test_t3_reading_a_hypothesis_that_does_not_exist_is_refused(fresh_db):
    engine = fresh_db.open()
    register(fresh_db, **example(H1))  # another hypothesis exists; it must not be returned

    with pytest.raises(Refused) as refusal:
        get_hypothesis(engine, uuid.uuid4())

    assert refusal.value.rule == "hypothesis_not_found"
