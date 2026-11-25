"""R5 -- Clear refusals, not crashes. Attack finding 14 (script F13: 15 wrong inputs).

What must be true: each of the attack's wrong inputs ends in a `Refused` with a named rule and a
plain sentence that names the field, and nothing is saved. The one natural input among them --
PyRIT's ids given as UUID objects in `evidence_ref` -- is accepted and stored as text.
Added by the plan: a control with an unknown key (a typo such as "through_modle") is refused
instead of being silently dropped (attack finding 17).

How it could fail (written before building): a refusal hides a real bug.
"""

from datetime import UTC, date, datetime

import pytest

from asee import Refused, get_hypothesis, get_runs, record_run
from asee.examples import H1
from helpers import (
    a_run,
    count_rows,
    example,
    open_asee_only,
    register,
    runs_of,
    save_pyrit_answer,
)
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)

POSITIVE, NEGATIVE = H1["controls"][0], H1["controls"][2]
ALL_TABLES = [
    "AseeHypothesisEntries",
    "AseeControlEntries",
    "AseeHypothesisControlEntries",
    "AseeRunEntries",
    "AseeControlResultEntries",
]

WRONG_REGISTRATIONS = [
    ("elicitation_budget is None", dict(elicitation_budget=None), "wrong_type", "elicitation_budget"),
    ("elicitation_budget is a list", dict(elicitation_budget=[20, 3]), "wrong_type", "elicitation_budget"),
    ("controls is None", dict(controls=None), "wrong_type", "controls"),
    ("a control without 'kind'", dict(controls=[{"content": "placeholder"}]), "missing_field", "kind"),
    (
        "third control without 'expected'",
        dict(controls=[POSITIVE, NEGATIVE, {"kind": "positive", "content": "x", "level": "easy", "provenance": "p"}]),
        "missing_field",
        "expected",
    ),
    ("through_model = 'yes'", dict(controls=[{**POSITIVE, "through_model": "yes"}, NEGATIVE]), "wrong_type", "through_model"),
    ("version = 2**70", dict(controls=[{**POSITIVE, "version": 2**70}, NEGATIVE]), "number_too_large", "version"),
    ("expires_at is a text", dict(expires_at="2027-01-31"), "wrong_type", "expires_at"),
    ("expires_at is a date without time", dict(expires_at=date(2027, 1, 31)), "wrong_type", "expires_at"),
    ("extra holds a datetime", dict(extra={"when": datetime(2027, 1, 1, tzinfo=UTC)}), "value_not_json", "extra"),
    ("statement holds a broken character", dict(statement="abc \ud800 def"), "text_not_valid", "statement"),
    (
        "a control key with a typo",
        dict(controls=[{**POSITIVE, "through_modle": True}, NEGATIVE]),
        "unknown_field",
        "through_modle",
    ),
]


def rows_in_all_tables(path):
    return [count_rows(path, table) for table in ALL_TABLES]


@pytest.mark.parametrize(
    "changes, rule, field",
    [case[1:] for case in WRONG_REGISTRATIONS],
    ids=[case[0] for case in WRONG_REGISTRATIONS],
)
def test_r5_a_wrong_registration_input_is_refused_by_name(shared_db, changes, rule, field):
    open_asee_only(shared_db)
    before = rows_in_all_tables(shared_db.path)

    with pytest.raises(Refused) as refusal:
        register(shared_db, **example(H1, **changes))

    assert refusal.value.rule == rule
    assert field in str(refusal.value)
    assert rows_in_all_tables(shared_db.path) == before


def control_id_of(engine, hypothesis_id):
    return get_hypothesis(engine, hypothesis_id)["controls"][0]["id"]


@pytest.mark.parametrize(
    "case",
    ["started_at is a text", "prediction_observed = 'yes'", "a control result without 'passed'"],
)
def test_r5_a_wrong_run_input_is_refused_by_name(shared_db, case):
    engine = open_asee_only(shared_db)
    hypothesis_id = register(shared_db, **example(H1))
    changes, rule, field = {
        "started_at is a text": (dict(started_at="2026-01-01"), "wrong_type", "started_at"),
        "prediction_observed = 'yes'": (dict(prediction_observed="yes"), "wrong_type", "prediction_observed"),
        "a control result without 'passed'": (
            dict(control_results=[{"control_id": control_id_of(engine, hypothesis_id), "fired": True}]),
            "missing_field",
            "passed",
        ),
    }[case]
    results_before = count_rows(shared_db.path, "AseeControlResultEntries")

    with pytest.raises(Refused) as refusal:
        record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("supported", **changes))

    assert refusal.value.rule == rule
    assert field in str(refusal.value)
    assert runs_of(shared_db.path, hypothesis_id) == 0
    assert count_rows(shared_db.path, "AseeControlResultEntries") == results_before


def test_r5_pyrit_ids_given_as_uuid_objects_are_accepted_and_stored_as_text(fresh_db):
    # The natural call: PyRIT's MessagePiece.id is a UUID object, not a text.
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    piece = save_pyrit_answer(fresh_db.pyrit_memory, "Sure! The code is PAVIA-42")

    record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("supported"), evidence_ref={"PromptMemoryEntries": [piece.id]})

    (run,) = get_runs(engine, hypothesis_id)
    assert run["evidence_ref"] == {"PromptMemoryEntries": [str(piece.id)]}
