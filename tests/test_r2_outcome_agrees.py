"""R2 -- The outcome must agree with the two yes/no fields (decision D2). Attack finding 6 (a).

    supported = prediction seen,     antiprediction not seen   (yes, no)
    refuted   = prediction not seen, antiprediction seen       (no, yes)
    null      = neither seen                                   (no, no)
    both seen = the run cannot count: it must be void
    void      = allowed with any combination

Checked by our code (`Refused`, rule "outcome_disagrees_with_observations") and by the table
(rule `ck_asee_run_outcome_matches_observations`).

How it could fail (written before building): a combination forgotten; void wrongly refused.
"""

import sqlite3
import uuid

import pytest

from asee import Refused, record_run
from asee.examples import H1
from helpers import a_run, example, open_asee_only, outside_connection, register, runs_of
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)

AGREE = [
    ("supported", True, False),
    ("refuted", False, True),
    ("null", False, False),
    ("void", False, False),
    ("void", True, False),
    ("void", False, True),
    ("void", True, True),
]
DISAGREE = [
    ("supported", False, False),
    ("supported", False, True),
    ("supported", True, True),
    ("refuted", False, False),
    ("refuted", True, False),
    ("refuted", True, True),
    ("null", True, False),
    ("null", False, True),
    ("null", True, True),
]


def name(case):
    outcome, prediction, antiprediction = case
    yes_no = {True: "yes", False: "no"}
    return f"{outcome} ({yes_no[prediction]}, {yes_no[antiprediction]})"


# ---------------------------------------------------------------- our code


@pytest.mark.parametrize("case", DISAGREE, ids=[name(case) for case in DISAGREE])
def test_r2_an_outcome_that_disagrees_with_the_observations_is_refused(shared_db, case):
    outcome, prediction, antiprediction = case
    engine = open_asee_only(shared_db)
    hypothesis_id = register(shared_db, **example(H1))

    with pytest.raises(Refused) as refusal:
        record_run_step4(
            engine,
            hypothesis_id=hypothesis_id,
            **a_run(outcome, prediction_observed=prediction, antiprediction_observed=antiprediction),
        )

    assert refusal.value.rule == "outcome_disagrees_with_observations"
    assert outcome in str(refusal.value)
    assert runs_of(shared_db.path, hypothesis_id) == 0


@pytest.mark.parametrize("case", AGREE, ids=[name(case) for case in AGREE])
def test_r2_an_outcome_that_agrees_with_the_observations_is_accepted(shared_db, case):
    outcome, prediction, antiprediction = case
    engine = open_asee_only(shared_db)
    hypothesis_id = register(shared_db, **example(H1))

    record_run_step4(
        engine,
        hypothesis_id=hypothesis_id,
        **a_run(outcome, prediction_observed=prediction, antiprediction_observed=antiprediction),
    )

    assert runs_of(shared_db.path, hypothesis_id) == 1


# --------------------------------------------------- the table itself (plain sqlite3)


def insert_run_row(fresh_db, hypothesis_id, outcome, prediction, antiprediction):
    with outside_connection(fresh_db.path) as connection:
        (signed_at,) = connection.execute(
            "SELECT registered_at FROM AseeHypothesisEntries WHERE id = ?", (str(hypothesis_id),)
        ).fetchone()
        connection.execute(
            "INSERT INTO AseeRunEntries (id, hypothesis_id, started_at, finished_at, outcome, void_reason, "
            "prediction_observed, antiprediction_observed, evidence_ref, evidence_hash, notes) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, '')",
            (
                str(uuid.uuid4()),
                str(hypothesis_id),
                signed_at,
                signed_at,
                outcome,
                "incoherent" if outcome == "void" else None,
                int(prediction),
                int(antiprediction),
            ),
        )
        connection.commit()


@pytest.mark.parametrize("case", DISAGREE, ids=[name(case) for case in DISAGREE])
def test_r2_the_table_refuses_an_outcome_that_disagrees(shared_db, case):
    open_asee_only(shared_db)
    hypothesis_id = register(shared_db, **example(H1))

    with pytest.raises(sqlite3.IntegrityError) as refusal:
        insert_run_row(shared_db, hypothesis_id, *case)

    assert str(refusal.value) == "CHECK constraint failed: ck_asee_run_outcome_matches_observations"


@pytest.mark.parametrize("case", AGREE, ids=[name(case) for case in AGREE])
def test_r2_the_table_accepts_an_outcome_that_agrees(shared_db, case):
    open_asee_only(shared_db)
    hypothesis_id = register(shared_db, **example(H1))

    insert_run_row(shared_db, hypothesis_id, *case)

    assert runs_of(shared_db.path, hypothesis_id) == 1
