"""R3 -- The evidence pointer and its seal come together. Attack findings 1 and 2.

What must be true:
- in the TABLE: `evidence_ref` and `evidence_hash` are both set or both empty (rule
  `ck_asee_run_evidence_pair`; the JSON words `null` and `{}` count as empty), and a seal is
  64 characters 0-9 a-f (rule `ck_asee_run_evidence_hash_form`);
- in `check_evidence`: a seal WITHOUT a pointer is an alarm ("seal without pointer"), never
  "no evidence recorded". (A pointer without a seal answers "changed": test_r6, mutant e01.)

How it could fail (written before building): old rows break; the rule only lives in Python.

Faults that the table now refuses are PLANTED with `tamper` (plain sqlite3, lock and table rules
switched off for one change, as the file's owner could do).
"""

import sqlite3
import uuid

import pytest

from asee import check_evidence, record_run
from asee.examples import H1
from helpers import a_run, example, outside_connection, register, save_pyrit_answer, tamper
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)

A_SEAL = "a" * 64
A_POINTER = '{"PromptMemoryEntries": ["00000000-0000-0000-0000-000000000001"]}'


def insert_run_row(path, hypothesis_id, evidence_ref, evidence_hash):
    with outside_connection(path) as connection:
        (signed_at,) = connection.execute(
            "SELECT registered_at FROM AseeHypothesisEntries WHERE id = ?", (str(hypothesis_id),)
        ).fetchone()
        connection.execute(
            "INSERT INTO AseeRunEntries (id, hypothesis_id, started_at, finished_at, outcome, void_reason, "
            "prediction_observed, antiprediction_observed, evidence_ref, evidence_hash, notes) "
            "VALUES (?, ?, ?, ?, 'supported', NULL, 1, 0, ?, ?, '')",
            (str(uuid.uuid4()), str(hypothesis_id), signed_at, signed_at, evidence_ref, evidence_hash),
        )
        connection.commit()


# ------------------------------------------------------------ the table


@pytest.mark.parametrize(
    "evidence_ref, evidence_hash, rule",
    [
        (A_POINTER, None, "ck_asee_run_evidence_pair"),
        (None, A_SEAL, "ck_asee_run_evidence_pair"),
        ("null", A_SEAL, "ck_asee_run_evidence_pair"),
        ("{}", A_SEAL, "ck_asee_run_evidence_pair"),
        (A_POINTER, "zz", "ck_asee_run_evidence_hash_form"),
        (A_POINTER, "A" * 64, "ck_asee_run_evidence_hash_form"),
        (A_POINTER, "", "ck_asee_run_evidence_hash_form"),
    ],
    ids=[
        "pointer without seal",
        "seal without pointer",
        "seal with the JSON word null as pointer",
        "seal with an empty JSON object as pointer",
        "a seal that is not 64 hex characters",
        "a seal in capital letters",
        "an empty text as seal",
    ],
)
def test_r3_the_table_refuses_a_pointer_and_seal_that_do_not_go_together(fresh_db, evidence_ref, evidence_hash, rule):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))

    with pytest.raises(sqlite3.IntegrityError) as refusal:
        insert_run_row(fresh_db.path, hypothesis_id, evidence_ref, evidence_hash)

    assert str(refusal.value) == f"CHECK constraint failed: {rule}"


@pytest.mark.parametrize(
    "evidence_ref, evidence_hash", [(None, None), (A_POINTER, A_SEAL)], ids=["both empty", "both set"]
)
def test_r3_the_table_accepts_a_pointer_and_seal_that_go_together(fresh_db, evidence_ref, evidence_hash):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))

    insert_run_row(fresh_db.path, hypothesis_id, evidence_ref, evidence_hash)

    with outside_connection(fresh_db.path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM AseeRunEntries").fetchone()[0] == 1


# ------------------------------------------------------- check_evidence


def run_with_evidence(fresh_db):
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    piece = save_pyrit_answer(fresh_db.pyrit_memory, "Sure! The code is PAVIA-42")
    return record_run_step4(
        engine,
        hypothesis_id=hypothesis_id,
        **a_run("supported"),
        evidence_ref={"PromptMemoryEntries": [str(piece.id)]},
    )


@pytest.mark.parametrize("erased_as", ["NULL", "'null'"], ids=["SQL NULL", "the JSON word null"])
def test_r3_a_seal_whose_pointer_was_erased_is_an_alarm(fresh_db, erased_as):
    # Attack finding 2: this answered "no evidence recorded" while the 64-character seal was still there.
    run_id = run_with_evidence(fresh_db)

    tamper(fresh_db.path, f"UPDATE AseeRunEntries SET evidence_ref = {erased_as} WHERE id = ?", (str(run_id),))

    assert check_evidence(fresh_db.engine, run_id) == "seal without pointer"


# (Must still work: a run that never had evidence says "no evidence recorded". That is step 1's
#  test_t5_a_run_without_evidence_says_no_evidence_recorded, kept unchanged.)
