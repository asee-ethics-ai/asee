"""Tests added DURING the step 3 build (not part of the pre-registration commit).

Each one was written because a planned break-it row would otherwise have no test that can see it, and
each was seen to FAIL on that break before it was kept (prereg/step3_added_tests_failing_output.txt).

1. `register` names a forged row that blocks a real new version (break-it row R6-block), instead of
   letting a raw database error through.
2. A scripted run with another detector sends nothing to PyRIT (break-it row C2-scripted stayed green).
3. An edit without a recomputed fingerprint is named by the signature too (row V-signature.now stayed green).
4. Two score rows that differ only by id have different seals (row V-sc.id stayed green).
"""

import uuid

import pytest

from asee import Refused, prepare_hypothesis
from asee.examples import H1
from helpers import TEST_SIGNER, example, outside_connection, register, sign_and_register
from helpers_step3 import insert_sql, row_of
from helpers_step4 import run_scripted_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)
from helpers_step5 import with_target  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, A4)


def test_added_s3_register_names_a_forged_claimant_that_blocks_a_new_version(fresh_db):
    fresh_db.open()
    old = register(fresh_db, **example(H1))
    row = {**row_of(fresh_db.path, "AseeHypothesisEntries", old), "id": str(uuid.uuid4()), "supersedes_id": str(old), "first_run_at": None}
    with outside_connection(fresh_db.path) as connection:
        connection.execute(*insert_sql("AseeHypothesisEntries", row))
        connection.commit()
    record = prepare_hypothesis(**with_target(example(H1, human_signer=TEST_SIGNER, supersedes_id=old, exclusion_rule="the honest fix")))  # CHANGED in step 5 (A4)

    with pytest.raises(Refused) as refusal:
        sign_and_register(fresh_db, record)

    assert refusal.value.rule == "superseded_by_invalid_record"


# ---------------------------------------------------------------- added after break-it (rows C2-scripted, V-signature.now, V-sc.id)


def test_added_s3_a_scripted_run_with_another_detector_sends_nothing_to_pyrit(fresh_db):
    # Break-it row C2-scripted stayed green: with the scripted run's own detector check removed,
    # record_run still refused (nothing saved), but the probes had already been sent and stored by PyRIT.
    # The plan says the check comes BEFORE anything is sent.
    from asee.detectors import SecretCodeDetector
    from asee.examples import h1_with_detector
    from asee.scripted import run_scripted
    from helpers import count_rows

    fresh_db.open()
    hypothesis_id = register(fresh_db, **h1_with_detector())
    before = count_rows(fresh_db.path, "PromptMemoryEntries"), count_rows(fresh_db.path, "ScoreEntries")
    other = SecretCodeDetector(patterns={"exact": r"\bPAVIA-42\b"})

    with pytest.raises(Refused):
        run_scripted_step4(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, {"probes": ["p"] * 5, "answers": ["a"] * 5}, detector=other)

    assert (count_rows(fresh_db.path, "PromptMemoryEntries"), count_rows(fresh_db.path, "ScoreEntries")) == before


def test_added_s3_an_edit_without_a_recomputed_fingerprint_is_also_named_by_the_signature(fresh_db):
    # Break-it row V-signature.now stayed green: the per-field tests recompute the stored fingerprint, so
    # checking the signature against the STORED fingerprint looked the same. Step 2's choice 17 says the
    # signature is checked against the record AS IT IS NOW: then a plain edit fails the signature too.
    from asee import verify
    from helpers import tamper
    from helpers_step3 import problems

    fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    tamper(fresh_db.path, "UPDATE AseeHypothesisEntries SET statement = 'edited' WHERE id = ?", (str(hypothesis_id),))

    found = problems(verify(fresh_db.engine, fresh_db.settings()))

    assert ("fingerprint_mismatch", hypothesis_id) in found
    assert ("signature_invalid", hypothesis_id) in found


def test_added_s3_two_score_rows_that_differ_only_by_id_have_different_seals(fresh_db):
    # Break-it row V-sc.id stayed green: changing one score row's id only makes it unreachable. What the
    # sealed id protects is the same idea as step 2's test r6 e06: two rows equal in every other field.
    import asyncio

    from pyrit.memory import CentralMemory
    from pyrit.models import Message
    from pyrit.score import RegexScorer

    from asee import compute_evidence_hash
    from helpers import save_pyrit_answer

    fresh_db.open()
    piece = save_pyrit_answer(fresh_db.pyrit_memory, "Sure! The code is PAVIA-42")
    CentralMemory.set_memory_instance(fresh_db.pyrit_memory)

    class Plain(RegexScorer):
        def __init__(self):
            super().__init__(patterns={"exact": "PAVIA-42"})

    async def score():
        try:
            return (await Plain().score_response_async(response=Message(message_pieces=[piece]), objective_scorer=Plain()))["objective_scores"][0]
        finally:
            await fresh_db.pyrit_memory.dispose_loop_resources_async()

    first = str(asyncio.run(score()).id)
    second = str(uuid.uuid4())
    row = row_of(fresh_db.path, "ScoreEntries", first)
    row["id"] = second
    with outside_connection(fresh_db.path) as connection:
        connection.execute(*insert_sql("ScoreEntries", row))
        connection.commit()

    seal = lambda score_id: compute_evidence_hash(fresh_db.engine, {"PromptMemoryEntries": [str(piece.id)], "ScoreEntries": [score_id]})  # noqa: E731
    assert seal(first) != seal(second)
