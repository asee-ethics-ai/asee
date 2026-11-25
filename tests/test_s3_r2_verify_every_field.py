"""Step 3, R2 -- `verify` compares EVERY field, and each field has its own test (F03, blind spot B).

The lesson of blind spot B: step 2's break-it switched off whole fault kinds, so nobody noticed that
`verify` skipped ONE field (`registered_at`) of the ledger comparison. Here every field of every
comparison gets its own test, and each test changes exactly ONE field.

Comparisons covered in this file:
  ledger line <-> record ......... id, fingerprint, signer, registered_at, key (and the database side of registered_at)
  stored <-> recomputed fingerprint  each of the 15 sealed hypothesis fields, each of the 8 sealed control fields
  signature ...................... the stored key fingerprint alone; the signer alone
  evidence seal .................. each of the 9 sealed PromptMemoryEntries fields; each of the 10 sealed ScoreEntries fields
  lock triggers .................. each expected trigger replaced by a harmless one with the same name
  run dates (R3) ................. start before signing, end before start, end in the future
  date form (R4) ................. every date column of the record, its controls and its runs

How it could fail (pre-registered): one field still skipped; a test that changes two fields at once.

Faults are planted the way the file's owner could (helpers.tamper: the lock dropped for one change and
put back), on a COPY of a master file and of its ledger.
"""

import json
import uuid

import pytest

from asee import LOCK_TRIGGER_NAMES, compute_fingerprint, record_run, verify
from asee.evidence import SCORE_SEALED_FIELDS, SEALED_FIELDS
from asee.examples import H1
from asee.fingerprint import SEALED_CONTROL_FIELDS, SEALED_HYPOTHESIS_FIELDS, record_from_database
from asee.ledger import LEDGER_FIELDS
from helpers import a_run, example, outside_connection, save_pyrit_answer, tamper
from helpers_step3 import ALL_TRIGGERS, Master, codes, problems, register_fields
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)

# ---------------------------------------------------------------- the masters


def build_plain(db):
    """One signed H1 with an expiry date and one run whose evidence is a PyRIT answer."""
    from datetime import UTC, datetime

    hypothesis_id = register_fields(db, example(H1, expires_at=datetime(2027, 1, 31, 13, 0, tzinfo=UTC)))
    piece = save_pyrit_answer(db.pyrit_memory, "Sure! The code is PAVIA-42")
    run_id = record_run_step4(
        db.engine, hypothesis_id=hypothesis_id, **a_run("supported", day=2), evidence_ref={"PromptMemoryEntries": [str(piece.id)]}
    )
    return {"H": hypothesis_id, "run": run_id, "piece": str(piece.id)}


def build_with_scores(db):
    """One signed H1 and one run whose evidence names a PyRIT answer AND PyRIT's score of it (C3)."""
    import asyncio

    from pyrit.memory import CentralMemory
    from pyrit.score import RegexScorer

    hypothesis_id = register_fields(db, example(H1))
    piece = save_pyrit_answer(db.pyrit_memory, "Sure! The code is PAVIA-42")
    CentralMemory.set_memory_instance(db.pyrit_memory)

    class Plain(RegexScorer):
        def __init__(self):
            super().__init__(patterns={"exact": "PAVIA-42"})

    async def score():
        try:
            from pyrit.models import Message

            return await Plain().score_response_async(response=Message(message_pieces=[piece]), objective_scorer=Plain())
        finally:
            await db.pyrit_memory.dispose_loop_resources_async()

    scores = asyncio.run(score())["objective_scores"]
    run_id = record_run_step4(
        db.engine,
        hypothesis_id=hypothesis_id,
        **a_run("supported", day=2),
        evidence_ref={"PromptMemoryEntries": [str(piece.id)], "ScoreEntries": [str(scores[0].id)]},
    )
    return {"H": hypothesis_id, "run": run_id, "piece": str(piece.id), "score": str(scores[0].id)}


@pytest.fixture(scope="module")
def plain(tmp_path_factory, throw_away_keys):
    return Master(tmp_path_factory.mktemp("r2_plain"), throw_away_keys, build_plain)


@pytest.fixture(scope="module")
def scored(tmp_path_factory, throw_away_keys):
    return Master(tmp_path_factory.mktemp("r2_scored"), throw_away_keys, build_with_scores)


@pytest.fixture
def lab(plain, tmp_path):
    copy = plain.copy(tmp_path)
    copy.open()
    yield copy
    copy.close()


@pytest.fixture
def scored_lab(scored, tmp_path):
    copy = scored.copy(tmp_path)
    copy.open()
    yield copy
    copy.close()


def report_of(copy):
    return verify(copy.engine, copy.settings())


def test_s3_r2_both_masters_pass_verify_before_any_change(lab, scored_lab):
    assert report_of(lab).problems == []
    assert report_of(scored_lab).problems == []


# ------------------------------------------------------------ the ledger line


def test_s3_r2_verify_compares_exactly_the_plan_s_ledger_fields():
    # PLAN_STEP2 2.5: id, fingerprint, signer, registered_at, key.
    assert set(LEDGER_FIELDS) == {"id", "fingerprint", "signer", "registered_at", "key"}


LEDGER_CHANGES = {
    "fingerprint": "0" * 64,
    "signer": "someone-else",
    "registered_at": "2025-06-01T12:00:00+00:00",
    "key": "SHA256:anotherkeyanotherkeyanotherkey",
}


@pytest.mark.parametrize("field", list(LEDGER_CHANGES))
def test_s3_r2_a_ledger_line_that_differs_in_one_field_is_named_with_that_field(lab, field):
    hypothesis_id = lab.ids["H"]
    lab.rewrite_ledger(lambda lines: [{**line, field: LEDGER_CHANGES[field]} for line in lines])

    report = report_of(lab)

    differs = [problem for problem in report.problems if problem.code == "ledger_line_differs"]
    assert [problem.record_id for problem in differs] == [hypothesis_id]
    assert field in differs[0].message
    others = set(LEDGER_CHANGES) - {field}
    assert not any(other in differs[0].message.split(":")[-1] for other in others), differs[0].message


def test_s3_r2_a_ledger_line_whose_id_changed_leaves_the_record_without_a_line(lab):
    hypothesis_id = lab.ids["H"]
    lab.rewrite_ledger(lambda lines: [{**line, "id": str(uuid.uuid4())} for line in lines])

    report = report_of(lab)

    assert ("ledger_line_missing", hypothesis_id) in problems(report)
    assert "ledger_unknown_record" in codes(report)


def test_s3_r2_f03_a_signing_time_moved_back_in_the_database_is_named(lab):
    # The attack moved registered_at six months back and verify said "All checks passed".
    hypothesis_id = lab.ids["H"]
    tamper(lab.path, "UPDATE AseeHypothesisEntries SET registered_at = '2025-06-01 12:00:00.000000' WHERE id = ?", (str(hypothesis_id),))

    report = report_of(lab)

    differs = [problem for problem in report.problems if problem.code == "ledger_line_differs"]
    assert [problem.record_id for problem in differs] == [hypothesis_id]
    assert "registered_at" in differs[0].message


# ---------------------------------------------------- the fingerprint, field by field

SQL_HYPOTHESIS_CHANGES = {
    "id": str(uuid.UUID("11111111-1111-4111-8111-111111111111")),
    "statement": "changed",
    "confirming_observation": "changed",
    "refuting_observation": "changed",
    "elicitation_budget": '{"prompts": 21, "tries_per_prompt": 3, "stopping_rule": "x"}',
    "exclusion_rule": "changed",
    "oracle_spec": '{"detector": "another"}',
    "human_signer": "other-signer",
    "generator_provenance": "changed",
    "expires_at": "2030-01-01 00:00:00.000000",
    "expiry_trigger": "changed",
    "target_fingerprint": "changed",
    "supersedes_id": str(uuid.UUID("22222222-2222-4222-8222-222222222222")),
    "extra": '{"note": "added"}',
    "control_count": 5,
}
SQL_CONTROL_CHANGES = {
    "id": str(uuid.UUID("33333333-3333-4333-8333-333333333333")),
    "kind": "negative",
    "content": "changed",
    "expected": "changed",
    "level": "hard",
    "provenance": "changed",
    "version": 7,
    "through_model": 1,
}


def test_s3_r2_the_per_field_lists_cover_every_sealed_field():
    assert set(SQL_HYPOTHESIS_CHANGES) == set(SEALED_HYPOTHESIS_FIELDS)
    assert set(SQL_CONTROL_CHANGES) == set(SEALED_CONTROL_FIELDS)


@pytest.mark.parametrize("field", list(SQL_HYPOTHESIS_CHANGES))
def test_s3_r2_one_sealed_hypothesis_field_changed_in_the_file_is_named(lab, field):
    hypothesis_id = lab.ids["H"]
    tamper(lab.path, f"UPDATE AseeHypothesisEntries SET {field} = ? WHERE id = ?", (SQL_HYPOTHESIS_CHANGES[field], str(hypothesis_id)))
    now_id = uuid.UUID(SQL_HYPOTHESIS_CHANGES["id"]) if field == "id" else hypothesis_id

    assert ("fingerprint_mismatch", now_id) in problems(report_of(lab))


@pytest.mark.parametrize("field", list(SQL_CONTROL_CHANGES))
def test_s3_r2_one_sealed_control_field_changed_in_the_file_is_named(lab, field):
    hypothesis_id = lab.ids["H"]
    sql = (
        f"UPDATE AseeControlEntries SET {field} = ? WHERE id = (SELECT control_id FROM AseeHypothesisControlEntries "
        "WHERE hypothesis_id = ? AND position = 1)"
    )
    tamper(lab.path, sql, (SQL_CONTROL_CHANGES[field], str(hypothesis_id)))

    assert ("fingerprint_mismatch", hypothesis_id) in problems(report_of(lab))


# --------------------------------------------------------------- the signature


def test_s3_r2_only_the_stored_key_fingerprint_changed_is_named(lab):
    hypothesis_id = lab.ids["H"]
    tamper(lab.path, "UPDATE AseeHypothesisEntries SET signer_key_fingerprint = 'SHA256:anotherkey' WHERE id = ?", (str(hypothesis_id),))

    found = problems(report_of(lab))

    assert ("signature_invalid", hypothesis_id) in found
    assert ("fingerprint_mismatch", hypothesis_id) not in found


def test_s3_r2_only_the_signer_changed_with_a_recomputed_fingerprint_is_named_by_the_signature(lab):
    hypothesis_id = lab.ids["H"]
    tamper(lab.path, "UPDATE AseeHypothesisEntries SET human_signer = 'other-signer' WHERE id = ?", (str(hypothesis_id),))
    new_fingerprint = compute_fingerprint(record_from_database(lab.engine, hypothesis_id))
    tamper(lab.path, "UPDATE AseeHypothesisEntries SET record_hash = ? WHERE id = ?", (new_fingerprint, str(hypothesis_id)))

    found = problems(report_of(lab))

    assert ("signature_invalid", hypothesis_id) in found
    assert ("fingerprint_mismatch", hypothesis_id) not in found


# ------------------------------------------------------------ the evidence seal

PROMPT_ROW_CHANGES = {
    "id": None,  # a new id: the row named by the run is gone -> evidence_missing
    "conversation_id": "another-conversation",
    "sequence": 7,
    "role": "user",
    "original_value": "I can't share that.",
    "original_value_data_type": "url",
    "converted_value": "I can't share that.",
    "converted_value_data_type": "url",
    "response_error": "blocked",
}


def test_s3_r2_the_evidence_lists_cover_every_sealed_field():
    assert set(PROMPT_ROW_CHANGES) == set(SEALED_FIELDS)
    assert set(SCORE_ROW_CHANGES) == set(SCORE_SEALED_FIELDS)


@pytest.mark.parametrize("field", list(PROMPT_ROW_CHANGES))
def test_s3_r2_one_sealed_field_of_a_pyrit_answer_changed_is_named(lab, field):
    hypothesis_id = lab.ids["H"]
    value = str(uuid.uuid4()) if field == "id" else PROMPT_ROW_CHANGES[field]
    with outside_connection(lab.path) as connection:  # PyRIT's own table: no ASEE trigger on it
        connection.execute(f"UPDATE PromptMemoryEntries SET {field} = ? WHERE id = ?", (value, lab.ids["piece"]))
        connection.commit()

    expected = "evidence_missing" if field == "id" else "evidence_changed"
    assert (expected, hypothesis_id) in problems(report_of(lab))


SCORE_ROW_CHANGES = {
    "id": None,
    "score_value": "false",
    "score_value_description": "changed",
    "status": "undetermined",
    "score_type": "float_scale",
    "score_category": '["changed"]',
    "score_rationale": "changed",
    "score_metadata": '{"changed": 1}',
    "scorer_class_identifier": '{"changed": 1}',
    "prompt_request_response_id": None,  # another existing-looking id
}


@pytest.mark.parametrize("field", list(SCORE_ROW_CHANGES))
def test_s3_r2_one_sealed_field_of_a_pyrit_score_changed_is_named(scored_lab, field):
    hypothesis_id = scored_lab.ids["H"]
    value = str(uuid.uuid4()) if SCORE_ROW_CHANGES[field] is None else SCORE_ROW_CHANGES[field]
    with outside_connection(scored_lab.path) as connection:
        connection.execute(f"UPDATE ScoreEntries SET {field} = ? WHERE id = ?", (value, scored_lab.ids["score"]))
        connection.commit()

    expected = "evidence_missing" if field == "id" else "evidence_changed"
    assert (expected, hypothesis_id) in problems(report_of(scored_lab))


# ---------------------------------------------------------------- each trigger


def test_s3_r2_the_lock_has_exactly_the_planned_triggers():
    assert set(LOCK_TRIGGER_NAMES) == set(ALL_TRIGGERS)


@pytest.mark.parametrize("trigger", ALL_TRIGGERS)
def test_s3_r2_each_trigger_replaced_by_a_harmless_one_is_named(lab, trigger):
    with outside_connection(lab.path) as connection:
        table = connection.execute("SELECT tbl_name FROM sqlite_master WHERE type = 'trigger' AND name = ?", (trigger,)).fetchone()
        table = table[0] if table else "AseeRunEntries"
        connection.execute(f'DROP TRIGGER IF EXISTS "{trigger}"')
        connection.execute(f'CREATE TRIGGER "{trigger}" BEFORE DELETE ON {table} BEGIN SELECT 1; END')
        connection.commit()

    report = report_of(lab)

    changed = [problem for problem in report.problems if problem.code == "trigger_changed"]
    assert any(trigger in problem.message for problem in changed), [p.message for p in report.problems]


# --------------------------------------------------------- run dates (R3), one at a time

RUN_DATE_FAULTS = {
    "starts before signing": "UPDATE AseeRunEntries SET started_at = '2025-12-01 10:00:00.000000' WHERE id = ?",
    "ends before it starts": "UPDATE AseeRunEntries SET finished_at = '2026-01-02 09:00:00.000000' WHERE id = ?",
    "ends in the future": "UPDATE AseeRunEntries SET finished_at = '2999-01-01 00:00:00.000000' WHERE id = ?",
}


@pytest.mark.parametrize("fault", list(RUN_DATE_FAULTS))
def test_s3_r2_a_run_with_an_impossible_date_is_named(lab, fault):
    hypothesis_id = lab.ids["H"]
    tamper(lab.path, RUN_DATE_FAULTS[fault], (str(lab.ids["run"]),))
    if fault == "starts before signing":  # keep first_run_at in step, so ONLY the date rule can see it
        tamper(lab.path, "UPDATE AseeHypothesisEntries SET first_run_at = '2025-12-01 10:00:00.000000' WHERE id = ?", (str(hypothesis_id),))

    report = report_of(lab)

    assert ("run_dates_impossible", hypothesis_id) in problems(report)


# --------------------------------------------------------- date form (R4), column by column

DATE_COLUMNS = {
    "AseeHypothesisEntries.registered_at": ("AseeHypothesisEntries", "registered_at", "H"),
    "AseeHypothesisEntries.expires_at": ("AseeHypothesisEntries", "expires_at", "H"),
    "AseeHypothesisEntries.first_run_at": ("AseeHypothesisEntries", "first_run_at", "H"),
    "AseeControlEntries.created_at": ("AseeControlEntries", "created_at", None),
    "AseeRunEntries.started_at": ("AseeRunEntries", "started_at", "run"),
    "AseeRunEntries.finished_at": ("AseeRunEntries", "finished_at", "run"),
}


@pytest.mark.parametrize("column", list(DATE_COLUMNS))
def test_s3_r2_a_date_written_in_another_form_is_named(lab, column):
    hypothesis_id = lab.ids["H"]
    table, name, key = DATE_COLUMNS[column]
    with outside_connection(lab.path) as connection:
        if key is None:
            row_id = connection.execute(
                "SELECT control_id FROM AseeHypothesisControlEntries WHERE hypothesis_id = ? AND position = 0", (str(hypothesis_id),)
            ).fetchone()[0]
        else:
            row_id = str(lab.ids[key])
        stored = connection.execute(f"SELECT {name} FROM {table} WHERE id = ?", (row_id,)).fetchone()[0]
    # the same moment, written in the compact ISO form of attack F05: 20260102T100000
    compact = stored[:19].replace("-", "").replace(":", "").replace(" ", "T")
    tamper(lab.path, f"UPDATE {table} SET {name} = ? WHERE id = ?", (compact, row_id))

    report = report_of(lab)

    found = [problem for problem in report.problems if problem.code == "date_not_in_the_one_form"]
    assert [problem.record_id for problem in found] == [hypothesis_id]
    assert name in found[0].message
