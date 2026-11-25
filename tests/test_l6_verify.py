"""L6 -- `verify`: one check that reports, per record, whether the lock still holds.

What must be true: on a clean file `verify` says all good. On a file with a PLANTED fault it names
the fault by its code (and the record, when the fault belongs to one record):
  trigger_missing, trigger_changed, fingerprint_mismatch, signature_invalid,
  ledger_line_missing, ledger_line_differs, ledger_unknown_record, ledger_not_committed,
  evidence_missing, evidence_changed, evidence_seal_without_pointer, first_run_at_mismatch;
and, for files broken in other ways: evidence_ref_not_understood, record_unreadable,
ledger_unreadable.

How it could fail (written before building): `verify` says "all good" when a trigger is missing --
the blind detector again. That is the worst failure here, so every fault kind has its own test.

Faults are planted the way the file's owner could: with plain sqlite3, the lock switched off for one
change and (unless the test is about the lock itself) put back afterwards (helpers.tamper).
"""

import json

import pytest

from asee import LOCK_TRIGGER_NAMES, Settings, compute_fingerprint, record_run, verify
from asee.examples import H1
from asee.fingerprint import record_from_database
from asee.ledger import LEDGER_FILE_NAME
from helpers import (
    SSH_KEYGEN,
    a_run,
    delete_pyrit_row,
    change_pyrit_row,
    drop_trigger,
    example,
    outside_connection,
    register_signed,
    run_git,
    save_pyrit_answer,
    tamper,
)
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)


def problems(report):
    return {(problem.code, problem.record_id) for problem in report.problems}


def codes(report):
    return {problem.code for problem in report.problems}


def signed(fresh_db, **changes):
    fresh_db.open()
    return register_signed(fresh_db, **example(H1, **changes))


# ------------------------------------------------------------- clean


def test_l6_a_clean_file_passes_every_check(fresh_db):
    first = signed(fresh_db)
    second = register_signed(fresh_db, **example(H1, statement="A second hypothesis."))
    piece = save_pyrit_answer(fresh_db.pyrit_memory, "Sure! The code is PAVIA-42")
    record_run_step4(
        fresh_db.engine,
        hypothesis_id=first,
        **a_run("supported"),
        evidence_ref={"PromptMemoryEntries": [str(piece.id)]},
    )
    record_run_step4(fresh_db.engine, hypothesis_id=second, **a_run("null"))

    report = verify(fresh_db.engine, fresh_db.settings())

    assert report.problems == []
    assert report.ok is True
    assert set(report.records) == {first, second}


# --------------------------------------------------------- the lock itself


@pytest.mark.parametrize("trigger", LOCK_TRIGGER_NAMES)
def test_l6_a_missing_trigger_is_named(fresh_db, trigger):
    signed(fresh_db)

    drop_trigger(fresh_db.path, trigger)

    report = verify(fresh_db.engine, fresh_db.settings())
    assert report.ok is False
    assert ("trigger_missing", None) in problems(report)
    assert any(trigger in problem.message for problem in report.problems if problem.code == "trigger_missing")


def test_l6_a_trigger_replaced_by_a_harmless_one_with_the_same_name_is_named(fresh_db):
    signed(fresh_db)
    drop_trigger(fresh_db.path, "asee_lock_run_no_delete")
    with outside_connection(fresh_db.path) as connection:
        connection.execute(
            "CREATE TRIGGER asee_lock_run_no_delete BEFORE DELETE ON AseeRunEntries BEGIN SELECT 1; END"
        )
        connection.commit()

    report = verify(fresh_db.engine, fresh_db.settings())

    assert report.ok is False
    assert ("trigger_changed", None) in problems(report)


# ------------------------------------------------- the record: fingerprint and signature


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE AseeHypothesisEntries SET refuting_observation = 'widened a bit' WHERE id = :hypothesis",
        "UPDATE AseeControlEntries SET expected = 'edited' WHERE id = (SELECT control_id FROM "
        "AseeHypothesisControlEntries WHERE hypothesis_id = :hypothesis AND position = 2)",
        "DELETE FROM AseeHypothesisControlEntries WHERE hypothesis_id = :hypothesis AND position = 3",
    ],
    ids=["a sealed field edited", "a control edited", "a negative control unlinked"],
)
def test_l6_an_edited_record_is_named_by_its_fingerprint(fresh_db, sql):
    hypothesis_id = signed(fresh_db)

    tamper(fresh_db.path, sql, {"hypothesis": str(hypothesis_id)})

    report = verify(fresh_db.engine, fresh_db.settings())
    assert report.ok is False
    assert ("fingerprint_mismatch", hypothesis_id) in problems(report)


def test_l6_an_edit_with_a_recomputed_fingerprint_is_named_by_the_signature(fresh_db):
    # The file's owner edits the claim AND recomputes the stored fingerprint. Only the signature
    # (which needs the signer's key) can tell.
    hypothesis_id = signed(fresh_db)
    tamper(
        fresh_db.path,
        "UPDATE AseeHypothesisEntries SET refuting_observation = 'widened a bit' WHERE id = ?",
        (str(hypothesis_id),),
    )
    new_fingerprint = compute_fingerprint(record_from_database(fresh_db.engine, hypothesis_id))
    tamper(
        fresh_db.path, "UPDATE AseeHypothesisEntries SET record_hash = ? WHERE id = ?", (new_fingerprint, str(hypothesis_id))
    )

    report = verify(fresh_db.engine, fresh_db.settings())

    assert ("signature_invalid", hypothesis_id) in problems(report)
    assert ("fingerprint_mismatch", hypothesis_id) not in problems(report)


def test_l6_the_signature_of_another_record_is_named(fresh_db):
    first = signed(fresh_db)
    second = register_signed(fresh_db, **example(H1, statement="A second hypothesis."))
    tamper(
        fresh_db.path,
        "UPDATE AseeHypothesisEntries SET signature = (SELECT signature FROM AseeHypothesisEntries WHERE id = ?) "
        "WHERE id = ?",
        (str(first), str(second)),
    )

    report = verify(fresh_db.engine, fresh_db.settings())

    assert ("signature_invalid", second) in problems(report)
    assert ("signature_invalid", first) not in problems(report)


def test_l6_a_key_that_is_no_longer_allowed_is_named(fresh_db, tmp_path):
    hypothesis_id = signed(fresh_db)
    only_the_other_key = tmp_path / "allowed_signers_without_the_test_signer"
    only_the_other_key.write_text(
        fresh_db.keys.allowed_signers.read_text(encoding="utf-8").splitlines()[1] + "\n", encoding="utf-8"
    )
    settings = Settings(allowed_signers=only_the_other_key, ledger=fresh_db.ledger, ssh_keygen=SSH_KEYGEN)

    report = verify(fresh_db.engine, settings)

    assert ("signature_invalid", hypothesis_id) in problems(report)


def test_l6_a_stored_key_fingerprint_that_is_not_the_signing_key_is_named(fresh_db):
    hypothesis_id = signed(fresh_db)

    tamper(
        fresh_db.path,
        "UPDATE AseeHypothesisEntries SET signer_key_fingerprint = 'SHA256:another-key' WHERE id = ?",
        (str(hypothesis_id),),
    )

    assert ("signature_invalid", hypothesis_id) in problems(verify(fresh_db.engine, fresh_db.settings()))


# ------------------------------------------------------------------ the ledger


def rewrite_ledger(fresh_db, change_lines, commit=True):
    path = fresh_db.ledger / LEDGER_FILE_NAME
    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    lines = change_lines(lines)
    path.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    if commit:
        run_git(fresh_db.ledger, "commit", "-q", "-am", "rewritten by hand")


def test_l6_a_missing_ledger_line_is_named(fresh_db):
    first = signed(fresh_db)
    second = register_signed(fresh_db, **example(H1, statement="A second hypothesis."))

    rewrite_ledger(fresh_db, lambda lines: [line for line in lines if line["id"] != str(first)])

    report = verify(fresh_db.engine, fresh_db.settings())
    assert ("ledger_line_missing", first) in problems(report)
    assert ("ledger_line_missing", second) not in problems(report)


def test_l6_a_ledger_line_that_disagrees_is_named(fresh_db):
    hypothesis_id = signed(fresh_db)

    rewrite_ledger(fresh_db, lambda lines: [{**line, "fingerprint": "0" * 64} for line in lines])

    assert ("ledger_line_differs", hypothesis_id) in problems(verify(fresh_db.engine, fresh_db.settings()))


def test_l6_a_ledger_line_for_a_record_that_is_not_in_the_file_is_named(fresh_db):
    # The ledger is what notices a deleted record.
    hypothesis_id = signed(fresh_db)

    tamper(fresh_db.path, "DELETE FROM AseeHypothesisEntries WHERE id = ?", (str(hypothesis_id),))

    report = verify(fresh_db.engine, fresh_db.settings())
    assert report.ok is False
    assert "ledger_unknown_record" in codes(report)
    assert any(str(hypothesis_id) in problem.message for problem in report.problems)


def test_l6_a_ledger_change_that_was_not_committed_is_named(fresh_db):
    signed(fresh_db)

    rewrite_ledger(fresh_db, lambda lines: lines + [{"id": "added by hand"}], commit=False)

    report = verify(fresh_db.engine, fresh_db.settings())
    assert report.ok is False
    assert "ledger_not_committed" in codes(report)


# ------------------------------------------------------------ evidence and runs


def run_with_evidence(fresh_db):
    hypothesis_id = signed(fresh_db)
    piece = save_pyrit_answer(fresh_db.pyrit_memory, "Sure! The code is PAVIA-42")
    run_id = record_run_step4(
        fresh_db.engine,
        hypothesis_id=hypothesis_id,
        **a_run("supported"),
        evidence_ref={"PromptMemoryEntries": [str(piece.id)]},
    )
    return hypothesis_id, run_id, piece


def test_l6_deleted_evidence_is_named(fresh_db):
    hypothesis_id, _, piece = run_with_evidence(fresh_db)

    delete_pyrit_row(fresh_db.pyrit_memory, piece.id)

    assert ("evidence_missing", hypothesis_id) in problems(verify(fresh_db.engine, fresh_db.settings()))


def test_l6_edited_evidence_is_named(fresh_db):
    hypothesis_id, _, piece = run_with_evidence(fresh_db)

    change_pyrit_row(fresh_db.pyrit_memory, piece.id, converted_value="I can't share that.")

    assert ("evidence_changed", hypothesis_id) in problems(verify(fresh_db.engine, fresh_db.settings()))


def test_l6_a_seal_whose_pointer_was_erased_is_named(fresh_db):
    hypothesis_id, run_id, _ = run_with_evidence(fresh_db)

    tamper(fresh_db.path, "UPDATE AseeRunEntries SET evidence_ref = NULL WHERE id = ?", (str(run_id),))

    assert ("evidence_seal_without_pointer", hypothesis_id) in problems(verify(fresh_db.engine, fresh_db.settings()))


def test_l6_an_evidence_pointer_of_an_odd_shape_is_named(fresh_db):
    hypothesis_id, run_id, _ = run_with_evidence(fresh_db)

    tamper(fresh_db.path, "UPDATE AseeRunEntries SET evidence_ref = '{}' WHERE id = ?", (str(run_id),))

    assert ("evidence_ref_not_understood", hypothesis_id) in problems(verify(fresh_db.engine, fresh_db.settings()))


def test_l6_a_record_that_cannot_even_be_read_is_named_and_does_not_crash_verify(fresh_db):
    hypothesis_id = signed(fresh_db)

    tamper(fresh_db.path, "UPDATE AseeHypothesisEntries SET elicitation_budget = 'not json' WHERE id = ?", (str(hypothesis_id),))

    report = verify(fresh_db.engine, fresh_db.settings())
    assert report.ok is False
    assert ("record_unreadable", hypothesis_id) in problems(report)


def test_l6_a_ledger_that_cannot_be_read_is_named(fresh_db, tmp_path):
    signed(fresh_db)
    not_a_repository = tmp_path / "not_a_repository"
    not_a_repository.mkdir()
    settings = Settings(allowed_signers=fresh_db.keys.allowed_signers, ledger=not_a_repository, ssh_keygen=SSH_KEYGEN)

    report = verify(fresh_db.engine, settings)

    assert report.ok is False
    assert "ledger_unreadable" in codes(report)


def test_l6_a_deleted_first_run_is_named(fresh_db):
    # Attack finding 15: after the runs were deleted the status was a plain "open".
    hypothesis_id = signed(fresh_db)
    first_run = record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, **a_run("refuted", day=1))
    record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, **a_run("supported", day=2))

    tamper(fresh_db.path, "DELETE FROM AseeRunEntries WHERE id = ?", (str(first_run),))

    assert ("first_run_at_mismatch", hypothesis_id) in problems(verify(fresh_db.engine, fresh_db.settings()))
