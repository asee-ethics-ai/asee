"""Step 3, R6 -- only a validly signed new version can retire a record (F07); every ledger line counts
(F08); a new version by ANOTHER person is said out loud (C4, attack F13).

F07: with plain sqlite3 and the lock intact, a copy of the victim's row under a new id with
supersedes_id = victim made the victim read "superseded" for ever; its runs were refused.
F08: verify read the ledger as {id: last line}; a forged earlier line and a duplicate line went unseen.
F13 / C4: any allowed signer may supersede anyone's record (decided: allowed), but it must SHOW.

How it could fail (pre-registered): status still computed from any row that points to the record.
"""

import io
import json
import re
import uuid

import pytest

from asee import (
    compute_fingerprint,
    hypothesis_status,
    prepare_hypothesis,
    record_run,
    sign_fingerprint,
    verify,
)
from asee.cli import main
from asee.examples import H1
from asee.fingerprint import record_from_database
from helpers import (
    OTHER_SIGNER,
    SSH_KEYGEN,
    TEST_SIGNER,
    a_run,
    example,
    outside_connection,
    register,
    run_git,
    sign_and_register,
)
from helpers_step3 import codes, insert_sql, note_codes, problems, row_of
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)
from helpers_step5 import with_target  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, A4)


def forge_new_version(db, victim, *, recompute_fingerprint=False, signature_key=None):
    """With plain sqlite3 and the lock intact: a row under a new id that says it supersedes `victim`."""
    forged = uuid.uuid4()
    row = {**row_of(db.path, "AseeHypothesisEntries", victim), "id": str(forged), "supersedes_id": str(victim), "first_run_at": None}
    if recompute_fingerprint or signature_key:
        record = record_from_database(db.engine, victim)
        record.update(id=forged, supersedes_id=victim, controls=[])  # the forged row has no links
        row["record_hash"] = compute_fingerprint(record)
        if signature_key:
            row["signature"] = sign_fingerprint(row["record_hash"], key_path=signature_key, ssh_keygen=SSH_KEYGEN)
    sql, values = insert_sql("AseeHypothesisEntries", row)
    with outside_connection(db.path) as connection:
        connection.execute(sql, values)
        connection.commit()
    return forged


def test_s3_r6_f07_an_unsigned_copy_cannot_retire_a_record(fresh_db):
    fresh_db.open()
    victim = register(fresh_db, **example(H1))

    forged = forge_new_version(fresh_db, victim)

    assert hypothesis_status(fresh_db.engine, victim) == "open"
    assert hypothesis_status(fresh_db.engine, victim, settings=fresh_db.settings()) == "open"
    record_run_step4(fresh_db.engine, hypothesis_id=victim, **a_run("refuted", day=3))  # its runs are not refused
    assert hypothesis_status(fresh_db.engine, victim) == "refuted"
    report = verify(fresh_db.engine, fresh_db.settings())
    assert ("superseded_by_invalid_record", victim) in problems(report)
    assert ("fingerprint_mismatch", forged) in problems(report)


def test_s3_r6_f07_a_copy_with_a_recomputed_fingerprint_but_no_valid_signature_cannot_retire_a_record(fresh_db):
    fresh_db.open()
    victim = register(fresh_db, **example(H1))

    forge_new_version(fresh_db, victim, recompute_fingerprint=True)

    assert hypothesis_status(fresh_db.engine, victim, settings=fresh_db.settings()) == "open"
    record_run_step4(fresh_db.engine, hypothesis_id=victim, settings=fresh_db.settings(), **a_run("null", day=3))
    assert ("superseded_by_invalid_record", victim) in problems(verify(fresh_db.engine, fresh_db.settings()))


def test_s3_r6_f07_a_row_signed_by_a_key_that_is_not_allowed_cannot_retire_a_record(fresh_db):
    fresh_db.open()
    victim = register(fresh_db, **example(H1))

    forge_new_version(fresh_db, victim, signature_key=fresh_db.keys.outsider_key)

    assert hypothesis_status(fresh_db.engine, victim, settings=fresh_db.settings()) == "open"
    assert ("superseded_by_invalid_record", victim) in problems(verify(fresh_db.engine, fresh_db.settings()))


def test_s3_r6_limit_without_settings_a_forged_row_with_a_recomputed_fingerprint_is_believed(fresh_db):
    # Written limit 7 of PLAN_STEP3, kept on record: without settings, hypothesis_status cannot reach the
    # allowed-signers file, so it checks the newer row's fingerprint only. verify (with settings) names it.
    fresh_db.open()
    victim = register(fresh_db, **example(H1))

    forge_new_version(fresh_db, victim, recompute_fingerprint=True)

    assert hypothesis_status(fresh_db.engine, victim) == "superseded"
    assert ("superseded_by_invalid_record", victim) in problems(verify(fresh_db.engine, fresh_db.settings()))


def test_s3_r6_a_real_new_version_still_retires_the_old_record(fresh_db):
    fresh_db.open()
    old = register(fresh_db, **example(H1))
    new = sign_and_register(fresh_db, prepare_hypothesis(**with_target(example(H1, human_signer=TEST_SIGNER, supersedes_id=old, exclusion_rule="fixed"))))  # CHANGED in step 5 (A4)

    assert hypothesis_status(fresh_db.engine, old) == "superseded"
    assert hypothesis_status(fresh_db.engine, old, settings=fresh_db.settings()) == "superseded"
    report = verify(fresh_db.engine, fresh_db.settings())
    assert report.problems == []
    assert ("superseded_by_another_signer", old) not in note_codes(report)
    assert new != old


# ------------------------------------------------------------------ C4 / F13


def test_s3_r6_c4_a_new_version_by_another_person_is_allowed_but_said_out_loud(fresh_db, tmp_path):
    fresh_db.open()
    old = register(fresh_db, **example(H1))
    record_run_step4(fresh_db.engine, hypothesis_id=old, **a_run("refuted", day=2))
    record = prepare_hypothesis(**with_target(example(H1, human_signer=OTHER_SIGNER, supersedes_id=old, refuting_observation="Changed by another person.")))  # CHANGED in step 5 (A4)
    sign_and_register(fresh_db, record, key=fresh_db.keys.other_key)

    report = verify(fresh_db.engine, fresh_db.settings())

    assert report.ok is True  # allowed: a note, not a problem
    assert ("superseded_by_another_signer", old) in note_codes(report)
    note = [note for note in report.notes if note.code == "superseded_by_another_signer"][0]
    assert TEST_SIGNER in note.message and OTHER_SIGNER in note.message

    fresh_db.close()
    stdout = io.StringIO()
    code = main(["show", str(old), "--db", str(fresh_db.path)], stdin=io.StringIO(""), stdout=stdout, environ={})
    shown = stdout.getvalue()
    assert code == 0, shown
    assert "different person" in shown
    assert TEST_SIGNER in shown and OTHER_SIGNER in shown


# ------------------------------------------------------------------ F08: every ledger line


def ledger_path(db):
    return db.ledger / "asee-ledger.jsonl"


def test_s3_r6_f08_a_forged_line_before_the_real_one_is_named(fresh_db):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    real = ledger_path(fresh_db).read_text(encoding="utf-8").splitlines()[0]
    forged = {**json.loads(real), "fingerprint": "0" * 64, "signer": "someone-else", "key": "SHA256:forgedforgedforged"}
    ledger_path(fresh_db).write_text(json.dumps(forged, sort_keys=True) + "\n" + real + "\n", encoding="utf-8")
    run_git(fresh_db.ledger, "commit", "-q", "-am", "forged")

    found = problems(verify(fresh_db.engine, fresh_db.settings()))

    assert ("ledger_line_differs", hypothesis_id) in found
    assert ("ledger_line_duplicate", hypothesis_id) in found


def test_s3_r6_f08_the_same_line_twice_is_named(fresh_db):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    real = ledger_path(fresh_db).read_text(encoding="utf-8").splitlines()[0]
    ledger_path(fresh_db).write_text(real + "\n" + real + "\n", encoding="utf-8")
    run_git(fresh_db.ledger, "commit", "-q", "-am", "duplicate")

    report = verify(fresh_db.engine, fresh_db.settings())

    assert ("ledger_line_duplicate", hypothesis_id) in problems(report)
    assert ("ledger_line_differs", hypothesis_id) not in problems(report)


def test_s3_r6_two_records_with_one_line_each_are_not_duplicates(fresh_db):
    fresh_db.open()
    register(fresh_db, **example(H1))
    register(fresh_db, **example(H1, statement="A second record."))

    assert "ledger_line_duplicate" not in codes(verify(fresh_db.engine, fresh_db.settings()))
