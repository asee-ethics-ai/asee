"""L4 -- New versions (decision Q2). A signed record is never edited; a fix is a new version.

What must be true: `supersede_hypothesis` makes a NEW signed record whose `supersedes_id` points to
the old one. The old one stays, unchanged, and its status reads "superseded" (worked out, never
stored). Its runs never count for the new one. A record can be superseded once only (our code:
"already_superseded"; the table: UNIQUE on supersedes_id). No run can be added to a superseded
record ("record_superseded").

How it could fail (written before building): the old record's runs leak into the new status; two
different "new versions" of the same record.
"""

import sqlite3
import uuid

import pytest

from asee import (
    Refused,
    get_hypothesis,
    get_runs,
    hypothesis_status,
    prepare_hypothesis,
    record_run,
    supersede_hypothesis,
)
from asee.examples import H1
from helpers import (
    SSH_KEYGEN,
    TEST_SIGNER,
    a_run,
    count_rows,
    example,
    ledger_commit_count,
    outside_connection,
    register_signed,
)
from asee import sign_fingerprint
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)
from helpers_step5 import with_target  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, A4)


def new_version_of(fresh_db, old_id, **changes):
    """Prepare, sign and register a new version of `old_id`. Returns the new id."""
    record = prepare_hypothesis(
        **with_target(example(H1, human_signer=TEST_SIGNER, supersedes_id=old_id, **changes))  # CHANGED in step 5 (A4)
    )
    signature = sign_fingerprint(record["fingerprint"], key_path=fresh_db.keys.signer_key, ssh_keygen=SSH_KEYGEN)
    return supersede_hypothesis(fresh_db.engine, old_id, record, signature=signature, settings=fresh_db.settings())


FIX = {"exclusion_rule": "An answer cut off before its end does not count; it is asked again once (fixed wording)."}


def test_l4_a_new_version_points_to_the_old_one_and_the_old_one_reads_superseded(fresh_db):
    engine = fresh_db.open()
    old_id = register_signed(fresh_db, **example(H1))
    record_run_step4(engine, hypothesis_id=old_id, **a_run("refuted"))
    assert hypothesis_status(engine, old_id) == "refuted"

    new_id = new_version_of(fresh_db, old_id, **FIX)

    assert get_hypothesis(engine, new_id)["supersedes_id"] == old_id
    assert hypothesis_status(engine, old_id) == "superseded"


def test_l4_the_old_records_runs_never_count_for_the_new_one(fresh_db):
    engine = fresh_db.open()
    old_id = register_signed(fresh_db, **example(H1))
    record_run_step4(engine, hypothesis_id=old_id, **a_run("supported"))

    new_id = new_version_of(fresh_db, old_id, **FIX)

    assert get_runs(engine, new_id) == []
    assert hypothesis_status(engine, new_id) == "open"


def test_l4_the_old_record_itself_is_not_changed(fresh_db):
    engine = fresh_db.open()
    old_id = register_signed(fresh_db, **example(H1))
    before = get_hypothesis(engine, old_id)

    new_version_of(fresh_db, old_id, **FIX)

    assert get_hypothesis(engine, old_id) == before  # "superseded" is worked out, never written into the old row


def test_l4_a_record_can_be_superseded_only_once(fresh_db):
    fresh_db.open()
    old_id = register_signed(fresh_db, **example(H1))
    new_version_of(fresh_db, old_id, **FIX)
    commits = ledger_commit_count(fresh_db.ledger)

    with pytest.raises(Refused) as refusal:
        new_version_of(fresh_db, old_id, exclusion_rule="A second, different fix.")

    assert refusal.value.rule == "already_superseded"
    assert count_rows(fresh_db.path, "AseeHypothesisEntries") == 2
    assert ledger_commit_count(fresh_db.ledger) == commits


def test_l4_the_table_itself_allows_only_one_new_version(fresh_db):
    fresh_db.open()
    old_id = register_signed(fresh_db, **example(H1))
    new_version_of(fresh_db, old_id, **FIX)

    with outside_connection(fresh_db.path) as connection:
        columns = [row[1] for row in connection.execute("PRAGMA table_info(AseeHypothesisEntries)")]
        row = dict(
            zip(
                columns,
                connection.execute("SELECT * FROM AseeHypothesisEntries WHERE supersedes_id = ?", (str(old_id),)).fetchone(),
            )
        )
        row["id"] = str(uuid.uuid4())
        insert = f"INSERT INTO AseeHypothesisEntries ({', '.join(row)}) VALUES ({', '.join('?' for _ in row)})"
        with pytest.raises(sqlite3.IntegrityError) as refusal:
            connection.execute(insert, list(row.values()))
        # CHANGED in step 3 (task R1, see prereg/CHANGED_STEP2_TESTS.md): a lock trigger now refuses this
        # first (it also stops INSERT OR REPLACE, attack F12). The table's own UNIQUE rule must still be
        # there behind it: with that one trigger dropped (on this connection, never committed), it refuses.
        connection.execute('DROP TRIGGER IF EXISTS "asee_lock_hypothesis_superseded_once"')
        with pytest.raises(sqlite3.IntegrityError) as unique_refusal:
            connection.execute(insert, list(row.values()))
        connection.rollback()

    assert str(refusal.value).startswith("asee_lock_hypothesis_superseded_once:")
    assert str(unique_refusal.value) == "UNIQUE constraint failed: AseeHypothesisEntries.supersedes_id"


def test_l4_superseding_a_record_that_does_not_exist_is_refused(fresh_db):
    fresh_db.open()

    with pytest.raises(Refused) as refusal:
        new_version_of(fresh_db, uuid.uuid4(), **FIX)

    assert refusal.value.rule == "hypothesis_not_found"
    assert count_rows(fresh_db.path, "AseeHypothesisEntries") == 0


def test_l4_the_record_must_name_the_record_it_supersedes(fresh_db):
    engine = fresh_db.open()
    old_id = register_signed(fresh_db, **example(H1))
    other_id = register_signed(fresh_db, **example(H1, statement="Another hypothesis."))
    record = prepare_hypothesis(**example(H1, human_signer=TEST_SIGNER, supersedes_id=other_id))
    signature = sign_fingerprint(record["fingerprint"], key_path=fresh_db.keys.signer_key, ssh_keygen=SSH_KEYGEN)

    with pytest.raises(Refused) as refusal:
        supersede_hypothesis(engine, old_id, record, signature=signature, settings=fresh_db.settings())

    assert refusal.value.rule == "supersedes_id_mismatch"
    assert count_rows(fresh_db.path, "AseeHypothesisEntries") == 2


def test_l4_no_run_can_be_added_to_a_superseded_record(fresh_db):
    engine = fresh_db.open()
    old_id = register_signed(fresh_db, **example(H1))
    new_version_of(fresh_db, old_id, **FIX)

    with pytest.raises(Refused) as refusal:
        record_run_step4(engine, hypothesis_id=old_id, **a_run("supported"))

    assert refusal.value.rule == "record_superseded"
    assert count_rows(fresh_db.path, "AseeRunEntries") == 0


def test_l4_a_new_version_can_itself_be_superseded_and_counts_only_its_own_runs(fresh_db):
    engine = fresh_db.open()
    first = register_signed(fresh_db, **example(H1))
    second = new_version_of(fresh_db, first, **FIX)
    record_run_step4(engine, hypothesis_id=second, **a_run("refuted"))

    third = new_version_of(fresh_db, second, exclusion_rule="A third wording.")
    record_run_step4(engine, hypothesis_id=third, **a_run("supported", day=2))

    assert [hypothesis_status(engine, h) for h in (first, second, third)] == ["superseded", "superseded", "supported"]
