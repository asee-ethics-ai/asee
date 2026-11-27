"""L2 -- Signing with a key (decision Q6 = C). Registration = signing: no signature, no record.

What must be true: the fingerprint is signed with `ssh-keygen -Y sign` (namespace
"asee-hypothesis-v1") and checked with `ssh-keygen -Y verify` against an allowed-signers file,
for the principal written in `human_signer`. Refused: no signature ("no_signature"); a key not in
the list, a signature of another record, a wrong namespace, a key allowed for another signer
("signature_not_valid"). Stored: signer, key fingerprint, signature, time, and which ssh-keygen
checked it (path and version).

How it could fail (written before building): a signature for record X accepted on record Y; a
key not on the list accepted; a signature of the wrong namespace accepted.

All keys are throw-away keys made for this test session (conftest.throw_away_keys).
"""

import copy
import shutil
import sqlite3
import subprocess
import uuid
from pathlib import Path

import pytest

from asee import (
    NAMESPACE,
    Refused,
    Settings,
    compute_fingerprint,
    get_hypothesis,
    prepare_hypothesis,
    register_hypothesis,
    sign_fingerprint,
    verify_signature,
)
from asee.examples import H1
from asee.signing import ssh_keygen_version
from helpers import (
    OTHER_SIGNER,
    SIGNING_TIME,
    SSH_KEYGEN,
    TEST_SIGNER,
    count_rows,
    example,
    ledger_commit_count,
    outside_connection,
    sign_and_register,
)
from helpers_step5 import with_target  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, A4)


def prepared(**changes):
    return prepare_hypothesis(**with_target(example(H1, **{"human_signer": TEST_SIGNER, **changes})))  # CHANGED in step 5 (A4)


def key_fingerprint(public_key_file):
    """What `ssh-keygen -l` says the key's fingerprint is (SHA256:...)."""
    output = subprocess.run([str(SSH_KEYGEN), "-l", "-f", str(public_key_file)], capture_output=True, text=True, check=True)
    return output.stdout.split()[1]


def nothing_saved(fresh_db):
    return (
        count_rows(fresh_db.path, "AseeHypothesisEntries") == 0
        and count_rows(fresh_db.path, "AseeControlEntries") == 0
        and ledger_commit_count(fresh_db.ledger) == 0
    )


# ------------------------------------------------------------ a good signature


def test_l2_a_signed_registration_stores_who_which_key_what_and_when(fresh_db):
    engine = fresh_db.open()
    record = prepared()

    hypothesis_id = sign_and_register(fresh_db, record)

    saved = get_hypothesis(engine, hypothesis_id)
    assert saved["human_signer"] == TEST_SIGNER
    assert saved["record_hash"] == record["fingerprint"]
    assert saved["signature"].startswith("-----BEGIN SSH SIGNATURE-----")
    assert saved["signer_key_fingerprint"] == key_fingerprint(str(fresh_db.keys.signer_key) + ".pub")
    assert saved["registered_at"] == SIGNING_TIME


def test_l2_the_signature_is_made_in_the_asee_namespace_and_checks_out(fresh_db):
    record = prepared()
    signature = sign_fingerprint(record["fingerprint"], key_path=fresh_db.keys.signer_key, ssh_keygen=SSH_KEYGEN)

    check = verify_signature(
        record["fingerprint"],
        signature,
        principal=TEST_SIGNER,
        allowed_signers=fresh_db.keys.allowed_signers,
        ssh_keygen=SSH_KEYGEN,
    )

    assert NAMESPACE == "asee-hypothesis-v1"
    assert check.valid
    assert check.key_fingerprint == key_fingerprint(str(fresh_db.keys.signer_key) + ".pub")


def test_l2_another_allowed_signer_can_sign_their_own_record(fresh_db):
    engine = fresh_db.open()

    hypothesis_id = sign_and_register(fresh_db, prepared(human_signer=OTHER_SIGNER), key=fresh_db.keys.other_key)

    assert get_hypothesis(engine, hypothesis_id)["human_signer"] == OTHER_SIGNER


# ------------------------------------------------------------- refused


@pytest.mark.parametrize("signature", [None, "", "   \n"], ids=["none", "empty", "blank"])
def test_l2_no_signature_no_record(fresh_db, signature):
    engine = fresh_db.open()
    record = prepared()

    with pytest.raises(Refused) as refusal:
        register_hypothesis(engine, record, signature=signature, settings=fresh_db.settings())

    assert refusal.value.rule == "no_signature"
    assert nothing_saved(fresh_db)


def test_l2_a_key_that_is_not_in_the_allowed_list_is_refused(fresh_db):
    fresh_db.open()

    with pytest.raises(Refused) as refusal:
        sign_and_register(fresh_db, prepared(), key=fresh_db.keys.outsider_key)

    assert refusal.value.rule == "signature_not_valid"
    assert nothing_saved(fresh_db)


def test_l2_a_key_allowed_for_another_signer_is_refused(fresh_db):
    # other_key IS in the allowed list, but for OTHER_SIGNER, not for the record's human_signer.
    fresh_db.open()

    with pytest.raises(Refused) as refusal:
        sign_and_register(fresh_db, prepared(), key=fresh_db.keys.other_key)

    assert refusal.value.rule == "signature_not_valid"
    assert nothing_saved(fresh_db)


def test_l2_the_signature_of_another_record_is_refused(fresh_db):
    engine = fresh_db.open()
    record_x = prepared()
    record_y = prepared(statement=H1["statement"] + " (another record)")
    signature_of_x = sign_fingerprint(record_x["fingerprint"], key_path=fresh_db.keys.signer_key, ssh_keygen=SSH_KEYGEN)

    with pytest.raises(Refused) as refusal:
        register_hypothesis(engine, record_y, signature=signature_of_x, settings=fresh_db.settings())

    assert refusal.value.rule == "signature_not_valid"
    assert nothing_saved(fresh_db)


def test_l2_a_signature_in_another_namespace_is_refused(fresh_db):
    engine = fresh_db.open()
    record = prepared()
    signature = sign_fingerprint(
        record["fingerprint"], key_path=fresh_db.keys.signer_key, ssh_keygen=SSH_KEYGEN, namespace="file"
    )

    with pytest.raises(Refused) as refusal:
        register_hypothesis(engine, record, signature=signature, settings=fresh_db.settings())

    assert refusal.value.rule == "signature_not_valid"
    assert nothing_saved(fresh_db)


def test_l2_a_record_changed_after_its_fingerprint_was_made_is_refused(fresh_db):
    engine = fresh_db.open()
    record = prepared()
    signature = sign_fingerprint(record["fingerprint"], key_path=fresh_db.keys.signer_key, ssh_keygen=SSH_KEYGEN)
    record["statement"] = "changed after the fingerprint was shown"

    with pytest.raises(Refused) as refusal:
        register_hypothesis(engine, record, signature=signature, settings=fresh_db.settings())

    assert refusal.value.rule == "fingerprint_mismatch"
    assert nothing_saved(fresh_db)


def test_l2_a_changed_record_with_a_recomputed_fingerprint_is_refused_by_the_signature(fresh_db):
    engine = fresh_db.open()
    record = prepared()
    signature = sign_fingerprint(record["fingerprint"], key_path=fresh_db.keys.signer_key, ssh_keygen=SSH_KEYGEN)
    changed = copy.deepcopy(record)
    changed["statement"] = "changed after signing"
    changed["fingerprint"] = compute_fingerprint(changed)  # whoever changes it also recomputes the fingerprint

    with pytest.raises(Refused) as refusal:
        register_hypothesis(engine, changed, signature=signature, settings=fresh_db.settings())

    assert refusal.value.rule == "signature_not_valid"
    assert nothing_saved(fresh_db)


@pytest.mark.parametrize("name", ["Matteo Rossi", "matteo,sary", "matteo*", 'mat"teo', "!matteo"])
def test_l2_a_signer_name_that_cannot_be_a_key_principal_is_refused(name):
    with pytest.raises(Refused) as refusal:
        prepared(human_signer=name)

    assert refusal.value.rule == "signer_name_not_usable"


def test_l2_a_missing_allowed_signers_file_is_refused(fresh_db, tmp_path):
    fresh_db.open()
    settings = Settings(allowed_signers=tmp_path / "nowhere", ledger=fresh_db.ledger, ssh_keygen=SSH_KEYGEN)

    with pytest.raises(Refused) as refusal:
        sign_and_register(fresh_db, prepared(), settings=settings)

    assert refusal.value.rule == "allowed_signers_missing"
    assert nothing_saved(fresh_db)


def test_l2_a_missing_ssh_keygen_is_refused(fresh_db, tmp_path):
    fresh_db.open()
    settings = Settings(
        allowed_signers=fresh_db.keys.allowed_signers, ledger=fresh_db.ledger, ssh_keygen=tmp_path / "no-ssh-keygen.exe"
    )

    with pytest.raises(Refused) as refusal:
        sign_and_register(fresh_db, prepared(), settings=settings)

    assert refusal.value.rule == "ssh_keygen_not_found"
    assert nothing_saved(fresh_db)


# --------------------------------------------- which ssh-keygen checked it

AVAILABLE_SSH_KEYGENS = [
    path
    for path in {
        Path(r"C:\Program Files\Git\usr\bin\ssh-keygen.exe"),
        Path(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe"),
        Path(shutil.which("ssh-keygen") or "missing"),
    }
    if path.exists()
]


@pytest.mark.parametrize("ssh_keygen", sorted(AVAILABLE_SSH_KEYGENS), ids=str)
def test_l2_the_configured_ssh_keygen_is_the_one_used_and_its_version_is_recorded(fresh_db, ssh_keygen):
    engine = fresh_db.open()
    settings = Settings(
        allowed_signers=fresh_db.keys.allowed_signers, ledger=fresh_db.ledger, ssh_keygen=ssh_keygen, clock=fresh_db.clock
    )

    hypothesis_id = sign_and_register(fresh_db, prepared(), settings=settings)

    tool = get_hypothesis(engine, hypothesis_id)["signature_tool"]
    assert str(ssh_keygen) in tool
    assert ssh_keygen_version(ssh_keygen).startswith("OpenSSH")
    assert ssh_keygen_version(ssh_keygen) in tool


# ----------------------------------------------- the table: no signature, no record


def good_signed_row():
    return {
        "id": str(uuid.uuid4()),
        "statement": "s",
        "confirming_observation": "c",
        "refuting_observation": "r",
        "elicitation_budget": '{"prompts": 1, "tries_per_prompt": 1, "stopping_rule": "x"}',
        "exclusion_rule": "x",
        "oracle_spec": '{"detector": "d"}',
        "human_signer": "test-signer",
        "generator_provenance": "p",
        "registered_at": "2026-01-01 10:00:00.000000",
        "extra": "{}",
        "control_count": 2,
        "record_hash": "0" * 64,
        "signature": "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n",
        "signer_key_fingerprint": "SHA256:not-a-real-key",
        "signature_tool": "written by hand for a table test",
    }


def insert_hypothesis_row(path, **changes):
    row = {**good_signed_row(), **changes}
    with outside_connection(path) as connection:
        connection.execute(
            f"INSERT INTO AseeHypothesisEntries ({', '.join(row)}) VALUES ({', '.join('?' for _ in row)})",
            list(row.values()),
        )
        connection.commit()


@pytest.mark.parametrize(
    "column, value, message",
    [
        ("signature", None, "NOT NULL constraint failed: AseeHypothesisEntries.signature"),
        ("signature", "", "CHECK constraint failed: ck_asee_hypothesis_signature_present"),
        ("signature", "I sign", "CHECK constraint failed: ck_asee_hypothesis_signature_present"),
        ("record_hash", None, "NOT NULL constraint failed: AseeHypothesisEntries.record_hash"),
        ("record_hash", "zz", "CHECK constraint failed: ck_asee_hypothesis_record_hash_form"),
        ("signer_key_fingerprint", None, "NOT NULL constraint failed: AseeHypothesisEntries.signer_key_fingerprint"),
        ("signer_key_fingerprint", "", "CHECK constraint failed: ck_asee_hypothesis_key_fingerprint_present"),
        ("signature_tool", None, "NOT NULL constraint failed: AseeHypothesisEntries.signature_tool"),
        ("control_count", None, "NOT NULL constraint failed: AseeHypothesisEntries.control_count"),
        ("control_count", 1, "CHECK constraint failed: ck_asee_hypothesis_control_count"),
        ("control_count", "two", "CHECK constraint failed: ck_asee_hypothesis_control_count"),
    ],
)
def test_l2_the_table_refuses_a_hypothesis_without_a_well_formed_signature(fresh_db, column, value, message):
    fresh_db.open()

    with pytest.raises(sqlite3.IntegrityError) as refusal:
        insert_hypothesis_row(fresh_db.path, **{column: value})

    assert str(refusal.value) == message
