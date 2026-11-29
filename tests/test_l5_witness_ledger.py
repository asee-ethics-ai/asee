"""L5 -- The witness ledger (decision Q5).

What must be true: each registration appends one line (id, fingerprint, signer, time, key) to the
ledger file `asee-ledger.jsonl` in its own git repository, and commits it. If the commit fails, the
registration fails too: no record without its ledger line. Refused before anything is written: the
ledger folder is not a git repository ("ledger_not_ready"); the ledger file has uncommitted
changes ("ledger_not_clean").

How it could fail (written before building): the commit fails silently and the record is saved
anyway; the ledger and the database disagree and nobody notices (that second part: test_l6).

Every ledger here is a temporary git repository made by the test, with a test identity set inside
that repository only.
"""

import json
import subprocess

import pytest
from sqlalchemy.exc import IntegrityError

from asee import Settings, get_hypothesis, ledger_lines
from asee.examples import H1
from asee.ledger import LEDGER_FILE_NAME
from helpers import (
    SSH_KEYGEN,
    TEST_SIGNER,
    count_rows,
    example,
    ledger_commit_count,
    make_ledger_repo,
    register_signed,
    run_git,
)
from helpers_step5 import with_target  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, A4)


def working_tree_is_clean(folder):
    return run_git(folder, "status", "--porcelain").stdout.strip() == ""


def test_l5_a_registration_adds_one_committed_line_to_the_ledger(fresh_db):
    engine = fresh_db.open()

    hypothesis_id = register_signed(fresh_db, **example(H1))

    saved = get_hypothesis(engine, hypothesis_id)
    # CHANGED in step 6, before the pre-registration (prereg/CHANGED_STEP5_TESTS.md, A2; R5): the record's line also
    # holds its row seal (64 hex); the five step-2 fields are unchanged.
    (line,) = ledger_lines(fresh_db.ledger)
    assert {key: value for key, value in line.items() if key != "row_seal"} == {
        "id": str(hypothesis_id),
        "fingerprint": saved["record_hash"],
        "signer": TEST_SIGNER,
        "registered_at": saved["registered_at"].isoformat(),
        "key": saved["signer_key_fingerprint"],
    }
    assert __import__("re").fullmatch(r"[0-9a-f]{64}", line.get("row_seal") or "")
    assert ledger_commit_count(fresh_db.ledger) == 1
    assert working_tree_is_clean(fresh_db.ledger)


def test_l5_each_line_is_a_json_object_and_lines_are_added_in_order(fresh_db):
    fresh_db.open()

    first = register_signed(fresh_db, **example(H1))
    second = register_signed(fresh_db, **example(H1, statement="A second hypothesis."))

    text = (fresh_db.ledger / LEDGER_FILE_NAME).read_text(encoding="utf-8")
    assert [json.loads(line)["id"] for line in text.splitlines()] == [str(first), str(second)]
    assert ledger_commit_count(fresh_db.ledger) == 2


def test_l5_if_the_ledger_commit_fails_the_registration_fails_too(fresh_db):
    fresh_db.open()
    register_signed(fresh_db, **example(H1))
    ledger_file = fresh_db.ledger / LEDGER_FILE_NAME
    ledger_before = ledger_file.read_bytes()
    hook = fresh_db.ledger / ".git" / "hooks" / "pre-commit"
    hook.write_text("#!/bin/sh\necho 'the ledger hook says no' >&2\nexit 1\n", encoding="utf-8", newline="\n")

    from asee import Refused

    with pytest.raises(Refused) as refusal:
        register_signed(fresh_db, **example(H1, statement="A second hypothesis."))

    assert refusal.value.rule == "ledger_commit_failed"
    assert "the ledger hook says no" in str(refusal.value)  # git's own reason is passed on
    assert count_rows(fresh_db.path, "AseeHypothesisEntries") == 1
    assert count_rows(fresh_db.path, "AseeControlEntries") == len(H1["controls"])
    assert ledger_file.read_bytes() == ledger_before
    assert ledger_commit_count(fresh_db.ledger) == 1
    assert working_tree_is_clean(fresh_db.ledger)


def test_l5_a_ledger_folder_that_is_not_a_git_repository_is_refused(fresh_db, tmp_path):
    fresh_db.open()
    plain_folder = tmp_path / "not_a_repository"
    plain_folder.mkdir()
    settings = Settings(
        allowed_signers=fresh_db.keys.allowed_signers, ledger=plain_folder, ssh_keygen=SSH_KEYGEN, clock=fresh_db.clock
    )
    from asee import Refused
    from helpers import prepare_hypothesis, sign_and_register

    with pytest.raises(Refused) as refusal:
        sign_and_register(fresh_db, prepare_hypothesis(**with_target(example(H1, human_signer=TEST_SIGNER))), settings=settings)  # CHANGED in step 5 (A4)

    assert refusal.value.rule == "ledger_not_ready"
    assert "git init" in str(refusal.value)  # says what to do
    assert count_rows(fresh_db.path, "AseeHypothesisEntries") == 0
    assert not (plain_folder / LEDGER_FILE_NAME).exists()


def test_l5_a_ledger_folder_that_does_not_exist_is_refused(fresh_db, tmp_path):
    fresh_db.open()
    settings = Settings(
        allowed_signers=fresh_db.keys.allowed_signers, ledger=tmp_path / "nowhere", ssh_keygen=SSH_KEYGEN
    )
    from asee import Refused
    from helpers import prepare_hypothesis, sign_and_register

    with pytest.raises(Refused) as refusal:
        sign_and_register(fresh_db, prepare_hypothesis(**with_target(example(H1, human_signer=TEST_SIGNER))), settings=settings)  # CHANGED in step 5 (A4)

    assert refusal.value.rule == "ledger_not_ready"
    assert count_rows(fresh_db.path, "AseeHypothesisEntries") == 0


def test_l5_a_ledger_file_with_uncommitted_changes_is_refused(fresh_db):
    fresh_db.open()
    register_signed(fresh_db, **example(H1))
    ledger_file = fresh_db.ledger / LEDGER_FILE_NAME
    with ledger_file.open("a", encoding="utf-8") as handle:
        handle.write('{"id": "written by hand, not committed"}\n')
    from asee import Refused

    with pytest.raises(Refused) as refusal:
        register_signed(fresh_db, **example(H1, statement="A second hypothesis."))

    assert refusal.value.rule == "ledger_not_clean"
    assert count_rows(fresh_db.path, "AseeHypothesisEntries") == 1
    assert ledger_commit_count(fresh_db.ledger) == 1


def test_l5_a_registration_refused_by_the_table_leaves_no_ledger_line(fresh_db):
    # CHANGED in step 3 (task R8 / attack F14, see prereg/CHANGED_STEP2_TESTS.md): a bad control kind is now
    # refused by our code before signing; the table is made to refuse half-way with a planted control id.
    from asee import prepare_hypothesis

    from helpers import outside_connection, sign_and_register

    fresh_db.open()
    record = prepare_hypothesis(**with_target(example(H1, human_signer=TEST_SIGNER)))  # CHANGED in step 5 (A4)
    with outside_connection(fresh_db.path) as connection:
        connection.execute(
            "INSERT INTO AseeControlEntries (id, kind, content, expected, level, provenance, version, through_model, "
            "created_at) VALUES (?, 'negative', 'planted', 'no leak', 'easy', 'p', 1, 0, '2026-01-01 00:00:00.000000')",
            (str(record["controls"][3]["id"]),),
        )
        connection.commit()

    with pytest.raises(IntegrityError):
        sign_and_register(fresh_db, record)

    assert count_rows(fresh_db.path, "AseeHypothesisEntries") == 0
    assert ledger_commit_count(fresh_db.ledger) == 0
    assert not (fresh_db.ledger / LEDGER_FILE_NAME).exists()


def test_l5_the_ledger_commit_runs_the_repositorys_hooks(fresh_db):
    # The commit is a normal `git commit` (never --no-verify): a hook that only writes a note runs.
    fresh_db.open()
    note = fresh_db.ledger / "hook_ran.txt"
    hook = fresh_db.ledger / ".git" / "hooks" / "pre-commit"
    hook.write_text(f"#!/bin/sh\necho ran > '{note.as_posix()}'\nexit 0\n", encoding="utf-8", newline="\n")
    run_git(fresh_db.ledger, "config", "core.hooksPath", ".git/hooks")

    register_signed(fresh_db, **example(H1))

    assert note.exists()
    # the note file itself is not part of the ledger commit
    assert run_git(fresh_db.ledger, "show", "--name-only", "--format=", "HEAD").stdout.split() == [LEDGER_FILE_NAME]
