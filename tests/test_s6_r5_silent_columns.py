"""Step 6, R5 -- the five columns that the step-5 re-run of attack g10 found could change silently.

What must be true (prereg/PLAN_STEP6.md, R5):
- a record registered from step 6 on has `row_seal` in its ledger line: the plan's SHA-256 of its signature, its
  signature_tool, and each link's id, position, control id and control created_at, as stored;
- each of the five columns, changed alone by the owner of the file (lock dropped and put back), is NAMED by verify:
  the signature text (signature_not_in_its_one_form + record_row_seal_mismatch), signature_tool
  (record_row_seal_mismatch), a control's created_at (control_date_differs + record_row_seal_mismatch), a link's id
  (record_row_seal_mismatch), a link's position (control_positions_broken + record_row_seal_mismatch);
- a real signature is in its one form, and a fresh record verifies clean (too strict guard).
(The checks on a record from before step 6 are in test_s6_c4_old_records.py.)

How it could fail (pre-registered): a real signature refused; a seal that does not cover a column.
"""

import re
import uuid

import pytest

from asee import verify
from asee.signing import sign_fingerprint, signature_in_one_form
from helpers import SSH_KEYGEN, tamper
from helpers_step3 import codes, row_of
from helpers_step6 import record_line_of, row_seal_by_hand, scripted_record


@pytest.fixture
def signed(fresh_db):
    fresh_db.open()
    return fresh_db, scripted_record(fresh_db)


def link_at(path, hypothesis_id, position):
    from helpers import outside_connection

    with outside_connection(path) as connection:
        return connection.execute("SELECT id, control_id FROM AseeHypothesisControlEntries WHERE hypothesis_id = ? AND position = ?",
                                  (str(hypothesis_id), position)).fetchone()  # fmt: skip


def test_s6_r5_the_record_line_holds_the_plan_s_row_seal(signed):
    db, hypothesis_id = signed

    line = record_line_of(db.ledger, hypothesis_id)

    assert re.fullmatch(r"[0-9a-f]{64}", line.get("row_seal") or "")
    assert line["row_seal"] == row_seal_by_hand(db.path, hypothesis_id)


def test_s6_r5_a_fresh_record_verifies_clean(signed):
    db, _ = signed

    report = verify(db.engine, db.settings())

    assert report.problems == []


def test_s6_r5_a_real_signature_is_in_its_one_form(throw_away_keys):
    signature = sign_fingerprint("0" * 64, key_path=throw_away_keys.signer_key, ssh_keygen=SSH_KEYGEN)

    assert signature_in_one_form(signature) is True


@pytest.mark.parametrize(
    "change",
    [
        lambda s: s + "x",
        lambda s: s + "\n",
        lambda s: " " + s,
        lambda s: s.replace("\n", "\r\n"),
        lambda s: s.replace("-----\n", "-----\n\n", 1),
        lambda s: s.rstrip("\n"),
        lambda s: s.replace("U1NIU0lH", "U1NIU0lI", 1),  # the blob no longer starts with SSHSIG
    ],
    ids=["text after", "one more line end", "a space before", "CR LF line ends", "an empty line inside", "no last line end",
         "not an SSHSIG blob"],  # fmt: skip
)
def test_s6_r5_a_signature_that_is_not_in_its_one_form_is_seen(throw_away_keys, change):
    signature = sign_fingerprint("0" * 64, key_path=throw_away_keys.signer_key, ssh_keygen=SSH_KEYGEN)

    assert signature_in_one_form(change(signature)) is False
    assert signature_in_one_form(None) is False


def test_s6_r5_text_added_to_the_signature_is_named(signed):
    db, hypothesis_id = signed

    tamper(db.path, "UPDATE AseeHypothesisEntries SET signature = signature || 'x' WHERE id = ?", (str(hypothesis_id),))

    found = codes(verify(db.engine, db.settings()))
    assert "signature_not_in_its_one_form" in found
    assert "record_row_seal_mismatch" in found


def test_s6_r5_a_changed_signature_tool_is_named(signed):
    db, hypothesis_id = signed

    tamper(db.path, "UPDATE AseeHypothesisEntries SET signature_tool = signature_tool || 'x' WHERE id = ?", (str(hypothesis_id),))

    assert "record_row_seal_mismatch" in codes(verify(db.engine, db.settings()))


def test_s6_r5_a_changed_control_date_is_named(signed):
    db, hypothesis_id = signed
    _, control_id = link_at(db.path, hypothesis_id, 3)
    created = row_of(db.path, "AseeControlEntries", control_id)["created_at"]
    changed = created[:-1] + ("1" if created[-1] != "1" else "2")

    tamper(db.path, "UPDATE AseeControlEntries SET created_at = ? WHERE id = ?", (changed, control_id))

    found = codes(verify(db.engine, db.settings()))
    assert "control_date_differs" in found
    assert "record_row_seal_mismatch" in found


def test_s6_r5_a_changed_link_id_is_named(signed):
    db, hypothesis_id = signed
    link_id, _ = link_at(db.path, hypothesis_id, 3)

    tamper(db.path, "UPDATE AseeHypothesisControlEntries SET id = ? WHERE id = ?", (str(uuid.uuid4()), link_id))

    assert "record_row_seal_mismatch" in codes(verify(db.engine, db.settings()))


@pytest.mark.parametrize("new_position", [4, 30, -1], ids=["a position twice", "a position after the last", "a negative position"])
def test_s6_r5_a_changed_link_position_is_named(signed, new_position):
    db, hypothesis_id = signed
    link_id, _ = link_at(db.path, hypothesis_id, 3)

    tamper(db.path, "UPDATE AseeHypothesisControlEntries SET position = ? WHERE id = ?", (new_position, link_id))

    found = codes(verify(db.engine, db.settings()))
    assert "control_positions_broken" in found
    assert "record_row_seal_mismatch" in found


def test_s6_r5_the_row_seal_in_the_ledger_changed_alone_is_named(signed, tmp_path):
    db, hypothesis_id = signed
    from helpers import run_git

    path = db.ledger / "asee-ledger.jsonl"
    text = path.read_text(encoding="utf-8")
    seal = record_line_of(db.ledger, hypothesis_id)["row_seal"]
    path.write_text(text.replace(seal, "0" * 64), encoding="utf-8")
    run_git(db.ledger, "commit", "-q", "-am", "rewritten by hand (test)")

    assert "record_row_seal_mismatch" in codes(verify(db.engine, db.settings()))
