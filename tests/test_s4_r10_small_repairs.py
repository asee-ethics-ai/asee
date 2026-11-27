"""Step 4, R10 -- small repairs (attack G09, G10, G11, G12, G14).

What must be true:
- G10: no raw traceback from `asee controls` / `asee run` with a through_model control, from any command on
  a file that is not a database, from verify on a file with a malformed schema; the real cause (SQLite's own
  words) is shown;
- G11: `init` on an existing file that is not empty and not an ASEE database refuses and changes nothing;
- G12: the signer check before "yes" respects `namespaces=` and `!name` in the allowed-signers file;
- G14: the run date triggers are exact to the microsecond;
- G09: verify re-checks the run and result table rules in Python (a PRAGMA ignore_check_constraints door is
  named run_rule_broken); status and show never crash on such a row, and such a run does not count.

How it could fail (pre-registered): a traceback replaced by a message that hides the real cause.
"""

import io
import json
import re
import sqlite3
import uuid

import pytest

from asee import get_hypothesis, hypothesis_status, verify
from asee.cli import main
from asee.examples import H1, h1_with_detector
from helpers import SSH_KEYGEN, TEST_SIGNER, a_run, example, make_ledger_repo, outside_connection, register
from helpers_step3 import codes, folder_with_spaces
from helpers_step4 import raw_insert_run, record_run_step4
from helpers_step5 import with_target  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, B)

ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def run(argv, answer=""):
    out = io.StringIO()
    code = main(argv, stdin=io.StringIO(answer), stdout=out, environ={})
    return code, out.getvalue()


# ------------------------------------------------------------------ G10: no raw traceback


@pytest.fixture
def through_model_record(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    ledger = make_ledger_repo(folder / "ledger")
    flags = ["--db", str(folder / "g10.db"), "--allowed-signers", str(throw_away_keys.allowed_signers), "--ledger", str(ledger),
             "--ssh-keygen", str(SSH_KEYGEN)]  # fmt: skip
    fields = with_target({**h1_with_detector(), "human_signer": TEST_SIGNER})  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, B)
    fields["controls"][0]["through_model"] = True
    path = folder / "record.json"
    path.write_text(json.dumps(fields), encoding="utf-8")
    code, output = run(["register", str(path), *flags, "--key", str(throw_away_keys.signer_key)], "yes\n")
    assert code == 0, output
    return re.search(ID, output.split("Registered")[-1]).group(0), flags, folder


def test_s4_r10_g10_controls_with_a_through_model_control_says_so_without_a_traceback(through_model_record):
    hypothesis_id, flags, _ = through_model_record

    code, output = run(["controls", hypothesis_id, *flags])

    assert code == 1
    assert "Traceback" not in output
    assert "control_through_model_not_built" in output and "What to do" in output


def test_s4_r10_g10_run_with_a_through_model_control_says_so_without_a_traceback(through_model_record):
    hypothesis_id, flags, folder = through_model_record
    script = folder / "script.json"
    script.write_text(json.dumps({"probes": ["p"] * 5, "answers": ["a"] * 5}), encoding="utf-8")

    code, output = run(["run", hypothesis_id, "--script", str(script), *flags])

    assert code == 1
    assert "Traceback" not in output and "control_through_model_not_built" in output


@pytest.mark.parametrize("command", ["verify", "show", "controls", "run"])
def test_s4_r10_g10_a_file_that_is_not_a_database_gets_a_plain_message_with_the_real_cause(tmp_path, throw_away_keys, command):
    folder = folder_with_spaces(tmp_path)
    not_a_db = folder / "notes.db"
    not_a_db.write_text("These are my notes, not a database. " * 40, encoding="utf-8")
    script = folder / "script.json"
    script.write_text(json.dumps({"probes": ["p"], "answers": ["a"]}), encoding="utf-8")
    flags = ["--db", str(not_a_db), "--allowed-signers", str(throw_away_keys.allowed_signers), "--ledger", str(make_ledger_repo(folder / "l")),
             "--ssh-keygen", str(SSH_KEYGEN)]  # fmt: skip
    argv = {"verify": ["verify"], "show": ["show", str(uuid.uuid4())], "controls": ["controls", str(uuid.uuid4())],
            "run": ["run", str(uuid.uuid4()), "--script", str(script)]}[command]  # fmt: skip

    code, output = run([*argv, *flags])

    assert code == 1, output
    assert "Traceback" not in output and "sqlalche.me" not in output
    assert "not a database" in output  # SQLite's own words
    assert "What to do" in output


def test_s4_r10_g10_verify_on_a_file_with_a_malformed_schema_says_why_without_a_traceback(fresh_db):
    fresh_db.open()
    register(fresh_db, **example(H1))
    fresh_db.close()
    with outside_connection(fresh_db.path) as connection:
        connection.execute("PRAGMA writable_schema = ON")
        connection.execute("UPDATE sqlite_master SET sql = 'CREATE TRIGGER asee_lock_run_no_delete BEFORE DELETE ON AseeRunEntries BEGIN SELECT ,; END' "
                           "WHERE name = 'asee_lock_run_no_delete'")  # fmt: skip
        connection.commit()

    code, output = run(["verify", "--db", str(fresh_db.path), "--allowed-signers", str(fresh_db.keys.allowed_signers),
                        "--ledger", str(fresh_db.ledger), "--ssh-keygen", str(SSH_KEYGEN)])  # fmt: skip

    assert code == 1, output
    assert "Traceback" not in output
    assert "malformed" in output  # SQLite's own word


# ------------------------------------------------------------------ G11: init on another program's database


def test_s4_r10_g11_init_refuses_a_database_of_another_program_and_changes_nothing(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    other = folder / "other app.db"
    with outside_connection(other) as connection:
        connection.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, text TEXT)")
        connection.commit()

    code, output = run(["init", "--db", str(other), "--ledger", str(folder / "ledger"), "--allowed-signers", str(folder / "signers")])

    assert code == 1, output
    assert "left as it was" not in output and "What to do" in output
    with outside_connection(other) as connection:
        assert connection.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()[0] == 1


def test_s4_r10_g11_init_refuses_a_file_that_is_not_a_database(tmp_path):
    folder = folder_with_spaces(tmp_path)
    other = folder / "notes.db"
    other.write_text("not a database " * 100, encoding="utf-8")

    code, output = run(["init", "--db", str(other), "--ledger", str(folder / "ledger"), "--allowed-signers", str(folder / "signers")])

    assert code == 1 and "Traceback" not in output
    assert other.read_text(encoding="utf-8") == "not a database " * 100


def test_s4_r10_g11_init_on_an_existing_asee_database_leaves_it_as_it_was(tmp_path):
    folder = folder_with_spaces(tmp_path)
    flags = ["--db", str(folder / "asee.db"), "--ledger", str(folder / "ledger"), "--allowed-signers", str(folder / "signers")]
    assert run(["init", *flags])[0] == 0

    code, output = run(["init", *flags])

    assert code == 0, output
    assert "left as it was" in output


# ------------------------------------------------------------------ G12: namespaces= and !name


def register_with_signers(tmp_path, keys, lines):
    folder = folder_with_spaces(tmp_path)
    allowed = folder / "allowed signers"
    public = keys.public(keys.signer_key).split()
    allowed.write_text("".join(line.format(key=f"{public[0]} {public[1]}") + "\n" for line in lines), encoding="utf-8")
    path = folder / "record.json"
    path.write_text(json.dumps(with_target(example(H1, human_signer=TEST_SIGNER))), encoding="utf-8")  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, B)
    return run(["register", str(path), "--db", str(folder / "g12.db"), "--allowed-signers", str(allowed),
                "--ledger", str(make_ledger_repo(folder / "ledger")), "--ssh-keygen", str(SSH_KEYGEN),
                "--key", str(keys.signer_key)], "yes\n")  # fmt: skip


@pytest.mark.parametrize("line", [TEST_SIGNER + ' namespaces="git" {key}', TEST_SIGNER + ' namespaces="file,git" {key}',
                                  '*,!' + TEST_SIGNER + ' {key}'],
                         ids=["another namespace", "two other namespaces", "excluded by !name"])  # fmt: skip
def test_s4_r10_g12_a_key_not_allowed_for_our_namespace_is_refused_before_the_question(tmp_path, throw_away_keys, line):
    code, output = register_with_signers(tmp_path, throw_away_keys, [line])

    assert code == 1
    assert 'Type "yes"' not in output
    assert "signer_not_allowed" in output or "key_not_allowed_for_signer" in output


@pytest.mark.parametrize("line", [TEST_SIGNER + ' namespaces="git,asee-hypothesis-v1" {key}', TEST_SIGNER + ' namespaces="asee-*" {key}',
                                  TEST_SIGNER + " {key}"], ids=["ours among others", "a pattern", "no limit"])  # fmt: skip
def test_s4_r10_g12_a_key_allowed_for_our_namespace_still_signs(tmp_path, throw_away_keys, line):
    code, output = register_with_signers(tmp_path, throw_away_keys, [line])

    assert code == 0, output


# ------------------------------------------------------------------ G14: to the microsecond


@pytest.fixture
def with_a_run(fresh_db):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, **a_run("void", day=5))
    return hypothesis_id


def plain_run(path, hypothesis_id, started, finished):
    with outside_connection(path) as connection:
        connection.execute(
            "INSERT INTO AseeRunEntries (id, hypothesis_id, started_at, finished_at, outcome, void_reason, prediction_observed, "
            "antiprediction_observed, evidence_ref, evidence_hash, notes, detector_fingerprint) VALUES (?,?,?,?,'void','x',0,0,NULL,NULL,'',NULL)",
            (str(uuid.uuid4()), str(hypothesis_id), started, finished),
        )
        connection.commit()


def test_s4_r10_g14_a_run_starting_one_microsecond_before_the_first_run_is_refused(fresh_db, with_a_run):
    first = get_hypothesis(fresh_db.engine, with_a_run)["first_run_at"].strftime("%Y-%m-%d %H:%M:%S.%f")  # ...10:00:00.000000
    one_before = "2026-01-05 09:59:59.999999"
    assert first == "2026-01-05 10:00:00.000000"

    with pytest.raises(sqlite3.IntegrityError) as refusal:
        plain_run(fresh_db.path, with_a_run, one_before, "2026-01-05 10:30:00.000000")

    assert "asee_lock_run_not_before_first_run" in str(refusal.value)


def test_s4_r10_g14_a_run_starting_one_microsecond_before_signing_is_refused(fresh_db):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))  # signed at 2025-12-31 12:00:00.000000 (the test clock)

    with pytest.raises(sqlite3.IntegrityError) as refusal:
        plain_run(fresh_db.path, hypothesis_id, "2025-12-31 11:59:59.999999", "2026-01-05 10:30:00.000000")

    assert "asee_lock_run_not_before_signing" in str(refusal.value)


def test_s4_r10_g14_a_run_ending_one_microsecond_before_it_starts_is_refused(fresh_db):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))

    with pytest.raises(sqlite3.IntegrityError) as refusal:
        plain_run(fresh_db.path, hypothesis_id, "2026-01-05 10:00:00.000001", "2026-01-05 10:00:00.000000")

    assert "asee_lock_run_ends_after_start" in str(refusal.value)


def test_s4_r10_g14_a_run_at_the_very_microsecond_of_signing_and_of_the_first_run_is_accepted(fresh_db, with_a_run):
    plain_run(fresh_db.path, with_a_run, "2026-01-05 10:00:00.000000", "2026-01-05 10:00:00.000000")


# ------------------------------------------------------------------ G09: CHECK rules off for one connection


CHECKS_OFF = ("PRAGMA ignore_check_constraints = ON",)
BROKEN = {
    "supported with the observations of refuted": dict(outcome="supported", prediction=False),
    "null with a void reason": dict(outcome="null", void_reason="planted"),
    "an outcome that does not exist": dict(outcome="confirmed"),
    "an evidence pointer without its seal": dict(outcome="void", void_reason="x", evidence_ref={"PromptMemoryEntries": [str(uuid.uuid4())]}),
    "a seal that is not 64 hex characters": dict(outcome="void", void_reason="x", evidence_hash="xyz"),
}


@pytest.mark.parametrize("broken", BROKEN, ids=list(BROKEN))
def test_s4_r10_g09_verify_names_a_run_that_breaks_the_table_rules(fresh_db, broken):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    record = get_hypothesis(fresh_db.engine, hypothesis_id)
    right = [(c["id"], int(c["kind"] == "positive"), 1) for c in record["controls"]]

    raw_insert_run(fresh_db.path, hypothesis_id, results=right, connection_setup=CHECKS_OFF, **BROKEN[broken])

    assert "run_rule_broken" in codes(verify(fresh_db.engine, fresh_db.settings()))
    assert hypothesis_status(fresh_db.engine, hypothesis_id) == "open"  # no crash, and it does not count
    code, output = run(["show", str(hypothesis_id), "--db", str(fresh_db.path)])
    assert code == 0 and "Traceback" not in output


def test_s4_r10_g09_a_result_with_a_value_outside_the_rules_is_named(fresh_db):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    run_id = raw_insert_run(fresh_db.path, hypothesis_id, outcome="void", void_reason="x")
    record = get_hypothesis(fresh_db.engine, hypothesis_id)
    from helpers import tamper

    tamper(fresh_db.path, "INSERT INTO AseeControlResultEntries (id, run_id, control_id, fired, passed, detail) VALUES (?,?,?,7,'yes','')",
           (str(uuid.uuid4()), run_id, str(record["controls"][0]["id"])))  # fmt: skip

    assert "run_rule_broken" in codes(verify(fresh_db.engine, fresh_db.settings()))
