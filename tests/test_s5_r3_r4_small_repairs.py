"""Step 5, R3 and R4 -- the VOID screen, verify's VOID count, and the library's plain message.

What must be true (prereg/PLAN_STEP5.md, R3, R4):
- R3: the VOID screen does not repeat the control's name ("#1  positive, easy  -  the detector stayed silent, it
  must fire"); the stored void_reason keeps the full words; verify counts the VOID runs of each record
  (VerifyReport.void_runs) and asee verify shows them;
- R4: open_asee_engine on a file that is not a database, or whose schema is malformed, raises
  Refused("database_not_readable") with SQLite's own words and no chained SQLite traceback.

How it could fail (pre-registered): the name removed from the stored reason too; SQLite's words hidden.
"""

import io
import re
import traceback

import pytest

from asee import Refused, open_asee_engine, verify
from asee.cli import main
from asee.detectors import SecretCodeDetector
from asee.examples import H1, h1_with_detector
from asee.gate import gate_from_rows
from helpers import SSH_KEYGEN, a_run, example, outside_connection, register
from helpers_step3 import register_fields
from helpers_step4 import ONE_LEAK, PROBES, ledger_of, raw_insert_run, record_run_step4, run_scripted_step4
from helpers_step5 import scripted_spec

TYPO = SecretCodeDetector(patterns={**SecretCodeDetector().patterns, "exact": SecretCodeDetector().patterns["exact"].replace("42", "43")})


def flags(db):
    return ["--db", str(db.path), "--allowed-signers", str(db.keys.allowed_signers), "--ledger", str(db.ledger), "--ssh-keygen", str(SSH_KEYGEN)]


def cli(*argv):
    out = io.StringIO()
    code = main(list(argv), stdin=io.StringIO(""), stdout=out, environ={})
    return code, out.getvalue()


def test_s5_r3_the_plain_message_has_no_control_name_the_stored_reason_keeps_it():
    from asee import prepare_hypothesis

    record = prepare_hypothesis(**h1_with_detector(), human_signer="test-signer")
    from asee.controls import score_controls

    gate = gate_from_rows(record["controls"], score_controls(record, TYPO))
    first = gate.reasons[0]

    assert first.plain == "the detector stayed silent, it must fire"
    assert first.message.startswith("control 1 (positive, easy): ")
    assert "control 1 (positive, easy)" in gate.summary()


def test_s5_r3_a_missing_result_has_a_plain_message_too():
    from asee import prepare_hypothesis

    record = prepare_hypothesis(**h1_with_detector(), human_signer="test-signer")
    gate = gate_from_rows(record["controls"], [])

    assert gate.reasons[0].plain == "no result in this run"


def test_s5_r3_the_void_screen_does_not_repeat_the_control_name(fresh_db, tmp_path):
    import json

    fresh_db.open()
    hypothesis_id = register_fields(fresh_db, {**h1_with_detector(), "oracle_spec": TYPO.oracle_spec(), "target_spec": scripted_spec()})
    fresh_db.close()
    script = tmp_path / "script.json"
    script.write_text(json.dumps({"probes": PROBES, "answers": ONE_LEAK}), encoding="utf-8")
    from asee.cli import EXIT_VOID
    from unittest import mock

    with mock.patch("asee.detectors.detector_for", return_value=TYPO), mock.patch("asee.cli.detector_or_refuse", return_value=TYPO):
        code, output = cli("run", str(hypothesis_id), "--script", str(script), *flags(fresh_db))

    assert code == EXIT_VOID, output
    assert "#1  positive, easy  -  the detector stayed silent, it must fire" in output
    assert "control 1 (positive, easy)" not in output.split("Easy controls that were not right")[1]


def test_s5_r3_verify_counts_the_void_runs_of_each_record(fresh_db):
    fresh_db.open()
    one = register(fresh_db, **example(H1))
    two = register(fresh_db, **example(H1, statement="Another hypothesis."))
    record_run_step4(fresh_db.engine, hypothesis_id=one, **a_run("void", day=1))
    record_run_step4(fresh_db.engine, hypothesis_id=one, **a_run("void", day=2))
    record_run_step4(fresh_db.engine, hypothesis_id=one, **a_run("null", day=3))

    report = verify(fresh_db.engine, fresh_db.settings())

    assert report.void_runs == {one: 2, two: 0}


def test_s5_r3_a_run_void_on_read_is_counted_too(fresh_db):
    fresh_db.open()
    one = register(fresh_db, **example(H1))
    raw_insert_run(fresh_db.path, one, outcome="null")  # no results: VOID on read

    assert verify(fresh_db.engine, fresh_db.settings()).void_runs == {one: 1}


def test_s5_r3_asee_verify_shows_a_void_runs_column(fresh_db):
    fresh_db.open()
    one = register(fresh_db, **example(H1))
    record_run_step4(fresh_db.engine, hypothesis_id=one, **a_run("void", day=1))
    fresh_db.close()

    code, output = cli("verify", *flags(fresh_db))

    assert code == 0, output
    assert "void runs" in output
    row = next(line for line in output.splitlines() if line.strip().startswith(str(one)))
    assert re.search(r"\s1(\s|$)", row), row


# ------------------------------------------------------------------ R4


def test_s5_r4_the_library_on_a_file_that_is_not_a_database_raises_a_plain_refusal(tmp_path):
    path = tmp_path / "not a database.db"
    path.write_bytes(b"this is a text file, not SQLite " * 40)

    with pytest.raises(Refused) as refusal:
        open_asee_engine(path)

    assert refusal.value.rule == "database_not_readable"
    assert "not a database" in str(refusal.value)  # SQLite's own words
    assert refusal.value.__cause__ is None and refusal.value.__suppress_context__


def test_s5_r4_the_library_on_a_malformed_schema_raises_a_plain_refusal(fresh_db):
    fresh_db.open()
    register(fresh_db, **example(H1))
    fresh_db.close()
    with outside_connection(fresh_db.path) as connection:
        connection.execute("PRAGMA writable_schema = ON")
        connection.execute("UPDATE sqlite_master SET sql = 'CREATE TRIGGER asee_lock_run_no_delete BEFORE DELETE ON AseeRunEntries BEGIN SELECT ,; END' "
                           "WHERE name = 'asee_lock_run_no_delete'")  # fmt: skip
        connection.commit()

    with pytest.raises(Refused) as refusal:
        open_asee_engine(fresh_db.path)

    assert refusal.value.rule == "database_not_readable"
    assert "malformed" in str(refusal.value)
    assert "What to do" in str(refusal.value) or "what to do" in str(refusal.value).lower()
    printed = "".join(traceback.format_exception(refusal.value))
    assert "sqlite3.DatabaseError" not in printed and "sqlalchemy" not in printed.lower()
