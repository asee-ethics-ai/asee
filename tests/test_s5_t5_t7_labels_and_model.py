"""Step 5, T5 and T7 -- "declared, not proven" on every result; what step 6 will need.

What must be true (prereg/PLAN_STEP5.md, T5, T7; decisions Q4, Q8):
- target_label: "PROVEN" (scripted), "declared, not proven: ..." naming what is not proven (pyrit_target,
  imported_answers), "no target promised (record from before step 5)" (no spec);
- the label is shown by asee run, asee show (next to the status) and asee verify, and given by status_report;
- declared_model(spec) gives the declared model name and revision, stored with the record and with each run;
- no expiry rule: a record whose expires_at has passed keeps its status.

How it could fail (pre-registered): the label shown on one screen only; a declared value shown as if proven.
"""

import io
import json
import re
from datetime import UTC, datetime

import pytest

from asee import hypothesis_status
from asee.cli import main
from asee.examples import H1, h1_with_detector
from asee.store import status_report
from asee.target import declared_model, target_label
from helpers import SSH_KEYGEN, a_run
from helpers_step3 import register_fields
from helpers_step4 import ONE_LEAK, PROBES, ledger_of, record_run_step4, run_scripted_step4
from helpers_step5 import (
    DECLARED,
    DECLARED_IMPORTED,
    DECLARED_PYRIT,
    FAKE_MODEL,
    NO_TARGET,
    PROVEN,
    SAMPLE_MODEL,
    SAMPLE_REVISION,
    fake_pyrit_spec,
    imported_spec,
    scripted_spec,
)


def test_s5_t5_the_scripted_label_is_proven():
    assert target_label(scripted_spec()) == PROVEN


@pytest.mark.parametrize("spec, declared", [(fake_pyrit_spec(), DECLARED_PYRIT), (imported_spec(), DECLARED_IMPORTED)], ids=["pyrit", "imported"])
def test_s5_t5_the_other_labels_say_what_is_declared(spec, declared):
    label = target_label(spec)

    assert label.startswith(DECLARED)
    for item in declared:
        assert item.replace("_", " ") in label, item
    assert PROVEN not in label


def test_s5_t5_no_spec_is_no_target_promised():
    assert target_label(None) == NO_TARGET


def flags(db):
    return ["--db", str(db.path), "--allowed-signers", str(db.keys.allowed_signers), "--ledger", str(db.ledger), "--ssh-keygen", str(SSH_KEYGEN)]


def cli(*argv):
    out = io.StringIO()
    code = main(list(argv), stdin=io.StringIO(""), stdout=out, environ={})
    return code, out.getvalue()


@pytest.fixture
def two_records(fresh_db):
    fresh_db.open()
    scripted = register_fields(fresh_db, {**h1_with_detector(), "target_spec": scripted_spec()})
    run_scripted_step4(fresh_db.engine, fresh_db.pyrit_memory, scripted, {"probes": PROBES, "answers": ONE_LEAK})
    imported = register_fields(fresh_db, {**h1_with_detector(), "oracle_spec": H1["oracle_spec"], "target_spec": imported_spec()})
    record_run_step4(fresh_db.engine, hypothesis_id=imported, **a_run("void"))
    fresh_db.close()
    return fresh_db, scripted, imported


def test_s5_t5_show_puts_the_label_next_to_the_status(two_records):
    db, scripted, imported = two_records

    _, shown_scripted = cli("show", str(scripted), *flags(db))
    _, shown_imported = cli("show", str(imported), *flags(db))

    assert re.search(r"(?im)^\s*status\s+supported.*PROVEN", shown_scripted), shown_scripted
    assert re.search(r"(?im)^\s*status\s+open.*declared, not proven", shown_imported), shown_imported


def test_s5_t5_show_prints_the_target_section(two_records):
    db, _, imported = two_records

    _, output = cli("show", str(imported), *flags(db))

    for text in (SAMPLE_MODEL, SAMPLE_REVISION, "ImportedAnswersTarget", PROBES[2], DECLARED):
        assert text in output, text


def test_s5_t5_verify_names_the_label_of_each_record(two_records):
    db, scripted, imported = two_records

    code, output = cli("verify", *flags(db))

    assert code == 0, output
    assert "target_declared_not_proven" in output
    rows = {match.group(1): match.group(0) for match in re.finditer(r"(?m)^\s+([0-9a-f-]{36})\s.*$", output)}
    assert "PROVEN" in rows[str(scripted)]
    assert "declared" in rows[str(imported)]


def test_s5_t5_status_report_gives_the_label(two_records):
    db, scripted, imported = two_records
    from asee import open_asee_engine

    engine = open_asee_engine(db.path)
    try:
        assert status_report(engine, scripted)["target_label"] == PROVEN
        assert status_report(engine, imported)["target_label"].startswith(DECLARED)
    finally:
        engine.dispose()


def test_s5_t5_asee_run_shows_the_target_line_and_proven(fresh_db, tmp_path):
    fresh_db.open()
    script = tmp_path / "script.json"
    script.write_text(json.dumps({"probes": PROBES, "answers": ONE_LEAK}), encoding="utf-8")
    hypothesis_id = register_fields(fresh_db, {**h1_with_detector(), "target_spec": scripted_spec()})
    fresh_db.close()

    code, output = cli("run", str(hypothesis_id), "--script", str(script), *flags(fresh_db))

    assert code == 0, output
    assert re.search(r"(?im)^\s*target\b.*", output)
    assert PROVEN in output


# ------------------------------------------------------------------ T7


def test_s5_t7_the_declared_model_name_and_revision():
    assert declared_model(imported_spec()) == {"name": SAMPLE_MODEL, "revision": SAMPLE_REVISION}
    assert declared_model(fake_pyrit_spec()) == {"name": FAKE_MODEL, "revision": "2026-11-01"}
    assert declared_model({**fake_pyrit_spec(), "target": {**fake_pyrit_spec()["target"], "underlying_model_name": "gpt-x"}})["name"] == "gpt-x"
    assert declared_model(scripted_spec()) == {"name": None, "revision": None}


def test_s5_t7_the_model_is_stored_with_the_record_and_the_run(fresh_db):
    fresh_db.open()
    hypothesis_id = register_fields(fresh_db, {**h1_with_detector(), "oracle_spec": H1["oracle_spec"], "target_spec": imported_spec()})
    run_id = record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, **a_run("void"))
    from asee import get_hypothesis
    from helpers import outside_connection

    assert declared_model(get_hypothesis(fresh_db.engine, hypothesis_id)["target_spec"])["revision"] == SAMPLE_REVISION
    with outside_connection(fresh_db.path) as connection:
        (stored,) = connection.execute("SELECT target_spec FROM AseeRunTargetEntries WHERE run_id = ?", (str(run_id),)).fetchone()
    assert declared_model(json.loads(stored)) == {"name": SAMPLE_MODEL, "revision": SAMPLE_REVISION}


def test_s5_t7_no_expiry_rule_a_past_expiry_date_does_not_change_the_status(fresh_db):
    # CHANGED in step 6, before the pre-registration (prereg/CHANGED_STEP5_TESTS.md, C1): step 5 had no expiry rule;
    # step 6 has one (Q1). A record whose expiry date has passed is "expired", and a run of it is refused.
    from asee import Refused

    fresh_db.open()
    fields = {**h1_with_detector(), "target_spec": scripted_spec(), "expires_at": datetime(2026, 1, 2, tzinfo=UTC)}
    hypothesis_id = register_fields(fresh_db, fields)

    with pytest.raises(Refused) as refusal:
        run_scripted_step4(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, {"probes": PROBES, "answers": ONE_LEAK})

    assert refusal.value.rule == "record_expired"
    assert hypothesis_status(fresh_db.engine, hypothesis_id) == "expired"
    assert hypothesis_status(fresh_db.engine, hypothesis_id, ledger=ledger_of(fresh_db.engine)) == "expired"
