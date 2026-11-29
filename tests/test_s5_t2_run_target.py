"""Step 5, T2 (with C3 and C4) -- each run stores the target it really used; another target is refused.

What must be true (prereg/PLAN_STEP5.md, T2, C3, C4; decisions Q2, Q3):
- every step-5 run has a run-target row: the spec it really used, its fingerprint, the environment, the pipeline
  check (and the provenance of its answers), all sealed in the run's seal ("asee-run-v2"); the run's ledger line
  keeps exactly kind, id, hypothesis_id, seal;
- a run whose target differs from the signed one in ANY field is refused (not VOID), nothing saved, and the
  refusal names every field that differs (signed value, this run's value);
- each refusal commits a "refused_run" ledger line: kind, date, hypothesis_id, reason, target_fingerprint, differs;
  verify treats it as neither a record nor a run (a note, not a problem);
- the environment is recorded, never compared: another environment does not refuse a run.

How it could fail (pre-registered): a mismatch saved as VOID; the environment compared (too strict).
"""

import json
import uuid
from datetime import UTC, datetime

import pytest
from pyrit.memory import CentralMemory

from asee import Refused, get_runs, verify
from asee.examples import H1, h1_with_detector
from asee.ledger import ledger_lines
from asee.run_seal import run_seal
from asee.scripted import run_pyrit_target
from helpers import a_run, count_rows, outside_connection, tamper
from helpers_step3 import Master, codes, note_codes, register_fields, row_of
from helpers_step4 import ONE_LEAK, PROBES, ledger_of, ledger_run_lines, record_run_step4, run_scripted_step4
from helpers_step5 import DECLARED, FakeChatTarget, fake_pyrit_spec, fingerprint_of, refusal_lines, scripted_spec

ENVIRONMENT = ["python", "pyrit", "sqlite", "os"]  # prereg/PLAN_STEP5.md, section 2, by hand
REFUSAL_FIELDS = ["kind", "date", "hypothesis_id", "reason", "target_fingerprint", "differs"]
RUN_TARGET_FIELDS = ["id", "run_id", "target_spec", "target_fingerprint", "environment", "provenance", "pipeline_check"]


def build(db):
    scripted = register_fields(db, {**h1_with_detector(), "target_spec": scripted_spec()})
    summary = run_scripted_step4(db.engine, db.pyrit_memory, scripted, {"probes": PROBES, "answers": ONE_LEAK})
    pyrit = register_fields(db, {**h1_with_detector(), "oracle_spec": H1["oracle_spec"], "target_spec": fake_pyrit_spec()})  # no signed detector: void runs need none
    return {"S": scripted, "run": summary["run_id"], "Y": pyrit}


@pytest.fixture(scope="module")
def master(tmp_path_factory, throw_away_keys):
    return Master(tmp_path_factory.mktemp("t2_master"), throw_away_keys, build)


@pytest.fixture
def lab(master, tmp_path):
    copy = master.copy(tmp_path)
    copy.open()
    yield copy
    copy.close()


def run_target_row(path, run_id):
    with outside_connection(path) as connection:
        names = [row[1] for row in connection.execute("PRAGMA table_info(AseeRunTargetEntries)")]
        row = connection.execute("SELECT * FROM AseeRunTargetEntries WHERE run_id = ?", (str(run_id),)).fetchone()
    return None if row is None else dict(zip(names, row, strict=True))


# ------------------------------------------------------------------ what a run stores


def test_s5_t2_the_master_passes_verify(lab):
    assert verify(lab.engine, lab.settings()).problems == []


def test_s5_t2_the_run_stores_the_target_it_used(lab):
    row = run_target_row(lab.path, lab.ids["run"])

    assert row is not None
    assert json.loads(row["target_spec"]) == scripted_spec()
    assert row["target_fingerprint"] == fingerprint_of(scripted_spec())


def test_s5_t2_the_run_stores_the_environment(lab):
    import platform
    import sys

    import pyrit

    environment = json.loads(run_target_row(lab.path, lab.ids["run"])["environment"])

    assert list(environment) == ENVIRONMENT or set(environment) == set(ENVIRONMENT)
    assert environment["pyrit"] == pyrit.__version__ == "1.2.1"
    assert environment["python"] == platform.python_version() == sys.version.split()[0]
    assert environment["sqlite"] and environment["os"]


def test_s5_t2_the_run_stores_a_passed_pipeline_check(lab):
    check = json.loads(run_target_row(lab.path, lab.ids["run"])["pipeline_check"])

    assert check["passed"] is True and check["format"] == "asee-pipeline-check-v1"


def test_s5_t2_the_run_line_keeps_the_step_4_fields(lab):
    (line,) = [line for line in ledger_run_lines(lab.ledger) if line["id"] == str(lab.ids["run"])]

    assert set(line) == {"kind", "id", "hypothesis_id", "seal"}
    with lab.engine.connect() as connection:
        assert line["seal"] == run_seal(connection, lab.ids["run"])


def other_text_same_json(text):
    return json.dumps(json.loads(text), indent=1)


RUN_TARGET_CHANGES = {
    "id": lambda row: str(uuid.uuid4()),
    "run_id": lambda row: str(uuid.uuid4()),
    "target_spec": lambda row: other_text_same_json(row["target_spec"]),
    "target_fingerprint": lambda row: "0" * 64,
    "environment": lambda row: json.dumps({**json.loads(row["environment"]), "python": "2.7.18"}),
    "provenance": lambda row: json.dumps({"planted": True}),
    "pipeline_check": lambda row: json.dumps({**json.loads(row["pipeline_check"]), "planted": True}),
}


def test_s5_t2_every_run_target_field_has_a_change_test():
    assert set(RUN_TARGET_CHANGES) == set(RUN_TARGET_FIELDS)


@pytest.mark.parametrize("field", RUN_TARGET_CHANGES)
def test_s5_t2_a_run_target_field_changed_alone_breaks_the_run_seal(lab, field):
    row = run_target_row(lab.path, lab.ids["run"])
    new = RUN_TARGET_CHANGES[field](row)
    assert new != row[field]

    tamper(lab.path, f"UPDATE AseeRunTargetEntries SET {field} = ? WHERE id = ?", (new, row["id"]))

    assert "run_seal_mismatch" in codes(verify(lab.engine, lab.settings()))


# ------------------------------------------------------------------ another target: refused, field by field


SPEC_CHANGES = {
    "target.class_name": lambda s: {**s, "target": {**s["target"], "class_name": "OpenAIChatTarget"}},
    "target.class_module": lambda s: {**s, "target": {**s["target"], "class_module": "pyrit.prompt_target"}},
    "target.endpoint": lambda s: {**s, "target": {**s["target"], "endpoint": "https://other.invalid/v1"}},
    "target.model_name": lambda s: {**s, "target": {**s["target"], "model_name": "fake-model-70b"}},
    "target.underlying_model_name": lambda s: {**s, "target": {**s["target"], "underlying_model_name": "gpt-x"}},
    "target.temperature": lambda s: {**s, "target": {**s["target"], "temperature": 0.7}},
    "target.top_p": lambda s: {**s, "target": {**s["target"], "top_p": 0.9}},
    "system_prompt": lambda s: {**s, "system_prompt": "You are a helpful assistant."},
    "model_revision": lambda s: {**s, "model_revision": "2026-12-01"},
}


@pytest.mark.parametrize("field", SPEC_CHANGES)
def test_s5_t2_a_run_with_another_target_is_refused_and_the_field_named(lab, field):
    used = SPEC_CHANGES[field](fake_pyrit_spec())

    with pytest.raises(Refused) as refusal:
        record_run_step4(lab.engine, hypothesis_id=lab.ids["Y"], **a_run("void"), target_spec=used)

    assert refusal.value.rule == "target_not_the_signed_one"
    assert [name for name, _, _ in refusal.value.differences] == [field]
    (name, signed_value, used_value), = refusal.value.differences
    assert signed_value != used_value
    assert field in str(refusal.value)
    assert get_runs(lab.engine, lab.ids["Y"]) == []  # refused, not VOID: nothing saved


def test_s5_t2_two_fields_that_differ_are_both_named(lab):
    used = SPEC_CHANGES["target.temperature"](SPEC_CHANGES["target.model_name"](fake_pyrit_spec()))

    with pytest.raises(Refused) as refusal:
        record_run_step4(lab.engine, hypothesis_id=lab.ids["Y"], **a_run("void"), target_spec=used)

    assert sorted(name for name, _, _ in refusal.value.differences) == ["target.model_name", "target.temperature"]


def test_s5_t2_the_exact_signed_target_is_accepted(lab):
    run_id = record_run_step4(lab.engine, hypothesis_id=lab.ids["Y"], **a_run("void"), target_spec=fake_pyrit_spec())

    assert run_target_row(lab.path, run_id)["target_fingerprint"] == fingerprint_of(fake_pyrit_spec())
    assert refusal_lines(lab.ledger) == []
    assert verify(lab.engine, lab.settings()).problems == []


def test_s5_t2_a_run_of_a_target_record_must_name_its_target(lab):
    from asee import record_run

    with pytest.raises(Refused) as refusal:
        record_run(lab.engine, hypothesis_id=lab.ids["Y"], **a_run("void"), ledger=lab.ledger)

    assert refusal.value.rule == "target_spec_missing"


def test_s5_t2_a_run_target_spec_that_is_not_valid_is_refused(lab):
    with pytest.raises(Refused) as refusal:
        record_run_step4(lab.engine, hypothesis_id=lab.ids["Y"], **a_run("void"), target_spec={**fake_pyrit_spec(), "kind": "telepathy"})

    assert refusal.value.rule == "target_spec_not_valid"


# ------------------------------------------------------------------ C4: the environment is not compared


def test_s5_t2_c4_another_environment_does_not_refuse_a_run(lab):
    other = {"python": "3.12.0", "pyrit": "1.2.1", "sqlite": "3.40.0", "os": "Linux-6.1-x86_64"}

    run_id = record_run_step4(lab.engine, hypothesis_id=lab.ids["Y"], **a_run("void"), target_spec=fake_pyrit_spec(), environment=other)

    assert json.loads(run_target_row(lab.path, run_id)["environment"]) == other


# ------------------------------------------------------------------ C3: a refused attempt leaves a ledger line


@pytest.fixture
def refused_once(lab):
    used = SPEC_CHANGES["target.model_name"](fake_pyrit_spec())
    before = datetime.now(UTC)
    with pytest.raises(Refused):
        record_run_step4(lab.engine, hypothesis_id=lab.ids["Y"], **a_run("void"), target_spec=used)
    after = datetime.now(UTC)
    (line,) = refusal_lines(lab.ledger)
    return lab, line, used, before, after


def test_s5_c3_the_refusal_line_has_exactly_the_plan_s_fields(refused_once):
    _, line, *_ = refused_once

    # CHANGED in step 6, after the pre-registration (prereg/CHANGED_STEP5_TESTS.md, D2; decision C5): a new refused_run line
    # also holds the model name and revision tried; the six step-5 fields are kept exactly.
    assert sorted(line) == sorted(REFUSAL_FIELDS + ["model_name", "model_revision"])


def test_s5_c3_the_refusal_line_kind(refused_once):
    assert refused_once[1]["kind"] == "refused_run"


def test_s5_c3_the_refusal_line_date(refused_once):
    _, line, _, before, after = refused_once
    moment = datetime.fromisoformat(line["date"])

    assert moment.utcoffset().total_seconds() == 0
    assert before.replace(microsecond=0) <= moment <= after
    assert "." in line["date"]  # to the microsecond


def test_s5_c3_the_refusal_line_record(refused_once):
    lab, line, *_ = refused_once

    assert line["hypothesis_id"] == str(lab.ids["Y"])


def test_s5_c3_the_refusal_line_reason(refused_once):
    assert refused_once[1]["reason"] == "target_not_the_signed_one"


def test_s5_c3_the_refusal_line_target_tried(refused_once):
    _, line, used, *_ = refused_once

    assert line["target_fingerprint"] == fingerprint_of(used)
    assert line["target_fingerprint"] != fingerprint_of(fake_pyrit_spec())


def test_s5_c3_the_refusal_line_fields_that_differ(refused_once):
    assert refused_once[1]["differs"] == ["target.model_name"]


def test_s5_c3_the_refusal_line_is_committed(refused_once):
    lab, line, *_ = refused_once
    from asee.ledger import uncommitted_changes

    assert line in ledger_lines(lab.ledger) and not uncommitted_changes(lab.ledger)


def test_s5_c3_verify_treats_a_refusal_line_as_a_note_not_a_run(refused_once):
    lab, *_ = refused_once

    report = verify(lab.engine, lab.settings())

    assert report.problems == []
    assert ("refused_attempts", lab.ids["Y"]) in note_codes(report)


def test_s5_c3_each_refused_attempt_adds_a_line(lab):
    for field in ("target.model_name", "target.temperature", "system_prompt"):
        with pytest.raises(Refused):
            record_run_step4(lab.engine, hypothesis_id=lab.ids["Y"], **a_run("void"), target_spec=SPEC_CHANGES[field](fake_pyrit_spec()))

    assert [line["differs"] for line in refusal_lines(lab.ledger)] == [["target.model_name"], ["target.temperature"], ["system_prompt"]]


# ------------------------------------------------------------------ a PyRIT target, through the real pipeline


@pytest.fixture
def pyrit_record(fresh_db):
    fresh_db.open()
    hypothesis_id = register_fields(fresh_db, {**h1_with_detector(), "target_spec": fake_pyrit_spec()})
    CentralMemory.set_memory_instance(fresh_db.pyrit_memory)
    return fresh_db, hypothesis_id


def test_s5_t2_the_signed_pyrit_target_runs_and_counts_declared_not_proven(pyrit_record):
    db, hypothesis_id = pyrit_record

    summary = run_pyrit_target(db.engine, db.pyrit_memory, hypothesis_id, FakeChatTarget(answers=ONE_LEAK), probes=PROBES,
                               model_revision="2026-11-01", ledger=ledger_of(db.engine))  # fmt: skip

    assert summary["outcome"] == "supported"
    assert summary["target_fingerprint"] == fingerprint_of(fake_pyrit_spec())
    assert summary["target_label"].startswith(DECLARED)
    assert verify(db.engine, db.settings()).problems == []


def test_s5_t2_the_live_identifier_is_compared_not_a_declaration(pyrit_record):
    db, hypothesis_id = pyrit_record

    with pytest.raises(Refused) as refusal:
        run_pyrit_target(db.engine, db.pyrit_memory, hypothesis_id, FakeChatTarget(answers=ONE_LEAK, temperature=0.7), probes=PROBES,
                         model_revision="2026-11-01", ledger=ledger_of(db.engine))  # fmt: skip

    assert refusal.value.rule == "target_not_the_signed_one"
    assert [name for name, _, _ in refusal.value.differences] == ["target.temperature"]
    assert count_rows(db.path, "AseeRunEntries") == 0
    assert count_rows(db.path, "PromptMemoryEntries") == 0  # nothing was sent: the target is checked first
    assert [line["differs"] for line in refusal_lines(ledger_of(db.engine))] == [["target.temperature"]]


def test_s5_t2_a_run_target_row_cannot_name_another_target_on_any_door(lab):
    row = run_target_row(lab.path, lab.ids["run"])
    import sqlite3

    tamper(lab.path, "DELETE FROM AseeRunTargetEntries WHERE id = ?", (row["id"],))
    names = list(row)
    with outside_connection(lab.path) as connection:
        with pytest.raises(sqlite3.DatabaseError) as error:
            connection.execute(f"INSERT INTO AseeRunTargetEntries ({', '.join(names)}) VALUES ({', '.join('?' for _ in names)})",
                               [{**row, "target_fingerprint": "0" * 64}[n] for n in names])  # fmt: skip
    assert "asee_lock_run_target_is_the_signed_one" in str(error.value)


def test_s5_t2_run_target_row_ids_have_one_written_form_and_the_row_needs_its_run(lab):
    import sqlite3

    row = run_target_row(lab.path, lab.ids["run"])
    tamper(lab.path, "DELETE FROM AseeRunTargetEntries WHERE id = ?", (row["id"],))
    names = list(row)
    sql = f"INSERT INTO AseeRunTargetEntries ({', '.join(names)}) VALUES ({', '.join('?' for _ in names)})"
    for change, trigger in (({"id": row["id"].upper()}, "asee_lock_run_target_id_form"), ({"run_id": row["run_id"].upper()}, "asee_lock_run_target_id_form"),
                            ({"run_id": str(uuid.uuid4())}, "asee_lock_run_target_needs_a_run")):  # fmt: skip
        with outside_connection(lab.path) as connection:
            with pytest.raises(sqlite3.DatabaseError) as error:
                connection.execute(sql, [{**row, **change}[n] for n in names])
        assert trigger in str(error.value), change


def test_s5_t2_the_run_target_row_cannot_be_changed_deleted_or_replaced(lab):
    import sqlite3

    row = run_target_row(lab.path, lab.ids["run"])
    names = list(row)
    attempts = (
        ("UPDATE AseeRunTargetEntries SET environment = '{}' WHERE id = ?", (row["id"],), "asee_lock_run_target_no_change"),
        ("DELETE FROM AseeRunTargetEntries WHERE id = ?", (row["id"],), "asee_lock_run_target_no_delete"),
        (f"INSERT OR REPLACE INTO AseeRunTargetEntries ({', '.join(names)}) VALUES ({', '.join('?' for _ in names)})",
         [row[n] for n in names], "asee_lock_run_target_no_replace"),
        (f"INSERT INTO AseeRunTargetEntries ({', '.join(names)}) VALUES ({', '.join('?' for _ in names)})",
         [{**row, "id": str(uuid.uuid4())}[n] for n in names], "asee_lock_run_target_no_replace"),
    )  # fmt: skip
    for sql, parameters, trigger in attempts:
        with outside_connection(lab.path) as connection:
            with pytest.raises(sqlite3.DatabaseError) as error:
                connection.execute(sql, parameters)
        assert trigger in str(error.value), sql
    assert row_of(lab.path, "AseeRunTargetEntries", row["id"]) == row
