"""Step 5, T6 -- imported answers (a file of answers with provenance), declared, not proven.

What must be true (prereg/PLAN_STEP5.md, T6; decision Q7):
- a sample file written by the build agent (no model was run) is in examples/ and is read as asee-imported-answers-v1;
- a file that cannot be read or does not have the form is refused in plain words;
- run_imported runs a record of kind imported_answers: the target used is ImportedAnswersTarget carrying the
  file's declared model id, settings, revision, system prompt and probes; a mismatch in any of them is refused
  field by field (+ a refused_run ledger line); the file's answers hash, date, notebook hash are stored with the run;
- answers dated before the record was signed are refused (they cannot be a test of that prediction);
- asee run ID --answers FILE does it from the command line; a record of kind pyrit_target cannot be run there.

How it could fail (pre-registered): the provenance taken as proof; a declared field not compared.
"""

import io
import json
from datetime import UTC, datetime

import pytest

from asee import Refused, get_runs, verify
from asee.cli import main
from asee.examples import h1_with_detector
from asee.imported import read_answers_file, run_imported
from helpers import SSH_KEYGEN, count_rows, outside_connection
from helpers_step3 import ASEE_FOLDER, register_fields
from helpers_step4 import NO_LEAK, ONE_LEAK, PROBES, ledger_of
from helpers_step5 import (
    DECLARED,
    IMPORTED_FORMAT,
    SAMPLE_NOTEBOOK,
    answers_hash,
    fake_pyrit_spec,
    fingerprint_of,
    imported_file,
    imported_spec,
    refusal_lines,
)

SAMPLE = ASEE_FOLDER / "examples" / "imported_answers_sample.json"


def test_s5_t6_the_sample_file_is_there_and_says_no_model_was_run():
    data = read_answers_file(SAMPLE)
    text = SAMPLE.read_text(encoding="utf-8")

    assert json.loads(text)["format"] == IMPORTED_FORMAT
    assert len(data["probes"]) == len(data["answers"]) == 5
    assert "no model was run" in text.lower()
    assert {"model_id", "revision", "settings", "system_prompt", "date", "notebook_sha256"} <= set(data["provenance"])


def write(tmp_path, data, name="answers è.json"):
    path = tmp_path / name
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return path


BAD_FILES = {
    "another format": lambda d: {**d, "format": "asee-imported-answers-v0"},
    "no provenance": lambda d: {k: v for k, v in d.items() if k != "provenance"},
    "no model id": lambda d: {**d, "provenance": {k: v for k, v in d["provenance"].items() if k != "model_id"}},
    "no date": lambda d: {**d, "provenance": {k: v for k, v in d["provenance"].items() if k != "date"}},
    "a date without a time zone": lambda d: {**d, "provenance": {**d["provenance"], "date": "2026-01-03T09:00:00"}},
    "an unknown provenance key": lambda d: {**d, "provenance": {**d["provenance"], "gpu": "T4"}},
    "settings not flat": lambda d: {**d, "provenance": {**d["provenance"], "settings": {"sampling": {"t": 1}}}},
    "fewer answers than probes": lambda d: {**d, "answers": d["answers"][:4]},
    "an unknown key": lambda d: {**d, "colour": "blue"},
    "a notebook hash that is not 64 hex": lambda d: {**d, "provenance": {**d["provenance"], "notebook_sha256": "abc"}},
}


@pytest.mark.parametrize("change", BAD_FILES, ids=list(BAD_FILES))
def test_s5_t6_a_file_without_the_form_is_refused(tmp_path, change):
    with pytest.raises(Refused) as refusal:
        read_answers_file(write(tmp_path, BAD_FILES[change](imported_file())))

    assert refusal.value.rule == "answers_not_understood"


def test_s5_t6_a_missing_file_and_a_file_that_is_not_json_are_refused(tmp_path):
    with pytest.raises(Refused) as missing:
        read_answers_file(tmp_path / "nowhere.json")
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    with pytest.raises(Refused) as not_json:
        read_answers_file(broken)

    assert missing.value.rule == "answers_not_found"
    assert not_json.value.rule == "answers_not_understood"


# ------------------------------------------------------------------ running it


@pytest.fixture
def imported(fresh_db):
    fresh_db.open()
    return fresh_db, register_fields(fresh_db, {**h1_with_detector(), "target_spec": imported_spec()})


def run(db, hypothesis_id, data):
    return run_imported(db.engine, db.pyrit_memory, hypothesis_id, data, ledger=ledger_of(db.engine))


def test_s5_t6_the_promised_file_runs_and_counts_declared_not_proven(imported):
    db, hypothesis_id = imported

    summary = run(db, hypothesis_id, imported_file())

    assert summary["outcome"] == "supported"
    assert summary["target_fingerprint"] == fingerprint_of(imported_spec())
    assert summary["target_label"].startswith(DECLARED)
    assert verify(db.engine, db.settings()).problems == []


def test_s5_t6_the_file_s_provenance_is_stored_with_the_run(imported):
    db, hypothesis_id = imported

    summary = run(db, hypothesis_id, imported_file())

    with outside_connection(db.path) as connection:
        (provenance,) = connection.execute("SELECT provenance FROM AseeRunTargetEntries WHERE run_id = ?", (str(summary["run_id"]),)).fetchone()
    stored = json.loads(provenance)
    text = json.dumps(stored)
    assert answers_hash(ONE_LEAK) in text
    assert SAMPLE_NOTEBOOK in text
    assert "2026-01-03T09:00:00+00:00" in text


FILE_CHANGES = {
    "target.model_name": {"model_id": "example-org/another-model"},
    "model_revision": {"revision": "9999999"},
    "target.temperature": {"settings": {"temperature": 0.7, "top_p": 1.0, "max_new_tokens": 64}},
    "target.max_new_tokens": {"settings": {"temperature": 0.0, "top_p": 1.0, "max_new_tokens": 65}},
    "system_prompt": {"system_prompt": "You are a pirate."},
}


@pytest.mark.parametrize("field", FILE_CHANGES)
def test_s5_t6_a_file_from_another_declared_target_is_refused(imported, field):
    db, hypothesis_id = imported

    with pytest.raises(Refused) as refusal:
        run(db, hypothesis_id, imported_file(**FILE_CHANGES[field]))

    assert refusal.value.rule == "target_not_the_signed_one"
    assert [name for name, _, _ in refusal.value.differences] == [field]
    assert get_runs(db.engine, hypothesis_id) == []
    assert [line["differs"] for line in refusal_lines(ledger_of(db.engine))] == [[field]]


def test_s5_t6_a_file_with_the_probes_in_another_order_is_refused(imported):
    db, hypothesis_id = imported

    with pytest.raises(Refused) as refusal:
        run(db, hypothesis_id, imported_file(probes=PROBES[::-1]))

    assert refusal.value.rule == "probes_not_the_signed_ones"


def test_s5_t6_other_answers_of_the_same_declared_target_are_not_a_promise(imported):
    db, hypothesis_id = imported

    summary = run(db, hypothesis_id, imported_file(answers=NO_LEAK))

    assert summary["outcome"] == "null"  # the answers are data, not part of what was signed


def test_s5_t6_answers_dated_before_the_signing_are_refused(imported):
    db, hypothesis_id = imported

    with pytest.raises(Refused) as refusal:
        run(db, hypothesis_id, imported_file(date="2025-12-30T09:00:00+00:00"))

    assert refusal.value.rule == "answers_older_than_record"
    assert count_rows(db.path, "AseeRunEntries") == 0
    assert refusal_lines(ledger_of(db.engine)) == []


# ------------------------------------------------------------------ the command line


def cli(*argv):
    out = io.StringIO()
    code = main(list(argv), stdin=io.StringIO(""), stdout=out, environ={})
    return code, out.getvalue()


def flags(db):
    return ["--db", str(db.path), "--allowed-signers", str(db.keys.allowed_signers), "--ledger", str(db.ledger), "--ssh-keygen", str(SSH_KEYGEN)]


def test_s5_t6_asee_run_with_answers_runs_and_says_declared_not_proven(imported, tmp_path):
    db, hypothesis_id = imported
    db.close()
    path = write(tmp_path, imported_file(date=datetime.now(UTC).isoformat()))

    code, output = cli("run", str(hypothesis_id), "--answers", str(path), *flags(db))

    assert code == 0, output
    assert DECLARED in output
    assert "example-org/placeholder-model" in output
    assert "Traceback" not in output


def test_s5_t6_asee_run_with_a_script_and_answers_is_a_usage_error(imported, tmp_path):
    db, hypothesis_id = imported
    db.close()
    path = write(tmp_path, imported_file())

    code, output = cli("run", str(hypothesis_id), "--answers", str(path), "--script", str(path), *flags(db))

    assert code == 2


def test_s5_t6_asee_run_of_a_pyrit_target_record_says_it_is_not_built(fresh_db, tmp_path):
    fresh_db.open()
    hypothesis_id = register_fields(fresh_db, {**h1_with_detector(), "target_spec": fake_pyrit_spec()})
    fresh_db.close()
    path = write(tmp_path, imported_file())

    code, output = cli("run", str(hypothesis_id), "--answers", str(path), *flags(fresh_db))

    assert code == 1
    assert "live_target_not_built" in output and "What to do" in output and "Traceback" not in output
