"""Step 5, T1 -- the target spec ("asee-target-v1"), its fingerprint, and where the record keeps it.

What must be true (prereg/PLAN_STEP5.md, T1; decisions Q1, Q2, C1):
- the code's specs are exactly the plan's format (compared with specs written BY HAND in helpers_step5);
- target_fingerprint = SHA-256 of the canonical JSON (keys sorted, no spaces), like the detector's;
- a spec that is not a valid asee-target-v1 spec is refused before anyone signs; its probes must fit the budget;
- the record keeps target_fingerprint (sealed, signed) and the spec in AseeTargetEntries, written with the record;
  a spec that does not give the signed fingerprint is refused on read (target_spec_does_not_recompute);
- a NEW registration without a target is refused (library and command line, before anything is shown);
- the lock covers the new table on every door.

How it could fail (pre-registered): the spec stored but not tied to the signature; a spec whose fingerprint does
not recompute accepted.
"""

import copy
import io
import json
import re
import sqlite3
import uuid

import pytest
from pyrit.memory import CentralMemory

from asee import Refused, get_hypothesis, prepare_hypothesis, verify
from asee.cli import main
from asee.examples import H1, h1_with_detector
from asee.target import (
    canonical_target_text,
    complete_target_spec,
    identity_of,
    imported_target_spec,
    pyrit_target_spec,
    scripted_target_spec,
    target_fingerprint,
    target_spec_problem,
)
from helpers import SSH_KEYGEN, TEST_SIGNER, count_rows, example, ledger_commit_count, make_ledger_repo, outside_connection, sign_and_register, tamper
from helpers_step3 import folder_with_spaces, register_fields, row_of
from helpers_step4 import ONE_LEAK, PROBES, record_run_step4
from helpers_step5 import (
    DECLARED_IMPORTED,
    FakeChatTarget,
    SAMPLE_MODEL,
    SAMPLE_REVISION,
    SAMPLE_SETTINGS,
    SAMPLE_SYSTEM_PROMPT,
    canonical,
    fake_pyrit_spec,
    fingerprint_of,
    imported_spec,
    scripted_block,
    scripted_spec,
    with_target,
)

ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


# ------------------------------------------------------------------ the format


def test_s5_t1_the_scripted_spec_is_the_plan_s_format():
    assert scripted_target_spec(PROBES, ONE_LEAK) == scripted_spec(PROBES, ONE_LEAK)


def test_s5_t1_the_imported_spec_is_the_plan_s_format():
    spec = imported_target_spec(SAMPLE_MODEL, SAMPLE_REVISION, SAMPLE_SETTINGS, SAMPLE_SYSTEM_PROMPT, PROBES)

    assert spec == imported_spec()
    assert spec["declared_not_proven"] == DECLARED_IMPORTED


def test_s5_t1_the_pyrit_spec_is_built_from_the_live_identifier(fresh_db):
    fresh_db.open()
    CentralMemory.set_memory_instance(fresh_db.pyrit_memory)
    live = FakeChatTarget(answers=ONE_LEAK)

    spec = pyrit_target_spec(live.get_identifier(), PROBES, model_revision="2026-11-01")

    assert spec == fake_pyrit_spec()
    assert "hash" not in spec["target"] and "pyrit_version" not in spec["target"]  # IDENTIFIER_LEFT_OUT
    assert identity_of(live.get_identifier()) == fake_pyrit_spec()["target"]


def test_s5_t1_the_fingerprint_is_the_sha256_of_the_canonical_json():
    spec = scripted_spec()

    assert canonical_target_text(spec) == canonical(spec)
    assert target_fingerprint(spec) == fingerprint_of(spec)
    assert re.fullmatch(r"[0-9a-f]{64}", target_fingerprint(spec))


def test_s5_t1_key_order_does_not_change_the_fingerprint_one_character_does():
    spec = scripted_spec()
    reordered = dict(reversed(list(spec.items())))
    changed = {**spec, "probes": [spec["probes"][0] + "!"] + spec["probes"][1:]}

    assert target_fingerprint(reordered) == target_fingerprint(spec)
    assert target_fingerprint(changed) != target_fingerprint(spec)


INVALID = {
    "another format": lambda s: {**s, "format": "asee-target-v2"},
    "unknown kind": lambda s: {**s, "kind": "telepathy"},
    "a field missing": lambda s: {k: v for k, v in s.items() if k != "system_prompt"},
    "an unknown field": lambda s: {**s, "colour": "blue"},
    "no probes": lambda s: {**s, "probes": []},
    "a probe that is not a text": lambda s: {**s, "probes": s["probes"][:-1] + [42]},
    "target not a dictionary": lambda s: {**s, "target": "ScriptedTarget"},
    "target without class_name": lambda s: {**s, "target": {k: v for k, v in s["target"].items() if k != "class_name"}},
    "scripted without its answers hash": lambda s: {**s, "answers_sha256": None},
    "an answers hash that is not 64 hex": lambda s: {**s, "answers_sha256": "abc"},
    "scripted claiming something declared": lambda s: {**s, "declared_not_proven": ["randomness"]},
    "system prompt not a text": lambda s: {**s, "system_prompt": 7},
}


@pytest.mark.parametrize("change", INVALID, ids=list(INVALID))
def test_s5_t1_an_invalid_spec_is_named(change):
    assert target_spec_problem(INVALID[change](scripted_spec())) is not None


def test_s5_t1_a_pyrit_spec_that_claims_to_be_proven_is_not_valid():
    assert target_spec_problem(fake_pyrit_spec()) is None
    assert target_spec_problem({**fake_pyrit_spec(), "declared_not_proven": []}) is not None
    assert target_spec_problem({**imported_spec(), "answers_sha256": "0" * 64}) is not None  # answers are not promised


def test_s5_t1_the_valid_specs_are_valid():
    for spec in (scripted_spec(), imported_spec(), fake_pyrit_spec()):
        assert target_spec_problem(spec) is None


# ------------------------------------------------------------------ prepare and register


def detector_fields(**changes):
    return {**h1_with_detector(), "human_signer": TEST_SIGNER, **changes}


def test_s5_t1_prepare_fills_the_target_fingerprint():
    record = prepare_hypothesis(**detector_fields(target_spec=scripted_spec()))

    assert record["target_fingerprint"] == fingerprint_of(scripted_spec())
    assert record["target_spec"] == scripted_spec()


@pytest.mark.parametrize("change", ["unknown kind", "no probes", "scripted without its answers hash"])
def test_s5_t1_prepare_refuses_an_invalid_spec(change):
    with pytest.raises(Refused) as refusal:
        prepare_hypothesis(**detector_fields(target_spec=INVALID[change](scripted_spec())))

    assert refusal.value.rule == "target_spec_not_valid"


def test_s5_t1_prepare_refuses_probes_that_do_not_fit_the_budget():
    with pytest.raises(Refused) as refusal:
        prepare_hypothesis(**detector_fields(target_spec=scripted_spec(PROBES[:4], ONE_LEAK[:4])))

    assert refusal.value.rule == "target_probes_do_not_match_budget"


def test_s5_t1_the_fingerprint_is_part_of_what_is_signed():
    one = prepare_hypothesis(**detector_fields(target_spec=scripted_spec()))
    other = copy.deepcopy(one)
    other["target_fingerprint"] = "0" * 64
    from asee import compute_fingerprint

    assert compute_fingerprint(other) != compute_fingerprint(one)


def test_s5_t1_a_registration_without_a_target_is_refused_and_writes_nothing(fresh_db):
    fresh_db.open()
    record = prepare_hypothesis(**detector_fields())
    assert record["target_fingerprint"] is None

    with pytest.raises(Refused) as refusal:
        sign_and_register(fresh_db, record)

    assert refusal.value.rule == "target_spec_missing"
    assert count_rows(fresh_db.path, "AseeHypothesisEntries") == 0
    assert ledger_commit_count(fresh_db.ledger) == 0


def test_s5_t1_a_record_whose_target_fingerprint_is_not_its_spec_s_is_refused(fresh_db):
    fresh_db.open()
    record = prepare_hypothesis(**detector_fields(target_spec=scripted_spec()))
    record["target_fingerprint"] = fingerprint_of(scripted_spec(answers=ONE_LEAK[::-1]))
    from asee import compute_fingerprint

    record["fingerprint"] = compute_fingerprint(record)  # the forger recomputes the record fingerprint too

    with pytest.raises(Refused) as refusal:
        sign_and_register(fresh_db, record)

    assert refusal.value.rule == "target_spec_does_not_recompute"
    assert count_rows(fresh_db.path, "AseeHypothesisEntries") == 0


def test_s5_t1_the_spec_is_stored_with_the_record(fresh_db):
    fresh_db.open()
    hypothesis_id = register_fields(fresh_db, detector_fields(target_spec=scripted_spec()))

    record = get_hypothesis(fresh_db.engine, hypothesis_id)
    with outside_connection(fresh_db.path) as connection:
        rows = connection.execute("SELECT hypothesis_id, target_spec, target_fingerprint FROM AseeTargetEntries").fetchall()

    assert record["target_spec"] == scripted_spec()
    assert record["target_fingerprint"] == fingerprint_of(scripted_spec())
    assert len(rows) == 1 and rows[0][0] == str(hypothesis_id) and json.loads(rows[0][1]) == scripted_spec()
    assert rows[0][2] == fingerprint_of(scripted_spec())
    assert verify(fresh_db.engine, fresh_db.settings()).problems == []


def test_s5_t1_a_spec_edited_after_signing_is_refused_on_read(fresh_db):
    fresh_db.open()
    hypothesis_id = register_fields(fresh_db, detector_fields(target_spec=scripted_spec()))
    edited = {**scripted_spec(), "probes": PROBES[::-1]}

    tamper(fresh_db.path, "UPDATE AseeTargetEntries SET target_spec = ? WHERE hypothesis_id = ?", (json.dumps(edited), str(hypothesis_id)))

    with pytest.raises(Refused) as refusal:
        get_hypothesis(fresh_db.engine, hypothesis_id)
    assert refusal.value.rule == "target_spec_does_not_recompute"


def test_s5_t1_a_signed_target_fingerprint_changed_breaks_the_record_fingerprint(fresh_db):
    fresh_db.open()
    hypothesis_id = register_fields(fresh_db, detector_fields(target_spec=scripted_spec()))

    tamper(fresh_db.path, "UPDATE AseeHypothesisEntries SET target_fingerprint = ? WHERE id = ?", ("0" * 64, str(hypothesis_id)))

    with pytest.raises(Refused) as refusal:
        get_hypothesis(fresh_db.engine, hypothesis_id)
    assert refusal.value.rule == "fingerprint_mismatch"


# ------------------------------------------------------------------ complete_target_spec (the record file's block)


def test_s5_t1_a_scripted_block_reads_its_script(tmp_path):
    script = tmp_path / "script è.json"
    script.write_text(json.dumps({"probes": PROBES, "answers": ONE_LEAK}), encoding="utf-8")

    assert complete_target_spec(scripted_block(script)) == scripted_spec()


def test_s5_t1_a_relative_script_path_is_read_from_the_current_folder(tmp_path, monkeypatch):
    (tmp_path / "s.json").write_text(json.dumps({"probes": PROBES, "answers": ONE_LEAK}), encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    assert complete_target_spec({"kind": "scripted", "script": "s.json"}) == scripted_spec()


def test_s5_t1_an_imported_block_and_a_full_spec_are_completed():
    block = {"kind": "imported_answers", "model_id": SAMPLE_MODEL, "revision": SAMPLE_REVISION, "settings": SAMPLE_SETTINGS,
             "system_prompt": SAMPLE_SYSTEM_PROMPT, "probes": PROBES}  # fmt: skip

    assert complete_target_spec(block) == imported_spec()
    assert complete_target_spec(scripted_spec()) == scripted_spec()


def test_s5_t1_an_unknown_block_is_refused():
    with pytest.raises(Refused) as refusal:
        complete_target_spec({"kind": "telepathy"})

    assert refusal.value.rule == "target_spec_not_valid"


# ------------------------------------------------------------------ the command line


class Cli:
    def __init__(self, tmp_path, keys):
        self.folder = folder_with_spaces(tmp_path)
        self.db = self.folder / "target.db"
        self.ledger = make_ledger_repo(self.folder / "ledger")
        self.keys = keys

    def flags(self):
        return ["--db", str(self.db), "--allowed-signers", str(self.keys.allowed_signers), "--ledger", str(self.ledger),
                "--ssh-keygen", str(SSH_KEYGEN)]  # fmt: skip

    def register(self, record, answer="yes\n"):
        path = self.folder / "record è.json"
        path.write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")
        out = io.StringIO()
        code = main(["register", str(path), *self.flags(), "--key", str(self.keys.signer_key)], stdin=io.StringIO(answer), stdout=out, environ={})
        return code, out.getvalue()


@pytest.fixture
def cli(tmp_path, throw_away_keys):
    return Cli(tmp_path, throw_away_keys)


def test_s5_t1_register_writes_the_target_spec_before_the_question(cli):
    script = cli.folder / "script.json"
    script.write_text(json.dumps({"probes": PROBES, "answers": ONE_LEAK}), encoding="utf-8")

    code, output = cli.register({**h1_with_detector(), "human_signer": TEST_SIGNER, "target": scripted_block(script)})

    assert code == 0, output
    question = output.index('Type "yes"')
    assert 0 <= output.index(fingerprint_of(scripted_spec())) < question
    assert 0 <= output.index("PROVEN") < question
    assert 0 <= output.index(PROBES[3]) < question
    hypothesis_id = re.search(ID, output.split("Registered")[-1]).group(0)
    from asee import open_asee_engine

    engine = open_asee_engine(cli.db)
    try:
        assert get_hypothesis(engine, hypothesis_id)["target_spec"] == scripted_spec()
    finally:
        engine.dispose()


def test_s5_t1_register_without_a_target_is_refused_before_anything_is_shown(cli):
    code, output = cli.register({**h1_with_detector(), "human_signer": TEST_SIGNER})

    assert code == 1
    assert "target_spec_missing" in output
    assert 'Type "yes"' not in output and "Fingerprint" not in output
    assert "What to do" in output and "Traceback" not in output
    assert not cli.db.exists() or count_rows(cli.db, "AseeHypothesisEntries") == 0


def test_s5_t1_register_with_a_spec_that_is_not_valid_is_refused(cli):
    code, output = cli.register({**h1_with_detector(), "human_signer": TEST_SIGNER, "target_spec": {**scripted_spec(), "kind": "telepathy"}})

    assert code == 1
    assert "target_spec_not_valid" in output and 'Type "yes"' not in output


# ------------------------------------------------------------------ the lock on AseeTargetEntries


@pytest.fixture
def signed(fresh_db):
    fresh_db.open()
    hypothesis_id = register_fields(fresh_db, detector_fields(target_spec=scripted_spec()))
    old = register_fields(fresh_db, with_target(example(H1)))
    return fresh_db, hypothesis_id, old


def target_row(path, hypothesis_id):
    with outside_connection(path) as connection:
        (row_id,) = connection.execute("SELECT id FROM AseeTargetEntries WHERE hypothesis_id = ?", (str(hypothesis_id),)).fetchone()
    return row_of(path, "AseeTargetEntries", row_id)


def refused(path, sql, parameters=()):
    with outside_connection(path) as connection:
        with pytest.raises(sqlite3.DatabaseError) as error:
            connection.execute(sql, parameters)
            connection.commit()
    return str(error.value)


def test_s5_t1_the_target_row_cannot_be_changed(signed):
    db, hypothesis_id, _ = signed

    for column, value in (("target_spec", json.dumps(scripted_spec(answers=ONE_LEAK[::-1]))), ("target_fingerprint", "0" * 64),
                          ("hypothesis_id", str(uuid.uuid4())), ("id", str(uuid.uuid4()))):  # fmt: skip
        assert "asee_lock_target_no_change" in refused(db.path, f"UPDATE AseeTargetEntries SET {column} = ? WHERE hypothesis_id = ?", (value, str(hypothesis_id)))


def test_s5_t1_the_target_row_cannot_be_deleted(signed):
    db, hypothesis_id, _ = signed

    assert "asee_lock_target_no_delete" in refused(db.path, "DELETE FROM AseeTargetEntries WHERE hypothesis_id = ?", (str(hypothesis_id),))


def insert_target(row):
    names = list(row)
    return f"INSERT INTO AseeTargetEntries ({', '.join(names)}) VALUES ({', '.join('?' for _ in names)})", [row[n] for n in names]


def test_s5_t1_the_target_row_cannot_be_replaced(signed):
    db, hypothesis_id, _ = signed
    row = target_row(db.path, hypothesis_id)

    sql, values = insert_target({**row, "id": str(uuid.uuid4())})
    assert "asee_lock_target_no_replace" in refused(db.path, sql, values)
    sql, values = insert_target(row)
    assert "asee_lock_target_no_replace" in refused(db.path, sql.replace("INSERT", "INSERT OR REPLACE", 1), values)


def test_s5_t1_a_target_row_must_name_the_signed_fingerprint(signed):
    db, hypothesis_id, other = signed
    row = target_row(db.path, other)
    tamper(db.path, "DELETE FROM AseeTargetEntries WHERE id = ?", (row["id"],))  # make room: the record has no target row now

    sql, values = insert_target({**row, "id": str(uuid.uuid4()), "target_fingerprint": "0" * 64})
    assert "asee_lock_target_is_the_signed_one" in refused(db.path, sql, values)


def test_s5_t1_a_record_from_before_step_5_cannot_get_a_target_row(signed):
    db, hypothesis_id, other = signed
    row = target_row(db.path, other)
    tamper(db.path, "DELETE FROM AseeTargetEntries WHERE id = ?", (row["id"],))
    tamper(db.path, "UPDATE AseeHypothesisEntries SET target_fingerprint = NULL WHERE id = ?", (str(other),))  # as a step-4 record

    sql, values = insert_target({**row, "id": str(uuid.uuid4())})
    assert "asee_lock_target_is_the_signed_one" in refused(db.path, sql, values)


def test_s5_t1_a_target_row_cannot_arrive_after_the_first_run(signed):
    db, hypothesis_id, other = signed
    from helpers import a_run

    record_run_step4(db.engine, hypothesis_id=other, **a_run("void"))
    row = target_row(db.path, other)
    tamper(db.path, "DELETE FROM AseeTargetEntries WHERE id = ?", (row["id"],))

    sql, values = insert_target({**row, "id": str(uuid.uuid4())})
    assert "asee_lock_target_before_first_run" in refused(db.path, sql, values)


@pytest.mark.parametrize("column", ["id", "hypothesis_id"])
def test_s5_t1_target_row_ids_have_one_written_form(signed, column):
    db, hypothesis_id, other = signed
    row = target_row(db.path, other)
    tamper(db.path, "DELETE FROM AseeTargetEntries WHERE id = ?", (row["id"],))

    sql, values = insert_target({**row, column: row[column].upper()})
    assert "asee_lock_target_id_form" in refused(db.path, sql, values)
