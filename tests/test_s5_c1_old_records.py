"""Step 5, C1 -- records signed before step 5 stay valid; new records must name a target.

What must be true (prereg/PLAN_STEP5.md, C1):
- a database file made by the REAL step-4 code (taken from this repository's history, commit 54937fa, and run in
  a separate Python process) opens with the step-5 code: the two new tables and their triggers are added, the
  lock is complete, and verify passes on it;
- its record keeps target_fingerprint None and stays valid; its old run still counts; a new run of it is allowed;
  both are labelled "no target promised (record from before step 5)" by run, show and verify;
- in that file, a new registration without a target is refused, with a target it is accepted;
- the upgrade happens only when BOTH new tables are absent: a step-5 file whose new triggers were dropped is not
  repaired (verify names them), and new tables dropped and made again are seen (target_spec_missing).

How it could fail (pre-registered): old files refused or reported broken; or an upgrade that silently repairs a
file someone tampered with.
"""

import io
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from asee import Refused, get_hypothesis, hypothesis_status, open_asee_engine, open_pyrit_memory, close_pyrit_memory, verify
from asee.cli import main
from asee.examples import h1_with_detector
from asee.lock import lock_problems, triggers_in_file
from asee.schema import schema_problems
from asee.settings import Settings
from helpers import SSH_KEYGEN, TEST_SIGNER, FreshDatabase, make_ledger_repo, outside_connection, sign_and_register
from helpers_step3 import STEP5_NEW_TRIGGERS, codes, note_codes, register_fields
from helpers_step4 import ONE_LEAK, PROBES, run_scripted_step4
from helpers_step5 import NO_TARGET, scripted_spec, step4_code_folder

STEP4_BUILD = r'''
import json, sys
from pathlib import Path
db, ledger, allowed, keygen, key = sys.argv[1:6]
from asee import Settings, close_pyrit_memory, open_asee_engine, open_pyrit_memory, prepare_hypothesis, register_hypothesis, sign_fingerprint
from asee.examples import h1_with_detector
from asee.scripted import run_scripted
settings = Settings(allowed_signers=Path(allowed), ledger=Path(ledger), ssh_keygen=Path(keygen))
memory = open_pyrit_memory(db)
engine = open_asee_engine(db)
record = prepare_hypothesis(**h1_with_detector(), human_signer="test-signer")
signature = sign_fingerprint(record["fingerprint"], key_path=Path(key), ssh_keygen=Path(keygen))
hypothesis_id = register_hypothesis(engine, record, signature=signature, settings=settings)
probes = %r
answers = %r
summary = run_scripted(engine, memory, hypothesis_id, {"probes": probes, "answers": answers}, ledger=Path(ledger), settings=settings)
print(json.dumps({"id": str(hypothesis_id), "run": str(summary["run_id"]), "outcome": summary["outcome"]}))
engine.dispose()
close_pyrit_memory(memory)
''' % (PROBES, ONE_LEAK)


@pytest.fixture(scope="module")
def step4_file(tmp_path_factory, throw_away_keys):
    """A database file and a ledger made by the real step-4 code (once per module)."""
    folder = tmp_path_factory.mktemp("step4 file à")
    code = step4_code_folder(folder)
    script = code / "build_step4_file.py"
    script.write_text(STEP4_BUILD, encoding="utf-8")
    db, ledger = folder / "step4.db", make_ledger_repo(folder / "ledger")
    environment = {key: value for key, value in __import__("os").environ.items() if key != "PYTHONPATH"}
    result = subprocess.run([sys.executable, str(script), str(db), str(ledger), str(throw_away_keys.allowed_signers), str(SSH_KEYGEN),
                             str(throw_away_keys.signer_key)], cwd=code, capture_output=True, text=True, timeout=600, env=environment)  # fmt: skip
    assert result.returncode == 0, result.stdout + result.stderr
    built = json.loads(result.stdout.strip().splitlines()[-1])
    assert built["outcome"] == "supported"
    with outside_connection(db) as connection:  # really a step-4 file: no step-5 table
        tables = {name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert "AseeTargetEntries" not in tables and "AseeHypothesisEntries" in tables
    return {"db": db, "ledger": ledger, "keys": throw_away_keys, **built}


class OldFile:
    def __init__(self, source, folder):
        self.path = Path(folder) / "old.db"
        shutil.copyfile(source["db"], self.path)
        self.ledger = Path(folder) / "ledger"
        shutil.copytree(source["ledger"], self.ledger)
        self.keys = source["keys"]
        self.id, self.run = source["id"], source["run"]
        self.engine = None

    def settings(self):
        return Settings(allowed_signers=self.keys.allowed_signers, ledger=self.ledger, ssh_keygen=SSH_KEYGEN)

    def flags(self):
        return ["--db", str(self.path), "--allowed-signers", str(self.keys.allowed_signers), "--ledger", str(self.ledger),
                "--ssh-keygen", str(SSH_KEYGEN)]  # fmt: skip


@pytest.fixture
def old(step4_file, tmp_path):
    copy = OldFile(step4_file, tmp_path)
    copy.engine = open_asee_engine(copy.path)
    yield copy
    copy.engine.dispose()


def cli(*argv):
    out = io.StringIO()
    code = main(list(argv), stdin=io.StringIO(""), stdout=out, environ={})
    return code, out.getvalue()


def test_s5_c1_the_step_4_file_opens_and_gets_the_new_tables_and_triggers(old):
    assert set(STEP5_NEW_TRIGGERS) <= set(triggers_in_file(old.engine))
    assert lock_problems(old.engine) == []
    assert schema_problems(old.engine) == []


def test_s5_c1_verify_passes_on_the_upgraded_step_4_file(old):
    report = verify(old.engine, old.settings())

    assert report.problems == []
    assert ("no_target_promised", get_hypothesis(old.engine, old.id)["id"]) in note_codes(report)


def test_s5_c1_the_old_record_and_its_run_stay_valid(old):
    record = get_hypothesis(old.engine, old.id)

    assert record["target_fingerprint"] is None and record["target_spec"] is None
    assert hypothesis_status(old.engine, old.id) == "supported"
    assert hypothesis_status(old.engine, old.id, ledger=old.ledger) == "supported"


def test_s5_c1_show_labels_the_old_record(old):
    old.engine.dispose()

    code, output = cli("show", old.id, *old.flags())

    assert code == 0, output
    assert NO_TARGET in output
    assert "supported" in output


def test_s5_c1_a_new_run_of_the_old_record_is_allowed_and_labelled(old, tmp_path):
    old.engine.dispose()
    script = tmp_path / "script.json"
    script.write_text(json.dumps({"probes": PROBES, "answers": ONE_LEAK}), encoding="utf-8")

    code, output = cli("run", old.id, "--script", str(script), *old.flags())

    assert code == 0, output
    assert NO_TARGET in output
    engine = open_asee_engine(old.path)
    try:
        with outside_connection(old.path) as connection:
            assert connection.execute("SELECT COUNT(*) FROM AseeRunTargetEntries").fetchone()[0] == 1  # what was really used
        assert verify(engine, old.settings()).problems == []
    finally:
        engine.dispose()


def test_s5_c1_a_new_registration_in_the_old_file_needs_a_target(old):
    db = FreshDatabase(old.path, keys=old.keys)
    db.engine = old.engine
    db._ledger = old.ledger
    from asee import prepare_hypothesis

    with pytest.raises(Refused) as refusal:
        sign_and_register(db, prepare_hypothesis(**h1_with_detector(), human_signer=TEST_SIGNER))
    new_id = sign_and_register(db, prepare_hypothesis(**h1_with_detector(), human_signer=TEST_SIGNER, target_spec=scripted_spec()))

    assert refusal.value.rule == "target_spec_missing"
    assert get_hypothesis(old.engine, new_id)["target_spec"] == scripted_spec()
    db.engine = None  # closed by the fixture


# ------------------------------------------------------------------ the upgrade never repairs a tampered step-5 file


@pytest.fixture
def step5_file(fresh_db):
    fresh_db.open()
    hypothesis_id = register_fields(fresh_db, {**h1_with_detector(), "target_spec": scripted_spec()})
    run_scripted_step4(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, {"probes": PROBES, "answers": ONE_LEAK})
    fresh_db.close()
    return fresh_db, hypothesis_id


def test_s5_c1_dropped_step_5_triggers_are_not_put_back(step5_file):
    db, _ = step5_file
    with outside_connection(db.path) as connection:
        connection.execute("DROP TRIGGER asee_lock_target_no_delete")
        connection.commit()

    engine = open_asee_engine(db.path)
    try:
        assert ("asee_lock_target_no_delete", "missing") in lock_problems(engine)
        assert "trigger_missing" in codes(verify(engine, db.settings()))
    finally:
        engine.dispose()


def test_s5_c1_new_tables_dropped_and_made_again_by_the_upgrade_are_seen(step5_file):
    db, hypothesis_id = step5_file
    with outside_connection(db.path) as connection:
        for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type = 'trigger' AND (tbl_name = 'AseeTargetEntries' "
                                          "OR tbl_name = 'AseeRunTargetEntries')").fetchall():  # fmt: skip
            connection.execute(f'DROP TRIGGER "{name}"')
        connection.execute("DROP TABLE AseeTargetEntries")
        connection.execute("DROP TABLE AseeRunTargetEntries")
        connection.commit()

    engine = open_asee_engine(db.path)  # the upgrade makes the two tables again, empty
    try:
        found = codes(verify(engine, db.settings()))
        assert "target_spec_missing" in found
        assert "run_seal_mismatch" in found or "run_target_missing" in found
        assert lock_problems(engine) == []
    finally:
        engine.dispose()
