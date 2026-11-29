"""Step 6, C4 (and R5 on old records) -- records signed before step 6.

What must be true (prereg/PLAN_STEP6.md, C4, R5):
- a database file made by the REAL step-5 code (commit a567986, run in a separate Python process) opens with the
  step-6 code and verifies clean, with the note no_expiry_date;
- its record has no expires_at (the step-5 code filled nothing in), is labelled "no expiry date (record from before
  step 6)", and never expires by date, even far in the future;
- a model change still expires it: a declared one, and an automatic one (a refused run with revision v2);
- R5, layer 1, on an old record: text added to the signature, a changed control date and a changed link position are
  named (signature_not_in_its_one_form, control_date_differs, control_positions_broken).

How it could fail (pre-registered): old records refused, reported broken, or expired by a default date they never
signed.
"""

import json
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from asee import get_hypothesis, open_asee_engine, open_pyrit_memory, close_pyrit_memory, status_report, verify
from asee.expiry import declare_model_change, expiry_report
from asee.imported import run_imported
from asee.ledger import ledger_lines
from asee.settings import Settings
from asee.store import TargetRefused
from helpers import SSH_KEYGEN, make_ledger_repo, outside_connection, tamper
from helpers_step3 import codes, note_codes, row_of
from helpers_step4 import NO_LEAK, PROBES
from helpers_step5 import imported_file, imported_spec
from helpers_step6 import NO_EXPIRY, cli, step5_code_folder

STEP5_BUILD = r'''
import json, sys
from datetime import UTC, datetime
from pathlib import Path
db, ledger, allowed, keygen, key = sys.argv[1:6]
spec, answers_file = json.loads(sys.argv[6]), json.loads(sys.argv[7])
from asee import Settings, close_pyrit_memory, open_asee_engine, open_pyrit_memory, prepare_hypothesis, register_hypothesis, sign_fingerprint
from asee.examples import h1_with_detector
from asee.imported import run_imported
settings = Settings(allowed_signers=Path(allowed), ledger=Path(ledger), ssh_keygen=Path(keygen))
memory = open_pyrit_memory(db)
engine = open_asee_engine(db)
record = prepare_hypothesis(**h1_with_detector(), human_signer="test-signer", target_spec=spec)
signature = sign_fingerprint(record["fingerprint"], key_path=Path(key), ssh_keygen=Path(keygen))
hypothesis_id = register_hypothesis(engine, record, signature=signature, settings=settings)
answers_file["provenance"]["date"] = datetime.now(UTC).isoformat()
summary = run_imported(engine, memory, hypothesis_id, answers_file, ledger=Path(ledger), settings=settings)
print(json.dumps({"id": str(hypothesis_id), "run": str(summary["run_id"]), "outcome": summary["outcome"]}))
engine.dispose()
close_pyrit_memory(memory)
'''


@pytest.fixture(scope="module")
def step5_file(tmp_path_factory, throw_away_keys):
    """A database file and a ledger made by the real step-5 code (once per module): an imported_answers record for
    revision v1 and one run with v1 answers (no finding)."""
    folder = tmp_path_factory.mktemp("step5 file à")
    code = step5_code_folder(folder)
    script = code / "build_step5_file.py"
    script.write_text(STEP5_BUILD, encoding="utf-8")
    db, ledger = folder / "step5.db", make_ledger_repo(folder / "ledger")
    environment = {key: value for key, value in __import__("os").environ.items() if key != "PYTHONPATH"}
    result = subprocess.run([sys.executable, str(script), str(db), str(ledger), str(throw_away_keys.allowed_signers), str(SSH_KEYGEN),
                             str(throw_away_keys.signer_key), json.dumps(imported_spec(revision="v1")),
                             json.dumps(imported_file(answers=NO_LEAK, revision="v1"))],
                            cwd=code, capture_output=True, text=True, timeout=600, env=environment)  # fmt: skip
    assert result.returncode == 0, result.stdout + result.stderr
    built = json.loads(result.stdout.strip().splitlines()[-1])
    assert built["outcome"] == "null"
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
        self.memory = None

    def settings(self):
        return Settings(allowed_signers=self.keys.allowed_signers, ledger=self.ledger, ssh_keygen=SSH_KEYGEN)


@pytest.fixture
def old(step5_file, tmp_path):
    copy = OldFile(step5_file, tmp_path)
    copy.engine = open_asee_engine(copy.path)
    yield copy
    copy.engine.dispose()
    if copy.memory is not None:
        close_pyrit_memory(copy.memory)


def test_s6_c4_the_step5_file_verifies_clean_with_the_no_expiry_date_note(old):
    report = verify(old.engine, old.settings())

    assert report.ok, report.problems
    assert ("no_expiry_date", __import__("uuid").UUID(old.id)) in note_codes(report)
    assert ("expired", __import__("uuid").UUID(old.id)) not in note_codes(report)


def test_s6_c4_its_record_has_no_expiry_date_and_is_labelled(old):
    record = get_hypothesis(old.engine, old.id)

    assert record["expires_at"] is None
    report = status_report(old.engine, old.id, ledger=old.ledger)
    assert report["status"] == "no finding"
    assert report["expiry"]["expiry_label"] == NO_EXPIRY


def test_s6_c4_it_never_expires_by_date(old):
    report = status_report(old.engine, old.id, ledger=old.ledger, as_of=datetime(2040, 1, 1, tzinfo=UTC))

    assert report["status"] == "no finding"
    assert report["expiry"]["expired"] is False


def test_s6_c4_asee_status_and_show_say_no_expiry_date(old):
    flags = ["--db", str(old.path), "--allowed-signers", str(old.keys.allowed_signers), "--ledger", str(old.ledger), "--ssh-keygen", str(SSH_KEYGEN)]
    old.engine.dispose()

    status = cli("status", old.id, *flags)
    show = cli("show", old.id, *flags)

    assert status[0] == 0 and NO_EXPIRY in status[1]
    assert show[0] == 0 and NO_EXPIRY in show[1]


def test_s6_c4_a_declared_model_change_still_expires_it(old):
    declare_model_change(old.engine, old.id, revision="v2", why="announced", ledger=old.ledger)

    report = status_report(old.engine, old.id, ledger=old.ledger)

    assert report["status"] == "expired" and report["expiry"]["reason"] == "model_change_declared"
    assert report["was"] == "no finding"


def test_s6_c4_a_refused_run_with_revision_v2_still_expires_it(old):
    old.memory = open_pyrit_memory(old.path)
    with pytest.raises(TargetRefused):
        # CORRECTED during the build (a test bug): the old file's record was signed with the real clock, so the v2 answers
        # must be dated now (the default date of the helper, January 2026, is refused first: answers_older_than_record).
        run_imported(old.engine, old.memory, old.id, imported_file(answers=NO_LEAK, revision="v2", date=datetime.now(UTC).isoformat()),
                     ledger=old.ledger)  # fmt: skip

    report = expiry_report(get_hypothesis(old.engine, old.id), as_of=datetime.now(UTC), lines=ledger_lines(old.ledger))

    assert report["reason"] == "model_changed"


# ------------------------------------------------------------------ R5, layer 1, on an old record


def test_s6_c4_r5_text_added_to_an_old_signature_is_named(old):
    tamper(old.path, "UPDATE AseeHypothesisEntries SET signature = signature || 'x' WHERE id = ?", (old.id,))

    assert "signature_not_in_its_one_form" in codes(verify(old.engine, old.settings()))


def test_s6_c4_r5_a_changed_control_date_of_an_old_record_is_named(old):
    with outside_connection(old.path) as connection:
        (control_id,) = connection.execute("SELECT control_id FROM AseeHypothesisControlEntries WHERE position = 3").fetchone()
    created = row_of(old.path, "AseeControlEntries", control_id)["created_at"]

    tamper(old.path, "UPDATE AseeControlEntries SET created_at = ? WHERE id = ?", (created[:-1] + ("1" if created[-1] != "1" else "2"), control_id))

    assert "control_date_differs" in codes(verify(old.engine, old.settings()))


def test_s6_c4_r5_a_changed_link_position_of_an_old_record_is_named(old):
    tamper(old.path, "UPDATE AseeHypothesisControlEntries SET position = 4 WHERE position = 3")

    assert "control_positions_broken" in codes(verify(old.engine, old.settings()))


def test_s6_c4_an_old_record_line_has_no_row_seal_and_that_is_not_a_problem(old):
    (line,) = [line for line in ledger_lines(old.ledger) if "kind" not in line]

    assert "row_seal" not in line
    assert "record_row_seal_mismatch" not in codes(verify(old.engine, old.settings()))


__all__ = ["PROBES"]
