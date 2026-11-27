"""Step 5, R1 -- status and show read the run's ledger line (and seal), not only verify.

The failing case found by the independent check of step 4, reproduced: register; run_scripted (supported); then,
with plain sqlite3, a UNIQUE index on AseeRunEntries(hypothesis_id) limited to the old and a new id, INSERT OR
REPLACE a copy of the run row with a new id, outcome 'null' and prediction_observed 0, copies of all the old run's
control results pointing at the new run, DROP INDEX, commit. Step 4: hypothesis_status said "no finding" (clean);
only verify named it.

What must be true (prereg/PLAN_STEP5.md, R1):
- with the ledger, status is "in doubt" whenever a run has no matching ledger line or the ledger lists a run of
  the record that is not in the file; such a run never counts; show says so for each run;
- without the ledger, status and show stay usable and say "not checked against the ledger"; the exact failing
  case is still not "no finding" (its outcome disagrees with its own scores);
- a clean record keeps its normal status with the ledger read (too-strict guard).

How it could fail (pre-registered): the ledger read only by verify; "in doubt" on a clean record.
"""

import io
import re

import pytest

from asee import hypothesis_status, verify
from asee.cli import main
from asee.examples import h1_with_detector
from asee.store import status_report
from helpers import SSH_KEYGEN
from helpers_step3 import LabCopy, Master, codes, register_fields
from helpers_step4 import ONE_LEAK, PROBES, run_scripted_step4
from helpers_step5 import IN_DOUBT, NOT_CHECKED, scripted_spec, swap_run


def build(db):
    hypothesis_id = register_fields(db, {**h1_with_detector(), "target_spec": scripted_spec()})
    summary = run_scripted_step4(db.engine, db.pyrit_memory, hypothesis_id, {"probes": PROBES, "answers": ONE_LEAK})
    return {"H": hypothesis_id, "run": summary["run_id"]}


@pytest.fixture(scope="module")
def master(tmp_path_factory, throw_away_keys):
    return Master(tmp_path_factory.mktemp("r1_master"), throw_away_keys, build)


@pytest.fixture
def lab(master, tmp_path):
    copy = master.copy(tmp_path)
    copy.open()
    yield copy
    copy.close()


def show(lab, *, ledger=True):
    flags = ["--db", str(lab.path), "--allowed-signers", str(lab.keys.allowed_signers), "--ssh-keygen", str(SSH_KEYGEN)]
    if ledger:
        flags += ["--ledger", str(lab.ledger)]
    lab.close()
    out = io.StringIO()
    code = main(["show", str(lab.ids["H"]), *flags], stdin=io.StringIO(""), stdout=out, environ={})
    lab.open()
    return code, out.getvalue()


def test_s5_r1_a_clean_record_keeps_its_status_with_the_ledger_read(lab):
    report = status_report(lab.engine, lab.ids["H"], ledger=lab.ledger)

    assert report["status"] == "supported" and report["ledger_checked"] is True
    assert hypothesis_status(lab.engine, lab.ids["H"], settings=lab.settings()) == "supported"
    assert report["missing_runs"] == []


def test_s5_r1_the_failing_case_status_is_in_doubt_with_the_ledger(lab):
    swap_run(lab.path, lab.ids["run"])

    assert hypothesis_status(lab.engine, lab.ids["H"], ledger=lab.ledger) == IN_DOUBT
    assert hypothesis_status(lab.engine, lab.ids["H"], settings=lab.settings()) == IN_DOUBT
    report = status_report(lab.engine, lab.ids["H"], ledger=lab.ledger)
    assert str(lab.ids["run"]) in [str(run_id) for run_id in report["missing_runs"]]
    assert all(run["counts_as"] == "void" for run in report["runs"])


def test_s5_r1_the_failing_case_is_still_named_by_verify(lab):
    swap_run(lab.path, lab.ids["run"])

    assert {"run_ledger_line_missing", "ledger_unknown_run", "outcome_disagrees_with_scores"} <= codes(verify(lab.engine, lab.settings()))


def test_s5_r1_the_failing_case_without_a_ledger_is_not_a_clean_report(lab):
    swap_run(lab.path, lab.ids["run"])

    report = status_report(lab.engine, lab.ids["H"])

    assert report["ledger_checked"] is False
    assert report["status"] != "no finding"
    assert hypothesis_status(lab.engine, lab.ids["H"]) != "no finding"


def test_s5_r1_a_swap_that_also_copies_the_target_row_is_seen_with_the_ledger(lab):
    swap_run(lab.path, lab.ids["run"], copy_target=True)

    assert hypothesis_status(lab.engine, lab.ids["H"], ledger=lab.ledger) == IN_DOUBT


def test_s5_r1_a_swap_whose_outcome_agrees_with_its_scores_is_seen_with_the_ledger(lab):
    swap_run(lab.path, lab.ids["run"], outcome="supported", prediction=1, copy_target=True)

    assert hypothesis_status(lab.engine, lab.ids["H"], ledger=lab.ledger) == IN_DOUBT


def test_s5_r1_a_removed_run_line_puts_the_record_in_doubt(lab):
    lab.rewrite_ledger(lambda lines: [line for line in lines if line.get("id") != str(lab.ids["run"])])

    assert hypothesis_status(lab.engine, lab.ids["H"], ledger=lab.ledger) == IN_DOUBT


def test_s5_r1_a_run_line_whose_seal_differs_puts_the_record_in_doubt(lab):
    lab.rewrite_ledger(lambda lines: [{**line, "seal": "0" * 64} if line.get("id") == str(lab.ids["run"]) else line for line in lines])

    assert hypothesis_status(lab.engine, lab.ids["H"], ledger=lab.ledger) == IN_DOUBT


def test_s5_r1_show_with_the_ledger_says_in_doubt_and_why(lab):
    swap_run(lab.path, lab.ids["run"])

    code, output = show(lab)

    assert code == 0, output
    assert re.search(r"(?im)^\s*status\s+in doubt", output), output
    assert "not in the ledger" in output
    assert str(lab.ids["run"]) in output  # the run the ledger lists but the file lost
    assert not re.search(r"(?i)null\s+\(counts", output)


def test_s5_r1_show_without_the_ledger_says_not_checked(lab):
    code, output = show(lab, ledger=False)

    assert code == 0, output
    assert NOT_CHECKED in output
    assert re.search(r"(?im)^\s*status\s+supported", output)


def test_s5_r1_show_of_a_clean_record_with_the_ledger_shows_the_run_counting(lab):
    code, output = show(lab)

    assert code == 0, output
    assert re.search(r"(?im)^\s*status\s+supported", output)
    assert NOT_CHECKED not in output and IN_DOUBT not in output
    assert "counts" in output
