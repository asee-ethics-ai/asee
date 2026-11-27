"""Step 5: tests ADDED during the build, after break-it (prereg/break_it_results_step5.tsv), each seen to fail on its
break first (prereg/step5_added_tests_failing_output.txt).

Rows that stayed green on the first pass:
- R1-missing_runs: a run the ledger lists but the file lost did not, ALONE, put the record "in doubt" in any test
  (every pre-registered case also had a run without its ledger line);
- R1-scores: the read-side check of a run's outcome against its own scores was hidden by the target check (the
  swapped run of the failing case had no run-target row);
- R1-target_read: no test looked at the STATUS of a run whose run-target row names another target (verify's tests did);
- CMP-text_not_value: values compared as Python values (0 == 0.0) instead of their canonical text; every test used
  values that differ either way. 0 and 0.0 give two different target fingerprints, so the comparison must say they
  differ (otherwise the lock, not the check, would stop the run, with a database error instead of a plain refusal).
"""

import json

import pytest

from asee import Refused, hypothesis_status
from asee.examples import H1, h1_with_detector
from helpers import a_run, tamper
from helpers_step3 import Master, register_fields
from helpers_step4 import ONE_LEAK, PROBES, record_run_step4, run_scripted_step4
from helpers_step5 import IN_DOUBT, fake_pyrit_spec, fingerprint_of, scripted_spec, swap_run


def build(db):
    hypothesis_id = register_fields(db, {**h1_with_detector(), "target_spec": scripted_spec()})
    summary = run_scripted_step4(db.engine, db.pyrit_memory, hypothesis_id, {"probes": PROBES, "answers": ONE_LEAK})
    return {"H": hypothesis_id, "run": summary["run_id"]}


@pytest.fixture(scope="module")
def master(tmp_path_factory, throw_away_keys):
    return Master(tmp_path_factory.mktemp("added5_master"), throw_away_keys, build)


@pytest.fixture
def lab(master, tmp_path):
    copy = master.copy(tmp_path)
    copy.open()
    yield copy
    copy.close()


def test_added_s5_a_run_deleted_from_the_file_alone_puts_the_record_in_doubt(lab):
    """Break-it row R1-missing_runs: every run left in the file matches the ledger, but the ledger lists one more."""
    for table, column in (("AseeRunTargetEntries", "run_id"), ("AseeControlResultEntries", "run_id"), ("AseeRunEntries", "id")):
        tamper(lab.path, f"DELETE FROM {table} WHERE {column} = ?", (str(lab.ids["run"]),))
    tamper(lab.path, "UPDATE AseeHypothesisEntries SET first_run_at = NULL WHERE id = ?", (str(lab.ids["H"]),))

    assert hypothesis_status(lab.engine, lab.ids["H"]) == "open"  # without the ledger: nothing seems wrong
    assert hypothesis_status(lab.engine, lab.ids["H"], ledger=lab.ledger) == IN_DOUBT


def test_added_s5_a_swap_with_its_target_row_copied_is_still_not_a_clean_report_without_the_ledger(lab):
    """Break-it row R1-scores: the swapped 'null' run has its (signed) target row, so only its scores tell."""
    swap_run(lab.path, lab.ids["run"], copy_target=True)

    assert hypothesis_status(lab.engine, lab.ids["H"]) != "no finding"


def test_added_s5_status_does_not_count_a_run_whose_target_row_names_another_target(lab):
    """Break-it row R1-target_read: the run's target row is replaced (lock off) by another valid target."""
    other = scripted_spec(answers=ONE_LEAK[::-1])
    tamper(lab.path, "UPDATE AseeRunTargetEntries SET target_spec = ?, target_fingerprint = ? WHERE run_id = ?",
           (json.dumps(other), fingerprint_of(other), str(lab.ids["run"])))  # fmt: skip

    assert hypothesis_status(lab.engine, lab.ids["H"]) == "open"


def test_added_s5_zero_and_zero_point_zero_are_two_targets_and_the_refusal_says_so(fresh_db):
    """Break-it row CMP-text_not_value."""
    fresh_db.open()
    hypothesis_id = register_fields(fresh_db, {**h1_with_detector(), "oracle_spec": H1["oracle_spec"], "target_spec": fake_pyrit_spec()})
    used = {**fake_pyrit_spec(), "target": {**fake_pyrit_spec()["target"], "temperature": 0}}  # 0, not 0.0
    assert fingerprint_of(used) != fingerprint_of(fake_pyrit_spec())

    with pytest.raises(Refused) as refusal:
        record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, **a_run("void"), target_spec=used)

    assert refusal.value.rule == "target_not_the_signed_one"
    assert [name for name, _, _ in refusal.value.differences] == ["target.temperature"]
