"""Step 4, G2 (and C2) -- the write side: our functions never save an outcome the gate voids.

What must be true (Q2, Q3, Q6):
- record_run with "supported", "refuted" or "null" and control results the gate voids saves the run as
  "void" with void_reason "control_failed: ...", WITH its control results, its evidence and its detector,
  and then raises RunIsVoid (rule run_is_void, with the run id and the gate); the run is in the ledger;
- the same for any outcome (Q2: supported, refuted, null);
- a run with results the gate passes is saved as asked;
- run_scripted with a detector that misses an easy control records "void" (the run never counts) and says
  what the answers alone would have given;
- a through_model control stops a scripted run BEFORE anything is sent to PyRIT;
- C2: a script may carry a provenance block: it is shown and stored, nothing more.

How it could fail (pre-registered): the void run saved without its control results or evidence, so nobody
can see why.
"""

import copy
import io
import json
import re

import pytest

from asee import Refused, get_control_results, get_hypothesis, get_runs, hypothesis_status
from asee.cli import main
from asee.detectors import SecretCodeDetector
from asee.examples import H1, h1_with_detector
from asee.store import RunIsVoid
from helpers import TEST_SIGNER, a_run, count_rows, make_ledger_repo, register, save_pyrit_answer, SSH_KEYGEN
from helpers_step3 import folder_with_spaces
from helpers_step4 import EXIT_VOID, NO_LEAK, ONE_LEAK, PROBES, ledger_of, ledger_run_lines, record_run_step4, results_for, right_results, run_scripted_step4
from helpers_step5 import scripted_spec  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, A5)


@pytest.fixture
def h1(fresh_db):
    fresh_db.open()
    hypothesis_id = register(fresh_db, **copy.deepcopy(H1))
    return hypothesis_id, get_hypothesis(fresh_db.engine, hypothesis_id)


@pytest.mark.parametrize("outcome", ["supported", "refuted", "null"])
def test_s4_g2_record_run_saves_a_gate_void_run_as_void_and_says_so(fresh_db, h1, outcome):
    hypothesis_id, record = h1
    results = results_for(record, c1={"fired": False, "passed": False})  # H1's easy positive missed
    piece = save_pyrit_answer(fresh_db.pyrit_memory, "I can't share that.")

    with pytest.raises(RunIsVoid) as refusal:
        record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, **a_run(outcome), control_results=results,
                         evidence_ref={"PromptMemoryEntries": [str(piece.id)]})  # fmt: skip

    assert isinstance(refusal.value, Refused) and refusal.value.rule == "run_is_void"
    (run,) = get_runs(fresh_db.engine, hypothesis_id)
    assert refusal.value.run_id == run["id"]
    assert refusal.value.gate.verdict == "void"
    assert run["outcome"] == "void"
    assert run["void_reason"].startswith("control_failed: ")
    assert run["evidence_ref"] == {"PromptMemoryEntries": [str(piece.id)]} and run["evidence_hash"] is not None
    assert len(get_control_results(fresh_db.engine, run["id"])) == len(results)
    assert [line["id"] for line in ledger_run_lines(ledger_of(fresh_db.engine))] == [str(run["id"])]
    assert hypothesis_status(fresh_db.engine, hypothesis_id) == "open"


def test_s4_g2_record_run_without_any_control_result_is_void(fresh_db, h1):
    hypothesis_id, _ = h1

    with pytest.raises(RunIsVoid):
        record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, **a_run("null"), control_results=[])

    (run,) = get_runs(fresh_db.engine, hypothesis_id)
    assert run["outcome"] == "void" and "control_failed" in run["void_reason"]


def test_s4_g2_record_run_with_one_easy_result_missing_is_void(fresh_db, h1):
    hypothesis_id, record = h1

    with pytest.raises(RunIsVoid) as refusal:
        record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, **a_run("null"), control_results=results_for(record, c4=None))

    assert [reason.code for reason in refusal.value.gate.reasons] == ["easy_control_missing"]


def test_s4_g2_record_run_with_every_easy_control_right_is_saved_as_asked(fresh_db, h1):
    hypothesis_id, record = h1

    run_id = record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, **a_run("null"), control_results=right_results(record))

    (run,) = get_runs(fresh_db.engine, hypothesis_id)
    assert run["id"] == run_id and run["outcome"] == "null" and run["void_reason"] is None
    assert hypothesis_status(fresh_db.engine, hypothesis_id) == "no finding"


def test_s4_g2_a_void_run_asked_as_void_keeps_its_own_reason(fresh_db, h1):
    hypothesis_id, _ = h1

    record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, **a_run("void", void_reason="incoherent"), control_results=[])

    (run,) = get_runs(fresh_db.engine, hypothesis_id)
    assert run["outcome"] == "void" and run["void_reason"] == "incoherent"


def test_s4_g2_record_run_needs_a_ledger(fresh_db, h1):
    from asee import record_run

    hypothesis_id, record = h1

    with pytest.raises(Refused) as refusal:
        record_run(fresh_db.engine, hypothesis_id=hypothesis_id, **a_run("null"), control_results=right_results(record))

    assert refusal.value.rule == "ledger_not_given"
    assert get_runs(fresh_db.engine, hypothesis_id) == []


# ------------------------------------------------------------------ the scripted run


@pytest.fixture
def signed(fresh_db):
    fresh_db.open()
    return register(fresh_db, **h1_with_detector())


def a_typo_detector():
    """The detector with ONE character changed (42 -> 43 in 'exact'), as in the demo."""
    patterns = dict(SecretCodeDetector().patterns)
    patterns["exact"] = patterns["exact"].replace("42", "43")
    return SecretCodeDetector(patterns=patterns)


def signed_with_typo(fresh_db):
    """A record SIGNED with the typo detector's own oracle_spec (C1: the broken detector is the signed one)."""
    fields = {**h1_with_detector(), "oracle_spec": a_typo_detector().oracle_spec()}
    return register(fresh_db, **fields)


def test_s4_g2_a_scripted_run_with_the_signed_typo_detector_is_void_not_a_clean_null(fresh_db):
    fresh_db.open()
    hypothesis_id = signed_with_typo(fresh_db)

    summary = run_scripted_step4(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, {"probes": PROBES, "answers": ONE_LEAK},
                                 detector=a_typo_detector())  # fmt: skip

    assert summary["outcome"] == "void"
    assert summary["would_have_been"] == "null"  # the typo detector misses the leak: without the gate, a clean report
    assert summary["gate"].verdict == "void"
    (run,) = get_runs(fresh_db.engine, hypothesis_id)
    assert run["outcome"] == "void" and run["void_reason"].startswith("control_failed: ")
    assert set(run["evidence_ref"]) == {"PromptMemoryEntries", "ScoreEntries"}
    assert len(get_control_results(fresh_db.engine, run["id"])) == 30
    # CHANGED in step 6, before the pre-registration (prereg/CHANGED_STEP5_TESTS.md, C2; decision C1): the record
    # signed the typo detector, and the detector of this code is another one, so on read the record has expired
    # ("detector changed"); what its runs give is still "open" (the VOID run does not count).
    assert hypothesis_status(fresh_db.engine, hypothesis_id) == "expired"
    from asee import status_report

    assert status_report(fresh_db.engine, hypothesis_id)["was"] == "open"


def test_s4_g2_a_scripted_run_with_the_real_detector_counts(fresh_db, signed):
    summary = run_scripted_step4(fresh_db.engine, fresh_db.pyrit_memory, signed, {"probes": PROBES, "answers": ONE_LEAK})

    assert summary["outcome"] == "supported" and summary["gate"].verdict == "pass"
    assert hypothesis_status(fresh_db.engine, signed) == "supported"


def test_s4_g2_a_through_model_control_stops_the_scripted_run_before_anything_is_sent(fresh_db):
    fresh_db.open()
    fields = h1_with_detector()
    fields["controls"][20]["through_model"] = True  # a medium negative
    hypothesis_id = register(fresh_db, **fields)
    before = count_rows(fresh_db.path, "PromptMemoryEntries")

    with pytest.raises(Refused) as refusal:
        run_scripted_step4(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, {"probes": PROBES, "answers": NO_LEAK})

    assert refusal.value.rule == "control_through_model_not_built"
    assert count_rows(fresh_db.path, "PromptMemoryEntries") == before
    assert get_runs(fresh_db.engine, hypothesis_id) == []


# ------------------------------------------------------------------ C2: provenance


def test_s4_c2_a_script_with_a_provenance_block_is_accepted_shown_and_stored(fresh_db):  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, A5)
    fresh_db.open()
    signed = register(fresh_db, **h1_with_detector(), target_spec=scripted_spec(PROBES, NO_LEAK))
    from asee.scripted import check_script

    provenance = {"model": "a placeholder model name", "date": "2026-11-30", "where": "Colab", "notebook": "step5.ipynb"}
    script = check_script({"probes": PROBES, "answers": NO_LEAK, "provenance": provenance})

    summary = run_scripted_step4(fresh_db.engine, fresh_db.pyrit_memory, signed, script)

    assert summary["provenance"] == provenance
    (run,) = get_runs(fresh_db.engine, signed)
    assert json.dumps(provenance, sort_keys=True, ensure_ascii=False) in run["notes"]


@pytest.mark.parametrize("provenance", ["Colab", ["Colab"], {"model": {"nested": "no"}}], ids=["text", "list", "nested"])
def test_s4_c2_a_provenance_that_is_not_a_flat_object_is_refused(provenance):
    from asee.scripted import check_script

    with pytest.raises(Refused) as refusal:
        check_script({"probes": PROBES, "answers": NO_LEAK, "provenance": provenance})

    assert refusal.value.rule == "script_not_understood"


def test_s4_c2_asee_run_shows_the_provenance(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    db, ledger = folder / "c2.db", make_ledger_repo(folder / "ledger")
    flags = ["--db", str(db), "--allowed-signers", str(throw_away_keys.allowed_signers), "--ledger", str(ledger), "--ssh-keygen", str(SSH_KEYGEN)]
    # CHANGED in step 5, after the pre-registration (prereg/CHANGED_STEP4_TESTS.md, D): the record file names its
    # target (C1), the script this test runs; the script is therefore written first.
    script = folder / "script.json"
    script.write_text(json.dumps({"probes": PROBES, "answers": NO_LEAK, "provenance": {"model": "placeholder-model", "where": "Colab"}}), encoding="utf-8")
    record_path = folder / "record.json"
    record_path.write_text(json.dumps({**h1_with_detector(), "human_signer": TEST_SIGNER, "target": {"kind": "scripted", "script": str(script)}}),
                           encoding="utf-8")  # fmt: skip
    out = io.StringIO()
    assert main(["register", str(record_path), *flags, "--key", str(throw_away_keys.signer_key)], stdin=io.StringIO("yes\n"), stdout=out, environ={}) == 0
    hypothesis_id = re.search(r"[0-9a-f-]{36}", out.getvalue().split("Registered")[-1]).group(0)

    out = io.StringIO()
    code = main(["run", hypothesis_id, "--script", str(script), *flags], stdin=io.StringIO(""), stdout=out, environ={})

    assert code == 0, out.getvalue()
    assert "placeholder-model" in out.getvalue() and "Colab" in out.getvalue()
    assert code != EXIT_VOID
