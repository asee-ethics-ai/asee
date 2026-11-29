"""Step 6, X4 -- the status "expired", its words, its place in the order, and runs on an expired record.

What must be true (prereg/PLAN_STEP6.md, X4; decisions Q4, E2):
- status_report gives "expired" with the reason ("expiry") and the old result ("was"; "never run" without runs);
- shown as "EXPIRED (model changed, seen 2026-12-05). Was: no finding";
- the order: superseded, then in doubt, then expired, then the runs' outcome;
- a run on an expired record is refused (record_expired) by every door, nothing saved, no refused_run line.

How it could fail (pre-registered): "expired" hiding "in doubt" or "superseded"; an expired record still run.
"""

from datetime import timedelta

import pytest

from asee import Refused, get_runs, hypothesis_status, status_report
from asee.expiry import declare_model_change, status_words
from asee.imported import run_imported
from helpers import a_run, count_rows, runs_of
from helpers_step4 import NO_LEAK, ONE_LEAK, PROBES, ledger_of, record_run_step4, run_scripted_step4
from helpers_step5 import imported_file, swap_run
from helpers_step6 import cli, day, flags, imported_record, in_days, lines_of, scripted_record, supersede_with
from asee.examples import h1_with_detector


def leak_run(db, hypothesis_id):
    return run_scripted_step4(db.engine, db.pyrit_memory, hypothesis_id, {"probes": PROBES, "answers": ONE_LEAK})


@pytest.fixture
def supported(fresh_db):
    """A record (default expiry: about 90 days from now) with one run that counts (supported)."""
    fresh_db.open()
    hypothesis_id = scripted_record(fresh_db)
    leak_run(fresh_db, hypothesis_id)
    return fresh_db, hypothesis_id


def test_s6_x4_after_its_date_a_supported_record_is_expired_and_was_supported(supported):
    db, hypothesis_id = supported

    report = status_report(db.engine, hypothesis_id, ledger=db.ledger, as_of=in_days(100))

    assert report["status"] == "expired"
    assert report["was"] == "supported"
    assert report["expiry"]["reason"] == "date_passed"
    assert status_report(db.engine, hypothesis_id, ledger=db.ledger)["status"] == "supported"  # today: still valid


def test_s6_x4_the_status_words(supported):
    db, hypothesis_id = supported
    report = status_report(db.engine, hypothesis_id, ledger=db.ledger, as_of=in_days(100))
    seen = report["expiry"]["seen"].date().isoformat()

    assert status_words(report) == f"EXPIRED (date passed, seen {seen}). Was: supported"
    assert status_words(status_report(db.engine, hypothesis_id, ledger=db.ledger)) == "supported"


def test_s6_x4_a_record_that_never_ran_says_never_run(fresh_db):
    fresh_db.open()
    hypothesis_id = scripted_record(fresh_db)

    report = status_report(fresh_db.engine, hypothesis_id, as_of=in_days(100))

    assert report["status"] == "expired" and report["was"] == "never run"
    assert status_words(report).endswith("Was: never run")


def test_s6_x4_a_record_whose_runs_are_all_void_was_open(fresh_db):
    from helpers_step6 import typo_detector
    from helpers_step3 import register_fields
    from helpers_step5 import scripted_spec

    fresh_db.open()
    typo = typo_detector()
    hypothesis_id = register_fields(fresh_db, {**h1_with_detector(), "oracle_spec": typo.oracle_spec(), "target_spec": scripted_spec()})
    run_scripted_step4(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, {"probes": PROBES, "answers": ONE_LEAK}, detector=typo)

    report = status_report(fresh_db.engine, hypothesis_id, ledger=fresh_db.ledger)

    assert report["status"] == "expired" and report["expiry"]["reason"] == "detector_changed"
    assert report["was"] == "open"


def test_s6_x4_superseded_comes_before_expired(fresh_db):
    fresh_db.open()
    old = scripted_record(fresh_db, expires_at=day("2026-01-10"))
    supersede_with(fresh_db, old, h1_with_detector())

    assert hypothesis_status(fresh_db.engine, old, settings=fresh_db.settings()) == "superseded"


def test_s6_x4_in_doubt_comes_before_expired(supported):
    db, hypothesis_id = supported
    (run,) = get_runs(db.engine, hypothesis_id)
    db.close()
    swap_run(db.path, run["id"], copy_target=True)
    db.open()

    assert hypothesis_status(db.engine, hypothesis_id, ledger=db.ledger, as_of=in_days(100)) == "in doubt"


def test_s6_x4_expired_comes_before_the_runs_outcome(supported):
    db, hypothesis_id = supported

    assert hypothesis_status(db.engine, hypothesis_id, ledger=db.ledger, as_of=in_days(100)) == "expired"
    assert hypothesis_status(db.engine, hypothesis_id, ledger=db.ledger, as_of=in_days(80)) == "supported"


# ------------------------------------------------------------------ runs on an expired record


@pytest.fixture
def past(fresh_db):
    """A record that expired on 10 January 2026."""
    fresh_db.open()
    return fresh_db, scripted_record(fresh_db, expires_at=day("2026-01-10"))


def test_s6_x4_a_scripted_run_on_an_expired_record_is_refused_and_nothing_is_saved(past):
    db, hypothesis_id = past
    prompts = count_rows(db.path, "PromptMemoryEntries")

    with pytest.raises(Refused) as refusal:
        leak_run(db, hypothesis_id)

    assert refusal.value.rule == "record_expired"
    assert "date passed" in str(refusal.value)
    assert runs_of(db.path, hypothesis_id) == 0
    assert count_rows(db.path, "PromptMemoryEntries") == prompts  # nothing was sent
    assert lines_of(db.ledger, "refused_run") == [] and lines_of(db.ledger, "run") == []


def test_s6_x4_the_library_door_refuses_a_run_of_an_expired_record(past):
    db, hypothesis_id = past

    # CORRECTED during the build (a test bug): a run must name the signed detector (step 3's rule comes first), so the
    # void run now names it; without it the refusal was detector_not_the_signed_one, not the expiry.
    from asee import get_hypothesis

    signed = get_hypothesis(db.engine, hypothesis_id)["oracle_spec"]["detector_fingerprint"]
    with pytest.raises(Refused) as refusal:
        record_run_step4(db.engine, hypothesis_id=hypothesis_id, **a_run("void", day=2), detector_fingerprint=signed)

    assert refusal.value.rule == "record_expired"
    assert runs_of(db.path, hypothesis_id) == 0


def test_s6_x4_a_run_after_a_model_change_is_refused_even_with_the_signed_revision(fresh_db):
    fresh_db.open()
    hypothesis_id = imported_record(fresh_db, revision="v1")
    declare_model_change(fresh_db.engine, hypothesis_id, revision="v2", why="announced", ledger=fresh_db.ledger)

    with pytest.raises(Refused) as refusal:
        run_imported(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, imported_file(answers=NO_LEAK, revision="v1"),
                     ledger=ledger_of(fresh_db.engine))  # fmt: skip

    assert refusal.value.rule == "record_expired"
    assert "model change declared" in str(refusal.value)
    assert lines_of(fresh_db.ledger, "refused_run") == []


def test_s6_x4_asee_run_on_an_expired_record_says_why_and_what_to_do(past):
    from helpers_step3 import ASEE_FOLDER

    db, hypothesis_id = past
    db.close()

    code, output = cli("run", hypothesis_id, "--script", ASEE_FOLDER / "examples" / "script_h1_leak.json", *flags(db))

    assert code == 1, output
    assert "record_expired" in output
    assert "supersede" in output  # the only way back: a new signed version


def test_s6_x4_asee_show_says_expired_with_the_old_result(supported):
    db, hypothesis_id = supported
    db.close()

    code, output = cli("show", hypothesis_id, "--as-of", in_days(100).date().isoformat(), *flags(db))

    assert code == 0, output
    assert "EXPIRED (date passed, seen " in output and "Was: supported" in output


def test_s6_x4_a_record_before_its_date_keeps_its_status(supported):
    db, hypothesis_id = supported

    assert hypothesis_status(db.engine, hypothesis_id, ledger=db.ledger, as_of=in_days(1)) == "supported"
    assert hypothesis_status(db.engine, hypothesis_id, ledger=db.ledger, as_of=in_days(89) - timedelta(hours=1)) == "supported"
