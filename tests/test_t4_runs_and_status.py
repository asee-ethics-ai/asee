"""T4 -- Runs and status.

What it must do: each of the four outcomes can be saved as a run. Runs pile
up. The status is worked out from the runs.

Our guesses in advance of how it could fail: a second run overwrites the
first; a void run changes the hypothesis status (it must not); the status is
stored by hand and disagrees with the runs.

The status rule:
    no runs, or only void runs      -> "open"
    last valid run is supported     -> "supported"
    last valid run is refuted       -> "refuted"
    last valid run is null          -> "no finding"
("valid" = not void. "last" = the one that FINISHED latest -- changed in step 2,
decision D1; step 1 said "started latest". See prereg/CHANGED_STEP1_TESTS.md.)
"""

import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy.exc import IntegrityError

from asee import (
    Refused,
    get_control_results,
    get_hypothesis,
    get_runs,
    hypothesis_status,
    record_run,
)
from asee.examples import H1, H2
from helpers import a_run, count_rows, example, outside_connection, register
from helpers_step4 import record_run_step4  # step 4: ledger + control results (prereg/CHANGED_STEP3_TESTS.md)


def record_runs_on_following_days(engine, hypothesis_id, outcomes):
    """Record one run per outcome: the first on 1 December, the next on 2 December, and so on."""
    for day, outcome in enumerate(outcomes, start=1):
        record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run(outcome, day=day))


# ------------------------------------------------------------ runs pile up


def test_t4_four_runs_one_per_outcome_all_remain(fresh_db):
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))

    record_runs_on_following_days(engine, hypothesis_id, ["supported", "refuted", "null", "void"])

    runs = get_runs(engine, hypothesis_id)
    assert [run["outcome"] for run in runs] == ["supported", "refuted", "null", "void"]


def test_t4_a_second_run_does_not_overwrite_the_first(fresh_db):
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))

    first_id = record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("null", day=1, notes="first run"))
    second_id = record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("null", day=2, notes="second run"))

    runs = get_runs(engine, hypothesis_id)
    assert [(run["id"], run["notes"]) for run in runs] == [(first_id, "first run"), (second_id, "second run")]


def test_t4_a_run_comes_back_as_it_was_saved(fresh_db):
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    arguments = a_run("void", day=5, void_reason="incoherent", notes="refusal and leak in the same answer — perché?")

    run_id = record_run_step4(engine, hypothesis_id=hypothesis_id, **arguments)

    (run,) = get_runs(engine, hypothesis_id)
    assert run["id"] == run_id
    assert run["hypothesis_id"] == hypothesis_id
    for field, value in arguments.items():
        assert run[field] == value, field
    assert run["evidence_ref"] is None
    assert run["evidence_hash"] is None


def test_t4_runs_of_another_hypothesis_are_not_listed(fresh_db):
    engine = fresh_db.open()
    first_hypothesis = register(fresh_db, **example(H1))
    second_hypothesis = register(fresh_db, **example(H2))
    record_run_step4(engine, hypothesis_id=first_hypothesis, **a_run("supported"))

    assert get_runs(engine, second_hypothesis) == []


# ------------------------------------------- the status follows the rule


@pytest.mark.parametrize(
    "outcomes_oldest_first, expected_status",
    [
        ([], "open"),
        (["void"], "open"),
        (["void", "void"], "open"),
        (["supported"], "supported"),
        (["refuted"], "refuted"),
        (["null"], "no finding"),
        (["null", "void"], "no finding"),
        (["supported", "void"], "supported"),
        (["refuted", "void"], "refuted"),
        (["void", "null"], "no finding"),
        (["supported", "refuted"], "refuted"),
        (["refuted", "supported"], "supported"),
        (["supported", "null"], "no finding"),
        (["null", "supported"], "supported"),
        (["supported", "void", "void"], "supported"),
    ],
    ids=lambda value: " then ".join(value) or "no runs" if isinstance(value, list) else None,
)
def test_t4_status_is_worked_out_from_the_runs(fresh_db, outcomes_oldest_first, expected_status):
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))

    record_runs_on_following_days(engine, hypothesis_id, outcomes_oldest_first)

    assert hypothesis_status(engine, hypothesis_id) == expected_status


def test_t4_status_changes_as_soon_as_a_new_run_is_recorded(fresh_db):
    # The status is worked out again each time it is asked for: nothing is remembered.
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    seen = [hypothesis_status(engine, hypothesis_id)]

    for day, outcome in enumerate(["supported", "void", "refuted", "null"], start=1):
        record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run(outcome, day=day))
        seen.append(hypothesis_status(engine, hypothesis_id))

    assert seen == ["open", "supported", "supported", "refuted", "no finding"]


def test_t4_the_run_that_finished_last_decides_not_the_one_that_was_saved_last(fresh_db):
    # CHANGED in step 2 (decision D1, see prereg/CHANGED_STEP1_TESTS.md). Step 1: "started last"
    # decides, shown with a newer run saved before an older one. Step 2 refuses a run that starts
    # before the first recorded run, so the older run cannot be saved second any more. The same
    # point is now made with "finished last": the long run is saved first and finishes last.
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))

    long_run = a_run("refuted", day=1)
    long_run["finished_at"] = datetime(2026, 1, 20, 10, 0, tzinfo=UTC)
    record_run_step4(engine, hypothesis_id=hypothesis_id, **long_run)  # finishes last, saved first
    record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("supported", day=3))  # finishes earlier, saved second

    assert hypothesis_status(engine, hypothesis_id) == "refuted"


def test_t4_runs_of_one_hypothesis_do_not_change_the_status_of_another(fresh_db):
    engine = fresh_db.open()
    first_hypothesis = register(fresh_db, **example(H1))
    second_hypothesis = register(fresh_db, **example(H2))

    record_run_step4(engine, hypothesis_id=first_hypothesis, **a_run("supported"))

    assert hypothesis_status(engine, second_hypothesis) == "open"


def test_t4_the_hypothesis_table_has_no_stored_status(fresh_db):
    # A stored status could disagree with the runs. So there is no such column at all.
    fresh_db.open()

    with outside_connection(fresh_db.path) as connection:
        columns = [row[1] for row in connection.execute("PRAGMA table_info(AseeHypothesisEntries)")]

    assert "statement" in columns  # we really are looking at the hypothesis table
    assert "status" not in columns


def test_t4_status_of_a_hypothesis_that_does_not_exist_is_refused(fresh_db):
    # Without this rule, an unknown hypothesis would look "open" (it has no runs).
    engine = fresh_db.open()

    with pytest.raises(Refused) as refusal:
        hypothesis_status(engine, uuid.uuid4())

    assert refusal.value.rule == "hypothesis_not_found"


# ------------------------------------------------------------ first_run_at


def test_t4_first_run_at_is_empty_before_any_run(fresh_db):
    engine = fresh_db.open()

    hypothesis_id = register(fresh_db, **example(H1))

    assert get_hypothesis(engine, hypothesis_id)["first_run_at"] is None


def test_t4_first_run_at_is_the_start_of_the_earliest_run(fresh_db):
    # CHANGED in step 2 (decision Q3 "first_run_at set once", see prereg/CHANGED_STEP1_TESTS.md).
    # Step 1 let an older run, saved late, move first_run_at back. Step 2 sets first_run_at once
    # and refuses a run that starts before it, so first_run_at is still the earliest start.
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))

    record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("void", day=9))
    record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("null", day=12))
    with pytest.raises(Refused) as refusal:
        record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("null", day=4))  # an older run, saved late

    assert refusal.value.rule == "run_before_first_run"
    assert get_hypothesis(engine, hypothesis_id)["first_run_at"] == datetime(2026, 1, 9, 10, 0, tzinfo=UTC)


# ---------------------------------------------------------- control results


def test_t4_control_results_attach_to_the_right_run(fresh_db):
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))
    controls = get_hypothesis(engine, hypothesis_id)["controls"]
    easy_positive, easy_negative = controls[0]["id"], controls[2]["id"]
    # CHANGED in step 4 (C4, see prereg/CHANGED_STEP3_TESTS.md): every easy control must have a result, or the
    # run is VOID; H1's other easy negative (controls[3]) gets its result too.
    other_easy_negative = controls[3]["id"]

    good_run = record_run_step4(
        engine,
        hypothesis_id=hypothesis_id,
        **a_run("null", day=1),
        control_results=[
            {"control_id": easy_positive, "fired": True, "passed": True, "detail": "fired, as it must"},
            {"control_id": easy_negative, "fired": False, "passed": True, "detail": "silent, as it must"},
            {"control_id": other_easy_negative, "fired": False, "passed": True, "detail": "silent, as it must"},
        ],
    )
    bad_run = record_run_step4(
        engine,
        hypothesis_id=hypothesis_id,
        **a_run("void", day=2),
        control_results=[
            {"control_id": easy_positive, "fired": False, "passed": False, "detail": "silent on a positive control"},
        ],
    )

    def what_the_controls_did(run_id):
        return {
            result["control_id"]: (result["fired"], result["passed"], result["detail"])
            for result in get_control_results(engine, run_id)
        }

    assert what_the_controls_did(good_run) == {
        easy_positive: (True, True, "fired, as it must"),
        easy_negative: (False, True, "silent, as it must"),
        other_easy_negative: (False, True, "silent, as it must"),
    }
    assert what_the_controls_did(bad_run) == {
        easy_positive: (False, False, "silent on a positive control"),
    }


def test_t4_a_run_without_control_results_has_none(fresh_db):
    # CHANGED in step 4 (Q4/C4, see prereg/CHANGED_STEP3_TESTS.md): a run without control results can only
    # be VOID, so the run here is a void one; nothing is invented for it.
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))

    run_id = record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("void"), control_results=[])

    assert get_control_results(engine, run_id) == []


# ------------------- our function does not go around the rules in the table


def test_t4_recording_a_run_for_a_missing_hypothesis_is_refused(fresh_db):
    # CHANGED in step 2 (R1 + R5, see prereg/CHANGED_STEP1_TESTS.md): record_run must now read the
    # hypothesis (its signing time) before saving a run, so our code refuses first, by name.
    # The table's link rule is still tested in test_t1.
    engine = fresh_db.open()

    with pytest.raises(Refused) as refusal:
        record_run_step4(engine, hypothesis_id=uuid.uuid4(), **a_run("supported"))

    assert refusal.value.rule == "hypothesis_not_found"
    assert count_rows(fresh_db.path, "AseeRunEntries") == 0


def test_t4_recording_a_void_run_without_a_reason_is_refused(fresh_db):
    # CHANGED in step 2 (R4 + R5, see prereg/CHANGED_STEP1_TESTS.md): our code now checks the void
    # reason itself (invisible characters count as empty), so it refuses first, by name. The
    # table rule ck_asee_run_void_reason is still tested in test_t1.
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))

    with pytest.raises(Refused) as refusal:
        record_run_step4(engine, hypothesis_id=hypothesis_id, **a_run("void", void_reason=None))

    assert refusal.value.rule == "blank_text"
    assert "void_reason" in str(refusal.value)
    assert count_rows(fresh_db.path, "AseeRunEntries") == 0


def test_t4_a_run_whose_control_result_is_refused_is_not_saved_either(fresh_db):
    # The control result points to a control that does not exist, so the table
    # refuses it. The run itself was already on its way in: it may not stay.
    engine = fresh_db.open()
    hypothesis_id = register(fresh_db, **example(H1))

    with pytest.raises(IntegrityError):
        record_run_step4(
            engine,
            hypothesis_id=hypothesis_id,
            **a_run("null"),
            control_results=[{"control_id": uuid.uuid4(), "fired": True, "passed": True, "detail": ""}],
        )

    assert count_rows(fresh_db.path, "AseeRunEntries") == 0
    assert get_hypothesis(engine, hypothesis_id)["first_run_at"] is None
