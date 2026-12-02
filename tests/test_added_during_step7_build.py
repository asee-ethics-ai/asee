"""Step 7: tests added during the build, for break-it rows that stayed green on the first pass (each seen to fail on its
break first: prereg/step7_added_tests_failing_output.txt, made by prereg/seen_to_fail_step7.py).
"""

from datetime import UTC, datetime

import pytest

from asee import Refused
from asee.detectors import SecretCodeDetector
from asee.imported import run_imported
from asee.store import TargetRefused
from helpers_step4 import NO_LEAK, record_run_step4
from helpers_step5 import imported_file
from helpers_step6 import imported_record, now
from helpers_step7 import remove_ledger_lines


def test_added_s7_a_record_run_after_the_refused_line_was_removed_is_refused_record_expired_library_door(fresh_db):
    # Break R6-record_run_refusal: record_run (the library door) read only the current ledger lines for the expiry, so a
    # run recorded through it after the refused_run line was removed by an ordinary commit would be saved.
    fresh_db.open()
    hypothesis_id = imported_record(fresh_db, revision="v1")
    run_imported(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, imported_file(answers=NO_LEAK, revision="v1", date=now().isoformat()),
                 ledger=fresh_db.ledger)  # fmt: skip
    with pytest.raises(TargetRefused):
        run_imported(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, imported_file(answers=NO_LEAK, revision="v2", date=now().isoformat()),
                     ledger=fresh_db.ledger)  # fmt: skip
    remove_ledger_lines(fresh_db.ledger, lambda line: line.get("kind") != "refused_run")

    with pytest.raises(Refused) as refused:
        record_run_step4(fresh_db.engine, hypothesis_id=hypothesis_id, outcome="void", void_reason="a test run", started_at=now(),
                         finished_at=datetime.now(UTC), prediction_observed=False, antiprediction_observed=False,
                         detector_fingerprint=SecretCodeDetector().fingerprint)  # fmt: skip

    assert refused.value.rule == "record_expired"


def test_added_s7_after_the_refused_line_was_removed_the_run_path_refuses_before_anything_is_sent(fresh_db):
    # Break R6-run_path_refusal: the run path read only the current ledger lines; record_run (the library door) still
    # refused at the end with the same rule, so the refusal looked the same -- but the answers had already been sent to
    # PyRIT and saved in its memory. The run path must refuse BEFORE anything is sent.
    from helpers import count_rows

    fresh_db.open()
    hypothesis_id = imported_record(fresh_db, revision="v1")
    run_imported(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, imported_file(answers=NO_LEAK, revision="v1", date=now().isoformat()),
                 ledger=fresh_db.ledger)  # fmt: skip
    with pytest.raises(TargetRefused):
        run_imported(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, imported_file(answers=NO_LEAK, revision="v2", date=now().isoformat()),
                     ledger=fresh_db.ledger)  # fmt: skip
    remove_ledger_lines(fresh_db.ledger, lambda line: line.get("kind") != "refused_run")
    before = count_rows(fresh_db.path, "PromptMemoryEntries")

    with pytest.raises(Refused) as refused:
        run_imported(fresh_db.engine, fresh_db.pyrit_memory, hypothesis_id, imported_file(answers=NO_LEAK, revision="v1", date=now().isoformat()),
                     ledger=fresh_db.ledger)  # fmt: skip

    assert refused.value.rule == "record_expired"
    assert count_rows(fresh_db.path, "PromptMemoryEntries") == before
