"""Step 4 -- the code's lists are the plan's lists (read from prereg/PLAN_STEP4.md, section 2).

The lesson of attack F15 (step 3, R7): a guard that compares the code with a list copied FROM the code is
blind. Here every list is read from the approved plan text itself.
"""

import re
from pathlib import Path

from asee.cli import EXIT_VOID
from asee.gate import GATE_REASONS
from asee.ledger import RUN_LEDGER_FIELDS
from asee.lock import LOCK_TRIGGER_NAMES
from asee.run_seal import RESULT_SEALED_FIELDS, RUN_SEALED_FIELDS
from asee.verify import NOTE_CODES, PROBLEM_CODES
from helpers_step3 import ALL_TRIGGERS

PLAN = (Path(__file__).resolve().parent.parent / "prereg" / "PLAN_STEP4.md").read_text(encoding="utf-8")


def bullet(start):
    """The backticked names of the bullet of section 2 that starts with `start`."""
    match = re.search(r"^- " + re.escape(start) + r"(.*?)(?=^- |^## )", PLAN, re.S | re.M)
    assert match, f"the plan bullet '{start}' was not found"
    return re.findall(r"`([a-z_][a-z0-9_]*)`", match.group(1))


def test_s4_the_plan_s_lists_are_read_as_expected():
    assert len(bullet("Run seal, run fields")) == 12
    assert len(bullet("Run seal, control-result fields")) == 6
    assert len(bullet("New verify problem codes:")) == 13
    assert len(bullet("New lock triggers:")) == 7


def test_s4_the_gate_reasons_are_the_plan_s():
    assert list(GATE_REASONS) == bullet("Gate reason codes")


def test_s4_the_run_seal_fields_are_the_plan_s():
    assert list(RUN_SEALED_FIELDS) == bullet("Run seal, run fields")
    assert list(RESULT_SEALED_FIELDS) == bullet("Run seal, control-result fields")


def test_s4_the_run_ledger_fields_are_the_plan_s():
    assert list(RUN_LEDGER_FIELDS) == bullet("Run ledger line")


def test_s4_verify_knows_every_new_problem_and_note_code():
    assert set(bullet("New verify problem codes:")) <= set(PROBLEM_CODES)
    assert set(bullet("New verify note code:")) <= set(NOTE_CODES)


def test_s4_the_lock_has_every_new_trigger_and_the_tests_list_them():
    new = bullet("New lock triggers:")
    assert set(new) <= set(LOCK_TRIGGER_NAMES)
    assert set(new) <= set(ALL_TRIGGERS)
    assert set(LOCK_TRIGGER_NAMES) == set(ALL_TRIGGERS)


def test_s4_the_void_exit_code_is_3():
    assert "`3` the run is VOID" in PLAN
    assert EXIT_VOID == 3
