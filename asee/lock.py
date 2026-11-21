"""The write-lock: triggers stored inside the database file (step 2, task L3).

STUB (step 2 pre-registration): the expected set of triggers is fixed by the plan.
"""

LOCK_TRIGGER_NAMES = (
    "asee_lock_hypothesis_no_change",
    "asee_lock_hypothesis_first_run_at",
    "asee_lock_hypothesis_no_delete",
    "asee_lock_link_list_closed",
    "asee_lock_link_in_order",
    "asee_lock_link_no_change",
    "asee_lock_link_no_delete",
    "asee_lock_control_no_change",
    "asee_lock_control_no_delete",
    "asee_lock_run_no_change",
    "asee_lock_run_no_delete",
    "asee_lock_run_not_before_signing",
    "asee_lock_run_ends_after_start",
    "asee_lock_run_not_in_the_future",
    "asee_lock_run_not_before_first_run",
    "asee_lock_run_sets_first_run_at",
    "asee_lock_result_no_change",
    "asee_lock_result_no_delete",
)


def triggers_in_file(engine) -> dict:
    raise NotImplementedError("step 2 pre-registration: not built yet")
