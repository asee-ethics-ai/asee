"""One check of the whole file (step 2, task L6).

STUB (step 2 pre-registration): the problem codes are fixed by the plan.
"""

PROBLEM_CODES = (
    "trigger_missing",
    "trigger_changed",
    "fingerprint_mismatch",
    "signature_invalid",
    "ledger_line_missing",
    "ledger_line_differs",
    "ledger_unknown_record",
    "ledger_not_committed",
    "evidence_missing",
    "evidence_changed",
    "evidence_seal_without_pointer",
    "first_run_at_mismatch",
    # for files broken in other ways
    "evidence_ref_not_understood",
    "record_unreadable",
    "ledger_unreadable",
)


def verify(engine, settings):
    raise NotImplementedError("step 2 pre-registration: not built yet")
