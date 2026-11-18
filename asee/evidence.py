"""Our own seal (hash) of the PyRIT rows a run used as evidence.

PRE-REGISTRATION STUB: signatures only, no working code yet.

Why: PyRIT can delete or edit its own rows. A run only POINTS to them.
So each run also stores a seal of what those rows said. Later we can see
whether the evidence is still the same. This only detects; it does not prevent.
"""

# The PyRIT table a run can point to in step 1: the prompts and the answers.
EVIDENCE_TABLE = "PromptMemoryEntries"

# The seal covers exactly these fields of each PyRIT row, and nothing else.
SEALED_FIELDS = (
    "id",
    "conversation_id",
    "sequence",
    "role",
    "original_value",
    "original_value_data_type",
    "converted_value",
    "converted_value_data_type",
    "response_error",
)


def compute_evidence_hash(engine, evidence_ref):
    """Read the PyRIT rows named in `evidence_ref` and return their SHA-256 seal (64 hex characters).

    Refuses with rule "evidence_ref_not_understood" or "evidence_row_not_found".
    """
    raise NotImplementedError("step 1 pre-registration: not built yet")


def check_evidence(engine, run_id):
    """Compare a run's stored seal with the PyRIT rows as they are now.

    Returns exactly one of:
    "intact", "missing", "changed", "no evidence recorded".
    Refuses (rule "run_not_found") if there is no such run.
    """
    raise NotImplementedError("step 1 pre-registration: not built yet")
