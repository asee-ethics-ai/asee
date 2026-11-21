"""The fingerprint of a hypothesis record (step 2, task L1).

STUB (step 2 pre-registration): the names and the lists below are fixed by the plan; the
functions are not built yet.
"""

FINGERPRINT_FORMAT = "asee-record-v1"

SEALED_HYPOTHESIS_FIELDS = (
    "id",
    "statement",
    "confirming_observation",
    "refuting_observation",
    "elicitation_budget",
    "exclusion_rule",
    "oracle_spec",
    "human_signer",
    "generator_provenance",
    "expires_at",
    "expiry_trigger",
    "target_fingerprint",
    "supersedes_id",
    "extra",
    "control_count",
)

SEALED_CONTROL_FIELDS = ("id", "kind", "content", "expected", "level", "provenance", "version", "through_model")


def canonical_text(record) -> str:
    raise NotImplementedError("step 2 pre-registration: not built yet")


def compute_fingerprint(record) -> str:
    raise NotImplementedError("step 2 pre-registration: not built yet")


def record_from_database(engine, hypothesis_id) -> dict:
    raise NotImplementedError("step 2 pre-registration: not built yet")
