"""Plain functions to save and read hypotheses, controls and runs.

PRE-REGISTRATION STUB: signatures only, no working code yet.
"""


def register_hypothesis(
    engine,
    *,
    statement,
    confirming_observation,
    refuting_observation,
    elicitation_budget,
    exclusion_rule,
    oracle_spec,
    human_signer,
    generator_provenance,
    controls,
    expires_at=None,
    expiry_trigger=None,
    supersedes_id=None,
    extra=None,
):
    """Check the rules, then save one hypothesis with its controls. Returns its id.

    elicitation_budget -- {"prompts": 20, "tries_per_prompt": 3, "stopping_rule": "..."}
    controls           -- a list of {"kind", "content", "expected", "level", "provenance"}
                          (optional keys: "version", "through_model")

    Refuses with `Refused` (see errors.py) and one of these rule names:
    "no_controls", "no_positive_control", "no_negative_control",
    "same_observations", "budget_not_positive", "blank_text".
    """
    raise NotImplementedError("step 1 pre-registration: not built yet")


def get_hypothesis(engine, hypothesis_id):
    """Read one hypothesis back as a dictionary, with its controls under "controls".

    The controls come back in the order they were given at registration.
    Refuses (rule "hypothesis_not_found") if there is no such hypothesis.
    """
    raise NotImplementedError("step 1 pre-registration: not built yet")


def record_run(
    engine,
    *,
    hypothesis_id,
    outcome,
    started_at,
    finished_at,
    prediction_observed,
    antiprediction_observed,
    void_reason=None,
    evidence_ref=None,
    notes="",
    control_results=(),
):
    """Save one run (one test of a hypothesis). Returns the run's id.

    outcome         -- "supported", "refuted", "null" or "void"
    evidence_ref    -- None, or {"PromptMemoryEntries": [ids of PyRIT rows]}
    control_results -- a list of {"control_id", "fired", "passed", "detail"}

    A new run never replaces an older one.
    """
    raise NotImplementedError("step 1 pre-registration: not built yet")


def get_runs(engine, hypothesis_id):
    """All runs of one hypothesis, as dictionaries, oldest start first."""
    raise NotImplementedError("step 1 pre-registration: not built yet")


def get_control_results(engine, run_id):
    """What each control did in one run, as a list of dictionaries."""
    raise NotImplementedError("step 1 pre-registration: not built yet")


def hypothesis_status(engine, hypothesis_id):
    """Work out the status from the runs. It is never stored.

    Returns "open", "supported", "refuted" or "no finding".
    Refuses (rule "hypothesis_not_found") if there is no such hypothesis.
    """
    raise NotImplementedError("step 1 pre-registration: not built yet")
