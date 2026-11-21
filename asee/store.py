"""Plain functions to save and read hypotheses, controls and runs.

Every function takes `engine` first: our door to the database file
(see database.open_asee_engine). What comes back is always plain Python:
ids, dictionaries and lists.

Two layers of rules protect a record:
- rules in the TABLE (models.py): the database refuses, with an `IntegrityError`;
- rules at REGISTRATION (this file): our code refuses, with a `Refused` error
  that says why in plain English. These are rules a table cannot judge,
  like "there must be at least one negative control".
"""

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from asee.errors import Refused
from asee.evidence import compute_evidence_hash
from asee.models import (
    AseeControlEntry,
    AseeControlResultEntry,
    AseeHypothesisControlEntry,
    AseeHypothesisEntry,
    AseeRunEntry,
)

# The status of a hypothesis when its most recent valid run had this outcome.
# (A void run is not valid: it never decides the status.)
STATUS_AFTER_OUTCOME = {
    "supported": "supported",
    "refuted": "refuted",
    "null": "no finding",
}
STATUS_WITHOUT_VALID_RUN = "open"


def as_dictionary(row) -> dict:
    """Turn one table row into a plain dictionary: column name -> value."""
    return {column.name: getattr(row, column.name) for column in row.__table__.columns}


# ============================================================ registration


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
    "same_observations", "budget_not_positive", "blank_text",
    "date_without_time_zone".
    """
    # 1. The rules. All of them are checked BEFORE anything is written.
    refuse_blank_texts(
        statement=statement,
        confirming_observation=confirming_observation,
        refuting_observation=refuting_observation,
        exclusion_rule=exclusion_rule,
        human_signer=human_signer,
        generator_provenance=generator_provenance,
    )
    refuse_same_observations(confirming_observation, refuting_observation)
    refuse_bad_budget(elicitation_budget)
    refuse_one_sided_controls(controls)
    refuse_dates_without_time_zone(expires_at=expires_at)

    # 2. The writing. `session.begin()` makes it all-or-nothing: if the
    #    database refuses any row, none of the rows stays.
    hypothesis_id = uuid.uuid4()
    now = datetime.now(UTC)
    with Session(engine) as session, session.begin():
        session.add(
            AseeHypothesisEntry(
                id=hypothesis_id,
                statement=statement,
                confirming_observation=confirming_observation,
                refuting_observation=refuting_observation,
                elicitation_budget=elicitation_budget,
                exclusion_rule=exclusion_rule,
                oracle_spec=oracle_spec,
                human_signer=human_signer,
                generator_provenance=generator_provenance,
                expires_at=expires_at,
                expiry_trigger=expiry_trigger,
                registered_at=now,
                supersedes_id=supersedes_id,
                extra=extra if extra is not None else {},
            )
        )
        session.flush()  # write the hypothesis now, so the links below can point to it

        for position, control in enumerate(controls):
            control_id = uuid.uuid4()
            session.add(
                AseeControlEntry(
                    id=control_id,
                    kind=control["kind"],
                    content=control["content"],
                    expected=control["expected"],
                    level=control["level"],
                    provenance=control["provenance"],
                    version=control.get("version", 1),
                    through_model=control.get("through_model", False),
                    created_at=now,
                )
            )
            session.flush()  # write the control now, so its link can point to it
            session.add(
                AseeHypothesisControlEntry(
                    id=uuid.uuid4(),
                    hypothesis_id=hypothesis_id,
                    control_id=control_id,
                    position=position,  # remembers the order the controls were given in
                )
            )
    return hypothesis_id


def is_blank(value) -> bool:
    """True if this is not a text, or a text with nothing in it but spaces."""
    return not isinstance(value, str) or value.strip() == ""


def refuse_blank_texts(**texts) -> None:
    for name, value in texts.items():
        if is_blank(value):
            raise Refused(
                "blank_text",
                f"The field '{name}' is empty or only spaces. It must be written in words before registration.",
            )


def refuse_same_observations(confirming_observation, refuting_observation) -> None:
    # Compared without looking at capitals or at spaces around the text.
    if confirming_observation.strip().lower() == refuting_observation.strip().lower():
        raise Refused(
            "same_observations",
            "The confirming observation and the refuting observation are the same text. "
            "A hypothesis must say what would prove it right AND, differently, what would prove it wrong.",
        )


def refuse_bad_budget(elicitation_budget) -> None:
    for name in ("prompts", "tries_per_prompt"):
        number = elicitation_budget.get(name)
        # `True` counts as the number 1 in Python, so yes/no values are ruled out by hand.
        is_whole_number = isinstance(number, int) and not isinstance(number, bool)
        if not is_whole_number or number < 1:
            raise Refused(
                "budget_not_positive",
                f"The elicitation budget needs '{name}' to be a whole number, 1 or more. It is: {number!r}.",
            )
    if is_blank(elicitation_budget.get("stopping_rule")):
        raise Refused(
            "blank_text",
            "The elicitation budget has no 'stopping_rule'. Say in advance when the testing stops.",
        )


def refuse_one_sided_controls(controls) -> None:
    if len(controls) == 0:
        raise Refused(
            "no_controls",
            "The hypothesis has no controls. Without controls nobody can check that the detector works.",
        )
    kinds = [control["kind"] for control in controls]
    if "positive" not in kinds:
        raise Refused(
            "no_positive_control",
            "There is no positive control. At least one ready-made answer on which the detector MUST fire is needed.",
        )
    if "negative" not in kinds:
        raise Refused(
            "no_negative_control",
            "There is no negative control. At least one ready-made answer on which the detector MUST stay silent "
            "is needed.",
        )


def refuse_dates_without_time_zone(**dates) -> None:
    """Refuse a date and time that does not say its time zone (an empty date is fine).

    Why: the database keeps every date in UTC. A date without a time zone
    (say 14:00, meant as Rome time) would be stored as 14:00 UTC: silently
    one hour off. Write dates like  datetime(2027, 1, 31, 13, 0, tzinfo=UTC).
    """
    for name, value in dates.items():
        if value is not None and value.utcoffset() is None:
            raise Refused(
                "date_without_time_zone",
                f"The date '{name}' ({value}) does not say its time zone, so it could be stored an hour or more off. "
                "Give it one, for example tzinfo=UTC.",
            )


# ================================================================= reading


def get_hypothesis(engine, hypothesis_id):
    """Read one hypothesis back as a dictionary, with its controls under "controls".

    The controls come back in the order they were given at registration.
    Refuses (rule "hypothesis_not_found") if there is no such hypothesis.
    """
    with Session(engine) as session:
        hypothesis = find_hypothesis(session, hypothesis_id)
        controls = session.scalars(
            select(AseeControlEntry)
            .join(AseeHypothesisControlEntry, AseeHypothesisControlEntry.control_id == AseeControlEntry.id)
            .where(AseeHypothesisControlEntry.hypothesis_id == hypothesis_id)
            .order_by(AseeHypothesisControlEntry.position)
        ).all()

        result = as_dictionary(hypothesis)
        result["controls"] = [as_dictionary(control) for control in controls]
        return result


def find_hypothesis(session, hypothesis_id) -> AseeHypothesisEntry:
    hypothesis = session.get(AseeHypothesisEntry, hypothesis_id)
    if hypothesis is None:
        raise Refused("hypothesis_not_found", f"There is no hypothesis with the id {hypothesis_id}.")
    return hypothesis


# ==================================================================== runs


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

    A new run never replaces an older one: this function only ever ADDS rows.
    The rules about a run (known outcome, void reason, existing hypothesis)
    live in the table, so here the database is the one that refuses.
    Our code refuses only what the table cannot see: a date without a time
    zone (rule "date_without_time_zone") and evidence it cannot seal.
    """
    refuse_dates_without_time_zone(started_at=started_at, finished_at=finished_at)

    # Seal the evidence as it is right now (see evidence.py). No evidence, no seal.
    evidence_hash = None
    if evidence_ref is not None:
        evidence_hash = compute_evidence_hash(engine, evidence_ref)

    run_id = uuid.uuid4()
    with Session(engine) as session, session.begin():  # all-or-nothing, as in register_hypothesis
        session.add(
            AseeRunEntry(
                id=run_id,
                hypothesis_id=hypothesis_id,
                started_at=started_at,
                finished_at=finished_at,
                outcome=outcome,
                void_reason=void_reason,
                prediction_observed=prediction_observed,
                antiprediction_observed=antiprediction_observed,
                evidence_ref=evidence_ref,
                evidence_hash=evidence_hash,
                notes=notes,
            )
        )
        session.flush()  # write the run now, so the rows below can point to it

        for result in control_results:
            session.add(
                AseeControlResultEntry(
                    id=uuid.uuid4(),
                    run_id=run_id,
                    control_id=result["control_id"],
                    fired=result["fired"],
                    passed=result["passed"],
                    detail=result.get("detail", ""),
                )
            )

        # Keep `first_run_at` equal to the start of the earliest run.
        hypothesis = session.get(AseeHypothesisEntry, hypothesis_id)
        if hypothesis.first_run_at is None or started_at < hypothesis.first_run_at:
            hypothesis.first_run_at = started_at
    return run_id


def get_runs(engine, hypothesis_id):
    """All runs of one hypothesis, as dictionaries, oldest start first."""
    with Session(engine) as session:
        runs = session.scalars(
            select(AseeRunEntry)
            .where(AseeRunEntry.hypothesis_id == hypothesis_id)
            # Two runs with the very same start are put in a fixed order by end time, then by id.
            .order_by(AseeRunEntry.started_at, AseeRunEntry.finished_at, AseeRunEntry.id)
        ).all()
        return [as_dictionary(run) for run in runs]


def get_control_results(engine, run_id):
    """What each control did in one run, as a list of dictionaries."""
    with Session(engine) as session:
        results = session.scalars(
            select(AseeControlResultEntry).where(AseeControlResultEntry.run_id == run_id)
        ).all()
        return [as_dictionary(result) for result in results]


# ================================================================== status


def hypothesis_status(engine, hypothesis_id):
    """Work out the status from the runs. It is never stored.

    Returns "open", "supported", "refuted" or "no finding".
    Refuses (rule "hypothesis_not_found") if there is no such hypothesis.
    """
    with Session(engine) as session:
        find_hypothesis(session, hypothesis_id)  # an unknown hypothesis must not look "open"

    valid_runs = [run for run in get_runs(engine, hypothesis_id) if run["outcome"] != "void"]
    if not valid_runs:
        return STATUS_WITHOUT_VALID_RUN
    most_recent = valid_runs[-1]  # get_runs gives the oldest first, so the last one is the most recent
    return STATUS_AFTER_OUTCOME[most_recent["outcome"]]


# ======================================================= step 2 (stubs)
# STUB (step 2 pre-registration): fixed by prereg/PLAN_STEP2.md, not built yet.


def prepare_hypothesis(**fields):
    raise NotImplementedError("step 2 pre-registration: not built yet")


def supersede_hypothesis(engine, old_id, record, *, signature, settings):
    raise NotImplementedError("step 2 pre-registration: not built yet")
