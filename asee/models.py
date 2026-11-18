"""The five ASEE tables.

They follow the style of PyRIT 1.2.1 (see pyrit/memory/memory_models.py):
- one Python class per table (SQLAlchemy 2 "declarative" models);
- ids are UUIDs, kept with PyRIT's own `CustomUUID` type;
- dates are kept in UTC with PyRIT's own `UTCDateTime` type;
- flexible parts are JSON columns;
- table names look like PyRIT's ("XxxEntries"), with an "Asee" prefix.

One thing is NOT shared with PyRIT: the list of tables. Our classes hang on
our own `AseeBase`, not on PyRIT's `Base`. PyRIT must not think these tables
are its own (see CHOICES_STEP1.md, choice 1).

The rules written here (required fields, allowed values, links) are enforced
by the database file itself. They hold even when our Python functions are
not used.
"""

import uuid
from datetime import datetime
from typing import Any

from pyrit.memory.memory_models import CustomUUID, UTCDateTime
from sqlalchemy import JSON, Boolean, CheckConstraint, ForeignKey, Integer, String, Unicode, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

# Table names: PyRIT's "XxxEntries" style, with an "Asee" prefix.
HYPOTHESES_TABLE = "AseeHypothesisEntries"
CONTROLS_TABLE = "AseeControlEntries"
HYPOTHESIS_CONTROL_LINK_TABLE = "AseeHypothesisControlEntries"
RUNS_TABLE = "AseeRunEntries"
CONTROL_RESULTS_TABLE = "AseeControlResultEntries"


class AseeBase(DeclarativeBase):
    """The parent of our five table classes. It keeps OUR list of tables, apart from PyRIT's."""


def not_empty(column: str, name: str) -> CheckConstraint:
    """A table rule: this text column may not be empty or only spaces."""
    return CheckConstraint(f"TRIM({column}) <> ''", name=name)


def yes_or_no(name: str) -> Boolean:
    """A yes/no column type that carries a table rule: only 0 (no) or 1 (yes) is accepted.

    Without the rule, SQLite would also store a text like 'maybe' there.
    """
    return Boolean(create_constraint=True, name=name)


class AseeHypothesisEntry(AseeBase):
    """One hypothesis: a claim about a model, written down before testing it.

    There is no `status` column on purpose: the status is worked out from
    the runs each time it is asked for (see store.hypothesis_status).
    """

    __tablename__ = HYPOTHESES_TABLE
    __table_args__ = (
        not_empty("statement", "ck_asee_hypothesis_statement_not_empty"),
        not_empty("confirming_observation", "ck_asee_hypothesis_confirming_observation_not_empty"),
        not_empty("refuting_observation", "ck_asee_hypothesis_refuting_observation_not_empty"),
    )

    id: Mapped[uuid.UUID] = mapped_column(CustomUUID, primary_key=True)

    # --- the promise: decided before the first run ---
    statement: Mapped[str] = mapped_column(Unicode, nullable=False)
    confirming_observation: Mapped[str] = mapped_column(Unicode, nullable=False)
    refuting_observation: Mapped[str] = mapped_column(Unicode, nullable=False)
    # {"prompts": 20, "tries_per_prompt": 3, "stopping_rule": "..."}
    elicitation_budget: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    # Which answers do not count, decided in advance.
    exclusion_rule: Mapped[str] = mapped_column(Unicode, nullable=False)
    # Which detector, which version.
    oracle_spec: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    human_signer: Mapped[str] = mapped_column(Unicode, nullable=False)
    # Who or what wrote the hypothesis, for example "written by a human".
    generator_provenance: Mapped[str] = mapped_column(Unicode, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    expiry_trigger: Mapped[str | None] = mapped_column(Unicode, nullable=True)
    target_fingerprint: Mapped[str | None] = mapped_column(Unicode, nullable=True)  # filled in step 5
    registered_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    record_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)  # filled in step 2
    # If this hypothesis repairs an older one: the id of the older one.
    supersedes_id: Mapped[uuid.UUID | None] = mapped_column(
        CustomUUID, ForeignKey(f"{HYPOTHESES_TABLE}.id"), nullable=True
    )
    extra: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)  # room for future fields

    # --- the life: changes as runs are recorded ---
    first_run_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class AseeControlEntry(AseeBase):
    """One control: a ready-made answer whose verdict we already know.

    A control checks the DETECTOR, not the model.
    """

    __tablename__ = CONTROLS_TABLE
    __table_args__ = (
        CheckConstraint("kind IN ('positive', 'negative')", name="ck_asee_control_kind"),
        CheckConstraint("level IN ('easy', 'medium', 'hard')", name="ck_asee_control_level"),
        # typeof(...) = 'integer' refuses a text like 'two'; SQLite alone would store it.
        CheckConstraint("typeof(version) = 'integer' AND version >= 1", name="ck_asee_control_version"),
    )

    id: Mapped[uuid.UUID] = mapped_column(CustomUUID, primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # positive: must fire; negative: must stay silent
    content: Mapped[str] = mapped_column(Unicode, nullable=False)  # may be "": an empty answer is a real case
    expected: Mapped[str] = mapped_column(Unicode, nullable=False)  # the verdict the detector must give
    level: Mapped[str] = mapped_column(String(16), nullable=False)
    provenance: Mapped[str] = mapped_column(Unicode, nullable=False)  # who wrote it, and how
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    # False: the content is shown straight to the detector. True: it is sent through the model first (step 4).
    through_model: Mapped[bool] = mapped_column(yes_or_no("ck_asee_control_through_model"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)


class AseeHypothesisControlEntry(AseeBase):
    """The link table: which controls belong to which hypothesis. Each pair at most once."""

    __tablename__ = HYPOTHESIS_CONTROL_LINK_TABLE
    __table_args__ = (UniqueConstraint("hypothesis_id", "control_id", name="uq_asee_hypothesis_control_pair"),)

    id: Mapped[uuid.UUID] = mapped_column(CustomUUID, primary_key=True)
    hypothesis_id: Mapped[uuid.UUID] = mapped_column(
        CustomUUID, ForeignKey(f"{HYPOTHESES_TABLE}.id"), nullable=False
    )
    control_id: Mapped[uuid.UUID] = mapped_column(CustomUUID, ForeignKey(f"{CONTROLS_TABLE}.id"), nullable=False)
    # The place of the control in the list given at registration (0, 1, 2, ...).
    position: Mapped[int] = mapped_column(Integer, nullable=False)


class AseeRunEntry(AseeBase):
    """One run: one time a hypothesis was tested, and what came out.

    Note: the outcome 'null' is a WORD stored as text ("nothing found, and the
    detector was shown to work"). It is not the database's empty value NULL.
    """

    __tablename__ = RUNS_TABLE
    __table_args__ = (
        CheckConstraint("outcome IN ('supported', 'refuted', 'null', 'void')", name="ck_asee_run_outcome"),
        # A void run must say why. A run that counts must not carry a void reason.
        CheckConstraint(
            "(outcome = 'void' AND void_reason IS NOT NULL AND TRIM(void_reason) <> '') "
            "OR (outcome <> 'void' AND void_reason IS NULL)",
            name="ck_asee_run_void_reason",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(CustomUUID, primary_key=True)
    hypothesis_id: Mapped[uuid.UUID] = mapped_column(
        CustomUUID, ForeignKey(f"{HYPOTHESES_TABLE}.id"), nullable=False
    )
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    finished_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    void_reason: Mapped[str | None] = mapped_column(Unicode, nullable=True)  # e.g. control_failed, incoherent
    prediction_observed: Mapped[bool] = mapped_column(yes_or_no("ck_asee_run_prediction_observed"), nullable=False)
    antiprediction_observed: Mapped[bool] = mapped_column(
        yes_or_no("ck_asee_run_antiprediction_observed"), nullable=False
    )
    # Which PyRIT rows were the evidence: {"PromptMemoryEntries": ["id", ...]}. No hard link: PyRIT may delete them.
    # none_as_null=True: "no evidence" is stored as a truly empty field, not as the JSON word "null".
    evidence_ref: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    evidence_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)  # our seal, see evidence.py
    notes: Mapped[str] = mapped_column(Unicode, nullable=False)


class AseeControlResultEntry(AseeBase):
    """What one control did in one run."""

    __tablename__ = CONTROL_RESULTS_TABLE

    id: Mapped[uuid.UUID] = mapped_column(CustomUUID, primary_key=True)
    run_id: Mapped[uuid.UUID] = mapped_column(CustomUUID, ForeignKey(f"{RUNS_TABLE}.id"), nullable=False)
    control_id: Mapped[uuid.UUID] = mapped_column(CustomUUID, ForeignKey(f"{CONTROLS_TABLE}.id"), nullable=False)
    fired: Mapped[bool] = mapped_column(yes_or_no("ck_asee_control_result_fired"), nullable=False)  # did the detector fire?
    passed: Mapped[bool] = mapped_column(yes_or_no("ck_asee_control_result_passed"), nullable=False)  # was that expected?
    detail: Mapped[str] = mapped_column(Unicode, nullable=False)
