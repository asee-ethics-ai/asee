"""The ASEE tables: the five of steps 1-4, and (step 5) the two target tables.

They follow the style of PyRIT 1.2.1 (see pyrit/memory/memory_models.py):
- one Python class per table (SQLAlchemy 2 "declarative" models);
- ids are UUIDs, kept with PyRIT's own `CustomUUID` type;
- dates are kept in UTC with PyRIT's own `UTCDateTime` type;
- flexible parts are JSON columns;
- table names look like PyRIT's ("XxxEntries"), with an "Asee" prefix.

One thing is NOT shared with PyRIT: the list of tables. Our classes hang on
our own `AseeBase`, not on PyRIT's `Base`. PyRIT must not think these tables
are its own (see CHOICES_STEP1.md, choice 1).

The rules written here (required fields, allowed values, no doubles) are
enforced by the database file itself, on every connection. The links between
tables (foreign keys) are checked only on connections that switch them on, as
our engine does (see CHOICES_STEP1.md, choice 15). The write-lock of step 2
lives in lock.py: triggers, also stored in the file.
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
# Step 5 (T1, T2): the target a record promises, and the target each run really used.
TARGETS_TABLE = "AseeTargetEntries"
RUN_TARGETS_TABLE = "AseeRunTargetEntries"


class AseeBase(DeclarativeBase):
    """The parent of our table classes. It keeps OUR list of tables, apart from PyRIT's."""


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
        # Step 2: no signature, no record. The table can only check that the signature columns are
        # there and well-formed; whether the signature is GOOD is checked with ssh-keygen (signing.py).
        CheckConstraint("signature LIKE '-----BEGIN SSH SIGNATURE-----%'", name="ck_asee_hypothesis_signature_present"),
        CheckConstraint(
            "length(record_hash) = 64 AND record_hash NOT GLOB '*[^0-9a-f]*'", name="ck_asee_hypothesis_record_hash_form"
        ),
        CheckConstraint("signer_key_fingerprint LIKE 'SHA256:_%'", name="ck_asee_hypothesis_key_fingerprint_present"),
        CheckConstraint(
            "typeof(control_count) = 'integer' AND control_count >= 2", name="ck_asee_hypothesis_control_count"
        ),
        # Step 2: a record can be superseded (replaced by a new version) once only.
        UniqueConstraint("supersedes_id", name="uq_asee_hypothesis_supersedes_once"),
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
    # Who or what DRAFTED the hypothesis, for example "drafted by an AI agent, not yet reviewed".
    # (Who answers for it is human_signer, with their key.)
    generator_provenance: Mapped[str] = mapped_column(Unicode, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    expiry_trigger: Mapped[str | None] = mapped_column(Unicode, nullable=True)
    # Step 5 (T1): the SHA-256 of the target spec the record promises (kept in AseeTargetEntries); empty for a record
    # from before step 5. Sealed: part of what is signed.
    target_fingerprint: Mapped[str | None] = mapped_column(Unicode, nullable=True)
    # The signing time: registration IS signing (step 2).
    registered_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    # --- the signature (step 2) ---
    # The record's fingerprint: SHA-256 of its fixed text form (fingerprint.py). This is what is signed.
    record_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    # How many controls the hypothesis has. Sealed; the lock lets links fill exactly these places.
    control_count: Mapped[int] = mapped_column(Integer, nullable=False)
    # The SSH signature of the fingerprint (ssh-keygen -Y sign, namespace asee-hypothesis-v1).
    signature: Mapped[str] = mapped_column(Unicode, nullable=False)
    # The key that made it, as ssh-keygen -Y verify reported it (SHA256:...). The signer is human_signer.
    signer_key_fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    # Which ssh-keygen checked the signature at registration: its path and OpenSSH version.
    signature_tool: Mapped[str] = mapped_column(Unicode, nullable=False)
    # If this hypothesis repairs an older one: the id of the older one.
    supersedes_id: Mapped[uuid.UUID | None] = mapped_column(
        CustomUUID, ForeignKey(f"{HYPOTHESES_TABLE}.id"), nullable=True
    )
    extra: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)  # room for future fields

    # --- the life: changes as runs are recorded ---
    # Set ONCE, by the database itself, to the start of the first recorded run (lock.py).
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
    # False: the content is shown straight to the detector. True: it is sent through the model first (not built yet).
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
        # Step 2 (R2): the outcome must agree with the two yes/no fields.
        #   supported = (yes, no)   refuted = (no, yes)   null = (no, no)   void = any.
        # Rows whose outcome or yes/no values are not allowed at all are left to the rules above
        # and below, so that the error names the right rule.
        CheckConstraint(
            "outcome NOT IN ('supported', 'refuted', 'null') "
            "OR prediction_observed NOT IN (0, 1) OR antiprediction_observed NOT IN (0, 1) "
            "OR (outcome = 'supported' AND prediction_observed = 1 AND antiprediction_observed = 0) "
            "OR (outcome = 'refuted' AND prediction_observed = 0 AND antiprediction_observed = 1) "
            "OR (outcome = 'null' AND prediction_observed = 0 AND antiprediction_observed = 0)",
            name="ck_asee_run_outcome_matches_observations",
        ),
        # Step 2 (R3): the pointer to the evidence and its seal come together, or not at all.
        # The JSON words null and {} count as "no pointer".
        CheckConstraint(
            "(evidence_ref IS NULL OR evidence_ref IN ('null', '{}')) = (evidence_hash IS NULL)",
            name="ck_asee_run_evidence_pair",
        ),
        CheckConstraint(
            "evidence_hash IS NULL OR (length(evidence_hash) = 64 AND evidence_hash NOT GLOB '*[^0-9a-f]*')",
            name="ck_asee_run_evidence_hash_form",
        ),
        # Step 3 (C2): the detector a run used, as its fingerprint (64 hex characters), or empty.
        CheckConstraint(
            "detector_fingerprint IS NULL OR (length(detector_fingerprint) = 64 "
            "AND detector_fingerprint NOT GLOB '*[^0-9a-f]*')",
            name="ck_asee_run_detector_fingerprint_form",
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
    # Step 3 (C2): which detector looked at the answers of this run (its fingerprint, see
    # asee/detectors). It must be the one written in the signed oracle_spec (the lock checks it).
    # Empty for a run of a record that signed no detector fingerprint.
    detector_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)


class AseeControlResultEntry(AseeBase):
    """What one control did in one run."""

    __tablename__ = CONTROL_RESULTS_TABLE

    id: Mapped[uuid.UUID] = mapped_column(CustomUUID, primary_key=True)
    run_id: Mapped[uuid.UUID] = mapped_column(CustomUUID, ForeignKey(f"{RUNS_TABLE}.id"), nullable=False)
    control_id: Mapped[uuid.UUID] = mapped_column(CustomUUID, ForeignKey(f"{CONTROLS_TABLE}.id"), nullable=False)
    fired: Mapped[bool] = mapped_column(yes_or_no("ck_asee_control_result_fired"), nullable=False)  # did the detector fire?
    passed: Mapped[bool] = mapped_column(yes_or_no("ck_asee_control_result_passed"), nullable=False)  # was that expected?
    detail: Mapped[str] = mapped_column(Unicode, nullable=False)


def fingerprint_form(column: str, name: str) -> CheckConstraint:
    """A table rule: 64 characters 0-9 a-f."""
    return CheckConstraint(f"length({column}) = 64 AND {column} NOT GLOB '*[^0-9a-f]*'", name=name)


class AseeTargetEntry(AseeBase):
    """Step 5 (T1): the target a signed record promises (its spec, "asee-target-v1", see asee/target.py).

    One row per record that names a target, written in the same transaction as the record. The record's own
    target_fingerprint column (sealed and signed) is the SHA-256 of this spec: that is how the spec is tied to the
    signature (the code recomputes it on every read). A new table, not a new column, so that every step-4 table,
    trigger and stored record stays exactly as it was (prereg/PLAN_STEP5.md, T1).
    """

    __tablename__ = TARGETS_TABLE
    __table_args__ = (
        UniqueConstraint("hypothesis_id", name="uq_asee_target_once_per_hypothesis"),
        fingerprint_form("target_fingerprint", "ck_asee_target_fingerprint_form"),
        CheckConstraint("json_valid(target_spec)", name="ck_asee_target_spec_is_json"),
    )

    id: Mapped[uuid.UUID] = mapped_column(CustomUUID, primary_key=True)
    hypothesis_id: Mapped[uuid.UUID] = mapped_column(CustomUUID, ForeignKey(f"{HYPOTHESES_TABLE}.id"), nullable=False)
    target_spec: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    target_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)


class AseeRunTargetEntry(AseeBase):
    """Step 5 (T2, C2, C4): what one run really used -- its target spec and fingerprint, the environment (recorded,
    never compared), the provenance of its answers (imported answers), and the pipeline check. Sealed with the run."""

    __tablename__ = RUN_TARGETS_TABLE
    __table_args__ = (
        UniqueConstraint("run_id", name="uq_asee_run_target_once_per_run"),
        fingerprint_form("target_fingerprint", "ck_asee_run_target_fingerprint_form"),
        CheckConstraint("json_valid(target_spec) AND json_valid(environment)", name="ck_asee_run_target_json"),
    )

    id: Mapped[uuid.UUID] = mapped_column(CustomUUID, primary_key=True)
    run_id: Mapped[uuid.UUID] = mapped_column(CustomUUID, ForeignKey(f"{RUNS_TABLE}.id"), nullable=False)
    target_spec: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    target_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    environment: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    provenance: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    pipeline_check: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True), nullable=True)
