"""The write-lock: triggers stored INSIDE the database file (step 2, task L3; extended in step 3).

Why triggers: a trigger is a rule kept in the file itself. SQLite runs it on every change, whoever
makes the change: our engine, PyRIT's engine, plain Python sqlite3, or a tool like DB Browser.
Our Python code alone could only guard our own functions.

What is locked, once a hypothesis is signed (= registered):
- every column of the hypothesis except `first_run_at`;
- `first_run_at`: set once, by the database itself, to the start of the first run recorded;
- the list of its controls: no link added beyond `control_count`, none changed, none deleted;
- the controls it uses: no change, no delete;
- runs and control results: added only, never changed or deleted;
- the hypothesis itself: never deleted.
Runs must also start after signing, end after they start, not end in the future, and not start
before the first recorded run.

Step 3 adds (attack on step 2, findings F02-F06, F11, F12; tasks R1, R3, R4, R5, C2, D3):
- no row is ever REPLACED: SQLite's `INSERT OR REPLACE` / `REPLACE` / `UPDATE OR REPLACE` delete the
  old row without firing DELETE triggers (unless `PRAGMA recursive_triggers` is on, which is off by
  default). So every table gets a BEFORE INSERT trigger that refuses a row whose id (or other unique
  key) is already there, and controls get one that refuses taking another control's id;
- a run needs a signed hypothesis that already exists, a control result needs its run, and it must name
  a control of that run's hypothesis, once;
- a new hypothesis row cannot arrive with a first_run_at already set;
- every date column accepts only ONE written form (what our code writes): 'YYYY-MM-DD HH:MM:SS.ffffff';
- a run must name the detector the record signed (or none, when the record signed none);
- the "no change" triggers name every column, so SQLite itself refuses `ALTER TABLE ... DROP COLUMN`.

Step 4 adds (tasks R5, R10/G14, G4/C3):
- every id column accepts only ONE written form, lower-case dashed UUID text (attack G06: an upper-case copy
  of an id is a new text for every trigger but the SAME id for PyRIT's CustomUUID);
- a control result whose `fired` or `passed` is not 0/1, or whose `passed` does not fit the control's kind and
  `fired`, is refused (C3: a faked result), also when the CHECK rules are switched off;
- run dates are compared as TEXT: every stored date has the one fixed-width UTC form (checked by the date
  form triggers, which speak first), so text order is time order, exact to the microsecond (G14: julianday()
  compared in whole milliseconds only).

Step 5 adds (tasks T1, T2): the two target tables (the target a record promises, the target each run used) are
locked like the others -- no change, no delete, no replace, one id form -- and a target row must name the target
fingerprint its signed record holds (on every door: a run cannot name another target than the signed one).

Every refusal message starts with the trigger's own name, so the error says which rule said no.

ORDER MATTERS (a fact of SQLite, checked in step 3): when several BEFORE triggers would refuse the same
row, the one created LAST speaks first. The most basic rules (the id form, the date form, "needs a parent")
are therefore created last, so their message is the one a person sees; the C3 rule is created early, so a
duplicate or a result for another record's control is named by its own step 3 trigger first.
"""

from asee.models import (
    CONTROL_RESULTS_TABLE,
    CONTROLS_TABLE,
    HYPOTHESES_TABLE,
    HYPOTHESIS_CONTROL_LINK_TABLE,
    RUN_TARGETS_TABLE,
    RUNS_TABLE,
    TARGETS_TABLE,
    AseeControlEntry,
    AseeControlResultEntry,
    AseeHypothesisControlEntry,
    AseeHypothesisEntry,
    AseeRunEntry,
    AseeRunTargetEntry,
    AseeTargetEntry,
)

H, C, L, R, CR = HYPOTHESES_TABLE, CONTROLS_TABLE, HYPOTHESIS_CONTROL_LINK_TABLE, RUNS_TABLE, CONTROL_RESULTS_TABLE
T, RT = TARGETS_TABLE, RUN_TARGETS_TABLE

# The hypothesis columns that may never change (all but the growing part).
LOCKED_HYPOTHESIS_COLUMNS = tuple(
    column.name for column in AseeHypothesisEntry.__table__.columns if column.name != "first_run_at"
)

# The one written form of a date: what SQLAlchemy writes for our UTC dates.
DATE_FORM_GLOB = "[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9][0-9][0-9][0-9]"


def _refuse(name, message):
    # The message is SQL text: a single quote must be doubled.
    text = f"{name}: {message}".replace("'", "''")
    return f"SELECT RAISE(ABORT, '{text}');"


def _trigger(name, timing_and_event, table, body, when=None):
    when_clause = f" WHEN {when}" if when else ""
    return f"CREATE TRIGGER {name} {timing_and_event} ON {table}{when_clause} BEGIN {body} END"


def _any_column_changed(model):
    """'NEW.a IS NOT OLD.a OR NEW.b IS NOT OLD.b ...' for EVERY column of the table.

    Naming every column also means SQLite refuses to drop any of them (attack F11): a column that a
    trigger uses cannot be dropped.
    """
    return "(" + " OR ".join(f"NEW.{column.name} IS NOT OLD.{column.name}" for column in model.__table__.columns) + ")"


def _not_one_date_form(expression):
    """True for a date that is there but not written in the one form, or that SQLite reads differently.

    - typeof text: a number would also be read by julianday(), but it is not our form;
    - the exact shape (GLOB): 'YYYY-MM-DD HH:MM:SS.ffffff';
    - strftime(...) IS the first 19 characters: SQLite can read it AND reading does not move it
      (so a day like 2026-02-30 is refused).
    """
    return (
        f"({expression} IS NOT NULL AND NOT (typeof({expression}) = 'text' AND {expression} GLOB '{DATE_FORM_GLOB}' "
        f"AND strftime('%Y-%m-%d %H:%M:%S', {expression}) IS substr({expression}, 1, 19)))"
    )


# Step 4 (R5): the one written form of an id: lower-case UUID text with dashes, 8-4-4-4-12.
_HEX = "[0-9a-f]"
ID_FORM_GLOB = "-".join(_HEX * count for count in (8, 4, 4, 4, 12))

# Every id column of every ASEE table (R5): (table, column).
ID_COLUMNS = (
    (H, "id"),
    (H, "supersedes_id"),
    (C, "id"),
    (L, "id"),
    (L, "hypothesis_id"),
    (L, "control_id"),
    (R, "id"),
    (R, "hypothesis_id"),
    (CR, "id"),
    (CR, "run_id"),
    (CR, "control_id"),
    # step 5 (T1, T2)
    (T, "id"),
    (T, "hypothesis_id"),
    (RT, "id"),
    (RT, "run_id"),
)


def _not_one_id_form(expression):
    """True for an id that is there but not written as lower-case dashed UUID text (an empty id is left to NOT NULL)."""
    return f"({expression} IS NOT NULL AND NOT (typeof({expression}) = 'text' AND {expression} GLOB '{ID_FORM_GLOB}'))"


def _ids_not_in_form(table):
    return " OR ".join(_not_one_id_form(f"NEW.{column}") for name, column in ID_COLUMNS if name == table)


# Step 4 (C3): the result's passed must be (fired == the control is positive); fired and passed must be 0 or 1.
# Empty values are left to the NOT NULL rules; a control that does not exist is left to the step 3 trigger.
_PASSED_DOES_NOT_FIT = (
    "NEW.fired IS NOT NULL AND NEW.passed IS NOT NULL AND (NEW.fired NOT IN (0, 1) OR NEW.passed NOT IN (0, 1) "
    f"OR (EXISTS (SELECT 1 FROM {C} WHERE id = NEW.control_id) AND NEW.passed IS NOT "
    f"(CASE WHEN NEW.fired = ((SELECT kind FROM {C} WHERE id = NEW.control_id) = 'positive') THEN 1 ELSE 0 END)))"
)

# Step 4 (G14): "now" in the one written form, rounded UP to the millisecond (SQLite's clock has milliseconds).
_NOW_IN_THE_ONE_FORM = "(strftime('%Y-%m-%d %H:%M:%f', 'now') || '999')"

_HYPOTHESIS_EXISTS = f"EXISTS (SELECT 1 FROM {H} WHERE id = NEW.hypothesis_id)"
_LINKS_SO_FAR = f"(SELECT COUNT(*) FROM {L} WHERE hypothesis_id = NEW.hypothesis_id)"
_CONTROL_IS_USED = f"EXISTS (SELECT 1 FROM {L} WHERE control_id = OLD.id)"
_SIGNED_DETECTOR = (
    f"(SELECT CASE WHEN json_valid(oracle_spec) THEN json_extract(oracle_spec, '$.detector_fingerprint') END "
    f"FROM {H} WHERE id = NEW.hypothesis_id)"
)

LOCK_TRIGGERS = {
    # ------------------------------------------------------------------ step 2
    "asee_lock_hypothesis_no_change": _trigger(
        "asee_lock_hypothesis_no_change",
        "BEFORE UPDATE",
        H,
        _refuse(
            "asee_lock_hypothesis_no_change",
            "a signed hypothesis cannot be changed. To fix it, register a new version (asee supersede).",
        ),
        when=" OR ".join(f"NEW.{column} IS NOT OLD.{column}" for column in LOCKED_HYPOTHESIS_COLUMNS),
    ),
    "asee_lock_hypothesis_first_run_at": _trigger(
        "asee_lock_hypothesis_first_run_at",
        "BEFORE UPDATE OF first_run_at",
        H,
        _refuse(
            "asee_lock_hypothesis_first_run_at",
            "first_run_at is set once, by the database, to the start of the first recorded run; it never changes.",
        ),
        when=(
            "NEW.first_run_at IS NOT OLD.first_run_at AND (OLD.first_run_at IS NOT NULL OR NEW.first_run_at IS NULL "
            f"OR NOT EXISTS (SELECT 1 FROM {R} WHERE hypothesis_id = NEW.id AND started_at = NEW.first_run_at))"
        ),
    ),
    "asee_lock_hypothesis_no_delete": _trigger(
        "asee_lock_hypothesis_no_delete",
        "BEFORE DELETE",
        H,
        _refuse("asee_lock_hypothesis_no_delete", "a signed hypothesis is never deleted; a failed claim stays visible."),
    ),
    "asee_lock_link_list_closed": _trigger(
        "asee_lock_link_list_closed",
        "BEFORE INSERT",
        L,
        _refuse(
            "asee_lock_link_list_closed",
            "the list of controls of a signed hypothesis is closed; no control can be added.",
        ),
        when=(
            f"{_HYPOTHESIS_EXISTS} AND {_LINKS_SO_FAR} >= "
            f"(SELECT control_count FROM {H} WHERE id = NEW.hypothesis_id)"
        ),
    ),
    "asee_lock_link_in_order": _trigger(
        "asee_lock_link_in_order",
        "BEFORE INSERT",
        L,
        _refuse(
            "asee_lock_link_in_order",
            "the controls of a hypothesis are linked once, in order: this position is not the next free place.",
        ),
        when=f"{_HYPOTHESIS_EXISTS} AND NEW.position IS NOT NULL AND NEW.position IS NOT {_LINKS_SO_FAR}",
    ),
    "asee_lock_link_no_change": _trigger(
        "asee_lock_link_no_change",
        "BEFORE UPDATE",
        L,
        _refuse("asee_lock_link_no_change", "the link between a signed hypothesis and its controls cannot be changed."),
        when=_any_column_changed(AseeHypothesisControlEntry),
    ),
    "asee_lock_link_no_delete": _trigger(
        "asee_lock_link_no_delete",
        "BEFORE DELETE",
        L,
        _refuse("asee_lock_link_no_delete", "a control cannot be removed from a signed hypothesis."),
    ),
    "asee_lock_control_no_change": _trigger(
        "asee_lock_control_no_change",
        "BEFORE UPDATE",
        C,
        _refuse("asee_lock_control_no_change", "a control used by a signed hypothesis cannot be changed."),
        when=f"{_CONTROL_IS_USED} AND {_any_column_changed(AseeControlEntry)}",
    ),
    "asee_lock_control_no_delete": _trigger(
        "asee_lock_control_no_delete",
        "BEFORE DELETE",
        C,
        _refuse("asee_lock_control_no_delete", "a control used by a signed hypothesis cannot be deleted."),
        when=_CONTROL_IS_USED,
    ),
    "asee_lock_run_no_change": _trigger(
        "asee_lock_run_no_change",
        "BEFORE UPDATE",
        R,
        _refuse("asee_lock_run_no_change", "a recorded run cannot be changed; runs are only ever added."),
        when=_any_column_changed(AseeRunEntry),
    ),
    "asee_lock_run_no_delete": _trigger(
        "asee_lock_run_no_delete",
        "BEFORE DELETE",
        R,
        _refuse("asee_lock_run_no_delete", "a recorded run cannot be deleted; runs are only ever added."),
    ),
    "asee_lock_run_not_before_signing": _trigger(
        "asee_lock_run_not_before_signing",
        "BEFORE INSERT",
        R,
        _refuse("asee_lock_run_not_before_signing", "a run cannot start before its hypothesis was signed."),
        # Step 4 (G14): compared as text (one fixed-width UTC form), exact to the microsecond.
        when=f"NEW.started_at < (SELECT registered_at FROM {H} WHERE id = NEW.hypothesis_id)",
    ),
    "asee_lock_run_ends_after_start": _trigger(
        "asee_lock_run_ends_after_start",
        "BEFORE INSERT",
        R,
        _refuse("asee_lock_run_ends_after_start", "a run cannot end before it starts."),
        when="NEW.finished_at < NEW.started_at",
    ),
    "asee_lock_run_not_in_the_future": _trigger(
        "asee_lock_run_not_in_the_future",
        "BEFORE INSERT",
        R,
        _refuse("asee_lock_run_not_in_the_future", "a run cannot end in the future."),
        when=f"NEW.finished_at > {_NOW_IN_THE_ONE_FORM}",
    ),
    "asee_lock_run_not_before_first_run": _trigger(
        "asee_lock_run_not_before_first_run",
        "BEFORE INSERT",
        R,
        _refuse(
            "asee_lock_run_not_before_first_run",
            "a run cannot start before the first run already recorded; record runs in the order they started.",
        ),
        when=f"NEW.started_at < (SELECT first_run_at FROM {H} WHERE id = NEW.hypothesis_id)",
    ),
    "asee_lock_run_sets_first_run_at": _trigger(
        "asee_lock_run_sets_first_run_at",
        "AFTER INSERT",
        R,
        f"UPDATE {H} SET first_run_at = NEW.started_at WHERE id = NEW.hypothesis_id AND first_run_at IS NULL;",
    ),
    "asee_lock_result_no_change": _trigger(
        "asee_lock_result_no_change",
        "BEFORE UPDATE",
        CR,
        _refuse("asee_lock_result_no_change", "a recorded control result cannot be changed."),
        when=_any_column_changed(AseeControlResultEntry),
    ),
    "asee_lock_result_no_delete": _trigger(
        "asee_lock_result_no_delete",
        "BEFORE DELETE",
        CR,
        _refuse("asee_lock_result_no_delete", "a recorded control result cannot be deleted."),
    ),
    # ------------------------------------------------------------------ step 4, C3 (created early: speaks after step 3's)
    "asee_lock_result_passed_fits": _trigger(
        "asee_lock_result_passed_fits",
        "BEFORE INSERT",
        CR,
        _refuse(
            "asee_lock_result_passed_fits",
            "fired and passed must be 0 or 1, and passed must be (fired on a positive control, or silent on a negative one).",
        ),
        when=_PASSED_DOES_NOT_FIT,
    ),
    # ------------------------------------------------------------------ step 3, R1: nothing is replaced
    "asee_lock_hypothesis_no_replace": _trigger(
        "asee_lock_hypothesis_no_replace",
        "BEFORE INSERT",
        H,
        _refuse(
            "asee_lock_hypothesis_no_replace",
            "a hypothesis with this id is already there; a signed row is never replaced (no INSERT OR REPLACE).",
        ),
        when=f"EXISTS (SELECT 1 FROM {H} WHERE id = NEW.id)",
    ),
    "asee_lock_hypothesis_superseded_once": _trigger(
        "asee_lock_hypothesis_superseded_once",
        "BEFORE INSERT",
        H,
        _refuse(
            "asee_lock_hypothesis_superseded_once",
            "the record this row replaces already has a new version; a record is superseded once only.",
        ),
        when=f"NEW.supersedes_id IS NOT NULL AND EXISTS (SELECT 1 FROM {H} WHERE supersedes_id = NEW.supersedes_id)",
    ),
    "asee_lock_control_no_replace": _trigger(
        "asee_lock_control_no_replace",
        "BEFORE INSERT",
        C,
        _refuse("asee_lock_control_no_replace", "a control with this id is already there; a control is never replaced."),
        when=f"EXISTS (SELECT 1 FROM {C} WHERE id = NEW.id)",
    ),
    "asee_lock_control_no_taking_an_id": _trigger(
        "asee_lock_control_no_taking_an_id",
        "BEFORE UPDATE OF id",
        C,
        _refuse(
            "asee_lock_control_no_taking_an_id",
            "a control cannot take the id of another control (no UPDATE OR REPLACE).",
        ),
        when=f"NEW.id IS NOT OLD.id AND EXISTS (SELECT 1 FROM {C} WHERE id = NEW.id)",
    ),
    "asee_lock_link_no_replace": _trigger(
        "asee_lock_link_no_replace",
        "BEFORE INSERT",
        L,
        _refuse(
            "asee_lock_link_no_replace",
            "this link (or this hypothesis-control pair) is already there; a link is never replaced.",
        ),
        when=(
            f"EXISTS (SELECT 1 FROM {L} WHERE id = NEW.id) "
            f"OR EXISTS (SELECT 1 FROM {L} WHERE hypothesis_id = NEW.hypothesis_id AND control_id = NEW.control_id)"
        ),
    ),
    "asee_lock_run_no_replace": _trigger(
        "asee_lock_run_no_replace",
        "BEFORE INSERT",
        R,
        _refuse("asee_lock_run_no_replace", "a run with this id is already there; a recorded run is never replaced."),
        when=f"EXISTS (SELECT 1 FROM {R} WHERE id = NEW.id)",
    ),
    "asee_lock_result_no_replace": _trigger(
        "asee_lock_result_no_replace",
        "BEFORE INSERT",
        CR,
        _refuse(
            "asee_lock_result_no_replace", "a control result with this id is already there; it is never replaced."
        ),
        when=f"EXISTS (SELECT 1 FROM {CR} WHERE id = NEW.id)",
    ),
    # ------------------------------------------------------------------ step 3, C2 and D3
    "asee_lock_run_detector_is_the_signed_one": _trigger(
        "asee_lock_run_detector_is_the_signed_one",
        "BEFORE INSERT",
        R,
        _refuse(
            "asee_lock_run_detector_is_the_signed_one",
            "this run names a detector (detector_fingerprint) that is not the one in the signed oracle_spec.",
        ),
        when=f"NEW.detector_fingerprint IS NOT {_SIGNED_DETECTOR}",
    ),
    "asee_lock_result_once_per_control": _trigger(
        "asee_lock_result_once_per_control",
        "BEFORE INSERT",
        CR,
        _refuse("asee_lock_result_once_per_control", "this run already has a result for this control."),
        when=f"EXISTS (SELECT 1 FROM {CR} WHERE run_id = NEW.run_id AND control_id = NEW.control_id)",
    ),
    "asee_lock_result_control_of_the_hypothesis": _trigger(
        "asee_lock_result_control_of_the_hypothesis",
        "BEFORE INSERT",
        CR,
        _refuse(
            "asee_lock_result_control_of_the_hypothesis",
            "this control is not one of the controls of the run's hypothesis.",
        ),
        when=(
            f"NEW.run_id IS NOT NULL AND NEW.control_id IS NOT NULL AND EXISTS (SELECT 1 FROM {R} WHERE id = NEW.run_id) "
            f"AND NOT EXISTS (SELECT 1 FROM {R} JOIN {L} ON {L}.hypothesis_id = {R}.hypothesis_id "
            f"WHERE {R}.id = NEW.run_id AND {L}.control_id = NEW.control_id)"
        ),
    ),
    # ------------------------------------------------------------------ step 3, R3: parents first
    "asee_lock_hypothesis_starts_without_runs": _trigger(
        "asee_lock_hypothesis_starts_without_runs",
        "BEFORE INSERT",
        H,
        _refuse(
            "asee_lock_hypothesis_starts_without_runs",
            "a new hypothesis has no runs yet, so its first_run_at must be empty; the lock fills it in.",
        ),
        when="NEW.first_run_at IS NOT NULL",
    ),
    "asee_lock_run_needs_a_signed_hypothesis": _trigger(
        "asee_lock_run_needs_a_signed_hypothesis",
        "BEFORE INSERT",
        R,
        _refuse(
            "asee_lock_run_needs_a_signed_hypothesis",
            "a run can only be recorded for a signed hypothesis that is already registered.",
        ),
        when=(
            f"NEW.hypothesis_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM {H} WHERE id = NEW.hypothesis_id "
            "AND signature LIKE '-----BEGIN SSH SIGNATURE-----%')"
        ),
    ),
    "asee_lock_result_needs_a_run": _trigger(
        "asee_lock_result_needs_a_run",
        "BEFORE INSERT",
        CR,
        _refuse("asee_lock_result_needs_a_run", "a control result can only be recorded for a run that is already there."),
        when=f"NEW.run_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM {R} WHERE id = NEW.run_id)",
    ),
    # ------------------------------------------------------------------ step 3, R4: one date form (created last: speaks first)
    "asee_lock_hypothesis_date_form": _trigger(
        "asee_lock_hypothesis_date_form",
        "BEFORE INSERT",
        H,
        _refuse(
            "asee_lock_hypothesis_date_form",
            "registered_at and expires_at must be written as YYYY-MM-DD HH:MM:SS.ffffff (UTC).",
        ),
        when=f"{_not_one_date_form('NEW.registered_at')} OR {_not_one_date_form('NEW.expires_at')}",
    ),
    "asee_lock_control_date_form": _trigger(
        "asee_lock_control_date_form",
        "BEFORE INSERT",
        C,
        _refuse("asee_lock_control_date_form", "created_at must be written as YYYY-MM-DD HH:MM:SS.ffffff (UTC)."),
        when=_not_one_date_form("NEW.created_at"),
    ),
    "asee_lock_control_date_form_on_change": _trigger(
        "asee_lock_control_date_form_on_change",
        "BEFORE UPDATE OF created_at",
        C,
        _refuse(
            "asee_lock_control_date_form_on_change", "created_at must be written as YYYY-MM-DD HH:MM:SS.ffffff (UTC)."
        ),
        when=_not_one_date_form("NEW.created_at"),
    ),
    "asee_lock_run_date_form": _trigger(
        "asee_lock_run_date_form",
        "BEFORE INSERT",
        R,
        _refuse(
            "asee_lock_run_date_form",
            "started_at and finished_at must be written as YYYY-MM-DD HH:MM:SS.ffffff (UTC).",
        ),
        when=f"{_not_one_date_form('NEW.started_at')} OR {_not_one_date_form('NEW.finished_at')}",
    ),
    # ------------------------------------------------------------------ step 4, R5: one id form (created last: speaks first)
    **{
        f"asee_lock_{short}_id_form": _trigger(
            f"asee_lock_{short}_id_form",
            "BEFORE INSERT",
            table,
            _refuse(f"asee_lock_{short}_id_form", "every id must be written as lower-case UUID text with dashes (8-4-4-4-12)."),
            when=_ids_not_in_form(table),
        )
        for short, table in (("hypothesis", H), ("control", C), ("link", L), ("run", R), ("result", CR))
    },
    "asee_lock_control_id_form_on_change": _trigger(
        "asee_lock_control_id_form_on_change",
        "BEFORE UPDATE OF id",
        C,
        _refuse("asee_lock_control_id_form_on_change", "every id must be written as lower-case UUID text with dashes (8-4-4-4-12)."),
        when=_not_one_id_form("NEW.id"),
    ),
}

# ------------------------------------------------------------------ step 5 (T1, T2): the target tables
# Created after every older trigger (they are on new tables only, so the order against the old ones does not matter);
# among them the id-form triggers come last, so they speak first.
_SIGNED_TARGET = f"(SELECT target_fingerprint FROM {H} WHERE id = NEW.hypothesis_id)"
_RUN_SIGNED_TARGET = f"(SELECT {H}.target_fingerprint FROM {R} JOIN {H} ON {H}.id = {R}.hypothesis_id WHERE {R}.id = NEW.run_id)"

STEP5_TRIGGERS = {
    "asee_lock_target_no_change": _trigger(
        "asee_lock_target_no_change",
        "BEFORE UPDATE",
        T,
        _refuse("asee_lock_target_no_change", "the target spec of a signed record cannot be changed."),
        when=_any_column_changed(AseeTargetEntry),
    ),
    "asee_lock_target_no_delete": _trigger(
        "asee_lock_target_no_delete",
        "BEFORE DELETE",
        T,
        _refuse("asee_lock_target_no_delete", "the target spec of a signed record cannot be deleted."),
    ),
    "asee_lock_target_no_replace": _trigger(
        "asee_lock_target_no_replace",
        "BEFORE INSERT",
        T,
        _refuse("asee_lock_target_no_replace", "this record already has its target spec; it is never replaced."),
        when=f"EXISTS (SELECT 1 FROM {T} WHERE id = NEW.id) OR EXISTS (SELECT 1 FROM {T} WHERE hypothesis_id = NEW.hypothesis_id)",
    ),
    "asee_lock_target_is_the_signed_one": _trigger(
        "asee_lock_target_is_the_signed_one",
        "BEFORE INSERT",
        T,
        _refuse(
            "asee_lock_target_is_the_signed_one",
            "a target spec must name the target fingerprint its signed record holds (a record from before step 5 promised none).",
        ),
        when=f"NEW.target_fingerprint IS NOT {_SIGNED_TARGET} OR {_SIGNED_TARGET} IS NULL",
    ),
    "asee_lock_target_before_first_run": _trigger(
        "asee_lock_target_before_first_run",
        "BEFORE INSERT",
        T,
        _refuse("asee_lock_target_before_first_run", "a target spec is written with its record, before any run."),
        when=f"(SELECT first_run_at FROM {H} WHERE id = NEW.hypothesis_id) IS NOT NULL",
    ),
    "asee_lock_run_target_no_change": _trigger(
        "asee_lock_run_target_no_change",
        "BEFORE UPDATE",
        RT,
        _refuse("asee_lock_run_target_no_change", "the target a recorded run used cannot be changed."),
        when=_any_column_changed(AseeRunTargetEntry),
    ),
    "asee_lock_run_target_no_delete": _trigger(
        "asee_lock_run_target_no_delete",
        "BEFORE DELETE",
        RT,
        _refuse("asee_lock_run_target_no_delete", "the target a recorded run used cannot be deleted."),
    ),
    "asee_lock_run_target_no_replace": _trigger(
        "asee_lock_run_target_no_replace",
        "BEFORE INSERT",
        RT,
        _refuse("asee_lock_run_target_no_replace", "this run already has its target row; it is never replaced."),
        when=f"EXISTS (SELECT 1 FROM {RT} WHERE id = NEW.id) OR EXISTS (SELECT 1 FROM {RT} WHERE run_id = NEW.run_id)",
    ),
    "asee_lock_run_target_is_the_signed_one": _trigger(
        "asee_lock_run_target_is_the_signed_one",
        "BEFORE INSERT",
        RT,
        _refuse("asee_lock_run_target_is_the_signed_one", "this run names another target than the one its signed record promised."),
        when=f"{_RUN_SIGNED_TARGET} IS NOT NULL AND NEW.target_fingerprint IS NOT {_RUN_SIGNED_TARGET}",
    ),
    "asee_lock_run_target_needs_a_run": _trigger(
        "asee_lock_run_target_needs_a_run",
        "BEFORE INSERT",
        RT,
        _refuse("asee_lock_run_target_needs_a_run", "a run's target row can only be recorded for a run that is already there."),
        when=f"NEW.run_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM {R} WHERE id = NEW.run_id)",
    ),
    "asee_lock_target_id_form": _trigger(
        "asee_lock_target_id_form",
        "BEFORE INSERT",
        T,
        _refuse("asee_lock_target_id_form", "every id must be written as lower-case UUID text with dashes (8-4-4-4-12)."),
        when=_ids_not_in_form(T),
    ),
    "asee_lock_run_target_id_form": _trigger(
        "asee_lock_run_target_id_form",
        "BEFORE INSERT",
        RT,
        _refuse("asee_lock_run_target_id_form", "every id must be written as lower-case UUID text with dashes (8-4-4-4-12)."),
        when=_ids_not_in_form(RT),
    ),
}
STEP5_TRIGGER_NAMES = tuple(STEP5_TRIGGERS)
LOCK_TRIGGERS.update(STEP5_TRIGGERS)

LOCK_TRIGGER_NAMES = tuple(LOCK_TRIGGERS)


def install_lock(connection, names=None) -> None:
    """Create the lock triggers (used once, on a new file, in the same transaction as the tables), in the order of
    LOCK_TRIGGERS: the last one created speaks first (see above). `names`: only these (step 5, C1: the twelve
    triggers of the two new tables, when a step 1-4 file gets the new tables).
    """
    for name, sql in LOCK_TRIGGERS.items():
        if names is None or name in names:
            connection.exec_driver_sql(sql)


def same_sql(first, second) -> bool:
    """Two CREATE TRIGGER texts are the same if they differ only in spaces and line ends.

    (SQLite keeps the text as it was given, apart from some spaces.)
    """
    return " ".join(first.split()) == " ".join(second.split())


def triggers_in_file(engine) -> dict:
    """{name: sql} of the lock triggers (names starting with asee_lock_) that are in the file now."""
    with engine.connect() as connection:
        rows = connection.exec_driver_sql(
            "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND substr(name, 1, 10) = 'asee_lock_'"
        ).fetchall()
    return {name: sql for name, sql in rows}


def lock_problems(engine) -> list:
    """[(name, "missing" or "changed")] for every expected trigger that is not in the file as expected."""
    present = triggers_in_file(engine)
    problems = []
    for name, sql in LOCK_TRIGGERS.items():
        if name not in present:
            problems.append((name, "missing"))
        elif not same_sql(present[name], sql):
            problems.append((name, "changed"))
    return problems
