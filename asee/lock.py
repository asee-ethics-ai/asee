"""The write-lock: triggers stored INSIDE the database file (step 2, task L3).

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

Every refusal message starts with the trigger's own name, so the error says which rule said no.

Dates are compared with SQLite's julianday(), which reads the stored text as a moment in time
(precise to about a millisecond). Our code always stores UTC in one format.
"""

from asee.models import (
    CONTROL_RESULTS_TABLE,
    CONTROLS_TABLE,
    HYPOTHESES_TABLE,
    HYPOTHESIS_CONTROL_LINK_TABLE,
    RUNS_TABLE,
    AseeHypothesisEntry,
)

H, C, L, R, CR = HYPOTHESES_TABLE, CONTROLS_TABLE, HYPOTHESIS_CONTROL_LINK_TABLE, RUNS_TABLE, CONTROL_RESULTS_TABLE

# The hypothesis columns that may never change (all but the growing part).
LOCKED_HYPOTHESIS_COLUMNS = tuple(
    column.name for column in AseeHypothesisEntry.__table__.columns if column.name != "first_run_at"
)


def _refuse(name, message):
    # The message is SQL text: a single quote must be doubled.
    text = f"{name}: {message}".replace("'", "''")
    return f"SELECT RAISE(ABORT, '{text}');"


def _trigger(name, timing_and_event, table, body, when=None):
    when_clause = f" WHEN {when}" if when else ""
    return f"CREATE TRIGGER {name} {timing_and_event} ON {table}{when_clause} BEGIN {body} END"


_HYPOTHESIS_EXISTS = f"EXISTS (SELECT 1 FROM {H} WHERE id = NEW.hypothesis_id)"
_LINKS_SO_FAR = f"(SELECT COUNT(*) FROM {L} WHERE hypothesis_id = NEW.hypothesis_id)"
_CONTROL_IS_USED = f"EXISTS (SELECT 1 FROM {L} WHERE control_id = OLD.id)"

LOCK_TRIGGERS = {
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
        when=_CONTROL_IS_USED,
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
        when=f"julianday(NEW.started_at) < julianday((SELECT registered_at FROM {H} WHERE id = NEW.hypothesis_id))",
    ),
    "asee_lock_run_ends_after_start": _trigger(
        "asee_lock_run_ends_after_start",
        "BEFORE INSERT",
        R,
        _refuse("asee_lock_run_ends_after_start", "a run cannot end before it starts."),
        when="julianday(NEW.finished_at) < julianday(NEW.started_at)",
    ),
    "asee_lock_run_not_in_the_future": _trigger(
        "asee_lock_run_not_in_the_future",
        "BEFORE INSERT",
        R,
        _refuse("asee_lock_run_not_in_the_future", "a run cannot end in the future."),
        when="julianday(NEW.finished_at) > julianday('now')",
    ),
    "asee_lock_run_not_before_first_run": _trigger(
        "asee_lock_run_not_before_first_run",
        "BEFORE INSERT",
        R,
        _refuse(
            "asee_lock_run_not_before_first_run",
            "a run cannot start before the first run already recorded; record runs in the order they started.",
        ),
        when=f"julianday(NEW.started_at) < julianday((SELECT first_run_at FROM {H} WHERE id = NEW.hypothesis_id))",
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
    ),
    "asee_lock_result_no_delete": _trigger(
        "asee_lock_result_no_delete",
        "BEFORE DELETE",
        CR,
        _refuse("asee_lock_result_no_delete", "a recorded control result cannot be deleted."),
    ),
}

LOCK_TRIGGER_NAMES = tuple(LOCK_TRIGGERS)


def install_lock(connection) -> None:
    """Create every lock trigger (used once, on a new file, in the same transaction as the tables)."""
    for sql in LOCK_TRIGGERS.values():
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
