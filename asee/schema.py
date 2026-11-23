"""What is in the file besides our lock: triggers, views and table definitions that are not ours
(step 3, task R5; attack findings F06 and F11).

Step 2 checked only that the expected lock triggers were there and unchanged. A trigger that someone
ADDED was never looked at: one that silently drops every "refuted" run (`RAISE(IGNORE)`) passed every
check (F06). A column dropped from a table (`ALTER TABLE ... DROP COLUMN`) was not seen either (F11).

`schema_problems(engine)` lists, as (code, name, message):
  trigger_not_ours   a trigger on an ASEE table, or one whose text mentions an ASEE table, that is not one
                     of the lock triggers (lock.py). A name is not enough: an `asee_lock_...` name that is
                     not in the lock is still not ours.
  view_not_ours      a view whose text mentions an ASEE table (we make no views)
  table_changed      an ASEE table whose stored definition (its CREATE TABLE text) is not the one our code
                     makes: a column added, dropped or renamed, a rule changed
  table_missing      an ASEE table that is not in the file at all
The lock triggers themselves (missing or changed) are checked by lock.lock_problems.
"""

import re

from sqlalchemy.schema import CreateTable

from asee.lock import LOCK_TRIGGERS, same_sql
from asee.models import AseeBase

ASEE_TABLE_NAMES = tuple(AseeBase.metadata.tables)


def mentions_an_asee_table(sql) -> bool:
    """True if this SQL text names one of our tables (as a whole word, any letter case)."""
    return any(re.search(rf"\b{name}\b", sql or "", re.IGNORECASE) for name in ASEE_TABLE_NAMES)


def expected_table_sql(dialect) -> dict:
    """{table name: the CREATE TABLE text our code makes} -- exactly what create_all sends to SQLite."""
    return {name: str(CreateTable(table).compile(dialect=dialect)) for name, table in AseeBase.metadata.tables.items()}


def schema_problems(engine) -> list:
    """[(code, name, message)] for everything in the file that touches our tables and is not ours."""
    with engine.connect() as connection:
        rows = connection.exec_driver_sql("SELECT type, name, tbl_name, sql FROM sqlite_master").fetchall()
    problems = []
    tables_in_file = {name: sql for kind, name, _, sql in rows if kind == "table"}

    for kind, name, table, sql in rows:
        if kind == "trigger" and name not in LOCK_TRIGGERS and (table in ASEE_TABLE_NAMES or mentions_an_asee_table(sql)):
            problems.append(
                (
                    "trigger_not_ours",
                    name,
                    f"The file holds a trigger '{name}' (on table {table}) that is not part of the ASEE lock. "
                    "A trigger can refuse, change or silently drop rows; this one was added by someone else.",
                )
            )
        if kind == "view" and mentions_an_asee_table(sql):
            problems.append(
                (
                    "view_not_ours",
                    name,
                    f"The file holds a view '{name}' over ASEE tables. ASEE makes no views; with an INSTEAD OF "
                    "trigger a view can be used to change rows.",
                )
            )

    for name, expected in expected_table_sql(engine.dialect).items():
        if name not in tables_in_file:
            problems.append(("table_missing", name, f"The ASEE table {name} is not in the file."))
        elif not same_sql(tables_in_file[name] or "", expected):
            problems.append(
                (
                    "table_changed",
                    name,
                    f"The table {name} is not defined the way ASEE defines it: a column was added, dropped or "
                    "renamed, or a rule changed (for example with ALTER TABLE).",
                )
            )
    return problems
