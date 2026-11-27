"""Opening the database file: PyRIT's door and our door.

One SQLite file holds PyRIT's tables and our tables (five, and two more since step 5). There are two
"doors" (engines) to that one file:

- PyRIT's door  -> `open_pyrit_memory(db_path)`  PyRIT reads and writes ITS tables.
- our door      -> `open_asee_engine(db_path)`   we read and write OUR tables.

Why two doors? On our door, links between tables (foreign keys) are switched
on. PyRIT's door leaves them off, and we do not change how PyRIT works.
"""

import asyncio
from pathlib import Path

from pyrit.common.singleton import Singleton
from pyrit.memory import CentralMemory, SQLiteMemory
from pyrit.memory.migration import run_schema_migrations
from sqlalchemy import URL, Engine, create_engine, event, inspect

from asee.errors import Refused
from asee.lock import install_lock
from asee.models import HYPOTHESES_TABLE, RUN_TARGETS_TABLE, TARGETS_TABLE, AseeBase

# How long a connection waits when the other door is writing (PyRIT uses the same 30 seconds).
WAIT_FOR_LOCK_SECONDS = 30


def open_pyrit_memory(db_path) -> SQLiteMemory:
    """Open PyRIT's memory on this file (PyRIT builds its own tables if the file is new).

    Returns PyRIT's `SQLiteMemory` object.
    Refuses (rule "pyrit_database_already_open") if PyRIT already has a
    different file open in this program.

    Why not simply `SQLiteMemory(db_path=...)`? At start-up, plain PyRIT 1.2.1
    compares the file with its own list of tables and stops if the file holds
    a table it does not know -- such as ours. So we do the two start-up steps
    separately:
      1. `skip_schema_migration=True` (PyRIT's own option): no start-up steps;
      2. `run_schema_migrations` (PyRIT's own function): build or upgrade
         PyRIT's tables.
    Only the comparison is left out.
    """
    wanted_path = Path(db_path).resolve()
    memory = SQLiteMemory(db_path=wanted_path, skip_schema_migration=True, silent=True)

    # PyRIT keeps ONE memory object per program. If one exists already,
    # the line above gave it back, whatever file we asked for.
    if memory.db_path != wanted_path:
        raise Refused(
            "pyrit_database_already_open",
            f"PyRIT already has another database open in this program ({memory.db_path}). "
            f"Close it first with close_pyrit_memory(); then {wanted_path} can be opened.",
        )

    run_schema_migrations(engine=memory.engine, silent=True)
    return memory


def close_pyrit_memory(memory: SQLiteMemory) -> None:
    """Close PyRIT's memory, so the file can be opened again later."""
    asyncio.run(memory.dispose_engine_async())  # PyRIT closes its connections

    # Make PyRIT forget its one-per-program memory object. Without this, the
    # next "open" would hand back this closed object.
    if Singleton._instances.get(SQLiteMemory) is memory:
        del Singleton._instances[SQLiteMemory]
    if CentralMemory._memory_instance is memory:
        CentralMemory._memory_instance = None


def open_asee_engine(db_path) -> Engine:
    """Open OUR door to the same file, and add our tables and the write-lock if they are missing.

    Returns a SQLAlchemy engine. Every connection it makes has links
    (foreign keys) switched on.

    The lock (the triggers of lock.py) is created together with the tables, in the same
    transaction, on a file that has no ASEE tables yet. On a file that already has them, nothing
    is changed: a missing trigger is NOT quietly put back, because it is a fact that `verify` must
    report (and our write functions refuse to write while the lock is incomplete).

    Step 5 (C1): a file made by step 1-4 code has no target tables. When NEITHER of the two new tables is there,
    they are added with their twelve triggers, in one transaction (an additive upgrade: no older table, row or
    trigger is touched). When one of them is there, nothing is added: a missing step-5 trigger is reported by verify.

    Step 5 (R4): a file that is not a database, or whose schema is malformed, gives Refused("database_not_readable")
    with SQLite's own words and what to do -- not SQLite's traceback.
    """
    import sqlite3

    from sqlalchemy.exc import DatabaseError

    from asee.lock import STEP5_TRIGGER_NAMES

    address = URL.create("sqlite", database=str(Path(db_path).resolve()))
    engine = create_engine(address, connect_args={"timeout": WAIT_FOR_LOCK_SECONDS})

    # SQLite checks links only on connections that ask for it, and forgets
    # the request when the connection closes. So we ask on EVERY new connection.
    @event.listens_for(engine, "connect")
    def switch_links_on(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    try:
        # Create our tables (tables that already exist are left as they are) and, on a new file, the lock.
        with engine.begin() as connection:
            inspector = inspect(connection)
            new_file = not inspector.has_table(HYPOTHESES_TABLE)
            without_step5 = not inspector.has_table(TARGETS_TABLE) and not inspector.has_table(RUN_TARGETS_TABLE)
            AseeBase.metadata.create_all(connection)
            if new_file:
                install_lock(connection)
            elif without_step5:
                install_lock(connection, names=STEP5_TRIGGER_NAMES)
    except (DatabaseError, sqlite3.DatabaseError) as failure:
        engine.dispose()
        cause = getattr(failure, "orig", None) or failure
        raise Refused(
            "database_not_readable",
            f"The file {Path(db_path)} cannot be opened as an ASEE database. SQLite says: {cause}. What to do: check the path; "
            "if this is your ASEE database, it is damaged or was changed by another program -- do not write into it, keep a "
            "copy and find out what happened.",
        ) from None
    return engine
