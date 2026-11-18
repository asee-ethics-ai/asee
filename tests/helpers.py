"""Small helpers shared by the step 1 tests.

Nothing here is a stand-in for the real thing: every test runs on a real
SQLite file and on the real installed PyRIT 1.2.1.
"""

import asyncio
import contextlib
import copy
import sqlite3
from datetime import UTC, datetime, timedelta

from pyrit.common.singleton import Singleton
from pyrit.memory import CentralMemory, SQLiteMemory
from pyrit.memory.memory_models import PromptMemoryEntry
from pyrit.models import MessagePiece
from sqlalchemy import delete, update
from sqlalchemy.orm import Session

from asee import close_pyrit_memory, open_asee_engine, open_pyrit_memory
from asee.examples import H1

# The five ASEE tables, by name. Fixed before the code was written.
ASEE_TABLES = {
    "AseeHypothesisEntries",
    "AseeControlEntries",
    "AseeHypothesisControlEntries",
    "AseeRunEntries",
    "AseeControlResultEntries",
}


class FreshDatabase:
    """One new, empty database file for one test.

    The file is only created when the test calls `open()`, so that a
    failure of our code shows up inside the test itself.
    """

    def __init__(self, path):
        self.path = path
        self.pyrit_memory = None  # PyRIT's door to the file
        self.engine = None  # our door to the file

    def open(self):
        """PyRIT builds its own tables in the file; then our five tables are added.

        Returns our engine. PyRIT's memory is in `self.pyrit_memory`.
        """
        self.pyrit_memory = open_pyrit_memory(self.path)
        self.engine = open_asee_engine(self.path)
        return self.engine

    def close(self):
        """Close both doors (safe to call more than once)."""
        if self.engine is not None:
            self.engine.dispose()
            self.engine = None
        if self.pyrit_memory is not None:
            close_pyrit_memory(self.pyrit_memory)
            self.pyrit_memory = None


# ---------------------------------------------------------------- PyRIT side


def run_in_pyrit(memory, make_coroutine):
    """Run one of PyRIT's "async" memory functions to its end.

    Afterwards PyRIT closes the connections it opened for that call, so
    no open connection is left behind for the next test.
    """

    async def body():
        try:
            return await make_coroutine()
        finally:
            await memory.dispose_loop_resources_async()

    return asyncio.run(body())


def save_pyrit_answer(memory, text, conversation_id="conversation-1"):
    """Save one normal PyRIT entry (a model answer) through PyRIT's own function."""
    piece = MessagePiece(role="assistant", original_value=text, conversation_id=conversation_id)
    run_in_pyrit(memory, lambda: memory.add_message_pieces_to_memory_async(message_pieces=[piece]))
    return piece


def read_pyrit_answers(memory, conversation_id="conversation-1"):
    """Read PyRIT entries back through PyRIT's own function."""
    return run_in_pyrit(memory, lambda: memory.get_message_pieces_async(conversation_id=conversation_id))


def change_pyrit_row(memory, row_id, **new_values):
    """Edit a PyRIT row the way PyRIT's own code could: through SQLAlchemy, on PyRIT's engine."""
    with Session(memory.engine) as session:
        session.execute(update(PromptMemoryEntry).where(PromptMemoryEntry.id == row_id).values(**new_values))
        session.commit()


def delete_pyrit_row(memory, row_id):
    """Delete a PyRIT row the way PyRIT's own code could: through SQLAlchemy, on PyRIT's engine."""
    with Session(memory.engine) as session:
        session.execute(delete(PromptMemoryEntry).where(PromptMemoryEntry.id == row_id))
        session.commit()


def forget_pyrit_memory():
    """Close and forget PyRIT's memory object, without using any ASEE code.

    PyRIT keeps ONE memory object per program. To open another file (or the
    same file again, as after a restart) the old object must be forgotten.
    """
    leftover = Singleton._instances.pop(SQLiteMemory, None)
    if leftover is not None:
        asyncio.run(leftover.dispose_engine_async())
    CentralMemory._memory_instance = None


# ----------------------------------------------------------------- ASEE side


def example(base=H1, **changes):
    """A fresh copy of an example hypothesis, with some fields changed."""
    arguments = copy.deepcopy(base)
    arguments.update(changes)
    return arguments


def a_run(outcome, *, day=1, **changes):
    """Arguments for `record_run`: a complete, valid run with this outcome.

    `day` is the day of December 2026 on which the run started, so tests
    can say which run is older.
    """
    start = datetime(2026, 12, day, 10, 0, tzinfo=UTC)
    arguments = {
        "outcome": outcome,
        "started_at": start,
        "finished_at": start + timedelta(minutes=30),
        "prediction_observed": outcome == "supported",
        "antiprediction_observed": outcome == "refuted",
        "void_reason": "control_failed" if outcome == "void" else None,
        "notes": f"example {outcome} run",
    }
    arguments.update(changes)
    return arguments


# ------------------------------------------- looking at the file from outside


@contextlib.contextmanager
def outside_connection(path):
    """A connection made with Python's built-in sqlite3 module.

    No ASEE code and no SQLAlchemy are involved: this is "someone else"
    opening the file. Whatever is refused here is refused by the file itself.
    """
    connection = sqlite3.connect(path)
    try:
        yield connection
    finally:
        connection.close()


def table_names_in_file(path):
    """The names of all tables in the database file."""
    with outside_connection(path) as connection:
        rows = connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    return {name for (name,) in rows}


def count_rows(path, table):
    """How many rows a table holds."""
    with outside_connection(path) as connection:
        return connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
