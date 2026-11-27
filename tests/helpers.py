"""Small helpers shared by the step 1 and step 2 tests.

Nothing here is a stand-in for the real thing: every test runs on a real
SQLite file and on the real installed PyRIT 1.2.1. Keys are real (throw-away)
SSH keys made by the real ssh-keygen; ledgers are real (temporary) git
repositories.
"""

import asyncio
import contextlib
import copy
import os
import shutil
import sqlite3
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

from pyrit.common.singleton import Singleton
from pyrit.memory import CentralMemory, SQLiteMemory
from pyrit.memory.memory_models import PromptMemoryEntry
from pyrit.models import MessagePiece
from sqlalchemy import delete, update
from sqlalchemy.orm import Session

from asee import (
    Settings,
    close_pyrit_memory,
    open_asee_engine,
    open_pyrit_memory,
    prepare_hypothesis,
    register_hypothesis,
    sign_fingerprint,
)
from asee.examples import H1

# ------------------------------------------------------------- step 2: signing set-up

# The signing time used by the tests (step 2). Runs in the tests happen in January 2026,
# after this time and before "now", because runs before signing or in the future are refused.
SIGNING_TIME = datetime(2025, 12, 31, 12, 0, tzinfo=UTC)

# Principals in the throw-away allowed-signers file.
TEST_SIGNER = "test-signer"
OTHER_SIGNER = "other-signer"


def _ssh_keygen_for_tests():
    """Which ssh-keygen the tests use: ASEE_SSH_KEYGEN, else Git's (OpenSSH 10.2 here), else the first on PATH."""
    if os.environ.get("ASEE_SSH_KEYGEN"):
        return Path(os.environ["ASEE_SSH_KEYGEN"])
    gits = Path(r"C:\Program Files\Git\usr\bin\ssh-keygen.exe")
    if gits.exists():
        return gits
    found = shutil.which("ssh-keygen")
    return Path(found) if found else None


SSH_KEYGEN = _ssh_keygen_for_tests()


class ThrowAwayKeys:
    """Three new ed25519 keys, made in a temporary folder for this test session only.

    - signer_key:   allowed for TEST_SIGNER
    - other_key:    allowed for OTHER_SIGNER (a real signer, but another person)
    - outsider_key: in no allowed list
    No existing key is read or used. The keys have no passphrase and are thrown away.
    """

    def __init__(self, folder):
        self.folder = Path(folder)
        self.signer_key = self._make("signer_key")
        self.other_key = self._make("other_key")
        self.outsider_key = self._make("outsider_key")
        self.allowed_signers = self.folder / "allowed_signers"
        self.allowed_signers.write_text(
            f"{TEST_SIGNER} {self.public(self.signer_key)}\n{OTHER_SIGNER} {self.public(self.other_key)}\n",
            encoding="utf-8",
        )

    def _make(self, name):
        path = self.folder / name
        subprocess.run(
            [str(SSH_KEYGEN), "-q", "-t", "ed25519", "-N", "", "-C", "asee throw-away test key", "-f", str(path)],
            check=True,
            capture_output=True,
        )
        return path

    @staticmethod
    def public(key):
        return Path(str(key) + ".pub").read_text(encoding="utf-8").strip()


class TickingClock:
    """A clock for the tests: SIGNING_TIME, then one second later at each call."""

    def __init__(self, start=SIGNING_TIME):
        self.next = start

    def __call__(self):
        moment = self.next
        self.next = moment + timedelta(seconds=1)
        return moment


def run_git(folder, *arguments):
    return subprocess.run(["git", "-C", str(folder), *arguments], check=True, capture_output=True, text=True)


def make_ledger_repo(folder):
    """A new git repository for the ledger, in a temporary folder.

    The test identity is set inside this repository only (never the global git
    settings, never the asee repository's settings).
    """
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    run_git(folder, "init", "-q")
    run_git(folder, "config", "user.name", "ASEE test ledger")
    run_git(folder, "config", "user.email", "ledger@test.invalid")
    run_git(folder, "config", "commit.gpgsign", "false")
    return folder


def ledger_commit_count(folder):
    result = subprocess.run(["git", "-C", str(folder), "rev-list", "--count", "HEAD"], capture_output=True, text=True)
    return int(result.stdout.strip()) if result.returncode == 0 else 0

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

    def __init__(self, path, keys=None):
        self.path = path
        self.pyrit_memory = None  # PyRIT's door to the file
        self.engine = None  # our door to the file
        self.keys = keys  # ThrowAwayKeys (step 2)
        self.clock = TickingClock()  # the signing clock of this test (step 2)
        self._ledger = None

    @property
    def ledger(self):
        """This test's ledger repository (a temporary git repository), made the first time it is asked for."""
        if self._ledger is None:
            self._ledger = make_ledger_repo(Path(self.path).parent / "ledger")
        return self._ledger

    def settings(self, real_clock=False):
        """The step 2 settings of this test: throw-away allowed signers, temporary ledger, test clock."""
        return Settings(
            allowed_signers=self.keys.allowed_signers,
            ledger=self.ledger,
            ssh_keygen=SSH_KEYGEN,
            clock=None if real_clock else self.clock,
        )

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


def register(db, *, real_clock=False, **fields):
    """Register (= sign) a hypothesis for a test, with the throw-away signer key. Returns its id.

    Used by the step 1 tests and the step 2 R tests. (On the pre-registration commit this helper
    fell back to step 1's unsigned registration while prepare_hypothesis was a stub; that fallback
    was removed after the build -- see prereg/CHANGED_STEP1_TESTS.md, section E.)
    """
    # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, A1): a new record must name a target (C1); the record
    # gets the default target spec of helpers_step5 when the test gives none.
    from helpers_step5 import with_target

    record = prepare_hypothesis(**with_target({"human_signer": TEST_SIGNER, **fields}))
    return sign_and_register(db, record, real_clock=real_clock)


def register_signed(db, *, key=None, real_clock=False, **fields):
    """Register (= sign) a hypothesis the step 2 way. Never falls back. Returns its id."""
    from helpers_step5 import with_target  # CHANGED in step 5 (A1): the default target spec

    record = prepare_hypothesis(**with_target({"human_signer": TEST_SIGNER, **fields}))
    return sign_and_register(db, record, key=key, real_clock=real_clock)


def sign_and_register(db, record, *, key=None, real_clock=False, settings=None):
    """Sign the record's fingerprint with a throw-away key and register it."""
    signature = sign_fingerprint(record["fingerprint"], key_path=key or db.keys.signer_key, ssh_keygen=SSH_KEYGEN)
    return register_hypothesis(
        db.engine, record, signature=signature, settings=settings or db.settings(real_clock=real_clock)
    )


def a_run(outcome, *, day=1, **changes):
    """Arguments for `record_run`: a complete, valid run with this outcome.

    `day` is the day of January 2026 on which the run started, so tests
    can say which run is older. (Step 1 used December 2026; step 2 refuses
    runs that end in the future, and the tests sign at SIGNING_TIME,
    31 December 2025, so the runs now happen in January 2026.)
    """
    start = datetime(2026, 1, day, 10, 0, tzinfo=UTC)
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


# ------------------------------------- step 2: someone who controls the whole file

LOCK_PREFIX = "asee_lock_"


def lock_triggers_in_file(path):
    """{name: sql} of the lock triggers in the file, read with plain sqlite3."""
    with outside_connection(path) as connection:
        rows = connection.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND substr(name, 1, 10) = 'asee_lock_'"
        ).fetchall()
    return dict(rows)


def tamper(path, sql, parameters=(), *, put_lock_back=True):
    """Make one change the way the file's owner could: with plain sqlite3, the lock and the table rules off.

    Every lock trigger is dropped, the table's CHECK rules are switched off for this
    connection, the change is made, and (by default) the very same triggers are put
    back, so that only the change itself is left behind. Used to PLANT faults that
    verify / check_evidence / the fingerprint check must notice.
    """
    with outside_connection(path) as connection:
        triggers = connection.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND substr(name, 1, 10) = 'asee_lock_'"
        ).fetchall()
        connection.execute("PRAGMA ignore_check_constraints = ON")
        for name, _ in triggers:
            connection.execute(f'DROP TRIGGER "{name}"')
        connection.execute(sql, parameters)
        if put_lock_back:
            for _, trigger_sql in triggers:
                connection.execute(trigger_sql)
        connection.commit()


def drop_trigger(path, name):
    with outside_connection(path) as connection:
        connection.execute(f'DROP TRIGGER IF EXISTS "{name}"')
        connection.commit()


def open_asee_only(db):
    """Open only OUR door on a FreshDatabase (once); returns the engine."""
    if db.engine is None:
        db.engine = open_asee_engine(db.path)
    return db.engine


def runs_of(path, hypothesis_id):
    """How many runs one hypothesis has (read with plain sqlite3)."""
    with outside_connection(path) as connection:
        return connection.execute(
            "SELECT COUNT(*) FROM AseeRunEntries WHERE hypothesis_id = ?", (str(hypothesis_id),)
        ).fetchone()[0]
