"""Helpers shared by the step 3 tests (written before the build, with the tests).

Nothing here stands in for the real thing: real SQLite files, the real PyRIT 1.2.1, real throw-away SSH
keys, real temporary git repositories. Kept apart from helpers.py so that the step 1/2 helpers stay
exactly as they were.
"""

import copy
import json
import shutil
import sqlite3
import uuid
from pathlib import Path

from asee import Settings
from helpers import (
    SSH_KEYGEN,
    TEST_SIGNER,
    FreshDatabase,
    forget_pyrit_memory,
    make_ledger_repo,
    outside_connection,
    run_git,
    sign_and_register,
)

ASEE_FOLDER = Path(__file__).resolve().parent.parent
ASEE_TABLES = (
    "AseeHypothesisEntries",
    "AseeControlEntries",
    "AseeHypothesisControlEntries",
    "AseeRunEntries",
    "AseeControlResultEntries",
)

# The lock triggers, frozen from prereg/PLAN_STEP2.md (2.3) and prereg/PLAN_STEP3.md (R1, R3, R4, D3, D4).
# Written by hand on purpose, NOT read from the code: a trigger that disappears from the code must be missed here.
STEP2_TRIGGERS = (
    "asee_lock_hypothesis_no_change",
    "asee_lock_hypothesis_first_run_at",
    "asee_lock_hypothesis_no_delete",
    "asee_lock_link_list_closed",
    "asee_lock_link_in_order",
    "asee_lock_link_no_change",
    "asee_lock_link_no_delete",
    "asee_lock_control_no_change",
    "asee_lock_control_no_delete",
    "asee_lock_run_no_change",
    "asee_lock_run_no_delete",
    "asee_lock_run_not_before_signing",
    "asee_lock_run_ends_after_start",
    "asee_lock_run_not_in_the_future",
    "asee_lock_run_not_before_first_run",
    "asee_lock_run_sets_first_run_at",
    "asee_lock_result_no_change",
    "asee_lock_result_no_delete",
)
STEP3_NEW_TRIGGERS = (
    "asee_lock_hypothesis_no_replace",
    "asee_lock_hypothesis_superseded_once",
    "asee_lock_control_no_replace",
    "asee_lock_control_no_taking_an_id",
    "asee_lock_link_no_replace",
    "asee_lock_run_no_replace",
    "asee_lock_result_no_replace",
    "asee_lock_hypothesis_starts_without_runs",
    "asee_lock_run_needs_a_signed_hypothesis",
    "asee_lock_result_needs_a_run",
    "asee_lock_result_control_of_the_hypothesis",
    "asee_lock_result_once_per_control",
    "asee_lock_hypothesis_date_form",
    "asee_lock_control_date_form",
    "asee_lock_control_date_form_on_change",
    "asee_lock_run_date_form",
    "asee_lock_run_detector_is_the_signed_one",
)
# CHANGED in step 4 (prereg/CHANGED_STEP3_TESTS.md): the new triggers of prereg/PLAN_STEP4.md, section 2, by hand.
STEP4_NEW_TRIGGERS = (
    "asee_lock_result_passed_fits",
    "asee_lock_hypothesis_id_form",
    "asee_lock_control_id_form",
    "asee_lock_control_id_form_on_change",
    "asee_lock_link_id_form",
    "asee_lock_run_id_form",
    "asee_lock_result_id_form",
)
# CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, A2): the new triggers of prereg/PLAN_STEP5.md, section 2, by hand.
STEP5_NEW_TRIGGERS = (
    "asee_lock_target_no_change",
    "asee_lock_target_no_delete",
    "asee_lock_target_no_replace",
    "asee_lock_target_is_the_signed_one",
    "asee_lock_target_before_first_run",
    "asee_lock_target_id_form",
    "asee_lock_run_target_no_change",
    "asee_lock_run_target_no_delete",
    "asee_lock_run_target_no_replace",
    "asee_lock_run_target_needs_a_run",
    "asee_lock_run_target_is_the_signed_one",
    "asee_lock_run_target_id_form",
)
ALL_TRIGGERS = STEP2_TRIGGERS + STEP3_NEW_TRIGGERS + STEP4_NEW_TRIGGERS + STEP5_NEW_TRIGGERS


def problems(report):
    return {(problem.code, problem.record_id) for problem in report.problems}


def codes(report):
    return {problem.code for problem in report.problems}


def note_codes(report):
    return {(note.code, note.record_id) for note in report.notes}


def dump_asee_rows(path):
    """Every row of every ASEE table, read with plain sqlite3: {table: sorted list of rows}."""
    with outside_connection(path) as connection:
        return {
            table: sorted(connection.execute(f"SELECT * FROM {table}").fetchall(), key=repr) for table in ASEE_TABLES
        }


def columns_of(path, table):
    with outside_connection(path) as connection:
        return [row[1] for row in connection.execute(f"PRAGMA table_info({table})")]


def row_of(path, table, row_id):
    """One row as a {column: value} dictionary (plain sqlite3)."""
    with outside_connection(path) as connection:
        names = [row[1] for row in connection.execute(f"PRAGMA table_info({table})")]
        values = connection.execute(f"SELECT * FROM {table} WHERE id = ?", (str(row_id),)).fetchone()
    return dict(zip(names, values, strict=True))


def insert_sql(table, row, verb="INSERT"):
    names = list(row)
    return f"{verb} INTO {table} ({', '.join(names)}) VALUES ({', '.join('?' for _ in names)})", [row[n] for n in names]


class LabCopy:
    """A copy of a prepared database file AND of its ledger repository, for one test.

    The copy has its own ledger folder, so a test can rewrite and commit ledger lines without
    touching the master. `settings()` gives the step 2 settings of the copy.
    """

    def __init__(self, master, folder):
        self.path = Path(folder) / "copy.db"
        shutil.copyfile(master.path, self.path)
        self.ledger = Path(folder) / "ledger"
        shutil.copytree(master.ledger, self.ledger)
        self.keys = master.keys
        self.ids = master.ids
        self.engine = None

    def open(self):
        from asee import open_asee_engine

        self.engine = open_asee_engine(self.path)
        return self.engine

    def settings(self):
        return Settings(allowed_signers=self.keys.allowed_signers, ledger=self.ledger, ssh_keygen=SSH_KEYGEN)

    def close(self):
        if self.engine is not None:
            self.engine.dispose()
            self.engine = None

    def rewrite_ledger(self, change_lines, commit=True):
        path = self.ledger / "asee-ledger.jsonl"
        lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        lines = change_lines(lines)
        path.write_text("".join(json.dumps(line, sort_keys=True) + "\n" for line in lines), encoding="utf-8")
        if commit:
            run_git(self.ledger, "commit", "-q", "-am", "rewritten by hand (test)")


class Master:
    """A database file and a ledger built ONCE per test module (inside the first test that needs it)."""

    def __init__(self, folder, keys, build):
        self.folder = Path(folder)
        self.keys = keys
        self._build = build
        self.path = None
        self.ledger = None
        self.ids = {}
        self.error = None

    def ready(self):
        if self.path is None and self.error is None:
            db = FreshDatabase(self.folder / "master.db", keys=self.keys)
            try:
                db.open()
                self.ids = self._build(db) or {}
                self.ledger = db.ledger
                self.path = db.path
            except Exception as problem:  # noqa: BLE001 -- shown inside every test that needs this master
                self.error = problem
            finally:
                db.close()
                forget_pyrit_memory()
        if self.error is not None:
            raise AssertionError(f"the master file could not be built: {type(self.error).__name__}: {self.error}")
        return self

    def copy(self, folder):
        # FIXED AFTER the pre-registration (prereg/CHANGED_STEP2_TESTS.md, last section): each master gets its
        # own sub-folder, so two copies in one test (two masters) do not collide on the same ledger folder.
        self.ready()
        target = Path(folder) / self.folder.name
        target.mkdir(parents=True, exist_ok=True)
        return LabCopy(self, target)


def register_fields(db, fields, *, key=None):
    """Prepare (signer = test-signer), sign with a throw-away key, register. Returns the id."""
    from asee import prepare_hypothesis
    from helpers_step5 import with_target  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, A1): the default target

    record = prepare_hypothesis(**with_target({"human_signer": TEST_SIGNER, **copy.deepcopy(fields)}))
    return sign_and_register(db, record, key=key)


def plain_insert_hypothesis_copy(path, source_id, **changes):
    """With plain sqlite3: copy a hypothesis row under new values (default: a new id). Returns the new id."""
    row = row_of(path, "AseeHypothesisEntries", source_id)
    row["id"] = str(uuid.uuid4())
    row.update(changes)
    sql, values = insert_sql("AseeHypothesisEntries", row)
    with outside_connection(path) as connection:
        connection.execute(sql, values)
        connection.commit()
    return row["id"]


def cli_environment(tmp_path_with_spaces, keys, db, ledger):
    """Environment variables for running `python -m asee` as a real program (no real key, no real ledger)."""
    import os

    return {
        **os.environ,
        "ASEE_DB": str(db),
        "ASEE_ALLOWED_SIGNERS": str(keys.allowed_signers),
        "ASEE_LEDGER": str(ledger),
        "ASEE_SSH_KEYGEN": str(SSH_KEYGEN),
        "ASEE_KEY": str(keys.signer_key),
        "PYTHONIOENCODING": "utf-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def folder_with_spaces(tmp_path):
    """A folder whose path has spaces and an accented letter, like the real project folder."""
    folder = Path(tmp_path) / "Università con spazi"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def a_sqlite_error(attempt):
    """Run `attempt`; return the text of the error it raised, or None if it raised nothing."""
    try:
        attempt()
    except Exception as problem:  # noqa: BLE001
        return str(problem)
    return None


__all__ = [
    "ALL_TRIGGERS",
    "ASEE_FOLDER",
    "ASEE_TABLES",
    "LabCopy",
    "Master",
    "STEP2_TRIGGERS",
    "STEP3_NEW_TRIGGERS",
    "a_sqlite_error",
    "cli_environment",
    "codes",
    "columns_of",
    "dump_asee_rows",
    "folder_with_spaces",
    "insert_sql",
    "make_ledger_repo",
    "note_codes",
    "plain_insert_hypothesis_copy",
    "problems",
    "register_fields",
    "row_of",
    "sqlite3",
]
