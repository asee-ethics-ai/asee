"""Opening the database file: PyRIT's door and our door.

PRE-REGISTRATION STUB: signatures only, no working code yet.
"""


def open_pyrit_memory(db_path):
    """Open PyRIT's memory on this file (PyRIT builds its own tables if the file is new).

    Returns PyRIT's `SQLiteMemory` object.
    Refuses (rule "pyrit_database_already_open") if PyRIT already has a
    different file open in this program.
    """
    raise NotImplementedError("step 1 pre-registration: not built yet")


def close_pyrit_memory(memory):
    """Close PyRIT's memory, so the file can be opened again later."""
    raise NotImplementedError("step 1 pre-registration: not built yet")


def open_asee_engine(db_path):
    """Open OUR door to the same file, and add our five tables if they are missing.

    Returns a SQLAlchemy engine. Every connection it makes has links
    (foreign keys) switched on.
    """
    raise NotImplementedError("step 1 pre-registration: not built yet")
