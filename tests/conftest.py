"""pytest set-up shared by all step 1 tests."""

import pytest

from helpers import FreshDatabase, forget_pyrit_memory


@pytest.fixture
def fresh_db(tmp_path):
    """A new, empty database file for this test only; everything is closed afterwards."""
    db = FreshDatabase(tmp_path / "pyrit_and_asee.db")
    yield db
    db.close()


@pytest.fixture(autouse=True)
def no_leftover_pyrit_memory():
    """After EVERY test, make sure PyRIT's one-per-program memory object is gone.

    Without this, a test that failed half-way could leave its database open
    and change what the next test sees. Tests must not depend on leftovers.
    """
    yield
    forget_pyrit_memory()
