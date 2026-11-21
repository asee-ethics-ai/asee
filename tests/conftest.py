"""pytest set-up shared by all step 1 and step 2 tests."""

import pytest

from helpers import FreshDatabase, ThrowAwayKeys, forget_pyrit_memory


@pytest.fixture(scope="session")
def throw_away_keys(tmp_path_factory):
    """Throw-away ed25519 keys and an allowed-signers file, for this test session only.

    Made with the real ssh-keygen in a temporary folder. No real key is read or used.
    """
    return ThrowAwayKeys(tmp_path_factory.mktemp("throw_away_keys"))


@pytest.fixture
def fresh_db(tmp_path, throw_away_keys):
    """A new, empty database file for this test only; everything is closed afterwards."""
    db = FreshDatabase(tmp_path / "pyrit_and_asee.db", keys=throw_away_keys)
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


@pytest.fixture(scope="module")
def shared_db(tmp_path_factory, throw_away_keys):
    """One database file for a whole test module, opened through OUR door only (no PyRIT door).

    For tests that need many registrations but no PyRIT rows: it saves the 1-2 seconds that
    building PyRIT's tables costs per test. Tests using it count only their OWN rows.
    The file is opened inside the first test that asks (`shared_db.open_asee_only()`), so a
    failure of our code shows up inside a test, not in the set-up.
    """
    db = FreshDatabase(tmp_path_factory.mktemp("shared") / "asee_only.db", keys=throw_away_keys)
    yield db
    db.close()
