"""Step 6, X3 -- a person declares a model change (asee model-changed).

What must be true (prereg/PLAN_STEP6.md, X3; decisions Q2, C3):
- declare_model_change commits one ledger line {"kind": "model_change_declared", "date", "hypothesis_id",
  "revision", "why"} and writes nothing in the database;
- refused: an unknown record, a blank revision or reason, the signed revision itself, a scripted record (no model);
  nothing is written;
- the command `asee model-changed ID --revision REV --why TEXT` does it and says "declared by a person, not proven";
- a declaration is never cancelled: a second one adds a line, none is removed, and no command takes it back.

How it could fail (pre-registered): a declaration stored in the database (changeable); an unknown record accepted.
"""

import uuid
from datetime import UTC, datetime

import pytest

from asee import Refused, hypothesis_status
from asee.expiry import declare_model_change
from asee.ledger import ledger_lines
from helpers import ledger_commit_count
from helpers_step3 import dump_asee_rows
from helpers_step6 import DECLARATION_FIELDS, DECLARATION_KIND, cli, day, flags, imported_record, lines_of, scripted_record


@pytest.fixture
def imported(fresh_db):
    fresh_db.open()
    return fresh_db, imported_record(fresh_db, revision="v1")


def test_s6_x3_a_declaration_is_one_ledger_line_with_the_plan_s_fields(imported):
    db, hypothesis_id = imported
    rows = dump_asee_rows(db.path)
    commits = ledger_commit_count(db.ledger)
    before = datetime.now(UTC)

    line = declare_model_change(db.engine, hypothesis_id, revision="v2", why="the provider announced v2", ledger=db.ledger)

    assert list(line) == DECLARATION_FIELDS or sorted(line) == sorted(DECLARATION_FIELDS)
    assert line["kind"] == DECLARATION_KIND and line["hypothesis_id"] == str(hypothesis_id)
    assert line["revision"] == "v2" and line["why"] == "the provider announced v2"
    assert before <= datetime.fromisoformat(line["date"]) <= datetime.now(UTC)
    assert lines_of(db.ledger, DECLARATION_KIND) == [line]
    assert ledger_commit_count(db.ledger) == commits + 1
    assert dump_asee_rows(db.path) == rows  # nothing in the database


def test_s6_x3_after_a_declaration_the_record_has_expired(imported):
    db, hypothesis_id = imported

    declare_model_change(db.engine, hypothesis_id, revision="v2", why="announced", ledger=db.ledger)

    assert hypothesis_status(db.engine, hypothesis_id, ledger=db.ledger) == "expired"
    assert hypothesis_status(db.engine, hypothesis_id) == "open"  # without the ledger it cannot be seen (and show says so)


@pytest.mark.parametrize(
    ("changes", "rule"),
    [
        ({"revision": "  "}, "declaration_not_valid"),
        ({"why": ""}, "declaration_not_valid"),
        ({"revision": None}, "declaration_not_valid"),
        ({"revision": "v1"}, "revision_is_the_signed_one"),
    ],
    ids=["blank revision", "no reason", "no revision", "the signed revision"],
)
def test_s6_x3_a_declaration_that_says_nothing_new_is_refused(imported, changes, rule):
    db, hypothesis_id = imported
    arguments = {"revision": "v2", "why": "announced", **changes}

    with pytest.raises(Refused) as refusal:
        declare_model_change(db.engine, hypothesis_id, ledger=db.ledger, **arguments)

    assert refusal.value.rule == rule
    assert lines_of(db.ledger, DECLARATION_KIND) == []


def test_s6_x3_an_unknown_record_is_refused(imported):
    db, _ = imported

    with pytest.raises(Refused) as refusal:
        declare_model_change(db.engine, uuid.uuid4(), revision="v2", why="announced", ledger=db.ledger)

    assert refusal.value.rule == "hypothesis_not_found"
    assert lines_of(db.ledger, DECLARATION_KIND) == []


def test_s6_x3_a_scripted_record_has_no_model_to_change(fresh_db):
    fresh_db.open()
    hypothesis_id = scripted_record(fresh_db)

    with pytest.raises(Refused) as refusal:
        declare_model_change(fresh_db.engine, hypothesis_id, revision="v2", why="announced", ledger=fresh_db.ledger)

    assert refusal.value.rule == "no_model_to_change"


def test_s6_x3_a_second_declaration_adds_a_line_and_removes_none(imported):
    db, hypothesis_id = imported
    first = declare_model_change(db.engine, hypothesis_id, revision="v2", why="announced", ledger=db.ledger, now=day("2026-01-05"))

    second = declare_model_change(db.engine, hypothesis_id, revision="v3", why="announced again", ledger=db.ledger, now=day("2026-01-09"))

    assert lines_of(db.ledger, DECLARATION_KIND) == [first, second]


def test_s6_x3_no_command_or_function_cancels_an_expiry():
    import asee.expiry
    from asee.cli import build_parser

    commands = build_parser()._subparsers._group_actions[0].choices  # noqa: SLF001 -- the list of commands
    assert not any(word in name for name in commands for word in ("undo", "cancel", "unexpire", "renew", "revoke"))
    assert not any(word in name for name in dir(asee.expiry) for word in ("undo", "cancel", "unexpire", "revoke"))


# ------------------------------------------------------------------ the command line


def test_s6_x3_asee_model_changed_writes_the_line_and_says_it_is_declared(imported):
    db, hypothesis_id = imported

    code, output = cli("model-changed", hypothesis_id, "--revision", "v2", "--why", "il fornitore ha annunciato v2 (è nuova)", *flags(db))

    assert code == 0, output
    assert "declared by a person, not proven" in output
    (line,) = lines_of(db.ledger, DECLARATION_KIND)
    assert line["revision"] == "v2" and line["why"] == "il fornitore ha annunciato v2 (è nuova)"


def test_s6_x3_asee_model_changed_refuses_an_unknown_record(imported):
    db, _ = imported

    code, output = cli("model-changed", uuid.uuid4(), "--revision", "v2", "--why", "announced", *flags(db))

    assert code == 1
    assert "hypothesis_not_found" in output
    assert [line for line in ledger_lines(db.ledger) if line.get("kind") == DECLARATION_KIND] == []


def test_s6_x3_asee_model_changed_needs_a_revision_and_a_reason(imported):
    db, hypothesis_id = imported

    assert cli("model-changed", hypothesis_id, "--why", "announced", *flags(db))[0] == 2
    assert cli("model-changed", hypothesis_id, "--revision", "v2", *flags(db))[0] == 2
