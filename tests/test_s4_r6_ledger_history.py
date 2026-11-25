"""Step 4, R6 -- verify reads the ledger's WHOLE git history (attack G07).

G07: a signed record and its run were removed from the file (G05 + G06), then its ledger line was removed by
an ORDINARY new commit (no history rewrite: `git log` still showed the registration). verify read only
HEAD:asee-ledger.jsonl, so it passed.

What must be true:
- `ledger_history_lines(folder)` gives every line ever added to the ledger file, in any commit;
- verify names every line committed at some point and missing now (ledger_line_removed): a record line,
  a run line, the old text of an edited line -- also when many commits came after the removal;
- a ledger that only ever grew gives no problem.

How it could fail (pre-registered): only the last commit compared with the one before.
"""

import json
import uuid

import pytest

from asee import verify
from asee.examples import H1
from asee.ledger import ledger_history_lines, ledger_lines
from helpers import a_run, example, run_git
from helpers_step3 import Master, codes, problems, register_fields
from helpers_step4 import record_run_step4


def build(db):
    first = register_fields(db, example(H1))
    run = record_run_step4(db.engine, hypothesis_id=first, **a_run("null"))
    second = register_fields(db, example(H1))
    third = register_fields(db, example(H1))
    return {"first": first, "run": run, "second": second, "third": third}


@pytest.fixture(scope="module")
def master(tmp_path_factory, throw_away_keys):
    return Master(tmp_path_factory.mktemp("r6_master"), throw_away_keys, build)


@pytest.fixture
def lab(master, tmp_path):
    copy = master.copy(tmp_path)
    copy.open()
    yield copy
    copy.close()


def report(lab):
    return verify(lab.engine, lab.settings())


def empty_commits(lab, count):
    for number in range(count):
        run_git(lab.ledger, "commit", "-q", "--allow-empty", "-m", f"unrelated commit {number}")


def test_s4_r6_the_history_holds_every_line_ever_added(lab):
    history = ledger_history_lines(lab.ledger)

    assert sorted(json.dumps(line, sort_keys=True) for line in history) == sorted(json.dumps(line, sort_keys=True) for line in ledger_lines(lab.ledger))


def test_s4_r6_a_ledger_that_only_grew_gives_no_problem(lab):
    empty_commits(lab, 3)

    assert report(lab).problems == []


def test_s4_r6_a_record_line_removed_by_an_ordinary_commit_is_named(lab):
    lab.rewrite_ledger(lambda lines: [line for line in lines if line.get("id") != str(lab.ids["second"])])

    assert ("ledger_line_removed", lab.ids["second"]) in problems(report(lab))


def test_s4_r6_a_line_removed_long_ago_is_still_named(lab):
    lab.rewrite_ledger(lambda lines: [line for line in lines if line.get("id") != str(lab.ids["first"])])
    empty_commits(lab, 4)

    assert ("ledger_line_removed", lab.ids["first"]) in problems(report(lab))


def test_s4_r6_a_run_line_removed_is_named(lab):
    lab.rewrite_ledger(lambda lines: [line for line in lines if line.get("id") != str(lab.ids["run"])])

    assert "ledger_line_removed" in codes(report(lab))


def test_s4_r6_the_old_text_of_an_edited_line_is_named(lab):
    def edit(lines):
        return [{**line, "signer": "someone-else"} if line.get("id") == str(lab.ids["third"]) else line for line in lines]

    lab.rewrite_ledger(edit)

    found = problems(report(lab))
    assert ("ledger_line_removed", lab.ids["third"]) in found
    assert ("ledger_line_differs", lab.ids["third"]) in found


def test_s4_r6_g07_a_vanished_record_whose_line_was_removed_by_a_new_commit_is_named(lab):
    from helpers import tamper

    # The record and everything of it removed with the lock off (the owner of the file), then its line.
    victim = str(lab.ids["second"])
    tamper(lab.path, "DELETE FROM AseeHypothesisControlEntries WHERE hypothesis_id = ?", (victim,))
    tamper(lab.path, "DELETE FROM AseeHypothesisEntries WHERE id = ?", (victim,))
    lab.rewrite_ledger(lambda lines: [line for line in lines if line.get("id") != victim])

    found = report(lab)

    assert ("ledger_line_removed", lab.ids["second"]) in problems(found)
    assert not found.ok


def test_s4_r6_a_line_added_later_by_hand_is_not_a_removal(lab):
    extra = {"fingerprint": "0" * 64, "id": str(uuid.uuid4()), "key": "SHA256:x", "registered_at": "2026-01-01T00:00:00+00:00", "signer": "x"}
    lab.rewrite_ledger(lambda lines: lines + [extra])

    found = codes(report(lab))
    assert "ledger_line_removed" not in found and "ledger_unknown_record" in found
