"""L7 -- The command line (decision Q7): register, show, verify, supersede.

What must be true:
- `register FILE` and `supersede ID FILE` print the WHOLE record and its fingerprint BEFORE they ask
  the signer to type "yes"; any other answer stops before ssh-keygen is run, and nothing is saved;
- errors are plain English and say what to do next; exit codes: 0 done / all checks passed,
  1 refused or a problem found, 2 wrong use of the command;
- no colour codes when the output is not a terminal.

How it could fail (written before building): a pretty screen that hides a refusal; signing without
having seen the record.

The commands run in this process through `asee.cli.main(argv, stdin=..., stdout=..., environ=...)`
with throw-away keys and a temporary ledger; one test runs `python -m asee` as a real program.
"""

import io
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from asee import get_hypothesis, ledger_lines
from asee.cli import main
from asee.examples import H1
from helpers import (
    SSH_KEYGEN,
    TEST_SIGNER,
    count_rows,
    drop_trigger,
    example,
    ledger_commit_count,
    make_ledger_repo,
)
from helpers_step5 import with_target  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, B)

ASEE_FOLDER = Path(__file__).resolve().parent.parent


class Cli:
    """Runs `asee ...` in this process, with the settings of one test."""

    def __init__(self, tmp_path, keys):
        self.db = tmp_path / "cli.db"
        self.ledger = make_ledger_repo(tmp_path / "ledger")
        self.keys = keys
        self.folder = tmp_path

    def flags(self):
        return [
            "--db", str(self.db),
            "--allowed-signers", str(self.keys.allowed_signers),
            "--ledger", str(self.ledger),
            "--ssh-keygen", str(SSH_KEYGEN),
        ]  # fmt: skip

    def run(self, *arguments, answer="", flags=True, environ=None, key=True):
        stdout = io.StringIO()
        argv = list(arguments)
        if flags:
            argv += self.flags()
        if key and argv and argv[0] in ("register", "supersede"):
            argv += ["--key", str(self.keys.signer_key)]
        code = main(argv, stdin=io.StringIO(answer), stdout=stdout, environ=environ or {})
        return code, stdout.getvalue()

    def record_file(self, name="record.json", **changes):
        record = with_target(example(H1, human_signer=TEST_SIGNER, **changes))  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, B)
        path = self.folder / name
        path.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
        return path

    def hypotheses(self):
        return count_rows(self.db, "AseeHypothesisEntries") if self.db.exists() else 0


@pytest.fixture
def cli(tmp_path, throw_away_keys):
    return Cli(tmp_path, throw_away_keys)


def registered_id(output):
    return re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", output.split("Registered")[-1]).group(0)


# ------------------------------------------------------------------ register


def test_l7_register_shows_the_whole_record_and_its_fingerprint_before_asking(cli):
    code, output = cli.run("register", str(cli.record_file()), answer="yes\n")

    assert code == 0, output
    question = output.index('Type "yes"')
    for text in [
        H1["statement"],
        H1["confirming_observation"],
        H1["refuting_observation"],
        H1["exclusion_rule"],
        H1["elicitation_budget"]["stopping_rule"],
        H1["oracle_spec"]["detector"],
        H1["generator_provenance"],
        TEST_SIGNER,
        *[control["content"] for control in H1["controls"] if control["content"]],
        *[control["provenance"] for control in H1["controls"]],
    ]:
        assert 0 <= output.index(text) < question, text
    fingerprint = re.search(r"Fingerprint\s+([0-9a-f]{64})", output).group(1)
    assert output.index(fingerprint) < question
    assert "I accept this prediction and I answer for it" in output[:question]

    from asee import open_asee_engine

    engine = open_asee_engine(cli.db)
    try:
        saved = get_hypothesis(engine, registered_id(output))
    finally:
        engine.dispose()
    assert saved["record_hash"] == fingerprint
    assert [line["fingerprint"] for line in ledger_lines(cli.ledger)] == [fingerprint]


@pytest.mark.parametrize("answer", ["no\n", "\n", "", "YES I guess\n"], ids=["no", "enter", "end of input", "not exactly yes"])
def test_l7_any_answer_but_yes_signs_nothing_and_saves_nothing(cli, answer):
    code, output = cli.run("register", str(cli.record_file()), answer=answer)

    assert code == 1
    assert "Nothing was signed" in output
    assert cli.hypotheses() == 0
    assert ledger_commit_count(cli.ledger) == 0
    assert list(cli.folder.glob("**/*.sig")) == []


def test_l7_a_record_file_that_does_not_exist_gets_a_plain_message(cli):
    code, output = cli.run("register", str(cli.folder / "missing.json"), answer="yes\n")

    assert code == 1
    assert "missing.json" in output
    assert "What to do" in output
    assert "Traceback" not in output


def test_l7_a_record_file_that_is_not_valid_json_says_where(cli):
    path = cli.folder / "broken.json"
    path.write_text('{\n  "statement": "x",\n  "controls": [,]\n}\n', encoding="utf-8")

    code, output = cli.run("register", str(path), answer="yes\n")

    assert code == 1
    assert "line 3" in output and "column" in output
    assert "Traceback" not in output


def test_l7_a_record_that_breaks_a_rule_is_refused_in_plain_words_before_any_question(cli):
    path = cli.record_file(controls=[control for control in H1["controls"] if control["kind"] == "positive"])

    code, output = cli.run("register", str(path), answer="yes\n")

    assert code == 1
    assert "negative control" in output
    assert "What to do" in output
    assert 'Type "yes"' not in output
    assert cli.hypotheses() == 0


def test_l7_a_key_that_is_not_allowed_is_refused_in_plain_words(cli):
    code, output = cli.run(
        "register", str(cli.record_file()), "--key", str(cli.keys.outsider_key), answer="yes\n", key=False
    )

    assert code == 1
    assert "signature" in output.lower()
    assert "What to do" in output
    assert cli.hypotheses() == 0


def test_l7_missing_settings_are_named_with_the_flag_and_the_variable(cli):
    code, output = cli.run("register", str(cli.record_file()), answer="yes\n", flags=False, key=False)

    assert code == 2
    assert "--db" in output and "ASEE_DB" in output


def test_l7_settings_can_come_from_environment_variables(cli):
    environ = {
        "ASEE_DB": str(cli.db),
        "ASEE_ALLOWED_SIGNERS": str(cli.keys.allowed_signers),
        "ASEE_LEDGER": str(cli.ledger),
        "ASEE_SSH_KEYGEN": str(SSH_KEYGEN),
        "ASEE_KEY": str(cli.keys.signer_key),
    }

    code, output = cli.run("register", str(cli.record_file()), answer="yes\n", flags=False, key=False, environ=environ)

    assert code == 0, output
    assert cli.hypotheses() == 1


def test_l7_a_date_in_the_record_file_is_read_with_its_time_zone(cli):
    code, output = cli.run(
        "register", str(cli.record_file(expires_at="2027-01-31T14:00:00+01:00")), answer="yes\n"
    )

    assert code == 0, output
    from datetime import UTC, datetime

    from asee import open_asee_engine

    engine = open_asee_engine(cli.db)
    try:
        assert get_hypothesis(engine, registered_id(output))["expires_at"] == datetime(2027, 1, 31, 13, 0, tzinfo=UTC)
    finally:
        engine.dispose()


# ---------------------------------------------------------------- show


def test_l7_show_prints_the_record_its_fingerprint_signature_and_status(cli):
    _, registered = cli.run("register", str(cli.record_file()), answer="yes\n")
    hypothesis_id = registered_id(registered)

    code, output = cli.run("show", hypothesis_id)

    assert code == 0, output
    for text in [hypothesis_id, H1["statement"], "Fingerprint", "Signed by", TEST_SIGNER, "SHA256:", "open"]:
        assert text in output, text
    for control in H1["controls"]:
        assert control["provenance"] in output


@pytest.mark.parametrize("wrong_id", ["00000000-0000-4000-8000-000000000000", "not-an-id"])
def test_l7_show_of_an_unknown_or_malformed_id_gets_a_plain_message(cli, wrong_id):
    cli.run("register", str(cli.record_file()), answer="yes\n")

    code, output = cli.run("show", wrong_id)

    assert code in (1, 2)
    assert wrong_id in output
    assert "Traceback" not in output


# --------------------------------------------------------------- verify


def test_l7_verify_on_a_clean_file_says_all_checks_passed(cli):
    cli.run("register", str(cli.record_file()), answer="yes\n")

    code, output = cli.run("verify")

    assert code == 0, output
    assert "All checks passed" in output


def test_l7_verify_on_a_file_with_a_missing_trigger_names_it_and_fails(cli):
    cli.run("register", str(cli.record_file()), answer="yes\n")
    drop_trigger(cli.db, "asee_lock_run_no_delete")

    code, output = cli.run("verify")

    assert code == 1
    assert "asee_lock_run_no_delete" in output
    assert "trigger_missing" in output
    assert "All checks passed" not in output


# ------------------------------------------------------------- supersede


def test_l7_supersede_registers_a_new_version_and_the_old_one_reads_superseded(cli):
    _, registered = cli.run("register", str(cli.record_file()), answer="yes\n")
    old_id = registered_id(registered)
    fixed = cli.record_file("fixed.json", exclusion_rule="Fixed wording of the exclusion rule.")

    code, output = cli.run("supersede", old_id, str(fixed), answer="yes\n")

    assert code == 0, output
    assert old_id in output.split('Type "yes"')[0]  # the old record is named before the question
    _, shown = cli.run("show", old_id)
    assert "superseded" in shown
    assert cli.hypotheses() == 2


# ---------------------------------------------------------------- look


def test_l7_no_colour_codes_when_the_output_is_not_a_terminal(cli):
    _, registered = cli.run("register", str(cli.record_file()), answer="yes\n")
    _, shown = cli.run("show", registered_id(registered))
    _, verified = cli.run("verify")

    for output in (registered, shown, verified):
        assert "\x1b[" not in output


def test_l7_python_dash_m_asee_runs_as_a_program_and_lists_the_four_commands():
    result = subprocess.run(
        [sys.executable, "-m", "asee", "--help"], cwd=ASEE_FOLDER, capture_output=True, text=True, timeout=120
    )

    assert result.returncode == 0, result.stderr
    for command in ("register", "show", "verify", "supersede"):
        assert command in result.stdout
