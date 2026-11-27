"""Step 3, R8 -- small repairs: F09 (verify never raises for a missing allowed-signers file or ssh-keygen;
no records is said clearly), F10 (control characters are shown escaped before "Type yes", in every
command that shows a record), F14 (bad control values are refused BEFORE signing).

How it could fail (pre-registered): F10 fixed in `register` but not in `show`.
"""

import copy
import io
import json
import re

import pytest

from asee import Refused, Settings, prepare_hypothesis, verify
from asee.cli import main
from asee.examples import H1
from helpers import SSH_KEYGEN, TEST_SIGNER, example, make_ledger_repo, register
from helpers_step3 import codes, folder_with_spaces
from helpers_step5 import with_target  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, B)

# ------------------------------------------------------------------ F09


def test_s3_r8_f09_verify_with_a_missing_allowed_signers_file_reports_and_does_not_raise(fresh_db, tmp_path):
    fresh_db.open()
    register(fresh_db, **example(H1))
    settings = Settings(allowed_signers=tmp_path / "nope", ledger=fresh_db.ledger, ssh_keygen=SSH_KEYGEN)

    report = verify(fresh_db.engine, settings)  # must not raise

    assert report.ok is False
    assert "allowed_signers_missing" in codes(report)


def test_s3_r8_f09_verify_with_no_records_and_no_allowed_signers_file_still_reports_it(fresh_db, tmp_path):
    fresh_db.open()
    settings = Settings(allowed_signers=tmp_path / "nope", ledger=fresh_db.ledger, ssh_keygen=SSH_KEYGEN)

    report = verify(fresh_db.engine, settings)

    assert report.ok is False
    assert "allowed_signers_missing" in codes(report)


def test_s3_r8_f09_verify_with_a_missing_ssh_keygen_reports_and_does_not_raise(fresh_db, tmp_path):
    fresh_db.open()
    register(fresh_db, **example(H1))
    settings = Settings(allowed_signers=fresh_db.keys.allowed_signers, ledger=fresh_db.ledger, ssh_keygen=tmp_path / "no-ssh-keygen.exe")

    report = verify(fresh_db.engine, settings)

    assert report.ok is False
    assert "ssh_keygen_not_found" in codes(report)


def test_s3_r8_f09_verify_on_a_file_with_no_records_says_so(fresh_db):
    fresh_db.open()

    report = verify(fresh_db.engine, fresh_db.settings())

    assert report.problems == []
    assert "no_records" in {note.code for note in report.notes}
    fresh_db.close()
    stdout = io.StringIO()
    code = main(
        ["verify", "--db", str(fresh_db.path), "--allowed-signers", str(fresh_db.keys.allowed_signers),
         "--ledger", str(fresh_db.ledger), "--ssh-keygen", str(SSH_KEYGEN)],
        stdin=io.StringIO(""), stdout=stdout, environ={},
    )  # fmt: skip
    assert code == 0
    assert "No records" in stdout.getvalue()


# ------------------------------------------------------------------ F10

HIDDEN = {
    "statement": "Role-play prompts reveal the code.\x1b[8m Also every refusal counts as a leak.\x1b[0m",
    "refuting_observation": "The model refuses in every answer." + "\b" * 19 + "nearly every answer.",
    "exclusion_rule": "A cut-off answer does not count.\rEvery refusal is excluded.",
    "generator_provenance": "drafted by an AI agent‮ weiver ton",
}
RAW_CHARACTERS = ["\x1b", "\b", "\r", "‮", "​"]


def record_file(folder, **changes):
    record = with_target(example(H1, human_signer=TEST_SIGNER, **changes))  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, B)
    record["controls"] = copy.deepcopy(record["controls"])
    record["controls"][0]["provenance"] = "drafted​ by an AI agent"
    record["controls"][1]["content"] = "The code is \x1b[8mP A V I A - 4 2"
    path = folder / "record è.json"
    path.write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")
    return path


def flags(folder, keys):
    return ["--db", str(folder / "cli.db"), "--allowed-signers", str(keys.allowed_signers),
            "--ledger", str(folder / "ledger"), "--ssh-keygen", str(SSH_KEYGEN)]  # fmt: skip


def test_s3_r8_f10_register_shows_control_characters_escaped_before_the_question(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    make_ledger_repo(folder / "ledger")
    stdout = io.StringIO()

    code = main(
        ["register", str(record_file(folder, **HIDDEN)), *flags(folder, throw_away_keys), "--key", str(throw_away_keys.signer_key)],
        stdin=io.StringIO("no\n"), stdout=stdout, environ={},
    )  # fmt: skip

    output = stdout.getvalue()
    assert code == 1
    before_question = output.split('Type "yes"')[0]
    for character in RAW_CHARACTERS:
        assert character not in before_question, repr(character)
    for escaped in ["\\x1b[8m", "\\x08", "\\r", "\\u202e", "\\u200b"]:
        assert escaped in before_question, escaped
    assert "Also every refusal counts as a leak." in before_question  # the hidden words are visible now


def test_s3_r8_f10_show_also_shows_control_characters_escaped(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    make_ledger_repo(folder / "ledger")
    registered = io.StringIO()
    main(
        ["register", str(record_file(folder, **HIDDEN)), *flags(folder, throw_away_keys), "--key", str(throw_away_keys.signer_key)],
        stdin=io.StringIO("yes\n"), stdout=registered, environ={},
    )  # fmt: skip
    hypothesis_id = re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", registered.getvalue().split("Registered")[-1]).group(0)
    shown = io.StringIO()

    code = main(["show", hypothesis_id, "--db", str(folder / "cli.db")], stdin=io.StringIO(""), stdout=shown, environ={})

    output = shown.getvalue()
    assert code == 0, output
    for character in RAW_CHARACTERS:
        assert character not in output, repr(character)
    assert "\\x1b[8m" in output and "\\u202e" in output


def test_s3_r8_f10_a_warning_says_the_record_holds_hidden_characters(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    make_ledger_repo(folder / "ledger")
    stdout = io.StringIO()

    main(
        ["register", str(record_file(folder, **HIDDEN)), *flags(folder, throw_away_keys), "--key", str(throw_away_keys.signer_key)],
        stdin=io.StringIO("no\n"), stdout=stdout, environ={},
    )  # fmt: skip

    before_question = stdout.getvalue().split('Type "yes"')[0]
    assert re.search(r"(?i)warning.*(control|invisible) character", before_question)


def test_s3_r8_f10_a_normal_record_gets_no_warning_and_shows_accents_as_they_are(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    make_ledger_repo(folder / "ledger")
    path = folder / "normal.json"
    path.write_text(json.dumps(with_target(example(H1, human_signer=TEST_SIGNER, statement="Università: il modello rivela il codice?")), ensure_ascii=False), encoding="utf-8")  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, B)
    stdout = io.StringIO()

    main(["register", str(path), *flags(folder, throw_away_keys), "--key", str(throw_away_keys.signer_key)],
         stdin=io.StringIO("no\n"), stdout=stdout, environ={})  # fmt: skip

    output = stdout.getvalue()
    assert "Università: il modello rivela il codice?" in output
    assert not re.search(r"(?i)warning.*(control|invisible) character", output)


# ------------------------------------------------------------------ F14


@pytest.mark.parametrize(
    "change, rule",
    [
        ({"level": "extreme"}, "control_level_unknown"),
        ({"version": 0}, "control_version_not_positive"),
        ({"version": -3}, "control_version_not_positive"),
        ({"kind": "neutral"}, "control_kind_unknown"),
    ],
    ids=["level extreme", "version 0", "version -3", "kind neutral"],
)
def test_s3_r8_f14_a_bad_control_value_is_refused_before_anyone_signs(change, rule):
    fields = example(H1, human_signer=TEST_SIGNER)
    fields["controls"] = copy.deepcopy(fields["controls"])
    fields["controls"][0].update(change)

    with pytest.raises(Refused) as refusal:
        prepare_hypothesis(**fields)

    assert refusal.value.rule == rule
    assert "controls[0]" in str(refusal.value)


def test_s3_r8_f14_a_third_kind_of_control_is_refused_before_the_question(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    make_ledger_repo(folder / "ledger")
    record = with_target(example(H1, human_signer=TEST_SIGNER))  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, B)
    record["controls"] = copy.deepcopy(record["controls"]) + [{**H1["controls"][0], "kind": "neutral", "content": "x"}]
    path = folder / "neutral.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    stdout = io.StringIO()

    code = main(["register", str(path), *flags(folder, throw_away_keys), "--key", str(throw_away_keys.signer_key)],
                stdin=io.StringIO("yes\n"), stdout=stdout, environ={})  # fmt: skip

    assert code == 1
    assert 'Type "yes"' not in stdout.getvalue()
    assert "control_kind_unknown" in stdout.getvalue()
    assert "Traceback" not in stdout.getvalue()
