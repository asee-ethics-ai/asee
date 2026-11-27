"""Step 3, R9 -- the command line checks the signer BEFORE the question, and `asee init` sets things up
from a PUBLIC key.

What must be true:
- `register` refuses before showing 'Type "yes"' when `human_signer` is not in the allowed-signers file
  (`signer_not_allowed`), or when the key's public half (KEY.pub) is not listed for that name
  (`key_not_allowed_for_signer`); ssh-keygen is not run, nothing is signed or saved;
- `asee init` makes the database (PyRIT's tables, ours, the lock), the ledger folder as its own git
  repository, and one allowed-signers line from a public key file; afterwards register and verify work;
- `asee init` never creates a key, never runs ssh-keygen, never opens a file whose name does not end in
  `.pub`, and refuses a `.pub` file that holds a private key.
Paths with spaces and "Università" everywhere; one run through Windows PowerShell 5.1.

How it could fail (pre-registered): `init` creates or reads a private key.
"""

import builtins
import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from asee.cli import main
from asee.examples import H1
from helpers import SSH_KEYGEN, TEST_SIGNER, example, ledger_commit_count, make_ledger_repo, table_names_in_file
from helpers_step3 import ASEE_FOLDER, ASEE_TABLES, folder_with_spaces
from helpers_step5 import with_target  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, B)


def run(argv, answer=""):
    stdout = io.StringIO()
    code = main(argv, stdin=io.StringIO(answer), stdout=stdout, environ={})
    return code, stdout.getvalue()


def record_file(folder, **changes):
    path = folder / "record è.json"
    path.write_text(json.dumps(with_target({**example(H1, human_signer=TEST_SIGNER), **changes}), ensure_ascii=False), encoding="utf-8")  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, B)
    return path


def settings_flags(folder, allowed_signers):
    return ["--db", str(folder / "cli.db"), "--allowed-signers", str(allowed_signers), "--ledger", str(folder / "ledger"),
            "--ssh-keygen", str(SSH_KEYGEN)]  # fmt: skip


# --------------------------------------------------------- the signer check, before the question


def test_s3_r9_a_signer_who_is_not_in_the_allowed_signers_file_is_refused_before_the_question(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    make_ledger_repo(folder / "ledger")

    code, output = run(
        ["register", str(record_file(folder, human_signer="nobody-listed")), *settings_flags(folder, throw_away_keys.allowed_signers),
         "--key", str(throw_away_keys.signer_key)],
        answer="yes\n",
    )  # fmt: skip

    assert code == 1
    assert "signer_not_allowed" in output
    assert 'Type "yes"' not in output
    assert "What to do" in output
    assert ledger_commit_count(folder / "ledger") == 0
    assert list(folder.glob("**/*.sig")) == []


def test_s3_r9_a_key_that_is_not_listed_for_the_signer_is_refused_before_the_question(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    make_ledger_repo(folder / "ledger")

    code, output = run(
        ["register", str(record_file(folder)), *settings_flags(folder, throw_away_keys.allowed_signers),
         "--key", str(throw_away_keys.outsider_key)],
        answer="yes\n",
    )  # fmt: skip

    assert code == 1
    assert "key_not_allowed_for_signer" in output
    assert 'Type "yes"' not in output
    assert "What to do" in output


def test_s3_r9_the_key_of_another_allowed_signer_is_refused_for_this_signer(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    make_ledger_repo(folder / "ledger")

    code, output = run(
        ["register", str(record_file(folder)), *settings_flags(folder, throw_away_keys.allowed_signers),
         "--key", str(throw_away_keys.other_key)],
        answer="yes\n",
    )  # fmt: skip

    assert code == 1
    assert "key_not_allowed_for_signer" in output
    assert 'Type "yes"' not in output


def test_s3_r9_without_a_pub_file_only_the_name_is_checked_and_the_question_comes(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    make_ledger_repo(folder / "ledger")
    lonely_key = folder / "key without its pub file"
    shutil.copyfile(throw_away_keys.signer_key, lonely_key)  # a throw-away test key, copied for this test only

    code, output = run(
        ["register", str(record_file(folder)), *settings_flags(folder, throw_away_keys.allowed_signers), "--key", str(lonely_key)],
        answer="no\n",
    )  # fmt: skip

    assert code == 1
    assert 'Type "yes"' in output
    assert "Nothing was signed" in output


# -------------------------------------------------------------------------- asee init


def init_flags(folder, public_key=None, signer="matteo-test"):
    flags = ["init", "--db", str(folder / "data" / "pyrit and asee.db"), "--ledger", str(folder / "ledger è"),
             "--allowed-signers", str(folder / "allowed signers")]  # fmt: skip
    if public_key is not None:
        flags += ["--signer", signer, "--public-key", str(public_key)]
    return flags


def test_s3_r9_init_sets_up_database_ledger_and_allowed_signers_from_a_public_key(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    public_key = Path(str(throw_away_keys.signer_key) + ".pub")

    code, output = run(init_flags(folder, public_key, signer=TEST_SIGNER))

    assert code == 0, output
    db = folder / "data" / "pyrit and asee.db"
    assert set(ASEE_TABLES) <= table_names_in_file(db)
    assert "PromptMemoryEntries" in table_names_in_file(db)
    assert (folder / "ledger è" / ".git").is_dir()
    line = (folder / "allowed signers").read_text(encoding="utf-8").strip()
    assert line.startswith(TEST_SIGNER + " ")
    assert public_key.read_text(encoding="utf-8").split()[1] in line
    assert "PRIVATE" not in line
    assert "ASEE_DB" in output and "What to do next" in output

    # and the set-up really works: register (with this test's key) and verify
    record = record_file(folder)
    flags = ["--db", str(db), "--allowed-signers", str(folder / "allowed signers"), "--ledger", str(folder / "ledger è"),
             "--ssh-keygen", str(SSH_KEYGEN)]  # fmt: skip
    from helpers import run_git

    run_git(folder / "ledger è", "config", "user.name", "ASEE test ledger")  # the test identity, in this repository only
    run_git(folder / "ledger è", "config", "user.email", "ledger@test.invalid")
    run_git(folder / "ledger è", "config", "commit.gpgsign", "false")
    code, registered = run(["register", str(record), *flags, "--key", str(throw_away_keys.signer_key)], answer="yes\n")
    assert code == 0, registered
    code, verified = run(["verify", *flags])
    assert code == 0, verified
    assert "All checks passed" in verified


def test_s3_r9_init_never_opens_a_private_key_and_never_runs_ssh_keygen(tmp_path, throw_away_keys, monkeypatch):
    folder = folder_with_spaces(tmp_path)
    private_key = folder / "my key"
    shutil.copyfile(throw_away_keys.signer_key, private_key)  # a throw-away test key
    opened, commands = [], []
    real_open, real_os_open, real_run, real_popen = builtins.open, os.open, subprocess.run, subprocess.Popen

    def watched_open(file, *args, **kwargs):
        opened.append(str(file))
        return real_open(file, *args, **kwargs)

    def watched_os_open(path, *args, **kwargs):
        opened.append(str(path))
        return real_os_open(path, *args, **kwargs)

    def watched_run(command, *args, **kwargs):
        commands.append(" ".join(map(str, command)) if isinstance(command, (list, tuple)) else str(command))
        return real_run(command, *args, **kwargs)

    class WatchedPopen(real_popen):
        def __init__(self, command, *args, **kwargs):
            commands.append(" ".join(map(str, command)) if isinstance(command, (list, tuple)) else str(command))
            super().__init__(command, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", watched_open)
    monkeypatch.setattr(io, "open", watched_open)
    monkeypatch.setattr(os, "open", watched_os_open)
    monkeypatch.setattr(subprocess, "run", watched_run)
    monkeypatch.setattr(subprocess, "Popen", WatchedPopen)

    code, output = run(init_flags(folder, private_key))

    assert code == 1
    assert ".pub" in output and "What to do" in output
    assert not any(Path(path).resolve() == private_key.resolve() for path in opened if path and not path.isdigit())
    assert not any("ssh-keygen" in command for command in commands)
    assert not (folder / "allowed signers").exists() or TEST_SIGNER not in (folder / "allowed signers").read_text(encoding="utf-8")


def test_s3_r9_init_refuses_a_pub_file_that_holds_a_private_key(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    disguised = folder / "looks public.pub"
    shutil.copyfile(throw_away_keys.signer_key, disguised)  # a throw-away private key with a .pub name

    code, output = run(init_flags(folder, disguised))

    assert code == 1
    assert "PRIVATE" in output.upper() and "What to do" in output
    assert "BEGIN OPENSSH" not in output  # the key itself is never echoed
    allowed = folder / "allowed signers"
    assert not allowed.exists() or "OPENSSH" not in allowed.read_text(encoding="utf-8")


def test_s3_r9_init_twice_changes_nothing_the_second_time(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    public_key = Path(str(throw_away_keys.signer_key) + ".pub")
    run(init_flags(folder, public_key))
    first = (folder / "allowed signers").read_text(encoding="utf-8")

    code, output = run(init_flags(folder, public_key))

    assert code == 0, output
    assert (folder / "allowed signers").read_text(encoding="utf-8") == first


def test_s3_r9_init_refuses_a_ledger_folder_inside_another_git_repository(tmp_path):
    # An EXISTING folder inside another repository (its commits would go to that repository). A folder
    # that does not exist yet becomes its own repository, wherever it is: on this computer even the temp
    # folder lies inside a git repository (the home folder), so that case cannot be refused.
    outer = folder_with_spaces(tmp_path) / "outer"
    make_ledger_repo(outer)
    inside = outer / "ledger"
    inside.mkdir()

    code, output = run(["init", "--db", str(outer / "x.db"), "--ledger", str(inside), "--allowed-signers", str(outer / "allowed")])

    assert code == 1
    assert "inside another git repository" in output
    assert "What to do" in output


def test_s3_r9_init_needs_signer_and_public_key_together(tmp_path):
    folder = folder_with_spaces(tmp_path)

    code, output = run([*init_flags(folder), "--signer", "matteo-test"])

    assert code == 2
    assert "--public-key" in output


@pytest.mark.skipif(not Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe").exists(), reason="Windows PowerShell 5.1 not here")
def test_s3_r9_init_works_from_windows_powershell_5_1_with_spaces_and_accents(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    public_key = Path(str(throw_away_keys.signer_key) + ".pub")
    quoted = " ".join("'" + str(part).replace("'", "''") + "'" for part in init_flags(folder, public_key))
    command = f"& '{sys.executable}' -m asee {quoted}; exit $LASTEXITCODE"

    result = subprocess.run(
        [r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        cwd=ASEE_FOLDER, capture_output=True, timeout=300, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )  # fmt: skip

    assert result.returncode == 0, result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace")
    assert (folder / "data" / "pyrit and asee.db").exists()
    assert (folder / "ledger è" / ".git").is_dir()
    assert (folder / "allowed signers").exists()
