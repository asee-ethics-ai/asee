"""Step 4, R1 and R3 -- two small command-line repairs.

R1 (attack G13): `asee show` warned about "control or invisible characters" on EVERY clean record: it
counted the line ends of the stored signature, which show never prints. Now only shown fields count; a real
hidden character in a shown field still warns.
How it could fail (pre-registered): the warning switched off altogether.

R3: Windows PowerShell 5.1 can pipe "yes" with a byte-order mark in front ('\\ufeffyes', or the same three
bytes read as cp1252: 'ï»¿yes'). That must be read as yes. Anything else still stops: "yesno", "yes
please", a BOM before "yesno", "no".
How it could fail (pre-registered): "yes" accepted inside a longer answer ("yesno").
"""

import io
import json
import re

import pytest

from asee.cli import main
from asee.examples import H1
from helpers import SSH_KEYGEN, TEST_SIGNER, example, ledger_commit_count, make_ledger_repo
from helpers_step3 import folder_with_spaces
from helpers_step5 import with_target  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, B)

ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
WARNING = "control or invisible character"


class Cli:
    def __init__(self, tmp_path, keys):
        self.folder = folder_with_spaces(tmp_path)
        self.db = self.folder / "cli.db"
        self.ledger = make_ledger_repo(self.folder / "ledger")
        self.keys = keys

    def flags(self):
        return ["--db", str(self.db), "--allowed-signers", str(self.keys.allowed_signers), "--ledger", str(self.ledger),
                "--ssh-keygen", str(SSH_KEYGEN)]  # fmt: skip

    def run(self, *argv, answer=""):
        out = io.StringIO()
        code = main(list(argv), stdin=io.StringIO(answer), stdout=out, environ={})
        return code, out.getvalue()

    def register(self, answer="yes\n", **changes):
        path = self.folder / "record.json"
        path.write_text(json.dumps(with_target({**example(H1, human_signer=TEST_SIGNER), **changes}), ensure_ascii=False), encoding="utf-8")  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, B)
        return self.run("register", str(path), *self.flags(), "--key", str(self.keys.signer_key), answer=answer)


@pytest.fixture
def cli(tmp_path, throw_away_keys):
    return Cli(tmp_path, throw_away_keys)


# ------------------------------------------------------------------ R1


def test_s4_r1_show_of_a_clean_record_gives_no_hidden_character_warning(cli):
    code, output = cli.register()
    assert code == 0, output
    hypothesis_id = re.search(ID, output.split("Registered")[-1]).group(0)

    code, shown = cli.run("show", hypothesis_id, *cli.flags())

    assert code == 0, shown
    assert WARNING not in shown


def test_s4_r1_show_still_warns_about_a_real_hidden_character_in_a_shown_field(cli):
    code, output = cli.register(statement="Visible start ‮esrever‬ end.")
    assert code == 0, output
    hypothesis_id = re.search(ID, output.split("Registered")[-1]).group(0)

    _, shown = cli.run("show", hypothesis_id, *cli.flags())

    assert WARNING in shown
    assert re.search(r"holds 2 control or invisible", shown)  # exactly the two in the statement, not the signature's line ends
    assert "\\u202e" in shown


def test_s4_r1_show_warns_about_a_hidden_character_in_a_control_s_content(cli):
    controls = example(H1)["controls"]
    controls[1] = {**controls[1], "content": "The code is P A V I A - 4 2\x1b[8m"}
    code, output = cli.register(controls=controls)
    assert code == 0, output
    hypothesis_id = re.search(ID, output.split("Registered")[-1]).group(0)

    _, shown = cli.run("show", hypothesis_id, *cli.flags())

    assert re.search(r"holds 1 control or invisible", shown)


# ------------------------------------------------------------------ R3


@pytest.mark.parametrize("answer", ["﻿yes\n", "﻿yes\r\n", "ï»¿yes\n", "  ﻿YES  \n"],
                         ids=["BOM yes", "BOM yes CRLF", "BOM read as cp1252", "spaces BOM capitals"])  # fmt: skip
def test_s4_r3_yes_with_a_byte_order_mark_signs(cli, answer):
    code, output = cli.register(answer=answer)

    assert code == 0, output
    assert "Registered" in output
    assert ledger_commit_count(cli.ledger) == 1


@pytest.mark.parametrize("answer", ["yesno\n", "﻿yesno\n", "yes please\n", "﻿\n", "no\n", "﻿no\n", "ï»¿ yes no\n", "y\n"])
def test_s4_r3_anything_else_still_stops(cli, answer):
    code, output = cli.register(answer=answer)

    assert code == 1
    assert "Stopped. Nothing was signed and nothing was saved." in output
    assert ledger_commit_count(cli.ledger) == 0
