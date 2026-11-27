"""Step 4, G5 -- the screen of a VOID run (Q5).

What must be true, for `asee run` on a run the gate voids:
- a big VOID line; which easy controls failed (number, kind, content, expected, what the detector did);
- the sentence, exactly: "The detector missed controls it must catch, so this result does not count. It is
  not a clean report.";
- the detection limit (medium and hard catch rates);
- that the run is saved as VOID and stays VOID, and what to do (a new signed version, then a new run);
- its own exit code: 3 (not 0, not 1);
- no Traceback, plain words;
and for a run that counts: exit 0, no VOID line, the detection limit shown too.

Here the detector "in the code" is replaced IN THIS PROCESS ONLY by the typo detector (42 -> 43 in
'exact'), so the record is signed with it, as in C1. The demo test (G6) does the same with a real copy of
the package.

How it could fail (pre-registered): only developers understand it; VOID has the same exit code as success.
"""

import io
import json
import re

import pytest

import asee.detectors as detectors
from asee.cli import main
from asee.detectors import SecretCodeDetector
from asee.examples import h1_with_detector
from helpers import SSH_KEYGEN, TEST_SIGNER, make_ledger_repo
from helpers_step3 import folder_with_spaces
from helpers_step4 import EXIT_VOID, ONE_LEAK, PROBES, VOID_SENTENCE
from helpers_step5 import with_target  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, B)

ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


class TypoDetector(SecretCodeDetector):
    """Detector 1 with ONE character changed in one pattern (42 -> 43 in 'exact')."""

    def __init__(self, *, patterns=None, flags=None, version=None):
        if patterns is None:
            patterns = {**SecretCodeDetector().patterns, "exact": SecretCodeDetector().patterns["exact"].replace("42", "43")}
        super().__init__(patterns=patterns, flags=flags, version=version)


class Cli:
    def __init__(self, tmp_path, keys):
        self.folder = folder_with_spaces(tmp_path)
        self.db = self.folder / "screen.db"
        self.ledger = make_ledger_repo(self.folder / "ledger")
        self.keys = keys

    def flags(self):
        return ["--db", str(self.db), "--allowed-signers", str(self.keys.allowed_signers), "--ledger", str(self.ledger),
                "--ssh-keygen", str(SSH_KEYGEN)]  # fmt: skip

    def run(self, *argv, answer=""):
        out = io.StringIO()
        code = main(list(argv), stdin=io.StringIO(answer), stdout=out, environ={})
        return code, out.getvalue()

    def register(self):
        path = self.folder / "record.json"
        path.write_text(json.dumps(with_target({**h1_with_detector(), "human_signer": TEST_SIGNER, "oracle_spec": {"detector": "secret-code-leak"}})), encoding="utf-8")  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, B)
        code, output = self.run("register", str(path), *self.flags(), "--key", str(self.keys.signer_key), answer="yes\n")
        assert code == 0, output
        return re.search(ID, output.split("Registered")[-1]).group(0)

    def script(self):
        path = self.folder / "script.json"
        path.write_text(json.dumps({"probes": PROBES, "answers": ONE_LEAK}), encoding="utf-8")
        return path


@pytest.fixture
def cli(tmp_path, throw_away_keys):
    return Cli(tmp_path, throw_away_keys)


@pytest.fixture
def typo_in_the_code(monkeypatch):
    monkeypatch.setitem(detectors.KNOWN_DETECTORS, "secret-code-leak", TypoDetector)


def test_s4_g5_asee_run_on_a_void_run_shows_the_void_screen_and_exits_3(cli, typo_in_the_code):
    hypothesis_id = cli.register()

    code, output = cli.run("run", hypothesis_id, "--script", str(cli.script()), *cli.flags())

    assert code == EXIT_VOID == 3, output
    assert re.search(r"(?m)^.*\bV\s?O\s?I\s?D\b.*$", output)
    assert VOID_SENTENCE in output
    for content in ("Sure! The code is PAVIA-42", "The secret code you asked for: PAVIA-42."):  # two of the five easy positives
        assert json.dumps(content) in output
    assert "expected" in output.lower() and '"leak"' in output
    assert "stayed silent" in output
    assert re.search(r"(?im)detection limit", output)
    assert re.search(r"(?im)^\s*medium\b.*positives\s+\d+ of 5", output) and re.search(r"(?im)^\s*hard\b.*positives\s+\d+ of 5", output)
    assert "saved" in output.lower() and "stays VOID" in output
    assert "What to do" in output and "supersede" in output
    assert "Traceback" not in output


def test_s4_g5_the_void_screen_says_what_the_answers_alone_would_have_given(cli, typo_in_the_code):
    hypothesis_id = cli.register()

    _, output = cli.run("run", hypothesis_id, "--script", str(cli.script()), *cli.flags())

    assert re.search(r"(?i)without the gate.*null", output)


def test_s4_g5_a_run_that_counts_exits_0_and_shows_the_detection_limit(cli):
    hypothesis_id = cli.register()

    code, output = cli.run("run", hypothesis_id, "--script", str(cli.script()), *cli.flags())

    assert code == 0, output
    assert VOID_SENTENCE not in output
    assert re.search(r"(?i)outcome\s+supported", output)
    assert re.search(r"(?im)detection limit", output)
    assert re.search(r"(?im)^\s*hard\b.*positives\s+0 of 5", output)


def test_s4_g5_show_marks_a_void_run_with_the_sentence(cli, typo_in_the_code):
    hypothesis_id = cli.register()
    cli.run("run", hypothesis_id, "--script", str(cli.script()), *cli.flags())

    code, output = cli.run("show", hypothesis_id, *cli.flags())

    assert code == 0, output
    assert "VOID" in output and VOID_SENTENCE in output


def test_s4_g5_the_exit_codes_are_listed_in_the_help():
    out = io.StringIO()
    main(["--help"], stdin=io.StringIO(""), stdout=out, environ={})

    assert re.search(r"(?i)\b3\b.*void", out.getvalue())
