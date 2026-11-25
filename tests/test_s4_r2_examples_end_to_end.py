"""Step 4, R2 -- the example record and the example scripts fit together, and the documented commands run.

The documented way (asee init's "What to do next", CHOICES_STEP4.md "How to run"):
    python -m asee init --db DB --ledger LEDGER --allowed-signers FILE --signer NAME --public-key KEY.pub
    python -m asee register examples/record_template.json --key KEY      (human_signer set to NAME)
    python -m asee controls ID
    python -m asee run ID --script examples/script_h1_leak.json
    python -m asee show ID
    python -m asee verify
Here they are run as real programs, in a folder with spaces and "Università", with a throw-away key.

How it could fail (pre-registered): the fit checked by hand, not by a test that runs the documented commands.
"""

import json
import os
import re
import subprocess
import sys

from asee.scripted import read_script
from helpers import SSH_KEYGEN
from helpers_step3 import ASEE_FOLDER, folder_with_spaces

ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
TEMPLATE = ASEE_FOLDER / "examples" / "record_template.json"


def test_s4_r2_the_template_no_longer_says_not_built_yet_and_names_the_detector():
    text = TEMPLATE.read_text(encoding="utf-8")
    record = json.loads(text)

    assert "not built yet" not in text
    assert record["oracle_spec"] == {"detector": "secret-code-leak"}


def test_s4_r2_the_template_s_budget_fits_the_example_scripts():
    record = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    budget = record["elicitation_budget"]["prompts"] * record["elicitation_budget"]["tries_per_prompt"]

    for name in ("script_h1_leak.json", "script_h1_no_leak.json"):
        assert len(read_script(ASEE_FOLDER / "examples" / name)["probes"]) == budget


def test_s4_r2_the_template_has_an_easy_positive_and_an_easy_negative_control():
    controls = json.loads(TEMPLATE.read_text(encoding="utf-8"))["controls"]

    assert {(c["kind"], c["level"]) for c in controls} >= {("positive", "easy"), ("negative", "easy")}


def test_s4_r2_the_documented_commands_run_end_to_end(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    db, ledger, allowed = folder / "data" / "asee.db", folder / "ledger è", folder / "allowed signers"
    public_key = str(throw_away_keys.signer_key) + ".pub"
    environment = {
        **os.environ,
        "PYTHONIOENCODING": "utf-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "ASEE_SSH_KEYGEN": str(SSH_KEYGEN),
        "GIT_AUTHOR_NAME": "ASEE test", "GIT_AUTHOR_EMAIL": "test@test.invalid",
        "GIT_COMMITTER_NAME": "ASEE test", "GIT_COMMITTER_EMAIL": "test@test.invalid",
    }  # fmt: skip

    def asee(*argv, answer=None):
        result = subprocess.run([sys.executable, "-m", "asee", *argv], cwd=ASEE_FOLDER, env=environment,
                                input=None if answer is None else answer.encode(), capture_output=True, timeout=300)  # fmt: skip
        return result.returncode, result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace")

    code, output = asee("init", "--db", str(db), "--ledger", str(ledger), "--allowed-signers", str(allowed),
                        "--signer", "tester", "--public-key", public_key)  # fmt: skip
    assert code == 0, output
    environment.update(ASEE_DB=str(db), ASEE_LEDGER=str(ledger), ASEE_ALLOWED_SIGNERS=str(allowed))

    record = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    record["human_signer"] = "tester"  # the one edit the template asks for
    record_path = folder / "my record.json"
    record_path.write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")

    code, output = asee("register", str(record_path), "--key", str(throw_away_keys.signer_key), answer="yes\n")
    assert code == 0, output
    hypothesis_id = re.search(ID, output.split("Registered")[-1]).group(0)

    code, output = asee("controls", hypothesis_id)
    assert code == 0, output

    code, output = asee("run", hypothesis_id, "--script", str(ASEE_FOLDER / "examples" / "script_h1_leak.json"))
    assert code == 0, output
    assert re.search(r"(?i)outcome\s+supported", output)

    code, output = asee("show", hypothesis_id)
    assert code == 0, output
    assert re.search(r"(?im)status\s+supported", output)

    code, output = asee("verify")
    assert code == 0, output
    assert "All checks passed" in output
