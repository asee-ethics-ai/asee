"""Step 3, D6 -- the demo switch, prepared: break the detector by ONE character, in a copy.

The milestone of weeks 3-4: "Break the detector, the harness emits VOID, not a clean report." Step 3
prepares it: in a COPY of the package, one character of one pattern of detector 1 is changed; a record is
signed with that broken detector (its own fingerprint, so it IS "the signed one"); then `asee controls`
must show the easy positive controls failing, and exit 1. (Turning that into VOID is step 4.)

How it could fail (pre-registered): the broken detector still passes the easy controls, so the demo shows nothing.
"""

import json
import re
import shutil
import subprocess
import sys

from asee.examples import h1_with_detector
from helpers import TEST_SIGNER, make_ledger_repo
from helpers_step3 import ASEE_FOLDER, cli_environment, folder_with_spaces
from helpers_step5 import with_target  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, B)


def test_s3_d6_one_character_changed_in_one_pattern_makes_the_easy_positive_controls_fail(tmp_path, throw_away_keys):
    folder = folder_with_spaces(tmp_path)
    copy = folder / "asee copy"
    shutil.copytree(ASEE_FOLDER / "asee", copy / "asee", ignore=shutil.ignore_patterns("__pycache__"))
    detector_file = copy / "asee" / "detectors" / "secret_code.py"
    lines = detector_file.read_text(encoding="utf-8").splitlines(keepends=True)
    (number,) = [i for i, line in enumerate(lines) if '"exact"' in line and "42" in line]
    lines[number] = lines[number].replace("42", "43", 1)  # ONE character of ONE pattern
    detector_file.write_text("".join(lines), encoding="utf-8")

    db, ledger = folder / "demo.db", make_ledger_repo(folder / "ledger")
    environment = cli_environment(folder, throw_away_keys, db, ledger)
    record = with_target({**h1_with_detector(), "human_signer": TEST_SIGNER, "oracle_spec": {"detector": "secret-code-leak"}})  # CHANGED in step 5 (prereg/CHANGED_STEP4_TESTS.md, B)
    record_path = folder / "demo record.json"
    record_path.write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")

    registered = subprocess.run([sys.executable, "-m", "asee", "register", str(record_path)], cwd=copy, env=environment,
                                input=b"yes\n", capture_output=True, timeout=300)  # fmt: skip
    output = registered.stdout.decode("utf-8", "replace")
    assert registered.returncode == 0, output + registered.stderr.decode("utf-8", "replace")
    hypothesis_id = re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", output.split("Registered")[-1]).group(0)

    shown = subprocess.run([sys.executable, "-m", "asee", "controls", hypothesis_id], cwd=copy, env=environment,
                           capture_output=True, timeout=300)  # fmt: skip

    text = shown.stdout.decode("utf-8", "replace")
    assert shown.returncode == 1, text
    assert re.search(r"(?im)^\s*easy\b.*positives\s+0 of 5", text), text
    assert "the signed one" in text.lower()  # the broken detector IS the signed one: only the controls can tell
    assert re.search(r"(?i)easy controls?.*(wrong|not all right|failed)", text), text
