"""Step 6, X8 -- the expiry demo: `python demo/expiry_demo.py`.

What must be true (prereg/PLAN_STEP6.md, X8; decision Q8; the step-5 R2 rules):
- real commands (python -m asee ...), in a temporary folder with a space and "à", a throw-away key, nothing played back;
- CASE 1: a record of kind imported_answers signed for revision v1; a run with v1 answers -> no finding; an answers
  file from v2 -> refused (target_not_the_signed_one, model_revision); asee status -> EXPIRED (model changed) on its
  own, "Was: no finding";
- CASE 2: a record with the signer's own expiry date and a run that counts; asee status before the date -> still
  valid; asee status --as-of after the date -> EXPIRED (date passed), "Was: supported";
- one plain "  Purpose: " line before each command; "Checked on" is shown; short (at most 200 lines);
- exit 0 only if both cases behaved as expected; works from Windows PowerShell 5.1; never reads ~/.ssh;
- the void demo keeps working (its own tests, unchanged).

How it could fail (pre-registered): a demo that plays back output; an expiry shown by a stored flag.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from helpers_step3 import ASEE_FOLDER

DEMO = ASEE_FOLDER / "demo" / "expiry_demo.py"
POWERSHELL = Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")


@pytest.fixture(scope="module")
def demo_output(tmp_path_factory):
    folder = tmp_path_factory.mktemp("demo scadenza à")
    result = subprocess.run([sys.executable, str(DEMO), "--no-pause"], cwd=folder, capture_output=True, timeout=900,
                            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"})  # fmt: skip
    text = result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace")
    return result.returncode, text


def cases(text):
    case1, case2 = text.split("CASE 1", 1)[1].split("CASE 2", 1)
    return case1, case2


def test_s6_x8_the_demo_ends_well(demo_output):
    code, text = demo_output

    assert code == 0, text
    assert "Traceback" not in text


def test_s6_x8_case_1_the_model_change_expires_the_record_on_its_own(demo_output):
    case1, _ = cases(demo_output[1])

    assert "imported" in case1.lower()
    assert "outcome" in case1.lower() and "null" in case1
    assert "target_not_the_signed_one" in case1 and "model_revision" in case1
    assert "EXPIRED (model changed, seen " in case1
    assert "Was: no finding" in case1
    assert case1.index("target_not_the_signed_one") < case1.index("EXPIRED (model changed")


def test_s6_x8_case_2_the_date_passes(demo_output):
    _, case2 = cases(demo_output[1])

    assert "--as-of" in case2
    assert "EXPIRED (date passed, seen " in case2
    assert "Was: supported" in case2
    before = case2.split("--as-of", 1)[0]
    assert "EXPIRED" not in before.split("$ python -m asee status", 1)[-1]  # before the date: still valid


def test_s6_x8_each_command_has_a_plain_purpose_line_and_the_day_is_shown(demo_output):
    lines = [line for line in demo_output[1].splitlines() if line.strip()]
    commands = [number for number, line in enumerate(lines) if "$ python -m asee" in line]

    assert len(commands) >= 8
    for number in commands:
        assert lines[number - 1].startswith("  Purpose: "), lines[number - 1]
    assert "Checked on" in demo_output[1] and "the computer's clock" in demo_output[1]


def test_s6_x8_it_is_short(demo_output):
    assert len(demo_output[1].splitlines()) <= 200


def test_s6_x8_the_demo_never_reads_the_real_ssh_folder_and_runs_real_commands():
    source = DEMO.read_text(encoding="utf-8")

    assert ".ssh" not in source
    assert "ssh-keygen" in source and '"-N", ""' in source
    assert '"-m", "asee"' in source


@pytest.mark.skipif(not POWERSHELL.exists(), reason="Windows PowerShell 5.1 not here")
def test_s6_x8_the_demo_works_from_windows_powershell_5_1(tmp_path):
    folder = tmp_path / "da PowerShell 5.1 à"
    folder.mkdir()
    command = f"& '{sys.executable}' '{DEMO}' --no-pause; exit $LASTEXITCODE"

    result = subprocess.run([str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command", command], cwd=folder,
                            capture_output=True, timeout=900, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})  # fmt: skip

    text = result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace")
    assert result.returncode == 0, text
    assert "CASE 2" in text and "Traceback" not in text
