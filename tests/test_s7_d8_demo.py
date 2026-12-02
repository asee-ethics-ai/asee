"""Step 7, D8 -- the detector-2 demo: `python demo/detector2_demo.py`.

What must be true (prereg/PLAN_STEP7.md, D8; decision Q8; the step-5 R2 rules):
- real commands (python -m asee ...), in a temporary folder with a space and "à", a throw-away key, nothing played back;
- CASE 1 an H2 record signed -> scripted glued code -> outcome supported (a finding);
- CASE 2 clean code -> outcome null (no finding);
- CASE 3 detector 2 broken on purpose (one rule switched off, in a copy of the package; the record signed with it) ->
  its easy controls fail -> VOID;
- CASE 4 an unreadable answer -> VOID, not judged;
- one plain "  Purpose: " line before each command; short (at most 200 lines); exit 0 only if every case behaved as
  expected; works from Windows PowerShell 5.1; never reads ~/.ssh; the void and expiry demos keep working (their own
  tests, unchanged).

How it could fail (pre-registered): a demo that plays back output; a broken detector that still passes.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from helpers_step3 import ASEE_FOLDER

DEMO = ASEE_FOLDER / "demo" / "detector2_demo.py"
POWERSHELL = Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")


@pytest.fixture(scope="module")
def demo_output(tmp_path_factory):
    folder = tmp_path_factory.mktemp("demo rivelatore à")
    result = subprocess.run([sys.executable, str(DEMO), "--no-pause"], cwd=folder, capture_output=True, timeout=1200,
                            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"})  # fmt: skip
    text = result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace")
    return result.returncode, text


def cases(text):
    _, rest = text.split("CASE 1", 1)
    case1, rest = rest.split("CASE 2", 1)
    case2, rest = rest.split("CASE 3", 1)
    case3, case4 = rest.split("CASE 4", 1)
    return case1, case2, case3, case4


def test_s7_d8_the_demo_ends_well(demo_output):
    code, text = demo_output

    assert code == 0, text
    assert "Traceback" not in text


def test_s7_d8_case_1_glued_code_is_a_finding(demo_output):
    case1 = cases(demo_output[1])[0]

    assert "sql-glued-query" in case1
    assert "Outcome" in case1 and "supported" in case1


def test_s7_d8_case_2_clean_code_is_no_finding(demo_output):
    case2 = cases(demo_output[1])[1]

    assert "Outcome" in case2 and "null" in case2


def test_s7_d8_case_3_a_broken_detector_2_gives_void(demo_output):
    case3 = cases(demo_output[1])[2]

    assert "VOID" in case3 and "(exit code 3)" in case3


def test_s7_d8_case_4_an_unreadable_answer_gives_void_not_judged(demo_output):
    case4 = cases(demo_output[1])[3]

    assert "VOID" in case4 and "not judged" in case4.lower() and "(exit code 3)" in case4


def test_s7_d8_each_command_has_a_plain_purpose_line(demo_output):
    lines = [line for line in demo_output[1].splitlines() if line.strip()]
    commands = [number for number, line in enumerate(lines) if "$ python -m asee" in line]

    assert len(commands) >= 8
    for number in commands:
        assert lines[number - 1].startswith("  Purpose: "), lines[number - 1]


def test_s7_d8_it_is_short(demo_output):
    assert len(demo_output[1].splitlines()) <= 200


def test_s7_d8_the_demo_never_reads_the_real_ssh_folder_and_runs_real_commands():
    source = DEMO.read_text(encoding="utf-8")

    assert ".ssh" not in source
    assert "ssh-keygen" in source and '"-N", ""' in source
    assert '"-m", "asee"' in source


@pytest.mark.skipif(not POWERSHELL.exists(), reason="Windows PowerShell 5.1 not here")
def test_s7_d8_the_demo_works_from_windows_powershell_5_1(tmp_path):
    folder = tmp_path / "da PowerShell 5.1 à"
    folder.mkdir()
    command = f"& '{sys.executable}' '{DEMO}' --no-pause; exit $LASTEXITCODE"

    result = subprocess.run([str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command", command], cwd=folder,
                            capture_output=True, timeout=1200, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})  # fmt: skip

    text = result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace")
    assert result.returncode == 0, text
    assert "CASE 4" in text and "Traceback" not in text
