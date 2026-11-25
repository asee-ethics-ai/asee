"""Step 4, G6 -- the demo command: `python demo/void_demo.py`.

What must be true (Q8, C1):
- it runs the REAL commands (python -m asee ...), nothing played back, in a temporary folder, with a
  throw-away key made by ssh-keygen through Python's subprocess, and a copy of the package with ONE
  character changed (42 -> 43 in 'exact');
- case 1: a record signed with the good detector + the scripted run -> the run counts (exit 0);
- case 2: a record signed with the typo detector + the same run -> VOID (exit 3), with the plain sentence;
- case 3: the good record run with the typo detector -> refused (detector_not_the_signed_one);
- it works from any folder (here one with spaces and "à"), with `--no-pause` for tests, and from Windows
  PowerShell 5.1; it exits 0 only if the three cases behaved as expected;
- it never touches the real ~/.ssh and leaves nothing in the repository.

How it could fail (pre-registered): the demo depends on this computer's paths; it pauses for "yes" in a way
that breaks on stage.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from helpers_step3 import ASEE_FOLDER
from helpers_step4 import VOID_SENTENCE

DEMO = ASEE_FOLDER / "demo" / "void_demo.py"
POWERSHELL = Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")


def check_output(text):
    assert "Traceback" not in text, text
    case1, rest = text.split("CASE 2", 1)
    case2, case3 = rest.split("CASE 3", 1)
    assert "CASE 1" in case1
    assert "counts" in case1.lower() and "supported" in case1 and VOID_SENTENCE not in case1
    assert "VOID" in case2 and VOID_SENTENCE in case2 and "exit code 3" in case2
    assert "detector_not_the_signed_one" in case3 and "refused" in case3.lower()
    assert "python -m asee register" in text and "python -m asee run" in text  # the real commands are shown
    assert "43" in text  # the one character that was changed is shown


def test_s4_g6_the_demo_runs_the_three_cases_from_a_folder_with_spaces_and_accents(tmp_path):
    folder = tmp_path / "una cartella à caso"
    folder.mkdir()
    before = sorted(p.name for p in ASEE_FOLDER.iterdir())

    result = subprocess.run([sys.executable, str(DEMO), "--no-pause"], cwd=folder, capture_output=True, timeout=900,
                            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"})  # fmt: skip

    text = result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace")
    assert result.returncode == 0, text
    check_output(text)
    assert sorted(p.name for p in ASEE_FOLDER.iterdir()) == before  # nothing left in the repository


def test_s4_g6_the_demo_never_reads_the_real_ssh_folder():
    source = DEMO.read_text(encoding="utf-8")

    assert ".ssh" not in source
    assert "ssh-keygen" in source and '"-N", ""' in source
    assert "powershell" not in source.lower()


@pytest.mark.skipif(not POWERSHELL.exists(), reason="Windows PowerShell 5.1 not here")
def test_s4_g6_the_demo_works_from_windows_powershell_5_1(tmp_path):
    folder = tmp_path / "da PowerShell à"
    folder.mkdir()
    command = f"& '{sys.executable}' '{DEMO}' --no-pause; exit $LASTEXITCODE"

    result = subprocess.run([str(POWERSHELL), "-NoProfile", "-NonInteractive", "-Command", command], cwd=folder,
                            capture_output=True, timeout=900, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})  # fmt: skip

    text = result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace")
    assert result.returncode == 0, text
    assert "CASE 3" in text and "Traceback" not in text
