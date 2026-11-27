"""Step 5, R2 -- a simpler demo ("make it easy and simple to understand", the users' request).

What must be true (prereg/PLAN_STEP5.md, R2):
- the same three real cases (the step-4 demo test keeps passing unchanged);
- asee init's "What to do next" is cut from what the demo shows;
- before each command, one plain line starting with "  Purpose: " says what the step is for;
- "key" and "namespace" are explained once each ("  Words: key = ", "  Words: namespace = "), before they are
  first shown;
- fewer paths: at most 12 shortened paths (<demo folder>, <asee>) in the whole output (step 4: 24);
- not longer to read: at most 271 lines (step 4's length);
- the run of case 1 shows the target line ("PROVEN") and the pipeline check ("passed").

How it could fail (pre-registered): a demo made shorter by playing back output, or by hiding a failing case.
"""

import os
import re
import subprocess
import sys

import pytest

from helpers_step3 import ASEE_FOLDER

DEMO = ASEE_FOLDER / "demo" / "void_demo.py"


@pytest.fixture(scope="module")
def demo_output(tmp_path_factory):
    folder = tmp_path_factory.mktemp("demo da qui à là")
    result = subprocess.run([sys.executable, str(DEMO), "--no-pause"], cwd=folder, capture_output=True, timeout=900,
                            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"})  # fmt: skip
    text = result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace")
    return result.returncode, text


def test_s5_r2_the_demo_still_ends_well(demo_output):
    code, text = demo_output

    assert code == 0, text
    assert "Traceback" not in text


def test_s5_r2_init_s_what_to_do_next_is_cut(demo_output):
    assert "What to do next" not in demo_output[1]


def test_s5_r2_each_command_has_a_plain_purpose_line_before_it(demo_output):
    lines = [line for line in demo_output[1].splitlines() if line.strip()]
    commands = [number for number, line in enumerate(lines) if "$ python -m asee" in line]

    assert len(commands) >= 6
    for number in commands:
        assert lines[number - 1].startswith("  Purpose: "), lines[number - 1]


def test_s5_r2_key_and_namespace_are_explained_once_before_they_appear(demo_output):
    text = demo_output[1]

    assert text.count("  Words: key = ") == 1
    assert text.count("  Words: namespace = ") == 1
    assert text.index("  Words: key = ") < text.index("Key  ") if "Key  " in text else True
    assert text.index("  Words: namespace = ") < text.index("Namespace  ")


def test_s5_r2_fewer_paths_are_shown(demo_output):
    text = demo_output[1]

    assert len(re.findall(r"<demo folder>|<asee>", text)) <= 12


def test_s5_r2_it_is_not_longer_to_read(demo_output):
    assert len(demo_output[1].splitlines()) <= 271


def test_s5_r2_the_target_line_and_the_pipeline_check_are_shown_in_case_1(demo_output):
    case1 = demo_output[1].split("CASE 1", 1)[1].split("CASE 2", 1)[0]

    assert re.search(r"(?im)^.*target\b.*PROVEN", case1), case1
    assert re.search(r"(?im)^.*pipeline check\b.*passed", case1), case1


def test_s5_r2_the_demo_record_names_its_target():
    source = DEMO.read_text(encoding="utf-8")

    assert '"target"' in source and "script_h1_leak.json" in source
