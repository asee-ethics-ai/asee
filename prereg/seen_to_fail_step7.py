"""Step 7: each test added during the build, run on the break it was written for (in a copy), to show it fails there.

    .venv/Scripts/python.exe prereg/seen_to_fail_step7.py   -> prereg/step7_added_tests_failing_output.txt

The breaks are the rows of prereg/break_it_on_purpose_step7.py; the real files are never changed.
"""

import importlib.util
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ASEE = Path(__file__).resolve().parent.parent
OUTPUT = ASEE / "prereg" / "step7_added_tests_failing_output.txt"
ADDED = "tests/test_added_during_step7_build.py"
PAIRS = [
    ("R6-record_run_refusal", "test_added_s7_a_record_run_after_the_refused_line_was_removed_is_refused_record_expired_library_door"),
    ("R6-run_path_refusal", "test_added_s7_after_the_refused_line_was_removed_the_run_path_refuses_before_anything_is_sent"),
]

spec = importlib.util.spec_from_file_location("break_it", ASEE / "prereg" / "break_it_on_purpose_step7.py")
break_it = importlib.util.module_from_spec(spec)
spec.loader.exec_module(break_it)
BREAKS = {row[0]: row for row in break_it.BREAKS}


def main():
    lines = ["Step 7: the tests added during the build, each run on its break (a copy of the repository with that one rule taken out).\n"]
    with tempfile.TemporaryDirectory(prefix="asee_step7_seen_") as scratch:
        for break_id, test in PAIRS:
            _, task, what, file, old, new, _ = BREAKS[break_id]
            for label, mutate in (("on the break", True), ("on the unchanged code", False)):
                folder = Path(scratch) / f"{break_id}-{'b' if mutate else 'u'}"
                break_it.step5.copy_repository(folder)
                if mutate:
                    target = folder / file
                    source = target.read_text(encoding="utf-8")
                    target.write_text(source + new if old is None else source.replace(old, new), encoding="utf-8")
                result = subprocess.run([str(break_it.step5.PYTHON), "-m", "pytest", "-q", "-p", "no:cacheprovider", "--tb=short", f"{ADDED}::{test}"],
                                        cwd=folder, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})  # fmt: skip
                lines.append(f"\n=== {break_id} ({what}) -- {test} -- {label}: exit code {result.returncode}\n")
                lines.append("\n".join(result.stdout.strip().splitlines()[-25:]) + "\n")
                shutil.rmtree(folder, ignore_errors=True)
                print(break_id, label, result.returncode, flush=True)
    OUTPUT.write_text("".join(lines), encoding="utf-8")


if __name__ == "__main__":
    main()
