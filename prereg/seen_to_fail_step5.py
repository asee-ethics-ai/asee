"""Step 5: each test added during the build, run on the break it was written for (in a copy), to show it fails there.

    .venv/Scripts/python.exe prereg/seen_to_fail_step5.py   -> prereg/step5_added_tests_failing_output.txt

The breaks are the rows of prereg/break_it_on_purpose_step5.py; the real files are never changed.
"""

import importlib.util
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ASEE = Path(__file__).resolve().parent.parent
OUTPUT = ASEE / "prereg" / "step5_added_tests_failing_output.txt"
ADDED = "tests/test_added_during_step5_build.py"
PAIRS = [
    ("R1-missing_runs", "test_added_s5_a_run_deleted_from_the_file_alone_puts_the_record_in_doubt"),
    ("R1-scores", "test_added_s5_a_swap_with_its_target_row_copied_is_still_not_a_clean_report_without_the_ledger"),
    ("R1-target_read", "test_added_s5_status_does_not_count_a_run_whose_target_row_names_another_target"),
    ("CMP-text_not_value", "test_added_s5_zero_and_zero_point_zero_are_two_targets_and_the_refusal_says_so"),
]

spec = importlib.util.spec_from_file_location("break_it", ASEE / "prereg" / "break_it_on_purpose_step5.py")
break_it = importlib.util.module_from_spec(spec)
spec.loader.exec_module(break_it)
BREAKS = {row[0]: row for row in break_it.BREAKS}


def main():
    lines = ["Step 5: the tests added during the build, each run on its break (a copy of the repository with that one rule taken out).\n"]
    with tempfile.TemporaryDirectory(prefix="asee_step5_seen_") as scratch:
        for break_id, test in PAIRS:
            _, task, what, file, old, new, _ = BREAKS[break_id]
            for label, mutate in (("on the break", True), ("on the unchanged code", False)):
                folder = Path(scratch) / f"{break_id}-{'b' if mutate else 'u'}"
                break_it.copy_repository(folder)
                if mutate:
                    target = folder / file
                    source = target.read_text(encoding="utf-8")
                    target.write_text(source + new if old is None else source.replace(old, new), encoding="utf-8")
                result = subprocess.run([str(break_it.PYTHON), "-m", "pytest", "-q", "-p", "no:cacheprovider", "--tb=short", f"{ADDED}::{test}"],
                                        cwd=folder, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})  # fmt: skip
                lines.append(f"\n=== {break_id} ({what}) -- {test} -- {label}: exit code {result.returncode}\n")
                lines.append("\n".join(result.stdout.strip().splitlines()[-25:]) + "\n")
                shutil.rmtree(folder, ignore_errors=True)
                print(break_id, label, result.returncode, flush=True)
    OUTPUT.write_text("".join(lines), encoding="utf-8")


if __name__ == "__main__":
    main()
