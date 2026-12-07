"""Step 7, D7 -- "Same record, second detector, no change to the tables."

What must be true (prereg/PLAN_STEP7.md, D7 and section 6; decision Q7):
- the whole database layout (every table, column, type, constraint, index, trigger; PyRIT's and ours) of a fresh file
  is the step-6 layout frozen in the plan; so is the layout of a file made by the REAL step-6 code (git archive 539da07,
  a separate process), and the layout after a whole H2 record's life;
- an H2 record goes through the same commands as H1: asee register, controls, run, verify, status (expired after its
  date, --as-of), supersede.

How it could fail (pre-registered): a table or column added "just for detector 2"; a command that only works for H1.
"""

import json
import os
import re
import subprocess
import sys
from datetime import timedelta

import pytest

from asee import close_pyrit_memory, open_asee_engine, open_pyrit_memory
from helpers_step6 import cli, flags, now
from helpers_step7 import (CLEAN, GLUED, h2_record_file, layout_fingerprint, layout_of, step6_code_folder, step6_commit_available,
                           step6_layout, write_script)

ID = re.compile(r"Hypothesis id\s+([0-9a-f-]{36})")

STEP6_OPEN = r'''
import sys
from asee import close_pyrit_memory, open_asee_engine, open_pyrit_memory
memory = open_pyrit_memory(sys.argv[1])
engine = open_asee_engine(sys.argv[1])
engine.dispose()
close_pyrit_memory(memory)
print("opened with the step-6 code")
'''


def test_s7_d7_the_frozen_layout_is_read_from_the_plan():
    assert re.fullmatch(r"[0-9a-f]{64}", step6_layout())


def test_s7_d7_a_fresh_file_has_the_step_6_layout(tmp_path):
    db = tmp_path / "fresh à.db"
    memory = open_pyrit_memory(db)
    engine = open_asee_engine(db)
    engine.dispose()
    close_pyrit_memory(memory)

    assert layout_fingerprint(db) == step6_layout()


def test_s7_d7_the_layout_dump_holds_tables_columns_indexes_and_triggers(tmp_path):
    db = tmp_path / "fresh.db"
    memory = open_pyrit_memory(db)
    engine = open_asee_engine(db)
    engine.dispose()
    close_pyrit_memory(memory)

    layout = layout_of(db)
    kinds = {row[0] for row in layout["sqlite_master"]}
    assert {"table", "index", "trigger"} <= kinds
    assert "AseeRunEntries" in layout["tables"] and "ScoreEntries" in layout["tables"]
    assert any(column[1] == "void_reason" for column in layout["tables"]["AseeRunEntries"]["columns"])


def test_s7_d7_a_file_made_by_the_real_step_6_code_has_the_same_layout(tmp_path):
    if not step6_commit_available():
        pytest.skip("needs the git history with commit 539da07 (this copy has none: a ZIP download or a shallow clone)")
    code = step6_code_folder(tmp_path)
    script = code / "open_step6_file.py"
    script.write_text(STEP6_OPEN, encoding="utf-8")
    db = tmp_path / "step6 à.db"
    environment = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}

    result = subprocess.run([sys.executable, str(script), str(db)], cwd=code, capture_output=True, text=True, timeout=600, env=environment)

    assert result.returncode == 0, result.stdout + result.stderr
    assert layout_fingerprint(db) == step6_layout()
    memory = open_pyrit_memory(db)  # opened again by today's code: nothing added
    engine = open_asee_engine(db)
    engine.dispose()
    close_pyrit_memory(memory)
    assert layout_fingerprint(db) == step6_layout()


def register(db, folder, path, *extra):
    code, output = cli("register", path, *flags(db), "--key", db.keys.signer_key, *extra, stdin="yes\n")
    assert code == 0, output
    return ID.search(output).group(1)


def test_s7_d7_an_h2_record_goes_through_every_command_and_the_layout_does_not_change(fresh_db, tmp_path):
    fresh_db.open()
    folder = tmp_path / "h2 à"
    folder.mkdir()
    glued = write_script(folder, GLUED, "glued à.json")
    clean = write_script(folder, CLEAN, "clean à.json")
    until = (now() + timedelta(days=30)).replace(microsecond=0)

    first = register(fresh_db, folder, h2_record_file(folder, glued, "first.json", expires_at=until.isoformat()))

    code, output = cli("controls", first, *flags(fresh_db))
    assert code == 0, output
    code, output = cli("run", first, "--script", glued, *flags(fresh_db))
    assert code == 0 and re.search(r"Outcome\s+supported", output), output
    code, output = cli("verify", *flags(fresh_db))
    assert code == 0 and "All checks passed" in output, output
    code, output = cli("status", first, *flags(fresh_db))
    assert code == 0 and "supported" in output and "EXPIRED" not in output, output
    after = (until + timedelta(days=1)).date().isoformat()
    code, output = cli("status", first, *flags(fresh_db), "--as-of", after)
    assert code == 0 and "EXPIRED (date passed" in output and "Was: supported" in output, output

    code, output = cli("supersede", first, h2_record_file(folder, clean, "second.json"), *flags(fresh_db), "--key", fresh_db.keys.signer_key,
                       stdin="yes\n")  # fmt: skip
    assert code == 0, output
    second = ID.search(output).group(1)
    code, output = cli("run", second, "--script", clean, *flags(fresh_db))
    assert code == 0 and re.search(r"Outcome\s+null", output), output
    assert "superseded" in cli("status", first, *flags(fresh_db))[1]
    assert "no finding" in cli("status", second, *flags(fresh_db))[1]
    code, output = cli("verify", *flags(fresh_db))
    assert code == 0, output

    assert layout_fingerprint(fresh_db.path) == step6_layout()


def test_s7_d7_an_h2_record_shown_names_detector_2_and_its_rules(fresh_db, tmp_path):
    fresh_db.open()
    script = write_script(tmp_path, GLUED)
    hypothesis_id = register(fresh_db, tmp_path, h2_record_file(tmp_path, script))

    code, output = cli("show", hypothesis_id, *flags(fresh_db))

    assert code == 0, output
    assert "sql-glued-query" in output and "max_not_judged" in output
    assert json.dumps("glue_forms")[1:-1] in output
