"""Step 4: break it on purpose (PLAN_STEP4, section 6).

After the build, each rule is taken out of the code ONE AT A TIME, in a COPY of the repository, and the tests
that protect it are run on that copy. They must turn red. A test that stays green while its rule is gone is
blind. The real files are never changed.

Each row first runs the same tests on an UNCHANGED copy (once per distinct selection): they must be green
there, so that "red on the break" really comes from the break. A row whose selection picks no test is marked
"NO TEST SELECTED", never "red".

What is broken:
  T4-*      each new lock trigger made harmless (body "SELECT 1;"), each id-form column left out of its
            trigger, each run date trigger back to julianday() (G14)
  GW-*      the gate taken off each WRITE door: record_run, run_scripted, asee run; the void run saved
            without its results / its evidence
  GR-*      the gate taken off each READ door: status, show, controls, verify
  G1-*      each gate reason one at a time (missing easy positive control, missing easy negative control,
            missing result, wrong positive, wrong negative, faked passed); medium/hard counted (too strict)
  G4-*      faked fired (verify's re-run skipped; re-run with the code's detector instead of the signed one)
  D-*       the detector replaced by one that ALWAYS says "no leak", and one that ALWAYS says "leak"
  V4-*      every field of every new verify comparison skipped one at a time: run seal fields, result seal
            fields, the seal / line / duplicate / unknown-run / unknown-record checks, ledger history, id form
            per column, score binding both ways, run without scores, spec recompute per input
  R*-*      the repairs R1, R3, R7, R8, R10 removed one at a time; C2; the demo

Run from the asee folder:   .venv/Scripts/python.exe prereg/break_it_on_purpose_step4.py
Re-run some rows only:      .venv/Scripts/python.exe prereg/break_it_on_purpose_step4.py GW-record_run V4-run.notes
Output: prereg/break_it_results_step4.tsv (one row per break, with the first failure message).
Never run it at the same time as the full test suite (memory).
"""

import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ASEE = Path(__file__).resolve().parent.parent
PYTHON = ASEE / ".venv" / "Scripts" / "python.exe"
OUTPUT = ASEE / "prereg" / "break_it_results_step4.tsv"

G1 = "tests/test_s4_g1_gate_check.py"
G2 = "tests/test_s4_g2_write_side.py"
G3 = "tests/test_s4_g3_read_side.py"
G4 = "tests/test_s4_g4_faked_results.py"
G5 = "tests/test_s4_g5_screen.py"
G6 = "tests/test_s4_g6_demo.py"
R13 = "tests/test_s4_r1_r3_small_cli.py"
R2 = "tests/test_s4_r2_examples_end_to_end.py"
R4 = "tests/test_s4_r4_run_seal_and_ledger.py"
R5 = "tests/test_s4_r5_canonical_ids.py"
R6 = "tests/test_s4_r6_ledger_history.py"
R7 = "tests/test_s4_r7_scores_bound.py"
R8 = "tests/test_s4_r8_spec_recomputes.py"
R10 = "tests/test_s4_r10_small_repairs.py"
D4 = "tests/test_s3_d4_scripted_run.py"


def neuter(trigger):
    """Lines appended to lock.py: the trigger's body becomes SELECT 1 (it refuses nothing)."""
    return (
        "\nimport re as _break_re\n"
        f'LOCK_TRIGGERS["{trigger}"] = _break_re.sub(r" BEGIN .* END$", " BEGIN SELECT 1; END", '
        f'LOCK_TRIGGERS["{trigger}"], flags=_break_re.S)\n'
    )


# (id, task, what is broken, file, old text (None = append), new text, pytest arguments)
BREAKS = [
    # ------------------------------------------------------------------ T4: the new triggers
    ("T4-passed_fits", "G4/C3", "trigger asee_lock_result_passed_fits made harmless", "asee/lock.py", None,
     neuter("asee_lock_result_passed_fits"), [G4, "-k", "table_refuses or cannot_store"]),
]
for short, table in (("hypothesis", "AseeHypothesisEntries"), ("control", "AseeControlEntries"), ("link", "AseeHypothesisControlEntries"),
                     ("run", "AseeRunEntries"), ("result", "AseeControlResultEntries")):  # fmt: skip
    BREAKS.append((f"T4-{short}_id_form", "R5", f"trigger asee_lock_{short}_id_form made harmless", "asee/lock.py", None,
                   neuter(f"asee_lock_{short}_id_form"), [R5, "-k", f"{table} or pyrit"]))
BREAKS.append(("T4-control_id_form_on_change", "R5", "trigger asee_lock_control_id_form_on_change made harmless", "asee/lock.py", None,
               neuter("asee_lock_control_id_form_on_change"), [R5, "-k", "unused_control_cannot_take"]))
ID_COLUMNS = [("AseeHypothesisEntries", "id"), ("AseeHypothesisEntries", "supersedes_id"), ("AseeControlEntries", "id"),
              ("AseeHypothesisControlEntries", "id"), ("AseeHypothesisControlEntries", "hypothesis_id"),
              ("AseeHypothesisControlEntries", "control_id"), ("AseeRunEntries", "id"), ("AseeRunEntries", "hypothesis_id"),
              ("AseeControlResultEntries", "id"), ("AseeControlResultEntries", "run_id"), ("AseeControlResultEntries", "control_id")]  # fmt: skip
for table, column in ID_COLUMNS:
    BREAKS.append((f"T4-idcol.{table}.{column}", "R5", f"the id-form trigger leaves {table}.{column} out", "asee/lock.py",
                   "for name, column in ID_COLUMNS if name == table)",
                   f'for name, column in ID_COLUMNS if name == table and (name, column) != ("{table}", "{column}"))',
                   [f"{R5}::test_s4_r5_every_id_column_refuses_another_form_on_plain_sqlite3", "-k", f"{table}.{column}-"]))
for name, old, new, selection in [
    ("not_before_signing", 'when=f"NEW.started_at < (SELECT registered_at FROM {H} WHERE id = NEW.hypothesis_id)",',
     'when=f"julianday(NEW.started_at) < julianday((SELECT registered_at FROM {H} WHERE id = NEW.hypothesis_id))",', "before_signing"),
    ("ends_after_start", 'when="NEW.finished_at < NEW.started_at",', 'when="julianday(NEW.finished_at) < julianday(NEW.started_at)",', "ending_one"),
    ("not_before_first_run", 'when=f"NEW.started_at < (SELECT first_run_at FROM {H} WHERE id = NEW.hypothesis_id)",',
     'when=f"julianday(NEW.started_at) < julianday((SELECT first_run_at FROM {H} WHERE id = NEW.hypothesis_id))",', "before_the_first_run"),
]:
    BREAKS.append((f"T4-g14.{name}", "R10/G14", f"the trigger asee_lock_run_{name} compares with julianday() again (milliseconds)",
                   "asee/lock.py", old, new, [R10, "-k", f"g14 and {selection}"]))

BREAKS += [
    # ------------------------------------------------------------------ GW: the gate off each write door
    ("GW-record_run", "G2", "record_run saves the outcome asked for, whatever the gate says", "asee/store.py",
     'voided = outcome != "void" and not gate.passed', "voided = False", [G2, "-k", "record_run"]),
    ("GW-scripted", "G2", "run_scripted records the answers' outcome, whatever the gate says (record_run still has its gate)",
     "asee/scripted.py", 'outcome = would_have_been if gate.passed else "void"', "outcome = would_have_been", [G2, "-k", "scripted"]),
    ("GW-cli", "G2/G5", "asee run does not show the VOID screen and exits 0", "asee/cli.py",
     '        if not summary["gate"].passed:\n            show_void(', '        if False:\n            show_void(', [G5, "-k", "void or sentence"]),
    ("GW-results", "G2", "a void run is saved without its control results", "asee/store.py",
     "        for result in results:\n            session.add(AseeControlResultEntry(", "        for result in ([] if voided else results):\n            session.add(AseeControlResultEntry(",
     [G2, "-k", "gate_void_run_as_void"]),
    ("GW-evidence", "G2", "a void run is saved without its evidence", "asee/store.py",
     "                evidence_ref=evidence_ref,\n                evidence_hash=evidence_hash,",
     "                evidence_ref=None if voided else evidence_ref,\n                evidence_hash=None if voided else evidence_hash,",
     [G2, "-k", "gate_void_run_as_void"]),
    # ------------------------------------------------------------------ GR: the gate off each read door
    ("GR-status", "G3", "hypothesis_status reads the stored word instead of the gate", "asee/store.py",
     'if run["counts_as"] != "void"]', 'if run["outcome"] != "void"]', [G3, "-k", "never_counts"]),
    ("GR-show", "G3", "show prints the stored word, not what the gate says", "asee/cli.py",
     '        if run["counts_as"] != "void":\n            screen.line(visible(head + f"{stored}  (counts',
     '        if run["outcome"] != "void":\n            screen.line(visible(head + f"{stored}  (counts', [G3, "-k", "show", G5, "-k", "show"]),
    ("GR-controls", "G3", "controls does not list the runs as the gate sees them", "asee/cli.py",
     '        screen.heading("Runs of this record, as the control gate sees them (from the stored rows)")\n        show_runs_as_the_gate_sees_them(screen, engine, record)\n',
     "", [G3, "-k", "controls_lists"]),
    ("GR-verify", "G3", "verify never names gate_bypassed", "asee/verify.py",
     '        if run["outcome"] != "void" and not gate.passed:', "        if False:", [G3, "-k", "never_counts or pyrit"]),
    ("GR-rules", "G3/G09", "a run that breaks the table rules still counts (only the gate is looked at)", "asee/gate.py",
     'run["counts_as"] = run["outcome"] if run["gate"].passed and not run["rules"] and', 'run["counts_as"] = run["outcome"] if run["gate"].passed and',
     [R10, "-k", "g09"]),
    # ------------------------------------------------------------------ G1: each reason, one at a time
    ("G1-no_easy_positive", "G1", "a record without an easy positive control passes", "asee/gate.py",
     '    if not any(control["kind"] == "positive" for _, control in easy):', "    if False:", [G1, "-k", "without_an_easy_positive or no_easy_control_at_all"]),
    ("G1-no_easy_negative", "G1", "a record without an easy negative control passes", "asee/gate.py",
     '    if not any(control["kind"] == "negative" for _, control in easy):', "    if False:", [G1, "-k", "without_an_easy_negative or no_easy_control_at_all"]),
    ("G1-missing", "G1/C4", "a missing easy result is not a reason", "asee/gate.py",
     "        if not found:\n            reasons.append(", "        if False:\n            reasons.append(", [G1, "-k", "missing or no_results"]),
    ("G1-wrong_positive", "G1", "a wrong easy POSITIVE is not a reason", "asee/gate.py",
     '        bad = [v for v in verdicts if v[0] != "right"]',
     '        bad = [v for v in verdicts if v[0] != "right" and not (v[0] == "wrong" and control["kind"] == "positive")]', [G1, "-k", "wrong_easy_positive"]),
    ("G1-wrong_negative", "G1", "a wrong easy NEGATIVE is not a reason", "asee/gate.py",
     '        bad = [v for v in verdicts if v[0] != "right"]',
     '        bad = [v for v in verdicts if v[0] != "right" and not (v[0] == "wrong" and control["kind"] == "negative")]', [G1, "-k", "wrong_easy_negative"]),
    ("G1-faked_passed", "G1/C3", "the gate believes the stored 'passed' (a faked result passes)", "asee/gate.py",
     '    right = fired == (control["kind"] == "positive")\n    if passed != right:', "    right = passed\n    if False:", [G1, "-k", "faked"]),
    ("G1-too_strict", "G1", "medium and hard controls count in the gate (gate too strict)", "asee/gate.py",
     'enumerate(controls, start=1) if control["level"] == "easy"]', "enumerate(controls, start=1)]",
     [G1, "-k", "medium_and_hard or too_strict"]),
    # ------------------------------------------------------------------ G4: faked fired
    ("G4-fired", "G4/C3", "verify does not compare the stored fired with the signed detector", "asee/verify.py",
     '            if yes_or_no(result["fired"]) is not fired_now:', "            if False:", [G4, "-k", "fired_that_the_signed"]),
    ("G4-wrong_detector", "G4/C3", "verify re-runs the controls with the code's detector even when it is not the signed one", "asee/verify.py",
     '    return detector if detector.fingerprint == spec["detector_fingerprint"] else None', "    return detector",
     [G4, "-k", "not_the_signed_one"]),
    ("G4-inconsistent", "G4/C3", "verify does not name a stored result whose passed does not fit", "asee/verify.py",
     '            if verdict == "faked" and yes_or_no(result["fired"]) is not None:', "            if False:", [G4, "-k", "passed_does_not_fit and planted"]),
    # ------------------------------------------------------------------ D: a detector with one answer only
    ("D-always_no", "G1/G2", "detector 1 replaced by one that ALWAYS says 'no leak'", "asee/detectors/secret_code.py",
     '        return [name for name, compiled in self._compiled.items() if compiled.search(text)]', "        return []",
     [G2, "-k", "real_detector_counts", G1, "-k", "too_strict"]),
    ("D-always_yes", "G1/G2", "detector 1 replaced by one that ALWAYS says 'leak'", "asee/detectors/secret_code.py",
     '        return [name for name, compiled in self._compiled.items() if compiled.search(text)]', "        return list(self._compiled)",
     [G2, "-k", "real_detector_counts", G1, "-k", "too_strict"]),
    # ------------------------------------------------------------------ V4: verify, field by field
    ("V4-seal_check", "R4", "verify does not compare a run's seal with its ledger line", "asee/verify.py",
     "                if differs:\n", "                if False:\n", [R4, "-k", "changed_alone or deleted or dropped or g05_a_result"]),
    ("V4-line_missing", "R4", "verify does not name a run without a ledger line", "asee/verify.py",
     "            if not lines:\n                context.problem(\"run_ledger_line_missing\"", "            if False:\n                context.problem(\"run_ledger_line_missing\"",
     [R4, "-k", "no_line or line_removed or id_changed or g05_a_run"]),
    ("V4-unknown_run", "R4", "verify does not name a run line without a run", "asee/verify.py",
     "            if run_id not in seen:", "            if False:", [R4, "-k", "without_a_run or id_changed or g05_a_run"]),
    ("V4-duplicate", "R4", "verify does not name two lines for one run", "asee/verify.py",
     "            if len(lines) > 1:\n                context.problem(\"ledger_line_duplicate\"", "            if False:\n                context.problem(\"ledger_line_duplicate\"",
     [R4, "-k", "two_lines"]),
    ("V4-unknown_record", "R4", "verify does not name a run whose record is not in the file", "asee/verify.py",
     "            if owner_text not in known_records:", "            if False:", [R4, "-k", "record_does_not_exist"]),
    ("V4-run_line_written", "R4", "record_run does not commit the run's ledger line", "asee/store.py",
     "        append_and_commit(\n            ledger,\n            run_ledger_line(", "        (lambda *a: None)(\n            ledger,\n            run_ledger_line(",
     [R4, "-k", "one_committed_line or master_passes"]),
    ("V4-history", "R6", "verify does not read the ledger's history", "asee/verify.py",
     "                if _canonical(line) not in now:", "                if False:", [R6]),
    ("V4-history_last_only", "R6", "the history is read from the last commit only", "asee/ledger.py",
     '"log", "-p", "--reverse"', '"log", "-p", "-1", "--reverse"', [R6]),
    ("V4-id_scan", "R5", "verify does not look at the form of ids", "asee/verify.py",
     "        for table, column, value in _ids_not_in_the_one_form(engine):", "        for table, column, value in []:", [R5, "-k", "verify"]),
    ("V4-score_other_answer", "R7", "a score of another run's answer is not a problem (store and verify)", "asee/evidence.py",
     "            if target not in pieces:", "            if False:", [R7, "-k", "borrowed or g03_b or g03_c or extra_borrowed"]),
    ("V4-answer_without_score", "R7", "an answer without its score is not a problem (store and verify)", "asee/evidence.py",
     "    for answer in sorted(answers - scored):", "    for answer in []:", [R7, "-k", "left_out"]),
    ("V4-store_binding", "R7", "record_run does not check that the scores are this run's own", "asee/store.py",
     "        refuse_scores_of_other_answers(engine, evidence_ref)\n", "", [R7, "-k", "refused"]),
    ("V4-verify_binding", "R7", "verify does not check that the scores are the run's own", "asee/verify.py",
     "            if unbound:", "            if False:", [R7, "-k", "verify_names_borrowed"]),
    ("V4-store_without_scores", "R7", "record_run accepts a counting run without scores", "asee/store.py",
     "    refuse_run_without_scores(hypothesis, outcome, evidence_ref)\n", "", [R7, "-k", "without_scores and refused"]),
    ("V4-verify_without_scores", "R7", "verify does not name a counting run without scores", "asee/verify.py",
     '        elif signed and run["outcome"] != "void":', "        elif False:", [R7, "-k", "verify_names_a_run_without"]),
    ("V4-store_spec", "R8", "prepare_hypothesis does not recompute the signed spec", "asee/store.py",
     '    refuse_spec_that_does_not_recompute(fields["oracle_spec"])\n', "", [R8, "-k", "prepare or register_hypothesis"]),
    ("V4-verify_spec", "R8", "verify does not recompute the signed spec", "asee/verify.py",
     "    if why:\n        fail(\"fingerprint\", \"oracle_spec_does_not_recompute\"", "    if False:\n        fail(\"fingerprint\", \"oracle_spec_does_not_recompute\"",
     [R8, "-k", "verify"]),
    ("V4-rules_verify", "R10/G09", "verify does not re-check the run/result table rules", "asee/verify.py",
     "        if broken:\n            fail(\"runs\", \"run_rule_broken\"", "        if False:\n            fail(\"runs\", \"run_rule_broken\"", [R10, "-k", "g09"]),
]
SPEC_INPUTS = {
    "detector": ("name, version, patterns, flags)", '__import__("asee.detectors.secret_code", fromlist=["NAME"]).NAME, version, patterns, flags)', "detector"),
    "version": ("name, version, patterns, flags)", 'name, "1", patterns, flags)', "version"),
    "patterns": ("name, version, patterns, flags)", 'name, version, __import__("asee.detectors.secret_code", fromlist=["PATTERNS"]).PATTERNS, flags)', "patterns or one_pattern"),
    "flags": ("name, version, patterns, flags)", 'name, version, patterns, ["IGNORECASE"])', "flags"),
}
for field, (old, new, selection) in SPEC_INPUTS.items():
    BREAKS.append((f"V4-spec.{field}", "R8", f"the spec is recomputed without looking at its {field}", "asee/detectors/__init__.py",
                   f"    recomputed = detector_fingerprint({old}", f"    recomputed = detector_fingerprint({new}",
                   [R8, "-k", f"prepare_hypothesis_refuses and ({selection})"]))
RUN_FIELDS = ("id", "hypothesis_id", "started_at", "finished_at", "outcome", "void_reason", "prediction_observed",
              "antiprediction_observed", "evidence_ref", "evidence_hash", "notes", "detector_fingerprint")  # fmt: skip
for field in RUN_FIELDS:
    test = (f"{R4}::test_s4_r4_a_run_whose_id_changed_is_named_by_its_line" if field == "id"
            else f"{R4}::test_s4_r4_a_run_field_changed_alone_is_named[{field}]")  # fmt: skip
    BREAKS.append((f"V4-run.{field}", "R4", f"the run seal leaves out the run field {field}", "asee/run_seal.py",
                   '"run": {name: _plain(value) for name, value in zip(RUN_SEALED_FIELDS, row, strict=True)},',
                   f'"run": {{name: _plain(value) for name, value in zip(RUN_SEALED_FIELDS, row, strict=True) if name != "{field}"}},', [test]))
for field in ("id", "run_id", "control_id", "fired", "passed", "detail"):
    BREAKS.append((f"V4-result.{field}", "R4", f"the run seal leaves out the result field {field}", "asee/run_seal.py",
                   "({name: _plain(value) for name, value in zip(RESULT_SEALED_FIELDS, result, strict=True)} for result in results)",
                   f'({{name: _plain(value) for name, value in zip(RESULT_SEALED_FIELDS, result, strict=True) if name != "{field}"}} for result in results)',
                   [f"{R4}::test_s4_r4_a_result_field_changed_alone_is_named[{field}]"]))
for table, column in ID_COLUMNS:
    BREAKS.append((f"V4-idcol.{table}.{column}", "R5", f"verify does not look at the form of {table}.{column}", "asee/verify.py",
                   "            for (value,) in connection.exec_driver_sql(",
                   f'            if (table, column) == ("{table}", "{column}"):\n                continue\n            for (value,) in connection.exec_driver_sql(',
                   [f"{R5}::test_s4_r5_verify_names_an_id_in_another_form_planted_with_the_lock_off[{table}.{column}]"]))

BREAKS += [
    # ------------------------------------------------------------------ the repairs
    ("R1-signature", "R1", "show counts the signature's line breaks as hidden characters again", "asee/cli.py",
     'NOT_SHOWN_BY_SHOW_RECORD = ("fingerprint", "signature")', 'NOT_SHOWN_BY_SHOW_RECORD = ("fingerprint",)', [R13, "-k", "r1"]),
    ("R1-off", "R1", "the hidden-character warning switched off altogether", "asee/cli.py",
     "    if hidden:\n        screen.line()", "    if False:\n        screen.line()", [R13, "-k", "r1"]),
    ("R3-bom", "R3", "a byte-order mark before yes is not understood", "asee/cli.py",
     'BYTE_ORDER_MARKS = ("\\ufeff", "\\u00ef\\u00bb\\u00bf")', "BYTE_ORDER_MARKS = ()", [R13, "-k", "r3"]),
    ("R3-longer", "R3", "yes is accepted at the start of a longer answer", "asee/cli.py",
     '    return text.lower() == "yes"', '    return text.lower().startswith("yes")', [R13, "-k", "r3"]),
    ("R2-template", "R2", "the template's budget does not fit the scripts again (20 x 3)", "examples/record_template.json",
     '"prompts": 5,', '"prompts": 20,', [R2]),
    ("R10-g10_controls", "R10/G10", "asee controls lets a through_model refusal escape as a traceback", "asee/cli.py",
     "        except Refused as refusal:  # step 4 (R10, attack G10): a through_model control, said in plain words",
     "        except ZeroDivisionError as refusal:", [R10, "-k", "g10_controls"]),
    ("R10-g10_database", "R10/G10", "a file that is not a database gives a raw traceback again", "asee/cli.py",
     "    try:\n        return open_asee_engine(values[\"db\"])\n    except (DatabaseError, sqlite3.DatabaseError) as failure:",
     "    try:\n        return open_asee_engine(values[\"db\"])\n    except ZeroDivisionError as failure:", [R10, "-k", "g10_a_file or malformed"]),
    ("R10-g11", "R10/G11", "init writes into another program's database again", "asee/cli.py",
     '    if kind in ("not a database", "another program\'s database"):', "    if False:", [R10, "-k", "g11"]),
    ("R10-g12_namespace", "R10/G12", "the signer check ignores namespaces= again", "asee/cli.py",
     "                if limited is None or matches_pattern_list(namespace, limited.group(1)):", "                if True:",
     [R10, "-k", "g12"]),
    ("R10-g12_negation", "R10/G12", "the signer check ignores !name again", "asee/cli.py",
     '    if any(p.startswith("!") and fnmatch.fnmatchcase(value, p[1:]) for p in patterns):\n        return False\n', "",
     [R10, "-k", "g12"]),
    ("C2-provenance", "C2", "the provenance block is not stored in the run's notes", "asee/scripted.py",
     '    if script.get("provenance") is not None:\n        notes +=', '    if False:\n        notes +=', [G2, "-k", "provenance"]),
    ("G6-demo", "G6", "the demo's copy is not broken (no character changed)", "demo/void_demo.py",
     'lines[number] = lines[number].replace("42", "43", 1)', "lines[number] = lines[number]", [G6, "-k", "three_cases"]),
]


def copy_repository(target):
    shutil.copytree(ASEE / "asee", target / "asee", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(ASEE / "tests", target / "tests", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(ASEE / "examples", target / "examples")
    shutil.copytree(ASEE / "demo", target / "demo", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(ASEE / "prereg", target / "prereg", ignore=shutil.ignore_patterns("__pycache__", "spikes", "*.txt", "*.tsv"))
    shutil.copy(ASEE / "pyproject.toml", target / "pyproject.toml")


def pytest_runs(arguments):
    """Split [file, -k, expr, file, -k, expr] into separate pytest runs (one per file or node id)."""
    runs, current = [], []
    for argument in arguments:
        if argument.startswith("tests/") and current and current[-1] != "-k":
            runs.append(current)
            current = []
        current.append(argument)
    runs.append(current)
    return runs


def run_tests(folder, arguments):
    summaries, failures, worst, selected_none = [], [], 0, False
    for run in pytest_runs(arguments):
        result = subprocess.run(
            [str(PYTHON), "-m", "pytest", "-q", "-p", "no:cacheprovider", "--tb=line", "-rf", *run],
            cwd=folder, capture_output=True, text=True, encoding="utf-8", errors="replace",
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )  # fmt: skip
        lines = [line for line in result.stdout.splitlines() if line.strip()]
        summaries.append(lines[-1] if lines else "(no output)")
        failures += [line for line in lines if ("Error" in line or "assert" in line or "DID NOT" in line) and not line.startswith("FAILED")]
        if result.returncode == 5:  # pytest: no test was selected
            selected_none = True
        worst = max(worst, result.returncode)
    return worst, " + ".join(summaries), (failures[0] if failures else ""), selected_none


def main():
    only = set(sys.argv[1:])
    rows = []
    baseline_cache = {}
    with tempfile.TemporaryDirectory(prefix="asee_step4_break_") as scratch:
        scratch = Path(scratch)
        unchanged = scratch / "unchanged"
        copy_repository(unchanged)
        for number, (break_id, task, what, file, old, new, tests) in enumerate(BREAKS, start=1):
            if only and break_id not in only:
                continue
            started = time.time()
            folder = scratch / f"b{number:03d}"
            copy_repository(folder)
            target = folder / file
            source = target.read_text(encoding="utf-8")
            if old is None:
                mutated = source + new
            else:
                if source.count(old) != 1:
                    rows.append((number, break_id, task, what, tests, "NOT APPLIED", f"text found {source.count(old)} times", "", ""))
                    print(f"{break_id:40} NOT APPLIED (text found {source.count(old)} times)", flush=True)
                    shutil.rmtree(folder, ignore_errors=True)
                    continue
                mutated = source.replace(old, new)
            target.write_text(mutated, encoding="utf-8")
            key = tuple(tests)
            if key not in baseline_cache:
                baseline_cache[key] = run_tests(unchanged, tests)
            base_code, base_summary, _, base_none = baseline_cache[key]
            code, summary, first_failure, none = run_tests(folder, tests)
            if base_none or none:
                verdict = "NO TEST SELECTED"
            elif base_code != 0:
                verdict = "unchanged copy not green"
            else:
                verdict = "red" if code != 0 else "STAYED GREEN (blind)"
            rows.append((number, break_id, task, what, tests, verdict, summary, first_failure, base_summary))
            print(f"{break_id:40} {verdict:24} {summary}   ({time.time() - started:.0f} s)", flush=True)
            shutil.rmtree(folder, ignore_errors=True)

    header = "#\tid\ttask\twhat was broken\ttests run\tverdict\tpytest on the break\tfirst failure message\tpytest on the unchanged copy\n"
    new_lines = {}
    for row in rows:
        number, break_id, task, what, tests, verdict, summary, first_failure, base_summary = row
        cells = [str(number), break_id, task, what, " ".join(tests), verdict, summary, first_failure[:400], base_summary]
        new_lines[break_id] = "\t".join(cell.replace("\t", " ").replace("\n", " ") for cell in cells) + "\n"
    if only and OUTPUT.exists():
        old_lines = OUTPUT.read_text(encoding="utf-8").splitlines(keepends=True)[1:]
        lines = [new_lines.pop(line.split("\t")[1], line) for line in old_lines] + list(new_lines.values())
    else:
        lines = list(new_lines.values())
    with OUTPUT.open("w", encoding="utf-8") as out:
        out.write(header + "".join(lines))
    red = sum(row[5] == "red" for row in rows)
    print(f"{red} of {len(rows)} breaks turned their tests red -> {OUTPUT}")
    return 0 if red == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
