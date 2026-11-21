"""Step 2 pre-registration: show that the new tests which PASS on the step 1 code can fail.

Why: on the pre-registration commit most new tests fail (see step2_failing_output.txt). But some
pass already, for a good reason:
  - the R6 tests protect step 1 rules that are RIGHT but had no test (attack finding 13);
  - the "must accept" tests (false-alarm guards) pass because the step 1 code refuses too little;
  - a few refusal cases that step 1 already caught (for example a tab-only text).
A test that has never been seen to fail could be blind. So, for each of them, this script makes a
copy of the repository, applies one small wrong change ("mutant") to the step 1 code in the copy,
runs only the matching tests on the copy, and records whether they turned red. The real files are
never changed.

  R6:   the attack's 16 surviving mutants, as in its mutation_run.py. One difference: for e01 the
        attack's copy of evidence.py still had the bug ("no seal" answered "intact"), while this
        repository's step 1 commit already has the right line; so here the e01 mutant puts that bug
        back, and the test must turn red;
  NN-*: one "this column may be missing" mutant for every other required column (the R6 test covers
        all of them, not only the six survivors);
  A*:   over-strict or wrong-way-round mutants for the "must accept" tests.

Run from the asee folder:   .venv/Scripts/python.exe prereg/seen_to_fail_on_mutants.py
Output: prereg/step2_seen_to_fail_on_mutants.txt
"""

import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ASEE = Path(__file__).resolve().parent.parent
PYTHON = ASEE / ".venv" / "Scripts" / "python.exe"
OUTPUT = ASEE / "prereg" / "step2_seen_to_fail_on_mutants.txt"

R6 = "tests/test_r6_unprotected_rules.py::"
R1 = "tests/test_r1_which_run_decides.py::"
R2 = "tests/test_r2_outcome_agrees.py::"
R3 = "tests/test_r3_evidence_pointer_and_seal.py::"
R4 = "tests/test_r4_empty_really_empty.py::"
L1 = "tests/test_l1_fingerprint.py::"


def required(table, column, survivor=""):
    prefix = f"{survivor} " if survivor else ""
    return f"{R6}test_r6_m18_to_m25_every_required_column_refuses_a_missing_value[{prefix}{table}.{column}]"


RECORD_RUN_CHECK = "    refuse_dates_without_time_zone(started_at=started_at, finished_at=finished_at)\n"
BEFORE_MOST_RECENT = "    most_recent = valid_runs[-1]"
R2_PYTHON_SWAPPED = (
    RECORD_RUN_CHECK
    + "    if (outcome, prediction_observed, antiprediction_observed) not in {('supported', False, True), "
    "('refuted', True, False), ('null', True, True), ('void', False, False)}:\n"
    "        raise Refused('outcome_disagrees_with_observations', 'mutant: meaning swapped')\n"
)
R2_PYTHON_VOID_NEEDS_A_YES = (
    RECORD_RUN_CHECK
    + "    if outcome == 'void' and not (prediction_observed or antiprediction_observed):\n"
    "        raise Refused('outcome_disagrees_with_observations', 'mutant: void needs a yes')\n"
)
RUN_TABLE_ARGS_END = '            name="ck_asee_run_void_reason",\n        ),\n'
CREATE_ALL = "    AseeBase.metadata.create_all(engine)\n"


def extra_trigger(name, timing):
    """Lines for database.py that create one trigger each time a file is opened (for mutants A11, A12)."""
    sql = f"CREATE TRIGGER IF NOT EXISTS {name} {timing} BEGIN SELECT RAISE(ABORT, '{name}: mutant'); END"
    return f"    with engine.begin() as mutant_connection:\n        mutant_connection.exec_driver_sql({sql!r})\n"

# (id, what the mutant does, file, old text, new text, [tests that must turn red], expect)
# expect = "red": the tests must fail on the mutant. "green": (e01 only) red before, green on the mutant.
MUTANTS = [
    # ---------------------------------------------------------------- R6: the attack's 16 survivors
    ("m18", "table: exclusion_rule may be missing", "asee/models.py",
     "exclusion_rule: Mapped[str] = mapped_column(Unicode, nullable=False)",
     "exclusion_rule: Mapped[str] = mapped_column(Unicode, nullable=True)",
     [required("AseeHypothesisEntries", "exclusion_rule", "m18")], "red"),
    ("m19", "table: run outcome may be missing", "asee/models.py",
     "outcome: Mapped[str] = mapped_column(String(16), nullable=False)",
     "outcome: Mapped[str] = mapped_column(String(16), nullable=True)",
     [required("AseeRunEntries", "outcome", "m19")], "red"),
    ("m20", "table: run notes may be missing", "asee/models.py",
     "notes: Mapped[str] = mapped_column(Unicode, nullable=False)",
     "notes: Mapped[str] = mapped_column(Unicode, nullable=True)",
     [required("AseeRunEntries", "notes", "m20")], "red"),
    ("m21", "table: 'no evidence' stored as the JSON word null", "asee/models.py",
     "JSON(none_as_null=True)", "JSON",
     [f"{R6}test_r6_m21_a_run_without_evidence_leaves_the_field_truly_empty"], "red"),
    ("m23", "table: human_signer may be missing", "asee/models.py",
     "human_signer: Mapped[str] = mapped_column(Unicode, nullable=False)",
     "human_signer: Mapped[str] = mapped_column(Unicode, nullable=True)",
     [required("AseeHypothesisEntries", "human_signer", "m23")], "red"),
    ("m24", "table: control kind may be missing", "asee/models.py",
     "kind: Mapped[str] = mapped_column(String(16), nullable=False)",
     "kind: Mapped[str] = mapped_column(String(16), nullable=True)",
     [required("AseeControlEntries", "kind", "m24")], "red"),
    ("m25", "table: run start may be missing", "asee/models.py",
     "started_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)",
     "started_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=True)",
     [required("AseeRunEntries", "started_at", "m25")], "red"),
    ("s11", "runs: no tie-break for equal start times", "asee/store.py",
     ".order_by(AseeRunEntry.started_at, AseeRunEntry.finished_at, AseeRunEntry.id)",
     ".order_by(AseeRunEntry.started_at)",
     [f"{R6}test_r6_s11_runs_with_the_same_start_come_back_in_a_fixed_order_by_their_end"], "red"),
    ("s14", "first_run_at: always overwritten by the run saved last", "asee/store.py",
     "if hypothesis.first_run_at is None or started_at < hypothesis.first_run_at:", "if True:",
     [f"{R6}test_r6_s14_first_run_at_is_not_moved_by_runs_saved_later"], "red"),
    ("s23", "dates: check tzinfo instead of utcoffset", "asee/store.py",
     "if value is not None and value.utcoffset() is None:", "if value is not None and value.tzinfo is None:",
     [f"{R6}test_r6_s23_a_date_whose_time_zone_gives_no_offset_is_refused"], "red"),
    # e01: in THIS repository the step 1 line is already the right one (the attack ran on an older
    # copy with the bug). So the mutant puts the attack's bug back.
    ("e01", "check: a run with evidence but NO stored seal says 'intact' (the bug of the attack's copy)",
     "asee/evidence.py",
     "INTACT if seal_now == stored_seal else CHANGED",
     "INTACT if stored_seal is None or seal_now == stored_seal else CHANGED",
     [f"{R6}test_r6_e01_a_pointer_to_evidence_without_a_seal_is_not_intact"], "red"),
    ("e06", "seal: row id not sealed", "asee/evidence.py",
     '    "id",\n    "conversation_id",', '    "conversation_id",',
     [f"{R6}test_r6_e06_two_rows_that_differ_only_by_id_have_different_seals"], "red"),
    ("e08", "evidence_ref: extra tables silently ignored", "asee/evidence.py",
     "set(evidence_ref) != {EVIDENCE_TABLE}", "EVIDENCE_TABLE not in evidence_ref",
     [f"{R6}test_r6_e08_an_evidence_reference_with_an_extra_table_is_refused"], "red"),
    ("e09", "seal: an empty field and the text 'None' look the same", "asee/evidence.py",
     "None if row[field] is None else str(row[field])", "str(row[field])",
     [f"{R6}test_r6_e09_an_empty_field_that_becomes_the_text_none_is_changed"], "red"),
    ("e10", "check: empty reference also says 'no evidence recorded'", "asee/evidence.py",
     "    if evidence_ref is None:\n        return NO_EVIDENCE\n", "    if not evidence_ref:\n        return NO_EVIDENCE\n",
     [f"{R6}test_r6_e10_an_empty_stored_evidence_reference_is_not_no_evidence_recorded"], "red"),
    ("d04", "PyRIT: closed memory object not forgotten", "asee/database.py",
     "        del Singleton._instances[SQLiteMemory]\n", "        pass\n",
     [f"{R6}test_r6_d04_after_closing_pyrit_memory_another_file_can_be_opened_and_used"], "red"),
    # ---------------------------------------------------------------- A: "must accept" tests
    ("A1", "a run that starts exactly at signing is refused (over-strict)", "asee/store.py",
     RECORD_RUN_CHECK,
     RECORD_RUN_CHECK
     + "    with Session(engine) as mutant_session:\n"
     "        mutant_h = mutant_session.get(AseeHypothesisEntry, hypothesis_id)\n"
     "        if mutant_h is not None and started_at <= mutant_h.registered_at:\n"
     "            raise Refused('run_before_signing', 'mutant')\n",
     [f"{R1}test_r1_a_run_that_starts_exactly_at_signing_is_accepted"], "red"),
    ("A2", "a conflict lasts for ever (any two valid runs with the same end)", "asee/store.py",
     BEFORE_MOST_RECENT,
     "    if len({run['finished_at'] for run in valid_runs}) < len(valid_runs):\n        return 'conflict'\n"
     + BEFORE_MOST_RECENT,
     [f"{R1}test_r1_a_later_valid_run_ends_the_conflict"], "red"),
    ("A3", "our code: yes/no meaning swapped (supported needs no/yes, ...)", "asee/store.py",
     RECORD_RUN_CHECK, R2_PYTHON_SWAPPED,
     [f"{R2}test_r2_an_outcome_that_agrees_with_the_observations_is_accepted"], "red"),
    ("A3b", "our code: a void run needs at least one yes", "asee/store.py",
     RECORD_RUN_CHECK, R2_PYTHON_VOID_NEEDS_A_YES,
     [f"{R2}test_r2_an_outcome_that_agrees_with_the_observations_is_accepted[void (no, no)]"], "red"),
    ("A4", "table: yes/no meaning swapped", "asee/models.py",
     RUN_TABLE_ARGS_END,
     RUN_TABLE_ARGS_END
     + '        CheckConstraint("(outcome = \'supported\' AND prediction_observed = 0 AND antiprediction_observed = 1) '
     "OR (outcome = 'refuted' AND prediction_observed = 1 AND antiprediction_observed = 0) "
     "OR (outcome = 'null' AND prediction_observed = 1 AND antiprediction_observed = 1) "
     "OR (outcome = 'void' AND prediction_observed = 0 AND antiprediction_observed = 0)\", name=\"mutant_a4\"),\n",
     [f"{R2}test_r2_the_table_accepts_an_outcome_that_agrees"], "red"),
    ("A4b", "table: a void run needs at least one yes", "asee/models.py",
     RUN_TABLE_ARGS_END,
     RUN_TABLE_ARGS_END
     + '        CheckConstraint("outcome <> \'void\' OR prediction_observed = 1 OR antiprediction_observed = 1", '
     'name="mutant_a4b"),\n',
     [f"{R2}test_r2_the_table_accepts_an_outcome_that_agrees[void (no, no)]"], "red"),
    ("A5", "table: pointer and seal must NOT come together (the rule turned around)", "asee/models.py",
     RUN_TABLE_ARGS_END,
     RUN_TABLE_ARGS_END
     + '        CheckConstraint("(evidence_ref IS NULL) <> (evidence_hash IS NULL)", name="mutant_a5"),\n',
     [f"{R3}test_r3_the_table_accepts_a_pointer_and_seal_that_go_together"], "red"),
    ("A6", "blank means: not plain ASCII (accents refused)", "asee/store.py",
     '    return not isinstance(value, str) or value.strip() == ""',
     '    return not isinstance(value, str) or value.strip() == "" or not value.isascii()',
     [f"{R4}test_r4_a_normal_text_with_accents_and_other_scripts_is_accepted"], "red"),
    ("A6b", "a control's expected answer must be plain ASCII", "asee/store.py",
     "def refuse_one_sided_controls(controls) -> None:\n",
     "def refuse_one_sided_controls(controls) -> None:\n"
     "    if any(not control['expected'].isascii() for control in controls):\n"
     "        raise Refused('blank_text', 'mutant: expected')\n",
     [f"{R4}test_r4_a_control_with_accents_and_an_empty_content_is_accepted"], "red"),
    ("A6c", "a control's content may not be empty", "asee/store.py",
     "def refuse_one_sided_controls(controls) -> None:\n",
     "def refuse_one_sided_controls(controls) -> None:\n"
     "    if any(control['content'] == '' for control in controls):\n"
     "        raise Refused('blank_text', 'mutant: content')\n",
     [f"{R4}test_r4_a_control_with_accents_and_an_empty_content_is_accepted"], "red"),
    ("A6d", "a void reason must be plain ASCII", "asee/store.py",
     RECORD_RUN_CHECK,
     RECORD_RUN_CHECK
     + "    if void_reason is not None and not void_reason.isascii():\n"
     "        raise Refused('blank_text', 'mutant: void_reason')\n",
     [f"{R4}test_r4_a_void_reason_with_accents_is_accepted"], "red"),
    ("A7", "the same content may not appear twice at all", "asee/store.py",
     "def refuse_one_sided_controls(controls) -> None:\n",
     "def refuse_one_sided_controls(controls) -> None:\n"
     "    if len({control['content'] for control in controls}) < len(controls):\n"
     "        raise Refused('same_content_both_kinds', 'mutant')\n",
     [f"{R4}test_r4_the_same_content_as_two_positive_controls_is_accepted"], "red"),
    ("A8", "blank means only plain spaces (tabs, line ends, non-breaking spaces count as text)", "asee/store.py",
     '    return not isinstance(value, str) or value.strip() == ""',
     '    return not isinstance(value, str) or value.strip(" ") == ""',
     [f"{R4}test_r4_a_text_of_invisible_characters_is_refused[{field}-{kind}]"
      for field in ("statement", "confirming_observation", "refuting_observation", "human_signer",
                    "exclusion_rule", "generator_provenance")
      for kind in ("tab and line end", "non-breaking space", "ideographic space")]
     + [f"{R4}test_r4_a_stopping_rule_of_invisible_characters_is_refused[tab and line end]",
      f"{R4}test_r4_a_stopping_rule_of_invisible_characters_is_refused[non-breaking space]",
      f"{R4}test_r4_a_stopping_rule_of_invisible_characters_is_refused[ideographic space]"], "red"),
    ("A9", "True / False in the budget are skipped", "asee/store.py",
     '    for name in ("prompts", "tries_per_prompt"):\n        number = elicitation_budget.get(name)\n',
     '    for name in ("prompts", "tries_per_prompt"):\n        number = elicitation_budget.get(name)\n'
     "        if isinstance(number, bool):\n            continue\n",
     [f"{R4}test_r4_a_budget_of_true_or_false_stays_refused"], "red"),
    ("A11", "a lock on EVERY control, used or not (over-strict)", "asee/database.py",
     CREATE_ALL, CREATE_ALL + extra_trigger(
         "asee_lock_control_no_change", "BEFORE UPDATE ON AseeControlEntries"),
     ["tests/test_l3_lock_every_door.py::test_l3_a_control_that_no_hypothesis_uses_can_still_be_changed_and_deleted"],
     "red"),
    ("A12", "opening a file quietly puts back a missing lock trigger", "asee/database.py",
     CREATE_ALL, CREATE_ALL + extra_trigger("asee_lock_run_no_delete", "BEFORE DELETE ON AseeRunEntries"),
     ["tests/test_l3_lock_every_door.py::test_l3_opening_a_file_does_not_quietly_put_back_a_missing_trigger"], "red"),
    ("A10", "the fingerprint's list of sealed fields misses one ('extra')", "asee/fingerprint.py",
     '    "extra",\n', "",
     [f"{L1}test_l1_the_plan_and_the_test_name_the_same_sealed_fields"], "red"),
]

# NN-*: "may be missing" for every other required column of step 1 (the six survivors are above).
TABLE_CLASS = {
    "AseeHypothesisEntries": "class AseeHypothesisEntry(",
    "AseeControlEntries": "class AseeControlEntry(",
    "AseeHypothesisControlEntries": "class AseeHypothesisControlEntry(",
    "AseeRunEntries": "class AseeRunEntry(",
    "AseeControlResultEntries": "class AseeControlResultEntry(",
}
OTHER_REQUIRED = {
    "AseeHypothesisEntries": ["statement", "confirming_observation", "refuting_observation", "elicitation_budget",
                              "oracle_spec", "generator_provenance", "registered_at", "extra"],
    "AseeControlEntries": ["content", "expected", "level", "provenance", "version", "through_model", "created_at"],
    "AseeHypothesisControlEntries": ["hypothesis_id", "control_id", "position"],
    "AseeRunEntries": ["hypothesis_id", "finished_at", "prediction_observed", "antiprediction_observed"],
    "AseeControlResultEntries": ["run_id", "control_id", "fired", "passed", "detail"],
}


def nullable_mutant(source, table, column):
    """models.py with `column` of `table` made optional (only inside that table's class)."""
    start = source.index(TABLE_CLASS[table])
    following = [source.index(marker) for marker in TABLE_CLASS.values() if source.index(marker) > start]
    end = min(following) if following else len(source)
    block = source[start:end]
    pattern = re.compile(rf"(\n    {column}: Mapped\[[^\n]*?)nullable=False")
    new_block, count = pattern.subn(r"\1nullable=True", block, count=1)
    if count != 1:
        # A column written over several lines (a ForeignKey): change the first nullable=False after its name.
        position = block.index(f"\n    {column}: Mapped[")
        rest = block[position:]
        rest = rest.replace("nullable=False", "nullable=True", 1)
        new_block = block[:position] + rest
    return source[:start] + new_block + source[end:]


def copy_repository(target):
    shutil.copytree(ASEE / "asee", target / "asee", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(ASEE / "tests", target / "tests", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(ASEE / "pyproject.toml", target / "pyproject.toml")


def run_tests(folder, tests):
    started = time.time()
    result = subprocess.run(
        [str(PYTHON), "-m", "pytest", "-q", "-p", "no:cacheprovider", "--tb=line", *tests],
        cwd=folder,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    summary = lines[-1] if lines else "(no output)"
    first_failure = next((line for line in lines if "Error" in line or "assert" in line or "DID NOT" in line), "")
    return result.returncode, summary, first_failure, time.time() - started


def main():
    rows = []
    with tempfile.TemporaryDirectory(prefix="asee_step2_mutants_") as scratch:
        scratch = Path(scratch)
        baseline_folder = scratch / "unchanged"
        copy_repository(baseline_folder)
        all_mutants = list(MUTANTS)
        models_source = (ASEE / "asee" / "models.py").read_text(encoding="utf-8")
        for table, columns in OTHER_REQUIRED.items():
            for column in columns:
                all_mutants.append(
                    (f"NN-{table[4:]}.{column}", f"table: {table}.{column} may be missing", "asee/models.py",
                     None, nullable_mutant(models_source, table, column), [required(table, column)], "red")
                )
        for number, (mutant_id, what, file, old, new, tests, expect) in enumerate(all_mutants, start=1):
            folder = scratch / f"m{number:03d}"
            copy_repository(folder)
            target = folder / file
            source = target.read_text(encoding="utf-8")
            if old is None:
                mutated = new
            else:
                assert source.count(old) == 1, f"{mutant_id}: the text to change is found {source.count(old)} times"
                mutated = source.replace(old, new)
            target.write_text(mutated, encoding="utf-8")
            before = run_tests(baseline_folder, tests)
            after = run_tests(folder, tests)
            if expect == "red":
                ok = before[0] == 0 and after[0] != 0
            else:
                ok = before[0] != 0 and after[0] == 0
            rows.append((mutant_id, what, expect, before, after, ok, tests))
            print(f"{mutant_id:28} {'OK ' if ok else 'NOT OK'}  unchanged: {before[1]}  |  mutant: {after[1]}", flush=True)
            shutil.rmtree(folder, ignore_errors=True)

    with OUTPUT.open("w", encoding="utf-8") as out:
        out.write("Step 2 pre-registration: new tests that pass on the step 1 code, seen to fail on a mutant.\n")
        out.write("Each row: the tests run on an UNCHANGED copy, then on a copy with one mutant.\n")
        out.write("expect=red: green on the unchanged copy, red on the mutant.  expect=green (e01): the reverse.\n\n")
        for mutant_id, what, expect, before, after, ok, tests in rows:
            out.write(f"== {mutant_id}  [{'OK' if ok else 'NOT OK'}]  expect={expect}\n")
            out.write(f"   mutant:    {what}\n")
            for test in tests:
                out.write(f"   test:      {test}\n")
            out.write(f"   unchanged: {before[1]}\n")
            out.write(f"   mutant:    {after[1]}\n")
            if after[2]:
                out.write(f"   first failure on the mutant: {after[2][:300]}\n")
            if expect == "green" and before[2]:
                out.write(f"   first failure on the unchanged copy: {before[2][:300]}\n")
            out.write("\n")
        total = len(rows)
        good = sum(row[5] for row in rows)
        out.write(f"TOTAL: {good} of {total} mutants behaved as expected.\n")
    print(f"{good} of {total} OK -> {OUTPUT}")
    return 0 if good == total else 1


if __name__ == "__main__":
    sys.exit(main())
