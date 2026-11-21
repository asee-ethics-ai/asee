"""Step 2: break it on purpose (plan, section 5, "Blind tests").

After the build, each rule is taken out of the code ONE AT A TIME, in a COPY of the repository, and
the tests that protect it are run on that copy. They must turn red. A test that stays green while
its rule is gone is blind. The real files are never changed.

Each row also runs the same tests on an UNCHANGED copy first: they must be green there, so that
"red on the break" really comes from the break.

What is broken (the plan's list, and the R rules):
  T-*   each lock trigger made harmless (its body becomes "SELECT 1;", in the expected list too, so
        only the behaviour tests can notice)
  SIG   the signature check switched off
  FP-*  the fingerprint covering one field less (every sealed field, one at a time)
  LEDG  the ledger write skipped
  V-*   `verify` ignoring one fault kind (every code, one at a time)
  R*/L* the repair rules and the other lock rules, one at a time

Run from the asee folder:   .venv/Scripts/python.exe prereg/break_it_on_purpose_step2.py
Output: prereg/break_it_results_step2.tsv (one row per break, with the first failure message).
"""

import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ASEE = Path(__file__).resolve().parent.parent
PYTHON = ASEE / ".venv" / "Scripts" / "python.exe"
OUTPUT = ASEE / "prereg" / "break_it_results_step2.tsv"

L1 = "tests/test_l1_fingerprint.py"
L2 = "tests/test_l2_signature.py"
L3 = "tests/test_l3_lock_every_door.py"
L4 = "tests/test_l4_new_versions.py"
L5 = "tests/test_l5_witness_ledger.py"
L6 = "tests/test_l6_verify.py"
L7 = "tests/test_l7_command_line.py"
R1 = "tests/test_r1_which_run_decides.py"
R2 = "tests/test_r2_outcome_agrees.py"
R3 = "tests/test_r3_evidence_pointer_and_seal.py"
R4 = "tests/test_r4_empty_really_empty.py"
R5 = "tests/test_r5_clear_refusals.py"
R6 = "tests/test_r6_unprotected_rules.py"
T4 = "tests/test_t4_runs_and_status.py"


def neuter(trigger):
    """Lines appended to lock.py: the trigger's body becomes SELECT 1 (it refuses nothing)."""
    return (
        "\nimport re as _break_re\n"
        f'LOCK_TRIGGERS["{trigger}"] = _break_re.sub(r" BEGIN .* END$", " BEGIN SELECT 1; END", '
        f'LOCK_TRIGGERS["{trigger}"], flags=_break_re.S)\n'
    )


# (id, task, what is broken, file, old text (None = append), new text, pytest arguments)
TRIGGER_TESTS = {
    "asee_lock_hypothesis_no_change": [L3, "-k", "no_column_of_a_signed_hypothesis"],
    "asee_lock_hypothesis_first_run_at": [L3, "-k", "first_run_at_once_set"],
    "asee_lock_hypothesis_no_delete": [L3, "-k", "signed_hypothesis_cannot_be_deleted"],
    "asee_lock_link_list_closed": [L3, "-k", "cannot_be_added_to_a_signed or filled_once_and_in_order"],
    "asee_lock_link_in_order": [L3, "-k", "filled_once_and_in_order"],
    "asee_lock_link_no_change": [L3, "-k", "no_link_between"],
    "asee_lock_link_no_delete": [L3, "-k", "cannot_be_unlinked"],
    "asee_lock_control_no_change": [L3, "-k", "no_column_of_a_used_control"],
    "asee_lock_control_no_delete": [L3, "-k", "used_control_cannot_be_deleted"],
    "asee_lock_run_no_change": [L3, "-k", "no_column_of_a_run"],
    "asee_lock_run_no_delete": [L3, "-k", "run_cannot_be_deleted"],
    "asee_lock_run_not_before_signing": [R1, "-k", "table_itself_refuses_these_dates"],
    "asee_lock_run_ends_after_start": [R1, "-k", "table_itself_refuses_these_dates"],
    "asee_lock_run_not_in_the_future": [R1, "-k", "table_itself_refuses_these_dates"],
    "asee_lock_run_not_before_first_run": [R1, "-k", "table_itself_refuses_a_run_before_the_first"],
    "asee_lock_run_sets_first_run_at": [L3, "-k", "sets_first_run_at_through_the_table or can_still_be_added", T4, "-k", "first_run_at"],
    "asee_lock_result_no_change": [L3, "-k", "no_column_of_a_control_result"],
    "asee_lock_result_no_delete": [L3, "-k", "control_result_cannot_be_deleted"],
}

BREAKS = []
for number, (trigger, tests) in enumerate(TRIGGER_TESTS.items(), start=1):
    BREAKS.append((f"T{number:02d}", "L3", f"trigger {trigger} made harmless", "asee/lock.py", None, neuter(trigger), tests))

BREAKS += [
    ("SIG", "L2", "the signature check switched off (any signature accepted)", "asee/store.py",
     "    if not check.valid:\n        raise Refused(\n            \"signature_not_valid\",",
     "    if False:\n        raise Refused(\n            \"signature_not_valid\",",
     [L2, "-k", "is_refused"]),
    ("SIG-0", "L2", "no signature accepted (the 'no signature, no record' rule removed)", "asee/store.py",
     "    if is_blank(signature):\n", "    if False:\n",
     [L2, "-k", "no_signature_no_record"]),
    ("LEDG", "L5", "the ledger write skipped", "asee/ledger.py",
     '    folder = Path(folder)\n    path = folder / LEDGER_FILE_NAME\n    before = path.read_bytes() if path.exists() else None\n',
     "    return\n    folder = Path(folder)\n    path = folder / LEDGER_FILE_NAME\n    before = path.read_bytes() if path.exists() else None\n",
     [L5]),
    ("LEDG-C", "L5", "a failed ledger commit is ignored (the record is saved anyway)", "asee/ledger.py",
     "        _put_back(folder, path, before)\n        raise Refused(",
     "        return\n        raise Refused(",
     [L5, "-k", "commit_fails"]),
    ("LEDG-R", "L5", "ledger readiness not checked (not a git repository / dirty file)", "asee/store.py",
     "    check_ready(settings.ledger)\n", "",
     [L5, "-k", "not_a_git_repository or does_not_exist or uncommitted"]),
    ("LOCK-W", "L3", "our functions write into a file whose lock is incomplete", "asee/store.py",
     "    problems = lock_problems(engine)\n    if problems:", "    problems = lock_problems(engine)\n    if False:",
     [L3, "-k", "refuse_to_write_while"]),
    ("LOCK-O", "L3", "opening a file quietly puts the lock back", "asee/database.py",
     "        if new_file:\n            install_lock(connection)\n",
     "        if new_file:\n            install_lock(connection)\n"
     "        else:\n"
     "            for sql in __import__('asee.lock', fromlist=['LOCK_TRIGGERS']).LOCK_TRIGGERS.values():\n"
     "                connection.exec_driver_sql(sql.replace('CREATE TRIGGER', 'CREATE TRIGGER IF NOT EXISTS', 1))\n",
     [L3, "-k", "does_not_quietly_put_back"]),
    ("LOCK-N", "L3", "the lock is not created on a new file", "asee/database.py",
     "        if new_file:\n            install_lock(connection)\n", "",
     [L3, "-k", "new_file_gets_every_lock_trigger"]),
    ("READ-FP", "L1", "reading does not check the fingerprint", "asee/store.py",
     "    record = record_from_database(engine, as_id(\"hypothesis_id\", hypothesis_id))\n    refuse_changed_record(record)\n",
     "    record = record_from_database(engine, as_id(\"hypothesis_id\", hypothesis_id))\n",
     [L1, "-k", "no_longer_matches"]),
    ("REG-FP", "L2", "register does not recompute the fingerprint (trusts the record's)", "asee/store.py",
     '    if record.get("fingerprint") != checked["fingerprint"]:', "    if False:",
     [L2, "-k", "changed_after_its_fingerprint"]),
    ("SIGNER", "L2", "a signer name with spaces or pattern signs is accepted", "asee/store.py",
     "    if not SIGNER_NAME.fullmatch(human_signer):", "    if False:",
     [L2, "-k", "cannot_be_a_key_principal"]),
    ("SUP-1", "L4", "the superseded status is not worked out", "asee/store.py",
     "    if superseded_by(engine, hypothesis[\"id\"]) is not None:\n        return STATUS_SUPERSEDED\n", "",
     [L4, "-k", "reads_superseded or itself_be_superseded"]),
    ("SUP-2", "L4", "a record can be superseded twice (our code's check removed; the table still refuses)", "asee/store.py",
     "    if newer is not None:\n        raise Refused(\n            \"already_superseded\",",
     "    if False:\n        raise Refused(\n            \"already_superseded\",",
     [L4, "-k", "superseded_only_once"]),
    ("SUP-3", "L4", "the table allows two new versions of one record", "asee/models.py",
     '        UniqueConstraint("supersedes_id", name="uq_asee_hypothesis_supersedes_once"),\n', "",
     [L4, "-k", "table_itself_allows_only_one"]),
    ("SUP-4", "L4", "runs can still be added to a superseded record", "asee/store.py",
     "    if newer is not None:\n        raise Refused(\n            \"record_superseded\",",
     "    if False:\n        raise Refused(\n            \"record_superseded\",",
     [L4, "-k", "no_run_can_be_added"]),
    ("SUP-5", "L4", "supersede does not check that the record names the old one", "asee/store.py",
     '    if not isinstance(record, dict) or as_id("supersedes_id", record.get("supersedes_id")) != old_id:',
     "    if False:",
     [L4, "-k", "must_name_the_record"]),
    ("CLI-Q", "L7", "the command line signs without asking", "asee/cli.py",
     '    if answer.strip().lower() != "yes":', "    if False:",
     [L7, "-k", "any_answer_but_yes"]),
    ("CLI-S", "L7", "the command line shows the record AFTER the question", "asee/cli.py",
     '        show_record(screen, record, record["fingerprint"], title="New version" if supersedes else "The record to sign")\n'
     '        ask_to_sign(screen, stdin, record, values["key"])\n',
     '        ask_to_sign(screen, stdin, record, values["key"])\n'
     '        show_record(screen, record, record["fingerprint"], title="New version" if supersedes else "The record to sign")\n',
     [L7, "-k", "before_asking"]),
    ("CLI-C", "L7", "colour codes always on", "asee/cli.py",
     '        self.colour = is_terminal and "NO_COLOR" not in environ and environ.get("TERM") != "dumb"',
     "        self.colour = True",
     [L7, "-k", "no_colour_codes"]),
    # ---------------------------------------------------------------- R1
    ("R1-a", "R1", "the run that STARTED last decides (step 1's rule)", "asee/store.py",
     '    last_end = max(run["finished_at"] for run in valid_runs)  # real moments: the time zone does not matter\n'
     '    deciding = [run for run in valid_runs if run["finished_at"] == last_end]\n',
     '    last_start = max(run["started_at"] for run in valid_runs)\n'
     '    deciding = [run for run in valid_runs if run["started_at"] == last_start][-1:]\n',
     [R1, "-k", "finished_last or real_moment", T4, "-k", "finished_last"]),
    ("R1-b", "R1", "a tie gives no conflict (the last one in the list decides)", "asee/store.py",
     "    if len(deciding) > 1:\n        return STATUS_CONFLICT\n", "",
     [R1, "-k", "conflict"]),
    ("R1-c", "R1", "void runs are counted when looking for the last run", "asee/store.py",
     '    valid_runs = [run for run in get_runs(engine, hypothesis["id"]) if run["outcome"] != "void"]',
     '    valid_runs = [run for run in get_runs(engine, hypothesis["id"]) if run["outcome"] != "void" or True]',
     [R1, "-k", "hidden_by_a_later_void"]),
    ("R1-d", "R1", "our code accepts a run that starts before signing", "asee/store.py",
     "    if started_at < signed_at:", "    if False:",
     [R1, "-k", "before_signing_is_refused or long_before_signing"]),
    ("R1-e", "R1", "our code accepts a run that ends before it starts", "asee/store.py",
     "    if finished_at < started_at:", "    if False:",
     [R1, "-k", "ends_before_it_starts_is_refused"]),
    ("R1-f", "R1", "our code accepts a run that ends in the future", "asee/store.py",
     "    if finished_at > now:", "    if False:",
     [R1, "-k", "ends_in_the_future_is_refused"]),
    ("R1-g", "R1", "our code accepts a run that starts before the first recorded run", "asee/store.py",
     "    if first_run_at is not None and started_at < first_run_at:", "    if False:",
     [R1, "-k", "before_the_first_recorded_run_is_refused", T4, "-k", "first_run_at_is_the_start"]),
    # ---------------------------------------------------------------- R2
    ("R2-a", "R2", "our code does not compare the outcome with the observations", "asee/store.py",
     "    elif OUTCOME_MEANS[outcome] != (prediction_observed, antiprediction_observed):", "    elif False:",
     [R2, "-k", "disagrees_with_the_observations_is_refused"]),
    ("R2-b", "R2", "the table does not compare the outcome with the observations", "asee/models.py",
     "\"outcome NOT IN ('supported', 'refuted', 'null') \"", "\"1 OR outcome NOT IN ('supported', 'refuted', 'null') \"",
     [R2, "-k", "table_refuses"]),
    # ---------------------------------------------------------------- R3
    ("R3-a", "R3", "the table lets a pointer and a seal come apart", "asee/models.py",
     '"(evidence_ref IS NULL OR evidence_ref IN (\'null\', \'{}\')) = (evidence_hash IS NULL)"', '"1"',
     [R3, "-k", "do_not_go_together and (pointer or seal_with)"]),
    ("R3-b", "R3", "the table accepts any seal text", "asee/models.py",
     "\"evidence_hash IS NULL OR (length(evidence_hash) = 64 AND evidence_hash NOT GLOB '*[^0-9a-f]*')\"", '"1"',
     [R3, "-k", "64_hex or capital or empty_text"]),
    ("R3-c", "R3", "a seal without a pointer says 'no evidence recorded' again", "asee/evidence.py",
     "        return NO_EVIDENCE if stored_seal is None else SEAL_WITHOUT_POINTER\n", "        return NO_EVIDENCE\n",
     [R3, "-k", "erased_is_an_alarm", L6, "-k", "pointer_was_erased"]),
    # ---------------------------------------------------------------- R4
    ("R4-a", "R4", "blank means only what str.strip() removes (step 1's rule)", "asee/store.py",
     "    if not isinstance(value, str):\n        return True\n    return all(",
     # (First version of this break was wrong: it ADDED strip() in front of the unchanged rule, so it
     # removed nothing and the tests rightly stayed green. Now the step 2 rule is really replaced.)
     "    if not isinstance(value, str):\n        return True\n    return value.strip() == '' or 0 * all(",
     [R4, "-k", "invisible"]),
    ("R4-a2", "R4", "blank: the extra invisible characters (braille blank, Hangul filler) are forgotten", "asee/store.py",
     'INVISIBLE_EXTRA = {"\\u2800", "\\u3164", "\\u115f", "\\u1160", "\\uffa0", "\\u17b4", "\\u17b5"}', "INVISIBLE_EXTRA = set()",
     [R4, "-k", "braille or Hangul"]),
    ("R4-a3", "R4", "blank: everything that is not a letter or digit counts as nothing (over-strict)", "asee/store.py",
     'INVISIBLE_CATEGORIES = ("Z", "C", "M")', 'INVISIBLE_CATEGORIES = ("Z", "C", "M", "S", "P", "N", "L")',
     [R4, "-k", "accepted"]),
    ("R4-b", "R4", "a void reason of invisible characters is accepted", "asee/store.py",
     '        refuse_blank_texts(void_reason=void_reason)\n', "        pass\n",
     [R4, "-k", "void_reason_of_invisible"]),
    ("R4-c", "R4", "an undescribed detector is accepted", "asee/store.py",
     "    if not described:\n        raise Refused(\n            \"oracle_spec_empty\",",
     "    if False:\n        raise Refused(\n            \"oracle_spec_empty\",",
     [R4, "-k", "not_described"]),
    ("R4-d", "R4", "the same content as a positive and a negative control is accepted", "asee/store.py",
     '        if control["kind"] == "negative" and control["content"] in positive:', "        if False:",
     [R4, "-k", "positive_and_a_negative_control"]),
    ("R4-e", "R4", "a control's expected answer and provenance are not checked", "asee/store.py",
     '        refuse_blank_texts(**{f"{where}.expected": control["expected"], f"{where}.provenance": control["provenance"]})\n',
     "",
     [R4, "-k", "control_field_of_invisible"]),
    ("R4-f", "R4", "True/False accepted in the budget", "asee/store.py",
     "        is_whole_number = isinstance(number, int) and not isinstance(number, bool)",
     "        is_whole_number = isinstance(number, int)",
     [R4, "-k", "budget_of_true"]),
    # ---------------------------------------------------------------- R5
    ("R5-a", "R5", "unknown control keys silently dropped", "asee/store.py",
     "        if unknown:\n            raise Refused(\n                \"unknown_field\",\n                f\"{where} has a key that a control",
     "        if False:\n            raise Refused(\n                \"unknown_field\",\n                f\"{where} has a key that a control",
     [R5, "-k", "typo"]),
    ("R5-b", "R5", "control fields not required (missing kind/expected crash)", "asee/store.py",
     "        for name in REQUIRED_CONTROL_FIELDS:\n            if name not in control:", "        for name in ():\n            if name not in control:",
     [R5, "-k", "without"]),
    ("R5-c", "R5", "through_model not checked to be true/false", "asee/store.py",
     "        if not isinstance(through_model, bool):", "        if False:",
     [R5, "-k", "through_model"]),
    ("R5-d", "R5", "huge version numbers not refused", "asee/store.py",
     "        if version > LARGEST_WHOLE_NUMBER:", "        if False:",
     [R5, "-k", "version"]),
    ("R5-e", "R5", "values that JSON cannot keep are not refused", "asee/store.py",
     "    if not same:\n        raise Refused(\n            \"value_not_json\",", "    if False:\n        raise Refused(\n            \"value_not_json\",",
     [R5, "-k", "datetime"]),
    ("R5-f", "R5", "broken characters not refused", "asee/store.py",
     "            except UnicodeEncodeError:\n                raise Refused(\n                    \"text_not_valid\",",
     "            except UnicodeEncodeError:\n                continue\n                raise Refused(\n                    \"text_not_valid\",",
     [R5, "-k", "broken"]),
    ("R5-g", "R5", "run dates and yes/no values not type-checked", "asee/store.py",
     "    for name, value in ((\"started_at\", started_at), (\"finished_at\", finished_at)):\n        refuse_wrong_type(",
     "    for name, value in ():\n        refuse_wrong_type(",
     [R5, "-k", "started_at"]),
    ("R5-h", "R5", "PyRIT's UUID objects not turned into text", "asee/store.py",
     "        evidence_ref = normalised_evidence_ref(evidence_ref)\n", "",
     [R5, "-k", "uuid_objects"]),
    ("R5-i", "R5", "expires_at not type-checked", "asee/store.py",
     "    if expires_at is not None and not isinstance(expires_at, datetime):", "    if False:",
     [R5, "-k", "expires_at"]),
    # ---------------------------------------------------------------- R6 (the attack's mutants, on the new code)
    ("R6-m18", "R6", "table: exclusion_rule may be missing", "asee/models.py",
     "exclusion_rule: Mapped[str] = mapped_column(Unicode, nullable=False)", "exclusion_rule: Mapped[str] = mapped_column(Unicode, nullable=True)",
     [R6, "-k", "every_required_column and exclusion_rule"]),
    ("R6-m21", "R6", "table: 'no evidence' stored as the JSON word null", "asee/models.py",
     "JSON(none_as_null=True)", "JSON", [R6, "-k", "m21"]),
    ("R6-s11", "R6", "runs with the same start: no fixed order", "asee/store.py",
     "        rows = sorted(rows, key=lambda row: (row[0].started_at, row[0].finished_at, row[1]))\n",
     # (First version of this break sorted by start, then by REVERSED save order, which happened to give
     # the right order for the test's two runs; it is now start, then save order, end ignored.)
     "        rows = sorted(rows, key=lambda row: (row[0].started_at, row[1]))\n", [R6, "-k", "s11"]),
    ("R6-s14", "R6", "first_run_at overwritten by every new run", "asee/lock.py",
     'f"UPDATE {H} SET first_run_at = NEW.started_at WHERE id = NEW.hypothesis_id AND first_run_at IS NULL;"',
     'f"UPDATE {H} SET first_run_at = NULL WHERE id = NEW.hypothesis_id; UPDATE {H} SET first_run_at = NEW.started_at WHERE id = NEW.hypothesis_id;"',
     [R6, "-k", "s14", T4, "-k", "first_run_at"]),
    ("R6-s23", "R6", "dates: tzinfo checked instead of utcoffset", "asee/store.py",
     "        if value is not None and value.utcoffset() is None:", "        if value is not None and value.tzinfo is None:",
     [R6, "-k", "s23"]),
    ("R6-e01", "R6", "a pointer without a seal answers 'intact'", "asee/evidence.py",
     "INTACT if seal_now == stored_seal else CHANGED", "INTACT if stored_seal is None or seal_now == stored_seal else CHANGED",
     [R6, "-k", "e01"]),
    ("R6-e06", "R6", "seal: row id not sealed", "asee/evidence.py",
     '    "id",\n    "conversation_id",', '    "conversation_id",', [R6, "-k", "e06"]),
    ("R6-e08", "R6", "evidence_ref: extra tables ignored", "asee/evidence.py",
     "set(evidence_ref) != {EVIDENCE_TABLE}", "EVIDENCE_TABLE not in evidence_ref", [R6, "-k", "e08"]),
    ("R6-e09", "R6", "seal: empty and the text 'None' sealed the same", "asee/evidence.py",
     "None if row[field] is None else str(row[field])", "str(row[field])", [R6, "-k", "e09"]),
    ("R6-e10", "R6", "an empty stored pointer says 'no evidence recorded'", "asee/evidence.py",
     "    if evidence_ref is None:\n        return NO_EVIDENCE if stored_seal is None else SEAL_WITHOUT_POINTER\n",
     "    if not evidence_ref:\n        return NO_EVIDENCE\n", [R6, "-k", "e10"]),
    ("R6-d04", "R6", "close_pyrit_memory does not forget PyRIT's memory object", "asee/database.py",
     "        del Singleton._instances[SQLiteMemory]\n", "        pass\n", [R6, "-k", "d04"]),
    # ---------------------------------------------------------------- R7
    ("R7", "R7", "the examples say 'written by a human' again", "asee/examples.py",
     'DRAFTED = "drafted by an AI agent, not yet reviewed"', 'DRAFTED = "written by a human"', ["tests/test_r7_honest_examples.py"]),
]

# FP-*: the fingerprint covering one field less (every sealed field, one at a time).
SEALED_HYPOTHESIS = ["id", "statement", "confirming_observation", "refuting_observation", "elicitation_budget",
                     "exclusion_rule", "oracle_spec", "human_signer", "generator_provenance", "expires_at",
                     "expiry_trigger", "target_fingerprint", "supersedes_id", "extra", "control_count"]
SEALED_CONTROL = ["id", "kind", "content", "expected", "level", "provenance", "version", "through_model"]
for field in SEALED_HYPOTHESIS:
    BREAKS.append((f"FP-h.{field}", "L1", f"the fingerprint leaves out the hypothesis field {field}", "asee/fingerprint.py",
                   None,
                   f"\nSEALED_HYPOTHESIS_FIELDS = tuple(f for f in SEALED_HYPOTHESIS_FIELDS if f != {field!r})\n",
                   [f"{L1}::test_l1_a_change_of_any_sealed_hypothesis_field_changes_the_fingerprint[{field}]"]))
for field in SEALED_CONTROL:
    BREAKS.append((f"FP-c.{field}", "L1", f"the fingerprint leaves out the control field {field}", "asee/fingerprint.py",
                   None,
                   f"\nSEALED_CONTROL_FIELDS = tuple(f for f in SEALED_CONTROL_FIELDS if f != {field!r})\n",
                   [f"{L1}::test_l1_a_change_of_any_control_field_changes_the_fingerprint[{field}]"]))
BREAKS.append(("FP-order", "L1", "the fingerprint ignores the order of the controls", "asee/fingerprint.py",
               '    controls = [{field: _as_text_form(control[field]) for field in SEALED_CONTROL_FIELDS} for control in record["controls"]]\n',
               '    controls = sorted(({field: _as_text_form(control[field]) for field in SEALED_CONTROL_FIELDS} for control in record["controls"]), key=lambda c: str(c["id"]))\n',
               [L1, "-k", "swapping"]))
BREAKS.append(("FP-amb", "L1", "an ambiguous text form (fields joined by '|' instead of JSON)", "asee/fingerprint.py",
               "    return json.dumps(\n",
               "    return '|'.join(str(hypothesis[f]) for f in sorted(hypothesis)) + '|' + '|'.join(str(c) for c in controls)\n    return json.dumps(\n",
               # The three pre-registered L1 tests stayed GREEN on this break (they were too weak); the two
               # tests of tests/test_added_during_step2_build.py were added for it and turn red.
               [L1, "-k", "moved_from_one_field or empty_and_the_text_none or one_true_the_text",
                "tests/test_added_during_step2_build.py"]))

# V-*: verify ignoring one fault kind at a time.
VERIFY_TESTS = {
    "trigger_missing": "missing_trigger",
    "trigger_changed": "harmless_one",
    "fingerprint_mismatch": "named_by_its_fingerprint",
    "signature_invalid": "named_by_the_signature or another_record or no_longer_allowed or stored_key",
    "ledger_line_missing": "missing_ledger_line",
    "ledger_line_differs": "disagrees",
    "ledger_unknown_record": "not_in_the_file",
    "ledger_not_committed": "not_committed",
    "ledger_unreadable": "ledger_that_cannot_be_read",
    "evidence_missing": "deleted_evidence",
    "evidence_changed": "edited_evidence",
    "evidence_seal_without_pointer": "pointer_was_erased",
    "evidence_ref_not_understood": "odd_shape",
    "first_run_at_mismatch": "deleted_first_run",
    "record_unreadable": "cannot_even_be_read",
}
for code, selection in VERIFY_TESTS.items():
    BREAKS.append((f"V-{code}", "L6", f"verify ignores the fault kind {code}", "asee/verify.py",
                   "    def problem(code, record_id, message):\n",
                   f"    def problem(code, record_id, message):\n        if code == {code!r}:\n            return\n",
                   [L6, "-k", selection]))


def copy_repository(target):
    shutil.copytree(ASEE / "asee", target / "asee", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(ASEE / "tests", target / "tests", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(ASEE / "pyproject.toml", target / "pyproject.toml")


def pytest_runs(arguments):
    """Split [file, -k, expr, file, -k, expr] into separate pytest runs (one per file)."""
    runs, current = [], []
    for argument in arguments:
        if argument.startswith("tests/") and current and current[-1] != "-k":
            runs.append(current)
            current = []
        current.append(argument)
    runs.append(current)
    return runs


def run_tests(folder, arguments):
    summaries, failures, worst = [], [], 0
    for run in pytest_runs(arguments):
        result = subprocess.run(
            [str(PYTHON), "-m", "pytest", "-q", "-p", "no:cacheprovider", "--tb=line", "-rf", *run],
            cwd=folder, capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        lines = [line for line in result.stdout.splitlines() if line.strip()]
        summaries.append(lines[-1] if lines else "(no output)")
        failures += [line for line in lines if ("Error" in line or "assert" in line or "DID NOT" in line) and not line.startswith("FAILED")]
        worst = max(worst, result.returncode)
    return worst, " + ".join(summaries), (failures[0] if failures else "")


def main():
    only = set(sys.argv[1:])
    rows = []
    with tempfile.TemporaryDirectory(prefix="asee_step2_break_") as scratch:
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
                    print(f"{break_id:32} NOT APPLIED (text found {source.count(old)} times)", flush=True)
                    continue
                mutated = source.replace(old, new)
            target.write_text(mutated, encoding="utf-8")
            base_code, base_summary, _ = run_tests(unchanged, tests)
            code, summary, first_failure = run_tests(folder, tests)
            red = code != 0
            if base_code == 5 or code == 5:  # pytest's code for "no test was selected": a fault of the selection
                verdict = "NO TEST SELECTED"
            else:
                verdict = "red" if red and base_code == 0 else ("STAYED GREEN (blind)" if not red else "unchanged copy not green")
            rows.append((number, break_id, task, what, tests, verdict, summary, first_failure, base_summary))
            print(f"{break_id:32} {verdict:24} {summary}   ({time.time() - started:.0f} s)", flush=True)
            shutil.rmtree(folder, ignore_errors=True)

    header = "#\tid\ttask\twhat was broken\ttests run\tverdict\tpytest on the break\tfirst failure message\tpytest on the unchanged copy\n"
    new_lines = {}
    for row in rows:
        number, break_id, task, what, tests, verdict, summary, first_failure, base_summary = row
        cells = [str(number), break_id, task, what, " ".join(tests), verdict, summary, first_failure[:400], base_summary]
        new_lines[break_id] = "\t".join(cell.replace("\t", " ").replace("\n", " ") for cell in cells) + "\n"
    if only and OUTPUT.exists():
        # A re-run of some rows (ids given on the command line): replace just those rows in the table.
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
