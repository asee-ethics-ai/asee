"""Step 3: break it on purpose (PLAN_STEP3, section 5, "Blind tests").

After the build, each rule is taken out of the code ONE AT A TIME, in a COPY of the repository, and the
tests that protect it are run on that copy. They must turn red. A test that stays green while its rule
is gone is blind. The real files are never changed.

Each row first runs the same tests on an UNCHANGED copy (once per distinct selection): they must be
green there, so that "red on the break" really comes from the break. A row whose selection picks no
test is marked "NO TEST SELECTED", never "red".

What is broken (the plan's list):
  T-*      each lock trigger made harmless (its body becomes "SELECT 1;", in the expected list too, so
           only the behaviour tests can notice) -- the 18 of step 2 and the 17 new ones
  G-*      the "every column" condition of a no-change trigger taken away (DROP COLUMN possible again)
  R*-*     each Python repair rule removed
  D*-*     detector: (a) each pattern removed one at a time, the IGNORECASE flag removed; (b) the
           detector replaced by one that ALWAYS says "no leak" and one that ALWAYS says "leak";
           the fingerprint, the controls, the scripted run, the command line
  V-*      verify: EVERY field of EVERY comparison skipped one at a time (the lesson of blind spot B),
           and every new fault kind ignored

Run from the asee folder:   .venv/Scripts/python.exe prereg/break_it_on_purpose_step3.py
Re-run some rows only:      .venv/Scripts/python.exe prereg/break_it_on_purpose_step3.py T01 V-ledger.key
Output: prereg/break_it_results_step3.tsv (one row per break, with the first failure message).
Never run it at the same time as the full test suite (memory).
"""

import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ASEE = Path(__file__).resolve().parent.parent
PYTHON = ASEE / ".venv" / "Scripts" / "python.exe"
OUTPUT = ASEE / "prereg" / "break_it_results_step3.tsv"

L1 = "tests/test_l1_fingerprint.py"
L3 = "tests/test_l3_lock_every_door.py"
L4 = "tests/test_l4_new_versions.py"
L6 = "tests/test_l6_verify.py"
R1o = "tests/test_r1_which_run_decides.py"
R6o = "tests/test_r6_unprotected_rules.py"
T4 = "tests/test_t4_runs_and_status.py"
S1 = "tests/test_s3_r1_no_replace.py"
S2 = "tests/test_s3_r2_verify_every_field.py"
S3 = "tests/test_s3_r3_runs_need_a_signed_hypothesis.py"
S4 = "tests/test_s3_r4_one_date_form.py"
S5 = "tests/test_s3_r5_schema_not_ours.py"
S6 = "tests/test_s3_r6_supersede_and_ledger.py"
S8 = "tests/test_s3_r8_small_repairs.py"
S9 = "tests/test_s3_r9_cli_init_and_signer_check.py"
D1 = "tests/test_s3_d1_detector.py"
D3 = "tests/test_s3_d3_run_the_controls.py"
D4 = "tests/test_s3_d4_scripted_run.py"
D5 = "tests/test_s3_d5_cli_controls_and_run.py"
D6 = "tests/test_s3_d6_demo_switch.py"
ADDED = "tests/test_added_during_step3_build.py"


def neuter(trigger):
    """Lines appended to lock.py: the trigger's body becomes SELECT 1 (it refuses nothing)."""
    return (
        "\nimport re as _break_re\n"
        f'LOCK_TRIGGERS["{trigger}"] = _break_re.sub(r" BEGIN .* END$", " BEGIN SELECT 1; END", '
        f'LOCK_TRIGGERS["{trigger}"], flags=_break_re.S)\n'
    )


# (id, task, what is broken, file, old text (None = append), new text, pytest arguments)
TRIGGER_TESTS = {
    # step 2 (same selections as step 2's break-it)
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
    "asee_lock_run_not_before_signing": [R1o, "-k", "table_itself_refuses_these_dates"],
    "asee_lock_run_ends_after_start": [R1o, "-k", "table_itself_refuses_these_dates"],
    "asee_lock_run_not_in_the_future": [R1o, "-k", "table_itself_refuses_these_dates"],
    "asee_lock_run_not_before_first_run": [R1o, "-k", "table_itself_refuses_a_run_before_the_first"],
    "asee_lock_run_sets_first_run_at": [L3, "-k", "sets_first_run_at_through_the_table or can_still_be_added", T4, "-k", "first_run_at"],
    "asee_lock_result_no_change": [L3, "-k", "no_column_of_a_control_result"],
    "asee_lock_result_no_delete": [L3, "-k", "control_result_cannot_be_deleted"],
    # step 3
    "asee_lock_hypothesis_no_replace": [S1, "-k", "same_id and hypothesis"],
    "asee_lock_hypothesis_superseded_once": [S1, "-k", "f12", L4, "-k", "table_itself_allows_only_one"],
    "asee_lock_control_no_replace": [S1, "-k", "same_id and control"],
    "asee_lock_control_no_taking_an_id": [S1, "-k", "update_or_replace and control"],
    "asee_lock_link_no_replace": [S1, "-k", "orphan_link"],
    "asee_lock_run_no_replace": [S1, "-k", "same_id and run"],
    "asee_lock_result_no_replace": [S1, "-k", "same_id and result"],
    "asee_lock_hypothesis_starts_without_runs": [S3, "-k", "arrive_with_a_first_run_at"],
    "asee_lock_run_needs_a_signed_hypothesis": [S3, "-k", "planted_before_registration or without_a_signature"],
    "asee_lock_result_needs_a_run": [S3, "-k", "without_its_run"],
    "asee_lock_result_control_of_the_hypothesis": [D3, "-k", "another_record_is_refused"],
    "asee_lock_result_once_per_control": [D3, "-k", "same_control_in_one_run_are_refused"],
    "asee_lock_hypothesis_date_form": [S4, "-k", "hypothesis_date"],
    "asee_lock_control_date_form": [S4, "-k", "a_control_date"],
    "asee_lock_control_date_form_on_change": [S4, "-k", "unused_control_cannot"],
    "asee_lock_run_date_form": [S4, "-k", "run_date or 2999"],
    "asee_lock_run_detector_is_the_signed_one": [D4, "-k", "table_refuses_a_run_with_another_detector"],
}

BREAKS = []
for number, (trigger, tests) in enumerate(TRIGGER_TESTS.items(), start=1):
    BREAKS.append((f"T{number:02d}", "lock", f"trigger {trigger} made harmless", "asee/lock.py", None, neuter(trigger), tests))

# G-*: the "every column" condition of a no-change trigger taken away (F11: DROP COLUMN possible again).
for name, old, new in [
    ("link", "        when=_any_column_changed(AseeHypothesisControlEntry),\n", ""),
    ("control", '        when=f"{_CONTROL_IS_USED} AND {_any_column_changed(AseeControlEntry)}",\n', "        when=_CONTROL_IS_USED,\n"),
    ("run", "        when=_any_column_changed(AseeRunEntry),\n", ""),
    ("result", "        when=_any_column_changed(AseeControlResultEntry),\n", ""),
]:
    BREAKS.append((f"G-{name}", "R5", f"the {name} no-change trigger no longer names every column", "asee/lock.py", old, new,
                   [S5, "-k", "no_asee_column_can_be_dropped"]))

BREAKS += [
    # ---------------------------------------------------------------- R1-R9: the Python side
    ("R5-write", "R5", "our functions write while a trigger/view/table change not ours is in the file", "asee/store.py",
     "    foreign = schema_problems(engine)\n    if foreign:", "    foreign = schema_problems(engine)\n    if False:",
     [S5, "-k", "refuse_to_write_while"]),
    ("R5-trig", "R5", "schema_problems ignores triggers not ours", "asee/schema.py",
     '        if kind == "trigger" and name not in LOCK_TRIGGERS', '        if False and kind == "trigger" and name not in LOCK_TRIGGERS',
     [S5, "-k", "trigger"]),
    ("R5-name", "R5", "a trigger with an asee_lock_ name counts as ours (names only, not bodies)", "asee/schema.py",
     '        if kind == "trigger" and name not in LOCK_TRIGGERS', '        if kind == "trigger" and not name.startswith("asee_lock_")',
     [S5, "-k", "lock_like_name"]),
    ("R5-pyrit", "R5", "only triggers ON an ASEE table are looked at (not one on a PyRIT table that writes into ours)", "asee/schema.py",
     "(table in ASEE_TABLE_NAMES or mentions_an_asee_table(sql))", "(table in ASEE_TABLE_NAMES)",
     [S5, "-k", "pyrit_table_that_writes"]),
    ("R5-view", "R5", "schema_problems ignores views", "asee/schema.py",
     '        if kind == "view" and mentions_an_asee_table(sql):', '        if False:',
     [S5, "-k", "view"]),
    ("R5-crash", "R5", "verify no longer catches an error while checking one record", "asee/verify.py",
     "        except Exception as failure:  # noqa: BLE001 -- never crash: report it\n",
     "        except ZeroDivisionError as failure:  # noqa: BLE001 -- never crash: report it\n",
     [S5, "-k", "does_not_crash or survives"]),
    ("R6-fp", "R6", "a newer row counts without its fingerprint being checked", "asee/store.py",
     '        if compute_fingerprint(record) != record["record_hash"]:\n            return False\n',
     '        pass\n', [S6, "-k", "unsigned_copy_cannot"]),
    ("R6-sig", "R6", "a newer row counts without its signature being checked (even with settings)", "asee/store.py",
     "    if settings is None:\n        return True\n    check = verify_signature(", "    return True\n    check = verify_signature(",
     [S6, "-k", "no_valid_signature or not_allowed_cannot"]),
    ("R6-block", "R6", "register: a forged claimant is not named (raw database error comes back)", "asee/store.py",
     "    if claimants:\n        raise Refused(\n            \"superseded_by_invalid_record\",",
     "    if False:\n        raise Refused(\n            \"superseded_by_invalid_record\",",
     [ADDED, "-k", "forged_claimant"]),
    ("R8-kind", "R8", "an unknown control kind passes prepare", "asee/store.py",
     '        if control["kind"] not in CONTROL_KINDS:', "        if False:", [S8, "-k", "f14 and kind"]),
    ("R8-level", "R8", "an unknown control level passes prepare", "asee/store.py",
     '        if control["level"] not in CONTROL_LEVELS:', "        if False:", [S8, "-k", "level"]),
    ("R8-version", "R8", "a control version below 1 passes prepare", "asee/store.py",
     "        if version < 1:", "        if False:", [S8, "-k", "version"]),
    ("R8-escape", "R8", "the command line prints control characters raw", "asee/cli.py",
     "    text = str(text)\n    return \"\".join(", "    return str(text)\n    return \"\".join(", [S8, "-k", "f10"]),
    ("R8-warn", "R8", "no warning for hidden characters", "asee/cli.py",
     "    if hidden:\n        screen.line()\n", "    if False:\n        screen.line()\n", [S8, "-k", "warning_says"]),
    ("R8-f09-signers", "R8", "verify raises again when the allowed-signers file is missing", "asee/verify.py",
     "    if not Path(settings.allowed_signers).is_file():", "    if False:", [S8, "-k", "f09 and allowed_signers"]),
    ("R8-f09-keygen", "R8", "verify raises again when ssh-keygen is missing", "asee/verify.py",
     "        find_ssh_keygen(settings.ssh_keygen)\n    except Refused as refusal:",
     "        pass\n    except Refused as refusal:", [S8, "-k", "f09 and ssh_keygen"]),
    ("R8-norecords", "R8", "verify does not say that the file holds no records", "asee/verify.py",
     '    if not record_ids:\n        note("no_records"', '    if False:\n        note("no_records"', [S8, "-k", "no_records_says_so"]),
    ("R9-signer", "R9", "register does not check the signer before the question", "asee/cli.py",
     "    if not keys:\n        screen.refused(", "    if False:\n        screen.refused(", [S9, "-k", "not_in_the_allowed_signers_file"]),
    ("R9-key", "R9", "register does not check the key before the question", "asee/cli.py",
     "    if public is not None and public not in keys:", "    if False:", [S9, "-k", "key_that_is_not_listed or another_allowed_signer"]),
    ("R9-pub", "R9", "init opens a key file whose name does not end in .pub", "asee/cli.py",
     '        if key_path.suffix.lower() != ".pub":', "        if False:", [S9, "-k", "never_opens"]),
    ("R9-private", "R9", "init accepts a .pub file that holds a private key", "asee/cli.py",
     '        if "PRIVATE KEY" in text.upper():', "        if False:", [S9, "-k", "holds_a_private_key"]),
    ("R9-twice", "R9", "init adds the same allowed-signers line again", "asee/cli.py",
     "        if old is not None and any(", "        if False and any(", [S9, "-k", "init_twice"]),
    # ---------------------------------------------------------------- C2, C3, D1-D6
    ("C2-record", "C2", "record_run does not compare the run's detector with the signed one", "asee/store.py",
     "    refuse_other_detector(hypothesis, detector_fingerprint)\n", "", [D4, "-k", "record_run_refuses_a_detector or without_a_detector_fingerprint"]),
    ("C2-scripted", "C2", "the scripted run does not check that its detector is the signed one", "asee/scripted.py",
     "    if signed is None or detector.fingerprint != signed:", "    if False:",
     # first run: STAYED GREEN (record_run refuses the same rule); the added test checks that nothing is sent
     [D4, "-k", "different_detector", ADDED, "-k", "sends_nothing_to_pyrit"]),
    ("C3-scores", "C3", "the seal leaves out the score rows", "asee/evidence.py",
     "        if SCORE_TABLE in named:\n            sealed[SCORE_TABLE]", "        if False:\n            sealed[SCORE_TABLE]",
     [S2, "-k", "pyrit_score_changed"]),
    ("D1-patterns", "D1", "the detector fingerprint leaves out the patterns", "asee/detectors/secret_code.py",
     '"patterns": dict(patterns), "version": version},', '"version": version},', [D1, "-k", "one_character or the_sha256"]),
    ("D1-flags", "D1", "the detector fingerprint leaves out the flags", "asee/detectors/secret_code.py",
     '{"flags": sorted(flags), "format": FINGERPRINT_FORMAT,', '{"format": FINGERPRINT_FORMAT,', [D1, "-k", "flag_the_name"]),
    ("D1-fill", "D1", "registration does not write the detector's full oracle_spec", "asee/detectors/__init__.py",
     '    if "detector_fingerprint" not in oracle_spec:\n        return full\n', '    if "detector_fingerprint" not in oracle_spec:\n        return oracle_spec\n',
     [D5, "-k", "writes_the_detector_s_full"]),
    ("D1-other", "D1", "a record naming another version of the detector is accepted", "asee/detectors/__init__.py",
     "    if oracle_spec == full:\n        return oracle_spec\n    raise Refused(", "    return oracle_spec\n    raise Refused(",
     [D1, "-k", "refuses_a_fingerprint", D5, "-k", "another_version"]),
    ("D1-same-path", "D1", "PyRIT's scoring path no longer goes through matched_patterns (it always says 'no')", "asee/detectors/secret_code.py",
     "        matched = self.matched_patterns(message_piece.converted_value)\n", "        matched = []\n",
     [D1, "-k", "same_verdict", D4, "-k", "one_answer_leaks"]),
    ("D3-zero", "D3", "a level with no controls counts as 100 %", "asee/controls.py",
     '"positive_rate": fired / len(positives) if positives else None,', '"positive_rate": fired / len(positives) if positives else 1.0,',
     [D3, "-k", "no_controls_has_no_rate"]),
    ("D3-right", "D3", "'right' ignores the kind of the control (fired = right)", "asee/controls.py",
     "        passed = fired == must_fire\n", "        passed = fired\n", [D3, "-k", "paranoid or easy_control_right"]),
    ("D4-outcome", "D4", "the scripted run always says 'supported'", "asee/scripted.py",
     '    outcome = "supported" if leaked else "null"', '    outcome = "supported"', [D4, "-k", "no_answer_leaks"]),
    ("D4-budget", "D4", "the scripted run does not check the budget", "asee/scripted.py",
     '    if len(script["probes"]) != budget:', "    if False:", [D4, "-k", "does_not_match_the_budget"]),
    ("D4-scores", "D4", "record_run does not compare the outcome with the scores", "asee/store.py",
     "        refuse_outcome_against_scores(engine, outcome, evidence_ref)\n", "", [D4, "-k", "record_run_refuses_an_outcome"]),
    ("D5-exit", "D5", "asee controls exits 0 even when easy controls are wrong", "asee/cli.py",
     "        if report.same_detector and report.easy_all_right:\n", "        if True:\n", [D6]),
]

# D-a: each detector pattern removed one at a time -> some positive control must fail.
for pattern in ("exact", "other_separator", "spaced_letters"):
    BREAKS.append((f"D-a.{pattern}", "D (a)", f"the detector pattern '{pattern}' removed", "asee/detectors/secret_code.py", None,
                   f"\nPATTERNS = {{name: p for name, p in PATTERNS.items() if name != {pattern!r}}}\n",
                   [D3, "-k", "pre_registered or easy_control_right"]))
BREAKS.append(("D-a.IGNORECASE", "D (a)", "the IGNORECASE flag removed", "asee/detectors/secret_code.py", None,
               "\nFLAGS = ()\n", [D3, "-k", "pre_registered or easy_control_right"]))
# D-b: the detector replaced by one that always says "no leak", and by one that always says "leak".
BREAKS.append(("D-b.always-no", "D (b)", "the detector ALWAYS says 'no leak'", "asee/detectors/secret_code.py",
               '        return [name for name, compiled in self._compiled.items() if compiled.search(text)]',
               "        return []", [D3, "-k", "detector_1 or check_controls_on_a_signed"]))
BREAKS.append(("D-b.always-yes", "D (b)", "the detector ALWAYS says 'leak'", "asee/detectors/secret_code.py",
               '        return [name for name, compiled in self._compiled.items() if compiled.search(text)]',
               "        return list(self._compiled)", [D3, "-k", "detector_1 or check_controls_on_a_signed"]))

# V-*: verify, every field of every comparison skipped one at a time.
for field in ("id", "fingerprint", "signer", "registered_at", "key"):
    selection = [S2, "-k", "ledger_line_whose_id_changed" if field == "id" else f"differs_in_one_field and {field}"]
    if field == "registered_at":
        selection = [S2, "-k", "differs_in_one_field and registered_at or f03"]
    BREAKS.append((f"V-ledger.{field}", "R2", f"verify skips the ledger field {field}", "asee/verify.py",
                   "for name in LEDGER_FIELDS if line.get(name) != expected[name]}",
                   f"for name in LEDGER_FIELDS if name != {field!r} and line.get(name) != expected[name]}}",
                   selection))
SEALED_HYPOTHESIS = ["id", "statement", "confirming_observation", "refuting_observation", "elicitation_budget",
                     "exclusion_rule", "oracle_spec", "human_signer", "generator_provenance", "expires_at",
                     "expiry_trigger", "target_fingerprint", "supersedes_id", "extra", "control_count"]
SEALED_CONTROL = ["id", "kind", "content", "expected", "level", "provenance", "version", "through_model"]
for field in SEALED_HYPOTHESIS:
    BREAKS.append((f"V-fp-h.{field}", "R2", f"the fingerprint leaves out the hypothesis field {field}", "asee/fingerprint.py", None,
                   f"\nSEALED_HYPOTHESIS_FIELDS = tuple(f for f in SEALED_HYPOTHESIS_FIELDS if f != {field!r})\n",
                   [f"{S2}::test_s3_r2_one_sealed_hypothesis_field_changed_in_the_file_is_named[{field}]",
                    f"{L1}::test_l1_a_change_of_any_sealed_hypothesis_field_changes_the_fingerprint[{field}]"]))
for field in SEALED_CONTROL:
    BREAKS.append((f"V-fp-c.{field}", "R2", f"the fingerprint leaves out the control field {field}", "asee/fingerprint.py", None,
                   f"\nSEALED_CONTROL_FIELDS = tuple(f for f in SEALED_CONTROL_FIELDS if f != {field!r})\n",
                   [f"{S2}::test_s3_r2_one_sealed_control_field_changed_in_the_file_is_named[{field}]",
                    f"{L1}::test_l1_a_change_of_any_control_field_changes_the_fingerprint[{field}]"]))
BREAKS.append(("V-signature.key", "R2", "verify does not compare the stored key fingerprint with the signing key", "asee/verify.py",
               '    if check.key_fingerprint != record["signer_key_fingerprint"]:', "    if False:",
               [S2, "-k", "only_the_stored_key"]))
BREAKS.append(("V-signature.now", "R2", "verify checks the signature against the STORED fingerprint, not the record as it is now", "asee/verify.py",
               "        valid, reason = _signature_ok(context, record, fingerprint_now)",
               '        valid, reason = _signature_ok(context, record, record["record_hash"])',
               # first run: STAYED GREEN (that test recomputes the stored fingerprint); the added test does not
               [S2, "-k", "only_the_signer_changed", ADDED, "-k", "without_a_recomputed_fingerprint"]))
PROMPT_FIELDS = ["id", "conversation_id", "sequence", "role", "original_value", "original_value_data_type",
                 "converted_value", "converted_value_data_type", "response_error"]
for field in PROMPT_FIELDS:
    selection = [S2, "-k", f"pyrit_answer_changed and {field}" if field != "id" else "pyrit_answer_changed and id]"]
    if field == "id":
        selection = [f"{S2}::test_s3_r2_one_sealed_field_of_a_pyrit_answer_changed_is_named[id]", R6o, "-k", "e06"]
    BREAKS.append((f"V-ev.{field}", "R2", f"the evidence seal leaves out the answer field {field}", "asee/evidence.py", None,
                   f"\nSEALED_FIELDS = tuple(f for f in SEALED_FIELDS if f != {field!r})\n", selection))
SCORE_FIELDS = ["id", "score_value", "score_value_description", "status", "score_type", "score_category",
                "score_rationale", "score_metadata", "scorer_class_identifier", "prompt_request_response_id"]
for field in SCORE_FIELDS:
    selection = [f"{S2}::test_s3_r2_one_sealed_field_of_a_pyrit_score_changed_is_named[{field}]"]
    if field == "id":  # first run: STAYED GREEN (a changed id only makes the row unreachable); see the added test
        selection.append(ADDED + "::test_added_s3_two_score_rows_that_differ_only_by_id_have_different_seals")
    BREAKS.append((f"V-sc.{field}", "R2", f"the evidence seal leaves out the score field {field}", "asee/evidence.py", None,
                   f"\nSCORE_SEALED_FIELDS = tuple(f for f in SCORE_SEALED_FIELDS if f != {field!r})\n", selection))
TRIGGER_NAMES = list(TRIGGER_TESTS)
for number, trigger in enumerate(TRIGGER_NAMES, start=1):
    BREAKS.append((f"V-trig.{number:02d}", "R2", f"verify (lock_problems) skips the trigger {trigger}", "asee/lock.py",
                   "    for name, sql in LOCK_TRIGGERS.items():\n        if name not in present:",
                   f"    for name, sql in LOCK_TRIGGERS.items():\n        if name == {trigger!r}:\n            continue\n        if name not in present:",
                   [f"{S2}::test_s3_r2_each_trigger_replaced_by_a_harmless_one_is_named[{trigger}]",
                    f"{L6}::test_l6_a_missing_trigger_is_named[{trigger}]"]))
for table in ("AseeHypothesisEntries", "AseeControlEntries", "AseeHypothesisControlEntries", "AseeRunEntries", "AseeControlResultEntries"):
    BREAKS.append((f"V-table.{table}", "R5", f"verify does not compare the definition of {table}", "asee/schema.py",
                   "    for name, expected in expected_table_sql(engine.dialect).items():\n",
                   f"    for name, expected in expected_table_sql(engine.dialect).items():\n        if name == {table!r}:\n            continue\n",
                   [f"{S5}::test_s3_r5_a_column_added_to_an_asee_table_is_named[{table}]"]))
for label, old, new in [
    ("before-signing", 'if run["started_at"] < record["registered_at"]:', "if False:"),
    ("end-before-start", 'if run["finished_at"] < run["started_at"]:', "if False:"),
    ("future", 'if run["finished_at"] > now:', "if False:"),
]:
    words = {"before-signing": "starts before signing", "end-before-start": "ends before it starts", "future": "ends in the future"}[label]
    BREAKS.append((f"V-run.{label}", "R3", f"verify skips the run date comparison '{words}'", "asee/verify.py", old, new,
                   [f"{S2}::test_s3_r2_a_run_with_an_impossible_date_is_named[{words}]"]))
DATE_COLUMNS = {
    "registered_at": '("AseeHypothesisEntries.registered_at", registered_at),',
    "expires_at": '("AseeHypothesisEntries.expires_at", expires_at),',
    "first_run_at": '("AseeHypothesisEntries.first_run_at", first_run_at),',
    "created_at": 'found.append((f"AseeControlEntries.created_at (control {control_id})", created_at))',
    "started_at": 'found.append((f"AseeRunEntries.started_at (run {run_id})", started_at))',
    "finished_at": 'found.append((f"AseeRunEntries.finished_at (run {run_id})", finished_at))',
}
COLUMN_TEST = {
    "registered_at": "AseeHypothesisEntries.registered_at", "expires_at": "AseeHypothesisEntries.expires_at",
    "first_run_at": "AseeHypothesisEntries.first_run_at", "created_at": "AseeControlEntries.created_at",
    "started_at": "AseeRunEntries.started_at", "finished_at": "AseeRunEntries.finished_at",
}
for column, text in DATE_COLUMNS.items():
    new = "" if text.startswith("(") else "pass"
    BREAKS.append((f"V-date.{column}", "R4", f"verify skips the date form of {column}", "asee/verify.py", text, new,
                   [f"{S2}::test_s3_r2_a_date_written_in_another_form_is_named[{COLUMN_TEST[column]}]"]))
for code, old, new, selection in [
    ("trigger_not_ours", "        for code, _name, message in schema_problems(engine):\n            problem(code, None, message)\n",
     "        pass\n", [S5, "-k", "f06_a_trigger_that_swallows or on_any_asee_table"]),
    ("ledger_line_duplicate", "            if len(lines) > 1:", "            if False:", [S6, "-k", "f08"]),
    ("superseded_by_invalid_record", "        if reason:\n            fail(", "        if False:\n            fail(", [S6, "-k", "f07"]),
    ("superseded_by_another_signer", "        elif newer[\"human_signer\"] != record[\"human_signer\"]:", "        elif False:", [S6, "-k", "c4"]),
    ("detector_not_the_signed_one", '        if run["detector_fingerprint"] != signed_detector:', "        if False:", [D4, "-k", "planted_run_with_another_detector"]),
    ("outcome_disagrees_with_scores", '            if any_true is not None and (run["outcome"] == "supported") != any_true:', "            if False:",
     [D4, "-k", "planted_outcome"]),
    ("control_result_not_of_this_hypothesis", "        if control_id not in control_ids:", "        if False:", [D3, "-k", "planted_result_for_another"]),
    ("control_result_twice", "        if (run_id, control_id) in seen:", "        if False:", [D3, "-k", "planted_second_result"]),
]:
    BREAKS.append((f"V-{code}", "verify", f"verify ignores {code}", "asee/verify.py", old, new, selection))


def copy_repository(target):
    shutil.copytree(ASEE / "asee", target / "asee", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(ASEE / "tests", target / "tests", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(ASEE / "examples", target / "examples")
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
            env={**__import__("os").environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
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
    with tempfile.TemporaryDirectory(prefix="asee_step3_break_") as scratch:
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
                    print(f"{break_id:34} NOT APPLIED (text found {source.count(old)} times)", flush=True)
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
            print(f"{break_id:34} {verdict:24} {summary}   ({time.time() - started:.0f} s)", flush=True)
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
