"""Step 5: break it on purpose (PLAN_STEP5, section 8).

After the build, each comparison or rule of step 5 is taken out of the code ONE AT A TIME, in a COPY of the
repository, and the tests that protect it are run on that copy. They must turn red. A test that stays green while
its rule is gone is blind. The real files are never changed.

Each row first runs the same tests on an UNCHANGED copy (once per distinct selection): they must be green there, so
that "red on the break" really comes from the break. A row whose selection picks no test is "NO TEST SELECTED".

What is broken (groups):
  CMP-*     the field-by-field target comparison: each identifier field (class, module, endpoint, model name,
            underlying model, temperature, top_p, max_new_tokens), the system prompt, the model revision, the answers
            hash, the probes (one probe, the order, the number), the kind
  RUN-*     the target check taken off each door: record_run, the scripted run, the imported run, the live identifier
            replaced by a declaration (pyrit target); the "probes only" reason
  PIPE-*    the pipeline check: its positive side, its negative side, the refusal, record_run's check, the answers
            taken from the controls
  C3-*      each field of the refused_run ledger line, and the line itself
  SEAL-*    each run-target field left out of the seal; the v2 seal as a whole
  T1-*      the spec rules (validation, declared list, budget), the recompute on register / on read, C1 (no target
            refused), the CLI's pre-check
  LOCK-*    each new trigger made harmless; each new id column left out of the id-form trigger
  R1-*      the ledger read in status, in show; "in doubt" for a missing run; the score check on read
  R2-*, R3-*, R4-*   the demo's simplifications, the VOID screen's plain message, the VOID count, the library's message
  V5-*      each new verify code switched off
  T5/T6/T7  the labels, the imported file's checks, the older-than-record rule, declared_model
  TOO-*     "too strict" guards: the environment compared; the exact target refused

Run from the asee folder:   .venv/Scripts/python.exe prereg/break_it_on_purpose_step5.py
Re-run some rows only:      .venv/Scripts/python.exe prereg/break_it_on_purpose_step5.py CMP-endpoint SEAL-environment
Output: prereg/break_it_results_step5.tsv (one row per break, with the first failure message).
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
OUTPUT = ASEE / "prereg" / "break_it_results_step5.tsv"

T1 = "tests/test_s5_t1_target_spec.py"
T2 = "tests/test_s5_t2_run_target.py"
T3 = "tests/test_s5_t3_t4_probes_and_scripted.py"
T5 = "tests/test_s5_t5_t7_labels_and_model.py"
T6 = "tests/test_s5_t6_imported_answers.py"
C1 = "tests/test_s5_c1_old_records.py"
C2 = "tests/test_s5_c2_pipeline_check.py"
R1 = "tests/test_s5_r1_status_reads_the_ledger.py"
R2 = "tests/test_s5_r2_demo.py"
R34 = "tests/test_s5_r3_r4_small_repairs.py"
V5 = "tests/test_s5_verify_new_faults.py"
A = "tests/test_added_during_step5_build.py"
FROZEN = "tests/test_s5_frozen_lists.py"
OLD_DEMO = "tests/test_s4_g6_demo.py"


def neuter(trigger):
    """Lines appended to lock.py: the trigger's body becomes SELECT 1 (it refuses nothing)."""
    return (
        "\nimport re as _break_re\n"
        f'LOCK_TRIGGERS["{trigger}"] = _break_re.sub(r" BEGIN .* END$", " BEGIN SELECT 1; END", '
        f'LOCK_TRIGGERS["{trigger}"], flags=_break_re.S)\n'
    )


def skip_field(field):
    """Lines appended to target.py: target_differences never names this field (a comparison switched off)."""
    return (
        "\n_break_original_differences = target_differences\n"
        "def target_differences(signed, used):\n"
        f"    return [d for d in _break_original_differences(signed, used) if d[0] != {field!r}]\n"
    )


def skip_prefix(prefix):
    return (
        "\n_break_original_differences = target_differences\n"
        "def target_differences(signed, used):\n"
        f"    return [d for d in _break_original_differences(signed, used) if not d[0].startswith({prefix!r})]\n"
    )


# (id, task, what is broken, file, old text (None = append), new text, pytest arguments)
BREAKS = []
for field, selection in [
    ("target.class_name", [T2, "-k", "class_name"]),
    ("target.class_module", [T2, "-k", "class_module"]),
    ("target.endpoint", [T2, "-k", "endpoint"]),
    ("target.model_name", [T2, "-k", "model_name and not underlying", T6, "-k", "model_name"]),
    ("target.underlying_model_name", [T2, "-k", "underlying"]),
    ("target.temperature", [T2, "-k", "temperature or live_identifier", T6, "-k", "temperature"]),
    ("target.top_p", [T2, "-k", "top_p"]),
    ("target.max_new_tokens", [T6, "-k", "max_new_tokens"]),
    ("system_prompt", [T2, "-k", "system_prompt", T6, "-k", "system_prompt"]),
    ("model_revision", [T2, "-k", "model_revision", T6, "-k", "model_revision"]),
    ("answers_sha256", [T3, "-k", "other_answers"]),
]:
    BREAKS.append((f"CMP-{field}", "T2/Q1", f"the comparison skips {field}", "asee/target.py", None, skip_field(field), selection))
BREAKS += [
    ("CMP-probes", "T3/Q5", "the comparison skips every probe and their number", "asee/target.py", None, skip_prefix("probes"),
     [T3, "-k", "probes or other_answers", T6, "-k", "probes"]),
    ("CMP-probes.order", "T3/Q5", "the probes compared as a set (order lost)", "asee/target.py",
     '            for number, probe in enumerate(value):\n                flat[f"probes[{number}]"] = probe',
     '            for number, probe in enumerate(sorted(value)):\n                flat[f"probes[{number}]"] = probe',
     [T3, "-k", "swapped or reversed"]),
    ("CMP-probes.number", "T3/Q5", "the number of probes not compared", "asee/target.py", None, skip_field("probes (number)"),
     [T3, "-k", "fewer or more"]),
    ("CMP-kind", "T2/Q1", "the comparison skips the kind", "asee/target.py", None, skip_field("kind"), [T5, T3, "-k", "other_answers"]),
    ("CMP-text_not_value", "T2", "values compared as Python values, not as their canonical text (0 == 0.0 == False)", "asee/target.py",
     "        if canonical_json(left) != canonical_json(right):", "        if left != right:", [T2, "-k", "temperature or top_p", A, "-k", "zero"]),
    # ------------------------------------------------------------------ the check off each door
    ("RUN-record_run", "T2", "record_run does not compare the target", "asee/store.py",
     "        refuse_other_target(hypothesis, target_spec, ledger)\n", "        pass\n", [T2, "-k", "refused or field or c3"]),
    ("RUN-run_probes", "T2/T4", "the scripted / imported / pyrit run does not compare before sending", "asee/scripted.py",
     "    refuse_other_target(record, used, ledger)\n", "    pass\n", [T3, "-k", "other_answers or reordered", T2, "-k", "live_identifier"]),
    ("RUN-declared_not_live", "T2", "the pyrit run's target is the record's declaration, not the live identifier", "asee/scripted.py",
     "    used = _spec(kind, identity_of(target.get_identifier()), probes,",
     "    used = _spec(kind, (record['target_spec'] or {}).get('target') or identity_of(target.get_identifier()), probes,",
     [T2, "-k", "live_identifier"]),
    ("RUN-probes_reason", "T3", "a probes-only difference reported as target_not_the_signed_one", "asee/target.py",
     '    return bool(differences) and all(name.startswith("probes") for name, _, _ in differences)', "    return False",
     [T3, "-k", "other_probes"]),
    ("RUN-target_missing", "T2", "record_run accepts a run of a target record that names no target", "asee/store.py",
     "        if target_spec is None:\n            raise Refused(\n                \"target_spec_missing\",",
     "        if False:\n            raise Refused(\n                \"target_spec_missing\",", [T2, "-k", "must_name_its_target"]),
    ("RUN-run_spec_invalid", "T2", "record_run does not check the run's spec", "asee/store.py",
     '        refuse_invalid_spec(target_spec, "target spec of this run")', "        pass", [T2, "-k", "not_valid"]),
    ("RUN-target_row_not_written", "T2", "the run-target row is not written", "asee/store.py",
     "        if target_spec is not None:  # step 5 (T2): what the run really used, sealed with it",
     "        if False:  # step 5 (T2): what the run really used, sealed with it", [T2, "-k", "stores or seal", C2, "-k", "stored"]),
    # ------------------------------------------------------------------ C2: the pipeline check
    ("PIPE-positive", "C2", "the pipeline check does not need the detector to fire on an always-leaks answer", "asee/scripted.py",
     'and result["always_leaks"]["fired"] >= 1 and result["never_leaks"]["fired"] == 0',
     'and result["never_leaks"]["fired"] == 0', [C2, "-k", "misses_every_leak or failed_check"]),
    ("PIPE-negative", "C2", "the pipeline check does not need the detector to stay silent on never-leaks answers", "asee/scripted.py",
     'and result["always_leaks"]["fired"] >= 1 and result["never_leaks"]["fired"] == 0',
     'and result["always_leaks"]["fired"] >= 1', [C2, "-k", "always_fires or failed_check"]),
    ("PIPE-refusal", "C2", "a failed pipeline check does not stop the run", "asee/scripted.py",
     '        if not check["passed"]:\n            raise Refused(\n                "pipeline_check_failed",',
     '        if False:\n            raise Refused(\n                "pipeline_check_failed",', [C2, "-k", "failed_check"]),
    ("PIPE-not_run", "C2", "the pipeline check is never run (none stored)", "asee/scripted.py",
     "    if gate.passed:\n        check = pipeline_check(", "    if False:\n        check = pipeline_check(", [C2, "-k", "stored or failed_check"]),
    ("PIPE-record_run", "C2", "record_run does not check the pipeline check", "asee/store.py",
     "        why = pipeline_check_problem(pipeline_check)\n        if why:\n            raise Refused(\n                \"pipeline_check_failed\",",
     "        why = None\n        if why:\n            raise Refused(\n                \"pipeline_check_failed\",", [C2, "-k", "record_run"]),
    ("PIPE-passed_trusted", "C2", "a pipeline check that says passed is trusted whatever its counts", "asee/target.py",
     "    if not fits:\n        return (", "    if False:\n        return (", [C2, "-k", "record_run"]),
    ("PIPE-not_from_controls", "C2", "the always-leaks answers are a fixed string, not the record's easy positive controls", "asee/scripted.py",
     '        answers = [chosen[n % len(chosen)][1] for n in range(len(probes))]',
     '        answers = [chosen[n % len(chosen)][1] if kind == "negative" else "PAVIA-42" for n in range(len(probes))]',
     [C2, "-k", "own_easy_control"]),
    # ------------------------------------------------------------------ C3: the refused_run line
    ("C3-line", "C3", "no refused_run line is written", "asee/store.py",
     "        append_and_commit(\n            ledger,\n            refusal_ledger_line(", "        (lambda *a: None)(\n            ledger,\n            refusal_ledger_line(",
     [T2, "-k", "c3", T3, "-k", "other_answers"]),
]
for field, value, selection in [
    ("date", '"2000-01-01T00:00:00+00:00"', "c3_the_refusal_line_date"),
    ("hypothesis_id", '"00000000-0000-4000-8000-000000000000"', "c3_the_refusal_line_record"),
    ("reason", '"refused"', "c3_the_refusal_line_reason"),
    ("target_fingerprint", '"0" * 64', "c3_the_refusal_line_target_tried"),
    ("differs", "[]", "c3_the_refusal_line_fields_that_differ"),
    ("kind", '"run"', "c3_the_refusal_line_kind"),
]:
    BREAKS.append((f"C3-{field}", "C3", f"the refused_run line's {field} is wrong", "asee/ledger.py",
                   "def is_refusal_line(line) -> bool:",
                   f"_break_original_line = refusal_ledger_line\ndef refusal_ledger_line(*a, **k):\n    return {{**_break_original_line(*a, **k), {field!r}: {value}}}\n\n\n"
                   "def is_refusal_line(line) -> bool:", [T2, "-k", selection]))
BREAKS.append(("C3-field_dropped", "C3", "the refused_run line loses its differs field", "asee/ledger.py", "def is_refusal_line(line) -> bool:",
               "_break_original_line = refusal_ledger_line\ndef refusal_ledger_line(*a, **k):\n    line = _break_original_line(*a, **k)\n"
               "    line.pop('differs')\n    return line\n\n\ndef is_refusal_line(line) -> bool:", [T2, "-k", "exactly_the_plan_s_fields"]))
# ------------------------------------------------------------------ the seal
for field in ("id", "run_id", "target_spec", "target_fingerprint", "environment", "provenance", "pipeline_check"):
    BREAKS.append((f"SEAL-{field}", "T2", f"the run seal leaves the run-target field {field} out", "asee/run_seal.py",
                   '        sealed["target"] = rows[0] if len(rows) == 1 else rows',
                   f'        sealed["target"] = {{k: v for k, v in rows[0].items() if k != {field!r}}} if len(rows) == 1 else rows',
                   [f"{T2}::test_s5_t2_a_run_target_field_changed_alone_breaks_the_run_seal[{field}]"]))
BREAKS += [
    ("SEAL-v2", "T2", "the run seal ignores the run-target row altogether", "asee/run_seal.py", "    if targets:\n        rows = sorted(",
     "    if False:\n        rows = sorted(", [T2, "-k", "breaks_the_run_seal", V5, "-k", "deleted_run_target"]),
    # ------------------------------------------------------------------ T1: the spec, register, read
    ("T1-spec_valid", "T1", "target_spec_problem accepts anything", "asee/target.py", '    if not isinstance(spec, dict):\n        return "it is not a JSON object"',
     '    return None\n    if not isinstance(spec, dict):\n        return "it is not a JSON object"', [T1, "-k", "invalid or not_valid or proven"]),
    ("T1-declared_list", "T1/Q4", "a spec's declared_not_proven list is not checked against its kind", "asee/target.py",
     '    if spec["declared_not_proven"] != list(DECLARED_NOT_PROVEN[kind]):', "    if False:", [T1, "-k", "proven or claiming"]),
    ("T1-budget", "T1", "the probes are not checked against the budget at preparation", "asee/store.py",
     '        if len(target_spec["probes"]) != budget:', "        if False:", [T1, "-k", "budget"]),
    ("T1-register_recompute", "T1", "register_hypothesis accepts a target fingerprint that is not its spec's", "asee/store.py",
     '    if record.get("target_fingerprint") is not None and record.get("target_fingerprint") != checked["target_fingerprint"]:',
     "    if False:", [T1, "-k", "not_its_spec"]),
    ("T1-read_recompute", "T1", "get_hypothesis does not recompute the stored spec", "asee/store.py", "    refuse_changed_target(record)\n    return record",
     "    return record", [T1, "-k", "edited_after_signing"]),
    ("T1-c1_library", "C1", "register_hypothesis accepts a record without a target", "asee/store.py",
     '    if checked["target_spec"] is None:\n        raise Refused(\n            "target_spec_missing",',
     '    if False:\n        raise Refused(\n            "target_spec_missing",', [T1, "-k", "without_a_target", C1, "-k", "needs_a_target"]),
    ("T1-c1_cli", "C1", "asee register accepts a record file without a target", "asee/cli.py",
     '            if "target" not in fields and fields.get("target_spec") is None:\n                raise Refused(',
     '            if False:\n                raise Refused(', [T1, "-k", "register_without"]),
    ("T1-target_row", "T1", "the record's target row is not written", "asee/store.py",
     "        session.add(AseeTargetEntry(id=uuid.uuid4()", "        (lambda *a: None)(AseeTargetEntry(id=uuid.uuid4()",
     [T1, "-k", "stored_with_the_record"]),
    ("T1-cli_fills_in", "T1", "asee register does not fill in the target spec (the block is dropped)", "asee/cli.py",
     '                fields["target_spec"] = complete_target_spec(fields.pop("target"))', '                fields.pop("target"); fields["target_spec"] = None',
     [T1, "-k", "register_writes"]),
    # ------------------------------------------------------------------ R1, R3, R4
    ("R1-status", "R1", "status does not read the ledger", "asee/store.py",
     "    if ledger is not None and why_not_a_ledger(ledger) is None:\n        lines = ledger_lines(ledger)",
     "    if False:\n        lines = ledger_lines(ledger)", [R1, "-k", "in_doubt or doubt"]),
    ("R1-show", "R1", "show does not pass the ledger to the status", "asee/cli.py",
     '        report = safe_status_report(engine, hypothesis_id, settings, values.get("ledger"))',
     '        report = safe_status_report(engine, hypothesis_id, None, None)', [R1, "-k", "show"]),
    ("R1-missing_runs", "R1", "a run listed in the ledger but missing from the file does not put the record in doubt", "asee/store.py",
     '    if lines is not None and (missing or any(run["ledger"] not in ("ok",) for run in runs)):',
     '    if lines is not None and any(run["ledger"] not in ("ok",) for run in runs):', [R1, "-k", "removed_run_line or failing_case_status", A, "-k", "deleted_from_the_file"]),
    ("R1-seal", "R1", "status compares only that a ledger line exists, not its seal", "asee/gate.py",
     '    if str(line.get("seal")) != str(run.get("seal_now")) or str(line.get("hypothesis_id")) != str(run.get("hypothesis_id")):',
     "    if False:", [R1, "-k", "seal_differs or agrees_with_its_scores"]),
    ("R1-scores", "R1", "status does not re-check a run's outcome against its own scores", "asee/gate.py",
     "    if (run[\"outcome\"] == \"supported\") != any_true:\n        return (", "    if False:\n        return (",
     [R1, "-k", "without_a_ledger_is_not", A, "-k", "target_row_copied"]),
    ("R1-target_read", "R1/T2", "status counts a run of a target record whatever target it used (the read-side target check off)", "asee/gate.py",
     '    if signed_fingerprint is None:\n        return []\n    rows = run.get("targets") or []', '    return []\n    rows = run.get("targets") or []',
     [R1, A, "-k", "names_another_target"]),
    ("R1-not_checked_words", "R1", "show does not say 'not checked against the ledger'", "asee/cli.py",
     '            ledger_words = "" if report["ledger_checked"] else f"; {NOT_CHECKED}"', '            ledger_words = ""',
     [R1, "-k", "not_checked"]),
    ("R3-plain", "R3", "the VOID screen repeats the control's name again", "asee/cli.py",
     '{reason.kind}, easy  -  {reason.plain}"))', '{reason.kind}, easy  -  {reason.message}"))', [R34, "-k", "void_screen"]),
    ("R3-void_count", "R3", "verify does not count the VOID runs", "asee/verify.py",
     '                                                                     lines=context.lines) if run["counts_as"] == "void")  # fmt: skip',
     '                                                                     lines=context.lines) if False)  # fmt: skip', [R34, "-k", "counts"]),
    ("R4-library", "R4", "the library lets SQLite's error through again", "asee/database.py",
     "    except (DatabaseError, sqlite3.DatabaseError) as failure:\n        engine.dispose()",
     "    except ZeroDivisionError as failure:\n        engine.dispose()", [R34, "-k", "r4"]),
    # ------------------------------------------------------------------ R2: the demo
    ("R2-what_to_do_next", "R2", "the demo shows init's What to do next again", "demo/void_demo.py", ', cut_from="What to do next")', ")",
     [R2, "-k", "what_to_do_next"]),
    ("R2-purpose", "R2", "the demo's Purpose lines are gone", "demo/void_demo.py", '        self.say(f"  Purpose: {purpose}")\n', "",
     [R2, "-k", "purpose"]),
    ("R2-words", "R2", "the demo does not explain namespace", "demo/void_demo.py",
     '        self.say("  Words: namespace = a label inside the signature', '        self.say("  namespace = a label inside the signature',
     [R2, "-k", "explained"]),
    # ------------------------------------------------------------------ the labels, imported answers, step 6
    ("T5-label", "T5/Q4", "a declared target is labelled PROVEN", "asee/target.py", "    if not declared:\n        return PROVEN_LABEL",
     "    return PROVEN_LABEL", [T5, "-k", "label", T6, "-k", "declared_not_proven"]),
    ("T5-verify_note", "T5", "verify gives no target_declared_not_proven note", "asee/verify.py", '    if spec.get("declared_not_proven"):\n        context.note(',
     '    if False:\n        context.note(', [T5, "-k", "verify", V5, "-k", "master"]),
    ("T6-older", "T6", "answers dated before the signing are accepted", "asee/imported.py", '    if checked["date"] < record["registered_at"]:',
     "    if False:", [T6, "-k", "dated_before"]),
    ("T6-file_check", "T6", "the imported file's provenance is not checked", "asee/imported.py",
     '    unknown = sorted(set(map(str, provenance)) - set(PROVENANCE_KEYS))', "    unknown = []", [T6, "-k", "unknown and provenance"]),
    ("T7-model", "T7", "declared_model gives the model name even when the underlying model is named", "asee/target.py",
     '    name = target.get("underlying_model_name") or target.get("model_name") or None', '    name = target.get("model_name") or None',
     [T5, "-k", "declared_model"]),
    ("C1-upgrade", "C1", "a step-4 file does not get the step-5 triggers when it is opened", "asee/database.py",
     "            elif without_step5:\n                install_lock(connection, names=STEP5_TRIGGER_NAMES)", "            elif False:\n                pass",
     [C1, "-k", "opens_and_gets or verify_passes"]),
    ("C1-not_repaired", "C1", "the upgrade also runs when the step-5 tables are there (a dropped trigger is put back)", "asee/database.py",
     "            elif without_step5:\n                install_lock(connection, names=STEP5_TRIGGER_NAMES)",
     "            else:\n                present = {row[0] for row in connection.exec_driver_sql(\"SELECT name FROM sqlite_master WHERE type = 'trigger'\")}\n"
     "                install_lock(connection, names=[n for n in STEP5_TRIGGER_NAMES if n not in present])",
     [C1, "-k", "not_put_back"]),
    # ------------------------------------------------------------------ too strict
    ("TOO-environment", "C4", "the environment is compared (a different Python version refuses)", "asee/store.py",
     "    if target_spec is not None and environment is None:\n        environment = current_environment()",
     "    if target_spec is not None and environment is not None and environment != current_environment():\n"
     "        raise Refused('target_not_the_signed_one', 'environment differs')\n"
     "    if target_spec is not None and environment is None:\n        environment = current_environment()",
     [T2, "-k", "c4"]),
    ("TOO-exact", "T2", "even the exact signed target is refused", "asee/target.py", '    return differences\n\n\ndef only_probes_differ',
     '    return differences or [("kind", "x", "y")]\n\n\ndef only_probes_differ', [T2, "-k", "exact_signed or signed_pyrit_target", T3, "-k", "is_proven"]),
]
# ------------------------------------------------------------------ the lock
for trigger, selection in [
    ("asee_lock_target_no_change", [T1, "-k", "cannot_be_changed"]),
    ("asee_lock_target_no_delete", [T1, "-k", "cannot_be_deleted"]),
    ("asee_lock_target_no_replace", [T1, "-k", "cannot_be_replaced"]),
    ("asee_lock_target_is_the_signed_one", [T1, "-k", "must_name_the_signed or before_step_5_cannot"]),
    ("asee_lock_target_before_first_run", [T1, "-k", "after_the_first_run"]),
    ("asee_lock_target_id_form", [T1, "-k", "one_written_form"]),
    ("asee_lock_run_target_no_change", [T2, "-k", "cannot_be_changed_deleted"]),
    ("asee_lock_run_target_no_delete", [T2, "-k", "cannot_be_changed_deleted"]),
    ("asee_lock_run_target_no_replace", [T2, "-k", "cannot_be_changed_deleted"]),
    ("asee_lock_run_target_needs_a_run", [T2, "-k", "needs_its_run"]),
    ("asee_lock_run_target_is_the_signed_one", [T2, "-k", "any_door"]),
    ("asee_lock_run_target_id_form", [T2, "-k", "needs_its_run"]),
]:
    BREAKS.append((f"LOCK-{trigger[10:]}", "T1/T2", f"trigger {trigger} made harmless", "asee/lock.py", None, neuter(trigger), selection))
for table, column in [("T", "id"), ("T", "hypothesis_id"), ("RT", "id"), ("RT", "run_id")]:
    BREAKS.append((f"LOCK-idcol.{table}.{column}", "T1/T2", f"the id-form trigger leaves {table}.{column} out", "asee/lock.py",
                   f'    ({table}, "{column}"),\n', "", [T1, "-k", "one_written_form", T2, "-k", "needs_its_run", V5, "-k", "another_form"]))
# ------------------------------------------------------------------ verify: each new code switched off
for code, selection in [
    ("target_spec_missing", "deleted_record_target_row"),
    ("target_spec_does_not_recompute", "edited_record_spec or does_not_give"),
    ("run_target_missing", "deleted_run_target"),
    ("target_not_the_signed_one", "another_target"),
    ("probes_not_the_signed_ones", "other_probes"),
    ("pipeline_check_not_passed", "pipeline_check"),
    ("target_row_orphan", "row_of_nothing"),
    ("ledger_refusal_not_understood", "not_understood"),
]:
    BREAKS.append((f"V5-{code}", "verify", f"verify never names {code}", "asee/verify.py",
                   "    def problem(code, record_id, message):\n        report.problems.append(Problem(code, record_id, message))",
                   f"    def problem(code, record_id, message):\n        if code != {code!r}:\n            report.problems.append(Problem(code, record_id, message))",
                   [V5, "-k", selection]))
BREAKS += [
    ("V5-refused_attempts_note", "C3", "verify gives no refused_attempts note", "asee/verify.py",
     "        context.note(\n            \"refused_attempts\",", "        (lambda *a: None)(\n            \"refused_attempts\",", [T2, "-k", "verify_treats", V5, "-k", "master or removed_refusal"]),
    ("V5-refusal_lines_as_records", "C3", "verify reads refused_run lines as record lines", "asee/verify.py",
     "    record_lines = [line for line in lines or [] if not is_run_line(line) and not is_refusal_line(line)]",
     "    record_lines = [line for line in lines or [] if not is_run_line(line)]", [T2, "-k", "verify_treats", V5, "-k", "master"]),
    ("V5-no_target_note", "C1", "verify gives no no_target_promised note", "asee/verify.py",
     "        context.note(\"no_target_promised\",", "        (lambda *a: None)(\"no_target_promised\",", [C1, "-k", "verify_passes", V5, "-k", "before_step_5"]),
]


def copy_repository(target):
    shutil.copytree(ASEE / "asee", target / "asee", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(ASEE / "tests", target / "tests", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(ASEE / "examples", target / "examples")
    shutil.copytree(ASEE / "demo", target / "demo", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(ASEE / "prereg", target / "prereg", ignore=shutil.ignore_patterns("__pycache__", "spikes", "*.txt", "*.tsv"))
    shutil.copy(ASEE / "pyproject.toml", target / "pyproject.toml")
    # the C1 tests take the step-4 code out of git history: the copy keeps the repository's git folder reachable
    git = ASEE / ".git"
    if git.exists():
        (target / ".git").write_text(f"gitdir: {git}\n", encoding="utf-8")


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
    with tempfile.TemporaryDirectory(prefix="asee_step5_break_") as scratch:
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
