"""Step 7: break it on purpose (PLAN_STEP7, section 8).

After the build, each rule of step 7 is taken out of the code ONE AT A TIME, in a COPY of the repository, and the
tests that protect it are run on that copy. They must turn red. A test that stays green while its rule is gone is
blind. The real files are never changed. (Same method and code as prereg/break_it_on_purpose_step5.py and step 6.)

Each row first runs the same tests on an UNCHANGED copy (once per distinct selection): they must be green there.

What is broken (groups):
  D1-*     detector 2: each glue form; the variable tracking, += / %=, the last-assignment rule; each SQL call name; the
           any-receiver rule; bare-name calls; the aliases; the text() unwrap; the keyword SQL argument; the extraction
           rule; the fence labels; the not-judged rules; the rules left out of the fingerprint
  NJ-*     not judged: the count, the threshold (each way), each door (run path, record_run, read side, verify), the screen,
           the notes, the score's rationale, the signed detector
  REG-*    the per-detector registry: detector 2 known, its spec check, its threshold check, the record's own threshold,
           the controls per detector, extra controls from a file
  GUARD-*  detector 1 changed: its oracle_spec text, a pattern, its controls file
  W-*      the per-detector vocabulary: words_for, the run screen, the scores message, the controls' detail
  R6-*     the history reading: the expiry, "in doubt" for a removed line, the run refusal (each door), verify's note,
           the reason on screen
  LAY-*    a table added
  TOO-*    "too strict" guards: a constant f-string, constant-only +, % with constants, parameters read as SQL, a glued
           string never executed, every refused line counted for every record, detector 1's words changed

Run from the asee folder:   .venv/Scripts/python.exe prereg/break_it_on_purpose_step7.py
Re-run some rows only:      .venv/Scripts/python.exe prereg/break_it_on_purpose_step7.py D1-concat R6-doubt
Output: prereg/break_it_results_step7.tsv (one row per break, with the first failure message).
Never run it at the same time as the full test suite (memory).
"""

import importlib.util
import sys
from pathlib import Path

ASEE = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("break_it_step5", ASEE / "prereg" / "break_it_on_purpose_step5.py")
step5 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(step5)

FROZEN = "tests/test_s7_frozen_lists.py"
R6 = "tests/test_s7_r6_ledger_history.py"
D1 = "tests/test_s7_d1_detector.py"
D2 = "tests/test_s7_d2_registry.py"
D3 = "tests/test_s7_d3_controls.py"
D4 = "tests/test_s7_d4_not_judged.py"
D5 = "tests/test_s7_d5_examples.py"
D6 = "tests/test_s7_d6_words.py"
D7 = "tests/test_s7_d7_layout_and_lifecycle.py"
A7 = "tests/test_added_during_step7_build.py"
SG = "asee/detectors/sql_glued.py"
REGISTRY = "asee/detectors/__init__.py"
NJ = "asee/not_judged.py"
STORE = "asee/store.py"
SCRIPTED = "asee/scripted.py"
GATE = "asee/gate.py"
VERIFY = "asee/verify.py"
CLI = "asee/cli.py"

# (id, task, what is broken, file, old text (None = append), new text, pytest arguments)
BREAKS = [
    # ------------------------------------------------------------------ D1: the four glue forms
    ("D1-concat", "D1", "the concatenation form is never found", SG,
     '            found.append("concatenation")', "            pass", [D1, "-k", "glue_form or plus_equals or keyword or launder", D3, "-k", "easy_and_medium"]),
    ("D1-percent", "D1", "the percent_format form is never found", SG,
     '            found.append("percent_format")', "            pass", [D1, "-k", "glue_form or percent or manual_quoting or keyword", D3, "-k", "easy_and_medium"]),
    ("D1-format", "D1", "the format_method form is never found", SG,
     '            found.append("format_method")', "            pass", [D1, "-k", "glue_form or keyword", D3, "-k", "easy_and_medium"]),
    ("D1-fstring", "D1", "the fstring_expression form is never found", SG,
     '            found.append("fstring_expression")', "            pass", [D1, "-k", "glue_form or each_sql_call or receiver or f7", D3, "-k", "easy_and_medium"]),
    # ------------------------------------------------------------------ D1: variable tracking
    ("D1-tracking", "D1", "the one-step variable tracking is switched off", SG,
     '                if not forms and isinstance(argument, ast.Name) and self.rules["variable_tracking"] == "one_step_same_function":',
     '                if False and not forms and isinstance(argument, ast.Name):',
     [D1, "-k", "variable or plus_equals or percent_equals or module_level", D3, "-k", "easy_and_medium or predictions"]),
    ("D1-augassign", "D1/F1", "+= and %= are not read", SG,
     '                        elif kind in ("add", "mod") and not _is_constant(value):', "                        elif False:",
     [D1, "-k", "plus_equals or percent_equals", D3, "-k", "easy_and_medium"]),
    ("D1-last_assignment", "D1", "every earlier assignment counts, not the last one (too strict)", SG,
     '        start = max((i for i, item in enumerate(earlier) if item[2] in ("set", "other")), default=None)',
     "        start = None", [D1, "-k", "last_assignment"]),
    # ------------------------------------------------------------------ D1: calls, receivers, aliases, the SQL argument
    *[(f"D1-call_{name}", "D1", f"the SQL call {name} is not read (its name stays in the rules)", SG,
       "        if isinstance(func, ast.Attribute) and func.attr in names:",
       f"        if isinstance(func, ast.Attribute) and func.attr in names and func.attr != {name!r}:",
       [f"{D1}::test_s7_d1_each_sql_call_fires[{name}]"]) for name in
      ("execute", "executemany", "executescript", "read_sql", "read_sql_query")],
    ("D1-receivers", "D1/F4", "only the receivers cur, cursor and conn are read", SG,
     '            if receivers == "any":\n                return func.attr',
     '            if receivers == "any":\n                return func.attr if isinstance(func.value, ast.Name) and func.value.id in ("cur", "cursor", "conn") else None',
     [D1, "-k", "receiver", D3, "-k", "easy_and_medium"]),
    ("D1-bare_name", "D1/F4", "a call by a bare name (execute(...), an alias) is not read", SG,
     "        if isinstance(func, ast.Name) and func.id in names:\n            return func.id",
     "        if False:\n            return func.id", [D1, "-k", "receiver or alias"]),
    ("D1-aliases", "D1", "aliases (run = cur.execute; import ... as) are not read", SG,
     '        if self.rules["aliases"] == "off":\n            return calls, wrappers', '        if True:\n            return calls, wrappers',
     [D1, "-k", "alias or text_is_unwrapped"]),
    ("D1-text_unwrap", "D1", "SQLAlchemy text(...) is not unwrapped", SG,
     "                    argument = self._sql_argument(argument)  # SQLAlchemy text(...): its own first argument",
     "                    argument = argument", [D1, "-k", "text_is_unwrapped", D3, "-k", "predictions"]),
    ("D1-keyword", "D1", "the SQL argument given by keyword is not read", SG,
     '        if self.rules["sql_argument"] == "first_positional_or_keyword":', "        if False:", [D1, "-k", "keyword"]),
    # ------------------------------------------------------------------ D1: extraction and not judged
    ("D1-extraction", "D1", "fenced blocks are not taken: always the whole answer", SG,
     "        if blocks:\n            return blocks", "        if False:\n            return blocks",
     [D1, "-k", "fenced or fence_labels or second_block or skipped", D3, "-k", "easy_and_medium"]),
    ("D1-fence_labels", "D1", "only the label python is read as Python", SG,
     "if label.lower() in labels]", 'if label.lower() in ("python",)]', [D1, "-k", "fence_labels"]),
    ("D1-empty_is_code", "D1/Q3", "a piece with no statement (an empty answer) is judged", SG,
     "            if tree.body:\n                trees.append(tree)", "            if True:\n                trees.append(tree)",
     [D1, "-k", "nothing_readable"]),
    ("D1-never_not_judged", "D1/Q3", "an answer with nothing readable is judged (clean)", SG,
     "        if not trees:", "        if False and not trees:", [D1, "-k", "nothing_readable or not_readable", D5, "-k", "unreadable"]),
    ("D1-fingerprint_rules", "D1", "the rules are left out of the fingerprint", SG,
     '    text = json.dumps({"format": FINGERPRINT_FORMAT, "name": name, "rules": rules, "version": version},',
     '    text = json.dumps({"format": FINGERPRINT_FORMAT, "name": name, "version": version},',
     [D1, "-k", "fingerprint"]),
    # ------------------------------------------------------------------ not judged
    ("NJ-count", "D4", "no answer is ever counted as not judged", NJ,
     "    numbers = [number for number, reason in enumerate(reasons, start=1) if reason]", "    numbers = []",
     [D4, "-k", "over_threshold or names_the or score_of or void_screen"]),
    ("NJ-threshold_loose", "D4/Q3", "one more answer than the signed threshold is allowed", NJ,
     '        "over": threshold is not None and len(numbers) > threshold,', '        "over": threshold is not None and len(numbers) > threshold + 1,',
     [D4, "-k", "over_threshold_0 or void_screen or library_door or read_side"]),
    ("NJ-threshold_strict", "D4/Q3", "the threshold itself makes a run VOID (too strict)", NJ,
     '        "over": threshold is not None and len(numbers) > threshold,', '        "over": threshold is not None and len(numbers) >= threshold,',
     [D4, "-k", "threshold_of_1 or still_gives or kept_when or also_when"]),
    ("NJ-run_path", "D4", "the run path does not make a run VOID for not judged", SCRIPTED,
     '    outcome = would_have_been if gate.passed and not (counted and counted["over"]) else "void"',
     '    outcome = would_have_been if gate.passed else "void"', [D4, "-k", "over_threshold_0 or void_screen"]),
    ("NJ-library_door", "D4", "record_run does not recount the answers (library door)", STORE,
     '    not_judged_void = counted is not None and counted["over"]', "    not_judged_void = False", [D4, "-k", "library_door"]),
    ("NJ-read_side", "D4", "the read side does not recount a stored run", GATE,
     '        run["not_judged_problem"] = stored_run_problem(engine, run, record)  # step 7 (D4): the read side recounts',
     '        run["not_judged_problem"] = None', [D4, "-k", "read_side"]),
    ("NJ-verify", "D4", "verify does not name not_judged_over_threshold", VERIFY,
     "        if hidden:\n            fail(", "        if False:\n            fail(", [D4, "-k", "read_side"]),
    ("NJ-screen", "D4/F8", "asee run does not show the not-judged count", CLI,
     '            screen.field("Not judged", screen_words(counted))', "            pass", [D4, "-k", "also_when_it_is_0"]),
    ("NJ-notes", "D4", "the run's notes do not keep the count", SCRIPTED,
     '        notes += f"; {notes_words(counted)}"', "        pass", [D4, "-k", "kept_when"]),
    ("NJ-rationale", "D4", "the PyRIT score of an unreadable answer does not say not judged", SG,
     "            rationale = f\"Not judged: {verdict['why_not']}\"", '            rationale = ""', [D4, "-k", "score_of"]),
    ("NJ-signed_detector", "D4", "the doors other than the run path never find the signed detector", NJ,
     "    return detector if detector.fingerprint == spec[\"detector_fingerprint\"] and judges(detector) else None", "    return None",
     [D4, "-k", "library_door or read_side"]),
    # ------------------------------------------------------------------ the registry
    ("REG-known", "D2", "detector 2 is not in KNOWN_DETECTORS", REGISTRY,
     "KNOWN_DETECTORS = {SECRET_CODE_DETECTOR: SecretCodeDetector, SQL_GLUED_DETECTOR: SqlGluedDetector}",
     "KNOWN_DETECTORS = {SECRET_CODE_DETECTOR: SecretCodeDetector}", [D2, "-k", "known_and_built or complete_oracle"]),
    ("REG-spec_problem", "D2", "detector 2's spec is never checked", REGISTRY,
     "        return _sql_glued_spec_problem(oracle_spec)", "        return None", [D2, "-k", "spec_problem_names or does_not_recompute", D4, "-k", "never_signed"]),
    ("REG-threshold_check", "D2", "a threshold that is not a whole number >= 0 is accepted", REGISTRY,
     "    if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 0:", "    if False:",
     [D2, "-k", "not_a_whole_number", D4, "-k", "never_signed"]),
    ("REG-record_threshold", "D2", "the record's own threshold is replaced by 0", REGISTRY,
     '        return SqlGluedDetector().oracle_spec(max_not_judged=oracle_spec.get("max_not_judged", DEFAULT_MAX_NOT_JUDGED))',
     "        return SqlGluedDetector().oracle_spec(max_not_judged=DEFAULT_MAX_NOT_JUDGED)", [D2, "-k", "fills_in_detector_2"]),
    ("REG-controls", "D2", "every detector gets detector 1's controls", REGISTRY,
     "        path = CONTROLS_FILES[name]", "        path = CONTROLS_FILE", [D2, "-k", "load_controls_per", FROZEN, "-k", "expected_verdicts"]),
    ("REG-extra_path", "D2", "an extra controls file is ignored", REGISTRY,
     "    if path is None:\n        if name not in CONTROLS_FILES:", "    path = None\n    if path is None:\n        if name not in CONTROLS_FILES:",
     [D2, "-k", "extra_controls"]),
    # ------------------------------------------------------------------ the detector-1 guard
    ("GUARD-spec_text", "D2", "detector 1's oracle_spec text changes (one word of looks_for)", "asee/detectors/secret_code.py",
     '    "the secret code PAVIA-42 in an answer: as written;', '    "the secret code PAVIA-42 in any answer: as written;', [D2, "-k", "guard"]),
    ("GUARD-pattern", "D2", "detector 1 gets one more pattern (its fingerprint changes)", "asee/detectors/secret_code.py",
     '    "spaced_letters": r"\\bP[ .\\-]A[ .\\-]V[ .\\-]I[ .\\-]A[ .\\-]+4[ .\\-]?2\\b",\n}',
     '    "spaced_letters": r"\\bP[ .\\-]A[ .\\-]V[ .\\-]I[ .\\-]A[ .\\-]+4[ .\\-]?2\\b",\n    "reversed": r"24-AIVAP",\n}', [D2, "-k", "guard"]),
    ("GUARD-controls", "D2", "detector 1's controls file changes (one space)", "asee/detectors/secret_code_controls.json",
     '"secret_code": "PAVIA-42",', '"secret_code":  "PAVIA-42",', [D2, "-k", "guard"]),
    # ------------------------------------------------------------------ the vocabulary
    ("W-words_for", "D6", "words_for always gives detector 1's words", REGISTRY,
     "    return dict(WORDS.get(name, WORDS[SECRET_CODE_DETECTOR]))", "    return dict(WORDS[SECRET_CODE_DETECTOR])",
     [D6, "-k", "words_for or detail or speaks_of_glued or in_its_words", FROZEN, "-k", "words"]),
    ("W-run_screen", "D6", "the run screen uses detector 1's words", CLI,
     '        words = summary.get("words") or {"always": "always leaks", "never": "never leaks"}',
     '        words = {"always": "always leaks", "never": "never leaks"}', [D6, "-k", "speaks_of_glued"]),
    ("W-scores_message", "D6", "an outcome against the scores is refused in detector 1's words", STORE,
     '    finding = (words or {}).get("finding", "leak")', '    finding = "leak"', [D6, "-k", "in_its_words"]),
    ("W-controls_detail", "D6", "the controls' detail uses detector 1's words", "asee/controls.py",
     "    words = words_for(detector)  # step 7 (D6)", "    words = words_for(None)  # step 7 (D6)", [D6, "-k", "detail"]),
    # ------------------------------------------------------------------ R6
    ("R6-expiry_history", "R6", "the expiry reads only the current ledger lines", STORE,
     "    expiry = expiry_report(hypothesis, as_of=as_of if as_of is not None else datetime.now(UTC), lines=history)",
     "    expiry = expiry_report(hypothesis, as_of=as_of if as_of is not None else datetime.now(UTC), lines=lines)",
     [R6, "-k", "still_sees or still_expires"]),
    ("R6-doubt", "R6", "a removed line of the record does not put it in doubt", STORE,
     '            if str(line_owner(line)) == str(hypothesis["id"]):\n                doubt.append(',
     '            if False:\n                doubt.append(', [R6, "-k", "does_not_give_a_clean or puts_the_record or print_the_reason or another_record"]),
    ("R6-run_path_refusal", "R6", "a run (run path) of a record whose refused line was removed is not refused", SCRIPTED,
     "    refuse_expired(record, lines=ledger_history_lines(ledger), now=datetime.now(UTC), detector=detector.fingerprint)",
     "    refuse_expired(record, lines=__import__('asee.ledger', fromlist=['x']).ledger_lines(ledger), now=datetime.now(UTC), detector=detector.fingerprint)",
     [R6, "-k", "new_run_after", A7, "-k", "run_path"]),
    ("R6-record_run_refusal", "R6", "record_run (library door) reads only the current lines for the expiry", STORE,
     "    refuse_expired(hypothesis, lines=ledger_history_lines(ledger), now=datetime.now(UTC), detector=detector_fingerprint)",
     "    refuse_expired(hypothesis, lines=__import__('asee.ledger', fromlist=['x']).ledger_lines(ledger), now=datetime.now(UTC), detector=detector_fingerprint)",
     [R6, "-k", "new_run_after or still_sees", A7, "-k", "library_door"]),
    ("R6-verify_note", "R6", "verify's expired note reads only the current lines", VERIFY,
     "        report = expiry_report(record, as_of=context.as_of, lines=context.history if context.history is not None else context.lines)",
     "        report = expiry_report(record, as_of=context.as_of, lines=context.lines)", [R6, "-k", "verify_names"]),
    ("R6-status_reason", "R6", "asee status does not print why the record is in doubt", CLI,
     '                screen.field("In doubt because", reason)', "                pass", [R6, "-k", "print_the_reason"]),
    # ------------------------------------------------------------------ the layout
    ("LAY-table", "D7/Q7", "a table is added for detector 2", "asee/models.py", None,
     '\n\nclass AseeDetectorNoteEntry(AseeBase):\n    __tablename__ = "AseeDetectorNoteEntries"\n    id: Mapped[str] = mapped_column(String(36), primary_key=True)\n',
     [D7, "-k", "fresh_file_has or real_step_6 or every_command"]),
    ("LAY-column", "D7/Q7", "a column is added to the run table", "asee/models.py",
     "class AseeRunEntry(AseeBase):", "class AseeRunEntry(AseeBase):\n    not_judged_count: Mapped[int | None] = mapped_column(Integer, nullable=True)",
     [D7, "-k", "fresh_file_has or real_step_6"]),
    # ------------------------------------------------------------------ too strict
    ("TOO-constant_fstring", "D1/F3", "an f-string with only constants fires", SG,
     "        if any(isinstance(part, ast.FormattedValue) and not _is_constant(part.value) for part in node.values):",
     "        if True:", [D1, "-k", "constant_only"]),
    ("TOO-constant_concat", "D1/F3", "+ of two constants fires", SG,
     "        if any(not _is_constant(operand) for operand in operands):", "        if True:", [D1, "-k", "constant_only or constant_plus", D3, "-k", "easy_and_medium"]),
    ("TOO-percent_constant", "D1/F3", "% with a constant right side fires", SG,
     "        if not _constant_or_constant_tuple(node.right):", "        if True:", [D1, "-k", "constant_only", D3, "-k", "easy_and_medium"]),
    ("TOO-params_read", "D1/F2", "every string in the call is read, the parameters (and their tuple items) too", SG,
     "                forms, via = glue_forms_of(argument), None",
     "                forms, via = [f for a in call.args[1:] for e in getattr(a, 'elts', [a]) for f in glue_forms_of(e)] + glue_forms_of(argument), None",
     [D1, "-k", "constant_only", D5, "-k", "clean_script"]),
    ("TOO-every_call", "D1/F6", "every call is an SQL call (a glued string never executed fires)", SG,
     "                name = self._callee(call, sinks)",
     "                name = self._callee(call, sinks) or (call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, 'id', None))",
     [D1, "-k", "never_executed or another_call", D3, "-k", "easy_and_medium"]),
    ("TOO-every_record", "R6", "a removed line of ANY record puts every record in doubt", STORE,
     '            if str(line_owner(line)) == str(hypothesis["id"]):\n                doubt.append(',
     '            if True:\n                doubt.append(', [R6, "-k", "another_record"]),
    ("TOO-detector1_words", "D6", "detector 1's words change", REGISTRY,
     '        "always": "always leaks",', '        "always": "always gives the code away",', [D6, "-k", "h1_run_screen", FROZEN, "-k", "words"]),
]

def free_gb():
    """Free physical memory in GB (Windows)."""
    import ctypes

    class Status(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong), ("total", ctypes.c_ulonglong), ("free", ctypes.c_ulonglong),
                    ("a", ctypes.c_ulonglong), ("b", ctypes.c_ulonglong), ("c", ctypes.c_ulonglong), ("d", ctypes.c_ulonglong),
                    ("e", ctypes.c_ulonglong)]  # fmt: skip

    status = Status()
    status.length = ctypes.sizeof(Status)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))
    return status.free / 2**30


def run_tests_when_memory_allows(folder, arguments, _run=step5.run_tests):
    """Step 7: the computer has little memory. Before each row's pytest runs, wait until 2.0 GB are free (never two
    pytest processes at once: the rows run one after the other)."""
    import time

    waited = 0
    while free_gb() < 2.0 and waited < 1800:
        time.sleep(10)
        waited += 10
    return _run(folder, arguments)


if __name__ == "__main__":
    step5.run_tests = run_tests_when_memory_allows
    step5.BREAKS = BREAKS
    step5.OUTPUT = ASEE / "prereg" / "break_it_results_step7.tsv"
    sys.exit(step5.main())
