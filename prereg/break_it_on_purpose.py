"""Break-it-on-purpose check.

For each rule: take the rule out of the code (one small text replacement),
run the matching test(s), write down whether they went red, put the code back.

Run (about 10 minutes; commit your work first, the script edits the code and
then puts it back):
    python prereg/break_it_on_purpose.py <path of this repository> <file for the results>

The results of the run of 18 Nov 2026 are in prereg/break_it_results.tsv
and, as a table, in CHOICES_STEP1.md.
"""

import re
import subprocess
import sys
from pathlib import Path

repo = Path(sys.argv[1])
results_path = Path(sys.argv[2])
python = repo / ".venv" / "Scripts" / "python.exe"

MODELS, DATABASE, STORE, EVIDENCE = "asee/models.py", "asee/database.py", "asee/store.py", "asee/evidence.py"

# (task, rule taken out, file, old text, new text, tests to run [pytest -k expression or node ids])
BREAKS = [
    # ---- T0
    ("T0", "ask PyRIT to skip its start-up comparison", DATABASE,
     "SQLiteMemory(db_path=wanted_path, skip_schema_migration=True, silent=True)",
     "SQLiteMemory(db_path=wanted_path, silent=True)",
     ["tests/test_t0_next_to_pyrit.py::test_t0_pyrit_entry_is_still_readable_after_reopening",
      "tests/test_t0_next_to_pyrit.py::test_t0_asee_row_is_still_there_after_reopening",
      "tests/test_t0_next_to_pyrit.py::test_t0_pyrit_tables_and_asee_tables_are_in_the_same_file"]),
    ("T0", "let PyRIT build its own tables (run_schema_migrations)", DATABASE,
     "    run_schema_migrations(engine=memory.engine, silent=True)\n",
     "",
     ["tests/test_t0_next_to_pyrit.py::test_t0_pyrit_entry_is_still_readable_after_reopening",
      "tests/test_t0_next_to_pyrit.py::test_t0_the_order_of_opening_does_not_matter"]),
    ("T0", "create our five tables", DATABASE,
     "    AseeBase.metadata.create_all(engine)\n",
     "",
     ["tests/test_t0_next_to_pyrit.py::test_t0_pyrit_tables_and_asee_tables_are_in_the_same_file",
      "tests/test_t0_next_to_pyrit.py::test_t0_asee_row_is_still_there_after_reopening"]),
    ("T0", "refuse a second PyRIT file in the same program", DATABASE,
     "    if memory.db_path != wanted_path:\n",
     "    if False:\n",
     ["tests/test_t0_next_to_pyrit.py::test_t0_a_second_pyrit_file_in_the_same_program_is_refused"]),
    # ---- T1
    ("T1", "switch links (foreign keys) on for every connection", DATABASE,
     '        cursor.execute("PRAGMA foreign_keys=ON")\n',
     "        pass\n",
     ["tests/test_t1_rules_in_the_table.py -k missing_run_is_refused or missing_control_is_refused or "
      "missing_hypothesis_is_refused or missing_one_is_refused"]),
    ("T1", "statement may not be empty (table rule)", MODELS,
     '        not_empty("statement", "ck_asee_hypothesis_statement_not_empty"),\n',
     "",
     ["tests/test_t1_rules_in_the_table.py -k empty_required_text_is_refused and statement"]),
    ("T1", "confirming_observation may not be empty (table rule)", MODELS,
     '        not_empty("confirming_observation", "ck_asee_hypothesis_confirming_observation_not_empty"),\n',
     "",
     ["tests/test_t1_rules_in_the_table.py -k empty_required_text_is_refused and confirming_observation"]),
    ("T1", "refuting_observation may not be empty (table rule)", MODELS,
     '        not_empty("refuting_observation", "ck_asee_hypothesis_refuting_observation_not_empty"),\n',
     "",
     ["tests/test_t1_rules_in_the_table.py -k empty_required_text_is_refused and refuting_observation"]),
    ("T1", "refuting_observation is required (NOT NULL)", MODELS,
     "    refuting_observation: Mapped[str] = mapped_column(Unicode, nullable=False)",
     "    refuting_observation: Mapped[str] = mapped_column(Unicode, nullable=True)",
     ["tests/test_t1_rules_in_the_table.py -k missing_required_text_is_refused and refuting_observation"]),
    ("T1", "statement is required (NOT NULL)", MODELS,
     "    statement: Mapped[str] = mapped_column(Unicode, nullable=False)",
     "    statement: Mapped[str] = mapped_column(Unicode, nullable=True)",
     ["tests/test_t1_rules_in_the_table.py -k missing_required_text_is_refused and statement"]),
    ("T1", "only known outcomes", MODELS,
     """        CheckConstraint("outcome IN ('supported', 'refuted', 'null', 'void')", name="ck_asee_run_outcome"),\n""",
     "",
     ["tests/test_t1_rules_in_the_table.py -k unknown_outcome"]),
    ("T1", "only known control kinds", MODELS,
     """        CheckConstraint("kind IN ('positive', 'negative')", name="ck_asee_control_kind"),\n""",
     "",
     ["tests/test_t1_rules_in_the_table.py -k unknown_kind"]),
    ("T1", "only known control levels", MODELS,
     """        CheckConstraint("level IN ('easy', 'medium', 'hard')", name="ck_asee_control_level"),\n""",
     "",
     ["tests/test_t1_rules_in_the_table.py -k unknown_level"]),
    ("T1", "control version is a whole number from 1", MODELS,
     """        CheckConstraint("typeof(version) = 'integer' AND version >= 1", name="ck_asee_control_version"),\n""",
     "",
     ["tests/test_t1_rules_in_the_table.py -k control_version"]),
    ("T1", "void run needs a reason / other runs must have none", MODELS,
     """            "(outcome = 'void' AND void_reason IS NOT NULL AND TRIM(void_reason) <> '') "\n"""
     """            "OR (outcome <> 'void' AND void_reason IS NULL)",\n""",
     """            "1 = 1",\n""",
     ["tests/test_t1_rules_in_the_table.py -k void_reason"]),
    ("T1", "each hypothesis-control pair at most once", MODELS,
     '    __table_args__ = (UniqueConstraint("hypothesis_id", "control_id", name="uq_asee_hypothesis_control_pair"),)\n',
     "",
     ["tests/test_t1_rules_in_the_table.py -k pair_twice"]),
    ("T1", "yes/no columns accept only 0 or 1", MODELS,
     "    return Boolean(create_constraint=True, name=name)",
     "    return Boolean(create_constraint=False, name=name)",
     ["tests/test_t1_rules_in_the_table.py -k yes_or_no"]),
    # ---- T2
    ("T2", "at least one control", STORE,
     "    if len(controls) == 0:\n",
     "    if False:\n",
     ["tests/test_t2_rules_at_registration.py -k no_controls"]),
    ("T2", "at least one negative control", STORE,
     '    if "negative" not in kinds:\n',
     "    if False:\n",
     ["tests/test_t2_rules_at_registration.py -k only_positive or saves_nothing"]),
    ("T2", "at least one positive control", STORE,
     '    if "positive" not in kinds:\n',
     "    if False:\n",
     ["tests/test_t2_rules_at_registration.py -k only_negative"]),
    ("T2", "confirming and refuting observation must differ", STORE,
     "    if confirming_observation.strip().lower() == refuting_observation.strip().lower():\n",
     "    if False:\n",
     ["tests/test_t2_rules_at_registration.py -k same_confirming"]),
    ("T2", "... compared ignoring capitals and spaces around", STORE,
     "    if confirming_observation.strip().lower() == refuting_observation.strip().lower():\n",
     "    if confirming_observation == refuting_observation:\n",
     ["tests/test_t2_rules_at_registration.py -k same_confirming"]),
    ("T2", "budget numbers must be 1 or more", STORE,
     "        if not is_whole_number or number < 1:\n",
     "        if not is_whole_number or number < 0:\n",
     ["tests/test_t2_rules_at_registration.py -k budget_that_is_not"]),
    ("T2", "budget numbers must be whole numbers", STORE,
     "        if not is_whole_number or number < 1:\n",
     "        if number is None or float(number) < 1:\n",
     ["tests/test_t2_rules_at_registration.py -k budget_that_is_not"]),
    ("T2", "text that is only spaces is blank", STORE,
     '    return not isinstance(value, str) or value.strip() == ""\n',
     '    return not isinstance(value, str) or value == ""\n',
     ["tests/test_t2_rules_at_registration.py -k only_spaces or blank_in_other_ways or stopping_rule"]),
    ("T2", "required texts are checked at all", STORE,
     "        if is_blank(value):\n            raise Refused(\n                \"blank_text\",\n                f\"The field",
     "        if False:\n            raise Refused(\n                \"blank_text\",\n                f\"The field",
     ["tests/test_t2_rules_at_registration.py -k only_spaces or blank_in_other_ways"]),
    ("T2", "the budget must have a stopping rule", STORE,
     '    if is_blank(elicitation_budget.get("stopping_rule")):\n',
     "    if False:\n",
     ["tests/test_t2_rules_at_registration.py -k stopping_rule"]),
    # A break can be several small edits: then `old` and `new` are tuples of the same length.
    ("T2", "registration is all-or-nothing", STORE,
     ("    with Session(engine) as session, session.begin():\n        session.add(\n            AseeHypothesisEntry(\n",
      "        session.flush()  # write the hypothesis now, so the links below can point to it\n"),
     ("    with Session(engine) as session:\n        session.add(\n            AseeHypothesisEntry(\n",
      "        session.commit()  # BROKEN ON PURPOSE: the hypothesis is saved for good, half-way\n"),
     ["tests/test_t2_rules_at_registration.py -k stopped_by_the_table"]),
    # ---- T3
    ("T3", "controls come back in the order given (sorted by something else)", STORE,
     "            .order_by(AseeHypothesisControlEntry.position)\n",
     "            .order_by(AseeControlEntry.content)\n",
     ["tests/test_t3_nothing_is_lost.py -k same_order or keep_the_order"]),
    ("T3", "controls come back in the order given (no sorting at all)", STORE,
     "            .order_by(AseeHypothesisControlEntry.position)\n",
     "",
     ["tests/test_t3_nothing_is_lost.py -k same_order or keep_the_order"]),
    ("T3", "only this hypothesis's controls are returned", STORE,
     "            .where(AseeHypothesisControlEntry.hypothesis_id == hypothesis_id)\n",
     "",
     ["tests/test_t3_nothing_is_lost.py -k do_not_mix"]),
    ("T3", "dates are kept in UTC and come back with their time zone", MODELS,
     "    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)",
     "    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)",
     ["tests/test_t3_nothing_is_lost.py -k utc_date or another_time_zone"]),
    ("T3", "long text is not cut", STORE,
     "                statement=statement,\n",
     "                statement=statement[:1000],\n",
     ["tests/test_t3_nothing_is_lost.py -k 20000_character_statement"]),
    ("T3", "empty control content stays empty text", STORE,
     '                    content=control["content"],\n',
     '                    content=control["content"] or "(empty)",\n',
     ["tests/test_t3_nothing_is_lost.py -k empty_control_content or complete_and_in_the_same_order"]),
    ("T3", "an unknown hypothesis is refused, not returned empty", STORE,
     "    if hypothesis is None:\n        raise Refused(\"hypothesis_not_found\"",
     "    if False:\n        raise Refused(\"hypothesis_not_found\"",
     ["tests/test_t3_nothing_is_lost.py -k does_not_exist"]),
    # ---- T4
    ("T4", "a void run never decides the status", STORE,
     '    valid_runs = [run for run in get_runs(engine, hypothesis_id) if run["outcome"] != "void"]\n',
     "    valid_runs = get_runs(engine, hypothesis_id)\n",
     ["tests/test_t4_runs_and_status.py -k status_is_worked_out"]),
    ("T4", "the most recent valid run decides (take the oldest instead)", STORE,
     "    most_recent = valid_runs[-1]",
     "    most_recent = valid_runs[0]",
     ["tests/test_t4_runs_and_status.py -k status_is_worked_out or status_changes"]),
    ("T4", "'most recent' means started last, not saved last", STORE,
     "            .order_by(AseeRunEntry.started_at, AseeRunEntry.finished_at, AseeRunEntry.id)\n",
     "",
     ["tests/test_t4_runs_and_status.py -k started_last"]),
    ("T4", "null gives 'no finding'", STORE,
     '    "null": "no finding",\n',
     '    "null": "refuted",\n',
     ["tests/test_t4_runs_and_status.py -k status_is_worked_out"]),
    ("T4", "an unknown hypothesis has no status", STORE,
     '        find_hypothesis(session, hypothesis_id)  # an unknown hypothesis must not look "open"\n',
     "        pass\n",
     ["tests/test_t4_runs_and_status.py -k status_of_a_hypothesis_that_does_not_exist"]),
    ("T4", "a new run never replaces an older one", STORE,
     "    run_id = uuid.uuid4()\n    with Session(engine) as session, session.begin():  # all-or-nothing, as in register_hypothesis\n        session.add(\n",
     "    run_id = hypothesis_id\n    with Session(engine) as session, session.begin():  # BROKEN ON PURPOSE\n        session.merge(\n",
     ["tests/test_t4_runs_and_status.py -k all_remain or does_not_overwrite"]),
    ("T4", "only this run's control results are returned", STORE,
     "            select(AseeControlResultEntry).where(AseeControlResultEntry.run_id == run_id)\n",
     "            select(AseeControlResultEntry)\n",
     ["tests/test_t4_runs_and_status.py -k attach_to_the_right_run"]),
    ("T4", "first_run_at follows the earliest run", STORE,
     "        if hypothesis.first_run_at is None or started_at < hypothesis.first_run_at:\n",
     "        if hypothesis.first_run_at is None:\n",
     ["tests/test_t4_runs_and_status.py -k first_run_at"]),
    ("T4", "recording a run is all-or-nothing", STORE,
     ("    with Session(engine) as session, session.begin():  # all-or-nothing, as in register_hypothesis\n",
      "        session.flush()  # write the run now, so the rows below can point to it\n"),
     ("    with Session(engine) as session:\n",
      "        session.commit()  # BROKEN ON PURPOSE: the run is saved for good, half-way\n"),
     ["tests/test_t4_runs_and_status.py -k not_saved_either"]),
    # ---- T5
    ("T5", "the stored seal is compared with the rows as they are now", EVIDENCE,
     "    return INTACT if seal_now == stored_seal else CHANGED\n",
     "    return INTACT\n",
     ["tests/test_t5_evidence_seal.py -k is_changed or is_seen"]),
    ("T5", "a missing PyRIT row is reported as missing", EVIDENCE,
     "        return MISSING  # said out loud: no crash, and no silent pass\n",
     "        return INTACT\n",
     ["tests/test_t5_evidence_seal.py -k is_missing or missing_is_reported"]),
    ("T5", "a missing PyRIT row does not crash the check", EVIDENCE,
     "    except EvidenceRowMissing:\n        return MISSING",
     "    except ZeroDivisionError:\n        return MISSING",
     ["tests/test_t5_evidence_seal.py -k is_missing or missing_is_reported"]),
    ("T5", "the seal covers the answer text (converted_value)", EVIDENCE,
     '    "converted_value",\n',
     "",
     ["tests/test_t5_evidence_seal.py -k is_changed or is_seen"]),
    ("T5", "a run without evidence says so", EVIDENCE,
     "        return NO_EVIDENCE\n",
     "        return INTACT\n",
     ["tests/test_t5_evidence_seal.py -k no_evidence_recorded"]),
    ("T5", "the seal is stored when the run is recorded", STORE,
     "                evidence_hash=evidence_hash,\n",
     "                evidence_hash=None,\n",
     ["tests/test_t5_evidence_seal.py -k is_intact or stored_with_the_run"]),
    ("T5", "the seal does not depend on the order of the list", EVIDENCE,
     "    row_ids = sorted(row_ids_in(evidence_ref))  # step 3: a fixed order\n",
     "    row_ids = row_ids_in(evidence_ref)\n",
     ["tests/test_t5_evidence_seal.py -k order_the_rows"]),
    ("T5", "evidence that does not exist cannot be sealed", EVIDENCE,
     "            if row is None:\n                raise EvidenceRowMissing(row_id)\n",
     "            if row is None:\n                continue\n",
     ["tests/test_t5_evidence_seal.py -k does_not_exist_is_refused or is_missing"]),
    # ---- added during the build
    ("T3+", "a run date without a time zone is refused", STORE,
     "    refuse_dates_without_time_zone(started_at=started_at, finished_at=finished_at)\n",
     "",
     ["tests/test_added_during_build.py -k run_with_a_date"]),
    ("T3+", "an expiry date without a time zone is refused", STORE,
     "    refuse_dates_without_time_zone(expires_at=expires_at)\n",
     "",
     ["tests/test_added_during_build.py -k registration_with_an_expiry"]),
]


def run_tests(selection):
    """Run pytest on a selection.

    Returns: its last line (the summary), the tests that still passed, and
    WHY the others failed (the first line of each failure, without repeats).
    """
    arguments = []
    for item in selection:
        if " -k " in item:
            path, expression = item.split(" -k ", 1)
            arguments += [path, "-k", expression]
        else:
            arguments.append(item)
    done = subprocess.run(
        [str(python), "-m", "pytest", "-p", "no:cacheprovider", "-q", "--tb=line", "-rA", *arguments],
        cwd=repo, capture_output=True, text=True, encoding="utf-8", errors="replace",
        env={**__import__("os").environ, "PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1"},
    )
    lines = [line for line in done.stdout.strip().splitlines() if line.strip()]
    summary = lines[-1] if lines else "(no output) " + done.stderr.strip()[-200:]
    still_green = [line.split("::", 1)[1] for line in lines if line.startswith("PASSED ")]
    # With --tb=line pytest prints one line per failure:  <file>:<line number>: <what went wrong>
    reasons = []
    for line in lines:
        found = re.match(r"^.*\.py:\d+: (.*)$", line)
        if found and found.group(1)[:150] not in reasons:
            reasons.append(found.group(1)[:150])
    return summary, still_green, reasons


rows = []
for task, rule, file_name, old, new, selection in BREAKS:
    path = repo / file_name
    original = path.read_bytes().decode("utf-8")  # bytes: the file comes back exactly as it was
    olds, news = (old, new) if isinstance(old, tuple) else ((old,), (new,))
    if any(original.count(text) != 1 for text in olds):
        rows.append((task, rule, "; ".join(selection), "NOT RUN: text to replace not found exactly once", "", "", ""))
        print(rows[-1], flush=True)
        continue
    broken = original
    for old_text, new_text in zip(olds, news):
        broken = broken.replace(old_text, new_text)
    if "mapped_column(DateTime" in news[0]:  # this break needs one more import to run at all
        broken = broken.replace("from sqlalchemy import JSON,", "from sqlalchemy import DateTime, JSON,")
    try:
        path.write_bytes(broken.encode("utf-8"))
        summary, still_green, reasons = run_tests(selection)
    finally:
        path.write_bytes(original.encode("utf-8"))
    went_red = "yes" if " failed" in summary or " error" in summary else "NO"
    rows.append((task, rule, "; ".join(selection), went_red, summary,
                 "still green: " + (", ".join(still_green) or "none"), "why red: " + " || ".join(reasons)))
    print(rows[-1], flush=True)

results_path.write_text("\n".join("\t".join(row) for row in rows), encoding="utf-8")
print("DONE", len(rows), "breaks;", sum(1 for row in rows if row[3] == "yes"), "went red")
