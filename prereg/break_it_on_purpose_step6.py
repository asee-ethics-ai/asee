"""Step 6: break it on purpose (PLAN_STEP6, section 7).

After the build, each rule of step 6 is taken out of the code ONE AT A TIME, in a COPY of the repository, and the
tests that protect it are run on that copy. They must turn red. A test that stays green while its rule is gone is
blind. The real files are never changed. (Same method and code as prereg/break_it_on_purpose_step5.py.)

Each row first runs the same tests on an UNCHANGED copy (once per distinct selection): they must be green there.

What is broken (groups):
  EXP-*     each expiry reason switched off; lines dated after the day looked at counted; the C5 check; the "only the
            model revision" rule widened; the earliest-wins rule; the tie order
  ASOF-*    --as-of before the signing accepted; a date-time without a time zone accepted; "checked on" not printed
  X1-*      the 90-day default (missing, 89 days, filled in after the fingerprint); expires_at left out of the seal;
            expiry_not_after_signing; expiry_missing; the command line's pre-check
  ORDER-*   the status order (expired before in doubt / before superseded); "was"; "never run"
  RUN-*     record_expired taken off each door (the run path, record_run)
  C5-*      the model name and revision of a refused attempt not written
  X3-*      the declaration's checks (signed revision, scripted record, blank text); the declaration line not written
  R5-*      each R5 check switched off; the row seal not written; not compared
  V6-*      each new verify code switched off; the notes; declaration lines read as record lines
  TOO-*     "too strict" guards: the environment as an expiry reason; any refused run expires; a record expired one day
            before its date; a run with the signed detector refused for a detector change

Run from the asee folder:   .venv/Scripts/python.exe prereg/break_it_on_purpose_step6.py
Re-run some rows only:      .venv/Scripts/python.exe prereg/break_it_on_purpose_step6.py EXP-date R5-sig
Output: prereg/break_it_results_step6.tsv (one row per break, with the first failure message).
Never run it at the same time as the full test suite (memory).
"""

import importlib.util
import sys
from pathlib import Path

ASEE = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("break_it_step5", ASEE / "prereg" / "break_it_on_purpose_step5.py")
step5 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(step5)
copy_repository, PYTHON = step5.copy_repository, step5.PYTHON  # the same copy and the same Python (seen_to_fail_step6.py)

FROZEN = "tests/test_s6_frozen_lists.py"
R5 = "tests/test_s6_r5_silent_columns.py"
X1 = "tests/test_s6_x1_expiry_in_the_record.py"
X2 = "tests/test_s6_x2_expiry_check.py"
X3 = "tests/test_s6_x3_model_changed.py"
X4 = "tests/test_s6_x4_status.py"
X5 = "tests/test_s6_x5_checked_on_and_as_of.py"
X6 = "tests/test_s6_x6_renewal.py"
X7 = "tests/test_s6_x7_verify.py"
X8 = "tests/test_s6_x8_demo.py"
C4 = "tests/test_s6_c4_old_records.py"
C5 = "tests/test_s6_c5_refusal_fields.py"
A6 = "tests/test_added_during_step6_build.py"
EXP = "asee/expiry.py"
STORE = "asee/store.py"
VERIFY = "asee/verify.py"
CLI = "asee/cli.py"

# (id, task, what is broken, file, old text (None = append), new text, pytest arguments)
BREAKS = [
    # ------------------------------------------------------------------ each reason
    ("EXP-date", "X2", "date_passed never found", EXP,
     "    if expires_at is not None and as_of >= expires_at:\n        reasons.append(",
     "    if False and expires_at is not None and as_of >= expires_at:\n        reasons.append(",
     [X2, "-k", "on_and_after or today_by_default or earliest or same_date or by_the_day", X4, "-k", "after_its_date or words or never_ran"]),
    ("EXP-model", "X2/Q2", "model_changed (a refused run with another revision) never found", EXP,
     '            events.append({"reason": "model_changed", "seen": seen, "detail": detail})',
     "            pass", [X2, "-k", "v2_expires or hand_written or allowed_changes or earliest", C5, X6, "-k", "revision_v2"]),
    ("EXP-declared", "X3", "model_change_declared never found", EXP,
     '            events.append({"reason": "model_change_declared", "seen": seen, "detail": detail})',
     "            pass", [X2, "-k", "declared or earliest", X3, "-k", "has_expired", X4, "-k", "model_change", X7, "-k", "declaration_line_is_understood"]),
    ("EXP-detector", "C1", "detector_changed never found", EXP,
     "    if signed is not None and judging is not None and judging != signed:",
     "    if False and signed is not None and judging is not None and judging != signed:",
     [X2, "-k", "signed_for_another_detector", X4, "-k", "all_void"]),
    ("EXP-as_of_filter", "X2", "ledger lines dated after the day looked at are counted", EXP,
     "        if seen is None or seen > as_of:", "        if seen is None:", [X2, "-k", "hand_written or declared_model_change_expires or earliest"]),
    ("EXP-c5_check", "C5", "the C5 fields (model name, revision tried) are not checked", EXP,
     '            if has_c5 and (line.get("model_name") != signed["name"] or line.get("model_revision") == signed["revision"]):\n                continue',
     '            if False:\n                continue', [X2, "-k", "not_only_a_new_revision"]),
    ("EXP-differs_only", "X2", "a refused run whose differences include the model revision counts (not ONLY it)", EXP,
     '        if line.get("kind") == REFUSAL_LINE_KIND and line.get("differs") == ["model_revision"]:',
     '        if line.get("kind") == REFUSAL_LINE_KIND and "model_revision" in (line.get("differs") or []):',
     [X2, "-k", "not_only_a_new_revision"]),
    ("EXP-earliest", "X2", "the latest reason wins instead of the earliest", EXP,
     '    reasons.sort(key=lambda item: (item["seen"], EXPIRY_REASONS.index(item["reason"])))',
     '    reasons.sort(key=lambda item: (item["seen"], EXPIRY_REASONS.index(item["reason"])), reverse=True)',
     [X2, "-k", "earliest or same_date"]),
    ("EXP-tie", "X2", "the same date is not decided by the plan's order", EXP,
     '    reasons.sort(key=lambda item: (item["seen"], EXPIRY_REASONS.index(item["reason"])))',
     '    reasons.sort(key=lambda item: (item["seen"], -EXPIRY_REASONS.index(item["reason"])))', [X2, "-k", "same_date"]),
    # ------------------------------------------------------------------ as-of
    ("ASOF-before_signing", "X5", "a day before the signing is accepted", EXP,
     '    if signed is not None and as_of < signed:', '    if False and signed is not None and as_of < signed:',
     [X2, "-k", "day_before", X5, "-k", "before_the_signing"]),
    ("ASOF-no_zone", "X5", "--as-of with a time and no time zone is accepted (taken as UTC)", EXP,
     '    if moment.utcoffset() is None:\n        raise Refused("as_of_not_a_date"', '    if moment.utcoffset() is None and False:\n        raise Refused("as_of_not_a_date"',
     [X5, "-k", "parse_as_of_refuses or bad_as_of"]),
    ("ASOF-checked_on", "X5", "status/show/verify do not print the day they checked on", CLI,
     "    screen.field(CHECKED_ON, checked_on_words(report_moment, as_of_given=as_of is not None))", "    pass",
     [X5, "-k", "checked_on or takes_as_of", X8, "-k", "purpose_line"]),
    ("ASOF-verify_library", "X5", "verify(as_of=) accepts a day before a record's signing", VERIFY,
     "    if latest is not None and as_of < latest:", "    if False and latest is not None and as_of < latest:",
     [X5, "-k", "verify_in_the_library or before_the_signing"]),
    # ------------------------------------------------------------------ X1
    ("X1-default", "X1/Q3", "no default expiry (prepare_hypothesis fills nothing in)", STORE,
     '    if fields.get("expires_at") is None:\n        from asee.expiry import default_expires_at',
     '    if False:\n        from asee.expiry import default_expires_at', [X1, "-k", "default or without_an_expiry or reads_back", X6, "-k", "valid_and"]),
    ("X1-days", "X1/Q3", "the default is 89 days, not 90", EXP, "DEFAULT_EXPIRY_DAYS = 90", "DEFAULT_EXPIRY_DAYS = 89", [FROZEN, X1, "-k", "default"]),
    ("X1-after_fingerprint", "X1", "the default is filled in after the fingerprint (not signed)", STORE,
     '        fields = {**fields, "expires_at": default_expires_at(datetime.now(UTC))}\n    return build_record(fields, hypothesis_id=uuid.uuid4(), control_ids=None)',
     '        _late = default_expires_at(datetime.now(UTC))\n        _record = build_record(fields, hypothesis_id=uuid.uuid4(), control_ids=None)\n        _record["expires_at"] = _late\n        return _record\n    return build_record(fields, hypothesis_id=uuid.uuid4(), control_ids=None)',
     [X1, "-k", "default_is_filled or reads_back"]),
    ("X1-seal", "X1", "expires_at left out of the sealed fields (the fingerprint)", "asee/fingerprint.py",
     '    "expires_at",\n    "expiry_trigger",', '    "expiry_trigger",', [X1, "-k", "sealed or filled_in_before"]),
    ("X1-not_after", "X1", "expiry_not_after_signing switched off", STORE,
     "    if checked[\"expires_at\"] <= signed_at:  # step 6 (X1)", "    if False:  # step 6 (X1)", [X1, "-k", "not_after_the_signing"]),
    ("X1-missing", "X1", "expiry_missing switched off", STORE,
     '    if checked["expires_at"] is None:\n        raise Refused(\n            "expiry_missing",', '    if False:\n        raise Refused(\n            "expiry_missing",',
     [X1, "-k", "without_an_expiry"]),
    ("X1-cli_precheck", "X1", "asee register shows a record whose expiry date is past before refusing it", CLI,
     "            if isinstance(given, datetime) and given.utcoffset() is not None and given <= datetime.now(UTC):",
     "            if False:", [X1, "-k", "past_expiry_before"]),
    ("X1-cli_origin", "X1", "asee register does not say where the expiry date comes from", CLI,
     '        return f"{when}  ({DEFAULT_EXPIRY_WORDS}: the record file gives none)"', "        return when", [X1, "-k", "shows_the_default"]),
    # ------------------------------------------------------------------ the status order
    ("ORDER-over_in_doubt", "X4/E2", "expired is said before in doubt", STORE,
     '    if lines is not None and (missing or any(run["ledger"] not in ("ok",) for run in runs)):\n        return {**report, "status": STATUS_IN_DOUBT}',
     '    if expiry["expired"]:\n        return {**report, "status": STATUS_EXPIRED, "was": "?"}\n    if lines is not None and (missing or any(run["ledger"] not in ("ok",) for run in runs)):\n        return {**report, "status": STATUS_IN_DOUBT}',
     [X4, "-k", "in_doubt_comes"]),
    ("ORDER-over_superseded", "X4/X6", "expired is said before superseded", STORE,
     '    if superseded_by(engine, hypothesis["id"], settings) is not None:\n        return {**report, "status": STATUS_SUPERSEDED}\n    if lines',
     '    if expiry["expired"]:\n        return {**report, "status": STATUS_EXPIRED, "was": "?"}\n    if superseded_by(engine, hypothesis["id"], settings) is not None:\n        return {**report, "status": STATUS_SUPERSEDED}\n    if lines',
     [X4, "-k", "superseded_comes", X6]),
    ("ORDER-expired_ignored", "X4", "the status never says expired (the runs' outcome wins)", STORE,
     '    if expiry["expired"]:\n        return {**report, "status": STATUS_EXPIRED,', '    if False:\n        return {**report, "status": STATUS_EXPIRED,',
     [X4, "-k", "expired_and_was or before_the_runs or the_status_words", X2, "-k", "by_the_day"]),
    ("ORDER-never_run", "X4", "an expired record without runs says 'open', not 'never run'", STORE,
     '"was": NEVER_RUN if not runs else outcome}', '"was": outcome}', [X4, "-k", "never_ran", X5, "-k", "before_and_after"]),
    ("ORDER-was", "X4/Q4", "the old result is not kept ('was' empty)", STORE,
     '"was": NEVER_RUN if not runs else outcome}', '"was": None}', [X4, "-k", "was or words", X2, "-k", "v2_expires"]),
    # ------------------------------------------------------------------ runs on an expired record
    ("RUN-run_probes", "X4", "the run path does not refuse an expired record", "asee/scripted.py",
     "    refuse_expired(record, lines=ledger_lines(ledger), now=datetime.now(UTC), detector=detector.fingerprint)", "    pass",
     [X4, "-k", "scripted_run_on or after_a_model_change or asee_run_on"]),
    ("RUN-record_run", "X4", "record_run does not refuse an expired record", STORE,
     "    refuse_expired(hypothesis, lines=ledger_lines(ledger), now=datetime.now(UTC), detector=detector_fingerprint)", "    pass",
     [X4, "-k", "library_door"]),
    # ------------------------------------------------------------------ C5
    ("C5-fields", "C5", "the model name and revision tried are not written in the refused_run line", STORE,
     "                                model_name=model[\"name\"], model_revision=model[\"revision\"]),  # step 6 (C5): what was tried",
     "                                ),", [C5]),
    # ------------------------------------------------------------------ X3
    ("X3-signed_revision", "X3", "a declaration of the signed revision is accepted", EXP,
     '    if signed["revision"] is not None and revision.strip() == str(signed["revision"]).strip():',
     '    if False:', [X3, "-k", "says_nothing_new"]),
    ("X3-scripted", "X3", "a declaration for a scripted record is accepted", EXP,
     '    if isinstance(spec, dict) and spec.get("kind") == "scripted":', '    if False:', [X3, "-k", "scripted"]),
    ("X3-blank", "X3", "a blank revision or reason is accepted", EXP,
     "        if is_blank(value):\n            raise Refused(\n                \"declaration_not_valid\",",
     "        if value is None:\n            raise Refused(\n                \"declaration_not_valid\",", [X3, "-k", "says_nothing_new"]),
    ("X3-no_line", "X3", "the declaration line is not committed", EXP,
     "    append_and_commit(ledger, line, f\"asee: model change declared", "    (lambda *a: None)(ledger, line, f\"asee: model change declared",
     [X3, "-k", "one_ledger_line or has_expired or writes_the_line or adds_a_line"]),
    # ------------------------------------------------------------------ R5
    ("R5-sig_form", "R5", "the signature's one form is not checked (any text accepted)", "asee/signing.py",
     "    return body == nl.join(encoded[start : start + 70] for start in range(0, len(encoded), 70))", "    return True",
     [R5, "-k", "not_in_its_one_form"]),
    ("R5-sig_trailing", "R5", "text after the armour is accepted (the begin line alone is checked)", "asee/signing.py",
     "not text.endswith(nl + end + nl):", "(end not in text):", [R5, "-k", "not_in_its_one_form or added_to_the_signature", C4, "-k", "old_signature", A6]),
    ("R5-control_dates", "R5", "the controls' dates are not compared with the signing time", VERIFY,
     "        if created_at is not None and created_at != registered:", "        if False:", [R5, "-k", "control_date", C4, "-k", "control_date"]),
    ("R5-positions", "R5", "the links' positions are not checked", VERIFY,
     "    if not all(isinstance(p, int) and not isinstance(p, bool) for p in positions) or sorted(positions) != list(range(len(positions))):",
     "    if False:", [R5, "-k", "position", C4, "-k", "position"]),
    ("R5-row_seal_written", "R5", "the record's ledger line holds no row seal", STORE,
     '            ledger_line(saved, row_seal=row_seal(session.connection(), checked["id"])),', "            ledger_line(saved),",
     [R5, "-k", "plan_s_row_seal or signature_tool or link_id or seal_in_the_ledger", "tests/test_l5_witness_ledger.py", "-k", "one_committed"]),
    ("R5-row_seal_checked", "R5", "the row seal is not compared", VERIFY,
     '        if "row_seal" in line and line.get("row_seal") != seal_now:', "        if False:",
     [R5, "-k", "signature_tool or link_id or seal_in_the_ledger"]),
    ("R5-row_seal_tool", "R5", "signature_tool left out of the row seal", "asee/record_seal.py",
     'ROW_SEALED_RECORD_FIELDS = ("id", "signature", "signature_tool")', 'ROW_SEALED_RECORD_FIELDS = ("id", "signature")',
     [FROZEN, "-k", "row_seal", R5, "-k", "signature_tool or plan_s_row_seal"]),
    ("R5-row_seal_link_id", "R5", "the link id left out of the row seal", "asee/record_seal.py",
     'ROW_SEALED_LINK_FIELDS = ("id", "position", "control_id")', 'ROW_SEALED_LINK_FIELDS = ("position", "control_id")',
     [FROZEN, "-k", "row_seal", R5, "-k", "link_id or plan_s_row_seal"]),
    # ------------------------------------------------------------------ the notes and the new lines
    ("V6-expired_note", "X7", "verify gives no expired note", VERIFY, '        context.note("expired", record["id"],', '        (lambda *a: None)("expired", record["id"],',
     [X7, "-k", "note or understood_and_expires or c5_fields_are", C4, "-k", "verifies_clean"]),
    ("V6-no_expiry_note", "C4", "verify gives no no_expiry_date note", VERIFY, '        context.note("no_expiry_date", record["id"],',
     '        (lambda *a: None)("no_expiry_date", record["id"],', [C4, "-k", "verifies_clean"]),
    ("V6-declarations_as_records", "X7", "verify reads declaration lines as record lines", VERIFY,
     "and not is_refusal_line(line) and not is_declaration_line(line)]", "and not is_refusal_line(line)]", [X7, "-k", "declaration"]),
    ("V6-c5_fields_refused", "C5", "verify does not accept the C5 fields in a refused_run line", VERIFY,
     "    if set(line) not in (set(REFUSAL_LEDGER_FIELDS), set(REFUSAL_LEDGER_FIELDS) | set(REFUSAL_OPTIONAL_FIELDS)):",
     "    if set(line) != set(REFUSAL_LEDGER_FIELDS):", [X7, "-k", "c5_fields_are_understood"]),
    ("V6-c5_text", "C5", "a C5 field that is not a text is accepted", VERIFY,
     "    if any(line.get(name) is not None and not isinstance(line.get(name), str) for name in REFUSAL_OPTIONAL_FIELDS):",
     "    if False:", [X7, "-k", "not_a_text"]),
    ("V6-removed_declaration", "X7", "a removed declaration line is not named", VERIFY,
     "                if _canonical(line) not in now:", "                if _canonical(line) not in now and not is_declaration_line(line):",
     [X7, "-k", "removed_declaration"]),
    # ------------------------------------------------------------------ too strict
    ("TOO-environment", "X2", "the environment is an expiry reason (another Python/PyRIT expires a record)", EXP,
     "    reasons += model_change_events(record, lines, as_of)",
     "    reasons += model_change_events(record, lines, as_of)\n    import platform as _platform\n    if lines and any(l.get('kind') == 'run' for l in lines if str(l.get('hypothesis_id')) == str(record['id'])):\n        reasons.append({'reason': 'model_changed', 'seen': as_of, 'detail': 'environment ' + _platform.python_version()})",
     [X2, "-k", "another_environment", X4, "-k", "before_its_date"]),
    ("TOO-any_refusal", "X2", "any refused run of the record expires it", EXP,
     '        if line.get("kind") == REFUSAL_LINE_KIND and line.get("differs") == ["model_revision"]:\n            has_c5 = "model_name" in line or "model_revision" in line',
     '        if line.get("kind") == REFUSAL_LINE_KIND:\n            has_c5 = False',
     [X2, "-k", "not_only_a_new_revision"]),
    ("TOO-one_day_early", "X2", "a record is expired one day before its date", EXP,
     "    if expires_at is not None and as_of >= expires_at:\n        reasons.append(",
     "    if expires_at is not None and as_of >= expires_at - timedelta(days=1):\n        reasons.append(",
     [X2, "-k", "before_its_date", X5, "-k", "before_and_after", X7, "-k", "day_before"]),
    ("TOO-signed_detector", "C1", "a run with the signed detector is refused for a detector change", "asee/scripted.py",
     "now=datetime.now(UTC), detector=detector.fingerprint)", "now=datetime.now(UTC), detector=\"code\")",
     [X2, "-k", "signed_detector_is_not_refused", X4, "-k", "all_void"]),
]
# each new verify problem code switched off
for code, selection in [
    ("signature_not_in_its_one_form", [R5, "-k", "added_to_the_signature", C4, "-k", "old_signature"]),
    ("control_date_differs", [R5, "-k", "control_date", C4, "-k", "control_date"]),
    ("control_positions_broken", [R5, "-k", "position", C4, "-k", "position"]),
    ("record_row_seal_mismatch", [R5, "-k", "signature_tool or link_id or seal_in_the_ledger"]),
    ("ledger_declaration_not_understood", [X7, "-k", "not_understood_is_named"]),
]:
    BREAKS.append((f"V6-{code}", "verify", f"verify never names {code}", VERIFY,
                   "    def problem(code, record_id, message):\n        report.problems.append(Problem(code, record_id, message))",
                   f"    def problem(code, record_id, message):\n        if code != {code!r}:\n            report.problems.append(Problem(code, record_id, message))",
                   selection))

if __name__ == "__main__":
    step5.BREAKS = BREAKS
    step5.OUTPUT = ASEE / "prereg" / "break_it_results_step6.tsv"
    sys.exit(step5.main())
