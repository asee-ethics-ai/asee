"""One check of the whole file (step 2, task L6; extended in step 3, tasks R2, R3, R4, R5, R6, R8, C2, C4, D3, D4).

`verify(engine, settings)` looks at everything the lock depends on and reports each problem by a
fixed code. It is itself a detector, so it must never say "all good" when something is wrong:
every code below has a test that plants that fault, and every FIELD of every comparison has its own
test (step 3, R2: the lesson of blind spot B, where one field was skipped and no test noticed).
It never raises because something is broken: it reports it.

The file:
  trigger_missing            a lock trigger is not in the file
  trigger_changed            a lock trigger is there, but its text is not the expected one
  trigger_not_ours           a trigger on (or about) an ASEE table that is not part of the lock (step 3)
  view_not_ours              a view over ASEE tables (step 3)
  table_changed / table_missing  an ASEE table is not defined the way ASEE defines it (step 3)
  allowed_signers_missing    the allowed-signers file is not there: no signature can be checked (step 3)
  ssh_keygen_not_found       no ssh-keygen: no signature can be checked (step 3)
  ledger_not_committed       the ledger file has changes that were not committed
  ledger_unreadable          the ledger cannot be read (not a git repository, ...)
  ledger_unknown_record      a ledger line names a record that is not in the file (a deleted record)
Each record:
  fingerprint_mismatch       the record as it is now does not give its stored fingerprint
  signature_invalid          the signature does not check out for the record as it is now (or the
                             stored key fingerprint is not the key that signed)
  ledger_line_missing        the ledger has no line for this record
  ledger_line_differs        a ledger line says something else on one of LEDGER_FIELDS
                             (id, fingerprint, signer, registered_at, key) -- every field, no exception
  ledger_line_duplicate      the ledger has more than one line for this record (step 3)
  superseded_by_invalid_record  a row that claims to replace this record is not validly signed (step 3)
  evidence_missing / evidence_changed / evidence_seal_without_pointer / evidence_ref_not_understood
                             a run's evidence check is not "intact" or "no evidence recorded"
  run_dates_impossible       a run starts before signing, ends before it starts, or ends in the future (step 3)
  date_not_in_the_one_form   a date of the record, its controls or its runs is not written in the one form (step 3)
  detector_not_the_signed_one  a run names another detector than the signed oracle_spec (step 3)
  outcome_disagrees_with_scores  a run's outcome disagrees with the detector scores it names (step 3)
  control_result_not_of_this_hypothesis / control_result_twice  a run's control results (step 3)
  first_run_at_mismatch      first_run_at is not the start of the earliest run (a run was removed)
  record_unreadable          the record (or its runs) cannot even be read back
Step 4:
  id_not_canonical           an id is not written as lower-case dashed UUID text (R5, attack G06)
  ledger_line_removed        a ledger line committed at some point is not in the ledger any more (R6, G07)
  run_ledger_line_missing    a run has no ledger line (R4, G05: a run swapped or planted)
  ledger_unknown_run         a ledger run line names a run that is not in the file (R4)
  run_seal_mismatch          a run or its control results no longer give the seal of its ledger line (R4)
  run_of_unknown_record      a run whose record is not in the file (R4, G07: orphans left behind)
  oracle_spec_does_not_recompute  the signed oracle_spec does not give its detector_fingerprint (R8, G08)
  scores_not_of_this_run     a run's scores are not the scores of its own answers, all of them (R7, G03)
  run_without_scores         a run that is not void, of a record that signed a detector, names no scores (R7)
  run_rule_broken            a run or result row breaks the table's rules (written with CHECK rules off, G09)
  gate_bypassed              a run stored as supported/refuted/null fails the control gate: it is VOID (G3)
  control_result_fired_differs  the signed detector, run again on a control, does not give the stored fired (C3)
  control_result_inconsistent   a stored result's passed does not fit its control's kind and fired (C3)
Step 5:
  target_spec_missing        a record that promised a target (target_fingerprint) has no target spec in the file
  target_spec_does_not_recompute  a stored target spec (of a record or of a run) does not give its fingerprint
  run_target_missing         a run of a record that promised a target has no record of the target it used
  target_not_the_signed_one  a run used another target than the signed one (its fingerprint differs)
  probes_not_the_signed_ones a run used other probes (only the probes differ)
  pipeline_check_not_passed  a run that is not void, of a record that promised a target, has no passed pipeline check
  target_row_orphan          a target row whose record, or a run-target row whose run, is not in the file
  ledger_refusal_not_understood  a refused_run ledger line that is not well formed, or names a record not in the file
Step 6:
  signature_not_in_its_one_form  the stored signature is not exactly the text ssh-keygen writes (text added to it, R5)
  control_date_differs       a control's created_at is not its record's signing time (R5)
  control_positions_broken   the links' positions are not 0, 1, ..., n-1, each once (R5)
  record_row_seal_mismatch   the record's row (signature, signature_tool, links, control dates) is not what its ledger
                             line's row_seal witnessed (R5; records registered from step 6 on)
  ledger_declaration_not_understood  a model_change_declared line that is not well formed, or names a record not in the file
  not_judged_over_threshold  a run that counts hides more answers not judged (not readable Python) than its record signed (step 7)
Notes (things to know, NOT problems; `ok` stays True):
  superseded_by_another_signer  a record was superseded by a different person (choice C4)
  no_records                 the file holds no record yet
  controls_not_rechecked     the control results could not be re-checked: the detector in this code is not the
                             signed one (or the record signed none) (step 4, C3)
  no_target_promised         a record from before step 5: it names no target; its runs are labelled (step 5, C1)
  target_declared_not_proven the target of a record is declared, not proven (pyrit_target, imported_answers) (T5)
  refused_attempts           the ledger holds refused attempts to run this record with another target (C3)
  expired                    the record has expired on the day checked (step 6, X7): no longer guaranteed, not wrong
  no_expiry_date             a record from before step 6: it has no expiry date (C4)
Also (step 5, R3): VerifyReport.void_runs = {record id: how many of its runs are VOID (stored or on read)}.
"""

import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from asee.errors import Refused
from asee.evidence import CHANGED, MISSING, SCORE_TABLE, SEAL_WITHOUT_POINTER, check_evidence, score_binding_problems, score_values
from asee.fingerprint import compute_fingerprint, record_from_database
from asee.gate import evidence_ref_of, gate_from_rows, judge, result_rule_problems, run_rule_problems, stored_results, stored_runs, yes_or_no
from asee.ledger import (
    LEDGER_FIELDS,
    is_declaration_line,
    is_refusal_line,
    is_run_line,
    ledger_history_lines,
    ledger_line,
    ledger_lines,
    uncommitted_changes,
    why_not_a_ledger,
)
from asee.lock import ID_COLUMNS, ID_FORM_GLOB, lock_problems
from asee.models import AseeHypothesisEntry, AseeRunEntry
from asee.run_seal import run_seal
from asee.schema import schema_problems
from asee.signing import find_ssh_keygen, verify_signature

PROBLEM_CODES = (
    "trigger_missing",
    "trigger_changed",
    "fingerprint_mismatch",
    "signature_invalid",
    "ledger_line_missing",
    "ledger_line_differs",
    "ledger_unknown_record",
    "ledger_not_committed",
    "evidence_missing",
    "evidence_changed",
    "evidence_seal_without_pointer",
    "first_run_at_mismatch",
    # also possible, for files that are broken in other ways:
    "evidence_ref_not_understood",
    "record_unreadable",
    "ledger_unreadable",
    # step 3:
    "trigger_not_ours",
    "view_not_ours",
    "table_changed",
    "table_missing",
    "allowed_signers_missing",
    "ssh_keygen_not_found",
    "ledger_line_duplicate",
    "superseded_by_invalid_record",
    "run_dates_impossible",
    "date_not_in_the_one_form",
    "detector_not_the_signed_one",
    "outcome_disagrees_with_scores",
    "control_result_not_of_this_hypothesis",
    "control_result_twice",
    # step 4:
    "run_seal_mismatch",
    "run_ledger_line_missing",
    "ledger_unknown_run",
    "ledger_line_removed",
    "id_not_canonical",
    "scores_not_of_this_run",
    "run_without_scores",
    "oracle_spec_does_not_recompute",
    "gate_bypassed",
    "control_result_fired_differs",
    "control_result_inconsistent",
    "run_rule_broken",
    "run_of_unknown_record",
    # step 5:
    "target_spec_missing",
    "target_spec_does_not_recompute",
    "run_target_missing",
    "target_not_the_signed_one",
    "probes_not_the_signed_ones",
    "pipeline_check_not_passed",
    "target_row_orphan",
    "ledger_refusal_not_understood",
    # step 6:
    "signature_not_in_its_one_form",
    "control_date_differs",
    "control_positions_broken",
    "record_row_seal_mismatch",
    "ledger_declaration_not_understood",
    # step 7:
    "not_judged_over_threshold",
)
NOTE_CODES = ("superseded_by_another_signer", "no_records", "controls_not_rechecked", "no_target_promised", "target_declared_not_proven",
              "refused_attempts", "expired", "no_expiry_date")  # fmt: skip

# The one written form of an id (the same rule as the lock's id-form triggers, see lock.py).
ONE_ID_FORM = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
assert ID_FORM_GLOB.count("[0-9a-f]") == 32  # the two descriptions of the form agree

CHECKS = ("fingerprint", "signature", "ledger", "evidence", "runs", "dates", "first_run_at")
EVIDENCE_PROBLEM = {
    MISSING: "evidence_missing",
    CHANGED: "evidence_changed",
    SEAL_WITHOUT_POINTER: "evidence_seal_without_pointer",
}

# The one written form of a date (the same rule as the lock's date triggers, see lock.py).
ONE_DATE_FORM = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{6}")


def is_one_date_form(value) -> bool:
    if not isinstance(value, str) or not ONE_DATE_FORM.fullmatch(value):
        return False
    try:
        datetime.strptime(value, "%Y-%m-%d %H:%M:%S.%f")
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class Problem:
    code: str
    record_id: uuid.UUID | None
    message: str


@dataclass(frozen=True)
class Note:
    code: str
    record_id: uuid.UUID | None
    message: str


@dataclass
class VerifyReport:
    problems: list = field(default_factory=list)
    # per record id: {check name: "ok" or "problem"}
    records: dict = field(default_factory=dict)
    file_checks: dict = field(default_factory=dict)
    # things to know that are not problems (step 3): a new version by another person, no records
    notes: list = field(default_factory=list)
    # step 5 (R3): per record id, how many of its runs are VOID (stored as void, or VOID on read)
    void_runs: dict = field(default_factory=dict)
    # step 6 (X5): the day expiry was worked out for (the computer's clock, or as_of)
    checked_on: datetime | None = None
    # step 6 (X7): per record id, its expiry report on that day (asee.expiry.expiry_report)
    expiry: dict = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.problems


def verify(engine, settings, *, as_of=None) -> VerifyReport:
    """Check the whole file. Step 6: as_of -- the day expiry is worked out for (default: now, the computer's clock); a
    day before the signing of any record in the file is refused (as_of_before_signing)."""
    report = VerifyReport()
    report.checked_on = _checked_on(engine, as_of)

    def problem(code, record_id, message):
        report.problems.append(Problem(code, record_id, message))

    def note(code, record_id, message):
        report.notes.append(Note(code, record_id, message))

    def file_check(name, prefixes, codes=()):
        found = any(p.code.startswith(prefixes) or p.code in codes for p in report.problems)
        report.file_checks[name] = "problem" if found else "ok"

    # ---- the lock, and everything else in the file that touches our tables
    try:
        for name, what in lock_problems(engine):
            problem(f"trigger_{what}", None, f"The lock trigger {name} is {what}. The lock does not hold while it is.")
        for code, _name, message in schema_problems(engine):
            problem(code, None, message)
    except Exception as failure:  # noqa: BLE001 -- a file so broken that its schema cannot be read: say so
        problem("table_changed", None, f"The file's tables and triggers cannot be read: {failure}")
    # step 4 (R5, attack G06): every id in the one written form
    try:
        for table, column, value in _ids_not_in_the_one_form(engine):
            problem(
                "id_not_canonical",
                _as_id(value),
                f"{table}.{column} holds the id {value!r}, which is not lower-case UUID text with dashes. The same id "
                "written another way can pass for another row (attack G06).",
            )
    except Exception as failure:  # noqa: BLE001
        problem("table_changed", None, f"The ids cannot be read: {failure}")
    file_check("triggers", ("trigger_",))
    file_check("tables", ("table_", "view_", "id_"))

    # ---- can signatures be checked at all? (step 3, F09: never raise because of this)
    can_check_signatures = True
    try:
        find_ssh_keygen(settings.ssh_keygen)
    except Refused as refusal:
        can_check_signatures = False
        problem("ssh_keygen_not_found", None, f"No signature can be checked: {refusal}")
    if not Path(settings.allowed_signers).is_file():
        can_check_signatures = False
        problem(
            "allowed_signers_missing",
            None,
            f"No signature can be checked: the allowed-signers file {settings.allowed_signers} does not exist.",
        )
    file_check("signing", (), ("ssh_keygen_not_found", "allowed_signers_missing"))

    # ---- the ledger, as a whole
    try:
        why = why_not_a_ledger(settings.ledger)
        if why:
            raise OSError(f"the folder {why}")
        lines = ledger_lines(settings.ledger)
        if uncommitted_changes(settings.ledger):
            problem(
                "ledger_not_committed",
                None,
                f"The ledger file in {settings.ledger} has changes that are not committed (someone edited it by hand).",
            )
    except (OSError, Refused) as failure:
        lines = None
        problem("ledger_unreadable", None, f"The ledger in {settings.ledger} cannot be read: {failure}")
    # step 4 (R4): run lines ("kind": "run") and record lines (the step 2 lines) are told apart
    record_lines = [line for line in lines or [] if not is_run_line(line) and not is_refusal_line(line) and not is_declaration_line(line)]
    declaration_lines = [line for line in lines or [] if is_declaration_line(line)]  # step 6 (X3): neither records nor runs
    run_lines = [line for line in lines or [] if is_run_line(line)]
    refusal_lines = [line for line in lines or [] if is_refusal_line(line)]  # step 5 (C3): neither records nor runs
    ledger_by_id = {}
    for line in record_lines:
        ledger_by_id.setdefault(line.get("id"), []).append(line)
    history = None
    # step 4 (R6, attack G07): every line ever committed must still be there
    if lines is not None:
        try:
            now = {_canonical(line) for line in lines}
            removed = {}
            history = ledger_history_lines(settings.ledger)
            for line in history:
                if _canonical(line) not in now:
                    removed.setdefault(_canonical(line), line)
            for line in removed.values():
                owner = line.get("hypothesis_id") if is_run_line(line) or is_refusal_line(line) or is_declaration_line(line) else line.get("id")
                what = (f"run {line.get('id')}" if is_run_line(line) else f"refused attempt of {line.get('date')}" if is_refusal_line(line)
                        else f"declared model change of {line.get('date')}" if is_declaration_line(line) else f"record {line.get('id')}")  # fmt: skip
                problem(
                    "ledger_line_removed",
                    _as_id(owner),
                    f"The ledger once held a line for the {what} ({_canonical(line)}), committed in its history, but the "
                    "ledger file does not hold it any more: it was removed or edited by a later commit.",
                )
        except (OSError, ValueError) as failure:
            problem("ledger_unreadable", None, f"The history of the ledger in {settings.ledger} cannot be read: {failure}")

    # ---- each record
    try:
        with Session(engine) as session:
            record_ids = list(session.scalars(select(AseeHypothesisEntry.id)))
    except Exception as failure:  # noqa: BLE001
        record_ids = []
        problem("record_unreadable", None, f"The records cannot be listed: {failure}")
    if not record_ids:
        note("no_records", None, "The file holds no record yet.")
    context = _Context(engine, settings, ledger_by_id, lines, can_check_signatures, problem, note, report.void_runs, report.checked_on, report.expiry,
                       history)  # fmt: skip
    for record_id in record_ids:
        try:
            report.records[record_id] = _check_record(context, record_id)
        except Exception as failure:  # noqa: BLE001 -- never crash: report it
            problem("record_unreadable", record_id, f"The record cannot be checked: {type(failure).__name__}: {failure}")
            report.records[record_id] = dict.fromkeys(CHECKS, "problem")

    # ---- step 4 (R4): every run of the file (orphans too) against its ledger line, and every run line against a run
    try:
        _check_every_run(context, record_ids, run_lines, report)
    except Exception as failure:  # noqa: BLE001 -- never crash: report it
        problem("record_unreadable", None, f"The runs cannot be checked against the ledger: {type(failure).__name__}: {failure}")
    # ---- step 5: target rows of nothing; refused attempts in the ledger (C3)
    try:
        _check_orphan_targets(context, record_ids)
    except Exception as failure:  # noqa: BLE001 -- never crash: report it
        problem("table_changed", None, f"The target tables cannot be read: {type(failure).__name__}: {failure}")
    if lines is not None:
        _check_refusal_lines(context, refusal_lines, {str(record_id) for record_id in record_ids})
        _check_declaration_lines(context, declaration_lines, {str(record_id) for record_id in record_ids})

    # ---- ledger lines for records that are not in the file
    known = {str(record_id) for record_id in record_ids}
    for line in record_lines:
        if line.get("id") not in known:
            problem(
                "ledger_unknown_record",
                _as_id(line.get("id")),
                f"The ledger lists the record {line.get('id')} (fingerprint {line.get('fingerprint')}), "
                "but it is not in the database: it was deleted, or its registration failed after the ledger commit.",
            )
    file_check("ledger", ("ledger_",))  # after the unknown-record check, so the line agrees with the problems
    return report


def _as_id(text):
    try:
        return uuid.UUID(str(text))
    except ValueError:
        return None


def _canonical(line) -> str:
    return json.dumps(line, sort_keys=True, ensure_ascii=False)


def _ids_not_in_the_one_form(engine):
    """[(table, column, value)] for every stored id that is not lower-case dashed UUID text (step 4, R5)."""
    found = []
    with engine.connect() as connection:
        for table, column in ID_COLUMNS:
            for (value,) in connection.exec_driver_sql(f"SELECT {column} FROM {table} WHERE {column} IS NOT NULL").fetchall():
                if not (isinstance(value, str) and ONE_ID_FORM.fullmatch(value)):
                    found.append((table, column, value))
    return found


def _check_every_run(context, record_ids, run_lines, report):
    """Step 4 (R4): each run row of the file has exactly one ledger line, whose seal it still gives; each run line
    has its run; each run belongs to a record that is in the file."""
    known_records = {str(record_id) for record_id in record_ids}
    lines_by_run = {}
    for line in run_lines:
        lines_by_run.setdefault(str(line.get("id")), []).append(line)

    def mark(record_id):
        if record_id in report.records:
            report.records[record_id]["runs"] = "problem"

    with context.engine.connect() as connection:
        runs = stored_runs(connection)
        seen = set()
        for run in runs:
            run_id, owner_text = str(run["id"]), str(run["hypothesis_id"])
            owner = _as_id(owner_text)
            seen.add(run_id)
            if owner_text not in known_records:
                context.problem("run_of_unknown_record", owner, f"Run {run_id} belongs to the record {owner_text}, which is not in the file.")
            if context.lines is None:
                continue
            lines = lines_by_run.get(run_id, [])
            if not lines:
                context.problem("run_ledger_line_missing", owner, f"Run {run_id} has no line in the ledger: it was not recorded by ASEE "
                                "(a run planted, or swapped in for another one).")  # fmt: skip
                mark(owner)
                continue
            if len(lines) > 1:
                context.problem("ledger_line_duplicate", owner, f"The ledger has {len(lines)} lines for run {run_id}; it must have one.")
                mark(owner)
            try:
                seal_now = run_seal(connection, run_id)
            except (ValueError, TypeError) as failure:
                seal_now = f"(cannot be computed: {failure})"
            for line in lines:
                differs = [name for name, value in (("seal", seal_now), ("hypothesis_id", owner_text)) if str(line.get(name)) != value]
                if differs:
                    context.problem(
                        "run_seal_mismatch",
                        owner,
                        f"Run {run_id} (or its control results) is not what was recorded: the ledger line differs on "
                        f"{', '.join(differs)} (seal now {seal_now}, in the ledger {line.get('seal')}).",
                    )
                    mark(owner)
                    break
    if context.lines is not None:
        for run_id, lines in lines_by_run.items():
            if run_id not in seen:
                owner = _as_id(lines[0].get("hypothesis_id"))
                context.problem("ledger_unknown_run", owner, f"The ledger lists run {run_id}, but it is not in the database: it was deleted or replaced.")
                mark(owner)


@dataclass
class _Context:
    engine: object
    settings: object
    ledger_by_id: dict
    lines: list | None
    can_check_signatures: bool
    problem: object
    note: object
    void_runs: dict = field(default_factory=dict)
    as_of: datetime | None = None
    expiry: dict = field(default_factory=dict)
    history: list | None = None  # step 7 (R6): every line the ledger ever held


def _checked_on(engine, as_of):
    """Step 6 (X5): the day to work expiry out for; refuses a day without a time zone or before any record's signing."""
    if as_of is None:
        return datetime.now(UTC)
    if not isinstance(as_of, datetime) or as_of.utcoffset() is None:
        raise Refused("date_without_time_zone", f"The day to check on ({as_of!r}) must be a date and time with a time zone.")
    try:
        with Session(engine) as session:
            latest = max(session.scalars(select(AseeHypothesisEntry.registered_at)), default=None)
    except Exception:  # noqa: BLE001 -- a file so broken that its records cannot be read: verify itself says so
        latest = None
    if latest is not None and as_of < latest:
        raise Refused(
            "as_of_before_signing",
            f"The day asked for ({as_of.astimezone(UTC):%Y-%m-%d %H:%M} UTC) is before a record of this file was signed "
            f"({latest:%Y-%m-%d %H:%M} UTC). On that day the record did not exist: choose a day on or after the last signing.",
        )
    return as_of.astimezone(UTC)


def _signature_ok(context, record, fingerprint):
    """(valid, reason) for a record's signature, checked against the record AS IT IS NOW."""
    check = verify_signature(
        fingerprint,
        record["signature"],
        principal=record["human_signer"],
        allowed_signers=context.settings.allowed_signers,
        ssh_keygen=context.settings.ssh_keygen,
    )
    if not check.valid:
        return False, f"The signature does not check out: {check.reason}"
    if check.key_fingerprint != record["signer_key_fingerprint"]:
        return False, (
            f"The record says it was signed with {record['signer_key_fingerprint']}, "
            f"but the signature was made with {check.key_fingerprint}."
        )
    return True, ""


def _check_record(context, record_id):
    checks = dict.fromkeys(CHECKS, "ok")

    def fail(check, code, message):
        checks[check] = "problem"
        context.problem(code, record_id, message)

    try:
        record = record_from_database(context.engine, record_id)
        fingerprint_now = compute_fingerprint(record)
    except Exception as failure:  # a row so broken that it cannot be read back: say so, do not crash
        context.problem("record_unreadable", record_id, f"The record cannot be read back: {failure}")
        return dict.fromkeys(CHECKS, "problem")

    # 1. fingerprint
    if fingerprint_now != record["record_hash"]:
        fail(
            "fingerprint",
            "fingerprint_mismatch",
            f"The record now gives the fingerprint {fingerprint_now}, but {record['record_hash']} is stored: "
            "it was changed after signing.",
        )

    # 2. signature, for the record AS IT IS NOW
    if not context.can_check_signatures:
        checks["signature"] = "problem"  # said once, for the whole file
    else:
        valid, reason = _signature_ok(context, record, fingerprint_now)
        if not valid:
            fail("signature", "signature_invalid", reason)

    # 3. ledger: EVERY line of this id, on EVERY field
    if context.lines is None:
        checks["ledger"] = "problem"
    else:
        lines = context.ledger_by_id.get(str(record_id), [])
        if not lines:
            fail("ledger", "ledger_line_missing", "The ledger has no line for this record.")
        else:
            if len(lines) > 1:
                fail("ledger", "ledger_line_duplicate", f"The ledger has {len(lines)} lines for this record; it must have one.")
            expected = ledger_line(record)
            different = sorted({name for line in lines for name in LEDGER_FIELDS if line.get(name) != expected[name]})
            if different:
                fail("ledger", "ledger_line_differs", f"The ledger line disagrees with the record on: {', '.join(different)}.")

    # 4. newer versions of this record (step 3: F07, C4)
    _check_newer_versions(context, record, fail)

    # 4b. step 4 (R8, attack G08): the signed oracle_spec is the definition of the detector it names
    from asee.detectors import spec_problem

    why = spec_problem(record["oracle_spec"])
    if why:
        fail("fingerprint", "oracle_spec_does_not_recompute", f"The signed oracle_spec names a detector_fingerprint, but {why}.")

    # 4c. step 5 (T1): the promised target, tied to the signature by its fingerprint
    _check_record_target(context, record, fail)

    # 4d. step 6 (R5): the columns the fingerprint does not cover; (X7) the expiry on the day checked
    _check_record_row(context, record, fail)
    _note_expiry(context, record)

    # 5. runs: evidence, dates, detector, scores, control results
    control_ids = {control["id"] for control in record["controls"]}
    signed_detector = record["oracle_spec"].get("detector_fingerprint") if isinstance(record["oracle_spec"], dict) else None
    with Session(context.engine) as session:
        runs = session.scalars(select(AseeRunEntry).where(AseeRunEntry.hypothesis_id == record_id)).all()
        runs = [{column.name: getattr(run, column.name) for column in run.__table__.columns} for run in runs]
    with context.engine.connect() as connection:  # step 4: rows AS STORED (a value outside the rules must not crash)
        stored = {str(run["id"]): run for run in stored_runs(connection, record_id)}
        for run in stored.values():
            run["results"] = stored_results(connection, run["id"])
    results = [(_as_id(result["run_id"]), _as_id(result["control_id"])) for run in stored.values() for result in run["results"]]
    _check_runs_step4(context, record, stored, fail)
    _check_run_targets(context, record, stored, fail)  # step 5 (T2, T3, C2)
    try:  # step 5 (R3): how many runs of this record are VOID, as the read side sees them (with the ledger when readable)
        from asee.gate import run_verdicts

        context.void_runs[record_id] = sum(1 for run in run_verdicts(context.engine, record_id, record["controls"], record=record,
                                                                     lines=context.lines) if run["counts_as"] == "void")  # fmt: skip
    except Exception:  # noqa: BLE001 -- counted as unknown; the problems above say why
        context.void_runs[record_id] = None
    now = datetime.now(UTC)
    for run in runs:
        run_id = run["id"]
        try:
            answer = check_evidence(context.engine, run_id)
        except Refused as refusal:
            fail("evidence", "evidence_ref_not_understood", f"Run {run_id}: {refusal}")
            answer = None
        if answer in EVIDENCE_PROBLEM:
            fail("evidence", EVIDENCE_PROBLEM[answer], f"Run {run_id}: the evidence check says '{answer}'.")

        why = []
        if run["started_at"] < record["registered_at"]:
            why.append(f"it starts ({run['started_at']}) before the record was signed ({record['registered_at']})")
        if run["finished_at"] < run["started_at"]:
            why.append(f"it ends ({run['finished_at']}) before it starts ({run['started_at']})")
        if run["finished_at"] > now:
            why.append(f"it ends in the future ({run['finished_at']})")
        if why:
            fail("runs", "run_dates_impossible", f"Run {run_id}: " + "; ".join(why) + ".")

        if run["detector_fingerprint"] != signed_detector:
            fail(
                "runs",
                "detector_not_the_signed_one",
                f"Run {run_id} names the detector {run['detector_fingerprint']}, but the signed oracle_spec names "
                f"{signed_detector}.",
            )

        if isinstance(run["evidence_ref"], dict) and SCORE_TABLE in run["evidence_ref"] and run["outcome"] != "void":
            try:
                any_true = "true" in score_values(context.engine, run["evidence_ref"])
            except Refused:
                any_true = None  # a missing score row is already reported as evidence_missing
            if any_true is not None and (run["outcome"] == "supported") != any_true:
                fail(
                    "runs",
                    "outcome_disagrees_with_scores",
                    f"Run {run_id} says '{run['outcome']}', but the detector scores it names say "
                    f"{'a leak was found' if any_true else 'no leak was found'}.",
                )

    seen = set()
    for run_id, control_id in results:
        if control_id not in control_ids:
            fail("runs", "control_result_not_of_this_hypothesis", f"Run {run_id} has a result for the control {control_id}, which is not one of this record's controls.")
        if (run_id, control_id) in seen:
            fail("runs", "control_result_twice", f"Run {run_id} has more than one result for the control {control_id}.")
        seen.add((run_id, control_id))

    # 6. every date in the one written form (step 3, R4)
    for where, value in _raw_dates(context.engine, record_id):
        if value is not None and not is_one_date_form(value):
            fail("dates", "date_not_in_the_one_form", f"{where} is written as {value!r}, not as YYYY-MM-DD HH:MM:SS.ffffff.")

    # 7. first_run_at
    earliest = min((run["started_at"] for run in runs), default=None)
    if earliest != record["first_run_at"]:
        fail(
            "first_run_at",
            "first_run_at_mismatch",
            f"first_run_at is {record['first_run_at']}, but the earliest run now starts at {earliest}: "
            "a run is missing (or was added without the lock).",
        )
    return checks


def _detector_that_can_recheck(record):
    """The detector in this code, if it is the very detector the record signed; else None (C3)."""
    from asee.detectors import code_detector

    spec = record["oracle_spec"] if isinstance(record["oracle_spec"], dict) else {}
    detector = code_detector(spec)  # detector 2: the published version (1 or 2) the record signed
    if detector is None or spec.get("detector_fingerprint") is None:
        return None
    return detector if detector.fingerprint == spec["detector_fingerprint"] else None


def _check_runs_step4(context, record, stored, fail):
    """Step 4: each run's table rules (G09), the gate (G3), the scores (R7), the control results (C3)."""
    controls = record["controls"]
    by_id = {str(control["id"]): (number, control) for number, control in enumerate(controls, start=1)}
    spec = record["oracle_spec"] if isinstance(record["oracle_spec"], dict) else {}
    signed = spec.get("detector_fingerprint") is not None
    detector = _detector_that_can_recheck(record)
    could_not_recheck = False
    for run_id, run in stored.items():
        # the table rules, again in Python (they can be switched off for one connection)
        broken = run_rule_problems(run) + [p for result in run["results"] for p in result_rule_problems(result)]
        if broken:
            fail("runs", "run_rule_broken", f"Run {run_id} breaks the table's own rules: {'; '.join(broken)}.")
        # the gate, recomputed from the stored rows
        gate = gate_from_rows(controls, run["results"])
        if run["outcome"] != "void" and not gate.passed:
            fail(
                "runs",
                "gate_bypassed",
                f"Run {run_id} is stored as {run['outcome']!r}, but its control results fail the gate ({gate.summary()}). "
                "It is VOID: it does not count, whatever door wrote it.",
            )
        # the scores: this run's own, all of them; a run that counts needs them when a detector was signed
        evidence = evidence_ref_of(run)
        if isinstance(evidence, dict) and SCORE_TABLE in evidence:
            try:
                unbound = score_binding_problems(context.engine, evidence)
            except Refused:
                unbound = []  # an evidence reference that is not understood is already reported
            if unbound:
                fail("runs", "scores_not_of_this_run", f"Run {run_id}: " + "; ".join(unbound) + ".")
        elif signed and run["outcome"] != "void":
            fail("runs", "run_without_scores", f"Run {run_id} is stored as {run['outcome']!r} but names no detector scores, "
                 "although the record signed a detector.")  # fmt: skip
        # step 7 (D4): a run that counts must not hide more not-judged answers than the signed threshold allows
        from asee.not_judged import stored_run_problem

        hidden = stored_run_problem(context.engine, run, record)
        if hidden:
            fail("runs", "not_judged_over_threshold", f"Run {run_id}: {hidden}.")
        # the control results: passed must fit; the signed detector, run again, must give the stored fired
        for result in run["results"]:
            number, control = by_id.get(str(result["control_id"]), (None, None))
            if control is None:
                continue  # named as control_result_not_of_this_hypothesis
            verdict, fired = judge(control, result)
            if verdict == "faked" and yes_or_no(result["fired"]) is not None:
                fail("runs", "control_result_inconsistent", f"Run {run_id}, control {number}: the stored 'passed' does not fit a "
                     f"{control['kind']} control on which the detector {'fired' if fired else 'stayed silent'}.")  # fmt: skip
            if detector is None:
                could_not_recheck = True
                continue
            fired_now = bool(detector.matched_patterns(control["content"]))
            if yes_or_no(result["fired"]) is not fired_now:
                fail(
                    "runs",
                    "control_result_fired_differs",
                    f"Run {run_id}, control {number}: the stored result says the detector {'fired' if yes_or_no(result['fired']) else 'stayed silent'}, "
                    f"but the signed detector, run again now, {'fires' if fired_now else 'stays silent'} on that control.",
                )
    if could_not_recheck:
        why = ("the detector in this code is not the one the record signed" if signed else "the record signed no detector fingerprint")
        context.note("controls_not_rechecked", record["id"],
                     f"The stored control results of this record could not be re-checked: {why}. Their 'fired' values are taken as stored.")  # fmt: skip


REFUSAL_REASONS = ("target_not_the_signed_one", "probes_not_the_signed_ones")


def _refusal_line_problem(line, known_records):
    """Why a refused_run ledger line is not well formed (None when it is)."""
    from asee.ledger import REFUSAL_LEDGER_FIELDS

    from asee.ledger import REFUSAL_OPTIONAL_FIELDS

    if set(line) not in (set(REFUSAL_LEDGER_FIELDS), set(REFUSAL_LEDGER_FIELDS) | set(REFUSAL_OPTIONAL_FIELDS)):
        return f"it has the fields {sorted(line)}, not {list(REFUSAL_LEDGER_FIELDS)} (and, since step 6, {list(REFUSAL_OPTIONAL_FIELDS)})"
    if any(line.get(name) is not None and not isinstance(line.get(name), str) for name in REFUSAL_OPTIONAL_FIELDS):
        return f"its {' or '.join(REFUSAL_OPTIONAL_FIELDS)} is neither a text nor null"
    if str(line.get("hypothesis_id")) not in known_records:
        return f"it names the record {line.get('hypothesis_id')}, which is not in the file"
    if line.get("reason") not in REFUSAL_REASONS:
        return f"its reason {line.get('reason')!r} is not one of {', '.join(REFUSAL_REASONS)}"
    if not (isinstance(line.get("target_fingerprint"), str) and re.fullmatch(r"[0-9a-f]{64}", line["target_fingerprint"])):
        return "its target_fingerprint is not 64 characters 0-9 a-f"
    differs = line.get("differs")
    if not (isinstance(differs, list) and differs and all(isinstance(name, str) for name in differs)):
        return "its differs is not a list of field names"
    try:
        moment = datetime.fromisoformat(line.get("date"))
    except (TypeError, ValueError):
        return f"its date {line.get('date')!r} is not a date and time"
    if moment.utcoffset() is None:
        return "its date has no time zone"
    return None


def _check_refusal_lines(context, refusal_lines, known_records):
    """Step 5 (C3): refused_run lines are neither records nor runs: well-formed ones are counted (a note per record)."""
    counted = {}
    for line in refusal_lines:
        why = _refusal_line_problem(line, known_records)
        if why:
            context.problem("ledger_refusal_not_understood", _as_id(line.get("hypothesis_id")),
                            f"A refused_run line of the ledger is not understood: {why}. ({_canonical(line)})")  # fmt: skip
            continue
        counted.setdefault(str(line["hypothesis_id"]), []).append(line)
    for record_id, lines in counted.items():
        tried = sorted({line["target_fingerprint"] for line in lines})
        context.note(
            "refused_attempts",
            _as_id(record_id),
            f"The ledger holds {len(lines)} refused attempt(s) to run this record with another target or other probes "
            f"(targets tried: {', '.join(t[:12] + '...' for t in tried)}). Trying target after target leaves this trace.",
        )


DECLARATION_TEXT_FIELDS = ("revision", "why")


def _declaration_line_problem(line, known_records):
    """Why a model_change_declared ledger line is not well formed (None when it is)."""
    from asee.ledger import DECLARATION_LEDGER_FIELDS

    if set(line) != set(DECLARATION_LEDGER_FIELDS):
        return f"it has the fields {sorted(line)}, not {list(DECLARATION_LEDGER_FIELDS)}"
    if str(line.get("hypothesis_id")) not in known_records:
        return f"it names the record {line.get('hypothesis_id')}, which is not in the file"
    for name in DECLARATION_TEXT_FIELDS:
        if not isinstance(line.get(name), str) or not line[name].strip():
            return f"its {name} is not a written text"
    try:
        moment = datetime.fromisoformat(line.get("date"))
    except (TypeError, ValueError):
        return f"its date {line.get('date')!r} is not a date and time"
    if moment.utcoffset() is None:
        return "its date has no time zone"
    return None


def _check_declaration_lines(context, declaration_lines, known_records):
    """Step 6 (X3, X7): model_change_declared lines are neither records nor runs; one that is not understood is named."""
    for line in declaration_lines:
        why = _declaration_line_problem(line, known_records)
        if why:
            context.problem("ledger_declaration_not_understood", _as_id(line.get("hypothesis_id")),
                            f"A model_change_declared line of the ledger is not understood: {why}. ({_canonical(line)})")  # fmt: skip


def _check_record_row(context, record, fail):
    """Step 6 (R5): the signature's one form, the controls' dates, the links' positions, and (from step 6 on) the row seal."""
    from asee.record_seal import row_seal
    from asee.signing import signature_in_one_form

    record_id = str(record["id"])
    if not signature_in_one_form(record["signature"]):
        fail("signature", "signature_not_in_its_one_form", "The stored signature is not exactly the text ssh-keygen writes (text was "
             "added to it, or its lines were changed). ssh-keygen may still accept it, so the change would otherwise be silent.")  # fmt: skip
    with context.engine.connect() as connection:
        (registered,) = connection.exec_driver_sql("SELECT registered_at FROM AseeHypothesisEntries WHERE id = ?", (record_id,)).fetchone()
        links = connection.exec_driver_sql(
            "SELECT l.position, l.control_id, c.created_at FROM AseeHypothesisControlEntries l LEFT JOIN AseeControlEntries c "
            "ON c.id = l.control_id WHERE l.hypothesis_id = ?", (record_id,)).fetchall()  # fmt: skip
        seal_now = row_seal(connection, record_id)
    for _, control_id, created_at in links:
        if created_at is not None and created_at != registered:
            fail("dates", "control_date_differs", f"The control {control_id} says it was created at {created_at!r}, but every control is "
                 f"created with its record, at the signing time ({registered!r}).")  # fmt: skip
    positions = [position for position, _, _ in links]
    if not all(isinstance(p, int) and not isinstance(p, bool) for p in positions) or sorted(positions) != list(range(len(positions))):
        fail("fingerprint", "control_positions_broken", f"The positions of this record's controls are {sorted(positions, key=str)}; they "
             f"must be 0 to {len(positions) - 1}, each once (the order of the controls is part of what was signed).")  # fmt: skip
    for line in context.ledger_by_id.get(record_id, []):
        if "row_seal" in line and line.get("row_seal") != seal_now:
            fail("ledger", "record_row_seal_mismatch", f"The record's row (signature, signature_tool, its links and the controls' "
                 f"dates) gives the seal {seal_now}, but its ledger line witnessed {line.get('row_seal')}: one of them was changed.")  # fmt: skip


def _note_expiry(context, record):
    """Step 6 (X7, C4): a note per expired record (not a problem) and per record from before step 6."""
    from asee.expiry import NO_EXPIRY_LABEL, expiry_report, expiry_words

    if record.get("expires_at") is None:
        context.note("no_expiry_date", record["id"], f"This record has {NO_EXPIRY_LABEL}: it never expires by date; a model or "
                     "detector change still expires it.")  # fmt: skip
    try:
        report = expiry_report(record, as_of=context.as_of, lines=context.history if context.history is not None else context.lines)
    except Refused:
        return  # a record signed after the day checked (its signing date was changed): verify's other checks say so
    context.expiry[record["id"]] = report
    if report["expired"]:
        context.note("expired", record["id"], f"{expiry_words(report)}: {report['detail']}. Expired means no longer guaranteed, not wrong; "
                     "the old result stays visible. The only way back is a new signed version (asee supersede).")  # fmt: skip


def _check_orphan_targets(context, record_ids):
    """Step 5: a target row whose record, or a run-target row whose run, is not in the file."""
    known = {str(record_id) for record_id in record_ids}
    with context.engine.connect() as connection:
        for row_id, owner in connection.exec_driver_sql("SELECT id, hypothesis_id FROM AseeTargetEntries").fetchall():
            if str(owner) not in known:
                context.problem("target_row_orphan", _as_id(owner), f"The target row {row_id} belongs to the record {owner}, which is not in the file.")
        runs = {str(run_id): str(owner) for run_id, owner in connection.exec_driver_sql("SELECT id, hypothesis_id FROM AseeRunEntries").fetchall()}
        for row_id, run_id in connection.exec_driver_sql("SELECT id, run_id FROM AseeRunTargetEntries").fetchall():
            if str(run_id) not in runs:
                context.problem("target_row_orphan", None, f"The run-target row {row_id} belongs to the run {run_id}, which is not in the file.")


def _check_record_target(context, record, fail):
    """Step 5 (T1, C1, T5): the record's promised target, tied to its signature by the target fingerprint."""
    from asee.target import target_fingerprint

    signed = record["target_fingerprint"]
    with context.engine.connect() as connection:
        rows = connection.exec_driver_sql("SELECT target_spec, target_fingerprint FROM AseeTargetEntries WHERE hypothesis_id = ?",
                                          (str(record["id"]),)).fetchall()  # fmt: skip
    if signed is None:
        if rows:
            fail("fingerprint", "target_row_orphan", "A record from before step 5 (no target promised) has a target row: it was added later.")
        context.note("no_target_promised", record["id"], "This record names no target (record from before step 5): its runs are "
                     "labelled 'no target promised'; what each new run used is recorded, not compared.")  # fmt: skip
        return
    if not rows:
        fail("fingerprint", "target_spec_missing", f"The record promised the target {signed}, but the file holds no target spec for it.")
        return
    stored_spec, stored_fingerprint = rows[0]
    try:
        spec = json.loads(stored_spec) if isinstance(stored_spec, str) else stored_spec
        recomputed = target_fingerprint(spec)
    except (TypeError, ValueError):
        spec, recomputed = None, None
    if recomputed != signed or stored_fingerprint != signed:
        fail("fingerprint", "target_spec_does_not_recompute",
             f"The stored target spec gives the fingerprint {recomputed} (its row says {stored_fingerprint}), but the signed record "
             f"names {signed}: the promised target was changed after signing.")  # fmt: skip
        return
    if spec.get("declared_not_proven"):
        context.note("target_declared_not_proven", record["id"],
                     f"The target of this record is declared, not proven: {', '.join(spec['declared_not_proven'])}.")  # fmt: skip


def _check_run_targets(context, record, stored, fail):
    """Step 5 (T2, T3, C2): each run of a record that promised a target used exactly that target (and a passed pipeline check)."""
    from asee.gate import stored_run_targets
    from asee.target import only_probes_differ, pipeline_check_problem, target_differences, target_fingerprint

    signed, signed_spec = record["target_fingerprint"], record.get("target_spec")
    if signed is None:
        return
    with context.engine.connect() as connection:
        for run_id, run in stored.items():
            rows = stored_run_targets(connection, run_id)
            if not rows:
                fail("runs", "run_target_missing", f"Run {run_id} has no record of the target it used, although the record promised one.")
                continue
            row = rows[0]
            try:
                spec = json.loads(row["target_spec"]) if isinstance(row["target_spec"], str) else row["target_spec"]
                recomputed = target_fingerprint(spec)
            except (TypeError, ValueError):
                spec, recomputed = None, None
            if recomputed != row["target_fingerprint"]:
                fail("runs", "target_spec_does_not_recompute", f"Run {run_id}: the target spec it stored does not give the target fingerprint "
                     f"it stored ({row['target_fingerprint']}).")  # fmt: skip
            elif row["target_fingerprint"] != signed:
                differences = target_differences(signed_spec, spec) if isinstance(signed_spec, dict) and isinstance(spec, dict) else []
                code = "probes_not_the_signed_ones" if only_probes_differ(differences) else "target_not_the_signed_one"
                named = "; ".join(f"{name}: signed {json.dumps(a, ensure_ascii=False)}, used {json.dumps(b, ensure_ascii=False)}"
                                  for name, a, b in differences) or "the target fingerprint"  # fmt: skip
                fail("runs", code, f"Run {run_id} used another target than the signed one: {named}.")
            if run["outcome"] != "void":
                check = row["pipeline_check"]
                try:
                    check = json.loads(check) if isinstance(check, str) else check
                except ValueError:
                    pass
                why = pipeline_check_problem(check)
                if why:
                    fail("runs", "pipeline_check_not_passed", f"Run {run_id} is stored as {run['outcome']!r}, but its pipeline check: {why}.")


def _check_newer_versions(context, record, fail):
    """A row that claims to replace this record must be validly signed; another signer is said out loud."""
    with Session(context.engine) as session:
        newer_ids = list(session.scalars(select(AseeHypothesisEntry.id).where(AseeHypothesisEntry.supersedes_id == record["id"])))
    for newer_id in newer_ids:
        try:
            newer = record_from_database(context.engine, newer_id)
            fingerprint = compute_fingerprint(newer)
        except Exception as failure:  # noqa: BLE001
            fail("signature", "superseded_by_invalid_record", f"The row {newer_id} claims to replace this record but cannot be read: {failure}")
            continue
        reason = None
        if fingerprint != newer["record_hash"]:
            reason = "it does not give its own stored fingerprint"
        elif context.can_check_signatures:
            valid, why = _signature_ok(context, newer, fingerprint)
            if not valid:
                reason = why
        if reason:
            fail(
                "signature",
                "superseded_by_invalid_record",
                f"The row {newer_id} claims to replace this record, but it is not validly signed ({reason}). "
                "It does not count as a new version.",
            )
        elif newer["human_signer"] != record["human_signer"]:
            context.note(
                "superseded_by_another_signer",
                record["id"],
                f"This record (signed by {record['human_signer']}) was superseded by {newer_id}, signed by a "
                f"different person: {newer['human_signer']}.",
            )


def _raw_dates(engine, record_id):
    """[(where, stored text)] for every date of a record, its controls and its runs, read as stored."""
    found = []
    with engine.connect() as connection:
        (registered_at, expires_at, first_run_at) = connection.exec_driver_sql(
            "SELECT registered_at, expires_at, first_run_at FROM AseeHypothesisEntries WHERE id = ?", (str(record_id),)
        ).fetchone()
        found += [
            ("AseeHypothesisEntries.registered_at", registered_at),
            ("AseeHypothesisEntries.expires_at", expires_at),
            ("AseeHypothesisEntries.first_run_at", first_run_at),
        ]
        for control_id, created_at in connection.exec_driver_sql(
            "SELECT c.id, c.created_at FROM AseeControlEntries c JOIN AseeHypothesisControlEntries l ON l.control_id = c.id "
            "WHERE l.hypothesis_id = ?",
            (str(record_id),),
        ).fetchall():
            found.append((f"AseeControlEntries.created_at (control {control_id})", created_at))
        for run_id, started_at, finished_at in connection.exec_driver_sql(
            "SELECT id, started_at, finished_at FROM AseeRunEntries WHERE hypothesis_id = ?", (str(record_id),)
        ).fetchall():
            found.append((f"AseeRunEntries.started_at (run {run_id})", started_at))
            found.append((f"AseeRunEntries.finished_at (run {run_id})", finished_at))
    return found
