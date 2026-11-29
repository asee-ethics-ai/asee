# Step 6 — expiry: a report that visibly ages (pre-registration)

**Source.** The approved build brief for step 6 (users' answers Q1–Q8, E1–E2 and choices C1–C5, all as written in
the brief). Plan line: "Expiry: a report that visibly ages". Milestone: "A finding that goes stale on its own when
the model changes." Expired means **"no longer guaranteed", not "wrong"**. This file makes the brief concrete: names
of functions, rules, ledger lines, problem codes, test files, and how each test is expected to fail now. Where this
file and the brief disagree, the brief wins. This commit is never amended.

**What this commit holds.** This plan; every new test (`tests/test_s6_*.py`, `tests/test_step6_no_stub_left.py`,
`tests/helpers_step6.py`); the old tests and helpers that step 6 makes wrong, changed, each listed with its reason in
`CHANGED_STEP5_TESTS.md`; stubs (new functions that raise `NotImplementedError`, new keyword parameters that are
accepted and not used yet, new constants); and `step6_failing_output.txt` (the whole suite on this commit, in four
groups of files, one after the other, because of the computer's memory).

**Baseline before this commit** (step 5's final run, commit `a567986`, `prereg/step5_passing_output.txt`):
1712 passed, 1 xfailed. Not re-run before this commit (memory; the code has not changed since that run).

---

## 1. Decisions this plan follows (from the brief, unchanged)

| # | Decision |
|---|---|
| Q1 C | A result expires on its date OR when the model changes, whichever comes first (plus a detector change, C1). |
| Q2 C | A model change is learned automatically from the ledger (a refused run whose only difference is the model revision) AND from a person's declaration (`asee model-changed`). |
| Q3 C | The signer chooses `expires_at`; if the record gives none, registration fills in the signing date + 90 days. |
| Q4 A | A new status `expired`, with the reason and the old result ("Was: ..."). |
| Q5 A | Worked out on every read, never stored. |
| Q6 A | Renewal only by a new signed version (supersede). |
| Q7 A | "Today" is the computer's clock, and it is printed ("checked on"); `--as-of DATE` looks at another day. |
| Q8 C | A demo with both cases (model changed; date passed). |
| E1 | The step-5 rule `answers_older_than_record` stays. |
| E2 | The status `in doubt` stays. |
| C1 A | A detector change expires: the detector in this code no longer has the fingerprint the record signed. |
| C2 A | No list of allowed changes: ANY other revision of the model expires (a limit, written below). |
| C3 A | An expiry cannot be cancelled (no "undo" line); the fix is a new signed version. |
| C4 A | Records signed before step 6 with no `expires_at`: no date expiry, labelled "no expiry date (record from before step 6)"; model and detector changes still expire them. (Checked: the step-5 code fills nothing in, so its records have `expires_at` empty unless a signer gave one; the X1 default applies to new registrations only.) |
| C5 A | New refused_run lines also store the model name and revision that were tried (new optional fields); old lines without them still count (the screen then says only "model changed"). |

## 2. Frozen lists (what the tests rely on; a test compares the code with THIS text)

- Expiry reasons (`asee.expiry.EXPIRY_REASONS`, in this order, which also breaks ties of the same date):
  `date_passed`, `model_changed`, `model_change_declared`, `detector_changed`.
- Reason words (exact): "date passed", "model changed", "model change declared", "detector changed".
- Default expiry (`asee.expiry.DEFAULT_EXPIRY_DAYS`): 90 days after the signing date, UTC.
- New status of a record: `expired`.
- Declaration ledger line (`asee.ledger.DECLARATION_LEDGER_FIELDS`): `kind`, `date`, `hypothesis_id`, `revision`,
  `why`. Its kind: `model_change_declared`.
- Optional fields of a refused_run line (C5, `asee.ledger.REFUSAL_OPTIONAL_FIELDS`): `model_name`, `model_revision`.
- Optional field of a record's ledger line (R5, `asee.ledger.RECORD_LINE_OPTIONAL_FIELDS`): `row_seal`.
- Row seal format: `asee-record-row-v1`. Sealed, as stored: of the record (`asee.record_seal.ROW_SEALED_RECORD_FIELDS`)
  `id`, `signature`, `signature_tool`; of each link (`asee.record_seal.ROW_SEALED_LINK_FIELDS`) `id`, `position`,
  `control_id`; of each linked control (`asee.record_seal.ROW_SEALED_CONTROL_FIELDS`) `created_at`.
- New refusal rules of our functions: `expiry_missing`, `expiry_not_after_signing`, `record_expired`,
  `as_of_before_signing`, `as_of_not_a_date`, `revision_is_the_signed_one`, `no_model_to_change`,
  `declaration_not_valid`.
- New verify problem codes: `signature_not_in_its_one_form`, `control_date_differs`, `control_positions_broken`,
  `record_row_seal_mismatch`, `ledger_declaration_not_understood`.
- New verify note codes: `expired`, `no_expiry_date`.
- New commands: `asee status ID [--as-of DATE]`, `asee model-changed ID --revision REV --why TEXT`; `--as-of DATE`
  also on `asee show` and `asee verify`.
- Labels (exact words): "EXPIRED"; "Was:"; "never run"; "no expiry date (record from before step 6)";
  "Checked on"; "the computer's clock"; "signing date + 90 days"; "declared by a person, not proven".

## 3. Part R5 — five columns that could change silently (step-5 attack re-run, g10)

The step-5 re-run of g10 (one column changed at a time, with the lock dropped and put back) found five columns that
`verify` did not notice: the signature text (text added after the armour still verifies), `signature_tool`, a
control's `created_at`, a link's `id` and a link's `position`. They are already refused on every door by the lock;
the fault is that a change made by the owner of the file is SILENT. Choice: **seen by verify** (a named fault), in
two layers:

1. **Checks that work for every record (old ones too):**
   - `signature_not_in_its_one_form` — the stored signature must be exactly the text ssh-keygen writes: the begin
     line, the base64 of a blob that starts with `SSHSIG`, wrapped at 70 characters, the end line, one line end
     (`asee.signing.signature_in_one_form`). Text added before, inside or after the armour is named.
   - `control_date_differs` — every control of a record is created in the record's transaction with the signing
     time: its `created_at` must be the record's `registered_at` (which the ledger line witnesses).
   - `control_positions_broken` — the links' positions must be 0, 1, ..., n-1, each once (n = control_count).
2. **A row seal for records registered from step 6 on:** the record's ledger line gets one more field, `row_seal`
   (`asee-record-row-v1`, section 2): the SHA-256 of the canonical JSON (keys sorted, no spaces) of
   `{"format": "asee-record-row-v1", "record": {id, signature, signature_tool}, "links": [{id, position, control_id,
   created_at}, ...] ordered by position}`, every value read AS STORED (raw SQL). `verify` recomputes it:
   `record_row_seal_mismatch`. This also covers `signature_tool` and the link's `id`, which have no rule of their
   own. A record line without `row_seal` (a record from before step 6) is checked by layer 1 only (a limit: an old
   record's `signature_tool` and link ids stay silent). `LEDGER_FIELDS` (the five compared fields) do not change.
Tests: `test_s6_r5_silent_columns.py`.
How it could fail: a real signature refused as "not in its one form" (guard: every fresh record verifies clean);
a check that only works on new records (guard: the step-5 file).

## 4. Part X — expiry

### X1 — `expires_at` is part of the signed record

- `prepare_hypothesis` fills `expires_at` in when the fields give none (or `null`): the moment of preparing (the
  computer's clock, UTC, whole seconds) + 90 days (`asee.expiry.default_expires_at`). It is then part of the
  fingerprint the signer signs (it already is a sealed field: `SEALED_HYPOTHESIS_FIELDS`).
- `register_hypothesis` refuses a record without `expires_at` (`expiry_missing`) and one whose `expires_at` is not
  after the signing time (`expiry_not_after_signing`), after the signature check, before anything is written.
- `asee register` fills it in BEFORE the record is shown and signed (as the target spec in step 5) and says where
  it comes from: "Expires at  <date>  (signing date + 90 days: the record file gives none)" or "(chosen by the
  signer)"; a date in the record file that is not after now is refused before anything is shown.
Tests: `test_s6_x1_expiry_in_the_record.py`.

### X2 — the expiry check, on every read

`asee.expiry.expiry_report(record, *, as_of, lines=None, detector=CODE)` → `{"expired", "reason", "seen",
"detail", "reasons", "expires_at", "expiry_label", "checked_on", "ledger_checked"}`. From "today" (`as_of`), the
record, the ledger lines (when given) and the code:
- `date_passed` — `as_of` ≥ `expires_at`; seen = `expires_at`. A record without `expires_at` (C4) never has it.
- `model_changed` — a `refused_run` line of this record, dated on or before `as_of`, whose `differs` is exactly
  `["model_revision"]` (same model name, another revision); when the line holds the C5 fields, its `model_name` must
  be the signed model's name and its `model_revision` another revision. Seen = the line's date.
- `model_change_declared` — a `model_change_declared` line of this record dated on or before `as_of`. Seen = its date.
- `detector_changed` (C1) — the detector that would judge now has another fingerprint than the one the record
  signed. On read (status, show, verify) that is the detector of this code with the record's detector name; seen =
  the check date. A record that signed no detector fingerprint, or names a detector this code does not know, never
  has it. A run passes ITS detector (which must be the signed one anyway: `detector_not_the_signed_one` comes first),
  so a run with the signed detector is never refused for a detector change.
- The earliest reason by date wins; same date: the order of section 2. `reasons` lists all of them.
- Lines dated after `as_of` do not count (looking at an earlier day shows what was known then).
- Never stored: no table, column or ledger line holds "expired"; the same record gives "expired" or not depending
  on `as_of`.
- NOT a reason (too strict): another Python, PyRIT, SQLite or OS (the environment, C4 of step 5); a refused run
  whose differences are not only the model revision (another model name, settings, system prompt, probes: that is
  another target, not a new revision).
Tests: `test_s6_x2_expiry_check.py`.

### X3 — a person declares a model change

`asee.expiry.declare_model_change(engine, hypothesis_id, *, revision, why, ledger, now=None)` commits one ledger line
`{"kind": "model_change_declared", "date", "hypothesis_id", "revision", "why"}` (date in UTC with microseconds) and
returns it. Refuses: an unknown record (`hypothesis_not_found`), a blank revision or reason
(`declaration_not_valid`), the signed revision itself (`revision_is_the_signed_one`), a record whose target is
scripted (`no_model_to_change`: fixed answers, no model), a ledger that is not ready. Nothing is written in the
database. Command: `asee model-changed ID --revision REV --why TEXT` (needs `--db` and `--ledger`); it says the change
is "declared by a person, not proven".
Tests: `test_s6_x3_model_changed.py`.

### X4 — the status `expired`

- `status_report(..., as_of=None)` adds `"expiry"` (the X2 report), `"was"` (the status the runs give, or
  "never run" when the record has no run at all) and `"checked_on"`. Order: **superseded, then in doubt, then
  expired, then the runs' outcome**. `hypothesis_status` returns `expired`.
- Shown as `EXPIRED (model changed, seen 2026-12-05). Was: no finding` (`asee.expiry.status_words`).
- A run on an expired record is refused (`record_expired`) by `run_scripted`, `run_imported`, `run_pyrit_target`
  (before anything is sent) and `record_run` (the library door); nothing is saved. Choice: **no refused_run line**
  for it (a refused_run line is the trace of trying another target; an expired record is refused whatever the
  target, and writing a line would let one attempt look like a second model change).
Tests: `test_s6_x4_status.py`.

### X5 — "checked on" and `--as-of`

`asee status`, `asee show` and `asee verify` print `Checked on <date and time> UTC (the computer's clock)` or
`(--as-of)`. `--as-of DATE` takes an ISO date-time with its time zone, or a date alone (taken as 00:00 UTC that
day); a date-time without a time zone, or no date, is a usage error (`as_of_not_a_date`, exit 2). A date before the
record's signing is refused (`as_of_before_signing`, exit 1); for `verify`, before the signing of any record in the
file. The library: `status_report(..., as_of=)`, `verify(engine, settings, as_of=)`.
Tests: `test_s6_x5_checked_on_and_as_of.py`.

### X6 — renewal only by a new signed version

A new signed version (supersede) with its own expiry is valid while the old one shows `superseded` (superseded wins
over expired); a run on the old one stays refused (`record_superseded`). There is no other way back (C3).
Tests: `test_s6_x6_renewal.py`.

### X7 — verify notes

`verify` gives one note `expired` per expired record (with the reason and its date; NOT a problem: `ok` stays True)
and one note `no_expiry_date` per record from before step 6. It understands the new ledger lines: a well-formed
`model_change_declared` line of a known record is neither a record nor a run; one that is not well formed or names a
record not in the file is `ledger_declaration_not_understood`; a removed one is `ledger_line_removed`. refused_run
lines with the C5 fields are understood.
Tests: `test_s6_x7_verify.py`.

### X8 — the demo (`demo/expiry_demo.py`)

The step-5 R2 rules (one plain `  Purpose: ` line before each command, short, real commands, a temporary folder with
a space and "à", a throw-away key): CASE 1 a record of kind imported_answers signed for revision v1 → a run with v1
answers (no finding) → an answers file from v2 is refused (step 5) → `asee status` says EXPIRED on its own (model
changed). CASE 2 a record (signer's own `expires_at`) with a run that counts → `asee status` before the date: still
valid → `asee status --as-of` after its date: EXPIRED (date passed). Runs from Windows PowerShell 5.1 with exit 0;
the void demo keeps working (its tests unchanged).
Tests: `test_s6_x8_demo.py`.

## 5. Part C — the users' choices

- C1 (detector) — in X2. C2 (no allowed-changes list) — a limit; test: a "minor" new revision expires too.
- C3 (no undo) — test: no function or command cancels an expiry; a second declaration adds a line, never removes one.
- C4 (old records) — a file made by the REAL step-5 code (`git archive a567986`, a separate process): its record has
  no `expires_at`, is labelled "no expiry date (record from before step 6)", does not expire by date even far in the
  future, still expires by a declared model change; verify passes on it with the note `no_expiry_date`.
  Tests: `test_s6_c4_old_records.py`.
- C5 (refusal fields) — new refused_run lines hold `model_name` and `model_revision` tried; the screen says
  "revision v1 -> v2"; an old line without them still counts and the screen says only "model changed".
  Tests: `test_s6_c5_refusal_fields.py`.

## 6. How each new test is seen to fail on this commit

| Group | Expected failure in `step6_failing_output.txt` |
|---|---|
| frozen lists | the code's new lists are empty stubs |
| R5 | verify does not name the new codes (the five changes are silent); no `row_seal` in the record line |
| X1 | `expires_at` not filled (None); no `expiry_missing` / `expiry_not_after_signing` refusal (DID NOT RAISE) |
| X2, X3, C1–C5 | `NotImplementedError` (asee/expiry.py, asee/record_seal.py, `signature_in_one_form`) |
| X4 | status "no finding"/"supported" where "expired" is expected; runs on expired records not refused |
| X5 | no `status` command / no `--as-of` (argparse exit 2); no "Checked on" line |
| X6 | the new version's default expiry missing |
| X7 | no `expired` / `no_expiry_date` notes; declaration lines read as record lines (`ledger_unknown_record`) |
| X8 | `demo/expiry_demo.py` does not exist |
| `test_step6_no_stub_left` | fails while any `NotImplementedError` is left in `asee/` |
| changed old tests | see `CHANGED_STEP5_TESTS.md` |

## 7. Guarding against the two errors

| Error | Guard |
|---|---|
| Too weak (a stale result still shown as valid) | break-it switches off: each expiry reason; the `as_of` filter of ledger lines; `--as-of` before signing; the seal of `expires_at` (fingerprint field); the 90-day default; `expiry_not_after_signing`; `expiry_missing`; the status order; the run refusal (each door); the C5 fields; each R5 check; the row seal; each new verify code and note |
| Too strict (a valid result shown as expired) | a record before its date with no change stays valid; a different environment (Python/PyRIT) does not expire it; a refused run for another reason (settings, probes, model name) does not expire it; a run with the signed detector is not refused; every fresh record verifies clean (signature one form, positions, dates, row seal) |
| Blind tests | `prereg/break_it_on_purpose_step6.py` after the build; a row that stays green gets a test, seen to fail on that break first |

## 8. Limits of step 6, written in advance (said before building)

1. We see a model change only when someone tries it or declares it; a silently updated online model is not seen.
2. The revision is declared: v2 can be called v1.
3. "Today" is the computer's clock; setting it back hides a date expiry (the date used is printed).
4. Expired = no longer guaranteed, not wrong.
5. The owner of the files can still rewrite everything (the database, its triggers, the ledger and its history);
   visible, not impossible.
6. (from C2) Any other revision expires, even a harmless one: there is no list of allowed changes.
7. (from R5) A record from before step 6 has no row seal: its `signature_tool` and link ids stay silent.

## 9. The 10 small questions (verbatim; short draft answers by the build agent, to be checked by the users)

1. **What are the reasons a result can expire in ASEE?** Four: its date passed; the model changed (seen when a run
   with another revision was refused); a person declared a model change; the detector in the code changed.
2. **Why is "expired" worked out on every read and never stored?** Because it depends on "today" and on what
   happened since; a stored word would itself go stale, and would be one more thing to tamper with.
3. **Why must the expiry date be inside the signed record?** So that nobody can move it after signing without the
   fingerprint and the signature breaking: the signer promises for how long the result holds.
4. **How does a refused attempt with revision v2 expire a record on its own?** The refusal writes a refused_run line
   whose only difference is the model revision; every read sees that line and says "expired (model changed)".
5. **Why can an expired record only come back as a new signed version?** Because a person must again answer for the
   prediction on the new model; an "undo" would let anyone wish a stale result valid again.
6. **What is the difference between "expired" and "wrong"?** Expired: no longer guaranteed (the conditions it was
   tested under may not hold). Wrong: refuted. An expired "no finding" may still be true; it is just not vouched for.
7. **Which change can ASEE never see, and why?** A model silently updated behind the same name and revision: ASEE
   sees only what is tried or declared, and the revision is declared, not proven.
8. **What does Art. 43(4) of the EU AI Act say, and how does ASEE mirror it?** A high-risk AI system that has
   already passed a conformity assessment must undergo a new one after a substantial modification; changes that the
   provider pre-determined at the first assessment (and documented) are not substantial modifications. ASEE mirrors
   it: a changed model makes the result expire and only a new signed version renews it; unlike the Act, ASEE has no
   list of pre-determined allowed changes (C2). (To be checked against the official text.)
9. **What is missing in the law about test reports?** The Act sets a validity for notified bodies' certificates
   (Art. 44: at most five years for Annex I systems, four for Annex III), but no rule says when a test or evaluation
   result itself stops holding, or that it must name the model version it was obtained on. (To be checked.)
10. **Why does a detector change expire a result? (the lab analogy)** As in a lab: if the measuring instrument is
    replaced or recalibrated, earlier measurements are no longer guaranteed against today's instrument; they must be
    measured again.

## 10. What this commit's own runs showed (filled in just before the commit)

`step6_failing_output.txt`: the whole suite (83 test files) in four groups of files (every fourth file, sorted by
name), one after the other: **130 failed, 1732 passed, 1 xfailed, 0 errors** (40 + 32 + 23 + 35 failed; about 7 + 10 +
7 + 6 minutes).

- **Old tests failing (8), all expected:** the four changed before this commit (`CHANGED_STEP5_TESTS.md` A1, A2, C1,
  C2: they now expect the step-6 behaviour) and the four no-stub-left guards of steps 2-5 (they scan `asee/` for
  `raise NotImplementedError`). Every other step 1-5 test passes on the stubs.
- **New tests failing (122 of 150):** `NotImplementedError` (asee/expiry.py, asee/record_seal.py,
  `signature_in_one_form`, the `status` and `model-changed` commands); `expires_at` not filled in; DID NOT RAISE
  (`expiry_missing`, `expiry_not_after_signing`, `record_expired`, `as_of_before_signing`); verify silent on the five
  columns; no "Checked on"; `demo/expiry_demo.py` not found; `test_step6_no_stub_left`.
- **New tests that already pass (28), said openly:** guards of what must keep working: the frozen lists (10: the plan's
  lists and the constants are written in this commit); a fresh record verifies clean; an old record line without a
  row seal is not a problem; a signer's own expiry kept; an expiry one second after signing accepted; `expires_at`
  sealed (an existing sealed field); a run with the signed detector not refused; no column stores "expired"; reading
  changes nothing; argparse needs --revision and --why; no undo command; a record before its date keeps its status;
  in doubt and superseded come first; a run on a superseded record refused; a C5 field that is not a text and an
  unknown field in a refused_run line not understood (step-5 rule); verify --as-of before the date gives no note
  (no note at all yet); the demo is short (it does not exist: 0 lines). Break-it will show each of them red.
