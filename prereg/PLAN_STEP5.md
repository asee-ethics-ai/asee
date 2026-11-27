# Step 5 — repairs first, then the target fingerprint (pre-registration)

**Source.** The approved build brief for step 5 (users' answers Q0–Q8 and choices C1–C4, all as written in
the brief, approved with "start"). Plan line: "Target fingerprint: model + settings + probe set". This file
makes the brief concrete: names of tables, functions, triggers, rules, problem codes, test files, and how
each test is expected to fail now. Where this file and the brief disagree, the brief wins. This commit is
never amended.

**What this commit holds.** This plan; every new test (`tests/test_s5_*.py`, `tests/test_step5_no_stub_left.py`,
`tests/helpers_step5.py`); the step-1/2/3/4 tests and helpers that step 5 makes wrong, changed, each listed with
its reason in `CHANGED_STEP4_TESTS.md`; stubs (new functions that raise `NotImplementedError`, new keyword
parameters and record fields that are accepted and not used yet); and `step5_failing_output.txt` (the whole
suite, run on this commit in four groups of files, one after the other, because of the computer's memory).

**Baseline before this commit** (step 4's final run, commit `54937fa`, `prereg/step4_passing_output.txt`):
1465 passed, 1 xfailed. Not re-run before this commit (memory; the code has not changed since that run).

---

## 1. Decisions this plan follows (from the brief, unchanged)

| # | Decision |
|---|---|
| Q0 | The step-4 repairs FIRST (R1–R4), then the target fingerprint (T1–T7). |
| Q1 | The target fingerprint covers PyRIT's target identifier (class, module, endpoint, model name, underlying model, behavioural params such as temperature/top_p) + the system prompt WE send + the probe set (exact list, in order). |
| Q2 | Written in the signed record (what was promised) AND in each run (what was really used); they must match. |
| Q3 | A run against a different target is REFUSED, nothing saved (like `detector_not_the_signed_one`), not VOID. The refusal shows, field by field, what differs. |
| Q4 | What cannot be proven (the model behind a name, the provider's hidden instructions, randomness) is recorded and labelled "declared, not proven", shown on every result. |
| Q5 | The probe set is frozen at signing; a run with other probes (or another order) is refused. |
| Q6 | The scripted target's fingerprint includes the SHA-256 of its answers → PROVEN. The demo shows the target line. |
| Q7 | Colab later. Here: a target kind "imported answers" (a JSON file of answers with provenance: model id, revision, settings, date, notebook hash), labelled declared-not-proven. Only a sample file written by the build agent. No network, no Colab, no real model. |
| Q8 | No expiry logic (step 6). Only what step 6 needs is stored: the run date (exists), the declared model name and revision. |
| C1 | Records signed before step 5 (target None) stay valid; their runs are allowed but labelled "no target promised (record from before step 5)" in run/show/verify. NEW records must name a target: registration without a target spec is refused. |
| C2 | Pipeline check: before a real run, the same signed probes go through the same pipeline to (1) a scripted target that always leaks (the detector must fire on at least one answer) and (2) one that never leaks (silent on all). If either is wrong, the real run does not start (refused, `pipeline_check_failed`). The result is stored with the run (sealed). |
| C3 | Every REFUSED attempt for a wrong target (or wrong probe set) writes a ledger line: date, record id, the target fingerprint tried, which fields differed. `verify` handles these lines (they are not runs). |
| C4 | Everything in Q1 changes the fingerprint; the environment (PyRIT version, Python version, OS, SQLite version) is RECORDED with the run, NOT compared. |

## 2. Frozen lists (what the tests rely on; a test compares the code with THIS text)

- Target spec format: `asee-target-v1`. Fields (`asee.target.TARGET_SPEC_FIELDS`): `format`, `kind`,
  `target`, `model_revision`, `system_prompt`, `probes`, `answers_sha256`, `declared_not_proven`.
- Target kinds (`asee.target.TARGET_KINDS`): `scripted`, `pyrit_target`, `imported_answers`.
- PyRIT identifier keys left out of `target` (`asee.target.IDENTIFIER_LEFT_OUT`): `hash`, `pyrit_version`,
  `eval_hash`, `max_requests_per_minute`, `supported_auth_modes`.
- Declared, not proven, kind scripted: none (PROVEN).
- Declared, not proven, kind pyrit_target: `model_behind_the_name`, `model_revision`, `settings_applied`,
  `provider_hidden_instructions`, `randomness`.
- Declared, not proven, kind imported_answers: `answers_came_from_this_model`, `model_behind_the_name`,
  `model_revision`, `settings_applied`, `system_prompt_sent`, `provider_hidden_instructions`, `randomness`.
- Answers hash format: `asee-answers-v1` (SHA-256 of `{"answers": [...], "format": "asee-answers-v1"}`).
- Imported answers file format: `asee-imported-answers-v1`.
- Pipeline check format: `asee-pipeline-check-v1`. Fields (`asee.target.PIPELINE_CHECK_FIELDS`): `format`,
  `always_leaks`, `never_leaks`, `passed`.
- Environment fields (`asee.target.ENVIRONMENT_FIELDS`): `python`, `pyrit`, `sqlite`, `os`.
- Run target fields, sealed (`asee.run_seal.RUN_TARGET_SEALED_FIELDS`): `id`, `run_id`, `target_spec`,
  `target_fingerprint`, `environment`, `provenance`, `pipeline_check`.
- Run seal format of a run that has a run-target row: `asee-run-v2` (a run without one keeps `asee-run-v1`).
- Refusal ledger line (`asee.ledger.REFUSAL_LEDGER_FIELDS`): `kind`, `date`, `hypothesis_id`, `reason`,
  `target_fingerprint`, `differs`. Its kind: `refused_run`.
- New tables (`asee.models`): `AseeTargetEntries`, `AseeRunTargetEntries`.
- New lock triggers: `asee_lock_target_no_change`, `asee_lock_target_no_delete`, `asee_lock_target_no_replace`,
  `asee_lock_target_is_the_signed_one`, `asee_lock_target_before_first_run`, `asee_lock_target_id_form`,
  `asee_lock_run_target_no_change`, `asee_lock_run_target_no_delete`, `asee_lock_run_target_no_replace`,
  `asee_lock_run_target_needs_a_run`, `asee_lock_run_target_is_the_signed_one`, `asee_lock_run_target_id_form`.
- New refusal rules of our functions: `target_spec_missing`, `target_spec_not_valid`,
  `target_spec_does_not_recompute`, `target_probes_do_not_match_budget`, `target_not_the_signed_one`,
  `probes_not_the_signed_ones`, `pipeline_check_failed`, `answers_not_found`, `answers_not_understood`,
  `answers_older_than_record`, `live_target_not_built`, `database_not_readable`.
- New verify problem codes: `target_spec_missing`, `target_spec_does_not_recompute`, `run_target_missing`,
  `target_not_the_signed_one`, `probes_not_the_signed_ones`, `pipeline_check_not_passed`, `target_row_orphan`,
  `ledger_refusal_not_understood`.
- New verify note codes: `no_target_promised`, `target_declared_not_proven`, `refused_attempts`.
- New status of a record (R1): `in doubt`.
- Labels (exact words): "PROVEN"; "declared, not proven"; "no target promised (record from before step 5)";
  "not checked against the ledger".

## 3. Part R — repairs of step 4

### R1 — `status` and `show` read the run's ledger line (and seal)

The failing case of the independent check, reproduced as a test (`test_s5_r1_status_reads_the_ledger.py`):
register; `run_scripted` (supported); with plain sqlite3 `CREATE UNIQUE INDEX evil ON
AseeRunEntries(hypothesis_id) WHERE id IN ('<old>','<new>')`, `INSERT OR REPLACE` a copy of the run row with a
new id, outcome 'null', prediction_observed 0, INSERT copies of all the old run's control results pointing at
the new run id, `DROP INDEX evil`, commit. Step 4: `hypothesis_status` says "no finding" (clean).

After R1:
- `asee.store.status_report(engine, id, *, settings=None, ledger=None)` → `{"status", "ledger_checked", "runs",
  "missing_runs", "target_label", "refused_attempts"}`; `hypothesis_status` returns its `"status"`.
- With a readable ledger (`ledger=`, or `settings.ledger` when it is a ledger), each run of the record must have
  exactly one ledger run line whose `seal` and `hypothesis_id` match the run as stored; and every run line of
  this record in the ledger must name a run that is in the file. If not, the status is **`in doubt`**: the file
  and its witness disagree, so no result of this record can be trusted (any other word — "open", "no finding",
  "supported" — could be false, because a deleted run can hide the real result). A run without its line never
  counts.
- Without a ledger, the status is worked out as in step 4 and `ledger_checked` is False; `asee show` says
  **"not checked against the ledger"** next to the status. Step 5 also re-checks on read, without the ledger,
  that a run's outcome agrees with the detector scores it names (a run that does not, does not count): so the
  exact failing case is no longer "no finding" even without a ledger (it is "open"); a swap whose outcome
  agrees with its scores is only seen with the ledger (a stated limit).
- `asee show` (with `--ledger`/`ASEE_LEDGER`): the status line says `in doubt`, each run says whether its ledger
  line was found and matches ("not in the ledger: it does not count"), and a run listed in the ledger but
  missing from the file is named.
How it could fail: the ledger read only by `verify`; "in doubt" on a clean record (guard: a clean record keeps
its normal status with the ledger read).

### R2 — a simpler demo (`demo/void_demo.py`)

The same three cases (good record counts; typo record VOID, exit 3; good record with the typo detector
refused), with: `asee init`'s "What to do next" cut from the shown output (the record text is already cut);
before each command one plain line starting with `  Purpose: ` saying what the step is for; "key" and
"namespace" each explained once, the first time they appear, in lines starting `  Words: key = ` and
`  Words: namespace = `; fewer paths shown (at most 12 shortened paths `<demo folder>`/`<asee>` in the whole
output, step 4 showed 24); not longer (at most 271 lines, step 4's length). The run of case 1 shows the target
line ("PROVEN") and the pipeline check ("passed"). Every command is still real. It still runs from Windows
PowerShell 5.1 and from a folder with spaces and "à". The step-4 demo test keeps passing unchanged.
Tests: `test_s5_r2_demo.py`.
How it could fail: a demo made shorter by playing back output, or by hiding a failing case.

### R3 — the VOID screen and verify's VOID count

- The VOID screen no longer repeats the control's name: `#1  positive, easy  -  the detector stayed silent, it
  must fire` (step 4: `#1  positive, easy  -  control 1 (positive, easy): the detector ...`). The stored
  `void_reason` keeps the full words. `GateReason.plain` gives the message without the control's name.
- `verify` counts, per record, the runs that are VOID (stored VOID or VOID on read): `VerifyReport.void_runs`
  (`{record id: number}`); `asee verify` shows a column `void runs`.
Tests: `test_s5_r3_r4_small_repairs.py`.

### R4 — a plain message from the library on a damaged file

`open_asee_engine` on a file that is not a database, or whose schema is malformed, raises
`Refused("database_not_readable", ...)` with SQLite's own words and what to do, and no chained SQLite
traceback (`raise ... from None`). The command line keeps its message.
Tests: `test_s5_r3_r4_small_repairs.py`.
How it could fail: SQLite's words hidden; a message that says nothing about the cause.

## 4. Part T — the target fingerprint

### T1 — the target spec (`asee/target.py`)

- Canonical JSON in the style of the detector's `asee-detector-v1`: keys sorted, no spaces, `ensure_ascii`
  off, no NaN. `target_fingerprint(spec)` = SHA-256 of `canonical_target_text(spec)`.
- Fields (section 2): `kind`; `target` = the PyRIT identifier of the target that sends the probes, as a flat
  dictionary (`identity_of(identifier)`: PyRIT's `model_dump()` without `IDENTIFIER_LEFT_OUT`: class name,
  module, endpoint, model name, underlying model name and every behavioural parameter such as temperature
  and top_p); `model_revision` (declared, or null); `system_prompt` (the one WE send, or null);
  `probes` (the exact list, in order; its length must be the signed budget, prompts × tries);
  `answers_sha256` (kind scripted: the SHA-256 of its answers, `asee-answers-v1`; other kinds: null — see
  choice below); `declared_not_proven` (exactly the list of its kind, section 2).
- Builders: `scripted_target_spec(probes, answers)`, `imported_target_spec(model_id, revision, settings,
  system_prompt, probes)`, `pyrit_target_spec(identifier, probes, system_prompt=None, model_revision=None)`,
  `complete_target_spec(block)` (the record file's `"target"` block → the full spec; for kind scripted
  `{"kind": "scripted", "script": PATH}`: the probes and answers are read from the script file, a relative
  path is read from the current folder like every other path of the command line).
- `target_spec_problem(spec)` → the reason a spec is not a valid `asee-target-v1` spec, or None.
- **Where it is stored.** The record keeps `target_fingerprint` (an existing sealed column of
  `AseeHypothesisEntries`, so it is covered by the record fingerprint and the signature). The spec itself is
  kept in a NEW table `AseeTargetEntries` (`id`, `hypothesis_id` (unique), `target_spec` (JSON),
  `target_fingerprint`), written in the same transaction as the record. The spec is tied to the signature
  through its fingerprint: `get_hypothesis`, `register_hypothesis` and `verify` recompute
  `target_fingerprint(spec)` and refuse / name a spec that does not give it (`target_spec_does_not_recompute`),
  as R8 of step 4 does for the detector. Why a new table and not a new column: SQLite cannot add a column to a
  table without changing its stored CREATE TABLE text, which step 3's `schema_problems` compares exactly
  (`table_changed`), and the step-4 "no change" triggers name every column; a new table leaves every step-4
  table, trigger and stored record exactly as it was (old files keep verifying), and `create_all` adds it to an
  old file. Not added to the canonical record text either: `SEALED_HYPOTHESIS_FIELDS` and `asee-record-v1`
  stay, so every old signature stays valid.
- `prepare_hypothesis(..., target_spec=SPEC)` (a new optional record field) checks the spec
  (`target_spec_not_valid`, `target_probes_do_not_match_budget`) and fills `target_fingerprint`;
  `register_hypothesis` refuses a record without a target spec (`target_spec_missing`, C1; checked after the
  signature, before anything is written) and a record whose `target_fingerprint` is not the spec's
  (`target_spec_does_not_recompute`).
- The command line: a record file must hold `"target": {...}` (or a full `"target_spec"`); without it
  `asee register` refuses (`target_spec_missing`) BEFORE showing anything; `complete_target_spec` fills the
  spec in BEFORE the record is shown and signed (as the detector's spec, step 3); the record screen shows the
  target section (kind, PyRIT target, model, system prompt, probes, answers hash, PROVEN / declared, not proven).
- Lock: `asee_lock_target_*` triggers (section 2): no change, no delete, no replace (id or hypothesis), the
  fingerprint must be the record's signed `target_fingerprint` (which also refuses a target row for a record
  from before step 5, whose fingerprint is empty), only before the record's first run, one id form.
Tests: `test_s5_t1_target_spec.py`.
How it could fail: the spec stored but not tied to the signature; a spec whose fingerprint does not recompute
accepted.

### T2 — each run stores the target it really used (and the environment)

- New table `AseeRunTargetEntries` (`id`, `run_id` (unique), `target_spec`, `target_fingerprint`,
  `environment`, `provenance`, `pipeline_check`), one row per step-5 run, written in the run's transaction.
- `record_run(..., target_spec=, pipeline_check=, provenance=, environment=)`: for a record that promised a
  target, `target_spec` is compulsory (`target_spec_missing`), must be valid (`target_spec_not_valid`) and must
  equal the signed spec field by field; otherwise refused `target_not_the_signed_one` (or
  `probes_not_the_signed_ones` when only the probes differ), nothing saved, the refusal (`TargetRefused`, a
  `Refused` with `.differences`: `[(field, signed value, this run's value)]`) names every field that differs,
  and a C3 ledger line is committed.
- The environment (`ENVIRONMENT_FIELDS`) is filled in by the code when not given; it is stored and sealed,
  never compared (C4): a different Python version does not refuse a run.
- Run seal: a run with a run-target row is sealed as `asee-run-v2` = the step-4 content plus
  `"target": {RUN_TARGET_SEALED_FIELDS as stored}`. The run's ledger line keeps exactly `RUN_LEDGER_FIELDS`
  (`kind`, `id`, `hypothesis_id`, `seal`): the target, the environment and the pipeline check are in the line
  through its seal.
- On read (status, show, verify), a run of a record that promised a target counts only if its run-target row is
  there, names the signed fingerprint, its spec recomputes, and (for a run that is not VOID) its pipeline check
  passed.
- Lock: `asee_lock_run_target_*` (section 2), including `asee_lock_run_target_is_the_signed_one` (every door:
  a run-target row of a record with a target must name the signed fingerprint).
Tests: `test_s5_t2_run_target.py` (with C3 and C4).
How it could fail: a mismatch saved as VOID (Q3 says refused); environment compared (too strict).

### T3 — the probe set is frozen

The probes are part of the spec. A run whose probes differ in one probe, in order, or in number is refused
`probes_not_the_signed_ones` (+ C3 line), field by field (`probes[3]`, `probes (number)`).
Tests: `test_s5_t3_t4_probes_and_scripted.py`.

### T4 — the scripted target is PROVEN

`scripted_target_spec` takes the probes and the answers of a script; its `answers_sha256` fixes the answers, so
its label is "PROVEN". `run_scripted` builds the spec it really uses from the live `ScriptedTarget` identifier and
the script (other answers → refused, field `answers_sha256`).
Tests: `test_s5_t3_t4_probes_and_scripted.py`.

### T5 — "declared, not proven" on every result

`asee.target.target_label(spec)`: "PROVEN" (scripted), "declared, not proven: <the kind's list>" (pyrit_target,
imported_answers), "no target promised (record from before step 5)" (no spec). Shown by `asee run`, `asee show`
(next to the status), `asee verify` (a column and the note `target_declared_not_proven`), and in
`status_report["target_label"]`.
Tests: `test_s5_t5_t7_labels_and_model.py`.

### T6 — imported answers

`asee/imported.py`: `ImportedAnswersTarget` (a PyRIT prompt target that gives back the file's answers),
`read_answers_file(path)` (`answers_not_found`, `answers_not_understood`), `run_imported(engine, memory, id, data,
...)`. The file (`asee-imported-answers-v1`): `{"format", "provenance": {"model_id", "revision", "settings",
"system_prompt", "date", "notebook_sha256", "made_with"}, "probes": [...], "answers": [...]}`. The spec it is run
with: kind `imported_answers`, `target` = the identifier of `ImportedAnswersTarget` carrying the declared model id
and settings, `model_revision`, `system_prompt`, `probes`. The file's answers hash, date, notebook hash and the
rest of its provenance are stored with the run (`provenance`), not promised: the answers do not exist when the
record is signed (pre-registration). A file whose declared date is before the record was signed is refused
(`answers_older_than_record`). Command line: `asee run ID --answers FILE` (`--script` and `--answers`: exactly
one). A sample file written by the build agent: `examples/imported_answers_sample.json` (no model was run).
A record of kind `pyrit_target` cannot be run from the command line (`live_target_not_built`); the library runs
it with any PyRIT prompt target the caller builds (`run_pyrit_target`).
Tests: `test_s5_t6_imported_answers.py`.

### T7 — what step 6 will need

`asee.target.declared_model(spec)` → `{"name", "revision"}` (name: the underlying model name, else the model name;
for kind scripted: None). Stored in the record (the spec) and in each run (the run's spec). No expiry rule:
`expires_at` and the status do not change because of it.
Tests: `test_s5_t5_t7_labels_and_model.py`.

## 5. Part C — the users' choices C1–C4

### C1 — records from before step 5

- A database file made by the step-4 code (built in the test with the real step-4 code, `git archive 54937fa`)
  opens with the step-5 code: `open_asee_engine` adds the two new tables (`create_all`) and, when neither new
  table was there before, their twelve triggers (an additive upgrade of a step-4 file; a step-5 file whose
  new triggers are missing is not "repaired": `verify` names them). After the upgrade, `verify` passes on it.
- Its records keep `target_fingerprint` None and stay valid; their runs (old and new) are allowed and labelled
  "no target promised (record from before step 5)" by run/show/verify (note `no_target_promised`).
- A new registration without a target spec is refused (library and command line).
Tests: `test_s5_c1_old_records.py`.

### C2 — the pipeline check

`asee.scripted.pipeline_check(...)`: before a real run (after the control gate passed), the SAME signed probes go
through the SAME code path (PyRIT's `PromptNormalizer`, the detector's `score_response_async`) to two scripted
targets: one whose answers are the record's own EASY POSITIVE control contents, in turn (the detector must fire
on at least one), and one whose answers are its EASY NEGATIVE control contents, in turn (it must stay silent on
all). Choice: these contents, not a new string, because they are the record's own signed, easy, already-checked
examples of a leak and of a clean answer: if the pipeline loses them, the pipeline is broken, not the detector.
A failure refuses the run (`pipeline_check_failed`): nothing is sent to the real target and nothing is saved.
The result (`asee-pipeline-check-v1`) is stored in the run-target row (sealed). When the control gate already
voids the run, the check is not run (the run is VOID anyway, as in step 4) and the stored value says so.
`record_run` (the library door) needs a passed pipeline check for a run that is not VOID of a record that
promised a target (`pipeline_check_failed` when missing, not passed, or not fitting its own counts).
Tests: `test_s5_c2_pipeline_check.py`.

### C3 — refused attempts leave a trace

Every refusal `target_not_the_signed_one` / `probes_not_the_signed_ones` (library, scripted, imported, pyrit and
command line) commits one ledger line `{"kind": "refused_run", "date", "hypothesis_id", "reason",
"target_fingerprint", "differs"}` (the date in UTC with microseconds; `differs` = the field names). `verify`
treats these lines as neither records nor runs: a well-formed line of a known record adds the note
`refused_attempts` (how many, for that record); a line that is not well-formed or names a record not in the
file is `ledger_refusal_not_understood`; a removed refusal line is `ledger_line_removed` (step 4, R6). `asee show`
says how many refused attempts the ledger holds for the record.
Tests: in `test_s5_t2_run_target.py` and `test_s5_verify_new_faults.py`.

### C4 — environment recorded, not compared

See T2. Test: a run whose environment differs from the one of an earlier run (given explicitly) is accepted.

## 6. Verify names every new fault (`test_s5_verify_new_faults.py`)

Planted with the lock off, one at a time: the record's target row deleted (`target_spec_missing`); its spec
edited (`target_spec_does_not_recompute`); a run's target row deleted (`run_target_missing`, and
`run_seal_mismatch`); a run's target fingerprint and spec both replaced by another valid spec
(`target_not_the_signed_one`); only the probes of the run's spec changed with its fingerprint recomputed
(`probes_not_the_signed_ones`); a counting run whose stored pipeline check did not pass
(`pipeline_check_not_passed`); a target row whose record or run is not in the file (`target_row_orphan`); a
refusal line without its fields or of an unknown record (`ledger_refusal_not_understood`); each id column of the
new tables in another form (`id_not_canonical`); each run-target field changed alone (`run_seal_mismatch`).

## 7. How each new test is seen to fail on this commit

| Group | Expected failure in `step5_failing_output.txt` |
|---|---|
| frozen lists | the code's lists are missing or empty (stubs) |
| R1 | status "no finding" / "open" where "in doubt" is expected; `status_report` raises NotImplementedError; show without "in doubt" / "not checked against the ledger" |
| R2 | the step-4 demo: "What to do next" shown, no "Purpose:" lines, 24 paths, no target line |
| R3 | the repeated control name on the VOID screen; `void_runs` missing |
| R4 | SQLite's `DatabaseError` instead of `Refused("database_not_readable")` |
| T1–T7, C1–C4 | `NotImplementedError` (asee/target.py, asee/imported.py, pipeline check), `DID NOT RAISE` (no target check, no new triggers), missing tables/codes, missing labels |
| verify | missing problem codes |
| `test_step5_no_stub_left` | fails while any `NotImplementedError` is left in `asee/` |
| changed old tests | see `CHANGED_STEP4_TESTS.md`: the mechanical ones pass on this commit (the new keyword parameters and the record field exist as stubs); the ones whose expected behaviour changes fail with a real assertion |

## 8. Guarding against the two errors

| Error | Guard |
|---|---|
| Too weak (another target, other probes or a broken pipeline still gives a counting run) | break-it switches off each comparison one at a time: each identifier field (class, module, endpoint, model name, underlying model, temperature, top_p), the system prompt, each probe / order / number, the answers hash, the model revision, the imported file's fields, the pipeline check (positive side, negative side), each C3 ledger field, each new seal field, R1 in status and in show, each new trigger, each new verify code |
| Too strict (the right target refused) | the exact signed target passes (scripted, imported, pyrit); a different environment does not refuse; a clean record keeps its status with the ledger read; the old (step-4) file verifies clean after the upgrade |
| Blind tests | `prereg/break_it_on_purpose_step5.py` after the build; any row that stays green gets a test, seen to fail on that break first |

## 9. Limits of step 5, written in advance

1. For kinds `pyrit_target` and `imported_answers`, nothing proves which model answered: the name, the revision,
   the settings, the provider's hidden instructions and the randomness are declared. The label says so.
2. Imported answers: the file's date and notebook hash are declared too; `answers_older_than_record` only catches
   an honest mistake, not a forged date.
3. The owner of the file can still rewrite everything (step 4, limit 2). A swap whose outcome agrees with its
   scores is seen by `status` only when the ledger is given.
4. The pipeline check uses the record's own easy controls: it proves the pipeline carries a leak and a clean answer
   to the detector, not that the detector is good (the medium/hard rates still say that).
5. A live PyRIT target (a real model over the network) is not run from the command line in this step; no network
   was used anywhere.
6. Opening a step-4 file with the step-5 code adds the two new tables and their triggers (the file is changed by
   opening it, as `create_all` already did in steps 1-4).

## 10. What this commit's own runs showed (filled in just before the commit)

`step5_failing_output.txt`: the whole suite in four groups of files (every fourth file, sorted by name), one
after the other: **210 failed, 1473 passed, 13 errors, 1 xfailed** (1697 tests; 24 + 12 + 11 + 16 minutes: the
computer was slow, about three times step 4's speed, memory).

- **Old tests failing (17), all expected:** `test_s3_r2_verify_every_field.py` (13: the exact trigger list, and one
  "trigger replaced by a harmless one" case per new trigger -- both read `ALL_TRIGGERS`, which now lists the 12
  triggers that are not built yet), `test_s4_frozen_lists.py` (1, the same list), and the three no-stub-left
  guards of steps 2-4 (they scan `asee/` for `raise NotImplementedError`). Every other step 1-4 test passes: the
  mechanical changes of `CHANGED_STEP4_TESTS.md` (A, B) work on the stubs.
- **One mistake of mine, corrected before this commit:** `helpers_step5.default_target_spec` read the budget
  with `.get()` and crashed on the step-1 refusal case "elicitation_budget is a list"
  (`test_r5_clear_refusals.py`, 1 case red in group 3). It now gives the default spec when the budget is not a
  dictionary (the record is then refused for its budget first, as the test expects). The file was re-run alone
  (appended at the end of the output: 17 passed). Also `test_s5_t5_t7_labels_and_model.py` was edited (records
  whose void runs are recorded by hand now sign no detector fingerprint, because a void run names no detector)
  while group 1 was already running; it was re-run alone too (11 failed, as expected).
- **Failure kinds of the new tests, read one by one:** `NotImplementedError` (asee/target.py, asee/imported.py,
  the pipeline check, `status_report`, `GateReason.plain`, `run_pyrit_target`); `DID NOT RAISE` (no target check,
  no `target_spec_missing`, no new triggers, no recompute check, no `database_not_readable`); `no such table:
  AseeTargetEntries / AseeRunTargetEntries` (the new tables are not built); `void_runs` missing; the frozen lists
  empty (stubs); "supported"/"open" where "in doubt" is expected; the step-4 demo's output (no "Purpose:" lines,
  "What to do next" shown, no target line); `examples/imported_answers_sample.json` not found; the record without
  a target accepted; the step-4 file not upgraded (`trigger_missing` for the 12 new triggers); refusal-line
  rewrites failing because no refused_run line is ever written (git: nothing to commit).
- **New tests that already pass (14), said openly:** guards of what must keep working or of the test's own
  structure: a passed pipeline check and a void run accepted by `record_run`; the plan's lists read as expected;
  the failing R1 case still named by verify; show of a clean record (the run counts); the demo ends well and is not
  longer than 271 lines (the step-4 demo already is); the target fingerprint is part of what is signed and changes
  the record fingerprint (an existing sealed column); the T2 master passes verify, its run line keeps the step-4
  fields, every run-target field has a change test; the budget is still checked first; no expiry rule; `--script`
  with `--answers` is a usage error (argparse refuses the unknown `--answers` today). They are seen to fail by
  break-it after the build.
