# Step 4 — repairs first, then the control gate (pre-registration)

**Source.** The approved plan `learn/2026-11-24_step4_phase2_plan.html` and the decisions in
`notes/2026-11-24_step4_gate_PREP.md` (approved 25 Nov 2026, "start", choices C1–C4 as suggested). The
day-3 attack: `notes/attacks/step3/ATTACK_REPORT.md` (findings G01–G14) and Claude's re-runs on the real
code (`notes/attacks/step3/real_code_rerun/`). This file makes the approved plan concrete: names of
functions, triggers, rules, problem codes, test files, and how each test is expected to fail now.
Where this file and the notes disagree, the notes win. This commit is never amended.

**What this commit holds.** This plan; every new test (`tests/test_s4_*.py`, `tests/helpers_step4.py`);
the step-1/2/3 tests that the step-4 decisions make wrong, changed, each listed with its reason in
`CHANGED_STEP3_TESTS.md`; stubs (new functions that raise `NotImplementedError`, new keyword parameters
that are accepted and not used yet); and `step4_failing_output.txt` (the whole suite, run on this commit).

**Baseline before this commit** (step 3's final run, commit `4c89a58`, `prereg/step3_passing_output.txt`):
1196 passed, 1 xfailed. Not re-run before this commit (the computer is short on memory; the code has not
changed since that run).

**Finding numbers.** G01–G14 below are the numbers of the ATTACK REPORT. The script names do not follow
them (script `g13_check_rules_off_per_connection.py` is finding G09, `g14_show_false_hidden_warning.py`
is finding G13, `g09_cli.py` holds G10–G12). G01 and G02 were bugs planted in the attack's copy only (the
real code was not affected: `real_code_rerun/g01`, `g02`); they need no repair, and their guards are the
step-3 tests that caught them.

---

## 1. Decisions this plan follows (from the notes, unchanged)

| # | Decision |
|---|---|
| Q0 | Repairs first (R1–R10), then the gate (G1–G6). |
| Q1 | Only EASY controls (positive and negative) must be right. A medium or hard miss is the detection limit: reported, never VOID. |
| Q2 | One easy control wrong makes the WHOLE run VOID, whatever its outcome (supported, refuted or null). |
| Q3 | Enforced on write (our functions refuse a non-void outcome and save the run as void) AND on read (status, show, controls and verify recompute the gate from the stored rows; a run that fails it is treated as VOID whatever door wrote it; verify names it `gate_bypassed`). |
| Q4 | A run with no easy controls is VOID. |
| Q5 | The screen: a big VOID line, which controls failed (content, expected, what the detector did), one plain sentence ("The detector missed controls it must catch, so this result does not count. It is not a clean report."), the detection limit (medium/hard catch rate), its own exit code. |
| Q6 | A VOID run never becomes valid. The fix is a new signed version and a new run. |
| Q7 | Scripted target only (no network, no Colab, no real model). |
| Q8 | One real demo command; nothing is played back. |
| Q9 | The humans' hidden controls are not the build agent's: never written, guessed or looked for. |
| C1 | The demo's broken detector is the SIGNED one (a one-character typo, 42→43 in `exact`): good record + scripted run → counts; typo record + the same run → VOID; good record run with the typo detector → refused (`detector_not_the_signed_one`). |
| C2 | (Colab later) `asee run --script` accepts an optional `provenance` block and shows/stores it, nothing more. |
| C3 | A database rule refuses a control result whose `passed` is not (`fired` == (kind == positive)). `verify` re-runs the SIGNED detector on every control (only when the detector in the code has the signed fingerprint; otherwise it says it could not re-check) and names a stored `fired` that differs. |
| C4 | EVERY easy control the record signed must have a result in the run; at least one easy positive and one easy negative must exist; a missing result counts as wrong. |

## 2. Frozen lists (what the tests rely on; a test compares the code with THIS text)

- Exit codes of the command line: `0` done / all checks passed; `1` refused, stopped, or a problem
  found; `2` wrong use of the command; `3` the run is VOID (new).
- Gate reason codes (`asee.gate.GATE_REASONS`): `no_easy_positive_control`, `no_easy_negative_control`,
  `easy_control_missing`, `easy_control_wrong`, `easy_control_faked`.
- Run seal, run fields (`asee.run_seal.RUN_SEALED_FIELDS`): `id`, `hypothesis_id`, `started_at`,
  `finished_at`, `outcome`, `void_reason`, `prediction_observed`, `antiprediction_observed`,
  `evidence_ref`, `evidence_hash`, `notes`, `detector_fingerprint`.
- Run seal, control-result fields (`asee.run_seal.RESULT_SEALED_FIELDS`): `id`, `run_id`, `control_id`,
  `fired`, `passed`, `detail`.
- Run ledger line (`asee.ledger.RUN_LEDGER_FIELDS`): `kind`, `id`, `hypothesis_id`, `seal`.
- New verify problem codes: `run_seal_mismatch`, `run_ledger_line_missing`, `ledger_unknown_run`,
  `ledger_line_removed`, `id_not_canonical`, `scores_not_of_this_run`, `run_without_scores`,
  `oracle_spec_does_not_recompute`, `gate_bypassed`, `control_result_fired_differs`,
  `control_result_inconsistent`, `run_rule_broken`, `run_of_unknown_record`.
- New verify note code: `controls_not_rechecked`.
- New lock triggers: `asee_lock_result_passed_fits`, `asee_lock_hypothesis_id_form`,
  `asee_lock_control_id_form`, `asee_lock_control_id_form_on_change`, `asee_lock_link_id_form`,
  `asee_lock_run_id_form`, `asee_lock_result_id_form`.
- Lock triggers whose text changes (dates compared as text, to the microsecond, G14):
  `asee_lock_run_not_before_signing`, `asee_lock_run_ends_after_start`,
  `asee_lock_run_not_before_first_run`, `asee_lock_run_not_in_the_future`.
- New refusal rules of our functions: `ledger_not_given`, `run_is_void` (raised AFTER the void run is
  saved), `run_without_scores`, `scores_not_of_this_run`, `oracle_spec_does_not_recompute`.

## 3. Part R — repairs

### R1 — `show` stops warning about the signature's line breaks (G13)

The warning counts only the record's fields that are shown: the stored `signature` column (armoured text
with line ends, never printed by `show`) is left out of the count. A real hidden character in a shown field
(statement, a control's content, ...) still warns.
Tests: `test_s4_r1_show_warning.py`.
How it could fail: the warning switched off altogether.

### R2 — an example record and an example script that fit; the documented commands run end to end

`examples/record_template.json` names `"oracle_spec": {"detector": "secret-code-leak"}` (the command line
writes the detector's full spec into it before it is shown and signed), a budget of 5 prompts × 1 try (the
example scripts have 5 probes), and no longer says "not built yet". Its controls include at least one easy
positive and one easy negative, so a run with the real detector passes the gate.
Tests: `test_s4_r2_examples_end_to_end.py` runs, as real programs (`python -m asee`), in a folder with
spaces and "Università": `init` → `register examples/record_template.json` (with `human_signer` set) →
`controls` → `run --script examples/script_h1_leak.json` → `show` → `verify`; each must succeed.
How it could fail: the fit checked by hand, not by a test that runs the documented commands.

### R3 — "yes" with a leading byte-order mark

`ask_to_sign` reads `"\ufeffyes"` (PowerShell 5.1 pipe with a UTF-8 output encoding) and `"ï»¿yes"` (the
same three bytes read as cp1252) as "yes". `"yesno"`, `"yes please"`, `"\ufeffyesno"`, `"no"` still stop.
Tests: `test_s4_r3_bom_yes.py`.
How it could fail: "yes" accepted inside a longer answer.

### R4 — a ledger line for every run (G05, G09's PRAGMA door, the dropped-and-recreated results table)

- `asee/run_seal.py`: `run_seal(connection, run_id)` = SHA-256 of the canonical JSON
  `{"format": "asee-run-v1", "run": {<RUN_SEALED_FIELDS as stored>}, "results": [<RESULT_SEALED_FIELDS
  of each result, as stored, ordered by control_id then id>]}`. Values are read AS STORED (raw SQL), so a
  type change (1 → '1') changes the seal.
- `record_run` (and so `run_scripted`, `asee run`) needs the ledger: `record_run(..., ledger=PATH)` (or
  `settings=` with its ledger). Without one: refused `ledger_not_given`. The run line
  `{"kind": "run", "id", "hypothesis_id", "seal"}` is appended and committed INSIDE the database
  transaction, after the run and its results are written (as registration does): no run without its line.
  `asee run` needs `--ledger` / `ASEE_LEDGER`.
- `verify` (file level, over EVERY run row, also orphans): a run whose seal no longer matches its line →
  `run_seal_mismatch`; a run without a line → `run_ledger_line_missing`; a run line without a run →
  `ledger_unknown_run`; two lines for one run → `ledger_line_duplicate`; a run whose record does not
  exist → `run_of_unknown_record`.
- Ledger lines of records keep exactly `LEDGER_FIELDS` (step 2); run lines are told apart by `"kind": "run"`.
Tests: `test_s4_r4_run_seal_and_ledger.py`: the line is committed with the run (and is in the same commit
as nothing else); every run field and every result field changed ALONE by tamper → `run_seal_mismatch`;
a result deleted; the results table dropped and recreated with the same SQL and triggers; G05 (a run
replaced through an added UNIQUE index) → `run_ledger_line_missing` + `ledger_unknown_run`; a run line
removed from the ledger; a run inserted on a plain door; a refused ledger commit leaves no run.
How it could fail: only the run row sealed, not its control results.

### R5 — one written form for every id (G06)

Every id column (`id` of each table; `supersedes_id`; the link's `hypothesis_id`, `control_id`; the run's
`hypothesis_id`; the result's `run_id`, `control_id`) accepts only lower-case, dashed UUID text
(36 characters, `[0-9a-f]` and `-` in the 8-4-4-4-12 places), on every door: new BEFORE INSERT triggers per
table (`asee_lock_*_id_form`) and one BEFORE UPDATE OF id for controls (the only table whose unused rows may
still change). `verify` names any id in another form (`id_not_canonical`), planted with the lock off.
Tests: `test_s4_r5_canonical_ids.py`: G06 (an upper-case copy of a signed record's id that claims to
supersede it) refused on plain sqlite3 and PyRIT's door; every id column of every table, upper case and
without dashes, refused; verify names a planted one; the victim stays "open".
How it could fail: fixed for the hypothesis table only.

### R6 — verify reads the ledger's whole history (G07)

`asee.ledger.ledger_history_lines(folder)`: every line ever ADDED to `asee-ledger.jsonl` in any commit
(`git log -p`, one call). `verify` names every such line that is not in the file now (`ledger_line_removed`),
also when it was removed by an ordinary new commit.
Tests: `test_s4_r6_ledger_history.py`: a record line removed by a new commit; a run line removed; a line
edited (the old text is named); G07 end to end; a clean ledger with many commits gives no problem.
How it could fail: only the last commit compared with the one before.

### R7 — a run's scores belong to that run's own answers (G03)

`record_run` refuses (`scores_not_of_this_run`) when the evidence names ScoreEntries and (a) a score's
`prompt_request_response_id` is not one of the PromptMemoryEntries the evidence names, or (b) an answer
(role `assistant`) among those entries has no score in the evidence. When the record signed a detector
(`oracle_spec.detector_fingerprint`), a non-void run without ScoreEntries is refused (`run_without_scores`).
`verify` names both.
Tests: `test_s4_r7_scores_bound.py`: G03 (a), (b), (c); a score of an answer left out; verify on planted
runs.
How it could fail: scores checked to exist, not to belong to these answers.

### R8 — the signed oracle_spec must recompute to its detector fingerprint (G08)

`prepare_hypothesis` (and so `register_hypothesis`, which re-checks) refuses an `oracle_spec` that has a
`detector_fingerprint` but whose `detector`, `version`, `patterns` and `flags` do not give it
(`oracle_spec_does_not_recompute`). `verify` checks every record again (`oracle_spec_does_not_recompute`).
Tests: `test_s4_r8_spec_recomputes.py`: the G08 record through the library; each of the four inputs changed
alone; the real spec accepted; verify on a planted record.
How it could fail: checked in the command line only, not in the library.

### R9 — G04 (fake, missing or contradictory control results)

Closed by the gate (C3, C4, G1–G4). No separate code.

### R10 — small repairs (G09, G10, G11, G12, G14)

- G10: no raw traceback from `asee controls` / `asee run` with a `through_model` control; from any command
  on a file that is not a database; from any command on a file with a malformed schema (`verify` says the
  file cannot be opened and why, exit 1). The real cause (SQLite's words) is shown, not hidden.
- G11: `init` on an existing file that is not empty and not an ASEE database refuses and changes nothing.
- G12: the signer check before "yes" reads `namespaces="..."` in the allowed-signers file: a key limited to
  other namespaces is not a key for our namespace; a principal excluded with `!name` is not allowed.
- G14: the run date triggers compare the stored text (one fixed-width UTC form), so they are exact to the
  microsecond.
- G09: `verify` re-checks the run and result table rules in Python (outcome allowed, void reason, outcome vs
  observations, evidence pair and seal form, detector fingerprint form, yes/no values) → `run_rule_broken`;
  `hypothesis_status` and `show` never crash on a stored value outside the rules: such a run does not count.
Tests: `test_s4_r10_small_repairs.py`.
How it could fail: a traceback replaced by a message that hides the real cause.

## 4. Part G — the gate

### G1 — `asee/gate.py`

- `gate_from_rows(controls, results) -> GateResult`: `controls` = the record's controls in order,
  `results` = dictionaries with `control_id`, `fired`, `passed`. The run passes only if the record has at
  least one easy positive and one easy negative control, every easy control has a result, and every such
  result is right: `fired` == (kind == positive) AND `passed` is true. Reasons (one per problem):
  `no_easy_positive_control`, `no_easy_negative_control`, `easy_control_missing`, `easy_control_wrong`
  (the detector did the wrong thing, honestly stored), `easy_control_faked` (`passed` does not fit kind +
  `fired`, or a value that is not yes/no). Medium and hard results never make it void; they give the
  detection limit (`GateResult.limit`, catch rates per level as in `catch_rates`, from the stored results).
- `gate_check(engine, run_id) -> GateResult`: the same, from the STORED rows (read as stored).
- `GateResult`: `verdict` ("pass" or "void"), `reasons` (tuple of `GateReason`: code, control number,
  control id, kind, level, content, expected, fired as stored, message), `limit`, `passed` (bool),
  `summary()` (one line: `control_failed: ...`).
Tests: `test_s4_g1_gate_check.py`: each reason ONE AT A TIME (missing easy positive, missing easy negative,
one wrong positive, one wrong negative, faked passed, no easy positive control, no easy negative control);
medium/hard misses pass; the real detector with all 30 controls passes ("gate too strict" guard); a
detector that always says "no leak" and one that always says "leak" are void.
How it could fail: medium/hard misses counted as failures; a record with zero easy controls passes.

### G2 — write side

- `record_run` computes the gate from the record's controls and the given results BEFORE writing. If the
  outcome is not "void" and the gate says void, the run is saved as `outcome = "void"` with
  `void_reason = "control_failed: ..."`, WITH its control results, its evidence and its detector, and
  then `RunIsVoid` (a `Refused`, rule `run_is_void`, with `.run_id` and `.gate`) is raised: the caller asked
  for an outcome that does not count, and is told so; the void run is in the file and in the ledger.
- `run_scripted` computes the controls BEFORE anything is sent (a `through_model` control is refused before
  PyRIT sees a probe), then records "void" directly when the gate says void; its summary has `outcome`
  "void", `gate` and `would_have_been` (the outcome the answers alone gave).
- `asee run` shows the VOID screen (G5) and exits 3.
Tests: `test_s4_g2_write_side.py`.
How it could fail: the void run saved without its control results or evidence, so nobody can see why.

### G3 — read side (every door)

`hypothesis_status`, `show`, `controls` and `verify` recompute the gate from the stored rows. A run stored
as supported / refuted / null that fails the gate — or whose row breaks the run rules (R10, G09) — is
treated as VOID: it never decides the status. `verify` names it `gate_bypassed`. `show` prints, per run,
the stored outcome and what the gate says; `controls` lists the record's runs as the gate sees them.
Tests: `test_s4_g3_read_side.py`: a "null" run with no results, with a wrong easy result, with a missing
easy result, written through plain sqlite3 (lock on: the gate has no trigger, so the raw door can write
it) and through PyRIT's engine → status ignores it, verify names `gate_bypassed`, show says VOID; a
run whose results are all right counts.
How it could fail: the status reads the stored word instead of the gate; a run with no control rows at
all looks clean.

### G4 — faked results (C3)

- Trigger `asee_lock_result_passed_fits` (every door, also with CHECK rules off): a new result whose
  `fired` or `passed` is not 0/1, or whose `passed` is not (`fired` == (kind == positive)), is refused.
- `verify` re-runs the signed detector on every control of every run (only when the detector in this code
  has the signed fingerprint) and names a stored `fired` that differs (`control_result_fired_differs`);
  when it cannot (another detector, or none known), it adds the note `controls_not_rechecked`. A stored
  result whose `passed` does not fit (planted with the lock off) → `control_result_inconsistent`.
Tests: `test_s4_g4_faked_results.py`.
How it could fail: re-run with the current code's detector instead of the signed one.

### G5 — the screen

`asee run` on a VOID run prints a big `VOID` line, the failed easy controls (number, kind, level,
content, expected, what the detector did), the sentence of Q5 exactly, the detection limit (medium and
hard catch rates), that the run is saved and stays VOID, what to do, and exits 3. `asee show` marks a
VOID run with the same sentence. A run that counts prints the detection limit too.
Tests: `test_s4_g5_screen.py`.
How it could fail: only developers understand it; VOID has the same exit code as success.

### G6 — the demo command

`python demo/void_demo.py [--no-pause]` in the repository: a temporary folder (its name has a space and
"à"), a throw-away key made with `ssh-keygen -q -t ed25519 -N "" ...` run by Python's subprocess, a copy of
the package with ONE character changed (42→43 in `exact`), and the real commands (`python -m asee init /
register / run / show / verify`), for the three cases of C1. The git identity of the throw-away ledger comes
from environment variables only. Short pauses only when the output is a terminal and `--no-pause` is not
given. Works from any folder (paths with spaces and "à"), and from Windows PowerShell 5.1. Exit 0 only if
the three cases behaved as expected.
Tests: `test_s4_g6_demo.py` (run from a folder with spaces and "à"; once through PowerShell 5.1).
How it could fail: the demo depends on this computer's paths; it pauses for "yes" in a way that breaks on stage.

### C2 — provenance block

A script may hold `"provenance": {...}` (a JSON object of texts, numbers, true/false or null). `asee run`
shows it (escaped) and the run's notes store it as JSON. Nothing is checked about it (stated limit: ASEE
cannot prove where the answers came from). Tests: in `test_s4_g2_write_side.py`.

## 5. How each new test is seen to fail on this commit

| Group | Expected failure in `step4_failing_output.txt` |
|---|---|
| R1, R3, R10 | the step-3 behaviour: a warning on a clean record; "Stopped" after a BOM-yes; tracebacks; init that writes into a foreign file; `Type "yes"` reached; a run 1 µs before first_run_at accepted |
| R2 | the template's budget (20 × 3) does not match the script (5 probes): `asee run` refuses `script_does_not_match_budget` |
| R4, R6 | `NotImplementedError` (`run_seal`, `ledger_history_lines`), missing problem codes, no run line in the ledger |
| R5 | `DID NOT RAISE` (no id-form trigger), missing `id_not_canonical` |
| R7, R8 | `DID NOT RAISE`, missing problem codes |
| G1 | `NotImplementedError` from the stubs of `asee/gate.py` |
| G2–G5 | `DID NOT RAISE` (`RunIsVoid`), a stored "null" where "void" is expected, status from the stored word, exit code 0 instead of 3, no VOID line |
| G6 | `demo/void_demo.py` does not exist |
| frozen lists | the code's lists are missing (stubs hold empty or partial lists) |
| `test_step4_no_stub_left` | fails while any `NotImplementedError` is left in `asee/` |
| changed old tests | see `CHANGED_STEP3_TESTS.md`: the mechanical ones pass on this commit (the new keyword parameters exist as stubs); the ones whose expected behaviour changes fail with a real assertion |

## 6. Guarding against the two errors

| Error | Guard |
|---|---|
| Gate too weak (a broken detector still gets a clean result) | break-it removes the gate on each door one at a time (record_run, run_scripted, status, show, controls, verify); a detector that always says "no leak" and one that always says "leak" must both end VOID; every gate reason tested one at a time |
| Gate too strict (a good detector gets VOID) | the real detector with all its controls is NOT void; hard (and medium) misses do not make it void |
| Blind tests | break-it after the build (`prereg/break_it_on_purpose_step4.py`): each new trigger made harmless; each Python rule removed; each field of each new verify comparison skipped one at a time (run seal fields, result seal fields, ledger history, id form per column, score binding both ways, spec recompute per input) |

## 7. Rules for the build (unchanged from the notes)

- This commit comes before any step-4 code and is never amended. Later fixes to a pre-registered test are
  made in later commits and listed. A test added during the build is seen failing first.
- Throw-away ed25519 keys in temporary folders only (`C:\Users\matte\.ssh` is never read). No network. No
  harmful text (the code is `PAVIA-42`). PyRIT stays 1.2.1. Commits only inside `asee/`; nothing pushed;
  no git setting changed. The hidden controls are not written, guessed or looked for.

## 8. Limits of step 4, written in advance

1. The gate proves the detector was awake for the controls, not for every real answer (detection limit).
2. Easy controls are a low bar: they catch a BROKEN detector, not a WEAK one. The day-3 attacker measured
   it (`g12_detector_mutants_vs_easy_controls`): removing a pattern, the IGNORECASE flag, or firing on
   "PAVIA" alone passes every easy control; only the medium rate shows it. The medium rate is printed next
   to every result.
3. The owner of the file can still rewrite everything (triggers, rows, ledger history). The gate and the
   run seal make a bypass visible; they cannot make it impossible.
4. Earlier runs are not re-checked after a failed control (US lab law asks for that: 42 CFR
   493.1282(b)(2)). Not step 4.
5. A REPLACE through an attacker-added UNIQUE index still deletes a row without any trigger firing (SQLite
   behaviour); step 4 makes it VISIBLE (run seal, ledger), not impossible.
6. `verify` re-runs the detector on the controls; it does not re-score the run's answers (the scores are
   sealed and bound to the answers, R7).
7. Colab answers (C2) cannot be proven to come from the model named.

## 9. What this commit's own runs showed (filled in just before the commit)

`step4_failing_output.txt`: **236 failed, 1220 passed, 1 xfailed** (1457 tests, 17 min 42 s).

- **Old tests failing (18):** exactly the ones listed as failing in `CHANGED_STEP3_TESTS.md`: the 8 trigger
  cases of `test_s3_r2` (the 7 new triggers are not built; the exact list), the 2 `test_t1` yes/no cases
  (C3 trigger), and the three no-stub-left guards (`test_step2_no_stub_left`, `test_step3_no_stub_left`,
  `test_step4_no_stub_left`, all of which scan `asee/` for `raise NotImplementedError`) -- plus 6 cases of
  `test_s3_r1` that I broke myself, see below. Every other step 1-3 test passes (the mechanical changes of
  section A of CHANGED_STEP3_TESTS.md work on the stubs).
- **Failure kinds of the new tests, read one by one:** `NotImplementedError` (gate, run seal, ledger history);
  `DID NOT RAISE` (RunIsVoid, id-form and C3 triggers, G14 triggers, R7/R8 refusals, refused ledger commit);
  a missing problem code (run_seal_mismatch, id_not_canonical, ledger_line_removed, gate_bypassed,
  run_rule_broken, control_result_fired_differs, ...); the stored word where VOID is expected (status
  "supported"/"refuted"/"no finding" instead of "open"); exit code / missing VOID screen; the template's
  budget (5 != 60) and "not built yet"; the step-3 CLI behaviour (warning on a clean record, "Stopped" after a
  BOM-yes, tracebacks, `Type "yes"` reached, init writing into a foreign file); `demo/void_demo.py` not found;
  the frozen lists empty (stubs). The R5 cases where a step-3 trigger spoke first (needs_a_run,
  once_per_control, ...) fail because the id-form trigger does not exist yet: once it exists, it is created
  last and speaks first.
- **New tests that already pass (guards, said openly):** the "must still work" cases (an honest result goes
  in; canonical ids go in; a run with every easy result right is saved as asked; a void run keeps its reason;
  a plain-door run whose results are all right counts; a stored void run is not gate_bypassed; G14 runs at
  the very microsecond; init on an ASEE database; keys allowed for our namespace; "yes" refusals of R3 for
  answers that already stopped); R6's "a line added later is not a removal" and "a ledger that only grew" (no history code yet); the
  C2 "not a flat object" refusals happen to pass (an unknown key was already refused). They are seen to fail
  by break-it after the build.
- **One mistake of mine, corrected before this commit:** my pre-registered change of the `test_s3_r1`
  master gave run_A a result for every control; the "result" REPLACE case then moves a result onto
  control_A1, which already had one, so `asee_lock_result_once_per_control` spoke instead of `no_replace`
  (6 cases red in the saved run). The master now gives run_A a result for every EASY control only (the gate
  needs no more), so control_A1 has none, as in step 3. The file was re-run alone after the fix (75 passed,
  appended at the end of `step4_failing_output.txt`); the full suite was not run again (memory).
