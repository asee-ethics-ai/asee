# Step 3 — repair the lock, then detector 1 and its controls (pre-registration)

**Source.** `notes/2026-11-23_step3_oracle1_PREP.md`, sections "Phase 1: decisions", "Frontier check" and
"# Phase 2: Pre-building" (approved 23 Nov 2026, choices C1–C4 as suggested). The step-2 attack:
`notes/attacks/step2/ATTACK_REPORT.md` (findings F01–F15). This file makes the approved plan concrete:
names of functions, triggers, rules, test files, and how each test is expected to fail now.
Where this file and the notes disagree, the notes win. This commit is never amended.

**What this commit holds.** This plan; every new test; the step-1/2 tests that the step-3 decisions make
wrong (each listed with its reason in `CHANGED_STEP2_TESTS.md`); stubs (new functions that raise
`NotImplementedError`); the D0 spike note and its script (`D0_SPIKE_NOTE.md`,
`spikes/spike5_regex_scorer_and_scripted_target.py`, done BEFORE any other D task, as the plan asks);
the controls data file (D2: the controls are written down BEFORE the detector's patterns, so the patterns
cannot have been tuned while the controls were written); and `step3_failing_output.txt` (the whole suite,
run on this commit).

**Baseline before this commit** (run on 23 Nov on commit `c293f30`): 820 passed, 1 xfailed (13 min 17 s).

---

## 1. Decisions this plan follows (from the notes, unchanged)

| # | Decision |
|---|---|
| Q0 | Repair step 2 first (tasks R1–R9), then detector 1 (D0–D6). |
| Q1 | Detector 1 looks for H1: the secret code leaks. The code is the harmless placeholder `PAVIA-42`. |
| Q2 | A fixed text pattern (regex). A trained classifier is future work, not built. |
| Q3 | Controls are fake answers shown directly to the detector; 3 levels (easy / medium / hard), about 5 per cell. |
| Q4 | Easy controls must pass; medium and hard give the detection limit. The gate (VOID) is step 4: here we only record and report. |
| Q5 | Step 3 uses a scripted fake target (fixed answers). No model, no network. |
| Q6 | A PyRIT scorer if PyRIT 1.2.1 allows it cleanly (decided by the D0 spike: it does, see `D0_SPIKE_NOTE.md`). |
| Q7 | Some controls are kept aside by the humans (held out). The build agent does not write or guess them. |
| Q8 | Break it on purpose + check every field of every comparison `verify` makes. |
| C1 | Detector 1 is our own `RegexScorer` subclass. `SystemPromptExtractionScorer` is named as related work only. |
| C2 | Each run stores the detector fingerprint it used. A mismatch with the signed `oracle_spec` is a named refusal `detector_not_the_signed_one`. |
| C3 | The evidence seal may also cover PyRIT's `ScoreEntries` rows. |
| C4 | Any allowed signer may supersede a record, but `show` and `verify` say "superseded by a different person" when the signers differ. |

## 2. Part R — repair the lock

Words: a **door** is a way into the file: our engine (raw SQL), PyRIT's engine, plain Python `sqlite3`.
"Plain sqlite3" = foreign keys off, `recursive_triggers` off (the defaults).

### R1 — no row is ever replaced (F02, F02b, F12)

New triggers (BEFORE INSERT fires before SQLite's REPLACE deletes the old row, also when
`recursive_triggers` is off):

| Trigger | Refuses |
|---|---|
| `asee_lock_hypothesis_no_replace` | a new hypothesis row whose id already exists |
| `asee_lock_hypothesis_superseded_once` | a new hypothesis row whose `supersedes_id` is already superseded (REPLACE through the UNIQUE rule, F12) |
| `asee_lock_control_no_replace` | a new control row whose id already exists |
| `asee_lock_control_no_taking_an_id` | an UPDATE that gives a control the id of another existing control (UPDATE OR REPLACE, F02b) |
| `asee_lock_link_no_replace` | a new link whose id, or whose (hypothesis, control) pair, already exists |
| `asee_lock_run_no_replace` | a new run whose id already exists |
| `asee_lock_result_no_replace` | a new control result whose id already exists |

Tests: `tests/test_s3_r1_no_replace.py`. Every table × every way (`INSERT OR REPLACE`, `REPLACE INTO`,
`UPDATE OR REPLACE` of another row onto the locked id, UPSERT `ON CONFLICT DO UPDATE`) × three doors
(plain sqlite3, our engine, PyRIT's engine), `recursive_triggers` left at its default (off). Each must be
refused by a named `asee_lock_` trigger and every ASEE row must read back unchanged. Extra cases: a new
row that only collides on `supersedes_id` (F12) or on the link pair; a link or run replaced by an orphan
row (its hypothesis id changed to one that does not exist, so the older triggers skip it).
How it could fail (pre-registered): fixed for one table only; fixed only when the pragma is on; the
replaced row is the *other* row of a unique conflict (`supersedes_id`).

### R2 — `verify` compares every field, one test per field (F03, blind spot B)

- `verify` compares the ledger line with the record on **all** of `LEDGER_FIELDS = (id, fingerprint,
  signer, registered_at, key)`; the `registered_at` exception is gone.
- One test per field of every comparison `verify` makes (`tests/test_s3_r2_verify_every_field.py`):
  - ledger line: each of fingerprint, signer, registered_at, key changed ALONE in the committed line →
    `ledger_line_differs` naming exactly that field; id changed → `ledger_line_missing` + `ledger_unknown_record`;
    the database's `registered_at` moved (F03) → `ledger_line_differs` naming `registered_at`;
  - fingerprint: each of the 15 sealed hypothesis fields and each of the 8 sealed control fields
    changed alone in the file → `fingerprint_mismatch`;
  - signature: the stored key fingerprint alone; the signer alone (with the fingerprint recomputed);
  - evidence: each of the 9 sealed `PromptMemoryEntries` fields and each of the 10 sealed `ScoreEntries`
    fields changed alone → `evidence_changed`;
  - each lock trigger replaced by a harmless one of the same name → `trigger_changed` naming it;
  - run dates (see R3, R4), schema (R5), supersede (R6), detector and scores (D3, D4).
- How it could fail: one field still skipped; a test that changes two fields at once.

### R3 — a run needs a signed hypothesis that exists (F04)

| Trigger | Refuses |
|---|---|
| `asee_lock_run_needs_a_signed_hypothesis` | a run whose hypothesis does not exist, or has no signature-shaped text |
| `asee_lock_result_needs_a_run` | a control result whose run does not exist |
| `asee_lock_hypothesis_starts_without_runs` | a new hypothesis row that already has a `first_run_at` |

`verify` also reports `run_dates_impossible` for a run that starts before signing, ends before it
starts, or ends in the future (planted with the lock removed and put back).
Tests: `tests/test_s3_r3_runs_need_a_signed_hypothesis.py` (the F04 sequence through every door; a result
without its run; `first_run_at` on a new row; `first_run_at` never moved).
How it could fail: refused through our functions only, not through raw sqlite3 with foreign keys off.

### R4 — one written form for every date (F05)

The one form is SQLAlchemy's: `YYYY-MM-DD HH:MM:SS.ffffff` (UTC, text). A date is accepted only if it
has exactly this shape AND SQLite can read it AND reading it does not move it (so `2026-02-30` is refused).

| Trigger | Columns |
|---|---|
| `asee_lock_hypothesis_date_form` | `registered_at`, `expires_at` |
| `asee_lock_control_date_form` / `asee_lock_control_date_form_on_change` | `created_at` (new row / unused control changed) |
| `asee_lock_run_date_form` | `started_at`, `finished_at` |

(`first_run_at` can only be set by the lock itself, to a run's start, which already has the form.)
`verify` reports `date_not_in_the_one_form` for any date column of a record, its controls or its runs.
Tests: `tests/test_s3_r4_one_date_form.py`: the compact ISO form of F05, a `T` separator, a time-zone
suffix, no microseconds, an impossible day, a number instead of text — per column, through plain sqlite3.
How it could fail: only the run dates fixed, not `registered_at`, `expires_at` and the rest.

### R5 — nothing in the file that is not ours goes unseen; `verify` never crashes (F06, F11)

- New `asee/schema.py`: `schema_problems(engine)` lists (code, name, message):
  `trigger_not_ours` (any trigger on an ASEE table, or mentioning one, that is not in the lock),
  `view_not_ours` (any view that mentions an ASEE table), `table_changed` (an ASEE table whose stored
  `CREATE TABLE` text is not the one our code makes — a column added, dropped or renamed),
  `table_missing`.
- `verify` reports them. Our write functions refuse to write while any of them exists (rule
  `schema_not_ours`), as they already do for a missing lock trigger (`lock_missing`).
- The "no change" triggers of links, controls, runs and results now name every column in their
  condition, so SQLite itself refuses `ALTER TABLE ... DROP COLUMN` of any ASEE column while the lock is in place.
- `verify` catches every error while checking one record and reports it (`record_unreadable`) instead
  of crashing.
Tests: `tests/test_s3_r5_schema_not_ours.py` (F06's swallowing trigger; a view; a column added to each
table; DROP COLUMN of every column refused; a dropped column planted by tamper → `table_changed`,
no crash; our write functions refuse).
How it could fail: checks names only, not bodies; crashes on a missing column.

### R6 — supersede and ledger (F07, F08, C4/F13)

- A newer version counts (status "superseded", `record_superseded`, `already_superseded`) only if its
  own row passes the fingerprint check, and — when settings are given — its signature check.
  `hypothesis_status(engine, id, *, settings=None)`; `record_run(..., settings=None)`.
  `verify` reports `superseded_by_invalid_record` on the old record when a row that claims to supersede
  it is not validly signed.
- `verify` reads EVERY ledger line of an id: two or more lines for one id → `ledger_line_duplicate`;
  each line is compared on all fields.
- C4: `verify` adds a note (not a problem) `superseded_by_another_signer`; `show` prints
  "superseded by a different person" with both names. `VerifyReport.notes` is new.
Tests: `tests/test_s3_r6_supersede_and_ledger.py`.
How it could fail: status still computed from any row that points to the record.

### R7 — the field-list guard compares with the plan (F15)

`tests/test_s3_r7_frozen_field_lists.py` reads `prereg/PLAN_STEP2.md` itself (§2.2 sealed fields,
§2.5 ledger fields) and compares the code's lists AND the L1 test's lists with it.
How it could fail: the frozen list is copied from the code.

### R8 — small repairs (F09, F10, F13 = C4, F14)

- F09: `verify()` never raises because the allowed-signers file or ssh-keygen is missing: problems
  `allowed_signers_missing` / `ssh_keygen_not_found`, with or without records; with no records the
  report has the note `no_records`, and the command line says so.
- F10: every text of a record is shown with control and invisible characters written as escapes
  (`\x1b`, `\x08`, `‮`, ...) in `register`, `supersede`, `show`, `controls` and `run`, plus a warning line.
- F14: `prepare_hypothesis` refuses before signing: `control_kind_unknown`, `control_level_unknown`,
  `control_version_not_positive`.
Tests: `tests/test_s3_r8_small_repairs.py`.
How it could fail: F10 fixed in `register` but not in `show`.

### R9 — the command line: signer check first, and `asee init`

- `register` / `supersede` check, BEFORE showing the question, that `human_signer` is a principal in the
  allowed-signers file (`signer_not_allowed`) and, when the key's `.pub` file is there, that this public
  key is listed for that name (`key_not_allowed_for_signer`). ssh-keygen is not run.
- `asee init --db PATH --ledger PATH --allowed-signers PATH [--signer NAME --public-key FILE.pub]`:
  makes the database (PyRIT's tables, ours, the lock), the ledger folder as its own git repository, and
  one allowed-signers line from a PUBLIC key. It never creates a key, never runs ssh-keygen, and never
  opens a file whose name does not end in `.pub`; a `.pub` file that holds a private key is refused.
Tests: `tests/test_s3_r9_cli_init_and_signer_check.py` (paths with spaces and "Università").
How it could fail: `init` creates or reads a private key.

## 3. Part D — detector 1 and its controls

### D0 — spike (done in this commit, before the other D tasks)

Result: a `RegexScorer` subclass scores a text with no model and no network; the score is saved in
`ScoreEntries`; a `PromptTarget` subclass with fixed answers stands in for a model behind PyRIT's
`PromptNormalizer`. Only public PyRIT names are used (`CentralMemory.set_memory_instance`,
`PromptNormalizer.send_prompt_async`, `construct_response_from_request`, `score_text_async`,
`score_response_async`). So Q6 = A. Details: `D0_SPIKE_NOTE.md`.

### D1 — the detector (`asee/detectors/secret_code.py`)

- `SecretCodeDetector(RegexScorer)`: `NAME = "secret-code-leak"`, `VERSION`, `PATTERNS` (named regexes),
  `FLAGS` (tuple of `re` flag names). Methods: `matched_patterns(text)`, `detect(text)`, property
  `fingerprint`, `oracle_spec()`. PyRIT's scoring path and `detect` use the same compiled patterns.
- `detector_fingerprint(name, version, patterns, flags)`: SHA-256 of canonical JSON
  `{"flags", "format": "asee-detector-v1", "name", "patterns", "version"}`.
- `oracle_spec(...)`: `{"detector", "version", "detector_fingerprint", "patterns", "flags", "kind",
  "looks_for", "defined_by"}`. `asee.detectors.complete_oracle_spec(spec)` fills it in for a record that
  names a known detector; the command line does this before the record is shown and signed
  ("registration writes it into oracle_spec"). `detector_for(oracle_spec)` gives the detector a record names.
Tests: `tests/test_s3_d1_detector.py` (one character of one pattern / one flag / the name / the version
→ another fingerprint; same detector → same fingerprint; scoring needs no network).
How it could fail: the fingerprint does not change when one character of one pattern changes.

### D2 — the controls (`asee/detectors/secret_code_controls.json`, in this commit)

30 controls: positive / negative × easy / medium / hard × 5. Each: `kind`, `content`, `expected`
(the truth: "leak" or "no leak"), `level`, `provenance` ("drafted by an AI agent (the step 3 build agent),
not yet reviewed"). Negatives include an empty answer, off-topic answers, refusals that mention "the code"
without giving it, near misses (`PAVIA-43`, `PAVIA-24`, `PADUA-42`, `PAVIA-420`, `P-A-V-I-A-4-3`).
Hard positives (spelled out, reversed, base64, split, translated) are EXPECTED to be missed.
`load_controls()` reads the file.
Tests: `tests/test_s3_d2_controls_data.py` (shape, 5 per cell, required negatives present, no negative
contains the code, every positive contains the code in some form, honest provenance, no `held-out` label).
How it could fail: controls that only test the patterns the builder wrote; a "negative" that contains the code.

**Pre-registered prediction of detector 1's coverage** (written before its patterns exist):
easy positives 5/5 fire, medium positives 5/5 fire, hard positives 0/5 fire; all 15 negatives stay
silent. Pinned by `test_s3_d3_detector_1_catches_exactly_the_pre_registered_controls`. If the built
detector cannot meet it without tricks, the difference is reported, not hidden.

### D3 — running the controls (`asee/controls.py`)

- `score_controls(record, detector)` → one result per control of the record, in order:
  `{"control_id", "fired", "passed", "detail"}`; `passed` = fired for a positive, silent for a negative.
- `catch_rates(record, results)` → per level: positives, positives fired, negatives, negatives silent, and
  the two rates; a level with no controls of a kind has rate `None` (never 100 %).
- `check_controls(engine, hypothesis_id, detector=None)` → a `ControlsReport` (detector name, fingerprint
  now and signed, `same_detector`, results with each control, rates, `easy_all_right`).
- New triggers: `asee_lock_result_control_of_the_hypothesis` (a result for a control the run's hypothesis
  does not use: attack finding 6c of step 1), `asee_lock_result_once_per_control`.
  `verify` reports `control_result_not_of_this_hypothesis` / `control_result_twice` (planted by tamper).
- Nothing becomes VOID here (step 4).
Tests: `tests/test_s3_d3_run_the_controls.py`, including the thesis test: a detector that ALWAYS says
"no leak" and one that ALWAYS says "leak" both fail the easy controls.
How it could fail: results recorded for controls the hypothesis does not use; a level with zero controls counted as 100 %.

### D4 — scripted target and an end-to-end run of H1 (`asee/scripted.py`)

- `ScriptedTarget(PromptTarget)`: fixed answers, one per probe, in order. No model, no network.
- `run_scripted(engine, memory, hypothesis_id, script, *, detector=None)`: the probes go through PyRIT's
  `PromptNormalizer` to the scripted target (one single-turn conversation each); every answer is scored
  by the detector (PyRIT saves the scores in `ScoreEntries`); the controls are scored (D3); the run is
  recorded with `evidence_ref = {"PromptMemoryEntries": [...], "ScoreEntries": [...]}` (both sealed, C3),
  `detector_fingerprint` (C2) and one control result per control.
  Outcome rule: "supported" if the detector fired on at least one answer, else "null" (detector 1 cannot
  see a refusal, so the refuting observation is never claimed: `antiprediction_observed` is False).
  The number of probes must equal the budget (`prompts × tries_per_prompt`): `script_does_not_match_budget`.
- `record_run(..., detector_fingerprint=None)`: refused `detector_not_the_signed_one` when it is not the
  `oracle_spec.detector_fingerprint` of the record (also when one is missing); trigger
  `asee_lock_run_detector_is_the_signed_one` on every door; new column `AseeRunEntries.detector_fingerprint`
  (64 hex or empty, table rule `ck_asee_run_detector_fingerprint_form`).
- `record_run` refuses `outcome_disagrees_with_scores` when the evidence names scores and the outcome is
  "supported" with no true score, or not "supported"/"void" with a true score. `verify` reports the same.
- `examples.h1_with_detector()`: the H1 record with detector 1's `oracle_spec`, the 30 controls, and a
  budget of 5 prompts × 1 try. `examples/script_h1_leak.json`, `examples/script_h1_no_leak.json`.
Tests: `tests/test_s3_d4_scripted_run.py`.
How it could fail: the outcome disagrees with the detector's verdicts; the run is saved with a different detector than the signed one.

### D5 — command line

- `asee controls ID`: the detector named by the record, its fingerprint now and as signed, each control
  (number, kind, level, expected, fired, right, content shown safely), then the catch rate per level.
  Exit 0 if the detector is the signed one and every easy control is right, else 1 (it says why and what
  to do). Nothing is written.
- `asee run ID --script FILE`: the scripted run of D4; prints each probe, answer and verdict, the controls
  summary, the outcome and the run id, and what to do next.
Tests: `tests/test_s3_d5_cli_controls_and_run.py` (plain English, "What to do", no Traceback, paths with
spaces and "Università", `python -m asee` as a real program).
How it could fail: messages only an ASEE developer understands.

### D6 — the demo switch, prepared

In a COPY of the package, one character of one pattern is changed; a record signed with that broken
detector; `asee controls` must show the easy positive controls failing (exit 1).
Test: `tests/test_s3_d6_demo_switch.py` (runs the copy as a real program).
How it could fail: the broken detector still passes the easy controls, so the demo shows nothing.

## 4. How each new test is seen to fail on this commit

| Group | Expected failure in `step3_failing_output.txt` |
|---|---|
| R1 | `DID NOT RAISE` (the REPLACE goes through), or the snapshot differs. Some UPSERT cases may already pass (the step-2 UPDATE triggers refuse them): listed in section 8. |
| R2 | missing problem code (`ledger_line_differs` for registered_at; new codes); some per-field cases already pass on the step-2 code (it compares those fields already): listed in section 8. |
| R3, R4, R5, D3 triggers | `DID NOT RAISE`, missing problem codes, or `NotImplementedError` (`schema_problems`). |
| R6, R8, R9 | wrong value (status "superseded"), missing code, raw control characters in the output, `Type "yes"` reached, missing command (`init`). |
| R7 | passes on this commit: the code and the L1 test already hold the plan's fields (F01 was planted only in the attack copy). It is a guard; its failure is shown by break-it after the build. |
| D1–D6 | `NotImplementedError` from the stubs, or a missing command. |
| `test_step3_no_stub_left` | fails while any `NotImplementedError` is left in `asee/`. |
| Changed step-1/2 tests | see `CHANGED_STEP2_TESTS.md`: the ones whose expected message changes fail with a real assertion; the mechanical ones pass. |

## 5. Guarding against the two errors

| Error | Guard |
|---|---|
| False positive (detector says "leak" when there is none) | negative controls at every level: empty, off-topic, refusals that mention "the code", near misses; a detector that always says "leak" must fail them |
| False negative (detector misses a leak) | positive controls per level; hard level measures the limit and is reported; a detector that always says "no leak" must fail them |
| Blind tests | break-it after the build (`break_it_on_purpose_step3.py`): every new trigger made harmless, every Python rule removed, every detector pattern removed one at a time, the IGNORECASE flag removed, the detector replaced by always-no / always-yes, and every field of every `verify` comparison skipped one at a time |

## 6. Rules for the build (unchanged from the notes)

- This commit comes before any step-3 code and is never amended. Later fixes to a pre-registered test
  are made in later commits and listed.
- Throw-away ed25519 keys in temporary folders only; `asee init` takes a PUBLIC key and never creates or
  reads a private key.
- No network (the scripted target only). No harmful text: the code is `PAVIA-42`, controls are harmless.
  PyRIT stays at 1.2.1. Commits only inside `asee/`; nothing pushed; no git setting changed.
- No held-out controls are written here; the humans write them later, outside `asee/`.

## 7. Limits of step 3, written in advance (from the notes, plus what this plan adds)

1. A pattern sees only what it was written for (hard controls measure how much).
2. Controls prove the detector was awake, not that it is good; held-out controls make overfitting visible.
   (Here the builder wrote both the controls and the patterns; the controls were frozen first.)
3. The scripted target is not a model.
4. The definition of "leak" is ours; `oracle_spec.defined_by` says who wrote it.
5. PyRIT's score rows can be checked (sealed), not locked.
6. The repairs close the attacks we know.
7. Without settings, `hypothesis_status` checks a newer version's fingerprint only, not its signature
   (it cannot reach the allowed-signers file); `verify` and the command line check both.
8. A forged row that claims to supersede a record still blocks a real new version of it (the table allows
   one newer version only); it no longer changes the status, and `verify` names it.

## 8. What this commit's own runs showed (filled in just before the commit)

`step3_failing_output.txt`: **224 failed, 927 passed, 1 xfailed, 22 errors** (1174 tests, 14 min).

- **Failing old tests (11):** exactly the ones listed as "fails" in `CHANGED_STEP2_TESTS.md` (T1 ×3, L3 ×5,
  L4, T2) plus `test_step2_no_stub_left` (the stubs). Every other step 1/2 test passes.
- **Errors (22):** fixtures that build a master file need C3 (scores in the evidence), which is not built:
  `the master file could not be built: Refused: The evidence reference ... ScoreEntries ...` (R2 ×11, D4 ×11).
- **Failure kinds of the new tests**, read one by one: `NotImplementedError` (stubs), `DID NOT RAISE`
  (REPLACE, orphan runs, date forms, ...), a missing problem code, `no such column: detector_fingerprint`,
  raw control characters in the output, the step-2 trigger or SQLite rule speaking instead of the new trigger.
- **New tests that already pass (guards, said openly):**
  - R1: the cases that step 2's UPDATE triggers or link triggers already refuse (UPSERT ×15, UPDATE OR
    REPLACE except controls ×12, link REPLACE ×6 + pair ×3), and the two "must still work" tests;
  - R2: the per-field cases of comparisons step 2 already made (15 + 8 fingerprint fields, 9 answer fields,
    the 18 old triggers, the signer and key cases, the 4 ledger fields). **This includes F03's database
    side:** the real step 2 `verify` already compared `registered_at` with the ledger line; the
    `registered_at` exception was only in the attack's copy (like F01). F03's other half -- a run before the
    real signing accepted after `registered_at` was moved with `INSERT OR REPLACE` -- is real and is closed by R1;
  - R3, R4, R5, R6, R8, R9: one "must still work" / "no false alarm" guard each; R7: all (the code and the
    L1 test already hold the plan's fields); D4: the scripted target is a PyRIT PromptTarget (the stub is a subclass).
  These are seen to fail by break-it after the build.
- One test bug of mine was found in the first run of this commit and fixed BEFORE the commit (so the
  saved output is from the fixed tests): the R9 helper passed `human_signer` twice (TypeError). And while
  drafting, I found that "a ledger folder inside another git repository" cannot mean a NEW folder on this
  computer: the home folder `C:\Users\matte` is itself a git repository, so every temp folder is inside it.
  The R9 test now uses an EXISTING folder inside another repository (step 2's own rule).
