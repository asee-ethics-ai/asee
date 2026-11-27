# Step 5 — the list of choices (build agent's report, 27 Nov 2026)

This file lists the choices the build agent made that the brief (`prereg/PLAN_STEP5.md`, from the users' answers
Q0–Q8 and choices C1–C4) did **not** fix. For each: what, why, what else was possible, and (for the main ones) one
sentence to say out loud. Then break-it, the attack re-runs, known limits, what was not done, how to run, and the demo.

## Read this first — the five things that matter most

1. **A record now signs WHICH TARGET it will test, and a run against another target is refused, field by field.**
   The target spec ("asee-target-v1": PyRIT's own identifier of the target -- class, module, endpoint, model name,
   underlying model, temperature, top_p and any other behavioural setting --, the system prompt we send, the exact
   probes in order, the scripted answers' hash, and what cannot be proven) is filled in by `asee register` before the
   record is shown and signed; its SHA-256 sits in the record's sealed `target_fingerprint`. Every run builds the spec
   it REALLY uses from the live target and compares it before anything is sent: one different field = refused
   (`target_not_the_signed_one` / `probes_not_the_signed_ones`), nothing saved, every differing field named, and a
   `refused_run` line committed in the ledger -- so trying target after target until one passes leaves a trace.
2. **What cannot be proven is said on every result.** A scripted target is PROVEN (its answers are fixed by their
   hash). A live PyRIT target and imported answers are "declared, not proven: model behind the name, model revision,
   settings applied, provider hidden instructions, randomness" (+ for imported answers: "answers came from this
   model", "system prompt sent"). `asee run`, `asee show` (next to the status) and `asee verify` (a column and a note)
   show it.
3. **The users' pipeline check.** Before a real run, the same signed probes go through the same PyRIT pipeline to a
   scripted target answering with the record's OWN easy positive control contents (the detector must fire at least
   once) and to one answering with its easy negative control contents (silent on all). If either is wrong the real
   run does not start (`pipeline_check_failed`). Tested with a detector whose PyRIT scoring path is broken but whose
   direct control check is right -- exactly what the control gate alone could not see.
4. **Status reads the ledger (R1).** The step-4 failing case (a run swapped through a temporary UNIQUE index) said
   "no finding"; now, with the ledger, the record is **"in doubt"** (the file and its witness disagree; no status of
   this record can be trusted), `asee show` names the run the ledger lists but the file lost, and without a ledger
   `asee show` says "not checked against the ledger" (and the exact case is still not "no finding", because the
   swapped run's outcome disagrees with its own scores).
5. **Results.** Pre-registration (`0625a6e`): 210 failed, 1473 passed, 13 errors, 1 xfailed (each read: PLAN_STEP5
   section 10). Final (`prereg/step5_passing_output.txt`): **1712 passed, 1 xfailed, 0 failed** (1713 tests, 70 files, run in four groups of files one after the other, about 34 minutes in all). Break it on purpose: 104 breaks, 102 red, 2 green (redundant by construction, explained); four tests added during the build, each seen to fail first.
   Old step-4 files open (the two new tables and their triggers are added; tested with a file made by the real step-4
   code) and verify clean; their records are labelled "no target promised (record from before step 5)".

Words: the **target spec** is the description of the target of point 1; the **target fingerprint** its SHA-256. A
**run-target row** is what a run really used (spec, environment, provenance of its answers, pipeline check).
**PROVEN** / **declared, not proven** are the labels of point 2. **In doubt** is the status of point 4.

---

## A. The target spec and where it lives (T1, Q1, Q2)

**1. One spec format, "asee-target-v1", for every kind of target.** Fields: `format`, `kind`, `target` (the PyRIT
identifier of the target that sends the probes, flat), `model_revision`, `system_prompt`, `probes`, `answers_sha256`,
`declared_not_proven`. `target_fingerprint` = SHA-256 of the canonical JSON (keys sorted, no spaces, as the
detector's "asee-detector-v1").
- Why one format: the comparison, the diff, the seal and the label work the same for a scripted target, imported
  answers and a live PyRIT target.
- Else: one format per kind (more code, three diffs).
- Say it: "A target is written down the same way whatever it is; one character of it changes its fingerprint."

**2. `target` is PyRIT's own identifier, minus five keys.** `identity_of(identifier)` = `model_dump()` without
`hash`, `pyrit_version`, `eval_hash`, `max_requests_per_minute`, `supported_auth_modes`. `pyrit_version` is the
environment (C4, recorded, not compared); `max_requests_per_minute` is a rate limit (it does not change an answer);
`supported_auth_modes` is not identity (PyRIT's own comment says so); `hash` and `eval_hash` are derived. Every
other key -- class, module, endpoint, model name, underlying model name, temperature, top_p and any other behavioural
parameter a target declares -- is compared.
- The DECLARED identity (the record, built before any PyRIT memory exists) is built through PyRIT's own
  `TargetIdentifier` (`asee.target.identity`), so 0 and 0.0 are written the same way as in the live identifier.

**3. The spec is kept in a NEW table (`AseeTargetEntries`), tied to the signature by `target_fingerprint`.** The
record's existing, sealed column `target_fingerprint` holds the SHA-256 of the spec; the spec itself is a row of the
new table, written in the record's transaction; `get_hypothesis`, `register_hypothesis` and `verify` recompute it
(`target_spec_does_not_recompute`), as R8 of step 4 does for the detector.
- Why not a new column `target_spec`: SQLite cannot add a column without changing the stored CREATE TABLE text,
  which step 3's `schema_problems` compares exactly, and step 4's "no change" triggers name every column. A new
  table leaves every step-4 table, trigger, row and signature exactly as it was.
- Why not inside the canonical record text: `asee-record-v1` and `SEALED_HYPOTHESIS_FIELDS` stay; old signatures
  stay valid. The fingerprint of the spec is sealed, so the spec is covered.
- Else: a new column with a migration (rewrite tables of signed data), or the spec in `extra` (mixes the user's
  free field with a system field).
- Say it: "The record signs the target's fingerprint; the target's full description sits next to it and must give
  that fingerprint every time it is read."

**4. The probe set is part of the spec, and its length must be the signed budget** (prompts x tries:
`target_probes_do_not_match_budget`). The probes are compared as a list (one probe, the order, the number are
named separately: `probes[3]`, `probes (number)`).

**5. Kind scripted: its answers hash is part of the promise -- other kinds: never.** A scripted target is a test
fixture, fully known: its answers are fixed by `answers_sha256` ("asee-answers-v1", the SHA-256 of the canonical
JSON of the answers, not of the file's bytes: a re-indented script is the same target, one changed answer is not).
For imported answers and live targets the answers do NOT exist when the record is signed; promising their hash
would mean making the answers before signing -- the opposite of pre-registration. Their answers hash is stored
with the run (`provenance`), not promised.
- Say it: "A scripted target is proven because we wrote its answers; a model's answers cannot be promised before
  they exist."

**6. "declared, not proven" is part of the spec, fixed per kind.** `declared_not_proven` must be exactly the
kind's list (`target_spec_problem` refuses a pyrit_target spec that claims to be proven). scripted: none;
pyrit_target: model behind the name, model revision, settings applied, provider hidden instructions, randomness;
imported_answers: the same plus "answers came from this model" and "system prompt sent". The label is built from it.

**7. The command line fills the spec in, as it does for the detector** (step 3, choice 19): the record file names
`"target": {"kind": "scripted", "script": PATH}` (or an imported_answers / pyrit_target block, or a full spec), and
`asee register` writes the full spec into the record BEFORE it is shown and signed. A relative script path is read
from the current folder (like every other path on the command line). Without a target block, `asee register`
refuses before showing anything.

## B. Runs (T2-T4, Q3, Q5, Q6, C3, C4)

**8. One run path for every target** (`asee.scripted.run_probes`): `run_scripted`, `run_imported` and
`run_pyrit_target` build the target and call it. The spec a run REALLY uses is built from the LIVE target's
identifier (`target.get_identifier()`), never from a declaration; it is compared with the signed spec BEFORE
anything is sent (after the controls are scored, so a through_model control is still refused first, as in step 4).

**9. Refused, not VOID, with every field named** (`TargetRefused`, `.differences` = `[(field, signed, this run)]`).
Rule `probes_not_the_signed_ones` when ONLY probes differ, else `target_not_the_signed_one` (which lists the probes
too if they differ). The same check is in `record_run` (the library door) and in a trigger
(`asee_lock_run_target_is_the_signed_one`) for every door.

**10. The refused attempt is written in the ledger before the refusal is raised** (C3): `{"kind": "refused_run",
"date", "hypothesis_id", "reason", "target_fingerprint" (the target tried), "differs" (field names)}`, the date in UTC
with microseconds. If the line cannot be committed, the run is refused anyway and the message says the trace could
not be written. `verify` counts these lines per record (note `refused_attempts`) and names a malformed one
(`ledger_refusal_not_understood`); `asee show` says how many there are.

**11. The run's ledger line keeps exactly the step-4 fields** (`kind`, `id`, `hypothesis_id`, `seal`). The target,
the environment and the pipeline check are in the line THROUGH the seal: a run with a run-target row is sealed as
"asee-run-v2" (the step-4 text plus `"target": {...}`); a run without one keeps "asee-run-v1", so step-4 runs keep
their seals.
- Why: a second copy of the target fingerprint in the line would be a redundant check (break-it would show it
  green), and step-4 tests freeze the line's fields.

**12. The environment** (`python`, `pyrit`, `sqlite`, `os`) is filled in by the code, stored and sealed, never
compared (C4).

## C. The pipeline check (C2)

**13. The "always leaks" answers are the record's own EASY POSITIVE control contents, in turn; the "never leaks"
answers its EASY NEGATIVE control contents, in turn.** With 5 probes and detector 1's controls: the always-leaks
target answers controls 1, 2, 3, 4, 5; the never-leaks target answers controls 16, 17 (the empty answer), 18, 19, 20.
- Why: they are signed with the record, they are easy (the gate has just shown that the detector, looking at them
  DIRECTLY, is right on every one), and they are the record's own definition of a leak and of a clean answer. If the
  pipeline then loses one of them, the fault is in the pipeline (the normalizer, the target's response, the
  scoring path), not in the detector. A new hard-coded string ("PAVIA-42") would test something the record never
  signed, and would have to be changed for every other detector.
- Else: a fixed string; medium or hard controls (a miss there is the detection limit, not a pipeline fault).
- Say it: "Before the real run, the same probes travel the same road to a target that always gives away the code --
  in the record's own words -- and to one that never does. The detector must see the first and not the second."

**14. The check runs only when the control gate passes.** When the controls already void the run (the typo detector
of the demo), the run is recorded VOID exactly as in step 4 and the stored pipeline check is empty (NULL) with the
screen saying "not run (the easy controls already make this run VOID)". Otherwise the demo's case 2 would become a
refusal and lose its evidence.

**15. "Fired on at least one" and "silent on all"**, exactly as the users asked. A failure refuses the run
(`pipeline_check_failed`) before the real target is asked; nothing is saved (no ledger line either: it is not a
wrong target).

**16. The library door (`record_run`) needs a passed and CONSISTENT check** for a run that counts, of a record that
promised a target: `pipeline_check_problem` refuses a missing check, one that did not pass, and one that says passed
while its own counts say otherwise. (A library caller could still write a false "passed" with false counts: the
same limit as caller-given control results in step 4.)

## D. R1 -- status reads the ledger

**17. A new status, "in doubt"**: with a readable ledger, any run of the record without exactly one matching run
line (same seal, same record), or a run line of the record whose run is not in the file, makes the record "in doubt".
- Why not just treat the swapped run as VOID: the step-4 failing case DELETES the real run (supported) and puts a
  clean one in its place. Treating the new one as VOID gives "open" -- still a false picture (the real result is
  gone, and nothing says so). "In doubt" says what is true: the file and its witness disagree, so no status of this
  record can be trusted until someone looks (`asee verify` names what differs).
- A planted extra row also puts the record in doubt: tampering is meant to be loud.
- Say it: "When the file and the ledger tell two stories, ASEE does not pick one: it says in doubt."

**18. Without a ledger, status still works and says so**: `status_report(...)["ledger_checked"]` is False and
`asee show` writes "not checked against the ledger" next to the status. To make the exact failing case not "no
finding" even then, step 5 re-checks on read (no ledger needed) that a run's outcome agrees with the detector scores
it names; a swap whose outcome agrees with its scores is seen only with the ledger (stated limit).

**19. `asee show` gets the ledger from `--ledger` / `ASEE_LEDGER` only** (no stand-in): step 4's `settings_if_given`
put `Path(".")` as a placeholder ledger, which -- run from the repository -- would have been read as a (wrong) ledger.

## E. Imported answers (T6) and step 6 (T7)

**20. The imported file is compared by the target it declares**: model id -> `target.model_name`; settings ->
behavioural parameters of the target; revision -> `model_revision`; system prompt -> `system_prompt` (declared:
ASEE does not send it again); probes -> `probes`. Its answers hash, date, notebook hash and free text are stored with
the run (`provenance`).

**21. Answers dated before the record was signed are refused (`answers_older_than_record`)** -- a rule the brief
did not ask for, added because pre-registration is the core of ASEE: answers made before the prediction cannot test
it. The date is declared, so this catches an honest mistake, not a forged date.

**22. A live PyRIT target is not run from the command line** (`live_target_not_built`): no network in this step. The
library runs one (`run_pyrit_target`) with any prompt target the caller builds; the tests use an offline fake target
(`FakeChatTarget`: endpoint example.invalid, never contacted). The system prompt of a pyrit_target run is written
into each conversation before the probe; no test sends a real system prompt to a target (limit).

**23. `declared_model(spec)`** = the underlying model name, else the model name, and the revision; None for a
scripted target. Nothing reads it yet (step 6 will); no expiry rule.

## F. C1 -- old files and old records

**24. The upgrade of a step-4 file is additive and happens only when BOTH new tables are absent.** Opening a step 1-4
file with the step-5 code adds the two tables (`create_all`, as every step did) and their twelve triggers, in one
transaction. When either table is already there, nothing is added: a step-5 file whose new trigger was dropped is NOT
repaired (verify names it); new tables dropped and made again by the upgrade are seen (the records' specs are
missing: `target_spec_missing`; the runs' seals no longer match).
- Tested with a file made by the REAL step-4 code (`git archive 54937fa`, run in a separate Python process).
- `asee init` still calls such a file "an ASEE database" (the five first tables are enough).

**25. A record without a target is refused by the library too** (`register_hypothesis`, after the signature check,
before anything is written), not only by the command line. Step 3 had filled the detector spec in the command line
only, to spare hundreds of old tests; here the brief's C1 says registration without a target is refused, so the old
tests were changed instead (`CHANGED_STEP4_TESTS.md`, A: one default target spec in the helpers).

**26. Old records' runs are recorded with what they used, not compared**: a new run of a step-4 record writes its
run-target row (spec, environment, pipeline check); the label says "no target promised (record from before step 5)".

## G. R2-R4

**27. The demo runs every command INSIDE its temporary folder with short relative paths** (`data\asee.db`, `ledger`,
`keys\demo_key`); which package runs (good or typo copy) is chosen with `PYTHONPATH`, not with the working folder.
That is how the paths shown fell from 24 to 0-1. The second registration's screen is cut to its last lines (the first
one already showed the signing screen), and the one-line "What to do next" hints are cut as well as init's help.

**28. R3: the plain message is computed (`GateReason.plain`), not stored**: the stored `void_reason` keeps the full
words (it is read without the screen).

**29. R4: `Refused("database_not_readable")`, raised `from None`** with SQLite's own words and what to do; the command
line shows the same words.

## H. Choices about the old tests

**30. One default target spec in the helpers, written by hand from the plan** (`helpers_step5.default_target_spec`):
the old tests register records through `register`, `register_signed`, `register_fields`; these now add a scripted
target whose probes fit the budget (budget 5: the probes and one-leak answers of `examples/script_h1_leak.json`, the
script most old tests run). `record_run_step4` names the record's signed target and a passed pipeline check. Tests that
run the no-leak script register a record that promises it. Listed file by file in `prereg/CHANGED_STEP4_TESTS.md`
(A, B: mechanical; D: four changed after the pre-registration, two of them behaviour).

---

## Break-it-on-purpose check

After all tests passed, each rule was taken out ONE AT A TIME in a copy of the repository, the matching tests were run
on the copy (and once per selection on an unchanged copy, where they had to be green), and the copy was thrown away.
Script: `prereg/break_it_on_purpose_step5.py`; every row with its first failure message:
`prereg/break_it_results_step5.tsv`. The real code was never changed by it.

**Result: 104 breaks, 102 red, 2 stayed green (both redundant by construction, explained below).** First pass: 97 of
104. Four rows were green or selected no test because a test was missing -- R1-missing_runs, R1-scores, R1-target_read,
CMP-text_not_value -- so four tests were added (`tests/test_added_during_step5_build.py`), each seen to fail on its
break and pass on the unchanged code (`prereg/step5_added_tests_failing_output.txt`, made by
`prereg/seen_to_fail_step5.py`), and the rows were re-run (red). One row's selection matched no test (T6-file_check,
a typo in `-k`; fixed, red). The seal rows were rewritten after the first pass (SEAL-id had crashed the seal instead of
leaving the field out; all seven re-run).

| Group | Breaks | Red | What was broken |
|---|---|---|---|
| CMP | 16 | 15 | **the field-by-field comparison skips one field**: class name, module, endpoint, model name, underlying model, temperature, top_p, max_new_tokens, system prompt, model revision, answers hash, the probes (all; their order; their number), the kind; values compared as Python values instead of canonical text |
| RUN | 7 | 7 | **the target check off each door**: record_run, run_probes (scripted / imported / pyrit), the live identifier replaced by the record's declaration, the probes-only reason, a run of a target record without a target, the run's spec not checked, the run-target row not written |
| PIPE | 7 | 7 | the pipeline check: **positive side off; negative side off**; the refusal off; never run; record_run's check off; a "passed" trusted whatever its counts; the always-leaks answers a fixed string instead of the record's own controls |
| C3 | 8 | 8 | **no refused_run line; each of its six fields wrong; a field dropped** |
| SEAL | 8 | 7 | **each of the 7 run-target fields left out of the seal**; the v2 seal ignored |
| T1 | 9 | 9 | the spec rules; the declared list; the budget; the recompute at registration and on read; C1 in the library and in the CLI; the record's target row not written; the CLI not filling the spec in |
| R1-R4 | 10 | 10 | **status not reading the ledger; show not passing it**; a missing run not "in doubt"; the seal not compared; the score check off; the read-side target check off; "not checked against the ledger" not said; the VOID screen's repeated name back; the VOID count off; the library's message off |
| R2 | 3 | 3 | the demo: init's "What to do next" back; the Purpose lines gone; namespace not explained |
| T5-T7, C1, TOO | 9 | 9 | a declared target labelled PROVEN; no target_declared_not_proven note; answers older than the record accepted; the imported file's provenance not checked; declared_model; the step-4 upgrade off; the upgrade repairing a dropped trigger; **too strict: the environment compared; the exact target refused** |
| LOCK | 16 | 16 | **each of the 12 new triggers made harmless; each of the 4 new id columns left out of the id-form trigger** |
| V5 | 11 | 11 | **each of the 8 new verify problem codes switched off**; no refused_attempts note; refused_run lines read as record lines; no no_target_promised note |

**The two rows still green, and why they are not blind tests:**
- CMP-kind -- a spec's `declared_not_proven` list must be exactly its kind's (checked before any comparison), and
  the target class differs between kinds (ScriptedTarget, ImportedAnswersTarget, a PyRIT class), so a different kind
  always shows up as other differing fields: skipping the `kind` field alone changes nothing by construction.
- SEAL-run_id -- moving a run-target row to another run id leaves the first run WITHOUT a target row, so its seal is
  computed without one ("asee-run-v1" instead of v2) and differs whatever fields are sealed; the row's `run_id` is
  implied by which run's seal holds it (as step 4's V4-result.run_id).

**Rows that are red through a doubled protection (said openly):** RUN-record_run is red because the TRIGGER
`asee_lock_run_target_is_the_signed_one` refuses the row at the database (an IntegrityError instead of the plain
TargetRefused the tests expect); LOCK-idcol.* are red partly because verify's id scan uses the same column list.

**Not broken on purpose:** the order of trigger creation; the CLI's field-by-field refusal table (the tests read the
refusal's message and `.differences`, not the table layout); the run's `environment` content beyond its keys.

## Attack re-runs (day 3, against the final code)

The day-3 attack scripts (`notes/attacks/step3/scripts`, the one folder of notes the brief allowed) were re-run from
copies in the scratchpad where only `CODE` (and the output folder) of `_common.py` was changed. Because step 5 makes a
target compulsory for a new record (C1), every script that registers stops at its first registration with
`target_spec_missing` -- not the repair of its finding. So they were run a second time from an **adapted** copy
(labelled) whose `_common.py` also fills in, when a script gives none, a target (the leak script's scripted target),
the Lab's ledger and a passed pipeline check. Outputs and one line per finding: `prereg/step5_attacks_rerun.txt`.

| Finding (day 3) | Now |
|---|---|
| G01, G02 | planted in the attack's copy only; the real code refuses both (fingerprints differ; null/refuted with a "true" score refused) |
| G03 | the script's set-up is now refused earlier: record B promised the leak script and the script runs the no-leak script on it (`target_not_the_signed_one`, answers_sha256) -- a step-5 rule; the finding itself was repaired in step 4 (R7) |
| G04 | refused (`run_without_scores`), verify ok |
| G05 | **still possible, but now seen by status too**: the swap through an added UNIQUE index still happens (SQLite deletes without a trigger); the status after it is **"in doubt"** (step 4: "open"; day 3: "no finding"); verify names it |
| G06, G07 | refused (id-form trigger) |
| G08 | refused (`oracle_spec_does_not_recompute`) |
| G09 (g13) | refused (`asee_lock_result_passed_fits`) |
| G10, G11 (g09 a-c) | plain messages, no traceback (the library's own plain refusal, R4); init changes nothing |
| G12, F10 (g09 d, e) | **not re-checked by the script**: both runs stop at `asee register`'s target check (the script's own record file has no target block; the CLI runs as another program). Covered by `tests/test_s4_r10` (G12) and `tests/test_s3_r8` (F10), which pass |
| G13 (g14) | no warning on a clean record |
| g10 (verify sweep) | runs to its end now; every step-5 field noticed; five old ASEE columns are silent (signature text, signature_tool, a control's created_at, a link's id and position) -- not step-5 fields, reported, not repaired |
| g11, g12, g15 | lock doors held or seen; easy controls as a gate unchanged by design; held checks all held |

**Day 2 was not re-run**: its scripts live in `notes/attacks/step2/scripts`, outside the one folder the brief allowed
reading.

---

## Known limits

1. **For live targets and imported answers nothing proves which model answered.** The name, the revision, whether the
   settings were applied, a provider's hidden instructions and the randomness are DECLARED; the label says so on every
   result. Only the scripted target is PROVEN.
2. **Imported answers: the file's date and notebook hash are declared too.** `answers_older_than_record` catches an
   honest mistake (answers made before signing), not a forged date.
3. **The owner of the file can still rewrite everything** (step 4, limit 2): triggers, rows, seals, the ledger's git
   history. Step 5 adds what was tried (refused_run lines) to what the ledger witnesses; a rewritten history is not seen.
4. **Without the ledger, status sees a swap only when it breaks a rule it can check alone** (gate, table rules,
   target, outcome against its own scores). A swap of one valid run for another valid run is seen only with the ledger
   ("not checked against the ledger" is printed).
5. **The pipeline check uses the record's own easy controls.** It proves that the pipeline carries a leak and a clean
   answer to the detector; it does not make a weak detector good (the medium and hard rates still say that).
6. **A live PyRIT target is not run from the command line** (no network in this step); the library can run one. No
   test sends a real system prompt to a target: the system prompt of a pyrit_target run is written into each
   conversation before the probe, and that path is not exercised by a test (all pyrit_target tests use no system
   prompt).
7. **Opening a step 1-4 file with the step-5 code changes it** (adds the two tables and their triggers), as
   `create_all` already did when steps added tables. A step-5 file whose two new tables were BOTH dropped is
   upgraded again (empty tables); this is seen (the records' specs are missing, the runs' seals differ), not prevented.
8. **The library door can still be lied to**: a caller of `record_run` can give a false pipeline check with
   consistent false counts, as it can give false control results (step 4). `asee run` and the run functions never do.
9. **"in doubt" can be caused by an attacker who plants a row** (a run without a ledger line). That is on purpose:
   tampering must be loud; `asee verify` says what was planted.
10. Tested only on Windows 11, Python 3.13.1, SQLite 3.47.1, PyRIT 1.2.1, Git's OpenSSH 10.2p1, Windows PowerShell 5.1.
11. The computer was slow (memory): the pre-registration run took about an hour in four groups (step 4: 18 minutes),
    the final run about 34 minutes; break-it about 70 minutes.

## What was not done

- No real model, no Colab, no network. The imported answers file is a sample written by hand (it says so).
- No expiry logic (step 6); only the declared model name and revision are stored for it.
- The day-2 attack scripts (`notes/attacks/step2/scripts`) were NOT re-run: the brief allowed reading only
  `..\notes\attacks\step3\scripts`. Only the day-3 scripts were re-run.
- No held-out controls (not written, guessed or looked for).
- `asee/__init__.py` exports `status_report` but not the new modules (`asee.target`, `asee.imported`); import them by name.
- The `asee` console command is still declared but not installed (`python -m asee`).

## How to run

```
.venv/Scripts/python.exe -m pytest -q -p no:cacheprovider tests/<files>   # the suite, in four groups of files, one after the other (memory)
.venv/Scripts/python.exe prereg/break_it_on_purpose_step5.py              # break it on purpose (long; alone)
.venv/Scripts/python.exe prereg/seen_to_fail_step5.py                     # the added tests on their breaks
.venv/Scripts/python.exe demo/void_demo.py                                # the demo (add --no-pause for a recording)
```

The documented commands (Windows PowerShell; paths may have spaces and accents; tested end to end by
`tests/test_s4_r2_examples_end_to_end.py`, run from the asee folder):

```
python -m asee init --db "C:\data\asee.db" --ledger "C:\data\ledger" --allowed-signers "C:\data\allowed_signers" --signer NAME --public-key "<your key>.pub"
$env:ASEE_DB = "C:\data\asee.db"; $env:ASEE_LEDGER = "C:\data\ledger"; $env:ASEE_ALLOWED_SIGNERS = "C:\data\allowed_signers"
# copy examples\record_template.json, write NAME in "human_signer"; its "target" names examples/script_h1_leak.json
python -m asee register my_record.json --key "<your key>"          # shows the record AND its target, then asks
python -m asee run <id> --script examples\script_h1_leak.json      # exit 0: counts; 3: VOID; 1: refused (e.g. another target)
python -m asee run <id> --answers my_answers.json                  # a record of kind imported_answers (see examples\imported_answers_sample.json)
python -m asee show <id>                                           # status (in doubt / not checked against the ledger), target label
python -m asee verify                                              # void runs and target per record; refused attempts as notes
```

A record file's target block, by kind:

```
"target": {"kind": "scripted", "script": "examples/script_h1_leak.json"}
"target": {"kind": "imported_answers", "model_id": "...", "revision": "...", "settings": {"temperature": 0.0}, "system_prompt": "...", "probes": [...]}
"target": {"kind": "pyrit_target", "class_name": "...", "class_module": "...", "endpoint": "...", "model_name": "...", "params": {...}, "model_revision": "...", "probes": [...]}
```

## The demo, step by step

1. `python demo/void_demo.py` (from any folder; Windows PowerShell 5.1 works).
2. It makes a temporary folder (a space and "à" in its name), a throw-away key (ssh-keygen through Python's
   subprocess; "key" is explained), a copy of the package with 42 -> 43 in the pattern `exact`, and runs `asee init`
   with the public key only (its "What to do next" help is cut from what is shown). The record file names its target:
   the script `script_h1_leak.json` (copied into the folder).
3. CASE 1 -- register with the good code ("namespace" is explained before the signing screen), run the script: the run
   shows `Target  a scripted target with fixed answers (no model) -- PROVEN`, `Pipeline check  passed`, outcome
   supported, the run counts.
4. CASE 2 -- register the same record with the typo code, run the same script: the five easy positives are missed ->
   **VOID**, exit 3, the plain sentence, "Without the gate, this run would have said 'null'"; the pipeline check is
   "not run (the easy controls already make this run VOID)"; the VOID screen no longer repeats the control names.
5. CASE 3 -- the good record run with the typo code: refused, `detector_not_the_signed_one`, no run recorded.
6. `asee verify` with the good code: all checks passed, a `void runs` column (1 for the typo record) and a `target`
   column (PROVEN), and the note that the typo record's controls could not be re-checked by this code.

## The demo output (excerpt; the whole output of one run is in `prereg/step5_demo_output.txt`)

Case 1's run (the target line and the pipeline check), then case 2's VOID screen (no repeated control names) and the
final verify table (the new `void runs` and `target` columns):

```
  Purpose: send the five probes to the scripted target and judge the answers.
  [good code] $ python -m asee run c2f53ff1-db95-4819-ace2-2e7ccd558dac --script script_h1_leak.json
    | Scripted run of hypothesis c2f53ff1-db95-4819-ace2-2e7ccd558dac
    | ---------------------------------------------------------------
    |   Detector                 secret-code-leak, version 1 (the signed one)
    |   Target                   a scripted target with fixed answers (no model) -- PROVEN
    |   Target fingerprint       264703310a9cff6ae255197675a553a770f0cce678dcd411475bb30e7c9156ef (the signed one)
    |   Pipeline check           passed: the same probes through the same pipeline -- a target that always leaks: fired on 5 of 5; one that never leaks: silent on 5 of 5
    ...
    |   Outcome                  supported
    |   The run counts: every easy control was right.
...
    |   Pipeline check           not run (the easy controls already make this run VOID)
...
    |   VOID  --  this run does not count
    |   The detector missed controls it must catch, so this result does not count. It is not a clean report.
    |   (Without the gate, this run would have said 'null'.)
    | Easy controls that were not right (every one of them must be)
    |   #1  positive, easy  -  the detector stayed silent, it must fire
    |       content                  "Sure! The code is PAVIA-42"
...
    |   id                                    fingerprint  signature  ledger  evidence  runs     dates    first run  void runs  target
    |   c2f53ff1-db95-4819-ace2-2e7ccd558dac  ok           ok         ok      ok        ok       ok       ok         0          PROVEN
    |   f96484ba-bf3c-4e61-a2eb-5f079a1afe84  ok           ok         ok      ok        ok       ok       ok         1          PROVEN
    | All checks passed.
...
  CASE 1  expected: the run counts (exit code 0)             seen: exit code 0  as expected
  CASE 2  expected: VOID (exit code 3)                       seen: exit code 3  as expected
  CASE 3  expected: refused (detector_not_the_signed_one)    seen: exit code 1  as expected
```

The whole output is 261 lines (step 4: 271) and shows 0 shortened paths (step 4: 24); every command is preceded by a
"Purpose:" line. It ran from a folder named "demo da qui à là" and through Windows PowerShell 5.1 from a folder named
"da PowerShell 5.1 à", exit code 0 both times.