# Step 1-3 tests changed by the step 4 decisions

Every test of steps 1, 2 and 3 that the step 4 decisions make wrong is listed here, with the reason. The
tests themselves say `CHANGED in step 4` where the change is more than the mechanical one of section A.
Nothing else in the old tests was changed.

## A. Mechanical: every run now needs a ledger, and (to count) a right result for every easy control

Two decisions change what `record_run` needs, for EVERY run:
- R4: every run gets a ledger line, committed at record time, so `record_run` needs the ledger
  (`ledger=` or `settings=`); without it, it refuses `ledger_not_given`. `run_scripted` and `asee run`
  need it too.
- Q4/C4: a run that does not have a right result for every easy control of its record is VOID (and
  `record_run` saves it as void and says so, `RunIsVoid`).

The step 1-3 tests that record runs test other rules (dates, types, outcome vs observations, the status
order, the evidence seal, the lock, verify fields). They now call `record_run_step4` / `run_scripted_step4`
(`tests/helpers_step4.py`) instead of `record_run` / `run_scripted`. These call the REAL functions and add
only what step 4 makes compulsory:
- the ledger: the test's own ledger, which every fixture keeps in the folder `ledger` next to the database
  file (`FreshDatabase`, `Master`, `LabCopy`, `shared_db` all do);
- control results, ONLY when the test gives none: what the signed detector does on each control when the
  code holds that detector (so verify's re-run of the detector agrees), else a right result for each control.
A test that gives its own `control_results` keeps exactly them (see section B for the ones that had to change).

The change is one import line and `record_run(` → `record_run_step4(` (or `run_scripted(` →
`run_scripted_step4(`) in each of these files:

`test_added_during_build.py`, `test_added_during_step3_build.py` (run_scripted), `test_l1_fingerprint.py`,
`test_l3_lock_every_door.py`, `test_l4_new_versions.py`, `test_l6_verify.py`, `test_r1_which_run_decides.py`,
`test_r2_outcome_agrees.py`, `test_r3_evidence_pointer_and_seal.py`, `test_r4_empty_really_empty.py`,
`test_r5_clear_refusals.py`, `test_r6_unprotected_rules.py`, `test_s3_d3_run_the_controls.py`,
`test_s3_d4_scripted_run.py` (both), `test_s3_r1_no_replace.py`, `test_s3_r2_verify_every_field.py`,
`test_s3_r5_schema_not_ours.py`, `test_s3_r6_supersede_and_ledger.py`, `test_t4_runs_and_status.py`,
`test_t5_evidence_seal.py`.

On the pre-registration commit these pass: `record_run` and `run_scripted` already accept the new keyword
`ledger` (a stub that does nothing yet).

`test_s3_d5_cli_controls_and_run.py`: the three `asee run` calls that expect exit 0 or 1 now also give
`--ledger` (R4: `asee run` needs the ledger; without it the command line stops with exit 2 before the
script is read). The `--ledger` flag exists on the pre-registration commit (not used yet), so they pass there.

`tests/helpers_step3.py`: `ALL_TRIGGERS` (the hand-frozen list of lock triggers) gets
`STEP4_NEW_TRIGGERS`, written by hand from `PLAN_STEP4.md` section 2. **Fails** on the pre-registration
commit: `test_s3_r2_..._every_expected_trigger...` compares it with the code (the 7 new triggers are not
built yet), and the 7 new parametrized cases of `test_s3_r2_a_lock_trigger_replaced_by_a_harmless_one`.

## B. Tests whose expected behaviour changes

| Test | Why | On the pre-registration commit |
|---|---|---|
| `test_t4_runs_and_status.py::test_t4_control_results_attach_to_the_right_run` | its "good" null run had results for 2 of H1's 3 easy controls: VOID under C4. It now gives the third easy control (controls[3]) its result too, and checks it | passes |
| `test_t4_runs_and_status.py::test_t4_a_run_without_control_results_has_none` | a non-void run without control results is VOID (Q4/C4); the run is now a void one with `control_results=[]` (with the helper, a run without results would otherwise get right ones) | passes |
| `test_l3_lock_every_door.py` master (`Master.build`) | its supported run had ONE control result: VOID under C4. It now has a right result for every control; the lock tests use the result of controls[0], as before | passes |
| `test_l3_lock_every_door.py::test_l3_runs_and_control_results_can_still_be_added` | same reason: each of the 3 runs now has a right result for each of the 4 controls (12 rows, not 3) | passes |
| `test_s3_d3_run_the_controls.py::test_s3_d3_the_controls_of_a_run_are_recorded_with_it` | R7: a non-void run of a record that signed a detector needs its score evidence; the test is about the control results, so its run is now void | passes |
| `test_s3_d3_run_the_controls.py::test_s3_d3_verify_names_a_planted_second_result_for_the_same_control` | its null run had one result only (VOID under C4); it now gets a right result for every control (the helper) | passes |
| `test_s3_r1_no_replace.py` master (`build`) | run_A and run_B had one result each (VOID under C4). run_A now gets a right result for every EASY control (so control_A1, a medium control, still has none and the "result" REPLACE case is refused by no_replace alone, as in step 3); run_B gets a right result for every control (the helper); `result_A` / `result_B` are one of them | passes (after the correction told in PLAN_STEP4 section 9) |
| `test_t1_rules_in_the_table.py::test_t1_control_result_with_text_in_a_yes_or_no_field_is_refused` | C3: the new trigger `asee_lock_result_passed_fits` refuses a fired/passed that is not 0 or 1 on every door (also with the CHECK rules off) and speaks before the CHECK rule; the expected message names it | **fails** (the trigger is not built) |
| `test_step2_no_stub_left.py`, `test_step3_no_stub_left.py` | not changed; they **fail** on this commit because of the step 4 stubs (`raise NotImplementedError` in `asee/`) | **fail** |

## C. Changed after the pre-registration commit

No step 1-3 test had to be changed after the pre-registration commit: with the build in place, every old
test passed as changed in sections A and B.

One of my own pre-registered step 4 tests was corrected during the build (commit "the demo command ... one
pre-registered test corrected"):
- `test_s4_g4_faked_results.py::test_s4_g4_record_run_cannot_store_a_faked_passed_either`: the run did not
  name the record's signed detector, so `record_run` refused it with `detector_not_the_signed_one` before the
  C3 trigger could be reached. The test now passes `detector_fingerprint`, as every run of that record must;
  what it checks (the trigger refuses the faked `passed`, nothing is saved) is unchanged.

Two small code changes the pre-registered tests asked for, said here because they were not in the plan's
words: `asee controls` accepts the same `--allowed-signers / --ledger / --ssh-keygen` flags as the other
commands (only `--db` is used), and `init` counts PyRIT's own bookkeeping table
(`pyrit_memory_alembic_version`) as part of an ASEE database.
