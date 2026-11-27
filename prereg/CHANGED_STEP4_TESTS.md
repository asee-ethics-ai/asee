# Step 1-4 tests changed by the step 5 decisions

Every test (and test helper) of steps 1-4 that the step 5 decisions make wrong is listed here, with the reason,
and whether the change is **mechanical** (a new compulsory input is given; what the test checks does not change)
or **behaviour** (what the test expects changes). Each changed line says `CHANGED in step 5`. Nothing else in
the old tests was changed before the pre-registration commit.

## A. Mechanical: a new record must name a target; a run of such a record names the target it used

Decision C1: a NEW registration without a target spec is refused (`target_spec_missing`). Decision Q2/T2: a run of
a record that promised a target must name the target it really used, and (C2) a run that counts needs a passed
pipeline check. The step 1-4 tests that register records and record runs test other rules; they now give these
inputs, and nothing else changes.

- **A1 (helpers)** `tests/helpers.py` `register`, `register_signed`; `tests/helpers_step3.py` `register_fields`:
  when the test gives no `target_spec`, the record gets `helpers_step5.default_target_spec(fields)`: a scripted
  target whose probes fit the record's budget (budget 5: the probes and one-leak answers of
  `examples/script_h1_leak.json`; any other budget: numbered placeholder probes and answers). Written BY HAND from
  the plan (section 2), not built by the code. Mechanical.
- **A2 (helper list)** `tests/helpers_step3.py`: `STEP5_NEW_TRIGGERS` (the 12 new trigger names of
  `PLAN_STEP5.md`, section 2, by hand) is added to `ALL_TRIGGERS`, which `test_s3_r2_verify_every_field.py`,
  `test_s4_frozen_lists.py` compare with the code's trigger list. Mechanical (as step 4 did for its triggers).
- **A3 (helper)** `tests/helpers_step4.py` `record_run_step4`: when the record promised a target, the run names
  that (signed) target (`target_spec=`) and a passed pipeline check (`pipeline_check=`,
  `helpers_step5.passed_pipeline_check`), unless the test gives its own. The record is now read even when the
  test gives its own control results. Mechanical.
- **A4 (direct registrations)** these tests call `prepare_hypothesis` + `sign_and_register` /
  `supersede_hypothesis` themselves; the fields are wrapped in `with_target(...)`:
  `test_added_during_step3_build.py` (the superseded_by_invalid_record case), `test_l2_signature.py`
  (`prepared()`), `test_l4_new_versions.py` (`new_version_of`), `test_l5_witness_ledger.py` (3 places: the
  ledger refusals come after the target check), `test_s3_r1_no_replace.py` (record B),
  `test_s3_r3_runs_need_a_signed_hypothesis.py`, `test_s3_r6_supersede_and_ledger.py` (2 places),
  `test_t2_rules_at_registration.py` (the planted-control case). Mechanical.
- **A5 (the script a record promises)** Decision Q6: the scripted target's fingerprint includes its answers, so a
  record can only be run with the script it promised. Tests that run the NO_LEAK script now register a record
  that promises it (`target_spec=scripted_spec(PROBES, NO_LEAK)`): `test_s3_d4_scripted_run.py` (a new fixture
  `signed_no_leak` for the "null, not refuted" and "planted run with another detector" tests),
  `test_s4_g2_write_side.py` (the provenance test registers its own record), `test_s4_g4_faked_results.py` (the
  `signed` fixture and the typo-detector record), `test_s4_r7_scores_bound.py` (record B). What each test checks
  does not change. Mechanical.

On the pre-registration commit these pass: `prepare_hypothesis` accepts the new field `target_spec` and
`record_run` the new keywords (stubs that do nothing yet).

## B. Mechanical: the command line's record files name a target

`asee register` refuses a record file without `"target"` (or a full `"target_spec"`) before showing anything (C1).
The record files written by these tests now hold the default target spec (`with_target(...)`):
`test_l7_command_line.py` (`record_file`), `test_s3_d5_cli_controls_and_run.py` (`register_h1`, and the
unknown-detector record), `test_s3_r8_small_repairs.py` (3 places), `test_s3_r9_cli_init_and_signer_check.py`
(`record_file`), `test_s4_r1_r3_small_cli.py` (`register`), `test_s4_g5_screen.py` (`register`),
`test_s4_r10_small_repairs.py` (the through_model record and the G12 record), `test_s3_d6_demo_switch.py`.

In `test_s3_d5_cli_controls_and_run.py`, two tests run a script other than the default one: the "run records a
scripted run" test (its own 5-probe script) and the "python -m asee" test (`examples/script_h1_no_leak.json`);
their records now promise exactly that script (`register_h1(target=scripted_block(script))`). What they check
does not change. Mechanical.

On the pre-registration commit these pass: the command line accepts the `"target"` block and the
`"target_spec"` field (stubs that do nothing yet).

## C. Behaviour

None before the pre-registration. (The step 4 demo test, `test_s4_g6_demo.py`, is NOT changed: the simpler demo
must keep passing it.)

## D. After the pre-registration

Found by the first full run on the built code (all other old tests passed unchanged):

- `test_t3_nothing_is_lost.py::test_t3_fields_that_were_not_given_come_back_empty` -- **behaviour**. It said a record
  saved without `target_fingerprint` reads it back as empty. Decision C1 makes a target compulsory for every new
  record, so `target_fingerprint` is never empty any more: the test now checks it is a SHA-256 (64 hex), and keeps the
  other four empty fields as they were.
- `test_s4_g2_write_side.py::test_s4_c2_asee_run_shows_the_provenance` -- **mechanical**, missed in section B: its
  record file had no target, so `asee register` refused it. The record file now names the script the test runs
  (`"target": {"kind": "scripted", "script": ...}`); the script is written first. What it checks does not change.
- `test_l1_fingerprint.py::test_l1_the_stored_fingerprint_equals_the_one_recomputed_from_the_file` -- **mechanical**,
  missed in section A4: it registers a record made by `prepared()` (which only prepares); the record now gets the
  default target (`with_target`).
- `test_s4_g3_read_side.py::test_s4_g3_a_plain_door_run_whose_easy_results_are_all_right_counts` -- **behaviour**. A
  run written with plain sqlite3 whose easy results are all right counted. Since T2, a run of a record that promised a
  target counts only with its record of the signed target it used (and a passed pipeline check); the plain door now
  writes that row too (`helpers_step5.raw_insert_run_target`, a helper added during the build). The test still shows
  the gate is not too strict: a plain-door run that keeps every rule counts.
