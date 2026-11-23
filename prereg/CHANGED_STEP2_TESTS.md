# Step 1 and step 2 tests changed by the step 3 decisions

Each change is in the pre-registration commit of step 3, and each changed place in the test file says
`CHANGED in step 3` with the reason. No test was deleted. No test was weakened: where a test's own
example could no longer reach the rule it tests, the example was changed so that it reaches the same
rule again (cases 9 and 10); where a message now comes from a new lock trigger that speaks first, the test
now names that trigger (and, in case 6, still checks the old table rule behind it).

| # | File :: test | What changed | Why (decision / task) | Fails on the pre-registration commit? |
|---|---|---|---|---|
| 1 | `test_t1_rules_in_the_table.py` :: `test_t1_run_pointing_to_a_missing_hypothesis_is_refused` | expected message: `FOREIGN KEY constraint failed` → starts with `asee_lock_run_needs_a_signed_hypothesis:` | R3 (attack F04): a trigger refuses an orphan run on every door, and BEFORE triggers run before the link rule | yes (the trigger does not exist yet) |
| 2 | same file :: `test_t1_control_result_pointing_to_a_missing_run_is_refused` | expected message → starts with `asee_lock_result_needs_a_run:` | R3, same reason | yes |
| 3 | same file :: `test_t1_control_result_pointing_to_a_missing_control_is_refused` | expected message → starts with `asee_lock_result_control_of_the_hypothesis:` | D3 (step 1 attack finding 6c): a result must name a control of the run's hypothesis; a control that does not exist is not one | yes |
| 4 | same file :: `test_t1_good_control_result_row_is_accepted` | the control is linked to the hypothesis before the result is written | D3: otherwise the new trigger rightly refuses the result | no (mechanical; passes before and after) |
| 5 | same file :: `test_t1_control_result_with_text_in_a_yes_or_no_field_is_refused` | the control is linked first | D3: so that ONLY the yes/no field is wrong (otherwise the new trigger speaks first) | no (mechanical) |
| 6 | `test_l4_new_versions.py` :: `test_l4_the_table_itself_allows_only_one_new_version` | expected message → starts with `asee_lock_hypothesis_superseded_once:`; then, on the same connection (never committed), that one trigger is dropped and the table's own `UNIQUE constraint failed: AseeHypothesisEntries.supersedes_id` is still required | R1 (attack F12): the new trigger also stops `INSERT OR REPLACE`; the UNIQUE rule behind it is still tested, so break-it row "UNIQUE removed" can still go red | yes |
| 7 | `test_t1_rules_in_the_table.py` :: `test_t1_limit_links_are_not_checked_on_a_connection_that_did_not_switch_them_on` | the "limit" is now shown with a LINK row to a missing hypothesis (still accepted on plain sqlite3), not a run row | R3: an orphan RUN is no longer accepted on any door, so for runs this is no longer a limit (it is now tested as a refusal in `test_s3_r3_...`) | no (passes before and after) |
| 8 | `test_l3_lock_every_door.py` :: `RUN_CHANGES` (used by `test_l3_no_column_of_a_run_can_be_changed` and `test_l3_the_lists_above_cover_every_column`) | one entry added: `detector_fingerprint` | C2: a new run column; the "every column is listed" guard requires it, and it gets the four-door lock test | yes (the column does not exist yet: 4 new cases fail, the list guard fails) |
| 9 | `test_t2_rules_at_registration.py` :: `test_t2_registration_stopped_by_the_table_saves_nothing` | the half-way refusal now comes from a control id planted in the file before registration (the table refuses the third control: `asee_lock_control_no_replace`), instead of a control kind `"sometimes"` | R8 (attack F14): our code now refuses an unknown control kind BEFORE signing, so a bad kind no longer reaches the table; the property tested (nothing stays when the table refuses half-way) is the same | yes (today the refusal is SQLite's own UNIQUE message, not the trigger's) |
| 10 | `test_l5_witness_ledger.py` :: `test_l5_a_registration_refused_by_the_table_leaves_no_ledger_line` | same change as 9 (planted control id, the fourth control) | R8, same reason; the property (no ledger line when the table refuses) is the same | no (it only asks for an IntegrityError, which SQLite's UNIQUE rule gives today too) |
| 11 | `test_r6_unprotected_rules.py` :: `test_r6_e08_an_evidence_reference_with_an_extra_table_is_refused` | the extra table is now `SeedPromptEntries` instead of `ScoreEntries` | C3: `ScoreEntries` is now a table the seal covers; the test is about a table it does NOT cover | no (passes before and after) |
| 12 | `test_t5_evidence_seal.py` :: `test_t5_an_evidence_reference_we_do_not_understand_is_refused[a table the seal does not cover]` | the reference names `SeedPromptEntries` instead of `ScoreEntries` | C3, same reason (keeps the test's own label true) | no |
| 13 | `test_r6_unprotected_rules.py` :: helper `insert_up_to` (used by `test_r6_m18_to_m25_every_required_column_refuses_a_missing_value`, the six `AseeControlResultEntries` cases) | the control is linked to the hypothesis before the result row is written | D3: so that only the one missing column is wrong (otherwise the new trigger speaks first) | no (mechanical) |

## Tests that are not changed but will be red on the pre-registration commit

- `test_step2_no_stub_left.py::test_step2_no_stub_left_in_the_asee_package` — it fails while any
  `NotImplementedError` is in `asee/*.py`; the step 3 stubs are such lines. It turns green after the build.

## Tests that are not changed and whose meaning shifts a little (said openly)

- `test_l7_command_line.py`: the record files are made from `examples.H1`, whose `oracle_spec` names the
  detector `secret-code-leak`. From step 3 the command line fills in that detector's full `oracle_spec`
  (fingerprint, patterns) before showing the record (task D1: "registration writes it into oracle_spec").
  The L7 tests still pass: they look for the detector's name, which is still shown.
- The step 2 trigger tests compare the expected set with `LOCK_TRIGGER_NAMES`, which now holds 35 triggers;
  `test_l6_a_missing_trigger_is_named` is parametrized over that list, so it now has 35 cases.

## Pre-registered step 3 tests corrected later (after commit `ad0e717`, during the build)

Each was a mistake in the TEST, found when the code first ran against it. None changes what the test
asks of the code.

| # | File :: test | The mistake | The correction |
|---|---|---|---|
| A | `test_s3_d1_detector.py` :: helper `one_character_changed` (used by `test_s3_d1_one_character_of_one_pattern_changes_the_fingerprint[*]`) | it changed the first letter of the pattern, which was the `b` of `\b`: the result `\Q...` is not a valid regex, so the test crashed (`re.PatternError`) instead of comparing two fingerprints | a letter right after a backslash is skipped; the first REAL letter is changed (still exactly one character) |
| B | `helpers_step3.py` :: `Master.copy` (used by `test_s3_r2_both_masters_pass_verify_before_any_change`) | two masters copied into the same test folder: the second copy's ledger folder already existed (`FileExistsError`) | each master's copy goes into its own sub-folder |

Not a test change, said for completeness: the D6 test looks for the one line of `secret_code.py` that
holds `"exact"` and `42`. The module's own description first also mentioned `"exact"` in quotes, so two
lines matched; the DESCRIPTION was reworded, the test was left as it was.

## A step 1 test changed AFTER the pre-registration (missed in that commit)

| # | File :: test | What changed | Why |
|---|---|---|---|
| 14 | `test_t1_rules_in_the_table.py` :: `test_t1_same_hypothesis_control_pair_twice_is_refused` | the first refusal now starts with `asee_lock_link_no_replace:`; then that one trigger is dropped on the same connection (never committed) and the table's own `UNIQUE constraint failed: ...hypothesis_id, ...control_id` is still required | R1: the new trigger refuses a second link of the same pair before the UNIQUE rule (so `INSERT OR REPLACE` cannot push out a locked link). I missed this test when I listed the changes for the pre-registration commit; it went red in the first full run of the build, and is changed here, in the same way as case 6 (L4). |
