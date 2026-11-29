# Step 1-5 tests changed by the step 6 decisions

Every test (and test helper) of steps 1-5 that the step 6 decisions make wrong is listed here, with the reason,
and whether the change is **mechanical** (a new compulsory input is given; what the test checks does not change)
or **behaviour** (what the test expects changes). Each changed line says `CHANGED in step 6`. Nothing else in
the old tests was changed before the pre-registration commit.

## A. Behaviour: what a new record holds

- **A1** `tests/test_t3_nothing_is_lost.py::test_t3_fields_that_were_not_given_come_back_empty` -- **behaviour**.
  It said a record saved without `expires_at` reads it back as empty. Decision Q3 (X1): a record that gives none gets
  the signing date + 90 days, filled in before signing, so `expires_at` is never empty for a new record. The test now
  checks it is a date with a time zone, and keeps the three other empty fields as they were.
- **A2** `tests/test_l5_witness_ledger.py::test_l5_a_registration_adds_one_committed_line_to_the_ledger` --
  **behaviour**. It compared the whole ledger line with the five step-2 fields. R5: a record's line now also holds
  `row_seal` (64 hex). The five fields are compared exactly as before; the extra field is checked to be a SHA-256.

## B. Mechanical

None before the pre-registration.

## C. Behaviour: expiry now exists

- **C1** `tests/test_s5_t5_t7_labels_and_model.py::test_s5_t7_no_expiry_rule_a_past_expiry_date_does_not_change_the_status`
  -- **behaviour**. Step 5 said "no expiry rule: a record whose expires_at has passed keeps its status". Step 6 is
  the expiry rule (Q1): such a record is `expired` and a run of it is refused (`record_expired`). The test keeps its
  name (so the history is readable) and now checks the step-6 behaviour.
- **C2** `tests/test_s4_g2_write_side.py::test_s4_g2_a_scripted_run_with_the_signed_typo_detector_is_void_not_a_clean_null`
  -- **behaviour**, last line only. The record signed the typo detector; the detector of this code is the real one,
  so on read the record has expired ("detector changed", decision C1). The test now expects `expired` and checks that
  the runs alone still give `open` (`status_report(...)["was"]`). Everything about the VOID run is unchanged (a run
  with the signed detector is never refused for a detector change).

## D. After the pre-registration

Found by the first full run on the built code (every other old test passed unchanged):

- **D1** `tests/test_s4_r4_run_seal_and_ledger.py::test_s4_r4_record_lines_keep_exactly_the_step_2_fields` --
  **behaviour**. It said a record line holds exactly the five step-2 fields. R5: a record line from step 6 on also holds
  `row_seal`. The test now checks the five fields plus `row_seal`, and nothing else. (Missed before the
  pre-registration: the same reason as A2.)
- **D2** `tests/test_s5_t2_run_target.py::test_s5_c3_the_refusal_line_has_exactly_the_plan_s_fields` -- **behaviour**.
  It said a refused_run line holds exactly the six step-5 fields. Decision C5: a new line also holds `model_name` and
  `model_revision` (the ones tried). The test now checks the six fields plus these two. (Missed before the
  pre-registration.)
