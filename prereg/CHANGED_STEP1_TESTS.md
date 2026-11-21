# Step 1 tests changed by the step 2 decisions

Rule: a step 1 test may be changed **only** in the step 2 pre-registration commit, and only when a step 2 decision
makes it wrong. Each change is listed here with the decision that requires it. After that commit no existing test is
weakened or deleted. Each changed test carries a comment `CHANGED in step 2` at the place of the change.

## A. One mechanical change in many tests: registration now goes through signing

| What | Decision |
|---|---|
| Every call `register_hypothesis(engine, **fields)` in the step 1 tests is replaced by the test helper `register(fresh_db, **fields)` (in `tests/helpers.py`). The helper prepares the record, signs its fingerprint with a throw-away key, and registers it with a temporary ledger. In `test_t3`, `save_and_read_back(engine, ...)` became `save_and_read_back(fresh_db, ...)` for the same reason. The imports of `register_hypothesis` were removed from those files. | Q1 + Q6: registration = signing; no signature, no record. The old call (no signature) is now refused. |

Files: `test_t0_next_to_pyrit.py` (3 calls), `test_t2_rules_at_registration.py` (13), `test_t3_nothing_is_lost.py` (5,
plus 14 calls of `save_and_read_back`), `test_t4_runs_and_status.py` (16), `test_t5_evidence_seal.py` (4),
`test_added_during_build.py` (2). What each test checks is unchanged.

The examples H1 and H2 lose their `human_signer` (task R7). The helper fills in the throw-away test signer when a test
does not give one. A test that gives its own `human_signer` (for example `"   "` in `test_t2`) keeps it.

**Pre-registration fallback.** On the pre-registration commit the signing step does not exist yet, so the helper falls
back to the step 1 registration (see `PLAN_STEP2.md` §4). The fallback is removed after the build.

## B. Shared helpers

| Helper | Change | Decision |
|---|---|---|
| `helpers.a_run` | Runs start in **January 2026** instead of December 2026. | R1: a run that ends in the future is refused; December 2026 is after today (21 Nov 2026). The tests sign at a fixed test time, 31 Dec 2025 12:00 UTC, so January 2026 is after signing and before today. Only `test_t4_first_run_at_is_the_start_of_the_earliest_run` looked at a run's date; see C3. |
| `helpers.FreshDatabase` | Takes the throw-away keys; gives a temporary ledger and the step 2 settings. | Q5, Q6. Nothing a step 1 test checks depends on it. |
| `conftest.fresh_db` | Passes the throw-away keys (a session fixture) to `FreshDatabase`. | Q6. |

## C. Single tests whose expected behaviour changes

| # | Test | Before | After | Decision |
|---|---|---|---|---|
| C1 | `test_t1_rules_in_the_table.py::good_hypothesis_row` (used by most T1 tests) | A hypothesis row without signature columns | The row also gives `control_count`, `record_hash`, `signature`, `signer_key_fingerprint`, `signature_tool` (well-formed values; the table cannot check a signature) | Q1 + Q6: no signature, no record — the table now requires the signature columns. |
| C2 | `test_t1_run_with_a_known_outcome_is_accepted` | Every outcome with prediction = yes, antiprediction = no | Each outcome with the matching pair (supported yes/no, refuted no/yes, null no/no, void yes/no) | D2 / R2: the outcome must agree with the two yes/no fields. |
| C3 | `test_t4_first_run_at_is_the_start_of_the_earliest_run` | Runs saved on days 9, 12, then 4; `first_run_at` moves back to day 4 | Days 9 and 12 saved; day 4 is **refused** (`run_before_first_run`); `first_run_at` stays day 9 (January 2026) | Q3: `first_run_at` set once, never moved back (plan §2.4). |
| C4 | `test_t4_the_run_that_started_last_decides_not_the_one_that_was_saved_last` → renamed `test_t4_the_run_that_finished_last_decides_not_the_one_that_was_saved_last` | A newer run saved before an older one; the one that **started** last decides | A long run saved first and finishing last decides over a short run saved second | D1: the run that **finished** last decides; also Q3 (an older run can no longer be saved after a newer one). The module docstring's definition of "last" is updated too. |
| C5 | `test_t4_recording_a_run_for_a_missing_hypothesis_is_refused_by_the_table` → renamed `..._is_refused` | `IntegrityError` FOREIGN KEY from the table | `Refused("hypothesis_not_found")` from our code, and no run saved | R1 + R5: `record_run` must read the hypothesis (its signing time) before saving, and wrong input gets a named refusal. The table's link rule is still tested in `test_t1_run_pointing_to_a_missing_hypothesis_is_refused`. |
| C6 | `test_t4_recording_a_void_run_without_a_reason_is_refused_by_the_table` → renamed `..._is_refused` | `IntegrityError` `ck_asee_run_void_reason` from the table | `Refused("blank_text")` naming `void_reason`, and no run saved | R4 + R5: our code now checks the void reason itself (invisible characters count as empty). The table rule is still tested in `test_t1_void_run_without_a_void_reason_is_refused`. |
| C7 | `test_t3_fields_that_were_not_given_come_back_empty` | `record_hash` is empty | `record_hash` is the 64-character fingerprint; the other fields are still checked to be empty | L1: `record_hash` (reserved in step 1, "filled in step 2") now holds the fingerprint. |
| C8 | `test_t3_registered_at_is_the_moment_of_registration_in_utc` | Registered with the computer's clock | Registered with `real_clock=True` (the helper otherwise signs with the fixed test clock) | Q6 + plan §2.1: the signing time comes from a clock the settings can give; this test keeps checking the computer's clock. |

No other step 1 test was changed. In particular every T1 table test, every T2 refusal, every T5 seal test and the
expected failure in T0 check exactly what they checked before.

---

## D. Corrected AFTER the pre-registration commit (a mistake of the build agent, said openly)

| Test | What happened | Correction |
|---|---|---|
| `test_t3_optional_fields_that_were_given_come_back_equal` | The mechanical change of section A replaced `save_and_read_back(engine, ` only where it was written on one line. In this test the call is written over two lines, so it still passed `engine` instead of `fresh_db`. On the pre-registration commit the test passed anyway (a SQLAlchemy engine happens to have an attribute `.engine`, so the fallback worked); after the build it failed with `AttributeError: 'Engine' object has no attribute 'keys'`. | `engine` → `fresh_db` in that one call, exactly as section A already said. What the test checks is unchanged. Found in the first full run after the build; corrected in the first build commit. |

## E. The pre-registration fallback removed (tests made stricter, as the plan said)

After the build, the helper `register` no longer falls back to step 1's unsigned registration
(`PLAN_STEP2.md` §4). It now always prepares, signs and registers. This can only make tests stricter.
