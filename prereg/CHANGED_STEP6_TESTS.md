# Step 1-6 tests changed by the step 7 decisions

Every test (and test helper) of steps 1-6 that the step 7 decisions make wrong is listed here, with the reason, and
whether the change is **mechanical** (a new compulsory input is given; what the test checks does not change) or
**behaviour** (what the test expects changes). Each changed line says `CHANGED in step 7`.

## A. Before the pre-registration

None. Step 7 adds a second detector next to the first and changes no table, no detector-1 text and no command; the
R6 repair only adds the status "in doubt" for records whose ledger lines were removed, which no old test builds (the
old tests that remove ledger lines check `verify` only). The four no-stub-left guards of steps 2-6 fail on this commit
because they scan `asee/` for `raise NotImplementedError` (as in every step); they are not changed.

## B. After the pre-registration

None. The first full run on the built code (one pytest process per test file) passed every old test unchanged: 2040
passed, 1 xfailed, 0 failed; the final run too (2042 passed, 1 xfailed, with the two tests added during the build).
One PRE-REGISTERED step-7 test was corrected (a test bug, separate commit 459cb21, marked CORRECTED): the R6 verify test
compared a bare code with `note_codes`, which gives (code, record id) pairs.
