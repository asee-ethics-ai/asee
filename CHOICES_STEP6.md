# Step 6 — the list of choices (build agent's report, 29 Nov 2026)

This file lists the choices the build agent made that the brief (`prereg/PLAN_STEP6.md`, from the users' answers
Q1–Q8, E1–E2 and choices C1–C5) did **not** fix. For each: what, why, what else was possible, and (for the main ones)
one sentence to say out loud. Then break-it, the attack re-runs, known limits, what was not done, how to run, and the demo.

## Read this first — the five things that matter most

1. **A result now ages visibly, and nothing about it is stored.** `asee.expiry.expiry_report` works out, on every read,
   from "today" (the computer's clock, or `--as-of`), the signed record, the ledger and the code, whether a record has
   expired, why, and since when: `date_passed`, `model_changed`, `model_change_declared`, `detector_changed`; the
   earliest wins. The status becomes `EXPIRED (model changed, seen 2026-11-29). Was: no finding` -- the old result stays
   on the screen. Order: superseded, in doubt, expired, then the runs' outcome. A run of an expired record is refused
   (`record_expired`) before anything is sent; the only way back is a new signed version (supersede).
2. **A model change is learned on its own.** When a run with revision v2 of a record signed for v1 is refused (step 5),
   its `refused_run` line now also says which model name and revision were tried (C5); a line whose ONLY difference is
   the model revision (same model name) expires the record from that line's date. A person can also declare a change
   (`asee model-changed ID --revision v2 --why ...`, a ledger line labelled "declared by a person, not proven").
3. **The expiry date is signed.** A record that gives none gets the signing date + 90 days, filled in by
   `prepare_hypothesis` (so by `asee register` too) BEFORE the fingerprint is made; `register_hypothesis` refuses a record
   without one and one whose date is not after the signing time. Records from before step 6 have none and are labelled
   "no expiry date (record from before step 6)"; they still expire on a model or detector change.
4. **R5: the five silent columns are seen.** The signature text (text added after the armour still verifies), its
   tool, a control's created_at, a link's id and position. Two layers: checks that work on every record
   (the signature in its one written form, every control created at the signing time, positions 0..n-1) and, from step
   6 on, a `row_seal` in the record's ledger line that covers all five. A re-run of attack g10 now finds 0 silent columns.
5. **Results.** Pre-registration (`acc2b6b`): 130 failed, 1732 passed, 1 xfailed (each read: PLAN_STEP6 section 10).
   Final (`prereg/step6_passing_output.txt`): **1863 passed, 1 xfailed, 0 failed** (1864 tests, 84 files, four groups
   one after the other, about 40 minutes). Break it on purpose: **56 breaks, 56 red** (54 on the first pass; one test
   added, seen to fail first). Old tests changed: 6, all behaviour (CHANGED_STEP5_TESTS.md); 2 pre-registered tests
   corrected in their own commits.

Words: **expired** = no longer guaranteed (not wrong); **seen** = the date the reason became known (for a date expiry:
the expiry date itself); **checked on** = the day the expiry was worked out for; **row seal** = the SHA-256 of the
columns the fingerprint does not cover, witnessed in the ledger.

---

## A. The expiry check (X2)

**1. One function, one report, used by every reader.** `expiry_report(record, as_of=, lines=, detector=)` gives
`expired`, `reason`, `seen`, `detail`, `reasons` (all of them, earliest first), `expires_at`, `expiry_label`,
`checked_on`, `ledger_checked`. `status_report`, `asee status`, `asee show`, `verify` and the run doors all call it.
- Why: one place to break on purpose, one place to read.
- Say it: "Expiry is a question asked again on every read, never an answer written down."

**2. "Model changed" = a refused_run line whose `differs` is exactly `["model_revision"]`.** With the C5 fields, the
model name tried must be the signed one and the revision tried another one; without them (old lines) the `differs`
alone decides. A refusal for another model name, other settings, another system prompt or other probes does NOT expire
(it is another target -- shopping, not a new revision -- and it already leaves a refused_run trace).
- Else: any refusal expires (too strict: one typo in a settings file would kill a valid result).

**3. Ledger lines dated after the day looked at do not count.** With `--as-of` in the past (but after signing) the
report shows what was known on that day. Runs are NOT filtered by `--as-of` (only the expiry is): a stated limit.

**4. `detector_changed` judges with "the detector that would judge now".** On read that is the detector of this code
with the record's detector name; for a run it is the run's own detector, which must be the signed one
(`detector_not_the_signed_one` comes first), so a run with the signed detector is never refused for a detector change.
- Why: the step-4 tests and demo run a record signed with a typo detector by passing that very detector. The C1 idea
  ("the lab's instrument changed") concerns what judges NOW; a run that uses the signed instrument is as good as before.
- A record that signed no detector fingerprint, or names a detector this code does not know, never has this reason.
- Seen = the check day (the brief).

**5. Ties: the plan's order** (`date_passed`, `model_changed`, `model_change_declared`, `detector_changed`).

**6. `--as-of` before the record's signing is refused** (`as_of_before_signing`) -- in `expiry_report` itself, so every
reader refuses it. A date alone is 00:00 UTC that day; a date-time without a time zone is refused (`as_of_not_a_date`,
a usage error on the command line, exit 2), as step 1 refused dates without a time zone.

## B. The expiry date (X1)

**7. The default is filled in by `prepare_hypothesis`, from the computer's clock ("now" + 90 days, whole seconds).**
"Signing date" = the moment the record is prepared and shown; `asee register` signs right after. The library's test
clock (`Settings.clock`) is only known at registration, after the fingerprint; using it would mean making the
fingerprint twice.
- Consequence: in the tests (signing clock 31 Dec 2025) the default is about 90 days after the real day the test runs.
- Else: fill it in at registration (not signed -- refused by Q3/X1: it must be sealed).

**8. `register_hypothesis` refuses `expires_at` ≤ the signing time and a missing `expires_at`.** `asee register` also
refuses a past date BEFORE showing the record (the user's time is not wasted on a record that would be refused).

**9. The screen says where the date comes from**: "(signing date + 90 days: the record file gives none)" or "(chosen
by the signer)"; after registration, "Expires at" again.

## C. Status and runs (X4)

**10. `status_report` adds `expiry`, `checked_on`, `was`.** `was` = what the runs give ("open", "no finding", ...) or
"never run" when the record has no run at all; `hypothesis_status` returns `expired`.

**11. A run of an expired record is refused WITHOUT a refused_run line.** A refused_run line is the trace of trying
another target; an expired record is refused whatever the target, and a line could later look like a second model
change. Nothing is saved, nothing is sent. The refusal says the reason and the way back (supersede).

**12. The checks are in `run_probes` (before anything is sent: scripted, imported, PyRIT target) and in `record_run`
(the library door).** In `run_probes` it comes after the detector check and the superseded check, so a superseded
record still says `record_superseded` and a wrong detector still says `detector_not_the_signed_one` (the void demo's
case 3 is unchanged).

## D. The declaration (X3)

**13. Refused: the signed revision itself (`revision_is_the_signed_one`), a scripted record (`no_model_to_change`),
blank text (`declaration_not_valid`), an unknown record, a day before signing.** A record from before step 5 (no
target) CAN be declared changed (its revision is unknown, so any revision is "another").
**14. The line is `{"kind", "date", "hypothesis_id", "revision", "why"}`; nothing in the database.** No signature of
the declarer (limit: whoever can write the ledger can declare); the screen and the note say "declared by a person, not
proven". There is no undo (C3): a second declaration adds a line.
**15. `asee model-changed` takes the same setting flags as the other commands** (only `--db` and `--ledger` are used).

## E. R5 — the silent columns

**16. Seen by verify, not "locked".** All five were already refused by the lock on every door; g10 drops the lock.
Only a check outside the trigger can see an owner's change. Two layers (PLAN_STEP6 R5):
- every record: `signature_not_in_its_one_form` (re-armour the decoded blob at 70 characters and compare, blob must
  start with `SSHSIG`), `control_date_differs` (created_at = registered_at, both raw text), `control_positions_broken`;
- from step 6 on: `row_seal` in the record's ledger line, compared (`record_row_seal_mismatch`).
- Why a field in the existing record line, not a new line kind: `LEDGER_FIELDS` (the five compared fields) do not
  change, verify ignores extra keys, and one registration is still one commit. One old test compared the whole line
  (CHANGED_STEP5_TESTS A2).
- Else: a new table with its own triggers (heavier, and the same file); the git commit message (invisible in the file).

## F. Verify (X7) and the command line (X5)

**17. Notes, not problems:** `expired` (per expired record, with the reason, its date and "not wrong") and
`no_expiry_date` (per record from before step 6). An expired superseded record also gets the note (it is a fact about
that record).
**18. `verify(as_of=)` refuses a day before the latest signing of the file** (every record must exist on that day).
**19. New command `asee status ID`** (the brief named status/show/verify): status line, expiry date, why, target,
ledger checked or not, "Checked on". Without a ledger it says "Model changes: not checked".
**20. "Checked on 2026-11-29 21:40 UTC (the computer's clock)" or "(--as-of)"** on status, show and verify.

## G. The demo (X8)

**21. A new file `demo/expiry_demo.py`; the void demo is unchanged** (its tests pass unchanged). Same rules as the step-5
R2 demo: real commands, one `Purpose:` line before each, a throw-away key, a folder with a space and "à"; the command
outputs are cut to their main lines (said in each cut). 141 lines. The answers files are written by the demo, dated now.

---

## H. Choices about the old tests

**22. Six old tests changed, all behaviour, each listed in `prereg/CHANGED_STEP5_TESTS.md`:** four before the
pre-registration (A1 `expires_at` never empty, A2 the record line's row seal, C1 step 5's "no expiry rule" test, C2 the
typo-detector record now expired on read), two found by the first full run on the built code (D1 the record line's
fields, D2 the refused_run line's fields). No mechanical change was needed: the default expiry is filled in by
`prepare_hypothesis`, which every old helper already calls.
**23. Two pre-registered tests CORRECTED in their own commits** (test bugs, not rule changes): a library-door run
must name the signed detector (its rule comes before the expiry); the old file's v2 answers must be dated after its real
signing time (`answers_older_than_record` comes first).

---

## Break-it-on-purpose check

After all tests passed, each rule was taken out ONE AT A TIME in a copy of the repository, the matching tests were run
on the copy (and once per selection on an unchanged copy, where they had to be green), and the copy was thrown away.
Script: `prereg/break_it_on_purpose_step6.py` (it reuses the step-5 runner); every row with its first failure message:
`prereg/break_it_results_step6.tsv`. The real code was never changed by it.

**Result: 56 breaks, 56 red.** First pass: 54 red. One row selected no test (ASOF-no_zone: its `-k` held spaces; fixed,
red). One row stayed green: **R5-sig_trailing** (only "the end line is somewhere in the text" checked instead of the
exact ending) -- the body re-armour comparison already caught "text after", so no test showed the ending check itself.
A test was added (`tests/test_added_during_step6_build.py`: the last line end replaced by a carriage return keeps the
end line and the body, so only the exact ending sees it), seen to fail on that break and pass on the code
(`prereg/step6_added_tests_failing_output.txt`, made by `prereg/seen_to_fail_step6.py`), and the row was re-run: red.

| Group | Breaks | Red | What was broken |
|---|---|---|---|
| EXP | 9 | 9 | **each reason off** (date passed, model changed, model change declared, detector changed); lines after the day looked at counted; the C5 check off; "only the model revision" widened; the latest wins; the tie order |
| ASOF | 4 | 4 | **--as-of before signing accepted**; a time without a time zone accepted; "checked on" not printed; verify(as_of) before a signing accepted |
| X1 | 8 | 8 | **no default; 89 days; the default filled in after the fingerprint (not sealed); expires_at out of the seal**; expiry_not_after_signing off; expiry_missing off; the CLI's pre-check off; the CLI not saying where the date comes from |
| ORDER | 5 | 5 | **expired before in doubt; expired before superseded**; expired never said; "never run" lost; "was" lost |
| RUN | 2 | 2 | **record_expired off the run path; off record_run** |
| C5 | 1 | 1 | the model name and revision tried not written |
| X3 | 4 | 4 | the signed revision accepted; a scripted record accepted; blank text accepted; the declaration line not committed |
| R5 | 8 | 8 | **the signature's one form off; text after the armour accepted; control dates off; positions off; the row seal not written; not compared**; signature_tool out of the seal; the link id out of the seal |
| V6 | 11 | 11 | **each of the 5 new verify codes off**; the expired note; the no_expiry_date note; declaration lines read as records; the C5 fields refused; a C5 field that is not a text accepted; a removed declaration not named |
| TOO | 4 | 4 | **too strict: the environment as a reason; any refused run expires; expired one day early; a run with the signed detector refused** |

**Rows red through a doubled protection (said openly):** the R5 rows on new records are red because each test asserts
its own specific code, while the row seal would also see the change; X1-seal is red on the sealed test and on the
default test (the fingerprint no longer covers the date).

**Not broken on purpose:** the screens' words beyond the exact labels the tests read; the demo (it runs the real
commands; its own tests check the two cases).

## Attack re-runs (day 3, against the final code)

As in step 5: an OFFICIAL run (the scripts and `_common.py` unchanged) and a labelled ADAPTED run (`_common.py` also
fills in a target, the Lab's ledger and a passed pipeline check). Outputs and one line per finding:
`prereg/step6_attacks_rerun.txt`.

| Finding (day 3) | Now |
|---|---|
| G01, G02, G04, G06-G09, G13 | held / repaired as in step 5 (unchanged) |
| G03 | set-up stops at target_not_the_signed_one (step 5); finding repaired in step 4 |
| G05 | the swap still happens (SQLite limit); status "in doubt" (step 5 R1, unchanged) |
| G10, G11 | plain messages; (d)(e) stop at the CLI's target check, covered by tests that pass |
| G12 | unchanged by design |
| **g10 (verify sweep)** | **every ASEE column NOTICED** -- the five silent ones of step 5 now give record_row_seal_mismatch, signature_not_in_its_one_form, control_date_differs, control_positions_broken; still silent: 15 PyRIT columns ASEE never sealed (as in step 5) |
| g11, g15 | every door held or seen; held checks all held |

Day 2 was not re-run (outside the one folder the brief allows).

---

## Known limits

1. **We see a model change only when someone tries it or declares it**; a silently updated online model is not seen.
2. **The revision is declared**: v2 can be called v1 (and a v2 attempt can simply not be made).
3. **"Today" is the computer's clock**; setting it back hides a date expiry. The day used is printed ("Checked on").
4. **Expired = no longer guaranteed, not wrong.** The old result stays visible.
5. **The owner of the files can still rewrite everything** (database, triggers, ledger, its git history): visible, not
   impossible.
6. (C2) **Any other revision expires**, even a harmless one: no list of allowed changes (unlike the pre-determined
   changes of Art. 43(4)).
7. (R5) **A record from before step 6 has no row seal**: its `signature_tool` and link ids stay silent; its signature
   text, control dates and positions are checked.
8. **The default expiry is computed when the record is prepared** (the computer's clock), not at the library's signing
   clock; with the command line they are the same moment.
9. **A declaration is not signed**: whoever can write the ledger can declare a model change (and so expire a record);
   it is labelled "declared by a person, not proven" and cannot be undone.
10. **`--as-of` changes only the expiry**, not which runs are counted.
11. **Old test records with fixed dates** (e.g. an expiry of 31 Jan 2027 in a step-1/3 test) will be expired when the
    suite runs after that day; the tests that read their status today do not depend on it, but this was not swept.
12. Tested only on Windows 11, Python 3.13.1, SQLite 3.47.1, PyRIT 1.2.1, Git's OpenSSH 10.2p1, Windows PowerShell 5.1.

## What was not done

- No real model, no Colab, no network. The demo's "model answers" are files written by the demo.
- No "renew" or "undo" command (C3, Q6): renewal is `asee supersede` (it already existed).
- The day-2 attack scripts were not re-run (outside the allowed folder).
- No held-out controls (not written, guessed or looked for).
- `asee/__init__.py` does not export `asee.expiry` (import it by name).

## How to run

```
.venv/Scripts/python.exe -m pytest -q -p no:cacheprovider tests/<files>   # the suite, in four groups of files, one after the other (memory)
.venv/Scripts/python.exe prereg/break_it_on_purpose_step6.py              # break it on purpose (long; alone)
.venv/Scripts/python.exe prereg/seen_to_fail_step6.py                     # the added test on its break
.venv/Scripts/python.exe demo/expiry_demo.py                              # the expiry demo (add --no-pause for a recording)
.venv/Scripts/python.exe demo/void_demo.py                                # the step-4/5 demo, unchanged
```

New commands (Windows PowerShell; ASEE_DB, ASEE_LEDGER, ASEE_ALLOWED_SIGNERS set as in step 5):

```
python -m asee status <id>                                   # EXPIRED (why, seen when). Was: ... -- or the status; "Checked on"
python -m asee status <id> --as-of 2027-03-01                # the same, on another day (a date alone = 00:00 UTC)
python -m asee show <id> [--as-of DATE]                      # the record, its expiry date, status, "Checked on"
python -m asee verify [--as-of DATE]                         # expired records are notes, not problems
python -m asee model-changed <id> --revision v2 --why "..."  # a declared model change (a ledger line; cannot be undone)
```

A record file may give `"expires_at": "2027-03-01T00:00:00+00:00"`; without it, `asee register` fills in the signing
date + 90 days and says so before you sign.

## The demo (excerpt; the whole output is in `prereg/step6_demo_output.txt`)

Case 1 (the v2 answers refused, then the status) and case 2 (the status after the date):

```
  $ python -m asee run 99b6676b-e968-4e01-b332-3622a125346d --answers "answers v2.json"
    | (the refusal and its field table)
    | Refused (target_not_the_signed_one).
    |   field                       signed (promised)                   this run
    |   model_revision              "v1"                                "v2"
    |   No run was recorded.
    (exit code 1)

  Purpose: ask for the status: nobody declared anything, the refused attempt is enough.
  $ python -m asee status 99b6676b-e968-4e01-b332-3622a125346d
    | 
    | Hypothesis 99b6676b-e968-4e01-b332-3622a125346d
    | -----------------------------------------------
    |   Status                   EXPIRED (model changed, seen 2026-11-30). Was: no finding
    |   Expiry date              2027-02-28 00:15 UTC (not reached: the record expired earlier, see why)
    |   Why                      model changed: a run with example-org/placeholder-model revision v1 -> v2 was refused on 2026-11-30 (the record was signed for revision v1)
    |   Expired means no longer guaranteed, not wrong: the old result stays visible. The only way back is a new
    |   signed version of the record (asee supersede ID FILE), then a new run.
    |   Target                   declared, not proven: answers came from this model, model behind the name, model revision, settings applied, system prompt sent, provider hidden instructions, randomness
    |   Ledger                   checked (1 refused attempt with another target)
    |   Checked on               2026-11-30 00:15 UTC (the computer's clock)
    (exit code 0)
  ...
  Purpose: the status as it will be on 2026-12-31, the day after the date.
  $ python -m asee status 3dc9e353-4b5f-4faa-b355-f46c06e34f3c --as-of 2026-12-31
    | 
    | Hypothesis 3dc9e353-4b5f-4faa-b355-f46c06e34f3c
    | -----------------------------------------------
    |   Status                   EXPIRED (date passed, seen 2026-12-30). Was: supported
    |   Expiry date              expired on 2026-12-30 00:15 UTC
    |   Why                      date passed: the record was valid until 2026-12-30 00:15 UTC
    |   Expired means no longer guaranteed, not wrong: the old result stays visible. The only way back is a new
    |   signed version of the record (asee supersede ID FILE), then a new run.
    |   Target                   PROVEN
    |   Ledger                   checked (0 refused attempts with another target)
```

The whole output is 141 lines; every command is preceded by a "Purpose:" line. It ran from a folder named "demo da
qui à là" and through Windows PowerShell 5.1 from a folder named "da PowerShell 5.1 à", exit code 0 both times.
