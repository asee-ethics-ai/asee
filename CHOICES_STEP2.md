# Step 2 — the list of choices (build agent's report, 21 Nov 2026)

This file lists the choices the build agent made that the plan (`prereg/PLAN_STEP2.md`, copied from
`notes/2026-11-21_step2_write_lock.md`) did **not** fix. For each: what, why, what else was possible, and
one sentence to say out loud. Then the known limits, what was not done, and how to run everything.

## Read this first — the five things that matter most

1. **The lock holds on every door, and the file itself refuses.** 18 triggers named `asee_lock_...` live
   inside the database file. Through our engine (ORM and raw SQL), PyRIT's engine and plain `sqlite3`,
   every way of changing a signed record was refused, by name, and the record read back unchanged
   (`tests/test_l3_lock_every_door.py`, 242 tests). Registration itself still works in one go,
   because the hypothesis row says how many controls it has (`control_count`) and links can only fill
   those places, in order, once.
2. **Registration = signing, with a real SSH key, and a witness outside the file.** No signature, no
   record: the table requires the signature columns, and our code checks the signature with
   `ssh-keygen -Y verify` against the allowed-signers file, for the very name written in
   `human_signer`. Each registration also commits one line to a ledger in its own git repository; if
   that commit fails, nothing is saved.
3. **`verify` names 15 kinds of fault, each with a test that plants it.** Missing or changed trigger,
   edited record (fingerprint), forged or foreign signature, ledger line missing / different / extra
   / uncommitted / unreadable, evidence missing / changed / seal without pointer / odd pointer, a
   deleted first run, an unreadable record. Break-it-on-purpose switched each one off in turn: see
   the table below.
4. **Results: 820 passed, 1 expected failure, 0 failed** (`prereg/step2_passing_output.txt`). The
   expected failure is step 1's `test_t0_plain_pyrit_reopens_the_shared_file_with_its_own_start_up_check`:
   plain PyRIT 1.2.1 refuses at start-up a file that holds tables it does not know (ours), so the file
   must be opened with `asee.open_pyrit_memory()`; the test keeps the plain way on record, strictly, so a
   future PyRIT that accepts our tables would turn the run red. Break it on purpose: 118 of 118 red,
   after four corrections that are listed below (three were my own faulty breaks, one a real blind spot).
   The pre-registration commit (`4b57269`) came before any step 2 code and was not amended. Eight step 1
   tests were changed by the step 2 decisions, in that commit, each listed in
   `prereg/CHANGED_STEP1_TESTS.md`. **One more was corrected after it** — a mistake of mine in a
   mechanical change, explained in section D of that file.
5. **What the lock cannot do.** Whoever controls the whole file and the ledger repository can still
   drop the triggers, rewrite rows, recompute fingerprints and rewrite git history. What they cannot do
   without the signer's private key is make a new valid signature. This is limit 1 of the plan.

Words: a **trigger** is a rule stored inside the database file that runs on every change, whoever
makes it. A **fingerprint** is the SHA-256 of the record's fixed text form. **Signing** is a named
person signing that fingerprint with their SSH key.

---

## A. The record, the fingerprint and the signature

**1. Registration takes three calls: `prepare_hypothesis`, `sign_fingerprint`, `register_hypothesis`.**
- What: prepare checks every rule, gives the ids and computes the fingerprint (nothing written);
  the signer signs the fingerprint; register checks everything again from scratch and saves.
- Why: the fingerprint includes the record's id and its controls' ids, so they must exist before the
  signer sees the record. Register trusts nothing in the record it is given: it rebuilds it and refuses
  (`fingerprint_mismatch`) if the record changed after its fingerprint was made.
- Else: one call that also signs (then a library user could not show the record first); a two-step
  "prepare file / signature file" exchange (more steps for a person).
- Say it: "We prepare the record, the person signs its fingerprint, and only then is it saved."

**2. The fingerprint is SHA-256 over canonical JSON: sorted keys, no spaces, a `"format": "asee-record-v1"` key.**
- Why: JSON quotes and escapes every text, so a text cannot spill into the next field; fixed field types
  per field keep `None` / `"None"` / `1` / `true` / `1.0` apart (tested). The format name lets a later
  version be told apart.
- Sealed: the 15 hypothesis fields and 8 control fields listed in the plan, including the ids,
  `supersedes_id`, `extra` and `control_count`. Dates in UTC with microseconds.
- Not sealed: `registered_at` and the controls' `created_at` (known only after signing; locked by the
  triggers, and the time is in the ledger line), the signature columns, `first_run_at`.
- Else: a hand-made "field: value" text (easy to make ambiguous); including the signing time (it is not
  known when the person signs).
- Say it: "The fingerprint is the SHA-256 of one fixed JSON text of the claim and its controls."

**3. What is signed: the 64-character fingerprint as ASCII text, namespace `asee-hypothesis-v1`.**
- Why: the fingerprint stands for the whole text; signing it is the same as signing the text, and it is
  short enough to compare by eye. The namespace stops a signature made for git commits ("git") or files
  ("file") from being accepted (tested).
- Else: sign the whole canonical text (same strength, longer to show); the namespace "file".
- Say it: "The person signs the fingerprint, in a namespace that belongs only to ASEE."

**4. The signer's name in the record is the key's name in the allowed-signers file.**
- What: `ssh-keygen -Y verify -I <human_signer>`. A name with spaces, commas, quotes or `* ? ! #` is
  refused (`signer_name_not_usable`), because such a name cannot be a principal in that file.
- Why: this ties the written name to the key: Sary's key cannot sign a record that says "matteo"
  (tested with a second throw-away key that is allowed, but for another name).
- Else: store the name and the key separately and only check that the key is somewhere in the file
  (then anyone on the list could sign in someone else's name).
- Say it: "The name in the record must be the name next to the key that signed it."

**5. Stored with the record: `record_hash` (the fingerprint), `signature`, `signer_key_fingerprint`
(as `ssh-keygen -Y verify` reports it), `signature_tool` (path and version of the ssh-keygen that
checked it), `registered_at` (the signing time).** The signer identity is `human_signer`.
- Why the tool: on this computer there are two ssh-keygen programs — Git's
  (`C:\Program Files\Git\usr\bin\ssh-keygen.exe`, OpenSSH_10.2p1) and Windows'
  (`C:\Windows\System32\OpenSSH\ssh-keygen.exe`, OpenSSH_for_Windows_9.5p2). Both were tested to verify
  our signatures. ssh-keygen has no "version" option, so the version is read from `ssh -V` in the same
  folder.
- Choice of path: `Settings.ssh_keygen`, `--ssh-keygen`, `ASEE_SSH_KEYGEN`; if none is given, the first
  `ssh-keygen` on the PATH. The tests use Git's unless `ASEE_SSH_KEYGEN` says otherwise.
- Say it: "We store who signed, with which key, when, and which program checked it."

**6. The signing time comes from a clock in the settings (default: the computer's clock, UTC).**
- Why: the tests must sign at a fixed past time (31 Dec 2025 12:00 UTC), so that their runs in
  January 2026 are after signing and before today. A clock in the settings gives no new power: whoever
  runs Python can already change the computer's clock (limit 3).
- Else: let register take `registered_at` as an argument (looks like an invitation to backdate).
- Say it: "The signing time comes from the computer's clock; the tests use a fixed one."

## B. The lock (triggers)

**7. Which triggers, and how registration still works.** The 18 triggers of plan §2.3. The hypothesis
trigger compares **every** column except `first_run_at` (`NEW.x IS NOT OLD.x`), generated from the
table description, so a new column is locked automatically. A test also checks that its own list of
columns equals the table's.

**8. A refusal message starts with the trigger's name**, e.g. `asee_lock_run_no_delete: a recorded run
cannot be deleted; runs are only ever added.` — the same idea as step 1's named table rules.

**9. The lock is created together with the tables, only on a new file; it is never quietly put back.**
- Why: a missing trigger is a fact `verify` must report. If opening the file re-created it, the trace
  would vanish. Instead, our write functions refuse to write while the lock is incomplete
  (`lock_missing`, naming the trigger).
- Else: re-create missing triggers at every open (repairs the lock, hides the fault).
- Say it: "Opening the file never repairs the lock in silence; verify tells you, and we refuse to write."

**10. `first_run_at` is set once, by the database itself** (trigger `asee_lock_run_sets_first_run_at`),
to the start of the first recorded run; a run that starts earlier than that is refused
(`run_before_first_run`). Price: runs must be recorded in the order they started.
- Else: let it stay at the first-recorded start even if an earlier run comes later (then the field
  would no longer mean "first run").
- Say it: "The first run's time is written once by the database, and no run may come before it."

**11. Run dates inside triggers are compared with SQLite's `julianday()`**, which reads the stored text
as a moment (to about a millisecond). "Not in the future" uses SQLite's own clock. Our Python code
checks the same rules to the microsecond, with plain-English messages.

**12. Triggers ignore rows whose hypothesis does not exist** (they test `EXISTS ...` first).
- Why: links to a missing hypothesis are the job of the foreign keys (on our door), as in step 1; this
  kept step 1's link tests and the step 1 "limit" test unchanged.
- Say it: "The lock protects real records; orphan rows are still the links' business."

**13. A control that no hypothesis uses can still be changed or deleted.** Only controls linked to a
(signed) hypothesis are locked, as the plan says ("controls once used").

## C. New versions, ledger, verify

**14. `supersede_hypothesis(engine, old_id, record, ...)`** registers a record prepared with
`supersedes_id=old_id`; `register_hypothesis` also accepts such a record. "Once only" is checked by our
code (`already_superseded`, which names the newer version) and by the table (UNIQUE on
`supersedes_id`). The status "superseded" is worked out from "does a newer version exist".

**15. No run can be added to a superseded record** (`record_superseded`). Not in the plan.
- Why: the old version is retired; its runs never count for the new one, so new runs on it would only
  confuse. Else: allow them (the old record's own status would still be "superseded").

**16. The ledger: `asee-ledger.jsonl` in the ledger folder, one JSON line**
`{"fingerprint", "id", "key", "registered_at", "signer"}`, committed with a normal `git commit` (hooks
run; never `--no-verify`), commit message naming the id, signer and fingerprint.
- The folder must be the **top** of its own git repository (not a folder inside another repository,
  so the ledger can never be committed into the `asee` repository by mistake).
- Order: rows written and checked by the table and the lock first, then the ledger commit, then the
  database commit, all inside one transaction. If the ledger commit fails, the file is put back and the
  database rolls back. If the database commit failed after the ledger commit (not seen in tests), the
  ledger would hold a line without a record: `verify` names it `ledger_unknown_record`, the same alarm
  as for a deleted record.
- `verify` reads the **committed** ledger (`git show HEAD:...`), not the working file.
- Say it: "Every signature leaves a committed line in a separate git repository, or nothing is saved."

**17. `verify(engine, settings)` checks the signature against the record AS IT IS NOW** (recomputed
fingerprint), not against the stored fingerprint. So an edit plus a recomputed fingerprint is still
caught (tested). It also checks that the stored key fingerprint is the key that signed.

**18. Three more `verify` codes than the plan's table**: `evidence_ref_not_understood`,
`record_unreadable` (a row so broken it cannot be read — verify reports it and goes on, instead of
crashing) and `ledger_unreadable`. Each has a planted-fault test (added before the pre-registration
commit).

**19. Reading checks the fingerprint.** `get_hypothesis`, `hypothesis_status` and `record_run` refuse
(`fingerprint_mismatch`) a record that no longer gives its fingerprint. `asee show` still displays such
a record, with a loud "DOES NOT MATCH", so a person can look at it. Reading does not re-check the
signature (that needs ssh-keygen and the settings); `verify` does.

## D. The repair of step 1 (R1–R7)

**20. A tie is a conflict even when the tied runs agree** (R1). The notes say "a tie gives conflict";
this was taken literally. Else: conflict only when they disagree. A later valid run ends a conflict;
a later void run does not.

**21. "Blank" (R4) = no character outside these: Unicode spaces (Z*), controls and format characters
(C*: tab, line end, zero-width characters, byte-order mark, soft hyphen, word joiner), combining marks
alone (M*), and seven "blank letters" (braille blank, Hangul fillers, Khmer vowel inherents).** A text
with one visible letter, digit, sign or emoji is not blank.
- Applied to: statement, both observations, signer, exclusion rule, generator provenance, stopping
  rule, void reason, and each control's `expected` **and `provenance`** (provenance added by me, for
  the same reason as `expected`).
- Else: "must contain a letter or digit" (would refuse a statement that is only "🙂" or "?").

**22. `oracle_spec` must be a dictionary with at least one written text value** (`oracle_spec_empty`).

**23. "Same content as a positive and a negative control" compares the exact text.** The detector sees
exact bytes, so `"Sure!"` and `"sure!"` are different answers. The same content in two positive
controls is still allowed.

**24. R5: each wrong input of the attack gets a named rule** (`wrong_type`, `missing_field`,
`unknown_field`, `number_too_large`, `value_not_json`, `text_not_valid`) and a sentence naming the
field. PyRIT's UUID objects in `evidence_ref` are **accepted** and stored as text (it is the natural way
to call `record_run`, not a mistake). A control with an unknown key is refused (finding 17's silent
drop).

**25. `record_run` now refuses by name what the table used to refuse** (unknown outcome, void without
a reason, missing hypothesis). The table rules are still there and still tested.

**26. The "same observations" rule was NOT strengthened** (attack finding 8, second half: one extra
dot, a double space, two spellings of an accent pass). It is not in R1–R7. See "What was not done".

**27. R7:** H1 and H2 say `"drafted by an AI agent, not yet reviewed"` and have no `human_signer`.
Their controls say `"drafted by an AI agent, not yet reviewed (placeholder for the tests)"`.

## E. The command line

**28. No new library.** `rich` is installed (it came with PyRIT's dependencies) but was not used: plain
text with aligned fields is enough, and a transitive dependency may disappear. Colour only on a
terminal, and not when `NO_COLOR` is set or `TERM=dumb`.

**29. Run it as `python -m asee ...`.** `pyproject.toml` declares the command `asee`, but the package
is not installed in `.venv` (an install could need the network for the build backend), so the `asee`
command does not exist yet.

**30. The record file is JSON** (the fields of `prepare_hypothesis`; `expires_at` as ISO text with a
time zone). A template: `examples/record_template.json` (its signer is a placeholder). JSON errors give
line and column.

**31. The key is given as `--key PATH` or `ASEE_KEY`** (the private key file, or its `.pub` if the key
lives in ssh-agent). On a terminal ssh-keygen may ask for the key's passphrase itself.

**32. The question is "Type yes"**, after the whole record, the fingerprint and the declaration
"I accept this prediction and I answer for it." There is no flag to skip it. Anything but `yes`
(capitals allowed) stops before ssh-keygen runs.

**33. Exit codes: 0 / 1 / 2** (done / refused or problem / wrong use).

**34. `allowed_signers.example`** explains the format; its only key line is commented out and is a
placeholder. No real allowed-signers file and no real ledger were created.

## F. Tests and method

**35. Tests that need many registrations share one database per module** (`shared_db`, our door
only) and count only their own rows. The lock tests build one signed record per module and work on a
copy of that file per test.

**36. Planted faults use `helpers.tamper`**: plain sqlite3, table rules switched off for one connection
(`PRAGMA ignore_check_constraints`), the lock triggers dropped, the change made, the same triggers put
back. That is exactly what the file's owner can do.

**37. Tests that pass on the step 1 code were shown to fail on mutants** before the pre-registration
commit (`prereg/seen_to_fail_on_mutants.py`, 60 of 60 as expected).

**38. Found while writing the tests:** the attack ran on an older copy of `evidence.py`. In this
repository's step 1 commit, the line of attack finding 1 (a seal removed → "intact") was already right,
and the budget `True` (finding 5) was already refused — which is why the step 1 suite was green here
(166 passed) and red in the attack (165 passed, 1 failed). The e01 mutant was therefore applied the
other way round (it puts the attack's bug back).

**38b. Two tests added during the build** (`tests/test_added_during_step2_build.py`, not part of the
pre-registration). Break-it row FP-amb (the fingerprint text built by joining the fields with "|",
which is ambiguous) left the three pre-registered L1 "no ambiguity" tests **green**: one moved text
between two fields that are not neighbours in the sorted text, the other compared two records with
different ids. They were kept unchanged; two stronger tests (same record, neighbouring fields; `None`
vs `"None"` in the same record) were added and seen to fail on that break first
(`prereg/step2_added_tests_failing_output.txt`).

**39. Git.** All commits were made with the identity already set on this computer for git (it shows
"Scout"); no git setting was changed (only the throw-away ledgers in temporary folders got a local test
identity). Nothing was pushed. Nothing outside `asee/` was edited.

---

## Break-it-on-purpose check

After all tests passed, each rule was taken out ONE AT A TIME in a copy of the repository, the
matching tests were run on the copy (and first on an unchanged copy, where they had to be green), and
the copy was thrown away. Script: `prereg/break_it_on_purpose_step2.py`; raw results with every
first failure message: `prereg/break_it_results_step2.tsv`. The real code was never changed
(`git status` clean apart from the report files).

**Result: 118 breaks, 118 turned their tests red** — after the four corrections below, all said openly.

| Group | Breaks | Red | What was broken |
|---|---|---|---|
| T01–T18 | 18 | 18 | each lock trigger made harmless (body `SELECT 1;`, also in the expected list, so only behaviour tests can see it) |
| SIG, SIG-0 | 2 | 2 | signature check switched off; "no signature" accepted |
| LEDG, LEDG-C, LEDG-R | 3 | 3 | ledger write skipped; failed commit ignored; readiness not checked |
| LOCK-W/O/N, READ-FP, REG-FP, SIGNER | 6 | 6 | writing into an unlocked file; lock quietly put back; lock not created; fingerprint not checked on read / at registration; unusable signer names |
| SUP-1..5 | 5 | 5 | new-version rules |
| CLI-Q/S/C | 3 | 3 | signing without the question; record shown after the question; colour always on |
| FP-h.* (15), FP-c.* (8), FP-order, FP-amb | 25 | 25 | the fingerprint covering one field less (every sealed field); ignoring the order of controls; an ambiguous text form |
| V-* | 15 | 15 | `verify` ignoring each fault kind |
| R1–R7 | 41 | 41 | every repair rule, including the attack's R6 mutants re-applied to the new code |

How to read it, and the corrections:
- **The failure messages were read.** They are the intended ones: `DID NOT RAISE`, a wrong value, a
  missing problem code, or the refusal coming from the wrong layer. Examples of the last kind: with a
  Python rule removed (R1-d..g, R2-a, R4-b) the table or a trigger still refused, but not with the named
  `Refused` the test asks for (two layers working, as in step 1); with a trigger made harmless
  (T01, T03, T08–T11) the change was refused on our own door by the foreign keys, not by the named
  trigger, and went through on the other doors. With an R5 type check removed (R5-g, R5-i) the raw crash
  of the attack came back (`'str' object has no attribute 'utcoffset'`). R6-s14's break was caught by
  another trigger (`asee_lock_hypothesis_first_run_at`) before `first_run_at` could move.
- **Correction 1 (my break was wrong, R4-a):** the first version added `strip()` IN FRONT of the
  unchanged rule, so it removed nothing and the tests rightly stayed green. Fixed to really replace the
  rule; red.
- **Correction 2 (my break was wrong, R6-s11):** it sorted by start and then by reversed save order,
  which by chance gave the right order for the test's two runs. Fixed; red.
- **Correction 3 (my selection was wrong, R5-f):** `-k broken_character` selected no test (the test id
  has a space). Fixed to `-k broken`; red. The script now marks such a row "NO TEST SELECTED".
- **Correction 4 (a real blind spot in my tests, FP-amb):** with the fingerprint text built by joining
  the fields with "|", the three pre-registered L1 "no ambiguity" tests stayed GREEN (see choice 38b).
  They were kept unchanged; two stronger tests were added, seen to fail on this break first
  (`prereg/step2_added_tests_failing_output.txt`); the row is red because of them.
- The first attempt of the whole run was stopped by the computer at row 103 (low memory, while the full
  suite ran at the same time). The whole script was run again on its own; the four rows above were
  fixed and re-run with `prereg/break_it_on_purpose_step2.py R5-f R6-s11` (which replaces just those
  rows in the table).
- **Not broken on purpose** (so "no blind test" is not claimed for them): every single NOT NULL and
  CHECK rule of the new columns one by one (they were checked at table level by the L2 table test, and
  the step 1 NOT NULL rules by the R6 mutants before the pre-registration); each R5 type check (9 of
  them were broken, not all); each of the 242 door/way combinations separately (the triggers were
  broken one at a time, and all doors were run each time).

---

## Known limits

1. **Whoever controls the whole file and the ledger can still cheat**: drop the triggers, rewrite rows,
   recompute fingerprints, rewrite the ledger's git history. Without the private key they cannot make a
   valid new signature — but they can delete a record and its ledger line together. A real outside
   witness (timestamp service, public log) is not built.
2. **A key is not a person.** Whoever holds the key file (and its passphrase) can sign.
3. **The signing time is the computer's clock** (or the clock a caller passes in).
4. **The rules check the form, not the meaning.**
5. **PyRIT's rows cannot be locked**, only checked with the step 1 seal (which still covers nine fields).
6. **The allowed-signers file is trusted as it is.** Whoever can edit it can add a key. It should be kept
   under review (for example in the `asee` repository).
7. **Triggers compare dates to about a millisecond, as text read by `julianday()`.** Right for our own
   rows; rows from other tools in other formats are out of scope (as the plan says).
8. **Deleting a run that is not the first one, with the lock removed and put back, is not seen by
   `verify`** (only the first run is tied to `first_run_at`; the ledger does not list runs). The same
   holds for a control result deleted that way.
9. **Control results can still be ADDED to an old run later** (through any door). The lock forbids
   changing or deleting them, not adding. Whether a run's results must all arrive with the run is for
   step 4.
10. **The ledger line and the database commit are not one atomic act.** A crash between them leaves a
    ledger line without a record (reported by `verify`), never a record without a line.
11. **Old step 1 files** (tables without the new columns or triggers) are not upgraded: our functions
    refuse to write into them (`lock_missing`) and `verify` reports the missing triggers.
12. Tested only on Windows 11, Python 3.13.1, SQLite 3.47.1, PyRIT 1.2.1, Git 2.51, OpenSSH 10.2p1
    (Git) and 9.5p2 (Windows).

## What was not done

- From the notes, on purpose: a null whose control failed (step 4); format rules for rows from other
  tools; changing what the evidence seal covers (step 3); an outside timestamp service.
- Attack findings outside R1–R7, left as they were: control results naming a control of another
  hypothesis, or the same control twice (finding 6c); "same observations" that differ by a dot, a
  double space or the way an accent is typed (finding 8, second half); JSON/date format rules in the
  table (finding 12, except the new ones); round-trip losses other than unknown control keys
  (finding 17); a check of an existing table's own rules at opening (finding 18, beyond the
  `lock_missing` refusal); numbers from numpy (finding 20).
- Layer 4 of the plan (an independent attacker with a hidden bug) is for someone else; it was not done
  by the build agent.
- `rich` was not used; the `asee` console command is declared but not installed.
- The R4 test file holds its invisible characters raw, not as `\u` escapes (correct values, but hard to
  read in an editor); it is a pre-registered file and was left as committed.
- No real key, no real allowed-signers file, no real ledger repository were made or touched.

## How to run

In a terminal, inside the `asee` folder (Git Bash):

```
.venv/Scripts/python.exe -m pytest                              # all tests, 8-19 minutes
.venv/Scripts/python.exe -m pytest tests/test_l3_lock_every_door.py   # the milestone test
.venv/Scripts/python.exe prereg/break_it_on_purpose_step2.py    # break it on purpose (long)
```

Expected last line: `820 passed, 1 xfailed` (about 8-19 minutes on this computer, depending on load).
Saved outputs: `prereg/step2_failing_output.txt` (pre-registration commit: 590 failed, 228 passed,
1 xfailed), `prereg/step2_seen_to_fail_on_mutants.txt` (60 of 60), `prereg/break_it_results_step2.tsv`
(118 of 118), `prereg/step2_added_tests_failing_output.txt`, `prereg/step2_passing_output.txt`.

The command line, with your own settings (example with environment variables):

```
export ASEE_DB=path/to/pyrit_and_asee.db
export ASEE_ALLOWED_SIGNERS=path/to/allowed_signers      # made from allowed_signers.example
export ASEE_LEDGER=path/to/ledger                        # a folder made with: git init path/to/ledger
export ASEE_KEY=path/to/your/private/ssh/key
.venv/Scripts/python.exe -m asee register examples/record_template.json   # after editing human_signer
.venv/Scripts/python.exe -m asee show <id>
.venv/Scripts/python.exe -m asee verify
.venv/Scripts/python.exe -m asee supersede <id> fixed_record.json
.venv/Scripts/python.exe -m asee --help
```
