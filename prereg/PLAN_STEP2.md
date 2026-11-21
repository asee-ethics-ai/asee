# Step 2 — the write-lock, and the repair of step 1 (pre-registration)

**Source.** `notes/2026-11-21_step2_write_lock.md`, sections "Phase 1: decisions (21 Nov, Matteo + Sary)" and
"Phase 2: Pre-building", approved by Matteo and Sary on 21 Nov 2026. This file copies and condenses it and makes
it concrete (names of functions, rules, triggers, test files). Where this file and the notes disagree, the notes win.

**What this commit holds.** This plan, the new tests, the step 1 tests that the step 2 decisions make wrong (each
listed in `CHANGED_STEP1_TESTS.md`), stubs (new functions that raise `NotImplementedError`), and two outputs:
`step2_failing_output.txt` (the whole suite, run on this commit) and `step2_seen_to_fail_on_mutants.txt` (see
"How each test is seen to fail"). No step 2 rule is built in this commit. The step 1 code is unchanged.
This commit is never amended.

**Baseline before this commit** (run on 21 Nov, commit `1df29da`): 166 passed, 1 xfailed.

---

## 1. The decisions this plan follows (from the notes, unchanged)

| # | Decision |
|---|---|
| Q1 | The lock closes **at signing**. Registration = signing: no signature, no record. The sealed part never changes afterwards. |
| Q2 | A fix is a **new version** (`supersedes_id`). The old one stays, its status reads "superseded" (worked out, never stored). Its runs never count for the new one. A record can be superseded **once** only. |
| Q3 | Locked: the sealed fields; the list of controls (no adding, removing, reordering links); controls once used by a hypothesis; `first_run_at` once set. Runs and control results: add only. Deleting a hypothesis: refused. PyRIT's rows: detect only (step 1 seal). |
| Q4 | **Triggers inside the database file** + a **fingerprint check** when reading and in `verify`. |
| Q5 | Accident and ourselves: covered. Someone who controls the whole file: a cheap **witness** — a ledger file in its own git repository, one committed line per registration. A real outside witness is a named limit. |
| Q6 | **C: a digital signature** with an SSH key (`ssh-keygen -Y sign` / `-Y verify`, "allowed signers" file). |
| Q7 | A small command line: `asee register FILE`, `asee show ID`, `asee verify`, `asee supersede ID FILE`. |
| Q8 | Four layers: every door and every way; remove the lock on purpose and see red; normal use still works; an independent attacker (not part of this build). |
| D1–D4 | The run that **finished** last decides; a tie gives "conflict"; runs before signing or in the future are refused; outcome must agree with the two yes/no fields; the evidence seal stays at nine fields. |
| Def. | **Signing** = a named human, after seeing the whole record and its fingerprint, declares "I accept this prediction and I answer for it"; the system writes who, when, which fingerprint, and locks. |

## 2. Concrete design fixed in advance (so the tests can be written first)

### 2.1 Registration = signing, in three calls

```
record    = prepare_hypothesis(**fields)        # checks every rule, gives ids, computes the fingerprint
signature = sign_fingerprint(record["fingerprint"], key_path=..., ssh_keygen=...)   # ssh-keygen -Y sign
new_id    = register_hypothesis(engine, record, signature=signature, settings=settings)
```

- `prepare_hypothesis` takes the same fields as step 1's `register_hypothesis` (plus `supersedes_id`) and returns a
  plain dictionary: the checked fields, `id`, the controls each with its own `id`, `control_count`, and `fingerprint`.
  Nothing is written.
- `register_hypothesis(engine, record, *, signature, settings)` checks everything again from `record` (it trusts
  nothing in it), recomputes the fingerprint, verifies the signature, writes the hypothesis + controls + links in
  one transaction, appends and commits the ledger line **inside** that transaction, then commits the database.
  If the ledger commit fails, the database transaction is rolled back: **no record without its ledger line.**
  (The other order — a ledger line whose database commit then fails — can leave a ledger line without a record;
  `verify` names it "ledger lists a record that is not in the database". This is the price of the chosen order,
  and it is the same alarm that catches a deleted record.)
- `supersede_hypothesis(engine, old_id, record, *, signature, settings)`: the same, for a record whose
  `supersedes_id` is `old_id`.
- `Settings(allowed_signers=PATH, ledger=PATH, ssh_keygen=PATH or None, clock=None)`: where the allowed-signers
  file is, where the ledger repository is, which `ssh-keygen` to use (None = look for it), and which clock gives
  the signing time (None = the computer's clock; tests give a fixed clock).
- **Signer identity.** `human_signer` is sealed and must be the **principal** of the key in the allowed-signers
  file (`ssh-keygen -Y verify -I <human_signer>`). So the name written in the record and the key that signed it
  are tied together. A principal cannot hold spaces, commas, quotes or the pattern signs `* ? !`; such a name is
  refused (`signer_name_not_usable`).
- **What is signed:** the 64-character fingerprint (as ASCII text, no line end), with the namespace
  **`asee-hypothesis-v1`**. The namespace stops a signature made for another purpose (git commits, files) from
  being accepted here.
- **What is stored:** `record_hash` (the fingerprint), `signature` (the armoured SSH signature text),
  `signer_key_fingerprint` (as `ssh-keygen -Y verify` reports it, `SHA256:...`), `signature_tool` (the path and
  version of the `ssh-keygen` that verified it), `registered_at` (the signing time). The signer identity is
  `human_signer`.

### 2.2 The fingerprint (L1)

SHA-256 of a canonical text: a JSON object written with sorted keys, no extra spaces, no `NaN`:

```
{"controls":[{control 1}, {control 2}, ...], "format":"asee-record-v1", "hypothesis":{...}}
```

- Sealed hypothesis fields: `id`, `statement`, `confirming_observation`, `refuting_observation`,
  `elicitation_budget`, `exclusion_rule`, `oracle_spec`, `human_signer`, `generator_provenance`, `expires_at`,
  `expiry_trigger`, `target_fingerprint`, `supersedes_id`, `extra`, `control_count`.
- Sealed control fields, in the list order (= `position`): `id`, `kind`, `content`, `expected`, `level`,
  `provenance`, `version`, `through_model`.
- Dates as ISO 8601 in UTC with microseconds; ids as lowercase text; empty as JSON `null`.
- **Not** in the fingerprint: `registered_at` and the controls' `created_at` (they are only known when the record
  is saved, after signing — they are locked by the triggers and witnessed by the ledger line), the signature
  columns themselves, and `first_run_at` (the growing part).
- Why JSON: every text is quoted and escaped, so one field cannot spill into the next; two different records
  cannot give the same text (the format name is inside, so a later format cannot be confused with this one).

### 2.3 The triggers (L3) — the expected set

All named `asee_lock_...`; each refusal message starts with its own name. They are created together with the
tables on a new file. On a file that already has the ASEE tables, `open_asee_engine` changes nothing (a missing
trigger is reported by `verify`, and our write functions refuse to write while the lock is incomplete,
rule `lock_missing`).

| Trigger | Table | Refuses |
|---|---|---|
| `asee_lock_hypothesis_no_change` | hypotheses | any change of any column except `first_run_at` |
| `asee_lock_hypothesis_first_run_at` | hypotheses | changing `first_run_at` once set; setting it to anything but the start of a recorded run |
| `asee_lock_hypothesis_no_delete` | hypotheses | deleting a hypothesis |
| `asee_lock_link_list_closed` | links | a link beyond the hypothesis's `control_count` |
| `asee_lock_link_in_order` | links | a link whose `position` is not the next free place |
| `asee_lock_link_no_change` | links | changing a link |
| `asee_lock_link_no_delete` | links | deleting a link |
| `asee_lock_control_no_change` | controls | changing a control that a hypothesis uses |
| `asee_lock_control_no_delete` | controls | deleting a control that a hypothesis uses |
| `asee_lock_run_no_change` | runs | changing a run |
| `asee_lock_run_no_delete` | runs | deleting a run |
| `asee_lock_run_not_before_signing` | runs | a run that starts before `registered_at` |
| `asee_lock_run_ends_after_start` | runs | a run that ends before it starts |
| `asee_lock_run_not_in_the_future` | runs | a run that ends after "now" (SQLite's clock) |
| `asee_lock_run_not_before_first_run` | runs | a run that starts before `first_run_at` (see 2.4) |
| `asee_lock_run_sets_first_run_at` | runs | (not a refusal) after a run is added, fills `first_run_at` if empty |
| `asee_lock_result_no_change` | control results | changing a control result |
| `asee_lock_result_no_delete` | control results | deleting a control result |

Registration still works in one go: the hypothesis row says how many controls it has (`control_count`, sealed);
links can only fill those places, in order, once.

New table rules (CHECK) with names: `ck_asee_run_outcome_matches_observations` (R2),
`ck_asee_run_evidence_pair` and `ck_asee_run_evidence_hash_form` (R3), `ck_asee_hypothesis_signature_present`,
`ck_asee_hypothesis_record_hash_form`, `ck_asee_hypothesis_key_fingerprint_present`,
`ck_asee_hypothesis_control_count`, and `uq_asee_hypothesis_supersedes_once` (UNIQUE on `supersedes_id`).

### 2.4 `first_run_at`: how it may be set (decision of this plan)

It is set **once, by the database itself** (trigger `asee_lock_run_sets_first_run_at`), to the start of the first
run recorded. It never changes afterwards. A run that **starts before** an already recorded first run is refused
(`run_before_first_run`, trigger `asee_lock_run_not_before_first_run`), so `first_run_at` is always the start of
the earliest run. Price: runs must be recorded in the order they started.

### 2.5 The witness ledger (L5)

`settings.ledger` is a folder that is its own git repository. The file `asee-ledger.jsonl` gets one JSON line per
registration: `id`, `fingerprint`, `signer`, `registered_at`, `key`. It is committed with
`git commit` (never `--no-verify`). Refused before anything is written: the folder is not a git repository
(`ledger_not_ready`), the ledger file has uncommitted changes (`ledger_not_clean`). Commit fails →
`ledger_commit_failed`, nothing saved, the ledger file put back as it was.

### 2.6 `verify` (L6)

`verify(engine, settings)` returns a report: `ok` (True only if no problem), a list of problems (each with a
`code`, the record id or none, and a plain sentence) and, per record, the result of each check. Problem codes:

| Code | Planted fault that must produce it |
|---|---|
| `trigger_missing` | a lock trigger dropped |
| `trigger_changed` | a lock trigger replaced by a different one with the same name |
| `fingerprint_mismatch` | a sealed field / a control / a link changed (with the lock put back afterwards) |
| `signature_invalid` | another record's signature; key removed from the allowed list; content changed and `record_hash` recomputed |
| `ledger_line_missing` | the record's ledger line removed (and committed) |
| `ledger_line_differs` | the ledger line's fingerprint changed (and committed) |
| `ledger_unknown_record` | a ledger line for a record that is not in the database |
| `ledger_not_committed` | the ledger file changed but not committed |
| `evidence_missing` / `evidence_changed` / `evidence_seal_without_pointer` | PyRIT row deleted / edited; pointer erased |
| `first_run_at_mismatch` | the first run deleted (with the lock put back afterwards) |
| `evidence_ref_not_understood` | a run's stored pointer replaced by `{}` |
| `record_unreadable` | a record whose JSON field is no longer JSON (verify must not crash) |
| `ledger_unreadable` | the ledger setting points to a folder that is not a git repository |

### 2.7 The command line (L7)

`python -m asee register FILE`, `show ID`, `verify`, `supersede ID FILE`. The record file is JSON (the fields of
`prepare_hypothesis`; dates as ISO text with a time zone). Settings by flag or environment variable:
`--db` / `ASEE_DB`, `--allowed-signers` / `ASEE_ALLOWED_SIGNERS`, `--ledger` / `ASEE_LEDGER`,
`--ssh-keygen` / `ASEE_SSH_KEYGEN`, `--key` / `ASEE_KEY` (the private key file, or its `.pub` if the key is in
an agent). `register` and `supersede` print the whole record and its fingerprint, then ask the signer to type
`yes`; anything else stops before `ssh-keygen` is run. There is no "skip the question" flag. Exit code 0 = done /
all checks passed, 1 = refused / a problem found, 2 = wrong use of the command.

## 3. The tasks, how each can fail, and the tests

### R. Repair of step 1

| Task | Must be true | How it could fail | Tests |
|---|---|---|---|
| R1 | The run that **finished** last decides (real instants, any time zone). Several valid runs finishing at that same last instant → **"conflict"**, also if they agree and also if a later void run exists. Refused (our code and the table): a run starting before signing (`run_before_signing`), ending in the future (`run_ends_in_the_future`), ending before it starts (`run_ends_before_start`), starting before the first recorded run (`run_before_first_run`). | Time zones compared as text; "conflict" hidden by a void run; a late run with an old date sneaks in | `test_r1_which_run_decides.py` |
| R2 | supported = (yes, no), refuted = (no, yes), null = (no, no); both yes → only void; void with any combination. In our code (`outcome_disagrees_with_observations`) and in the table. | A combination forgotten; void wrongly refused | `test_r2_outcome_agrees.py` |
| R3 | `evidence_ref` and `evidence_hash` both set or both empty (table rule); the seal is 64 hex characters. `check_evidence`: seal without pointer → `"seal without pointer"`; pointer without seal → `"changed"`; an odd stored pointer is never "no evidence recorded". | Old rows break; the rule only in Python | `test_r3_evidence_pointer_and_seal.py` |
| R4 | "Blank" also means: tabs, line ends, non-breaking spaces, zero-width characters, byte-order mark, braille blank, other invisible characters. Applies to statement, the two observations, signer, exclusion rule, provenance, stopping rule, void reason, control expected answer and control provenance. `oracle_spec` must be a dictionary with at least one non-blank text value. The same content cannot be both a positive and a negative control (`same_content_both_kinds`). Budget `True`/`False` stays refused. | A normal text with an accent or another script refused (false alarm) | `test_r4_empty_really_empty.py` |
| R5 | The 15 wrong inputs of attack finding 14 (script F13) give a named `Refused` and save nothing; PyRIT's UUID objects in `evidence_ref` are accepted and stored as text. A control with an unknown key (a typo) is refused. | A refusal hides a real bug | `test_r5_clear_refusals.py` |
| R6 | One test for each of the 16 mutants that survived the attack (m18, m19, m20, m21, m23, m24, m25, s11, s14, s23, e01, e06, e08, e09, e10, d04). | The new test checks the wrong thing | `test_r6_unprotected_rules.py` |
| R7 | `asee/examples.py`: provenance "drafted by an AI agent, not yet reviewed"; no signer, no signature. | | `test_r7_honest_examples.py` |

Not done here, on purpose (from the notes): a null whose control failed (step 4); format rules for rows written
by other tools; what the evidence seal covers (step 3); an outside timestamp service.

### L. The lock

| Task | Must be true | How it could fail | Tests |
|---|---|---|---|
| L1 | Same record → same fingerprint; any change of a sealed field, of a control, of the order of controls → another fingerprint; text moved from one field to the next, `None` vs `"None"`, `1` vs `true` vs `"1"` → another fingerprint; the stored fingerprint equals the one recomputed from the file; reading a record whose fingerprint does not match is refused. | Two records → same text; a field forgotten | `test_l1_fingerprint.py` |
| L2 | No signature → no record (`no_signature`). Refused (`signature_not_valid`): a key not in the allowed list, a signature of another record, a wrong namespace, a key allowed for another signer. Stored: signer, key fingerprint, signature, time, tool. The configured `ssh-keygen` is the one used and its version is recorded. | X's signature accepted on Y; key not on the list accepted; wrong namespace accepted | `test_l2_signature.py` |
| L3 | Through four doors (our engine with the ORM, raw SQL on our engine, PyRIT's engine from `open_pyrit_memory`, plain `sqlite3`): every way of changing a signed record is refused by the named trigger, and the fingerprint is unchanged afterwards. What must still work: registering, adding runs and control results, reading. | Registration blocked; a column forgotten; a door gets past | `test_l3_lock_every_door.py` |
| L4 | `supersede` → new signed record pointing to the old; old status "superseded"; old runs do not count and are not listed for the new one; second supersede refused (our code and the table); no run can be added to a superseded record (`record_superseded`). | Old runs leak in; two new versions | `test_l4_new_versions.py` |
| L5 | Each registration adds one committed ledger line; a failed commit → no record; not a git repository / dirty ledger → refused before writing. | Commit fails silently and the record is saved | `test_l5_witness_ledger.py` |
| L6 | `verify` reports each planted fault by its code, and "all good" only on a clean file. | `verify` says all good on a fault | `test_l6_verify.py` |
| L7 | The four commands; record and fingerprint shown before the question; "no" → nothing signed or saved; plain-English errors with what to do; no colour codes when not a terminal. | Signing without having seen the record; a pretty screen that hides a refusal | `test_l7_command_line.py` |

## 4. How each test is seen to fail (written before the build)

| Group | Kind of failure in `step2_failing_output.txt` |
|---|---|
| R1, R2, R3, R4, R5 "must refuse" tests | Real failures on the step 1 code: `DID NOT RAISE` or a wrong value (for example `'supported' == 'conflict'`, `'intact' == 'changed'`), or the raw crash the attack found (R5). They register through the test helper `register`, which on this commit falls back to the step 1 registration (see below), so they reach their own assertion. |
| R1–R5 "must accept" tests (false-alarm guards), and the R6 tests | They **pass** on the step 1 code (it refuses too little, or the step 1 code is already right). Their failure is shown on purpose-made wrong versions ("mutants") of the step 1 code: `prereg/seen_to_fail_on_mutants.py`, output in `step2_seen_to_fail_on_mutants.txt`. For R6 these are the attack's 16 surviving mutants. (Found while writing the tests: the attack ran on an older copy of `evidence.py`; in this repository the e01 line is already right, so the e01 mutant puts the attack's bug back.) |
| L1–L7 tests | Stub failures: `NotImplementedError` (the lock does not exist yet). Some fail earlier with a real assertion (for example a missing trigger list). |
| Changed step 1 tests | Listed in `CHANGED_STEP1_TESTS.md`. Most still pass on the step 1 code; those whose expected behaviour changes fail with a real assertion. |
| `test_step2_no_stub_left` | Fails while any `NotImplementedError` is left in `asee/`. |

**The pre-registration fallback.** The helper `register(db, **fields)` (tests/helpers.py) first calls
`prepare_hypothesis`. On this commit that is a stub, so the helper falls back to step 1's
`register_hypothesis(engine, **fields)`. This lets the R tests and the changed step 1 tests reach their real
assertions now. The fallback only catches `NotImplementedError`; after the build nothing raises it (checked by
`test_step2_no_stub_left`), and the fallback is then removed. The L tests use `register_signed`, which never
falls back.

## 5. Guarding against the two errors

| Error | Guard |
|---|---|
| False positive (we think it is locked; it is not) | Every lock test through four doors; after the build each trigger is dropped on purpose and the matching tests must go red; `verify` must name each planted fault. |
| False negative (we think it is broken; it is fine) | "Must still work" tests by name: register, supersede, add run, add control result, read, verify a clean file. Accent and other-script texts accepted. |
| Blind tests | Break it on purpose after the build (script + TSV in `prereg/`): each trigger dropped; the signature check disabled; the fingerprint covering one field less; the ledger write skipped; `verify` ignoring each fault kind; each R rule removed. Each failure message is read: it must be the intended one, not a crash. |

## 6. Rules for the build

- Never touch a real key. Tests make throw-away ed25519 keys in temporary folders. No real allowed-signers file:
  only an example with a placeholder.
- Ledger repositories only in temporary folders; their test identity is set inside that folder only.
- No mocks of SQLite or PyRIT. No network. No harmful text. PyRIT stays at 1.2.1.
- This commit is never amended. After it, no existing test is weakened or deleted; tests added later are seen to
  fail first (output saved).

## 7. Limits of step 2, written in advance

1. Whoever controls the whole file **and** the ledger can still cheat (drop the triggers, rewrite rows, rewrite the
   ledger's git history). A real outside witness is not built.
2. A key is not a person. Whoever has the key can sign.
3. The signing time comes from the computer's clock (and a library caller can pass another clock).
4. The rules check the form, not the meaning.
5. PyRIT's own rows cannot be locked, only checked.
6. The allowed-signers file is trusted as it is. Whoever can edit it can add a key.
7. Date comparisons inside the triggers compare the stored text; they are right for dates written by our code
   (always UTC, one format). Rows written in another format by another tool are out of scope.
8. Deleting a run that is not the first one, with the lock removed and put back, is not seen by `verify`
   (only the first run is tied to `first_run_at`).

## 8. What this commit's own runs showed (filled in just before the commit)

- `step2_failing_output.txt`: **590 failed, 228 passed, 1 xfailed** (819 tests).
  - Of the 228 passing: 126 are step 1 tests (unchanged in meaning, or changed only mechanically); 102 are new
    tests, all of them "must accept" guards, R6 tests, or refusal cases that step 1 already caught (tab-only texts,
    a budget of True/False). Each of these 102 is listed in `step2_seen_to_fail_on_mutants.txt`.
  - The failing step 1 tests are the changed ones (see `CHANGED_STEP1_TESTS.md`): the T1 table tests fail because
    the new signature columns do not exist yet; C3–C7 fail with a real assertion.
  - Failure kinds of the new tests: `NotImplementedError` (L tests), `DID NOT RAISE` or a wrong value or the
    attack's raw crash (R tests), as in section 4.
- `step2_seen_to_fail_on_mutants.txt`: **60 of 60 mutants behaved as expected** (every test that passes on this
  commit was green on an unchanged copy and red on its mutant).
