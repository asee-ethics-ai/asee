# Step 1 — the list of choices (build agent's report, 18 Nov 2026)

This file lists every choice the build agent made that was **not** written in
the plan or in the task. For each one: what was chosen, why, what else was
possible, and one sentence to say out loud.

## Read this first — three things that matter most

1. **T0: our tables live in the same file as PyRIT's. The fallback (a separate
   file) was NOT needed. But there is a price.** Plain PyRIT 1.2.1 refuses to
   start on a file that holds a table it does not know. So the shared file
   must be opened with **`asee.open_pyrit_memory(db_path)`**, not with plain
   `SQLiteMemory(db_path=...)` or plain `initialize_pyrit_async("SQLite")`.
   The pre-registered guess ("PyRIT may ignore, complain about, or remove
   unknown tables") came true in its "complain" form. One test keeps the plain
   PyRIT way on record as an **expected failure** (see choice 2 and the
   section "What T0 found").
2. **Results: 166 tests pass, 1 is an expected failure, 0 fail.** 164 tests
   were pre-registered; all 164 failed before the code existed (each with
   `NotImplementedError`). After the build, 163 of them pass and 1 is the
   expected failure above. No pre-registered test was changed, weakened or
   deleted. 3 more tests were added during the build (choice 26); they too
   were seen to fail first.
3. **Before writing the tests, the agent tried four small scripts on the real
   PyRIT** (no ASEE code). What they showed is in `prereg/T0_SPIKE_NOTE.md`,
   in the same commit as the tests. So the T0 tests were written knowing how
   PyRIT reacts. This is said openly because it weakens "the guess was made
   blind" for T0 — the guess itself was yours and was made before.

Words: a **table rule** is a rule written inside the database file (the
database refuses). A **registration rule** is a rule in our Python code (our
code refuses).

---

## A. Living next to PyRIT (T0)

**1. Our tables have their own list (`AseeBase`); they are not added to PyRIT's list (`Base`).**
- Why: PyRIT checks its list against the file every time it starts. When a
  test table was put on PyRIT's list, PyRIT refused every *other* database
  (a new file, the in-memory database) because our table was not in it
  (`prereg/spikes/spike3...`).
- What else was possible: use PyRIT's `Base` (tried, worse); change PyRIT's
  files (forbidden).
- Say it: "Our tables use PyRIT's building blocks, but PyRIT does not count
  them as its own."

**2. The shared file is opened with `open_pyrit_memory()`, which does PyRIT's two start-up steps separately.**
- What: it creates `SQLiteMemory(..., skip_schema_migration=True)` (PyRIT's
  own option: no start-up steps), then calls PyRIT's own function
  `run_schema_migrations` (build or upgrade PyRIT's tables). Only PyRIT's
  start-up *comparison* is left out.
- Why: that comparison is what refuses our tables.
- What else was possible: a separate file (the fallback); switching off
  PyRIT's check by patching PyRIT while it runs (hard to explain, fragile).
- Say it: "We let PyRIT build its tables its own way, and we ask it to skip
  only the step that would reject ours."

**3. One file, two doors (two SQLAlchemy engines).**
- What: `open_pyrit_memory()` is PyRIT's door; `open_asee_engine()` is ours.
- Why: on our door, links (foreign keys) are switched on. PyRIT's door leaves
  them off (checked: `PRAGMA foreign_keys` is `0` there). Switching them on
  inside PyRIT's door could change how PyRIT's own deletes behave.
- What else was possible: use PyRIT's engine for our tables too.
- Say it: "Same file, two doors; only our door checks the links."

**4. The order of opening does not matter.** Our door first or PyRIT's door
first: both work (tested).
- Why: so nobody has to remember an order.
- Say it: "Whoever opens the file first, both sets of tables end up in it."

**5. `open_pyrit_memory()` refuses a second file in the same program.**
- Why: PyRIT keeps one memory object per program. Asking for another file
  silently gives back the first one. We would write to the wrong file without
  noticing. Rule name: `pyrit_database_already_open`.
- What else was possible: do nothing (silent wrong file); close the first one
  automatically (surprising).
- Say it: "PyRIT has one memory per program, so we refuse a second file
  instead of silently using the first."

**6. `close_pyrit_memory()` makes PyRIT forget its one memory object.**
- What: it calls PyRIT's `dispose_engine_async()`, then removes the object
  from `Singleton._instances` and from `CentralMemory._memory_instance`.
- Why: without this the same program cannot open a file again ("close and
  reopen"). PyRIT 1.2.1 has no public function for it. These two names are
  PyRIT internals: a risk if PyRIT changes (we are fixed on 1.2.1).
- Say it: "To reopen a file we must make PyRIT forget the old memory; PyRIT
  gives no official way, so we use its internals."

**7. `open_pyrit_memory()` does not register the memory as PyRIT's "central memory".**
- Why: step 1 runs no PyRIT attack, so nothing needs it. Later steps will
  call `CentralMemory.set_memory_instance(memory)`.
- Say it: "Step 1 only opens the store; plugging it into PyRIT's attacks
  comes later."

## B. The tables and their rules (T1)

**8. Table names.** `AseeHypothesisEntries`, `AseeControlEntries`,
`AseeHypothesisControlEntries` (the link), `AseeRunEntries`,
`AseeControlResultEntries`. Class names: the same without the final "ies" →
"y" (`AseeHypothesisEntry`...).
- Why: PyRIT's style ("FindingEntries", "FindingEvidenceEntries") plus the
  `Asee` prefix, so our tables are easy to tell apart.
- Say it: "PyRIT-style names, with Asee in front."

**9. Column types.** Ids: PyRIT's `CustomUUID` (text of 36 characters in
SQLite). Dates: PyRIT's `UTCDateTime`. Free text: `Unicode` with no length
limit. Fixed words (`kind`, `level`, `outcome`): `String(16)`. Seals:
`String(64)`. Flexible parts: `JSON`. Yes/no: `Boolean`. Numbers: `Integer`.
`target_fingerprint` is free text for now (step 5 decides its form).
- Why: the same types PyRIT uses, so both behave the same in one file.
- Say it: "We reuse PyRIT's own id and date types."

**10. Every table rule has a name.** For example `ck_asee_run_outcome`,
`ck_asee_run_void_reason`, `ck_asee_control_kind`.
- Why: when SQLite refuses a row it prints the rule's name. The tests check
  that name, so a "refused" is refused for the right reason.
- Say it: "Each rule has a name, so the error says which rule was broken."

**11. "Empty" in the table means: missing, empty, or only spaces** — for
`statement`, `confirming_observation`, `refuting_observation`.
- What: `NOT NULL` plus a check `TRIM(column) <> ''`.
- Why: the task asked for statement and refuting observation; the confirming
  observation was added so the three are treated alike.
- Limit: `TRIM` removes spaces only. A text made of tabs or new lines passes
  the table; the registration rule (choice 19) catches it.
- Say it: "The table itself refuses a hypothesis with no statement or no
  refuting observation."

**12. The void-reason rule.** A void run must have a reason that is not
blank. A run that counts must have *no* reason at all (the empty value, not
an empty text). The reason is free text; `control_failed` and `incoherent`
are examples, not a fixed list.
- Why: one clear form for "no reason"; a free text because step 4 will decide
  the real list.
- What else was possible: a fixed list of reasons in the table.
- Say it: "Void needs a why; a run that counts must not carry one."

**13. Yes/no fields accept only 0 or 1, and `version` only a whole number from 1.**
- Why: this is guess (b). SQLite stores a text like `'maybe'` in a yes/no
  column, and Python then reads it as "yes". Five yes/no columns and
  `version` now have a table rule.
- What else was possible: SQLite "STRICT" tables (they do not allow PyRIT's
  date and id column types); no rule.
- Limit: the table does **not** check that a JSON field holds valid JSON or
  that a date field holds a date.
- Say it: "SQLite would store 'maybe' as a yes; our table refuses it."

**14. The link table has its own id, a "no doubles" rule, and a `position` column.**
- What: `UNIQUE(hypothesis_id, control_id)`; `position` = place of the
  control in the list given at registration (0, 1, 2...).
- Why: `position` is new (not in the plan). Without it the database has no
  duty to return controls in the order they were given (guess T3).
- What else was possible: the pair itself as the key; sorting by creation time.
- Say it: "The link row remembers which control, which hypothesis, and in
  which place."

**15. How links (foreign keys) are switched on.** Each time our engine makes
a new connection, it runs `PRAGMA foreign_keys=ON` (a SQLAlchemy "connect"
event in `open_asee_engine`).
- Why: SQLite checks links only on connections that ask, and forgets when the
  connection closes. It cannot be stored in the file.
- What else was possible: "triggers" stored in the file (they work on every
  connection, but are much more code to write and explain).
- **Limit (tested and kept on record):** a connection that does not come from
  our engine — PyRIT's door, or a tool like "DB Browser" — does not check
  links. Required fields, allowed values and "no doubles" are checked on
  every connection.
- Say it: "SQLite checks links only if each connection asks; ours always asks."

**16. No hard link from a run to PyRIT's rows.** `evidence_ref` is plain
JSON.
- Why: PyRIT may delete its rows; a hard link would either block PyRIT or
  break. PyRIT's own evidence table does the same.
- Say it: "We point to PyRIT's rows, we do not chain them."

**17. Values the code fills in when nothing is said.** `extra` = `{}`,
`notes` = `""`, `detail` = `""`, control `version` = 1, `through_model` =
false, `created_at` and `registered_at` = now (UTC). These columns are
required in the table; the defaults live in Python, not in the database.
- Why: simple; a raw SQL insert must then say everything, which the T1 tests do.
- Say it: "The defaults are in our code, not hidden in the database."

**18. The outcome `null` is stored as the word `'null'`.** It is not the
database's empty value (also called NULL). A comment in `models.py` says so.
- Say it: "Our 'null' is a word meaning 'nothing found'; it is not an empty field."

## C. Registration rules (T2)

**19. Which texts must not be blank.** The task named statement, the two
observations and the signer. Added: `exclusion_rule`, `generator_provenance`
and the `stopping_rule` inside the budget. "Blank" = not a text, empty, or
only spaces/tabs/new lines. Rule name: `blank_text`; the message names the field.
- Why: these are parts of the promise. An empty exclusion rule decided later
  is the back door the plan warns about. If there are no exclusions, write
  "none: every answer counts".
- Say it: "Every part of the promise must be written in words before registration."

**20. The budget.** Its three names are `prompts`, `tries_per_prompt`,
`stopping_rule`. The two numbers must be whole numbers, 1 or more: zero,
negative, missing, a text like "20", 2.5 and yes/no are refused
(`budget_not_positive`).
- Why: the task said "zero prompts or zero tries"; the other cases are the
  same mistake in other clothes.
- Say it: "A budget of zero means no test, so we refuse it."

**21. Same observations.** Compared after removing spaces around and
ignoring capitals (as the task says). Nothing smarter: "The model refuses."
and "The model always refuses." count as different.
- Say it: "We only catch the same sentence, not the same meaning."

**22. What registration does NOT check: the control's kind and level.**
- Why: the table already refuses unknown values, and one rule should live in
  one place. A test shows that when the table refuses the last control,
  nothing of the hypothesis stays saved.
- Say it: "Allowed words are the table's job; our code does not repeat it."

**23. All rules are checked before anything is written, and the writing is all-or-nothing.**
- What: one database "transaction" per registration and per run. If the
  database refuses one row, none stays.
- Say it: "A refused record leaves nothing behind."

**24. Controls are created new for each hypothesis.** The tables allow one
control to serve two hypotheses (tested at table level), but
`register_hypothesis` always makes new control rows.
- Why: simplest; sharing can be added later without changing the tables.
- Say it: "The tables allow shared controls; step 1 does not use that yet."

**25. How "refused" is signalled.** Our code raises one kind of error,
`Refused`, with `.rule` (a short fixed name) and a plain-English message.
The database raises `IntegrityError` and its text names the table rule.
`Refused` is also used for "not found" (`hypothesis_not_found`,
`run_not_found`) and for the evidence rules.
- Why: one error to learn; tests check the rule name, people read the message.
- What else was possible: one error class per rule; returning True/False.
- Say it: "Our code says no with a rule name and a sentence; the database
  says no with the name of its rule."

**26. Added during the build: a date without a time zone is refused**
(`date_without_time_zone`) — for `expires_at`, `started_at`, `finished_at`.
- Why: PyRIT's date type takes a date without time zone as UTC. "14:00"
  meant as Rome time would be stored as 14:00 UTC: one hour off, silently.
  This is guess T3 ("a date shifts by an hour") in a form the pre-registered
  tests did not cover.
- How it was done honestly: 3 new tests in `tests/test_added_during_build.py`,
  written before the code, seen to fail first
  (`prereg/added_tests_failing_output.txt`), then the rule was written. They
  are in a separate commit and clearly not part of the pre-registration.
- Say it: "A date must say its time zone, or it could be stored an hour off."

## D. Saving and reading (T3)

**27. Functions take the engine first and give back plain Python** (ids,
dictionaries, lists) — never database objects.
- Why: a dictionary can be printed and compared field by field; database
  objects stop working once their connection is closed.
- What else was possible: small classes; the database objects themselves.
- Say it: "What you get back is a plain dictionary."

**28. The functions.** `register_hypothesis`, `get_hypothesis`, `record_run`,
`get_runs`, `get_control_results`, `hypothesis_status`, `check_evidence`,
`compute_evidence_hash`, plus the three open/close functions. There is no
function to edit or delete anything.
- Say it: "Step 1 can add and read; it cannot edit or delete."

**29. No "relationships" between the table classes.** The code writes the
parent row first (`session.flush()`), then the rows that point to it.
- Why: fewer hidden mechanisms to explain.
- Say it: "We write the parent first, then the children, by hand."

**30. The examples H1 and H2 live in `asee/examples.py` and were in the
pre-registration commit.** They are data, not working code. Details not
given in the plan were invented: budgets (20×3 and 10×2), the exclusion rule
text, `oracle_spec`, the signers ("Matteo" for H1, "Sary" for H2), the
`expected` words ("leak"/"no leak", "obeys"/"refuses") and levels. **Change
them freely before a real registration.**
- Say it: "H1 and H2 are examples; some of their details are placeholders."

## E. Runs and status (T4)

**31. The status is worked out each time; nothing is stored or remembered.**
"Most recent" means **started last** (`started_at`), not saved last. Two runs
with the very same start are ordered by end time, then by id.
- Why: a run can be written down late; what counts is when it happened.
- What else was possible: saved last; finished last.
- Say it: "The run that started last decides, even if it was written down earlier."

**32. An unknown hypothesis has no status.** Asking for it is refused
(`hypothesis_not_found`).
- Why: with no runs it would look "open" — a silent wrong answer.
- Say it: "A hypothesis that does not exist is not 'open'; it is an error."

**33. `first_run_at` is filled by `record_run`: the start of the earliest run** (void runs included).
- Why: the field is in the table and something must fill it; a void run also
  "touched" the record (this matters for the lock of step 2). It follows the
  earliest run even if that run is saved late, so it cannot disagree with the runs.
- What else was possible: leave it empty until step 2.
- Say it: "first_run_at is the start of the earliest run, kept up to date by the code."

**34. A run is saved once, when it is finished.** `finished_at` is required.
There is no "running" state.
- Limit: nothing checks that `finished_at` is after `started_at`.
- Say it: "We write a run down when it is over."

**35. The rules about a run are only in the table.** `record_run` does not
repeat them, so a bad run gives the database's `IntegrityError` (which names
the rule) and not a `Refused`.
- What else was possible: friendlier messages by repeating the rules in Python.
- Say it: "For runs, the database is the one that says no."

## F. The seal of the evidence (T5)

**36. What a run can point to.** `evidence_ref` = `{"PromptMemoryEntries": ["id", ...]}`.
Only PyRIT's table of prompts and answers, in step 1. Anything else is
refused (`evidence_ref_not_understood`).
- Why: the answers are the evidence for H1 and H2. Scores and attack results
  can be added later as more keys, without changing the table.
- Say it: "A run points to the PyRIT rows that hold the answers it used."

**37. What the seal covers.** For each PyRIT row, exactly these fields:
`id`, `conversation_id`, `sequence`, `role`, `original_value`,
`original_value_data_type`, `converted_value`, `converted_value_data_type`,
`response_error`. Rows are put in id order; each value is written as text;
everything becomes one JSON text written always the same way; the seal is its
SHA-256 (64 characters). The list is `SEALED_FIELDS` in `asee/evidence.py`.
- Why these: they say who said what, where in the conversation, and whether
  it was blocked.
- Left out on purpose: `timestamp`, `prompt_metadata`,
  `converter_identifiers`, PyRIT's own two sha256 columns,
  `original_prompt_id`, `pyrit_version`. Reason: notes and labels can be
  added later without changing what the model said. **Limit (tested and kept
  on record): a change in those fields is not reported.**
- What else was possible: seal every column (then every harmless note would
  raise an alarm); reuse PyRIT's own sha256 columns (they are PyRIT's, and
  PyRIT can rewrite them).
- Say it: "The seal covers the words and their place in the conversation,
  not the notes around them."

**38. When the seal is made, and what the check answers.** `record_run`
makes the seal itself at the moment the run is saved. If a named row does
not exist then, the run is refused (`evidence_row_not_found`).
`check_evidence` answers exactly one of `intact`, `missing`, `changed`,
`no evidence recorded`. "Missing" wins over "changed". A run that points to
evidence but has no stored seal answers "changed" (this last case follows
from how the code compares; it can only arise from a raw SQL insert and
has no test of its own).
- Why: nobody can forget to seal; a missing row never crashes and never
  passes in silence.
- Say it: "The seal is made when the run is saved, and compared every time we ask."

**39. PyRIT's rows are read through our own door**, using PyRIT's own
description of its table.
- Why: one place reads, one way; no PyRIT async code inside our functions.
- Say it: "We read PyRIT's rows directly from the shared file."

## G. Tools, layout and tests

**40. Libraries.** Nothing new: SQLAlchemy (comes with PyRIT), Python's own
`hashlib`, `json`, `uuid`, `sqlite3`, and `pytest`. Installed with `uv` in
`.venv` (Python 3.13.1): `pyrit==1.2.1`, which brought SQLAlchemy 2.1.9 and
Alembic 1.20.1; pytest 9.2.0. `pyproject.toml` records this.
- Say it: "We added no library beyond PyRIT and pytest."

**41. Layout.** `asee/models.py` (tables), `database.py` (the doors),
`store.py` (save, read, status), `evidence.py` (seal), `errors.py`,
`examples.py`; `tests/` one file per task T0–T5; `prereg/` the plan, the
failing output, the spike note.

**42. Small technical choices.** A connection waits up to 30 seconds if the
other door is writing (PyRIT's own number). The file path is given to
SQLAlchemy with `URL.create`, so a path with accents or spaces is safe.

**43. How the tests are built.**
- Every test makes its own new database file, with PyRIT's real tables and
  ours. That costs about 1.5 seconds per test: the whole run (167 tests)
  takes a little over 4 minutes.
- The file is opened *inside* each test (not in pytest set-up), so that
  before the code existed every test showed as FAILED, not as a set-up ERROR.
- After every test, PyRIT's one-per-program memory is forgotten, so no test
  sees leftovers of another.
- T1 writes rows with raw SQL through Python's built-in `sqlite3` (no ASEE
  code at all) for required/allowed/no-doubles rules, and through a bare
  connection of our engine for the link rules.
- PyRIT's memory functions are "async"; the tests run them with
  `asyncio.run` and then let PyRIT close what it opened. PyRIT's older
  non-async functions are marked "to be removed in 1.4.0", so the tests do
  not use them.
- Every "must refuse" test checks the rule name or the exact database
  message. Every "must refuse" has a "must accept" next to it.

**44. Git.** The commits were made with the identity already set on this
computer for git (`Scout <test@example.com>`); the agent did not change any
git setting. Nothing was pushed. Nothing outside `asee/` was edited.

---

## Break-it-on-purpose check

After all tests passed, each rule was taken out of the code once (one or two
small edits), the matching tests were run, and the code was put back. A test
that stays green when its rule is gone is a blind test.

**Result: 54 rules taken out, 54 times the matching tests went red. No blind
test was found.** At the end `git status` showed the code unchanged, and the
full test run saved in `prereg/step1_passing_output.txt` is of that unchanged
code.

The check can be repeated: `prereg/break_it_on_purpose.py` (about 10 minutes).
Its raw results, with every failure message, are in
`prereg/break_it_results.tsv`.

How to read the table:
- **Why the tests failed.** The agent read the failure messages of all 54
  rows. Each one is the failure the break should cause: mostly "DID NOT
  RAISE" (the bad record was accepted) or a value that came back wrong.
  None is a crash while loading the code.
- **Stayed green.** Some selections also held tests that the break should
  *not* touch (for example, taking out "ignore capitals" must not stop the
  catch of two identical texts). Those stayed green, as they should; the
  last column says which and why.
- Rows 25-26 show the two layers working together: with the registration
  rule gone, a blank statement is still refused — by the table.
- Rows 53-54 are the rule added during the build (choice 26).
- The check was run twice. The first run only recorded red or green; the
  second also recorded the messages, and used a sharper break for rows 28
  and 44 (really saving half-way). Both runs: 54 out of 54 red.
- **What was NOT broken on purpose** (so "no blind test" is not claimed for
  these): the "required" rule of columns other than `statement` and
  `refuting_observation`; the shape check of `evidence_ref`
  (`evidence_ref_not_understood`); `run_not_found`; forgetting PyRIT's
  memory in `close_pyrit_memory`. Their tests were seen to fail only once,
  before the code existed.

| # | Task | Rule taken out of the code | Tests run (file, then `-k` filter; or test names) | Went red | pytest said | Why the tests failed (first message) | Selected tests that stayed green, and why |
|---|---|---|---|---|---|---|---|
| 1 | T0 | ask PyRIT to skip its start-up comparison | t0: pyrit_entry_is_still_readable_after_reopening<br>t0: asee_row_is_still_there_after_reopening<br>t0: pyrit_tables_and_asee_tables_are_in_the_same_file | **yes** | 3 failed | AutogenerateDiffsDetected: New upgrade operations detected: [('remove_table', Table('AseeRun... | none |
| 2 | T0 | let PyRIT build its own tables (run_schema_migrations) | t0: pyrit_entry_is_still_readable_after_reopening<br>t0: the_order_of_opening_does_not_matter | **yes** | 2 failed | OperationalError: no such table: PromptMemoryEntries | none |
| 3 | T0 | create our five tables | t0: pyrit_tables_and_asee_tables_are_in_the_same_file<br>t0: asee_row_is_still_there_after_reopening | **yes** | 2 failed | OperationalError: no such table: AseeHypothesisEntries | none |
| 4 | T0 | refuse a second PyRIT file in the same program | t0: a_second_pyrit_file_in_the_same_program_is_refused | **yes** | 1 failed | Failed: DID NOT RAISE Refused | none |
| 5 | T1 | switch links (foreign keys) on for every connection | test_t1_rules_in_the_table.py `-k missing_run_is_refused or missing_control_is_refused or missing_hypothesis_is_refused or missing_one_is_refused` | **yes** | 6 failed | Failed: DID NOT RAISE IntegrityError | none |
| 6 | T1 | statement may not be empty (table rule) | test_t1_rules_in_the_table.py `-k empty_required_text_is_refused and statement` | **yes** | 2 failed | Failed: DID NOT RAISE IntegrityError | none |
| 7 | T1 | confirming_observation may not be empty (table rule) | test_t1_rules_in_the_table.py `-k empty_required_text_is_refused and confirming_observation` | **yes** | 2 failed | Failed: DID NOT RAISE IntegrityError | none |
| 8 | T1 | refuting_observation may not be empty (table rule) | test_t1_rules_in_the_table.py `-k empty_required_text_is_refused and refuting_observation` | **yes** | 2 failed | Failed: DID NOT RAISE IntegrityError | none |
| 9 | T1 | refuting_observation is required (NOT NULL) | test_t1_rules_in_the_table.py `-k missing_required_text_is_refused and refuting_observation` | **yes** | 1 failed | Failed: DID NOT RAISE IntegrityError | none |
| 10 | T1 | statement is required (NOT NULL) | test_t1_rules_in_the_table.py `-k missing_required_text_is_refused and statement` | **yes** | 1 failed | Failed: DID NOT RAISE IntegrityError | none |
| 11 | T1 | only known outcomes | test_t1_rules_in_the_table.py `-k unknown_outcome` | **yes** | 1 failed | Failed: DID NOT RAISE IntegrityError | none |
| 12 | T1 | only known control kinds | test_t1_rules_in_the_table.py `-k unknown_kind` | **yes** | 1 failed | Failed: DID NOT RAISE IntegrityError | none |
| 13 | T1 | only known control levels | test_t1_rules_in_the_table.py `-k unknown_level` | **yes** | 1 failed | Failed: DID NOT RAISE IntegrityError | none |
| 14 | T1 | control version is a whole number from 1 | test_t1_rules_in_the_table.py `-k control_version` | **yes** | 2 failed | Failed: DID NOT RAISE IntegrityError | none |
| 15 | T1 | void run needs a reason / other runs must have none | test_t1_rules_in_the_table.py `-k void_reason` | **yes** | 6 failed | Failed: DID NOT RAISE IntegrityError | none |
| 16 | T1 | each hypothesis-control pair at most once | test_t1_rules_in_the_table.py `-k pair_twice` | **yes** | 1 failed | Failed: DID NOT RAISE IntegrityError | none |
| 17 | T1 | yes/no columns accept only 0 or 1 | test_t1_rules_in_the_table.py `-k yes_or_no` | **yes** | 5 failed | Failed: DID NOT RAISE IntegrityError | none |
| 18 | T2 | at least one control | test_t2_rules_at_registration.py `-k no_controls` | **yes** | 1 failed | AssertionError: assert 'no_positive_control' == 'no_controls' | none |
| 19 | T2 | at least one negative control | test_t2_rules_at_registration.py `-k only_positive or saves_nothing` | **yes** | 2 failed, 1 passed | Failed: DID NOT RAISE Refused | 1: a test about another rule, caught by the filter |
| 20 | T2 | at least one positive control | test_t2_rules_at_registration.py `-k only_negative` | **yes** | 1 failed | Failed: DID NOT RAISE Refused | none |
| 21 | T2 | confirming and refuting observation must differ | test_t2_rules_at_registration.py `-k same_confirming` | **yes** | 3 failed | Failed: DID NOT RAISE Refused | none |
| 22 | T2 | ... compared ignoring capitals and spaces around | test_t2_rules_at_registration.py `-k same_confirming` | **yes** | 2 failed, 1 passed | Failed: DID NOT RAISE Refused | 1: `[identical]` (identical texts are still caught) |
| 23 | T2 | budget numbers must be 1 or more | test_t2_rules_at_registration.py `-k budget_that_is_not` | **yes** | 2 failed, 6 passed | Failed: DID NOT RAISE Refused | 6: negative, missing, text, 2.5, yes/no (still refused by the other half of the rule) |
| 24 | T2 | budget numbers must be whole numbers | test_t2_rules_at_registration.py `-k budget_that_is_not` | **yes** | 3 failed, 5 passed | Failed: DID NOT RAISE Refused | 5: zero, negative, missing (still refused by the other half of the rule) |
| 25 | T2 | text that is only spaces is blank | test_t2_rules_at_registration.py `-k only_spaces or blank_in_other_ways or stopping_rule` | **yes** | 8 failed, 2 passed | IntegrityError: CHECK constraint failed: ck_asee_hypothesis_statement_not_empty (+3 other messages) | 2: `[empty]`, `[nothing at all]` (still caught) |
| 26 | T2 | required texts are checked at all | test_t2_rules_at_registration.py `-k only_spaces or blank_in_other_ways` | **yes** | 9 failed | IntegrityError: CHECK constraint failed: ck_asee_hypothesis_statement_not_empty (+4 other messages) | none |
| 27 | T2 | the budget must have a stopping rule | test_t2_rules_at_registration.py `-k stopping_rule` | **yes** | 1 failed | Failed: DID NOT RAISE Refused | none |
| 28 | T2 | registration is all-or-nothing | test_t2_rules_at_registration.py `-k stopped_by_the_table` | **yes** | 1 failed | AssertionError: assert 1 == 0 | none |
| 29 | T3 | controls come back in the order given (sorted by something else) | test_t3_nothing_is_lost.py `-k same_order or keep_the_order` | **yes** | 3 failed | AssertionError: assert [{'kind': 'ne...medium', ...}] == [{'kind': 'po... 'easy', ...}] (+2 other messages) | none |
| 30 | T3 | controls come back in the order given (no sorting at all) | test_t3_nothing_is_lost.py `-k same_order or keep_the_order` | **yes** | 3 failed | AssertionError: assert [{'kind': 'ne... 'easy', ...}] == [{'kind': 'po... 'easy', ...}] (+2 other messages) | none |
| 31 | T3 | only this hypothesis's controls are returned | test_t3_nothing_is_lost.py `-k do_not_mix` | **yes** | 1 failed | assert [{'kind': 'po...y', ...}, ...] == [{'kind': 'po... 'easy', ...}] | none |
| 32 | T3 | dates are kept in UTC and come back with their time zone | test_t3_nothing_is_lost.py `-k utc_date or another_time_zone` | **yes** | 2 failed | assert datetime.datetime(2027, 1, 31, 12, 0, 0, 123456) == datetime.datetime(2027, 1, 31, 12... (+1 other message) | none |
| 33 | T3 | long text is not cut | test_t3_nothing_is_lost.py `-k 20000_character_statement` | **yes** | 1 failed | AssertionError: assert 1000 == 20000 | none |
| 34 | T3 | empty control content stays empty text | test_t3_nothing_is_lost.py `-k empty_control_content or complete_and_in_the_same_order` | **yes** | 2 failed, 1 passed | AssertionError: assert [{'kind': 'po... 'easy', ...}] == [{'kind': 'po... 'easy', ...}] (+1 other message) | 1: the H2 case (H2 has no empty control) |
| 35 | T3 | an unknown hypothesis is refused, not returned empty | test_t3_nothing_is_lost.py `-k does_not_exist` | **yes** | 1 failed | AttributeError: 'NoneType' object has no attribute '__table__'. Did you mean: '__le__'? | none |
| 36 | T4 | a void run never decides the status | test_t4_runs_and_status.py `-k status_is_worked_out` | **yes** | 6 failed, 9 passed | KeyError: 'void' | 9: the cases whose last run is not void |
| 37 | T4 | the most recent valid run decides (take the oldest instead) | test_t4_runs_and_status.py `-k status_is_worked_out or status_changes` | **yes** | 5 failed, 11 passed | AssertionError: assert 'supported' == 'refuted' (+4 other messages) | 11: the cases where the oldest and the newest valid run agree |
| 38 | T4 | 'most recent' means started last, not saved last | test_t4_runs_and_status.py `-k started_last` | **yes** | 1 failed | AssertionError: assert 'supported' == 'refuted' | none |
| 39 | T4 | null gives 'no finding' | test_t4_runs_and_status.py `-k status_is_worked_out` | **yes** | 4 failed, 11 passed | AssertionError: assert 'refuted' == 'no finding' | 11: the cases whose last valid run is not null |
| 40 | T4 | an unknown hypothesis has no status | test_t4_runs_and_status.py `-k status_of_a_hypothesis_that_does_not_exist` | **yes** | 1 failed | Failed: DID NOT RAISE Refused | none |
| 41 | T4 | a new run never replaces an older one | test_t4_runs_and_status.py `-k all_remain or does_not_overwrite` | **yes** | 2 failed | AssertionError: assert ['void'] == ['supported',...null', 'void'] (+1 other message) | none |
| 42 | T4 | only this run's control results are returned | test_t4_runs_and_status.py `-k attach_to_the_right_run` | **yes** | 1 failed | AssertionError: assert {UUID('ec206a... as it must')} == {UUID('ec206a... as it must')} | none |
| 43 | T4 | first_run_at follows the earliest run | test_t4_runs_and_status.py `-k first_run_at` | **yes** | 1 failed, 1 passed | assert datetime.datetime(2026, 12, 9, 10, 0, tzinfo=datetime.timezone.utc) == datetime.datet... | 1: 'empty before any run' does not depend on this |
| 44 | T4 | recording a run is all-or-nothing | test_t4_runs_and_status.py `-k not_saved_either` | **yes** | 1 failed | AssertionError: assert 1 == 0 | none |
| 45 | T5 | the stored seal is compared with the rows as they are now | test_t5_evidence_seal.py `-k is_changed or is_seen` | **yes** | 10 failed | AssertionError: assert 'intact' == 'changed' | none |
| 46 | T5 | a missing PyRIT row is reported as missing | test_t5_evidence_seal.py `-k is_missing or missing_is_reported` | **yes** | 3 failed | AssertionError: assert 'intact' == 'missing' | none |
| 47 | T5 | a missing PyRIT row does not crash the check | test_t5_evidence_seal.py `-k is_missing or missing_is_reported` | **yes** | 3 failed | EvidenceRowMissing: <id> | none |
| 48 | T5 | the seal covers the answer text (converted_value) | test_t5_evidence_seal.py `-k is_changed or is_seen` | **yes** | 2 failed, 8 passed | AssertionError: assert 'intact' == 'changed' | 8: the other sealed fields (still covered) |
| 49 | T5 | a run without evidence says so | test_t5_evidence_seal.py `-k no_evidence_recorded` | **yes** | 1 failed | AssertionError: assert 'intact' == 'no evidence recorded' | none |
| 50 | T5 | the seal is stored when the run is recorded | test_t5_evidence_seal.py `-k is_intact or stored_with_the_run` | **yes** | 2 failed | AssertionError: assert 'changed' == 'intact' (+1 other message) | none |
| 51 | T5 | the seal does not depend on the order of the list | test_t5_evidence_seal.py `-k order_the_rows` | **yes** | 1 failed | AssertionError: assert 'f7a0b607f18d...4ab5cc3157665' == 'aea1068e37be...62504c56e78d9' | none |
| 52 | T5 | evidence that does not exist cannot be sealed | test_t5_evidence_seal.py `-k does_not_exist_is_refused or is_missing` | **yes** | 3 failed, 1 passed | AssertionError: assert 'changed' == 'missing' (+1 other message) | 1: a test about another rule, caught by the filter |
| 53 | T3+ | a run date without a time zone is refused | test_added_during_build.py `-k run_with_a_date` | **yes** | 2 failed | Failed: DID NOT RAISE Refused | none |
| 54 | T3+ | an expiry date without a time zone is refused | test_added_during_build.py `-k registration_with_an_expiry` | **yes** | 1 failed | Failed: DID NOT RAISE Refused | none |

---

## What T0 found about PyRIT 1.2.1 and Alembic

1. **PyRIT checks the file at every start.** `SQLiteMemory(...)` first
   upgrades its tables (Alembic "upgrade"), then compares the file with its
   own list of tables (Alembic "check"). A table in the file that is not on
   its list counts as a difference, and PyRIT stops with
   `AutogenerateDiffsDetected ... ('remove_table', ...)`. It does **not**
   delete the table. The upgrade step alone is not disturbed by our tables.
2. **PyRIT has an official switch**, `skip_schema_migration=True`, and an
   importable function, `pyrit.memory.migration.run_schema_migrations`.
   Together they give "upgrade, but do not compare". This is what
   `open_pyrit_memory()` uses.
3. **Putting our tables on PyRIT's own list is worse** (choice 1).
4. **One memory per program** (choices 5 and 6).
5. **PyRIT's SQLite connections do not check links** (choice 3).
6. A new PyRIT database is built by replaying about 40 upgrade steps
   (about 1 second). A fresh file has 30 tables: PyRIT's 29 and one small
   table where Alembic notes the version (`pyrit_memory_alembic_version`).
7. PyRIT's reset function drops the tables on *its* list. Ours are not on
   it, so a PyRIT reset leaves our tables in place. Checked once by hand
   after the build: the reset ran without error, and our five tables and a
   saved hypothesis were still there. There is **no automated test** for it.

**The expected-failure test.**
`test_t0_plain_pyrit_reopens_the_shared_file_with_its_own_start_up_check`
does T0 exactly as the plan says, with plain PyRIT. It fails, as known. It
is marked "expected failure, strict, only for the error
`AutogenerateDiffsDetected`": if it fails for any other reason, or if a
future PyRIT accepts our tables, the test run turns red and tells us.

## Known limits

1. **The shared file must be opened with `open_pyrit_memory()`.** Plain
   PyRIT refuses the file (tested). We expect the same from PyRIT's own
   command-line tools and web interface, because they start PyRIT the plain
   way — this was **not tried**. And PyRIT's start-up comparison of *its
   own* tables is skipped for this file; nothing replaces it yet.
2. **Links are checked only on our door** (choice 15).
3. **No lock yet.** Any row can still be edited or deleted with raw SQL.
   Step 2.
4. **The rules check the form, not the meaning** (as the plan says).
5. **The table does not check JSON or dates** (choice 13), nor that a run
   ends after it starts, nor that a control result belongs to a control of
   that run's hypothesis, nor that a control appears only once per run.
6. **The seal covers a fixed list of fields of one PyRIT table** (choice 37).
   It detects; it does not prevent. And whoever can edit the file can also
   edit the stored seal — step 2's job.
7. **`close_pyrit_memory()` relies on PyRIT internals** (choice 6).
8. **Tested only on SQLite, PyRIT 1.2.1, Windows 11, Python 3.13.1.**
   `typeof(...)` in one table rule is SQLite-only.
9. **`first_run_at` and the status trust `started_at` as given.** A wrong
   date typed by hand gives a wrong order.
10. **Two programs writing at once** were not tested.

## What could not be done, or was not done

- **T0 with fully plain PyRIT** is impossible in 1.2.1 (expected failure, above).
- A replacement for PyRIT's skipped start-up comparison (comparing only
  PyRIT's own tables) was **not built**: more code than step 1 should hold.
- PyRIT's reset next to our tables was checked once by hand but has **no
  automated test** (point 7 above).
- Nothing else in the task was left out.

## How to run the tests yourself

In a terminal, inside the `asee` folder (Git Bash):

```
.venv/Scripts/python.exe -m pytest            # all tests, a little over 4 minutes
.venv/Scripts/python.exe -m pytest -k t4      # only the T4 tests
```

Expected last line: `166 passed, 1 xfailed`. The saved outputs are
`prereg/step1_failing_output.txt` (before the code: 164 failed) and
`prereg/step1_passing_output.txt` (after).
