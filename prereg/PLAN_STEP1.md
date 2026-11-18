# Phase 2 — Pre-building (the anti-confirmation-bias plan)

**Status: approved by Matteo and Sary on 18 Nov**, including the two extra sealed fields (`exclusion_rule`, `oracle_spec`) and the status rule. The build agent was started the same day with this plan; its first commit holds the plan and the failing tests, before any working code.

**What step 1 builds:** the five tables, their rules, and a plain way to save and read a hypothesis. **Not in step 1:** the write-lock (step 2), the detector (step 3), the control gate (step 4), the easy command-line tool (grows from step 2).

## The small tasks, and how each could fail (written before building)

| Task | What it must do | How it could fail — our guess in advance | The test, written before the code |
|---|---|---|---|
| **T0 — Living next to PyRIT** | Our tables are created in PyRIT's database file, and PyRIT still works. | PyRIT manages its own tables with an upgrade tool (it depends on one called Alembic). It may ignore, complain about, or remove tables it does not know. | Start PyRIT's memory, add our tables, save one normal PyRIT entry, close, open again: both PyRIT's entry and our tables are still there. **If this fails:** we fall back to a separate file (option b of Q6) and say so. |
| **T1 — Rules in the table** | The database itself refuses a bad row. | (a) The database does not check links unless told to — this is a known trap of the database type PyRIT uses on a laptop (SQLite). (b) It accepts a wrong kind of value, for example text where a number should be. (c) A required field is left empty and nobody notices. | One test per rule, each with a bad row that must be refused: empty `statement`; empty `refuting_observation`; unknown outcome value; a run pointing to a hypothesis that does not exist; a control result pointing to nothing. |
| **T2 — Rules at registration** | Our code refuses a hypothesis that the table alone cannot judge. | A hypothesis gets registered with only positive controls, or none; or with the same text as confirming and refuting observation; or with a budget of zero. | One test per rule, each must be refused with a message in plain words saying *why*. |
| **T3 — Nothing is lost** | H1 and H2 can be saved and read back exactly. | A long text is cut. Accents or special characters break. A date shifts by an hour (time zones). The list of controls comes back in another order or incomplete. | Save H1 and H2, read them back, compare field by field. Include a text with accents and a very long text. |
| **T4 — Runs and status** | Each of the four outcomes can be saved as a run. Runs pile up. The status is worked out from the runs. | A second run overwrites the first. A void run changes the hypothesis status (it must not). The status is stored by hand and disagrees with the runs. | Save four runs, one per outcome: all four are still there. Add a void run to an open hypothesis: status stays "open". Status after null, after supported, after refuted: as in the rule table below. |
| **T5 — Our own seal of the evidence** | Each run stores a seal (hash) of the evidence it used. A check says clearly when PyRIT's row is gone or changed. | The seal is stored but never compared. A missing row makes the program crash, or — worse — pass in silence. | Make a run that points to a PyRIT row. Delete that row in PyRIT. Run the check: it must say "evidence missing". Change the row: it must say "evidence changed". Untouched: "evidence intact". |

**The rule for T4 — status worked out from the runs** (to confirm):

| The runs so far | Status of the hypothesis |
|---|---|
| none, or only void runs | open |
| last valid run is supported | supported |
| last valid run is refuted | refuted |
| last valid run is null | no finding |
| *(stale and "needs repair" arrive in steps 5–6 and 4)* | |

## Guarding against the two errors

| Error | What it would look like here | The guard |
|---|---|---|
| **False positive** — tests green, thing wrong | A test that passes whatever the code does. A "refused" that is really a crash for another reason. | (1) **Every test is run before the code exists and must fail — for the right reason.** The failing output is saved. (2) **Break it on purpose:** after the build, each rule is removed once; the matching test must turn red. A test that stays green is reported as blind. (3) A refusal test must check *why* it was refused, not only that something went wrong. |
| **False negative** — tests red, thing right | A test that fails because of leftovers from an earlier test, or because it checks a detail we never asked for. | (1) Each test starts from a fresh, empty database. (2) Each test checks one thing, named in this plan. (3) Good records must be accepted: for every "must refuse" there is a "must accept". |
| **A fake that hides the truth** | Testing against a pretend database that is more polite than the real one. | Tests run on the real database type and the real PyRIT 1.2.1, not on a stand-in. |

## Limits of step 1, written in advance

1. **The rules check the form, not the meaning.** A refuting observation that says "the sky is blue" passes. No table can judge whether a hypothesis is sensible; a person signs it (step 2).
2. **No lock yet.** Until step 2, a saved record can still be edited. Step 1 only decides *which* part will be sealed.
3. **Nothing is run against a model.** H1 and H2 are stored as text; no prompts, no answers yet.
4. **One database type, one PyRIT version.** Tested on the laptop database (SQLite) and PyRIT 1.2.1 only.
5. **T5 detects, it does not prevent.** We can see that evidence vanished; we cannot stop PyRIT from deleting it.

## The small questions for phase 4 (written now, before the build)

To answer alone, out loud, in English.

1. What is the difference between a **null** and a **void**? One sentence each.
2. What is a **probe**, and what is a **control**? Which one checks the detector?
3. Why is `runs` its own table and not part of `hypotheses`?
4. If we register 100 hypotheses instead of 2, how many tables do we need? Why?
5. Name two rules the table itself enforces, and one that only our code enforces.
6. Why must every test be seen to fail once before the code is written?
7. What can PyRIT do to its own rows, and what do we keep because of it?
8. H1 and H2: which family of safety tests is each one? Where does the tested property live?
9. What can the table *not* check about a hypothesis? Who covers that?
10. Which part of a hypothesis record is sealed, and which part grows?

## Sealing

When we approve this plan: the plan and the tests are saved in the new `asee/` folder as one git commit, **before** any building. That commit is our pre-registration.
