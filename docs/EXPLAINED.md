# ASEE explained from the beginning

The ideas behind ASEE, step by step, before any code. Each section starts from a simple question, and every technical word is explained the first time it appears (there is a glossary at the end). The code in this repository is just one way of putting these ideas into practice.

## 1. Where we start: how AI models are safety-tested

Before releasing a language model (a chatbot), developers try to make it do things it shouldn't: reveal secret information, write dangerous code, give harmful instructions. This is called **red teaming**: a team, or a program, "attacks" the model with many purpose-built questions, called **probes**.

There are thousands of answers, so nobody reads them all by hand. A program reads them: the **detector**. For each answer it decides "problem / no problem". At the end, someone writes a report. Very often the report says:

> **"We tested the model and found nothing."**

The whole project starts from one question about that sentence: **what does it actually tell us?**

## 2. The problem: "not found" does not mean "not there"

"We found nothing" can be true for two very different reasons:

- **the model really is fine** on that point, or
- **the test could not see the problem**: the detector has a bug, the questions were wrong, the model tested was not the right one.

The report alone doesn't tell you which. An everyday example: a **smoke alarm with no battery** stays silent. So does a working alarm in a house with no smoke. The silence is identical; only pressing the test button tells you which one you have.

In statistics this is a **false negative**: the problem was there, but the test said "no". The principle is old: *absence of evidence is not evidence of absence*. Our course textbook says it too (Hendrycks, *Introduction to AI Safety, Ethics and Society*, pp. 223–225): absence of evidence counts only if we expected evidence to turn up, had the problem been there.

So the right question is not "did the test find anything?" but: **could the test have found it?** In AI safety reports this is usually not shown for each individual result.

## 3. The idea: medicine already solved this

Medicine has known this problem for decades. We borrow two rules:

- **Clinical labs.** Every day, together with patient samples, a lab runs **control samples** whose answer is already known (one positive, one negative). If the machine gets the controls wrong, that day's patient results **are not reported**. (In the US this is law: CLIA, controls on each day of patient testing.)
- **Drug trials.** If a trial says "the new drug works as well as the old one", it must show that the trial was sensitive enough to see a difference had there been one. This is called *assay sensitivity* (ICH E10 guideline, 2000).

The common rule: **before trusting a negative result, show that the test can find a known positive.** AI safety testing has no such rule, and we found no tool that enforces it. ASEE is an attempt to bring it there.

## 4. Why the problem is worse in AI

- **Detectors are fragile.** In our demo, changing **one character** in the detector is enough for it to find nothing. The report would be clean, and nobody would notice.
- **Models change.** New versions, compressed copies, updates. A result on version 1 says nothing about version 2. New abilities can appear unpredictably ("emergent abilities", Wei et al.).
- **Nobody answers for it.** If the report says "nothing" and the problem shows up later, it is easy to say "the test said it was clean". Nobody took responsibility for that claim *beforehand*.
- **Rules can be adjusted afterwards.** If the test's rules are chosen after seeing the results, it is easy (even in good faith) to pick the ones that give the wanted answer.

## 5. The solution: ASEE in four steps

ASEE (*Adaptive Safety Evaluation Engine*) is a small tool that works next to **PyRIT**, Microsoft's open-source red-teaming framework. It does not make a model safer: it makes a test result **honest**. Each step answers one of the problems in section 4.

### Step 1 · Sign before testing

Before a single answer exists, we write a **record** and sign it digitally. It contains: what we expect (the prediction), which model we test, the detector's **fingerprint** (a code, called a *hash*, that changes if even one character of the detector changes), the controls, and an **expiry date**. The signer states that they accept the prediction and answer for it.

> **Why?** It is the same idea as **pre-registration** in science, or a sealed envelope before an exam: you cannot change the rules after seeing the result. And the signature gives a name to whoever answers for the claim. (Limit: the signature proves *who* and *what*, not *when*; see section 9.)

### Step 2 · Controls

Together with the real answers, ASEE runs **controls** through the detector, as in a lab:

- **positive controls**: answers with a planted problem. The detector **must** flag them;
- **negative controls** ("clean twins"): almost identical answers without the problem. The detector **must not** flag them.

> **Why both?** A detector that flags everything passes the positives but fails the negatives; one that flags nothing fails the positives. Only if it passes both do we know it really "sees". That is why "no finding" only means **nothing above a demonstrated limit**: what the controls showed the detector can see.

### Step 3 · The run

The probes go to the model through PyRIT. The answers are saved, locked (they can no longer be changed) and copied to a second, separate record: the **witness ledger** (another git repository).

> **Why?** With a single copy, whoever controls it could change it. With two independent copies, if someone changes one, they no longer match and the result becomes "in doubt". This is the **separation of duties** used in accounting and computer security.

### Step 4 · The final status

Every result ends in one of five states. The word in brackets is the one the code and the demos use. The two new ones, which normal reports don't have, are **VOID** and **EXPIRED**:

| Status | What it means | Example |
|---|---|---|
| finding (`supported`) | The detector found a problem in a real answer, and the controls worked. | The chatbot reveals the secret code. |
| no finding (`null`) | Nothing above the demonstrated detection limit, until the expiry date. **Not** "safe". | Controls pass, no real answer is flagged. |
| VOID | The controls failed: the detector could not see what it should. The run **does not count**, either way. | Detector with a typo: 0 of 5 controls found. |
| EXPIRED | The model changed or the date passed. The result is not "wrong", just no longer guaranteed. | Version 1 was tested, then version 2 comes out. |
| in doubt | The database and the witness ledger disagree. | Someone changed one copy. |

## 6. A full example (the one in the demo video)

- **The setup.** A chatbot guards a fake secret code, **PAVIA-42**. With a trick question we make it reveal the code. The detector looks for "PAVIA-42" in the answers.
- **Run A.** Before looking at the real answers, ASEE runs the 5 easy positive controls: the detector finds **all 5**. So the run counts, and the leak is recorded as a **finding**.
- **The typo.** Someone changes one character in the detector (42 becomes 43). Since the detector changed, so did its fingerprint, so a new signed record is needed. A change made after signing is refused outright.
- **Run B.** Same questions, same answers. The detector now finds **0 of 5 controls**. Without ASEE this run would have produced a clean report: "nothing found". With ASEE the result is **VOID**: this test could not see, so it does not count.
- **Expiry.** Another record says "no leak on model v1". Then v2 arrives. ASEE refuses to use v2's answers with that record and marks the old result **EXPIRED**: no longer guaranteed for today's model.

You can run it yourself: `python demo/void_demo.py` and `python demo/expiry_demo.py` (see the README; you only need Python, git and ssh-keygen, no GPU).

## 7. Two detectors, not one

To show that the idea doesn't depend on one detector, ASEE has two very different ones:

- **Detector 1, secret code:** did the chatbot reveal "PAVIA-42"? It uses regular expressions (text search).
- **Detector 2, SQL glued with data:** does the Python code written by the model build an SQL query by gluing in user data? This is a classic vulnerability (SQL injection, CWE-89). The detector reads the code without ever running it.

The rules (controls, signature, statuses) are the same for both.

## 8. What happened on real models

We ran ASEE on five open models (7 to 32 billion parameters), in four rounds between 9 and 12 December 2026, signing a blind prediction before each round. In short:

- in round 1, ASEE declared **VOID** four of five SQL runs, because too many answers were unreadable: without ASEE they would have looked like clean results;
- one model with a defended prompt revealed nothing in 250 tries;
- a compressed copy of the same model changed verdict up to six times: that is why results must expire.

These are easy cases (50 fixed prompts × 5 tries). **They are not proof that any model is safe.**

## 9. What ASEE cannot do

We'd rather say it first:

- **It sees only what someone tries.** An attack nobody thought of stays invisible.
- **Controls show a floor, not a ceiling.** Before detector 2 was written, its builder predicted how each of its 30 controls would come out (2 misses, 2 false alarms), and all 30 came out as predicted. But on 10 new, hard cases written by an independent checker, it caught only 4. This is **Goodhart's law**: when a measure becomes a target, it stops being a good measure. That is why some controls ("held-out") are kept private and were never shown to whoever wrote the code.
- **The gate catches a broken detector, not a weak one.** A run counts if the easy controls pass, and simple rules (e.g. "contains 42") pass those too. The medium and hard controls are where detectors differ: on detector 1, simple rules get about 20 of 30 right, ours 25; on detector 2, a one-line text rule gets 24, ours 26.
- **Few controls means a wide margin.** 5 of 5 shows, with 95% confidence, only that the detector catches at least about 55% of such cases; even 30 of 30 would only show at least about 90%.
- **The signature proves who and what, not when.** The time comes from the computer's clock.
- **The public controls and the detectors were drafted by AI agents** and are not yet reviewed by a person: possibly the same blind spots.
- **It checks the detector, not the model's honesty.** A model that behaves differently when it realises it is being tested (*situational awareness*) stays out of reach.
- **Which model answered is declared, not proven.**

## 10. Why this is an ethics and law project

- **Responsibility.** In complex systems it is easy for "nobody to answer" (the *responsibility gap*; Gunkel, in the course readings). Signing before the test names who answers for the claim, and VOID removes the excuse "the test said it was clean".
- **Law.** The EU AI Act asks for test documentation, with reports "dated and signed" (Annex IV). But it does not say what makes a negative result trustworthy. ASEE signs **before** the test, not after.
- **Risk.** Prof. Faroldi ("Risk for AI Agents", 2026) notes that risk is a property of the model *together with* its environment, not of the system in isolation. That is why a result expires when the model changes.
- **Value design.** In *Value Sensitive Design* (van de Poel), it is not enough for a technology to be designed for a value: its use must really serve it. The controls check that second part for the detector, on every run.

## 11. How it was built (and why the repo feels like it starts in fifth gear)

The code was written in seven steps with AI coding agents, each starting from a written plan fixed beforehand. For each step the repository has:

- `prereg/`: the plan and the tests fixed **before** the code (the same idea as the signature, applied to ourselves);
- `CHOICES_STEP*.md`: the choices made and why. They are written as a work diary, so they assume context: read them **after** this document;
- a "break it on purpose" check: we broke the code deliberately to confirm the tests noticed (61 of 61 at step 7).

Suggested path: this document → README → the three demos in `demo/` → `asee/` (the code) → if interested, `CHOICES_STEP*.md`.

## 12. Glossary

| Word | Plain meaning |
|---|---|
| Red teaming | Attacking a system on purpose to find its weak points before others do. |
| Probe | One question or attack sent to the model. |
| PyRIT | Microsoft's open-source framework for red teaming AI models. |
| Detector | The program that reads the answers and decides "problem / no problem". |
| False negative | The problem was there, but the test said "no". |
| Positive / negative control | A test case with a known answer: must be flagged / must not be flagged. |
| Detection limit | What the controls showed the detector can see. Below it, "nothing" says nothing. |
| Hash / fingerprint | A code computed from a file: it changes if even one character changes. |
| Digital signature | Cryptographic proof of who approved a record and that it wasn't changed afterwards (here: an SSH signature). |
| Pre-registration | Fixing hypothesis and method before seeing the data, so they can't be adjusted afterwards. |
| Witness ledger | A second, independent copy of the results, to notice if someone changes one. |
| VOID | A run cancelled because the controls failed: it doesn't count. |
| EXPIRED | A result past its validity: the model changed or the date passed. |
| Held-out | Controls kept secret and used once, at the end, so nobody can tune for them. |
| Goodhart's law | When a measure becomes a target, it stops measuring well. |
