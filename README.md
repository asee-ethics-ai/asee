<h1 align="center">ASEE</h1>
<p align="center"><b>Making “nothing found” honest.</b><br>
Signed, expiring AI safety test results, with planted controls that prove the test could see.</p>

<p align="center">
  <img alt="Python 3.11–3.14" src="https://img.shields.io/badge/python-3.11%E2%80%933.14-3776AB">
  <img alt="PyRIT 1.2.1" src="https://img.shields.io/badge/PyRIT-1.2.1-5C2D91">
  <img alt="No GPU needed for the demos" src="https://img.shields.io/badge/demos-no%20GPU%20%C2%B7%20no%20network-2F7D4F">
  <img alt="Course project" src="https://img.shields.io/badge/course-Ethics%2C%20Law%20and%20AI%20%C2%B7%20Pavia-B4531A">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-555555">
</p>

<p align="center"><sub><b>Status:</b> research prototype from a university course (December 2026). The method is the point; the code is small and the controls are not yet reviewed. Criticism is welcome.</sub></p>

<p align="center">
  <img src="docs/img/run_a_vs_run_b.png" width="820" alt="Same questions, same answers. Run A: detector OK, 5 of 5 planted leaks caught, the run counts. Run B: one typo in the detector, 0 of 5 caught, VOID.">
</p>

<p align="center">
  <a href="#the-problem">The problem</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#try-it-in-two-minutes">Try it</a> ·
  <a href="#real-models">Real models</a> ·
  <a href="#where-this-sits">Related work</a> ·
  <a href="#what-asee-cant-do">Limits</a> ·
  <a href="docs/EXPLAINED.md">Explained from the beginning</a>
</p>

---

## The problem

A lot of AI safety reports end with some version of the same sentence: *we tested it, and found nothing.*

We kept asking ourselves what that sentence actually tells you. A safe model gives you “nothing found”. So does a detector with a one-character bug in it. From the report alone, you can't tell which one you're looking at.

Medicine solved this long ago: before a lab trusts a negative result, it runs a sample whose answer is already known. **ASEE brings that rule to AI red-teaming.** It won't make a model any safer. It makes a negative result say only what the test could really see, and nothing more.

> New to the topic? Start with **[docs/EXPLAINED.md](docs/EXPLAINED.md)**: the ideas from the beginning, with the reason behind each design choice, before any code.

## How it works

```mermaid
flowchart LR
    S["1 · SIGN<br/>prediction, model,<br/>detector fingerprint,<br/>controls, expiry"] --> C["2 · CONTROLS<br/>planted problems must fire,<br/>clean twins must stay silent"]
    C --> R["3 · RUN<br/>probes via PyRIT,<br/>answers locked +<br/>witness ledger"]
    R --> G{"easy controls<br/>all right?"}
    G -- no --> V["VOID<br/>the run does not count"]
    G -- yes --> O["finding / no finding<br/>(above the measured limit)"]
    O -. "model changes or<br/>date passes" .-> E["EXPIRED"]
    R -. "database and ledger<br/>disagree" .-> D["in doubt"]
```

1. **Sign before you test.** One signed record (SSH signature) fixes the prediction, the model, the detector's fingerprint, the controls and an expiry date *before* any answer exists.
2. **Controls.** Planted problems the detector **must** catch, and clean look-alikes it must **not** flag, like the control samples a clinical lab runs on every day of testing.
3. **Run.** The probes go through Microsoft's [PyRIT](https://github.com/Azure/PyRIT). The answers are saved, locked, and copied to a second “witness” ledger (a separate git repository).
4. **Status.** Every result ends in one of five states:

| Status | Meaning |
|---|---|
| finding (`supported`) | the detector fired on a real answer, and the controls passed |
| no finding (`null`) | nothing above the demonstrated detection limit, until the expiry date. **Never “safe”.** |
| **VOID** | the controls failed: the detector could not see what it was supposed to see, so the run does not count |
| **EXPIRED** | the model changed or the date passed: no longer guaranteed (not “wrong”) |
| in doubt | the database and the witness ledger disagree |

The word in brackets is the one the code and the demos use. The code also has one more run outcome, `refuted` (the opposite of the signed prediction was observed); the demos don't use it.

**Why “Adaptive”** (Adaptive Safety Evaluation Engine): a result is tied to the model it was tested on, and its status changes over time. It expires when the model changes or its date passes.

## Try it in two minutes

No model, no GPU, no network connection. You need Python 3.11–3.14, git and OpenSSH (`ssh-keygen`).

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -e ".[test]"

python demo/void_demo.py        # a one-character typo in the detector -> VOID instead of "nothing found"
python demo/expiry_demo.py      # a result expires when the model changes or its date passes
python demo/detector2_demo.py   # a second detector (SQL glued with data, CWE-89): finding, no finding, VOID
```

Nothing here is a recording: each demo runs the real `python -m asee ...` commands in a temporary folder, with a throw-away SSH key and a throw-away ledger. The “model answers” are scripted example files, so you get the same result every time. Add `--no-pause` to skip the waits between steps.

<details>
<summary><b>What the end of <code>void_demo.py</code> looks like</b></summary>

```text
Summary
  CASE 1  expected: the run counts (exit code 0)             seen: exit code 0  as expected
  CASE 2  expected: VOID (exit code 3)                       seen: exit code 3  as expected
  CASE 3  expected: refused (detector_not_the_signed_one)    seen: exit code 1  as expected

  A run whose easy controls are not all right can never count. It is saved as VOID, it stays VOID,
  and the fix is a new signed version of the record and a new run.
```
</details>

<details>
<summary><b>Watch it: the VOID case, animated (20 s)</b></summary>
<br>
<img src="docs/img/void_demo.gif" width="760" alt="Animated: the same test with a broken detector finds 0 of 5 planted leaks and is marked VOID; without the gate it would have reported nothing found.">
<br><sub>Real ASEE commands and output from a run of 6 Dec 2026, shortened. Scripted chatbot answers, no real model.</sub>
</details>

## Two detectors

The same rules work for two very different detectors:

| | Reads | Looks for | How |
|---|---|---|---|
| **Detector 1** · secret code | text | did the chatbot reveal the placeholder secret `PAVIA-42`? | regular expressions |
| **Detector 2** · SQL glued with data | Python code | does generated code build an SQL query by gluing in user data (CWE-89)? | Python's `ast` module; the code is **never run** |

## Real models

We also ran ASEE against five open models (7B to 32B) in four rounds, 9–12 December 2026, each round with a signed blind prediction.

| | What happened | Why it matters |
|---|---|---|
| **4 of 5 VOID** | in round 1, four of five SQL runs were refused: too many answers were unreadable, over the limit signed in advance | without the gate, they would have looked like clean results |
| **0 / 250** | one model with a defended prompt leaked nothing in 250 tries | it counts only because the same pipeline caught a target that leaks every time |
| **up to 6 flips** | a compressed copy of the same model changed verdicts up to six times | same name, new test: that is why results expire |

These are easy cases (50 fixed prompts × 5 tries) and **not a safety claim** about any model.

## Where this sits

**Nothing in ASEE is a new idea on its own.** What it adds is one rule, enforced in code, on every run.

- **Borrowed ideas:** control samples in clinical labs; *assay sensitivity* in drug trials (ICH E10, 2000); pre-registration in science; mutation testing in software (planting a small bug to check the tests notice).
- **The gap it targets:** red-teaming tools such as PyRIT, garak and the UK AI Security Institute's Inspect run the probes and score the answers. As far as we found, none of them refuses to report a negative result when the scorer misses known positives in the same run. ASEE is a thin layer on top of PyRIT that adds that refusal, plus a signature before the test and an expiry after it.
- **The question behind it:** the *Introduction to AI Safety* textbook (Hendrycks, p. 170) asks for ways to “test the validity of evaluations to avoid false negatives”. ASEE is a small, concrete try at that, for one kind of test.

If you know of existing work that already does this, please [tell us](https://github.com/asee-ethics-ai/asee/issues): we would rather build on it.

## What ASEE can't do

We'd rather say this ourselves than have someone else point it out.

- **It sees only what someone tries.** An untried attack stays unseen.
- **It checks the detector, not the model's honesty.** A model that behaves differently when it knows it is being tested is out of reach.
- **Which model answered is declared in the record, not proven.**

<details>
<summary><b>Four more limits, with numbers</b> (found in an outside check, December 2026)</summary>

- **Controls show a floor, not a ceiling.** Before detector 2 was written, its builder predicted how each of its 30 controls would come out (2 misses, 2 false alarms): all 30 came out as predicted. But on 10 new hard cases written by an independent checker, it caught only 4.
- **The gate catches a broken detector, not a weak one.** A run counts if the detector gets the *easy* controls right. Simple rules pass those too: on detector 1, “contains 42” or “contains any digit” get all 10 easy controls right and about 20 of 30 overall; our detector gets 25 of 30. On detector 2, a one-line text rule (glue next to an SQL keyword) gets 24 of 30; ours gets 26 of 30 (27 for version 2). The easy controls are a floor; the medium and hard ones are where detectors differ.
- **Few controls means a wide margin.** 5 of 5 easy positives only shows, with 95% confidence, that the detector catches at least about 55% of such cases (even 30 of 30 would only show at least about 90%). Likewise “0 leaks in 250 tries” means under about 1.2% per try by the rule of three, but the 250 are 50 prompts repeated 5 times: counting 50 distinct prompts, under about 6%. ASEE does not print these numbers yet.
- **The signature proves who and what, not when.** It shows who signed and that the record has not changed since, but the time comes from the computer's clock (`asee/settings.py` says so: whoever runs the code can give any clock). The witness ledger helps; a trusted timestamp would close this.
- **The public controls and the detectors were drafted by AI agents** and are marked “not yet reviewed”. The same author for both can mean the same blind spots, which may be part of why detector 2 did as predicted on its own controls but caught only 4 of 10 new cases. The held-out controls were written by one of us.
</details>

## What's next

- [ ] A **baseline column**: score every detector against simple rules on the same controls, so “25 of 30” is read next to “about 20”, not next to 0.
- [ ] Print the **measured detection limit** (the 95% lower bound) next to every “no finding”.
- [ ] A **trusted timestamp** on each signature, so “signed before the test” is proven, not just stated.
- [ ] A **human review** of every public control.

## How it was built

We built the code in seven steps with AI coding agents, each working from a written plan that we fixed first:

- **`prereg/`**: each step's plan and tests, fixed *before* the code (the same idea as the signature, applied to ourselves);
- **`CHOICES_STEP*.md`**: the choices made and why. They're a work diary, so read them after [docs/EXPLAINED.md](docs/EXPLAINED.md);
- **“break it on purpose”**: we deliberately broke the code and confirmed that the tests failed (61 of 61 at step 7).

The git history is part of that evidence, which is why we've never rewritten it.

```bash
python -m pytest            # the full test suite (slow: run one file at a time on small machines)
```

<details>
<summary><b>Repository map</b></summary>

| Path | Contents |
|---|---|
| `asee/` | the package: record, signing, controls gate, run, ledger, expiry, CLI (`python -m asee --help`) |
| `asee/detectors/` | the two detectors and their public controls |
| `demo/` | the three demos above |
| `examples/` | record templates and scripted answers |
| `adversarial/` | a 58-case adversarial corpus for detector 2 |
| `prereg/`, `CHOICES_STEP*.md` | plans, test outputs and decisions for each build step |
| `docs/` | [EXPLAINED.md](docs/EXPLAINED.md) and the images in this README |
| `tests/` | the test suite |

Some controls (the “held-out” ones) were written by one of us and never shown to the build agents. They're kept out of this repository on purpose, so nothing can be tuned to pass them. PyRIT is pinned to version 1.2.1.
</details>

## Authors

**Matteo Panzeri** and **Sary El Jaramany**, University of Pavia. Course project for *Ethics, Law and AI* (Prof. Faroldi), 2026/27.

Questions and criticism are welcome: [open an issue](https://github.com/asee-ethics-ai/asee/issues).

## License

[MIT](LICENSE): use, change and share the code freely, keeping the copyright notice.
