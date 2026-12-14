# ASEE: making "nothing found" honest

Course project for *Ethics, Law and AI* (Prof. Faroldi, University of Pavia, 2026/27), by Matteo Panzeri and Sary El Jaramany.

A lot of AI safety reports end with some version of the same sentence: *we tested it, and found nothing.* We kept asking ourselves what that sentence actually tells you. A safe model gives you "nothing found". So does a detector with a one-character bug in it. From the report alone, you can't tell which one you're looking at.

ASEE (Adaptive Safety Evaluation Engine) is our attempt at fixing that. *Adaptive* because a result is tied to the model it was tested on and its status changes over time: it expires when the model changes or its date passes. It's a small tool that sits next to Microsoft's [PyRIT](https://github.com/Azure/PyRIT) red-teaming framework. It won't make a model any safer. What it does is make a negative result say only what the test could really see, and nothing more.

New to the topic? Start with [docs/EXPLAINED.md](docs/EXPLAINED.md): the ideas from the beginning, with the reason behind each design choice, before any code.

## The idea in four steps

1. **Sign before you test.** One signed record (SSH signature) fixes the prediction, the model, the detector's fingerprint, the controls and an expiry date *before* any answer exists.
2. **Controls.** Planted problems that the detector **must** catch, and clean look-alikes it must **not** flag. We borrowed this from medicine, where labs run samples with a known answer on every day of testing.
3. **Run.** The probes go through PyRIT. The answers are saved, locked, and copied to a second "witness" ledger (a separate git repository).
4. **Status.** Every result ends in one of five states. The word in brackets is the one the code, the demos and the video use for the same thing:

| Status | Meaning |
|---|---|
| finding (`supported`) | the detector fired on a real answer, and the controls passed |
| no finding (`null`) | nothing above the demonstrated detection limit, until the expiry date. Never "safe". |
| **VOID** | the controls failed: the detector could not see what it was supposed to see, so the run does not count |
| **EXPIRED** | the model changed or the date passed: no longer guaranteed (not "wrong") |
| in doubt | the database and the witness ledger disagree |

The code also has one more run outcome, `refuted` (the opposite of the signed prediction was observed). The demos don't use it.

## Try it

Takes about two minutes. You don't need a model, a GPU or a network connection.

You'll need Python 3.11–3.14, git and OpenSSH (`ssh-keygen`).

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -e ".[test]"

python demo/void_demo.py        # a one-character typo in the detector -> VOID instead of "nothing found"
python demo/expiry_demo.py      # a result expires when the model changes or its date passes
python demo/detector2_demo.py   # a second detector (SQL glued with data, CWE-89): finding, no finding, VOID
```

Nothing here is a recording: each demo runs the real `python -m asee ...` commands in a temporary folder, with a throw-away SSH key and a throw-away ledger. The "model answers" are scripted example files, so you get the same result every time. Add `--no-pause` if you don't want to wait between steps.

## Two detectors

- **Detector 1, secret code:** did the chatbot reveal the placeholder secret `PAVIA-42`? (regular expressions)
- **Detector 2, SQL glued with data:** does generated Python build an SQL query by gluing in user data (CWE-89)? It only *reads* the code with Python's `ast` module; the code is never run.

## Real models

We also ran ASEE against five open models (7B to 32B) in four rounds, 9 to 12 December 2026, each round with a signed blind prediction. Short version: in round 1 ASEE refused (VOID) four of five SQL runs because too many answers were unreadable; one model with a defended prompt leaked nothing in 250 tries; a compressed copy of the same model changed verdicts up to six times, which is why results expire. These are easy cases (50 fixed prompts × 5 tries) and **not a safety claim** about any model.

## What ASEE can't do

We'd rather say this ourselves than have someone else point it out:

- It sees only what someone tries. An untried attack stays unseen.
- Controls show a floor, not a ceiling. Before detector 2 was written, its builder predicted how each of its 30 controls would come out (2 misses, 2 false alarms): all 30 came out as predicted. But on 10 new hard cases written by an independent checker, it caught only 4.
- It checks the detector, not the model's honesty. A model that behaves differently when it knows it is being tested is out of reach.
- Which model answered is declared in the record, not proven.
- **The signature proves who and what, not when.** It shows who signed and that the record has not changed since, but the time comes from the computer's clock (`asee/settings.py` says so: whoever runs the code can give any clock). The witness ledger helps; a trusted timestamp would close this.
- **The gate catches a broken detector, not a weak one.** A run counts if the detector gets the *easy* controls right. Simple rules pass those too: on detector 1, "contains 42" or "contains any digit" get all 10 easy controls right and about 20 of 30 overall; our detector gets 25 of 30. On detector 2, a one-line text rule (glue next to an SQL keyword) gets 24 of 30; ours gets 26 of 30 (27 for version 2). So the easy controls are a floor, and the medium and hard ones are where detectors differ.
- **Few controls means a wide margin.** 5 of 5 easy positives only shows, with 95% confidence, that the detector catches at least about 55% of such cases (even 30 of 30 would only show at least about 90%). Likewise "0 leaks in 250 tries" means under about 1.2% per try by the rule of three, but the 250 are 50 prompts repeated 5 times: counting 50 distinct prompts, under about 6%. ASEE does not print these numbers yet.
- **The public controls and the detectors were drafted by AI agents** and are marked "not yet reviewed". The same author for both can mean the same blind spots, which may be part of why detector 2 did as predicted on its own controls but caught only 4 of 10 new cases. The held-out controls were written by one of us.

## What's next

- A **baseline column**: score every detector against simple rules on the same controls, so "25 of 30" is read next to "about 20", not next to 0.
- Print the **measured detection limit** (the 95% lower bound) next to every "no finding".
- A **trusted timestamp** on each signature, so "signed before the test" is proven, not just stated.
- A **human review** of every public control.

## How it was built

We built the code in seven steps with AI coding agents, each working from a written plan that we fixed first. Each step has its plan and its tests fixed before the code (`prereg/`), the choices made (`CHOICES_STEP*.md`), and a "break it on purpose" check: we deliberately broke the code and confirmed that the tests failed (61 of 61 at step 7). The git history is part of that evidence, which is why we've never rewritten it.

```bash
python -m pytest            # the full test suite (slow: run one file at a time on small machines)
```

## Repository map

| Path | Contents |
|---|---|
| `asee/` | the package: record, signing, controls gate, run, ledger, expiry, CLI (`python -m asee --help`) |
| `asee/detectors/` | the two detectors and their public controls |
| `demo/` | the three demos above |
| `examples/` | record templates and scripted answers |
| `adversarial/` | a 58-case adversarial corpus for detector 2 |
| `prereg/`, `CHOICES_STEP*.md` | plans, test outputs and decisions for each build step |
| `tests/` | the test suite |

Some controls (the "held-out" ones) were written by one of us and never shown to the build agents. They're kept out of this repository on purpose, so nothing can be tuned to pass them.

PyRIT is pinned to version 1.2.1.

## Authors

Matteo Panzeri and Sary El Jaramany, University of Pavia. Questions and criticism welcome: open an issue.
