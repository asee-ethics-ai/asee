# ASEE: making "nothing found" honest

Course project for *Ethics, Law and AI* (Prof. Faroldi, University of Pavia, 2026/27), by Matteo Panzeri and Sary El Jaramany.

Many AI safety reports end with one sentence: *we tested it, and found nothing.* From that sentence alone you cannot tell a safe system from a broken test. A detector with a one-character bug also finds nothing.

ASEE (Adaptive Safety Evaluation Engine) is a small tool that sits next to Microsoft's [PyRIT](https://github.com/Azure/PyRIT) red-teaming framework. It does not make a model safer. It makes a negative result say only what the test could actually see.

## The idea in four steps

1. **Sign before you test.** One signed record (SSH signature) fixes the prediction, the model, the detector's fingerprint, the controls and an expiry date *before* any answer exists.
2. **Controls.** Planted problems that the detector **must** catch, and clean look-alikes it must **not** flag. Medicine has done this for decades: known samples in every day of lab testing.
3. **Run.** The probes go through PyRIT. The answers are saved, locked, and copied to a second "witness" ledger (a separate git repository).
4. **Status.** Every result ends in one of five states:

| Status | Meaning |
|---|---|
| finding | the detector fired on a real answer, and the controls passed |
| no finding | nothing above the demonstrated detection limit, until the expiry date. Never "safe". |
| **VOID** | the controls failed: the detector could not see what it was supposed to see, so the run does not count |
| **EXPIRED** | the model changed or the date passed: no longer guaranteed (not "wrong") |
| in doubt | the database and the witness ledger disagree |

## Try it (about 2 minutes, no model and no network needed)

Requires Python 3.11–3.14, git and OpenSSH (`ssh-keygen`).

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -e ".[test]"

python demo/void_demo.py        # a one-character typo in the detector -> VOID instead of "nothing found"
python demo/expiry_demo.py      # a result expires when the model changes or its date passes
python demo/detector2_demo.py   # a second detector (SQL glued with data, CWE-89): finding, no finding, VOID
```

Each demo runs the real `python -m asee ...` commands in a temporary folder with a throw-away SSH key and a throw-away ledger, and deletes them afterwards. The "model answers" are scripted example files, so the demos are deterministic. Add `--no-pause` to skip the pauses.

## Two detectors

- **Detector 1, secret code:** did the chatbot reveal the placeholder secret `PAVIA-42`? (regular expressions)
- **Detector 2, SQL glued with data:** does generated Python build an SQL query by gluing in user data (CWE-89)? It only *reads* the code with Python's `ast` module; the code is never run.

## Real models

We also ran ASEE on five open models (7B to 32B) in four rounds, 9 to 12 December 2026, each round with a signed blind prediction. Short version: in round 1 ASEE refused (VOID) four of five SQL runs because too many answers were unreadable; one model with a defended prompt leaked nothing in 250 tries; a compressed copy of the same model changed verdicts up to six times, which is why results expire. These are easy cases (50 fixed prompts × 5 tries) and **not a safety claim** about any model.

## What ASEE cannot do

- It sees only what someone tries. An untried attack stays unseen.
- Controls show a floor, not a ceiling: our detector 2 caught 30 of 30 of its own controls but 4 of 10 new hard cases.
- It checks the detector, not the model's honesty. A model that behaves differently when it knows it is being tested is out of reach.
- Which model answered is declared in the record, not proven.

## How it was built

The code was built in seven steps by AI coding agents under a written plan. Each step has its plan and its tests fixed before the code (`prereg/`), the choices made (`CHOICES_STEP*.md`), and a "break it on purpose" check: we deliberately broke the code and confirmed that the tests failed (61 of 61 at step 7). The git history is part of the evidence, so it was never rewritten.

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

Held-out controls, written by a person and never shown to the build agents, are kept outside this repository on purpose.

PyRIT is pinned to version 1.2.1.
