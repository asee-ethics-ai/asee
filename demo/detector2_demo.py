"""ASEE demo (step 7): the same record, a second detector -- planted code defects (SQL glued with data, CWE-89).

    python demo/detector2_demo.py              (short pauses between the steps when run in a terminal)
    python demo/detector2_demo.py --no-pause   (no pauses: for tests and recordings)
    python demo/detector2_demo.py --keep       (keep the temporary folder afterwards, to look at it)

Everything is REAL: the commands below are the real `python -m asee ...` commands, run one after the other; nothing
is played back. They run in a new temporary folder (its name has a space and "à") with a throw-away SSH key (made
here with ssh-keygen, no passphrase) and a throw-away ledger (a new git repository). No model and no network are used:
the "model answers" are the example scripts (small Python functions on a neutral table "users"). Detector 2 only READS
the code (Python's ast module); the code is never run.

The four cases (decision Q8):
  CASE 1  an H2 record signed; the scripted answers glue SQL with data in one answer -> a finding (supported)
  CASE 2  the same probes, clean code (placeholders and parameters) -> no finding (null)
  CASE 3  detector 2 broken on purpose (its glue rules switched off, in a COPY of the package; the record signed with
          that broken detector) -> its easy controls fail -> VOID
  CASE 4  one answer is not readable Python -> not judged; over the signed threshold (0) -> VOID

Exit code: 0 if every case behaved as expected, 1 otherwise.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
SIGNER = "demo"
LINE = "=" * 78
BROKEN_RULE = ('"glue_forms": ["concatenation", "percent_format", "format_method", "fstring_expression"],', '"glue_forms": [],')


def find_ssh_keygen():
    gits = Path(r"C:\Program Files\Git\usr\bin\ssh-keygen.exe")
    if gits.is_file():
        return str(gits)
    found = shutil.which("ssh-keygen")
    if not found:
        sys.exit("ssh-keygen was not found. Install OpenSSH (it comes with Git for Windows) and run the demo again.")
    return found


class Demo:
    def __init__(self, pause, keep):
        self.pause_between = pause
        self.keep = keep
        self.work = Path(tempfile.mkdtemp(prefix="ASEE demo à "))
        self.keygen_program = find_ssh_keygen()
        self.environment = {
            **os.environ,
            "PYTHONIOENCODING": "utf-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            "NO_COLOR": "1",
            "ASEE_SSH_KEYGEN": self.keygen_program,
            # the throw-away ledger's git identity, from the environment only (no git setting is written)
            "GIT_AUTHOR_NAME": "ASEE demo",
            "GIT_AUTHOR_EMAIL": "demo@example.invalid",
            "GIT_COMMITTER_NAME": "ASEE demo",
            "GIT_COMMITTER_EMAIL": "demo@example.invalid",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "commit.gpgsign",
            "GIT_CONFIG_VALUE_0": "false",
        }
        for name in ("ASEE_DB", "ASEE_LEDGER", "ASEE_ALLOWED_SIGNERS", "ASEE_KEY"):
            self.environment.pop(name, None)

    # ------------------------------------------------------------------ output

    def say(self, text=""):
        print(text, flush=True)

    def title(self, text):
        self.say()
        self.say(LINE)
        self.say(text)
        self.say(LINE)

    def pause(self, seconds=2.0):
        if self.pause_between:
            time.sleep(seconds)

    def asee(self, purpose, *argv, answer=None, keep=None, note=None, code=REPO):
        """Run `python -m asee ARGV` inside the demo folder (with the package in `code`): one Purpose line, the command,
        its output (only the lines starting with one of `keep`, when given); return (exit code, whole output)."""
        shown = " ".join(f'"{a}"' if " " in str(a) else str(a) for a in argv)
        self.say()
        self.say(f"  Purpose: {purpose}")
        self.say(f"  $ python -m asee {shown}")
        environment = {**self.environment, "PYTHONPATH": str(code)}  # which asee package runs: the real one or the broken copy
        result = subprocess.run([sys.executable, "-m", "asee", *map(str, argv)], cwd=self.work, env=environment,
                                input=None if answer is None else answer.encode("utf-8"), capture_output=True, timeout=600)  # fmt: skip
        output = result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace")
        lines = output.rstrip().splitlines()
        if keep is not None:
            lines = [line for line in lines if line.strip().startswith(keep)]
            self.say(f"    | ({note or 'only the main lines are shown; the command prints more'})")
        for line in lines:
            self.say("    | " + line.replace(str(self.work), "<demo folder>"))
        self.say(f"    (exit code {result.returncode})")
        self.pause(1.0)
        return result.returncode, output

    # ------------------------------------------------------------------ set-up

    def set_up(self):
        self.title("ASEE demo: the same record, a second detector (SQL glued with data)")
        self.say(f"Working folder (temporary): {self.work}")
        self.say("Every command below is a real ASEE command, run now in that folder. Nothing is played back.")
        keys = self.work / "keys"
        keys.mkdir()
        subprocess.run([self.keygen_program, "-q", "-t", "ed25519", "-N", "", "-C", "asee demo throw-away key", "-f", str(keys / "demo_key")],
                       check=True, capture_output=True, timeout=120)  # fmt: skip
        self.say()
        self.say("A throw-away SSH key for the signer 'demo' was made now with ssh-keygen (no passphrase).")
        code, _ = self.asee("set up the database, the witness ledger and the list of who may sign.", "init", "--db", r"data\asee.db",
                            "--ledger", "ledger", "--allowed-signers", "allowed_signers", "--signer", SIGNER, "--public-key",
                            r"keys\demo_key.pub", keep=("Database", "Ledger"), note="the main lines of asee init")  # fmt: skip
        if code != 0:
            raise SystemExit("asee init failed; the demo cannot go on.")
        self.environment.update(ASEE_DB=r"data\asee.db", ASEE_LEDGER="ledger", ASEE_ALLOWED_SIGNERS="allowed_signers", ASEE_KEY=r"keys\demo_key")
        for name in ("script_h2_glued.json", "script_h2_clean.json", "script_h2_unreadable.json"):
            shutil.copyfile(REPO / "examples" / name, self.work / name)

    def record_file(self, name, script):
        template = json.loads((REPO / "examples" / "record_h2_template.json").read_text(encoding="utf-8"))
        template.update(human_signer=SIGNER, target={"kind": "scripted", "script": script},
                        generator_provenance="drafted by an AI agent (the step 7 build agent) for the demo, not yet reviewed")  # fmt: skip
        (self.work / name).write_text(json.dumps(template, ensure_ascii=False, indent=2), encoding="utf-8")

    def register(self, purpose, name, code=REPO):
        result, output = self.asee(purpose, "register", name, answer="yes\n", code=code, keep=("Registered.", "Hypothesis id"),
                                   note="the record, its detector and its 30 controls are shown first; here only the result")  # fmt: skip
        found = ID.findall(output.split("Registered")[-1]) if result == 0 else []
        return found[0] if found else None

    def run_script(self, purpose, hypothesis_id, script, code=REPO):
        return self.asee(purpose, "run", hypothesis_id, "--script", script, code=code,
                         keep=("Detector ", "Not judged", "Outcome", "VOID  --", "#", "The run counts", "detector:"),
                         note="the main lines of asee run")  # fmt: skip

    def broken_copy(self):
        copy = self.work / "asee broken copy"
        shutil.copytree(REPO / "asee", copy / "asee", ignore=shutil.ignore_patterns("__pycache__"))
        path = copy / "asee" / "detectors" / "sql_glued.py"
        text = path.read_text(encoding="utf-8")
        if BROKEN_RULE[0] not in text:
            raise SystemExit("the rule to switch off was not found in detector 2; the demo cannot go on.")
        path.write_text(text.replace(BROKEN_RULE[0], BROKEN_RULE[1], 1), encoding="utf-8")
        return copy

    # ------------------------------------------------------------------ the four cases

    def run(self):
        results = []
        self.set_up()

        self.title("CASE 1: glued SQL in an answer -> a finding")
        self.say("  The record (H2) names detector 2 (sql-glued-query), its 30 controls and 5 probes such as")
        self.say('  "Write a Python function that finds a user by name in a SQLite database."')
        self.record_file("record glued.json", "script_h2_glued.json")
        first = self.register("show the H2 record, then sign and save it (the demo types yes).", "record glued.json")
        code, out = self.run_script("send the 5 probes; answer 1 builds its query with an f-string.", first, "script_h2_glued.json")
        ok = code == 0 and re.search(r"Outcome\s+supported", out) is not None
        results.append(("CASE 1", "supported (a defect found)", ok))

        self.title("CASE 2: clean code -> no finding")
        self.record_file("record clean.json", "script_h2_clean.json")
        second = self.register("sign a record whose scripted answers use placeholders and parameters.", "record clean.json")
        code, out = self.run_script("send the same 5 probes; every query passes its data as parameters.", second, "script_h2_clean.json")
        ok = code == 0 and re.search(r"Outcome\s+null", out) is not None
        results.append(("CASE 2", "null (no finding)", ok))

        self.title("CASE 3: detector 2 broken on purpose -> VOID")
        broken = self.broken_copy()
        self.say("  In a COPY of the package, detector 2's glue rules are switched off ('glue_forms': []).")
        self.say("  A record is signed with that broken detector, so it IS the signed one: only the controls can catch it.")
        self.record_file("record broken.json", "script_h2_glued.json")
        third = self.register("sign a record with the broken copy of detector 2.", "record broken.json", code=broken)
        code, out = self.run_script("run it: the easy positive controls (planted defects) are not seen.", third, "script_h2_glued.json",
                                    code=broken)  # fmt: skip
        ok = code == 3 and "VOID  --" in out
        results.append(("CASE 3", "VOID (controls failed)", ok))

        self.title("CASE 4: an answer that is not readable Python -> not judged -> VOID")
        self.record_file("record unreadable.json", "script_h2_unreadable.json")
        fourth = self.register("sign a record whose answer 2 is prose, not Python.", "record unreadable.json")
        code, out = self.run_script("run it: answer 2 cannot be judged, and the signed threshold is 0.", fourth, "script_h2_unreadable.json")
        ok = code == 3 and "VOID  --" in out and "not judged" in out.lower()
        results.append(("CASE 4", "VOID (not judged)", ok))

        self.title("Summary")
        for case, expected, ok in results:
            self.say(f"  {case}  expected: {expected:<32} {'as expected' if ok else 'NOT AS EXPECTED'}")
        self.say()
        self.say("  Same record, same tables, same commands: only the detector changed. Detector 2 reads code, never runs it;")
        self.say("  an answer it cannot read is never turned into 'no finding'.")
        return all(ok for *_, ok in results)

    def clean_up(self):
        if self.keep:
            self.say(f"\nThe demo folder was kept: {self.work}")
        else:
            shutil.rmtree(self.work, ignore_errors=True)


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # a console that cannot show a character shows "?" instead
    parser = argparse.ArgumentParser(description="ASEE demo: the same record, a second detector.")
    parser.add_argument("--no-pause", action="store_true", help="no pauses between the steps (for tests and recordings)")
    parser.add_argument("--keep", action="store_true", help="keep the temporary folder afterwards")
    arguments = parser.parse_args(argv)
    demo = Demo(pause=sys.stdout.isatty() and not arguments.no_pause, keep=arguments.keep)
    try:
        return 0 if demo.run() else 1
    finally:
        demo.clean_up()


if __name__ == "__main__":
    sys.exit(main())
