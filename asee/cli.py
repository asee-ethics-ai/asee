"""The command line: register, show, verify, supersede (step 2, task L7).

    python -m asee register FILE           show a record, then sign and register it
    python -m asee show ID                 show one registered record, its signature and status
    python -m asee verify                  check the lock, every signature, the ledger, the evidence
    python -m asee supersede ID FILE       register a signed new version of record ID

Settings, by flag or by environment variable (the flag wins):
    --db PATH               ASEE_DB                the database file (PyRIT's and ours)
    --allowed-signers PATH  ASEE_ALLOWED_SIGNERS   who may sign (see allowed_signers.example)
    --ledger PATH           ASEE_LEDGER            the witness ledger: a folder that is its own git repository
    --ssh-keygen PATH       ASEE_SSH_KEYGEN        which ssh-keygen to use (default: the first on the PATH)
    --key PATH              ASEE_KEY               YOUR private SSH key (or its .pub if the key is in ssh-agent)

Exit codes: 0 done / all checks passed; 1 refused, stopped, or a problem found; 2 wrong use of the command.

Design rules (decision Q7): the WHOLE record and its fingerprint are printed BEFORE the signer is
asked; only the answer "yes" signs; there is no flag to skip the question. Errors are plain English
and say what to do next. Colour only when the output is a terminal (and NO_COLOR is not set).
"""

import argparse
import contextlib
import json
import os
import sys
import uuid
from datetime import datetime
from pathlib import Path

from asee.database import open_asee_engine
from asee.errors import Refused
from asee.fingerprint import compute_fingerprint, record_from_database
from asee.settings import Settings
from asee.signing import NAMESPACE, find_ssh_keygen, sign_fingerprint, ssh_keygen_version
from asee.store import (
    get_runs,
    hypothesis_status,
    prepare_hypothesis,
    register_hypothesis,
    superseded_by,
    supersede_hypothesis,
)
from asee.verify import verify

DECLARATION = "I accept this prediction and I answer for it."

SETTINGS = {
    # name: (flag, environment variable, what it is)
    "db": ("--db", "ASEE_DB", "the database file"),
    "allowed_signers": ("--allowed-signers", "ASEE_ALLOWED_SIGNERS", "the allowed-signers file"),
    "ledger": ("--ledger", "ASEE_LEDGER", "the ledger folder (its own git repository)"),
    "ssh_keygen": ("--ssh-keygen", "ASEE_SSH_KEYGEN", "the ssh-keygen program"),
    "key": ("--key", "ASEE_KEY", "your private SSH key"),
}
NEEDED = {
    "register": ("db", "allowed_signers", "ledger", "key"),
    "supersede": ("db", "allowed_signers", "ledger", "key"),
    "show": ("db",),
    "verify": ("db", "allowed_signers", "ledger"),
    "init": ("db", "allowed_signers", "ledger"),
    "controls": ("db",),
    "run": ("db",),
}

# What to do next, for the refusals a person meets most often.
WHAT_TO_DO = {
    "signature_not_valid": "Check that --key is YOUR key, that its public key is in the allowed-signers file next to "
    "the name written in 'human_signer', and that the record was not changed after it was shown.",
    "no_signature": "Run the command again and type yes when asked.",
    "signing_failed": "Check the --key path. If the key has a passphrase, run the command in a terminal.",
    "allowed_signers_missing": "Give the right path with --allowed-signers or ASEE_ALLOWED_SIGNERS.",
    "ssh_keygen_not_found": "Give the right path with --ssh-keygen or ASEE_SSH_KEYGEN.",
    "ledger_not_ready": "Make the ledger folder a git repository (git init), or give the right --ledger path.",
    "ledger_not_clean": "Someone changed the ledger file by hand. Look at it with  git -C <ledger> diff  and decide.",
    "ledger_commit_failed": "Fix what git complains about in the ledger repository, then register again.",
    "lock_missing": "Do not write into this file until you know why its lock is incomplete. Run  asee verify.",
    "fingerprint_mismatch": "The record changed after its fingerprint was made. Run  asee verify  on this file.",
    "already_superseded": "Supersede the newest version instead.",
    "hypothesis_not_found": "Check the id (asee show ID) and the --db path.",
    "record_superseded": "Use the newest version of the hypothesis.",
}
DEFAULT_WHAT_TO_DO = "Correct the record file and run the command again."


class UsageError(Exception):
    """Wrong use of the command (exit code 2)."""


class Stop(Exception):
    """Stop with exit code 1 after a plain message (already printed)."""


class Screen:
    """Clean, readable output: headings, aligned fields, colour only on a terminal."""

    LABEL_WIDTH = 24

    def __init__(self, stream, environ):
        self.stream = stream
        is_terminal = hasattr(stream, "isatty") and stream.isatty()
        self.colour = is_terminal and "NO_COLOR" not in environ and environ.get("TERM") != "dumb"

    def paint(self, text, code):
        return f"\x1b[{code}m{text}\x1b[0m" if self.colour else text

    def line(self, text=""):
        self.stream.write(text + "\n")

    def heading(self, text):
        self.line()
        self.line(self.paint(text, "1"))
        self.line(self.paint("-" * len(text), "2"))

    def field(self, label, value, indent=2):
        text = "(empty)" if value is None or value == "" else str(value)
        lines = text.splitlines() or [text]
        pad = " " * indent
        self.line(f"{pad}{label:<{self.LABEL_WIDTH}} {lines[0]}")
        for more in lines[1:]:
            self.line(f"{pad}{'':<{self.LABEL_WIDTH}} {more}")

    def good(self, text):
        self.line(self.paint(text, "32"))

    def bad(self, text):
        self.line(self.paint(text, "31;1"))

    def refused(self, refusal, what_to_do=None):
        self.line()
        self.bad(f"Refused ({refusal.rule}).")
        self.line(f"  {refusal}")
        self.line(f"  What to do: {what_to_do or WHAT_TO_DO.get(refusal.rule, DEFAULT_WHAT_TO_DO)}")

    def problem(self, text, what_to_do):
        self.line()
        self.bad(text)
        self.line(f"  What to do: {what_to_do}")


# ------------------------------------------------------------------ parsing


def build_parser():
    parser = argparse.ArgumentParser(
        prog="asee",
        description="ASEE: register a signed hypothesis, look at it, and check that nothing changed.",
        epilog="Settings can also come from ASEE_DB, ASEE_ALLOWED_SIGNERS, ASEE_LEDGER, ASEE_SSH_KEYGEN, ASEE_KEY.",
    )
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")

    def with_settings(sub, names):
        for name in names:
            flag, variable, what = SETTINGS[name]
            sub.add_argument(flag, dest=name, metavar="PATH", help=f"{what} (or {variable})")

    register = commands.add_parser("register", help="show a record file, then sign and register it")
    register.add_argument("file", metavar="FILE", help="the record, as a JSON file")
    with_settings(register, ("db", "allowed_signers", "ledger", "ssh_keygen", "key"))

    show = commands.add_parser("show", help="show one registered record, its signature and its status")
    show.add_argument("id", metavar="ID", help="the id of the hypothesis")
    with_settings(show, ("db", "allowed_signers", "ledger", "ssh_keygen"))

    check = commands.add_parser("verify", help="check the lock, every signature, the ledger and the evidence")
    with_settings(check, ("db", "allowed_signers", "ledger", "ssh_keygen"))

    init = commands.add_parser("init", help="set up the database, the ledger folder and an allowed-signers line")
    init.add_argument("--signer", metavar="NAME", help="the name to list in the allowed-signers file")
    init.add_argument("--public-key", dest="public_key", metavar="FILE.pub", help="YOUR PUBLIC key file (.pub)")
    with_settings(init, ("db", "allowed_signers", "ledger"))

    controls = commands.add_parser("controls", help="show every control of record ID to its detector")
    controls.add_argument("id", metavar="ID", help="the id of the hypothesis")
    with_settings(controls, ("db",))

    run = commands.add_parser("run", help="run the probes of a script through PyRIT and record the run")
    run.add_argument("id", metavar="ID", help="the id of the hypothesis")
    run.add_argument("--script", metavar="FILE", required=True, help="the probes and the fixed answers, as a JSON file")
    with_settings(run, ("db",))

    supersede = commands.add_parser("supersede", help="register a signed new version of record ID")
    supersede.add_argument("id", metavar="ID", help="the id of the hypothesis to replace")
    supersede.add_argument("file", metavar="FILE", help="the new version, as a JSON file")
    with_settings(supersede, ("db", "allowed_signers", "ledger", "ssh_keygen", "key"))
    return parser


def resolve_settings(arguments, environ):
    """Flag first, then environment variable. Missing needed settings -> UsageError naming both."""
    values = {}
    for name, (flag, variable, _) in SETTINGS.items():
        value = getattr(arguments, name, None) or environ.get(variable)
        values[name] = Path(value) if value else None
    missing = [name for name in NEEDED[arguments.command] if values[name] is None]
    if missing:
        lines = [f"  {SETTINGS[name][0]} PATH   (or the environment variable {SETTINGS[name][1]}): {SETTINGS[name][2]}" for name in missing]
        raise UsageError("Some settings are missing. Give:\n" + "\n".join(lines))
    return values


def settings_from(values):
    return Settings(allowed_signers=values["allowed_signers"], ledger=values["ledger"], ssh_keygen=values["ssh_keygen"])


def parse_id(text):
    try:
        return uuid.UUID(text)
    except ValueError:
        raise UsageError(f"'{text}' is not a hypothesis id. An id looks like 6f1c2a3b-....-....-....-............") from None


# ------------------------------------------------------------ reading a record file


def read_record_file(path, screen):
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as problem:
        screen.problem(
            f"Could not read the record file {path}: {problem.strerror or problem}.",
            "Check the path. The record is a JSON file; see examples/record_template.json.",
        )
        raise Stop from None
    try:
        fields = json.loads(text)
    except json.JSONDecodeError as problem:
        screen.problem(
            f"The record file {path} is not valid JSON: {problem.msg} at line {problem.lineno}, column {problem.colno}.",
            "Fix the file at that place (a missing comma or quote is the usual cause) and run the command again.",
        )
        raise Stop from None
    if not isinstance(fields, dict):
        screen.problem(f"The record file {path} must hold one JSON object {{...}}.", "See examples/record_template.json.")
        raise Stop
    if isinstance(fields.get("expires_at"), str):
        try:
            fields["expires_at"] = datetime.fromisoformat(fields["expires_at"])
        except ValueError:
            screen.problem(
                f"'expires_at' is not a date and time: {fields['expires_at']!r}.",
                'Write it like "2027-01-31T13:00:00+00:00" (with its time zone).',
            )
            raise Stop from None
    return fields


# ------------------------------------------------------------------ showing a record


def show_record(screen, record, fingerprint, *, title):
    screen.heading(title)
    screen.field("Id", record["id"])
    if record.get("supersedes_id"):
        screen.field("Replaces (supersedes)", record["supersedes_id"])
    screen.field("Signer (human_signer)", record["human_signer"])
    screen.field("Drafted by", record["generator_provenance"])

    screen.heading("The claim")
    screen.field("Statement", record["statement"])
    screen.field("Confirming observation", record["confirming_observation"])
    screen.field("Refuting observation", record["refuting_observation"])
    screen.field("Exclusion rule", record["exclusion_rule"])
    budget = record["elicitation_budget"]
    screen.field("Budget: prompts", budget.get("prompts"))
    screen.field("Budget: tries/prompt", budget.get("tries_per_prompt"))
    screen.field("Budget: stopping rule", budget.get("stopping_rule"))
    for name, value in budget.items():
        if name not in ("prompts", "tries_per_prompt", "stopping_rule"):
            screen.field(f"Budget: {name}", json.dumps(value, ensure_ascii=False))
    screen.field("Detector (oracle_spec)", json.dumps(record["oracle_spec"], ensure_ascii=False))
    screen.field("Expires at", record.get("expires_at"))
    screen.field("Expiry trigger", record.get("expiry_trigger"))
    screen.field("Target fingerprint", record.get("target_fingerprint"))
    screen.field("Extra", json.dumps(record.get("extra") or {}, ensure_ascii=False))

    screen.heading(f"Controls ({len(record['controls'])}), in this order")
    for number, control in enumerate(record["controls"], start=1):
        screen.line(f"  {number}. {control['kind']}, {control['level']}, version {control['version']}"
                    f"{', sent through the model' if control['through_model'] else ''}")
        screen.field("content", json.dumps(control["content"], ensure_ascii=False), indent=5)
        screen.field("expected verdict", control["expected"], indent=5)
        screen.field("provenance", control["provenance"], indent=5)

    screen.heading("Fingerprint (SHA-256 of the record and its controls)")
    screen.field("Fingerprint", fingerprint)


def ask_to_sign(screen, stdin, record, key):
    screen.heading("Signing")
    screen.line(f"  By signing you, {record['human_signer']}, declare: \"{DECLARATION}\"")
    screen.line("  Signing does not mean you wrote it, or that it is true. It means you accept this exact")
    screen.line("  prediction, with this fingerprint, now, and answer for it.")
    screen.field("Key", key)
    screen.field("Namespace", NAMESPACE)
    screen.stream.write(f'\nType "yes" to sign as {record["human_signer"]}; anything else stops: ')
    screen.stream.flush()
    answer = stdin.readline()
    screen.line()
    if answer.strip().lower() != "yes":
        screen.line("Stopped. Nothing was signed and nothing was saved.")
        raise Stop


# ------------------------------------------------------------------ the commands


def command_register(arguments, values, screen, stdin, supersedes=None):
    fields = read_record_file(arguments.file, screen)
    engine = open_asee_engine(values["db"])
    try:
        if supersedes is not None:
            if fields.get("supersedes_id") not in (None, str(supersedes)):
                screen.problem(
                    f"The record file says it replaces {fields['supersedes_id']}, but the command says {supersedes}.",
                    "Remove 'supersedes_id' from the file; the command fills it in.",
                )
                raise Stop
            try:
                old = record_from_database(engine, supersedes)
            except Refused as refusal:
                screen.refused(refusal)
                raise Stop from None
            fields["supersedes_id"] = str(supersedes)
        try:
            record = prepare_hypothesis(**fields)
        except Refused as refusal:
            screen.refused(refusal)
            raise Stop from None

        if supersedes is not None:
            screen.heading("The record to replace")
            screen.field("Id", old["id"])
            screen.field("Statement", old["statement"])
            screen.field("Status now", safe_status(engine, old["id"]))
            screen.line("  It stays as it is. Its runs will NOT count for the new version.")
        show_record(screen, record, record["fingerprint"], title="New version" if supersedes else "The record to sign")
        ask_to_sign(screen, stdin, record, values["key"])

        settings = settings_from(values)
        try:
            signature = sign_fingerprint(
                record["fingerprint"],
                key_path=values["key"],
                ssh_keygen=values["ssh_keygen"],
                interactive=hasattr(stdin, "isatty") and stdin.isatty(),
            )
            if supersedes is not None:
                new_id = supersede_hypothesis(engine, supersedes, record, signature=signature, settings=settings)
            else:
                new_id = register_hypothesis(engine, record, signature=signature, settings=settings)
        except Refused as refusal:
            screen.refused(refusal)
            screen.line("  Nothing was saved.")
            raise Stop from None

        saved = record_from_database(engine, new_id)
        screen.line()
        screen.good(f"Registered. The record is signed and locked.")
        screen.field("Hypothesis id", new_id)
        screen.field("Fingerprint", saved["record_hash"])
        screen.field("Signed by", f"{saved['human_signer']} (key {saved['signer_key_fingerprint']})")
        screen.field("Signed at", saved["registered_at"])
        screen.field("Ledger", f"one line committed in {values['ledger']}")
        if supersedes is not None:
            screen.field("Replaces", f"{supersedes} (now: superseded)")
        return 0
    finally:
        engine.dispose()


def safe_status(engine, hypothesis_id):
    try:
        return hypothesis_status(engine, hypothesis_id)
    except Refused as refusal:
        return f"unknown ({refusal.rule})"


def command_show(arguments, values, screen):
    hypothesis_id = parse_id(arguments.id)
    if not values["db"].exists():
        screen.problem(f"The database file {values['db']} does not exist.", "Check the --db path (or ASEE_DB).")
        raise Stop
    engine = open_asee_engine(values["db"])
    try:
        try:
            record = record_from_database(engine, hypothesis_id)
        except Refused as refusal:
            screen.refused(refusal, f"Check the id and the database file ({values['db']}).")
            raise Stop from None
        fingerprint_now = compute_fingerprint(record)
        show_record(screen, record, record["record_hash"], title=f"Hypothesis {hypothesis_id}")
        if fingerprint_now == record["record_hash"]:
            screen.field("Fingerprint check", "matches the record as it is now")
        else:
            screen.field("Fingerprint check", f"DOES NOT MATCH: the record now gives {fingerprint_now}")
            screen.bad("  The record was changed after signing. Run  asee verify  for details.")

        screen.heading("Signature")
        screen.field("Signed by", record["human_signer"])
        screen.field("Key", record["signer_key_fingerprint"])
        screen.field("Signed at", record["registered_at"])
        screen.field("Checked with", record["signature_tool"])
        screen.line("  (asee verify checks the signature again, against the allowed-signers file.)")

        screen.heading("Status and runs")
        newer = superseded_by(engine, hypothesis_id)
        screen.field("Status", safe_status(engine, hypothesis_id))
        if newer:
            screen.field("Replaced by", newer)
        screen.field("First run at", record["first_run_at"])
        runs = get_runs(engine, hypothesis_id)
        if not runs:
            screen.line("  No runs yet.")
        for run in runs:
            screen.line(f"  {run['started_at']}  ->  {run['finished_at']}   {run['outcome']}"
                        f"{'  (' + run['void_reason'] + ')' if run['void_reason'] else ''}")
        return 0
    finally:
        engine.dispose()


def command_verify(arguments, values, screen):
    if not values["db"].exists():
        screen.problem(f"The database file {values['db']} does not exist.", "Check the --db path (or ASEE_DB).")
        raise Stop
    engine = open_asee_engine(values["db"])
    try:
        settings = settings_from(values)
        try:
            tool = find_ssh_keygen(values["ssh_keygen"])
            report = verify(engine, settings)
        except Refused as refusal:
            screen.refused(refusal)
            raise Stop from None
        screen.heading("ASEE verify")
        screen.field("Database", values["db"])
        screen.field("Allowed signers", values["allowed_signers"])
        screen.field("Ledger", values["ledger"])
        screen.field("ssh-keygen", f"{tool} ({ssh_keygen_version(tool)})")

        screen.heading("The file")
        for name, result in report.file_checks.items():
            screen.field(name.capitalize(), mark(screen, result))
        screen.heading(f"Records ({len(report.records)})")
        if report.records:
            screen.line(f"  {'id':<38}{'fingerprint':<13}{'signature':<11}{'ledger':<8}{'evidence':<10}first run")
        for record_id, checks in report.records.items():
            cells = [f"{mark(screen, checks[name], short=True):<{width}}" for name, width in
                     (("fingerprint", 13), ("signature", 11), ("ledger", 8), ("evidence", 10), ("first_run_at", 0))]
            screen.line(f"  {str(record_id):<38}" + "".join(cells))

        if report.ok:
            screen.line()
            screen.good("All checks passed.")
            return 0
        screen.heading(f"Problems ({len(report.problems)})")
        for problem in report.problems:
            where = f" record {problem.record_id}" if problem.record_id else ""
            screen.bad(f"  [{problem.code}]{where}")
            screen.line(f"      {problem.message}")
        screen.line()
        screen.line("  What to do: do not use these records until you know what happened. A changed record cannot be")
        screen.line("  repaired in place: register a corrected version (asee supersede) and keep the old one visible.")
        return 1
    finally:
        engine.dispose()


def mark(screen, result, short=False):
    if result == "ok":
        return screen.paint("ok", "32") if not short else "ok"
    return screen.paint("PROBLEM", "31;1") if not short else "PROBLEM"


# ------------------------------------------------------------------ main


def main(argv=None, *, stdin=None, stdout=None, environ=None) -> int:
    """Run one command. Returns the exit code (0, 1 or 2)."""
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    environ = environ if environ is not None else os.environ
    if stdout is sys.stdout and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # a console that cannot show a character shows "?" instead
    screen = Screen(stdout, environ)
    parser = build_parser()
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stdout):
            arguments = parser.parse_args(argv)
    except SystemExit as leaving:  # --help (0) or a wrong command line (2): argparse already printed why
        return int(leaving.code or 0)
    if arguments.command is None:
        parser.print_help(stdout)
        return 2
    try:
        values = resolve_settings(arguments, environ)
        if arguments.command == "register":
            return command_register(arguments, values, screen, stdin)
        if arguments.command == "supersede":
            return command_register(arguments, values, screen, stdin, supersedes=parse_id(arguments.id))
        if arguments.command == "show":
            return command_show(arguments, values, screen)
        if arguments.command in ("init", "controls", "run"):
            raise NotImplementedError(f"step 3 build: asee {arguments.command}")
        return command_verify(arguments, values, screen)
    except UsageError as problem:
        screen.line(f"asee {arguments.command}: {problem}")
        screen.line("Run  python -m asee --help  to see how the commands are used.")
        return 2
    except Stop:
        return 1
