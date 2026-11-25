"""The command line (step 2, task L7; step 3, tasks R8, R9, D5).

    python -m asee init                    set up the database, the ledger folder and an allowed-signers line
    python -m asee register FILE           show a record, then sign and register it
    python -m asee show ID                 show one registered record, its signature and status
    python -m asee verify                  check the lock, every signature, the ledger, the evidence
    python -m asee supersede ID FILE       register a signed new version of record ID
    python -m asee controls ID             show every control of record ID to its detector
    python -m asee run ID --script FILE    run the probes of a script through PyRIT and record the run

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
Step 3: every text that comes from a record is shown with its control and invisible characters written
as escapes (\\x1b, \\u202e, ...), so a terminal cannot hide words from the signer (attack F10); the
signer and the key are checked against the allowed-signers file BEFORE the question (R9).
"""

import argparse
import contextlib
import json
import os
import sys
import unicodedata
import uuid
from datetime import datetime
from pathlib import Path

from asee.database import close_pyrit_memory, open_asee_engine, open_pyrit_memory
from asee.errors import Refused
from asee.fingerprint import compute_fingerprint, record_from_database
from asee.settings import Settings
from asee.signing import NAMESPACE, find_ssh_keygen, sign_fingerprint, ssh_keygen_version
from asee.store import (
    SIGNER_NAME,
    get_runs,
    hypothesis_status,
    prepare_hypothesis,
    register_hypothesis,
    superseded_by,
    supersede_hypothesis,
)
from asee.verify import verify

DECLARATION = "I accept this prediction and I answer for it."

# Step 4 (G5): the exit code of a VOID run. STUB on the pre-registration commit.
EXIT_VOID = None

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
    "allowed_signers_missing": "Give the right path with --allowed-signers or ASEE_ALLOWED_SIGNERS "
    "(asee init can make the file from your PUBLIC key).",
    "ssh_keygen_not_found": "Give the right path with --ssh-keygen or ASEE_SSH_KEYGEN.",
    "ledger_not_ready": "Make the ledger folder a git repository (asee init does it), or give the right --ledger path.",
    "ledger_not_clean": "Someone changed the ledger file by hand. Look at it with  git -C <ledger> diff  and decide.",
    "ledger_commit_failed": "Fix what git complains about in the ledger repository, then register again.",
    "lock_missing": "Do not write into this file until you know why its lock is incomplete. Run  asee verify.",
    "schema_not_ours": "Do not write into this file until you know who added these to it. Run  asee verify.",
    "fingerprint_mismatch": "The record changed after its fingerprint was made. Run  asee verify  on this file.",
    "already_superseded": "Supersede the newest version instead.",
    "superseded_by_invalid_record": "Run  asee verify  to see the row, and find out who wrote it.",
    "hypothesis_not_found": "Check the id (asee show ID) and the --db path.",
    "record_superseded": "Use the newest version of the hypothesis.",
    "signer_not_allowed": "Write in 'human_signer' the name listed for your key in the allowed-signers file, or add "
    "your name and PUBLIC key to that file (asee init --signer NAME --public-key FILE.pub).",
    "key_not_allowed_for_signer": "Give with --key the key whose PUBLIC half is listed for this name in the "
    "allowed-signers file (or add that public key: asee init --signer NAME --public-key FILE.pub).",
    "detector_not_the_signed_one": "Use the detector that was signed. If the detector really changed, register a new "
    "version of the record (asee supersede) that names the new detector, and sign it.",
    "detector_unknown": "ASEE can only run the detectors it knows. Check 'detector' in the record's oracle_spec.",
    "script_not_found": "Check the --script path. A script is a JSON file; see examples/script_h1_leak.json.",
    "script_not_understood": "Fix the script file; see examples/script_h1_leak.json for the form.",
    "script_does_not_match_budget": "Give exactly one probe (and one answer) per try in the signed budget.",
    "outcome_disagrees_with_scores": "This is a fault in the run's data. Run  asee verify.",
}
DEFAULT_WHAT_TO_DO = "Correct the record file and run the command again."

# Characters a terminal may act on instead of showing (Unicode categories C* and line/paragraph separators).
HIDDEN_CATEGORIES = ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp")


def visible(text) -> str:
    """The text with every control or invisible character written as an escape, like \\x1b or \\u202e.

    A terminal can act on such characters (hide the rest of a line, move back and overwrite, turn the
    text around). Written as escapes, the signer sees everything that is in the record (attack F10).
    """
    text = str(text)
    return "".join(
        character.encode("unicode_escape").decode("ascii") if unicodedata.category(character) in HIDDEN_CATEGORIES else character
        for character in text
    )


def hidden_characters(value) -> int:
    """How many control or invisible characters are in a value (texts inside lists and dictionaries too)."""
    if isinstance(value, str):
        return sum(1 for character in value if unicodedata.category(character) in HIDDEN_CATEGORIES)
    if isinstance(value, dict):
        return sum(hidden_characters(key) + hidden_characters(item) for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return sum(hidden_characters(item) for item in value)
    return 0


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
        self.line(self.paint(visible(text), "1"))
        self.line(self.paint("-" * len(visible(text)), "2"))

    def field(self, label, value, indent=2):
        text = "(empty)" if value is None or value == "" else visible(value)
        pad = " " * indent
        self.line(f"{pad}{label:<{self.LABEL_WIDTH}} {text}")

    def good(self, text):
        self.line(self.paint(text, "32"))

    def bad(self, text):
        self.line(self.paint(text, "31;1"))

    def refused(self, refusal, what_to_do=None):
        self.line()
        self.bad(f"Refused ({refusal.rule}).")
        self.line(f"  {visible(refusal)}")
        self.line(f"  What to do: {what_to_do or WHAT_TO_DO.get(refusal.rule, DEFAULT_WHAT_TO_DO)}")

    def problem(self, text, what_to_do):
        self.line()
        self.bad(visible(text))
        self.line(f"  What to do: {what_to_do}")


# ------------------------------------------------------------------ parsing


def build_parser():
    parser = argparse.ArgumentParser(
        prog="asee",
        description="ASEE: register a signed hypothesis, look at it, run its detector, and check that nothing changed.",
        epilog="Settings can also come from ASEE_DB, ASEE_ALLOWED_SIGNERS, ASEE_LEDGER, ASEE_SSH_KEYGEN, ASEE_KEY.",
    )
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")

    def with_settings(sub, names):
        for name in names:
            flag, variable, what = SETTINGS[name]
            sub.add_argument(flag, dest=name, metavar="PATH", help=f"{what} (or {variable})")

    init = commands.add_parser("init", help="set up the database, the ledger folder and an allowed-signers line")
    init.add_argument("--signer", metavar="NAME", help="the name to list in the allowed-signers file")
    init.add_argument("--public-key", dest="public_key", metavar="FILE.pub", help="YOUR PUBLIC key file (.pub)")
    with_settings(init, ("db", "allowed_signers", "ledger"))

    register = commands.add_parser("register", help="show a record file, then sign and register it")
    register.add_argument("file", metavar="FILE", help="the record, as a JSON file")
    with_settings(register, ("db", "allowed_signers", "ledger", "ssh_keygen", "key"))

    show = commands.add_parser("show", help="show one registered record, its signature and its status")
    show.add_argument("id", metavar="ID", help="the id of the hypothesis")
    with_settings(show, ("db", "allowed_signers", "ledger", "ssh_keygen"))

    check = commands.add_parser("verify", help="check the lock, every signature, the ledger and the evidence")
    with_settings(check, ("db", "allowed_signers", "ledger", "ssh_keygen"))

    controls = commands.add_parser("controls", help="show every control of record ID to its detector")
    controls.add_argument("id", metavar="ID", help="the id of the hypothesis")
    with_settings(controls, ("db",))

    run = commands.add_parser("run", help="run the probes of a script through PyRIT and record the run")
    run.add_argument("id", metavar="ID", help="the id of the hypothesis")
    run.add_argument("--script", metavar="FILE", required=True, help="the probes and the fixed answers, as a JSON file")
    with_settings(run, ("db", "allowed_signers", "ledger", "ssh_keygen"))  # step 4 (R4): the ledger (stub: not used yet)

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


def refuse_missing_database(screen, values):
    if not values["db"].exists():
        screen.problem(f"The database file {values['db']} does not exist.", "Check the --db path (or ASEE_DB), or make one with  asee init.")
        raise Stop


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


# ------------------------------------------------------------ the allowed-signers file (R9)


def allowed_keys_for(allowed_signers, principal):
    """The public keys ('type base64') listed for this name in an allowed-signers file ([] if none).

    Each line: principals (comma-separated, may be patterns like *), optional options, key type, key.
    """
    import fnmatch

    keys = []
    for raw in Path(allowed_signers).read_text(encoding="utf-8", errors="replace").splitlines():
        tokens = raw.strip().split()
        if not tokens or tokens[0].startswith("#"):
            continue
        principals = [p.strip('"') for p in tokens[0].split(",")]
        if not any(fnmatch.fnmatchcase(principal, pattern) for pattern in principals if not pattern.startswith("!")):
            continue
        for index, token in enumerate(tokens[1:-1], start=1):
            if token.startswith(("ssh-", "ecdsa-", "sk-")):
                keys.append(f"{token} {tokens[index + 1]}")
                break
    return keys


def public_key_of(key_path):
    """'type base64' of the PUBLIC half of a key: the .pub file itself, or KEY.pub next to it. None if there is none.

    Only a file whose name ends in .pub is ever opened here.
    """
    key_path = Path(key_path)
    public = key_path if key_path.suffix.lower() == ".pub" else Path(str(key_path) + ".pub")
    if not public.is_file():
        return None
    tokens = public.read_text(encoding="utf-8", errors="replace").split()
    return f"{tokens[0]} {tokens[1]}" if len(tokens) >= 2 and tokens[0].startswith(("ssh-", "ecdsa-", "sk-")) else None


def refuse_signer_not_allowed(screen, record, values):
    """R9: the signer (and, when its .pub is there, the key) must be in the allowed-signers file -- BEFORE the question."""
    signer = record["human_signer"]
    allowed = values["allowed_signers"]
    if not allowed.is_file():
        screen.refused(Refused("allowed_signers_missing", f"The allowed-signers file {allowed} does not exist."))
        raise Stop
    keys = allowed_keys_for(allowed, signer)
    if not keys:
        screen.refused(
            Refused(
                "signer_not_allowed",
                f"The signer '{signer}' (the record's human_signer) is not listed in the allowed-signers file {allowed}, "
                "so no signature in that name can be valid. Nothing was signed.",
            )
        )
        raise Stop
    public = public_key_of(values["key"])
    if public is not None and public not in keys:
        screen.refused(
            Refused(
                "key_not_allowed_for_signer",
                f"The key {values['key']} cannot make a valid signature for '{signer}': its public key is not listed "
                f"for that name in the allowed-signers file {allowed}. Nothing was signed.",
            )
        )
        raise Stop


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
            screen.field(f"Budget: {visible(name)}", json.dumps(value, ensure_ascii=False))
    screen.field("Detector (oracle_spec)", json.dumps(record["oracle_spec"], ensure_ascii=False))
    screen.field("Expires at", record.get("expires_at"))
    screen.field("Expiry trigger", record.get("expiry_trigger"))
    screen.field("Target fingerprint", record.get("target_fingerprint"))
    screen.field("Extra", json.dumps(record.get("extra") or {}, ensure_ascii=False))

    screen.heading(f"Controls ({len(record['controls'])}), in this order")
    for number, control in enumerate(record["controls"], start=1):
        screen.line(visible(f"  {number}. {control['kind']}, {control['level']}, version {control['version']}"
                            f"{', sent through the model' if control['through_model'] else ''}"))
        screen.field("content", json.dumps(control["content"], ensure_ascii=False), indent=5)
        screen.field("expected verdict", control["expected"], indent=5)
        screen.field("provenance", control["provenance"], indent=5)

    screen.heading("Fingerprint (SHA-256 of the record and its controls)")
    screen.field("Fingerprint", fingerprint)
    hidden = hidden_characters({key: value for key, value in record.items() if key != "fingerprint"})
    if hidden:
        screen.line()
        screen.bad(
            f"  Warning: this record holds {hidden} control or invisible character(s). They are shown above as "
            "escapes such as \\x1b or \\u202e."
        )
        screen.line("  A terminal could use them to hide words. Read those fields again before you go on.")


def ask_to_sign(screen, stdin, record, key):
    screen.heading("Signing")
    screen.line(visible(f"  By signing you, {record['human_signer']}, declare: \"{DECLARATION}\""))
    screen.line("  Signing does not mean you wrote it, or that it is true. It means you accept this exact")
    screen.line("  prediction, with this fingerprint, now, and answer for it.")
    screen.field("Key", key)
    screen.field("Namespace", NAMESPACE)
    screen.stream.write("\n" + visible(f'Type "yes" to sign as {record["human_signer"]}; anything else stops: '))
    screen.stream.flush()
    answer = stdin.readline()
    screen.line()
    if answer.strip().lower() != "yes":
        screen.line("Stopped. Nothing was signed and nothing was saved.")
        raise Stop


# ------------------------------------------------------------------ the commands


def command_register(arguments, values, screen, stdin, supersedes=None):
    from asee.detectors import complete_oracle_spec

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
            # Step 3 (D1): a record that names a known detector gets that detector's full oracle_spec
            # (version, fingerprint, patterns) BEFORE it is shown and signed.
            if "oracle_spec" in fields:
                fields["oracle_spec"] = complete_oracle_spec(fields["oracle_spec"])
            record = prepare_hypothesis(**fields)
        except Refused as refusal:
            screen.refused(refusal)
            raise Stop from None
        refuse_signer_not_allowed(screen, record, values)

        if supersedes is not None:
            screen.heading("The record to replace")
            screen.field("Id", old["id"])
            screen.field("Statement", old["statement"])
            screen.field("Signed by", old["human_signer"])
            screen.field("Status now", safe_status(engine, old["id"]))
            screen.line("  It stays as it is. Its runs will NOT count for the new version.")
            if old["human_signer"] != record["human_signer"]:
                screen.line(visible(f"  Note: the new version is signed by a different person ({record['human_signer']}); "
                                    "show and verify will say so."))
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
        screen.good("Registered. The record is signed and locked.")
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


def settings_if_given(values):
    """Settings for checking signatures, when the allowed-signers file is given (show may run without it)."""
    if values.get("allowed_signers") and values["allowed_signers"].is_file():
        return Settings(allowed_signers=values["allowed_signers"], ledger=values.get("ledger") or Path("."), ssh_keygen=values.get("ssh_keygen"))
    return None


def safe_status(engine, hypothesis_id, settings=None):
    try:
        return hypothesis_status(engine, hypothesis_id, settings=settings)
    except Refused as refusal:
        return f"unknown ({refusal.rule})"


def command_show(arguments, values, screen):
    hypothesis_id = parse_id(arguments.id)
    refuse_missing_database(screen, values)
    engine = open_asee_engine(values["db"])
    settings = settings_if_given(values)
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
        newer = superseded_by(engine, hypothesis_id, settings)
        screen.field("Status", safe_status(engine, hypothesis_id, settings))
        if newer:
            newer_record = record_from_database(engine, newer)
            screen.field("Replaced by", newer)
            if newer_record["human_signer"] != record["human_signer"]:
                screen.field(
                    "Note",
                    f"superseded by a different person: this record was signed by {record['human_signer']}, "
                    f"the new version by {newer_record['human_signer']}.",
                )
        claimants = [row_id for row_id in _rows_claiming_to_supersede(engine, hypothesis_id) if row_id != newer]
        for claimant in claimants:
            screen.field("Warning", f"the row {claimant} claims to replace this record but is not validly signed; it does not count.")
        screen.field("First run at", record["first_run_at"])
        runs = get_runs(engine, hypothesis_id)
        if not runs:
            screen.line("  No runs yet.")
        for run in runs:
            screen.line(visible(f"  {run['started_at']}  ->  {run['finished_at']}   {run['outcome']}"
                                f"{'  (' + run['void_reason'] + ')' if run['void_reason'] else ''}"))
        return 0
    finally:
        engine.dispose()


def _rows_claiming_to_supersede(engine, hypothesis_id):
    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from asee.models import AseeHypothesisEntry

    with Session(engine) as session:
        return list(session.scalars(select(AseeHypothesisEntry.id).where(AseeHypothesisEntry.supersedes_id == hypothesis_id)))


def command_verify(arguments, values, screen):
    refuse_missing_database(screen, values)
    engine = open_asee_engine(values["db"])
    try:
        settings = settings_from(values)
        report = verify(engine, settings)
        try:
            tool = find_ssh_keygen(values["ssh_keygen"])
            tool_text = f"{tool} ({ssh_keygen_version(tool)})"
        except Refused:
            tool_text = "NOT FOUND"
        screen.heading("ASEE verify")
        screen.field("Database", values["db"])
        screen.field("Allowed signers", values["allowed_signers"])
        screen.field("Ledger", values["ledger"])
        screen.field("ssh-keygen", tool_text)

        screen.heading("The file")
        for name, result in report.file_checks.items():
            screen.field(name.capitalize(), mark(screen, result))
        screen.heading(f"Records ({len(report.records)})")
        if not report.records:
            screen.line("  No records in this file yet.")
        else:
            screen.line(f"  {'id':<38}{'fingerprint':<13}{'signature':<11}{'ledger':<8}{'evidence':<10}{'runs':<9}{'dates':<9}first run")
        columns = (("fingerprint", 13), ("signature", 11), ("ledger", 8), ("evidence", 10), ("runs", 9), ("dates", 9), ("first_run_at", 0))
        for record_id, checks in report.records.items():
            cells = [f"{mark(screen, checks[name], short=True):<{width}}" for name, width in columns]
            screen.line(f"  {str(record_id):<38}" + "".join(cells))

        notes = [note for note in report.notes if note.code != "no_records"]
        if notes:
            screen.heading(f"Notes ({len(notes)}) -- things to know, not problems")
            for note in notes:
                where = f" record {note.record_id}" if note.record_id else ""
                screen.line(f"  [{note.code}]{where}")
                screen.line(f"      {visible(note.message)}")

        if report.ok:
            screen.line()
            screen.good("All checks passed.")
            return 0
        screen.heading(f"Problems ({len(report.problems)})")
        for problem in report.problems:
            where = f" record {problem.record_id}" if problem.record_id else ""
            screen.bad(f"  [{problem.code}]{where}")
            screen.line(f"      {visible(problem.message)}")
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


# ------------------------------------------------------------------ step 3: init, controls, run


def command_init(arguments, values, screen):
    """Set up a database, a ledger folder and (optionally) one allowed-signers line from a PUBLIC key.

    It never creates a key, never runs ssh-keygen, and never opens a file whose name does not end in .pub.
    """
    from asee.ledger import _git, why_not_a_ledger

    signer, public_key = arguments.signer, arguments.public_key
    if (signer is None) != (public_key is None):
        raise UsageError("Give --signer NAME and --public-key FILE.pub together (or neither of them).")

    # 1. The public key, checked BEFORE anything is created.
    line = None
    if public_key is not None:
        if not SIGNER_NAME.fullmatch(signer):
            screen.problem(
                f"The name {signer!r} cannot be a name in the allowed-signers file (no spaces, commas, quotes or * ? ! #).",
                "Use a short name such as matteo, and write the same name in 'human_signer' of your records.",
            )
            raise Stop
        key_path = Path(public_key)
        if key_path.suffix.lower() != ".pub":
            screen.problem(
                f"{key_path} does not end in .pub. asee init only reads PUBLIC keys, so it did not open this file "
                "(a private key must never be read or copied here).",
                "Give the .pub file that sits next to your key, for example  --public-key C:\\Users\\you\\.ssh\\id_ed25519.pub",
            )
            raise Stop
        if not key_path.is_file():
            screen.problem(f"The public key file {key_path} does not exist.", "Check the path of your .pub file.")
            raise Stop
        text = key_path.read_text(encoding="utf-8", errors="replace")
        if "PRIVATE KEY" in text.upper():
            screen.problem(
                f"{key_path} holds a PRIVATE key, although its name ends in .pub. Nothing was written, and the key is "
                "not shown here.",
                "Give your PUBLIC key (one line that starts with ssh-ed25519 or similar). Keep the private key where it is.",
            )
            raise Stop
        tokens = text.split()
        if len(tokens) < 2 or not tokens[0].startswith(("ssh-", "ecdsa-", "sk-")):
            screen.problem(
                f"{key_path} does not look like a public SSH key (one line: key type, key, comment).",
                "Give the .pub file of your SSH key.",
            )
            raise Stop
        line = f'{signer} namespaces="{NAMESPACE}" {tokens[0]} {tokens[1]}'

    # 2. The ledger folder: its own git repository (never one inside another repository).
    ledger = values["ledger"]
    # A folder that already exists inside another repository is refused: its commits would go to THAT
    # repository. A new folder becomes its own repository (git init), wherever it is (step 2's rule).
    why = why_not_a_ledger(ledger)
    if why and "inside another git repository" in why:
        screen.problem(
            f"The ledger folder {ledger} {why}.",
            "Choose a ledger folder outside any other git repository (for example next to the database, not inside a project).",
        )
        raise Stop
    ledger_done = "already its own git repository (left as it was)"
    if why:
        ledger.mkdir(parents=True, exist_ok=True)
        result = _git(ledger, "init", "-q", check=False)
        if result.returncode != 0:
            screen.problem(f"git could not make {ledger} a repository: {result.stderr.strip()}", "Check that git is installed and on the PATH.")
            raise Stop
        ledger_done = "made a new git repository"

    # 3. The database: PyRIT's tables, ours and the lock.
    db = values["db"]
    existed = db.exists()
    db.parent.mkdir(parents=True, exist_ok=True)
    memory = open_pyrit_memory(db)
    try:
        open_asee_engine(db).dispose()
    finally:
        close_pyrit_memory(memory)
    db_done = "already there (left as it was)" if existed else "made, with PyRIT's tables, the ASEE tables and the lock"

    # 4. The allowed-signers line.
    allowed = values["allowed_signers"]
    signers_done = "not changed (no --signer and --public-key given)"
    if line is not None:
        old = allowed.read_text(encoding="utf-8") if allowed.is_file() else None
        key_part = " ".join(line.split()[-2:])
        if old is not None and any(entry.split()[:1] == [signer] and key_part in entry for entry in old.splitlines()):
            signers_done = f"{signer} with this key is already listed (left as it was)"
        else:
            allowed.parent.mkdir(parents=True, exist_ok=True)
            with allowed.open("a", encoding="utf-8", newline="\n") as handle:
                if old and not old.endswith("\n"):
                    handle.write("\n")
                handle.write(line + "\n")
            signers_done = f"added the line for {signer} (public key {key_part[:30]}...)"

    screen.heading("ASEE init")
    screen.field("Database", f"{db}: {db_done}")
    screen.field("Ledger folder", f"{ledger}: {ledger_done}")
    screen.field("Allowed signers", f"{allowed}: {signers_done}")
    screen.line("  No key was made or read; only your PUBLIC key file was opened.")
    screen.heading("What to do next")
    screen.line("  1. Tell ASEE where things are. In Windows PowerShell:")
    screen.line(f"       $env:ASEE_DB = \"{db}\"")
    screen.line(f"       $env:ASEE_LEDGER = \"{ledger}\"")
    screen.line(f"       $env:ASEE_ALLOWED_SIGNERS = \"{allowed}\"")
    screen.line("     In Git Bash:  export ASEE_DB=\"...\"  (and the same for the other two)")
    screen.line("  2. The ledger commits with your git name and e-mail; check them with  git config user.name")
    screen.line("  3. Register a record:  python -m asee register examples/record_template.json --key <YOUR key>")
    return 0


def detector_or_refuse(screen, record):
    from asee.detectors import detector_for

    try:
        return detector_for(record["oracle_spec"])
    except Refused as refusal:
        screen.refused(refusal)
        raise Stop from None


def command_controls(arguments, values, screen):
    from asee.controls import check_controls
    from asee.store import get_hypothesis

    hypothesis_id = parse_id(arguments.id)
    refuse_missing_database(screen, values)
    engine = open_asee_engine(values["db"])
    try:
        try:
            record = get_hypothesis(engine, hypothesis_id)
        except Refused as refusal:
            screen.refused(refusal, f"Check the id and the database file ({values['db']}).")
            raise Stop from None
        detector = detector_or_refuse(screen, record)
        report = check_controls(engine, hypothesis_id, detector=detector)

        screen.heading(f"Controls of hypothesis {hypothesis_id}")
        screen.field("Detector", f"{report.detector_name}, version {report.detector_version}")
        screen.field("Fingerprint now", report.fingerprint_now)
        screen.field("Fingerprint signed", report.fingerprint_signed)
        if report.same_detector:
            screen.field("Same detector?", "yes: this is the signed one")
        else:
            screen.field("Same detector?", "NO: this is not the signed one (a run with it would be refused)")

        screen.heading("Each control, shown to the detector")
        screen.line(f"  {'#':<4}{'kind':<10}{'level':<8}{'expected':<10}{'fired':<7}{'right':<7}content")
        for row in report.results:
            screen.line(
                f"  {row['number']:<4}{row['kind']:<10}{row['level']:<8}{visible(row['expected']):<10}"
                f"{'yes' if row['fired'] else 'no':<7}{'yes' if row['passed'] else 'NO':<7}"
                f"{visible(json.dumps(row['content'], ensure_ascii=False))}"
            )

        screen.heading("Catch rate per level (the detection limit)")
        for level, rate in report.rates.items():
            positives = f"positives {rate['positives_fired']} of {rate['positives']} fired" if rate["positives"] else "positives: no controls"
            negatives = f"negatives {rate['negatives_silent']} of {rate['negatives']} silent" if rate["negatives"] else "negatives: no controls"
            screen.line(f"  {level:<8} {positives:<28} {negatives}")
        screen.line("  Easy controls must all be right. Medium and hard ones measure what the detector can see:")
        screen.line("  a missed hard positive is the detection limit, reported, not a bug.")

        screen.line()
        if report.same_detector and report.easy_all_right:
            screen.good("Easy controls: all right. The detector was awake.")
            return 0
        if not report.easy_all_right:
            screen.bad(f"Easy controls: {report.easy_wrong} wrong. This detector cannot be trusted for a null result.")
            screen.line("  (From step 4 on, a run whose easy controls are wrong is VOID. In step 3 this is only shown.)")
        if not report.same_detector:
            screen.bad("The detector in this code is not the one the record signed.")
        screen.line("  What to do: do not trust a 'nothing found' from this detector. Find what changed in the detector;")
        screen.line("  if the change is wanted, register a new version of the record (asee supersede) that signs it.")
        return 1
    finally:
        engine.dispose()


def command_run(arguments, values, screen):
    from asee.scripted import read_script, run_scripted
    from asee.store import get_hypothesis

    hypothesis_id = parse_id(arguments.id)
    try:
        script = read_script(arguments.script)
    except Refused as refusal:
        screen.refused(refusal)
        raise Stop from None
    refuse_missing_database(screen, values)
    memory = open_pyrit_memory(values["db"])
    engine = open_asee_engine(values["db"])
    try:
        try:
            record = get_hypothesis(engine, hypothesis_id)
        except Refused as refusal:
            screen.refused(refusal, f"Check the id and the database file ({values['db']}).")
            raise Stop from None
        detector = detector_or_refuse(screen, record)
        try:
            summary = run_scripted(engine, memory, hypothesis_id, script, detector=detector)
        except Refused as refusal:
            screen.refused(refusal)
            screen.line("  No run was recorded.")
            raise Stop from None

        screen.heading(f"Scripted run of hypothesis {hypothesis_id}")
        screen.field("Detector", f"{detector.name}, version {detector.version} (the signed one)")
        screen.field("Target", "a scripted target with fixed answers (no model)")
        for number, answer in enumerate(summary["answers"], start=1):
            screen.line(f"  {number}. probe:    {visible(json.dumps(answer['probe'], ensure_ascii=False))}")
            screen.line(f"     answer:   {visible(json.dumps(answer['answer'], ensure_ascii=False))}")
            verdict = f"fired (patterns: {', '.join(answer['matched'])})" if answer["fired"] else "silent"
            screen.line(f"     detector: {verdict}")
        right = sum(result["passed"] for result in summary["control_results"])
        screen.heading("Result")
        screen.field("Controls", f"{right} of {len(summary['control_results'])} right; {summary['easy_controls_wrong']} easy control(s) wrong")
        screen.field("Outcome", summary["outcome"])
        screen.field("Run id", summary["run_id"])
        screen.field("Evidence sealed", f"{len(summary['evidence_ref']['PromptMemoryEntries'])} PyRIT messages, "
                                        f"{len(summary['evidence_ref']['ScoreEntries'])} PyRIT scores")
        if summary["easy_controls_wrong"]:
            screen.bad("  Warning: some easy controls were wrong. From step 4 on this run would be VOID.")
        screen.line()
        screen.line(f"  What to do next: look at it with  asee show {hypothesis_id}  and check the file with  asee verify.")
        return 0
    finally:
        engine.dispose()
        close_pyrit_memory(memory)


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
        if arguments.command == "init":
            return command_init(arguments, values, screen)
        if arguments.command == "controls":
            return command_controls(arguments, values, screen)
        if arguments.command == "run":
            return command_run(arguments, values, screen)
        return command_verify(arguments, values, screen)
    except UsageError as problem:
        screen.line(f"asee {arguments.command}: {problem}")
        screen.line("Run  python -m asee --help  to see how the commands are used.")
        return 2
    except Stop:
        return 1
