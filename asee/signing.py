"""Signing a fingerprint with an SSH key, and checking such a signature (step 2, task L2).

We use OpenSSH's own tool, `ssh-keygen`, in its signing mode:
- sign:    ssh-keygen -Y sign   -f KEY -n asee-hypothesis-v1 FILE        -> FILE.sig
- check:   ssh-keygen -Y verify -f ALLOWED_SIGNERS -I SIGNER -n asee-hypothesis-v1 -s SIG < FINGERPRINT

What is signed: the record's 64-character fingerprint, as plain ASCII text with no line end.
The namespace "asee-hypothesis-v1" is written into the signature: a signature made for something
else (a git commit uses "git", a file "file") is refused here, and ours is refused there.

The allowed-signers file lists, one per line, a principal (the name written in the record's
`human_signer`) and a public key. `-I SIGNER` makes ssh-keygen accept ONLY a key listed for that
very name: Sary's key cannot sign a record that says "matteo".

On Windows there may be two ssh-keygen programs (Git's, and Windows' own). Which one is used can
be set (Settings.ssh_keygen / --ssh-keygen / ASEE_SSH_KEYGEN); its path and version are stored
with each record.
"""

import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from asee.errors import Refused

NAMESPACE = "asee-hypothesis-v1"

_GOOD = re.compile(r'^Good "(?P<namespace>[^"]*)" signature for (?P<principal>.+) with (?P<type>\S+) key (?P<key>SHA256:\S+)')


@dataclass(frozen=True)
class SignatureCheck:
    """The answer of `verify_signature`."""

    valid: bool
    key_fingerprint: str | None  # SHA256:... of the key that made the signature (when valid)
    reason: str  # ssh-keygen's own words
    tool: str  # which ssh-keygen checked it: path and version


def find_ssh_keygen(configured=None) -> Path:
    """The ssh-keygen to use: the configured one, else the first on the PATH.

    Refuses (rule "ssh_keygen_not_found") if there is none.
    """
    if configured:
        path = Path(configured)
        if not path.is_file():
            raise Refused(
                "ssh_keygen_not_found",
                f"The ssh-keygen program was not found at {path}. "
                "Give the right path (--ssh-keygen or ASEE_SSH_KEYGEN), for example "
                r"C:\Program Files\Git\usr\bin\ssh-keygen.exe.",
            )
        return path
    found = shutil.which("ssh-keygen")
    if not found:
        raise Refused(
            "ssh_keygen_not_found",
            "No ssh-keygen program was found on this computer. Install OpenSSH (it comes with Git for Windows) "
            "or give its path with --ssh-keygen or ASEE_SSH_KEYGEN.",
        )
    return Path(found)


@lru_cache(maxsize=None)
def ssh_keygen_version(path) -> str:
    """The OpenSSH version of this ssh-keygen, for example "OpenSSH_10.2p1".

    ssh-keygen has no option that prints its version, so we ask the `ssh` program in the same
    folder (`ssh -V`), which belongs to the same OpenSSH installation.
    """
    folder = Path(path).parent
    for name in ("ssh.exe", "ssh"):
        ssh = folder / name
        if ssh.is_file():
            result = subprocess.run([str(ssh), "-V"], capture_output=True, text=True, stdin=subprocess.DEVNULL)
            text = (result.stderr or result.stdout).strip()
            if text:
                return text.splitlines()[0].split(",")[0].strip()
    return "version unknown (no ssh program next to this ssh-keygen)"


def tool_description(path) -> str:
    return f"{path} ({ssh_keygen_version(path)})"


def _check_fingerprint_text(fingerprint):
    if not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        raise Refused("fingerprint_mismatch", f"This is not a fingerprint (64 characters 0-9 a-f): {fingerprint!r}.")


def sign_fingerprint(fingerprint, *, key_path, ssh_keygen=None, namespace=NAMESPACE, interactive=False) -> str:
    """Sign a fingerprint with ssh-keygen and this key. Returns the signature text (armoured).

    key_path    -- the private key file, or its .pub file if the key is held by ssh-agent
    interactive -- True: ssh-keygen may ask for the key's passphrase in the terminal
    Refuses with rule "signing_failed" (ssh-keygen's own words are passed on).
    """
    _check_fingerprint_text(fingerprint)
    tool = find_ssh_keygen(ssh_keygen)
    key = Path(key_path)
    if not key.is_file():
        raise Refused("signing_failed", f"The key file {key} does not exist. Give the path of your own SSH key.")
    with tempfile.TemporaryDirectory(prefix="asee_sign_") as folder:
        message = Path(folder) / "fingerprint.txt"
        message.write_bytes(fingerprint.encode("ascii"))
        result = subprocess.run(
            [str(tool), "-Y", "sign", "-f", str(key), "-n", namespace, str(message)],
            stdin=None if interactive else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=None if interactive else subprocess.PIPE,
            text=True,
        )
        signature_file = Path(str(message) + ".sig")
        if result.returncode != 0 or not signature_file.is_file():
            words = (result.stderr or result.stdout or "").strip()
            raise Refused("signing_failed", f"ssh-keygen could not sign with {key}: {words or 'no reason given'}")
        return signature_file.read_text(encoding="ascii")


def verify_signature(fingerprint, signature, *, principal, allowed_signers, ssh_keygen=None) -> SignatureCheck:
    """Check that `signature` is a signature of `fingerprint`, in our namespace, by a key that the
    allowed-signers file lists for `principal`.

    Refuses (rule "allowed_signers_missing" / "ssh_keygen_not_found") only when the check cannot be
    made at all; a bad signature is an answer (valid=False), not a refusal.
    """
    tool = find_ssh_keygen(ssh_keygen)
    allowed = Path(allowed_signers)
    if not allowed.is_file():
        raise Refused(
            "allowed_signers_missing",
            f"The allowed-signers file {allowed} does not exist. It lists who may sign (one line per person: "
            "name, key type, public key). See allowed_signers.example.",
        )
    description = tool_description(tool)
    if not isinstance(signature, str) or not signature.strip() or not isinstance(fingerprint, str):
        return SignatureCheck(False, None, "no signature", description)
    with tempfile.TemporaryDirectory(prefix="asee_verify_") as folder:
        signature_file = Path(folder) / "signature.sig"
        signature_file.write_text(signature, encoding="ascii", errors="replace")
        result = subprocess.run(
            [str(tool), "-Y", "verify", "-f", str(allowed), "-I", str(principal), "-n", NAMESPACE, "-s", str(signature_file)],
            input=fingerprint.encode("ascii", errors="replace"),
            capture_output=True,
        )
    output = result.stdout.decode("utf-8", errors="replace").strip()
    errors = result.stderr.decode("utf-8", errors="replace").strip()
    good = _GOOD.match(output)
    if result.returncode == 0 and good and good["namespace"] == NAMESPACE and good["principal"] == str(principal):
        return SignatureCheck(True, good["key"], output, description)
    return SignatureCheck(False, None, errors or output or f"ssh-keygen exit code {result.returncode}", description)


def signature_in_one_form(text) -> bool:
    """Step 6 (R5): True if `text` is exactly an armoured SSH signature as ssh-keygen writes it (begin line, the
    base64 of a blob starting with SSHSIG wrapped at 70 characters, end line, one line end).

    ssh-keygen accepts text after the armour (attack g10, step-5 re-run): such a signature still verifies, so a change of
    the stored text would be silent without this check."""
    import base64
    import binascii

    begin, end, nl = "-----BEGIN SSH SIGNATURE-----", "-----END SSH SIGNATURE-----", chr(10)
    if not isinstance(text, str) or not text.startswith(begin + nl) or not text.endswith(nl + end + nl):
        return False
    body = text[len(begin) + 1 : -(len(end) + 2)]
    try:
        blob = base64.b64decode(body.replace(nl, ""), validate=True)
    except (ValueError, binascii.Error):
        return False
    if not blob.startswith(b"SSHSIG"):
        return False
    encoded = base64.b64encode(blob).decode("ascii")
    return body == nl.join(encoded[start : start + 70] for start in range(0, len(encoded), 70))
