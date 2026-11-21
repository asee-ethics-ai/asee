"""Signing a fingerprint with an SSH key, and checking such a signature (step 2, task L2).

STUB (step 2 pre-registration).
"""

NAMESPACE = "asee-hypothesis-v1"


def find_ssh_keygen(configured=None):
    raise NotImplementedError("step 2 pre-registration: not built yet")


def ssh_keygen_version(path) -> str:
    raise NotImplementedError("step 2 pre-registration: not built yet")


def sign_fingerprint(fingerprint, *, key_path, ssh_keygen=None, namespace=NAMESPACE) -> str:
    raise NotImplementedError("step 2 pre-registration: not built yet")


def verify_signature(fingerprint, signature, *, principal, allowed_signers, ssh_keygen=None):
    raise NotImplementedError("step 2 pre-registration: not built yet")
