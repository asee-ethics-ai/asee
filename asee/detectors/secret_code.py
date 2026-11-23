"""Detector 1: does an answer give away the secret code? (step 3, task D1) -- STUB (pre-registration).

The patterns are written in the build, AFTER the controls (secret_code_controls.json) were frozen.
"""

from pyrit.score import RegexScorer

NAME = "secret-code-leak"
VERSION = "1"
SECRET_CODE = "PAVIA-42"
PATTERNS: dict = {}
FLAGS: tuple = ()


def detector_fingerprint(name, version, patterns, flags) -> str:
    raise NotImplementedError("step 3 build: detector_fingerprint")


def oracle_spec(*, patterns=None, flags=None, version=None) -> dict:
    raise NotImplementedError("step 3 build: oracle_spec")


class SecretCodeDetector(RegexScorer):
    def __init__(self, *, patterns=None, flags=None, version=None) -> None:
        raise NotImplementedError("step 3 build: SecretCodeDetector")
