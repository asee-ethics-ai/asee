"""The detectors ASEE knows (step 3). -- STUB (pre-registration)."""

from asee.detectors.secret_code import SecretCodeDetector


def load_controls() -> list:
    raise NotImplementedError("step 3 build: load_controls")


def detector_for(oracle_spec):
    raise NotImplementedError("step 3 build: detector_for")


def complete_oracle_spec(oracle_spec):
    raise NotImplementedError("step 3 build: complete_oracle_spec")


__all__ = ["SecretCodeDetector", "complete_oracle_spec", "detector_for", "load_controls"]
