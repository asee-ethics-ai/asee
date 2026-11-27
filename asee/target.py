"""The target fingerprint (step 5, task T1): which target was tested, with which settings and which probes.

STUB (pre-registration commit): every function raises NotImplementedError and the lists are empty. See
prereg/PLAN_STEP5.md, sections 2 and 4.
"""

TARGET_SPEC_FORMAT = None
TARGET_SPEC_FIELDS = ()
TARGET_KINDS = ()
IDENTIFIER_LEFT_OUT = ()
DECLARED_NOT_PROVEN = {}
ANSWERS_FORMAT = None
PIPELINE_CHECK_FORMAT = None
PIPELINE_CHECK_FIELDS = ()
ENVIRONMENT_FIELDS = ()
PROVEN_LABEL = None
DECLARED_LABEL = None
NO_TARGET_LABEL = None


def canonical_target_text(spec) -> str:
    raise NotImplementedError("step 5, T1")


def target_fingerprint(spec) -> str:
    raise NotImplementedError("step 5, T1")


def answers_sha256(answers) -> str:
    raise NotImplementedError("step 5, T4")


def identity_of(identifier) -> dict:
    raise NotImplementedError("step 5, T1")


def scripted_target_spec(probes, answers) -> dict:
    raise NotImplementedError("step 5, T4")


def imported_target_spec(model_id, revision, settings, system_prompt, probes) -> dict:
    raise NotImplementedError("step 5, T6")


def pyrit_target_spec(identifier, probes, system_prompt=None, model_revision=None) -> dict:
    raise NotImplementedError("step 5, T1")


def target_spec_problem(spec):
    raise NotImplementedError("step 5, T1")


def complete_target_spec(block) -> dict:
    raise NotImplementedError("step 5, T1")


def target_differences(signed, used) -> list:
    raise NotImplementedError("step 5, T2")


def target_label(spec) -> str:
    raise NotImplementedError("step 5, T5")


def declared_model(spec) -> dict:
    raise NotImplementedError("step 5, T7")


def environment() -> dict:
    raise NotImplementedError("step 5, C4")
