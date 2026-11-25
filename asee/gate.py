"""The control gate (step 4, task G1): a run whose easy controls were not all right never counts.

STUB (pre-registration commit): the functions below raise NotImplementedError; see prereg/PLAN_STEP4.md, G1.
"""

from dataclasses import dataclass, field

GATE_PASS = "pass"
GATE_VOID = "void"
GATE_REASONS = ()  # stub: filled in by the build


@dataclass(frozen=True)
class GateReason:
    code: str
    control_number: int | None
    control_id: object
    kind: str | None
    level: str | None
    content: str | None
    expected: str | None
    fired: object
    message: str


@dataclass(frozen=True)
class GateResult:
    verdict: str
    reasons: tuple = ()
    limit: dict = field(default_factory=dict)

    @property
    def passed(self) -> bool:
        return self.verdict == GATE_PASS

    def summary(self) -> str:
        raise NotImplementedError("step 4, G1")


def gate_from_rows(controls, results) -> GateResult:
    raise NotImplementedError("step 4, G1")


def gate_check(engine, run_id) -> GateResult:
    raise NotImplementedError("step 4, G1")
