"""Step 3: no stub is left in asee/ after the build.

On the pre-registration commit the new step 3 functions are stubs that raise NotImplementedError, so
their tests fail for that reason. After the build, none may be left.
"""

from pathlib import Path

ASEE_PACKAGE = Path(__file__).resolve().parent.parent / "asee"


def test_step3_no_function_in_asee_still_raises_not_implemented_error():
    offenders = [
        f"{path.relative_to(ASEE_PACKAGE.parent)}:{number}"
        for path in sorted(ASEE_PACKAGE.rglob("*.py"))
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if "raise NotImplementedError" in line
    ]

    assert offenders == []
