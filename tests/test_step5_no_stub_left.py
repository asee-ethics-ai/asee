"""Step 5: no stub is left in asee/ (or demo/) after the build.

On the pre-registration commit the new step 5 functions are stubs that raise NotImplementedError, so their
tests fail for that reason. After the build, none may be left.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_step5_no_function_still_raises_not_implemented_error():
    offenders = [
        f"{path.relative_to(ROOT)}:{number}"
        for folder in (ROOT / "asee", ROOT / "demo")
        if folder.is_dir()
        for path in sorted(folder.rglob("*.py"))
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if "raise NotImplementedError" in line
    ]

    assert offenders == []
