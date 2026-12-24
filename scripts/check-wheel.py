"""Check a built wheel: it holds every package file of the source tree, and no other.

    python scripts/check-wheel.py dist/*.whl

The tests run from the source tree, the image installs the wheel. A file missing from the
wheel (a catalog, a playbook, a console page) would load in the tests and fail in the image.
"""

import sys
import zipfile
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"


def package_files() -> set[str]:
    files = (p.relative_to(SRC) for p in SRC.rglob("*") if p.is_file())
    return {p.as_posix() for p in files
            if "__pycache__" not in p.parts and not p.parts[0].endswith(".egg-info") and not p.name.startswith(".")}


def problems(wheel: str) -> list[str]:
    with zipfile.ZipFile(wheel) as z:
        shipped = {n for n in z.namelist() if not n.split("/")[0].endswith(".dist-info")}
    source = package_files()
    return [*(f"missing from the wheel: {n}" for n in sorted(source - shipped)),
            *(f"not in the source tree: {n}" for n in sorted(shipped - source))]


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python scripts/check-wheel.py WHEEL (exactly one)")
    found = problems(sys.argv[1])
    print("\n".join(found) if found else f"{sys.argv[1]}: all {len(package_files())} package files are in it")
    sys.exit(1 if found else 0)
