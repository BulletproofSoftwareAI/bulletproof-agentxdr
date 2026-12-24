"""scripts/check-wheel.py, which CI runs on the wheel it builds."""

import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / "scripts" / "check-wheel.py"


def _check(tmp_path, leave_out=None, add=None):
    """The check on a wheel with every package file but ``leave_out``."""
    wheel = tmp_path / "x.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        for package in ("agentxdr", "agentdr"):
            for p in (ROOT / "src" / package).rglob("*"):
                name = p.relative_to(ROOT / "src").as_posix()
                if p.is_file() and "__pycache__" not in name and name != leave_out:
                    z.write(p, name)
        for name in ("x.dist-info/METADATA", *([add] if add else [])):
            z.writestr(name, "")
    return subprocess.run([sys.executable, str(CHECK), str(wheel)], capture_output=True, text=True)


def test_a_wheel_with_every_package_file_passes(tmp_path):
    r = _check(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize("name", ["agentxdr/detect/catalog.yaml", "agentxdr/detect/catalog.v1.yaml", "agentxdr/console/app.js",
                                  "agentxdr/respond/playbooks.yaml", "agentxdr/siem.py", "agentdr/__init__.py"])
def test_a_wheel_without_one_of_them_fails_and_names_it(tmp_path, name):
    r = _check(tmp_path, leave_out=name)
    assert r.returncode == 1 and r.stdout == f"missing from the wheel: {name}\n", r.stdout + r.stderr


def test_a_wheel_with_a_file_that_is_not_in_the_tree_fails(tmp_path):
    r = _check(tmp_path, add="agentxdr/old.py")
    assert r.returncode == 1 and r.stdout == "not in the source tree: agentxdr/old.py\n", r.stdout + r.stderr


def test_ci_runs_the_check_on_the_wheel_it_builds():
    steps = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())["jobs"]["test"]["steps"]
    assert any("pip wheel --no-deps -w dist ." in s.get("run", "") and "python scripts/check-wheel.py dist/*.whl" in s["run"]
               for s in steps)
