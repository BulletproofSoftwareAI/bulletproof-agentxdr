"""The shared console kit (src/agentxdr/console/kit.js) is pinned by hash.

It is a byte-for-byte copy of bulletproof-authz-broker's src/aab/console/kit.js, which is the
source of truth; that repo's tests pin the same hash. Do not edit it here: change it in the
broker, copy it (and tests/js/kit_behaviour.js) over unchanged, and update KIT_SHA256 in both repos.
"""

import hashlib
import re
import shutil
import subprocess
from pathlib import Path

import pytest

KIT = Path(__file__).resolve().parents[1] / "src" / "agentxdr" / "console" / "kit.js"
KIT_VERSION = "1"
KIT_SHA256 = "339dfdf55ecbf2653de91abd425e40929f9c791745e1dbb914e2cb5f81fa0dd3"


def test_kit_matches_its_pinned_hash():
    assert hashlib.sha256(KIT.read_bytes()).hexdigest() == KIT_SHA256, (
        "kit.js differs from the broker's: copy bulletproof-authz-broker src/aab/console/kit.js unchanged"
    )


def test_kit_version_is_the_pinned_version():
    text = KIT.read_text(encoding="utf-8")
    assert re.search(r'const VERSION = "(\d+)";', text).group(1) == KIT_VERSION


def test_kit_names_no_product():
    assert "/v1/" not in KIT.read_text(encoding="utf-8"), "endpoint paths belong to each console, not the kit"


def test_kit_behaviour_under_node():
    """Idle sign-out, sleep and wake, the 0 and default limits, requests and escaping, run for real."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    harness = Path(__file__).resolve().parent / "js" / "kit_behaviour.js"
    r = subprocess.run([node, str(harness), str(KIT)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr or r.stdout
    assert r.stdout.startswith("ok "), r.stdout
