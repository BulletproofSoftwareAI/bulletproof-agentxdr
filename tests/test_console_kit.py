"""The shared console kit (src/agentxdr/console/kit.js) is pinned by hash.

It is a byte-for-byte copy of bulletproof-authz-broker's src/aab/console/kit.js, which is the
source of truth; that repo's tests pin the same hash. Do not edit it here: change it in the
broker, copy it over unchanged, and update KIT_SHA256 in both repos.
"""

import hashlib
import re
from pathlib import Path

KIT = Path(__file__).resolve().parents[1] / "src" / "agentxdr" / "console" / "kit.js"
KIT_VERSION = "1"
KIT_SHA256 = "1fa33e7017399f3a8cd278b16c734ac8a1b8b91e01d72496afaea25c3a740e58"


def test_kit_matches_its_pinned_hash():
    assert hashlib.sha256(KIT.read_bytes()).hexdigest() == KIT_SHA256, (
        "kit.js differs from the broker's: copy bulletproof-authz-broker src/aab/console/kit.js unchanged"
    )


def test_kit_version_is_the_pinned_version():
    text = KIT.read_text(encoding="utf-8")
    assert re.search(r'const VERSION = "(\d+)";', text).group(1) == KIT_VERSION
