"""The shipped playbooks with the ``rollback`` action on memory poisoning.

Memory rollback is not available in this version, so no shipped playbook names the action
(tests/test_memory_rollback_unavailable.py). Its code stays in the tree and stays tested,
with these."""

import tempfile
from pathlib import Path

import yaml

from agentxdr.detect import Catalog
from agentxdr.respond.playbooks import DEFAULT_PATH, Playbooks

PB = "rollback-memory-poisoning"
_SHIPPED = Playbooks.load


def with_rollback(catalog: Catalog, path=DEFAULT_PATH) -> Playbooks:
    """``Playbooks.load`` for a test node: memory poisoning is rolled back, all else as shipped."""
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    mine, = (p for p in doc["playbooks"] if p["signals"] == ["memory_poisoning"])
    mine.update(id=PB, actions=["alert", "rollback"])
    with tempfile.TemporaryDirectory() as d:
        changed = Path(d) / "playbooks.yaml"
        changed.write_text(yaml.safe_dump(doc), encoding="utf-8")
        return _SHIPPED(catalog, changed)
