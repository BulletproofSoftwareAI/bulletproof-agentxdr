"""Load and validate the versioned detection catalog (``catalog.yaml``)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

SEVERITIES = ("low", "medium", "high")
DEFAULT_PATH = Path(__file__).with_name("catalog.yaml")


class CatalogError(ValueError):
    pass


@dataclass(frozen=True)
class Entry:
    id: str
    behavior: str
    tier: int
    severity: str
    maps_to: str
    response_hint: str
    description: str
    params: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Catalog:
    version: int
    entries: dict[str, Entry]

    def __getitem__(self, detection_id: str) -> Entry:
        return self.entries[detection_id]

    @classmethod
    def load(cls, path: str | Path = DEFAULT_PATH) -> "Catalog":
        doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        version = doc.get("version")
        if not isinstance(version, int) or version < 1:
            raise CatalogError("catalog needs an integer version >= 1")
        entries: dict[str, Entry] = {}
        for raw in doc.get("detections", []):
            try:
                e = Entry(
                    id=raw["id"], behavior=raw["behavior"], tier=int(raw["tier"]),
                    severity=raw["severity"], maps_to=raw["maps_to"],
                    response_hint=raw["response_hint"], description=raw["description"],
                    params=dict(raw.get("params") or {}),
                )
            except (KeyError, TypeError) as err:
                raise CatalogError(f"malformed catalog entry: {raw!r}") from err
            if e.severity not in SEVERITIES:
                raise CatalogError(f"{e.id}: severity must be one of {SEVERITIES}")
            if e.tier not in (1, 2, 3):
                raise CatalogError(f"{e.id}: tier must be 1, 2 or 3")
            if e.id in entries:
                raise CatalogError(f"duplicate detection id {e.id}")
            entries[e.id] = e
        if not entries:
            raise CatalogError("catalog has no detections")
        fan = entries.get("delegation_fan_out")
        if fan is not None:
            from .delegation import MAX_DELEGATES_TRACKED

            n, w = fan.params.get("fan_out_threshold"), fan.params.get("window_seconds")
            if not isinstance(n, int) or isinstance(n, bool) or not 2 <= n <= MAX_DELEGATES_TRACKED:
                raise CatalogError(f"delegation_fan_out: fan_out_threshold must be an integer from 2 to "
                                   f"{MAX_DELEGATES_TRACKED}")
            if not isinstance(w, int) or isinstance(w, bool) or not 1 <= w <= 86_400:
                raise CatalogError("delegation_fan_out: window_seconds must be an integer from 1 to 86400")
        depth = entries.get("delegation_depth")
        if depth is not None:
            from .delegation import DEPTH_CAP as MAX_DELEGATION_DEPTH

            limit = depth.params.get("max_depth")
            if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit < MAX_DELEGATION_DEPTH:
                raise CatalogError(f"delegation_depth: max_depth must be an integer from 1 to {MAX_DELEGATION_DEPTH - 1}")
        return cls(version=version, entries=entries)
