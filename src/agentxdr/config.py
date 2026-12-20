"""Runtime configuration, from environment with safe defaults.

Each AGENTXDR_<NAME> below is also read as AGENTDR_<NAME> (the pre-0.4.0 name)
when the new one is unset; that fallback is removed in 0.5.0.

AGENTXDR_DATA_DIR   where the node key and ledger live (default ./.agentxdr,
                    or ./.agentdr when only that one exists)
AGENTXDR_MODE       shadow | enforce (default shadow)
AGENTXDR_BROKER_URL the authz broker base url (for Respond + feed ingest)
AGENTXDR_BROKER_TOKEN  bearer token for the broker (auditor role, to read its feed)
AGENTXDR_BROKER_CONTAIN_TOKEN  bearer token for containment (operator role at the
                    broker: /v1/freeze, /v1/unfreeze). Unset = alert-only; with it,
                    the broker URL and enforce mode, playbooks can freeze an agent
AGENTXDR_ROUTER_URL    event-router base url; set it to pull the routing log
AGENTXDR_ROUTER_TOKEN  bearer token for event-router
AGENTXDR_FEED_INTERVAL_S  seconds between feed pulls (default 5)
AGENTXDR_TOKENS_FILE   this node's API tokens (default <data dir>/tokens.yaml)
AGENTXDR_STATE_ROOT    when set, the node key, privacy key, ledger and tokens file must
                    resolve under this folder, on its mount, or the node refuses to
                    start (the image sets /data, its volume; unset = no check)
AGENTXDR_JUDGE_URL     Ollama base url for the tier-3 judge (unset = judge off)
AGENTXDR_JUDGE_MODEL   model the judge uses (default llama3.2)
AGENTXDR_JUDGE_TIMEOUT_S  seconds per judge call (default 20)
AGENTXDR_MEMGRAPH_URI  bolt url of a shared Memgraph (unset = in-memory graph)
AGENTXDR_MEMGRAPH_USER / AGENTXDR_MEMGRAPH_PASSWORD  Memgraph auth, if enabled
AGENTXDR_ALERT_THRESHOLD  low | medium | high (default high)
AGENTXDR_ALERT_WEBHOOK    POST alerts here in the event-router wire shape
AGENTXDR_ALERT_WEBHOOK_TOKEN  bearer token for that webhook
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path


def _env(name: str, default: str | None = None) -> str | None:
    """``AGENTXDR_<name>``, else the pre-0.4.0 ``AGENTDR_<name>`` (until 0.5.0), else ``default``.

    An empty value counts as unset: the standalone compose file passes each setting as
    ``${AGENTXDR_<name>:-${AGENTDR_<name>:-}}``, so a setting the operator left out
    arrives empty. It must still fall back to the old name and then to the default."""
    value = os.environ.get(f"AGENTXDR_{name}") or os.environ.get(f"AGENTDR_{name}")
    return value if value else default


def parse_mode(value: str | None) -> str:
    """``shadow`` or ``enforce``; empty = shadow. Anything else is refused, so a typo
    never leaves AgentXDR watching only while the operator believes it enforces."""
    mode = (value or "").strip().lower() or "shadow"
    if mode not in ("shadow", "enforce"):
        raise ValueError(f"AGENTXDR_MODE must be shadow or enforce, not {value!r}")
    return mode


def _device(path: str) -> int:
    return os.stat(path).st_dev


def _mount_points() -> list[str] | None:
    """Mount points from ``/proc/self/mountinfo`` (field 5, octal escapes decoded); None off Linux.

    Read as bytes and decoded per path with ``os.fsdecode``, as the OS names paths, so a
    mount name that is not UTF-8, anywhere on the host, does not stop the check."""
    try:
        with open("/proc/self/mountinfo", "rb") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return None
    points = []
    for line in lines:
        fields = line.split(b" ")
        if len(fields) > 4:
            raw = re.sub(rb"\\([0-3][0-7]{2})", lambda m: bytes([int(m.group(1), 8)]), fields[4])
            points.append(os.fsdecode(raw))
    return points


def _mount(path: str):
    """The mount ``path`` is on: its mount point where mountinfo exists, else its device.

    Two mounts backed by the same filesystem share a device number, so the mount point is
    the reliable identity on Linux; the device is the fallback elsewhere."""
    points = _mount_points()
    if points is None:
        return ("dev", _device(path))
    best = "/"
    for point in points:
        if (path == point or path.startswith(point.rstrip("/") + "/")) and len(point) > len(best):
            best = point
    return ("mount", best)


def _nearest_existing(path: str) -> str:
    while not os.path.lexists(path):
        parent = os.path.dirname(path)
        if parent == path:
            break
        path = parent
    return path


def check_state_root(root: str, paths: dict[str, Path]) -> None:
    """Refuse state files that would not land on the state root's own mount.

    Each path is resolved as the OS will open it: relative to the working folder, through
    every symlink that exists, with missing folders kept as written. It must then be the
    root or under it, and the deepest part that exists must be on the root's own mount (a
    tmpfs, volume or bind mount nested under the root is refused). For a file, the folder
    it is written in must pass too, since files are replaced by writing a sibling and
    renaming it over the name as given. Raises ``ValueError``."""
    if "\n" in root:
        raise ValueError("AGENTXDR_STATE_ROOT contains a line break")
    real_root = os.path.realpath(root)
    if not os.path.isdir(real_root):
        raise ValueError(f"AGENTXDR_STATE_ROOT {root!r} is not a folder")
    root_mount = _mount(real_root)
    for what, path in paths.items():
        text = os.fspath(path)
        if "\n" in text or "\r" in text:
            raise ValueError(f"the {what} path contains a line break: {text!r}")
        checks = [(what, text)]
        if what != "data folder":
            # As given, not normalized: the OS follows a link before a "..", so must we.
            checks.append((f"folder the {what} is written in", os.path.dirname(text) or "."))
        for label, candidate in checks:
            try:
                real = os.path.realpath(candidate)
                os.stat(_nearest_existing(real))  # surfaces a symlink loop (ELOOP)
                outside = os.path.commonpath([real, real_root]) != real_root
                other_mount = not outside and _mount(_nearest_existing(real)) != root_mount
            except (OSError, ValueError) as exc:
                raise ValueError(f"the {label} ({candidate!r}) cannot be resolved: {exc}") from None
            if outside:
                raise ValueError(
                    f"the {label} resolves to {real}, outside {real_root} (AGENTXDR_STATE_ROOT); "
                    f"it would be lost when the container is replaced. Set AGENTXDR_DATA_DIR "
                    f"(and AGENTXDR_TOKENS_FILE, if set) to a path under {real_root}.")
            if other_mount:
                raise ValueError(
                    f"the {label} resolves to {real}, which is on a different mount from "
                    f"{real_root} (AGENTXDR_STATE_ROOT); its files would not be shared with "
                    f"the running node. Use a folder on the {real_root} mount itself.")


def _default_data_dir() -> Path:
    """``.agentxdr``; an existing pre-0.4.0 ``.agentdr`` is kept when ``.agentxdr`` is absent."""
    new, old = Path(".agentxdr"), Path(".agentdr")
    if not new.exists() and old.exists():
        return old
    return new


@dataclass
class Config:
    data_dir: Path
    mode: str
    broker_url: str | None
    broker_token: str | None
    tokens_file: Path | None = None
    judge_url: str | None = None
    judge_model: str = "llama3.2"
    judge_timeout_s: float = 20.0
    memgraph_uri: str | None = None
    memgraph_user: str | None = None
    memgraph_password: str | None = None
    alert_threshold: str = "high"
    alert_webhook: str | None = None
    alert_webhook_token: str | None = None
    router_url: str | None = None
    router_token: str | None = None
    feed_interval_s: float = 5.0
    broker_contain_token: str | None = None

    @property
    def feeds_path(self) -> Path:
        return self.data_dir / "feeds.json"

    @property
    def key_path(self) -> Path:
        return self.data_dir / "node.key"

    @property
    def ledger_path(self) -> Path:
        return self.data_dir / "ledger.db"

    @property
    def privacy_key_path(self) -> Path:
        return self.data_dir / "privacy.key"

    @property
    def tokens_path(self) -> Path:
        return self.tokens_file or self.data_dir / "tokens.yaml"

    def check_state_paths(self) -> None:
        """Apply ``AGENTXDR_STATE_ROOT`` (if set) to every state file; ``ValueError`` if one is off it."""
        root = _env("STATE_ROOT")
        if root:
            check_state_root(root, {
                "data folder": self.data_dir, "node key": self.key_path,
                "privacy key": self.privacy_key_path, "ledger": self.ledger_path,
                "tokens file": self.tokens_path, "feed cursor file": self.feeds_path})

    @classmethod
    def from_env(cls) -> "Config":
        data_dir = _env("DATA_DIR")
        tokens_file = _env("TOKENS_FILE")
        return cls(
            data_dir=Path(data_dir) if data_dir else _default_data_dir(),
            mode=parse_mode(_env("MODE")),
            broker_url=_env("BROKER_URL"),
            broker_token=_env("BROKER_TOKEN"),
            tokens_file=Path(tokens_file) if tokens_file else None,
            judge_url=_env("JUDGE_URL") or None,
            judge_model=_env("JUDGE_MODEL", "llama3.2"),
            judge_timeout_s=float(_env("JUDGE_TIMEOUT_S", "20")),
            memgraph_uri=_env("MEMGRAPH_URI") or None,
            memgraph_user=_env("MEMGRAPH_USER") or None,
            memgraph_password=_env("MEMGRAPH_PASSWORD") or None,
            alert_threshold=_env("ALERT_THRESHOLD", "high"),
            alert_webhook=_env("ALERT_WEBHOOK") or None,
            alert_webhook_token=_env("ALERT_WEBHOOK_TOKEN") or None,
            router_url=_env("ROUTER_URL") or None,
            router_token=_env("ROUTER_TOKEN") or None,
            feed_interval_s=float(_env("FEED_INTERVAL_S", "5")),
            broker_contain_token=_env("BROKER_CONTAIN_TOKEN") or None,
        )
