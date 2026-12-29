"""Runtime configuration, from environment with safe defaults.

Each AGENTXDR_<NAME> below is also read as AGENTDR_<NAME> (the pre-0.4.0 name)
when the new one is unset; that fallback is removed in 0.6.0.

AGENTXDR_DATA_DIR   where the node key and ledger live (default ./.agentxdr,
                    or ./.agentdr when only that one exists)
AGENTXDR_MODE       shadow | enforce (default shadow)
AGENTXDR_COMPOSE_MODE, AGENTXDR_COMPOSE_OLD_MODE  set by the standalone compose file only:
                    AGENTXDR_MODE and AGENTDR_MODE as named in front of the compose command,
                    else in .env. Places that name different modes are refused at startup
AGENTXDR_BROKER_URL the authz broker base url (for Respond + feed ingest)
AGENTXDR_BROKER_TOKEN  bearer token for the broker (auditor role, to read its feed)
AGENTXDR_BROKER_CONTAIN_TOKEN  bearer token for containment at the broker
                    (/v1/freeze, /v1/unfreeze): responder role only (brokers after
                    0.3.1). On brokers after 0.4.0 an operator token still freezes
                    but its unfreeze needs a step-up AgentXDR cannot send, so release
                    fails; operator on 0.3.1 and older. Unset = alert-only; with it,
                    the broker URL and enforce mode, playbooks can freeze an agent
AGENTXDR_MEMORY_ROLLBACK  memory rollback is not available in this version: unset
                    or off; any other value is refused at startup
AGENTXDR_ROUTER_URL    event-router base url; set it to pull the routing log
AGENTXDR_ROUTER_TOKEN  bearer token for event-router
AGENTXDR_FEED_INTERVAL_S  seconds between feed pulls (default 5)
AGENTXDR_TOKENS_FILE   this node's API tokens (default <data dir>/tokens.yaml)
AGENTXDR_STATE_ROOT    when set, the node key, privacy key, ledger and tokens file must
                    resolve under this folder, on its mount, or the node refuses to
                    start (the image sets /data, its volume; unset = no check)
AGENTXDR_JUDGE_URL     Ollama base url for the tier-3 judge (unset = judge off)
AGENTXDR_JUDGE_MODEL   model the judge uses (default llama3.2)
AGENTXDR_JUDGE_TIMEOUT_S  seconds for all judge calls of one step (default 20)
AGENTXDR_JUDGE_NUM_CTX  context in tokens the judge asks Ollama for (default 8192)
AGENTXDR_MEMGRAPH_URI  bolt url of a shared Memgraph (unset = in-memory graph)
AGENTXDR_MEMGRAPH_USER / AGENTXDR_MEMGRAPH_PASSWORD  Memgraph auth, if enabled
AGENTXDR_ALERT_THRESHOLD  low | medium | high (default high)
AGENTXDR_ALERT_WEBHOOK    POST alerts here in the event-router wire shape
AGENTXDR_ALERT_WEBHOOK_TOKEN  bearer token for that webhook
AGENTXDR_SIEM_OTLP_URL    export alerts as OTLP/HTTP JSON logs here
                    (e.g. http://collector:4318/v1/logs; unset = off)
AGENTXDR_SIEM_OTLP_HEADERS  headers for it, key=value,key2=value2 (the
                    OTEL_EXPORTER_OTLP_HEADERS form), e.g. authorization=Bearer%20...
AGENTXDR_SIEM_SYSLOG_URL  export alerts as RFC 5424 syslog: udp://, tcp:// or
                    tls://host[:port] (unset = off)
AGENTXDR_SIEM_SYSLOG_FACILITY  syslog facility name (default local0)
AGENTXDR_SIEM_SYSLOG_CA_FILE   CA bundle to verify a tls:// receiver (default:
                    the system's)
AGENTXDR_CONSOLE_IDLE_MINUTES  console idle sign-out, in minutes without a
                    person's input (default 15; 0 = off; at most 1440)
AGENTXDR_CONSOLE_ORIGINS  comma-separated exact origins (scheme://host[:port])
                    allowed to send writes when a proxy in front rewrites Host
"""

from __future__ import annotations

import ctypes
import errno
import os
import re
import sys
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .tenancy import DEFAULT_TENANT, check_tenant_id

#: Console idle sign-out default, in seconds.
DEFAULT_CONSOLE_IDLE_S = 15 * 60
#: Alerts one token may triage per minute (a bulk request counts each alert it names).
DEFAULT_TRIAGE_PER_MINUTE = 400
#: Case writes (open, note, link, status) one token may make per minute.
DEFAULT_CASE_WRITES_PER_MINUTE = 120
#: The largest setting in seconds: the longest wait this platform can do.
MAX_SECONDS = int(threading.TIMEOUT_MAX)


# A tenant's own state: its ledger, SQLite's side files for it, and its privacy key.
TENANT_STATE_FILES = ("ledger.db", "ledger.db-wal", "ledger.db-shm", "ledger.db-journal", "privacy.key")


#: Ends every line about a refused setting: often the log is all the operator sees.
WHERE_TO_CHANGE = ("Change it in the settings file (.env beside compose.yaml) or wherever this node gets its "
                   "environment, then start it again.")


class SettingError(ValueError):
    """A setting the node refuses. The message names it and what is allowed; the CLI adds where to change it."""


def _named(name: str) -> str:
    """The variable :func:`_env` takes ``name`` from, so a message names the one that is set."""
    old = f"AGENTDR_{name}"
    return old if os.environ.get(old) and not os.environ.get(f"AGENTXDR_{name}") else f"AGENTXDR_{name}"


def _seconds(name: str, value: str) -> float:
    try:
        seconds = float(value)
    except ValueError:
        seconds = -1
    if not 0 <= seconds <= MAX_SECONDS:  # nan is not
        raise SettingError(f"{_named(name)} must be a number of seconds from 0 to {MAX_SECONDS}, not {value!r}")
    return seconds


def _num_ctx(value: str) -> int:
    if not (value.isascii() and value.isdigit() and len(value) < 9 and 1024 <= int(value) <= 1_048_576):
        raise SettingError(f"{_named('JUDGE_NUM_CTX')} must be a whole number from 1024 to 1048576, not {value!r}")
    return int(value)


def parse_mode(value: str | None, name: str = "AGENTXDR_MODE") -> str:
    """``shadow`` or ``enforce``; empty = shadow. Anything else is refused, so a typo
    never leaves AgentXDR watching only while the operator believes it enforces."""
    mode = (value or "").strip().lower() or "shadow"
    if mode not in ("shadow", "enforce"):
        raise SettingError(f"{name} must be shadow or enforce, not {value!r}")
    return mode


def mode_and_places() -> tuple[str, list[str]]:
    """The mode, and the places that name it (none = the default). Every place counts, under the current name and the pre-0.4.0 one.

    One rule: places that name different modes are refused, and so is a name that was emptied
    while another place sets a mode. None wins without a word, not the current name either.

    The standalone compose file hands over what stands in front of its command, or else in
    ``.env``, as ``AGENTXDR_COMPOSE_MODE`` (current name) and ``AGENTXDR_COMPOSE_OLD_MODE``. The
    names themselves reach the container from an override, or else from ``.env``. So ``.env`` under
    both others is not seen, nor is an empty variable in the shell."""
    env = os.environ
    front = "in front of the compose command, or else in .env"
    inside = ("in compose.override.yaml or an env_file it names, or else in .env" if "AGENTXDR_COMPOSE_MODE" in env
              else "in this node's environment")
    places = [("AGENTXDR_MODE", env.get("AGENTXDR_COMPOSE_MODE") or None, front),
              ("AGENTDR_MODE", env.get("AGENTXDR_COMPOSE_OLD_MODE") or None, front),
              ("AGENTXDR_MODE", env.get("AGENTXDR_MODE"), inside), ("AGENTDR_MODE", env.get("AGENTDR_MODE"), inside)]
    found = [(name, parse_mode(value, name) if value.strip() else "empty", where)
             for name, value, where in places if value is not None]
    named = [p for p in found if p[1] != "empty"]
    if not named:
        return "shadow", []
    other = next((p for p in found if p[1] != named[0][1]), None)
    if other is not None:
        said = [f"{name} is {value} ({where})" for name, value, where in (named[0], other)]
        raise SettingError(f"two different modes: {said[0]}, and {said[1]}. Name the mode in only one of these places")
    return named[0][1], [f"{name} ({where})" for name, _, where in named]


def mode_from_env() -> str:
    """The mode by the rule of :func:`mode_and_places`."""
    return mode_and_places()[0]


def mode_line() -> str:
    """The log line of every start: the mode and where it came from, no other setting."""
    mode, places = mode_and_places()
    return f"mode: {mode}, from {' and '.join(places)}" if places else f"mode: {mode} (the default; no place names a mode)"


def refuse_memory_rollback(value: str | None) -> bool:
    """Memory rollback is not available in this version: always False, and any value but
    empty or ``off`` is refused, so nobody believes it runs."""
    if (value or "").strip().lower() not in ("", "off"):
        raise SettingError(f"memory rollback is not available in this version: remove {_named('MEMORY_ROLLBACK')} "
                           f"or set it to off (it is {value!r})")
    return False


def parse_idle_minutes(value: str | None) -> int:
    """Whole minutes to seconds; empty = the default, 0 turns idle sign-out off, at most 24 hours."""
    if value is None or value.strip() == "":
        return DEFAULT_CONSOLE_IDLE_S
    try:
        minutes = int(value)
    except ValueError:
        minutes = -1
    if not 0 <= minutes <= 1440:
        raise SettingError(f"{_named('CONSOLE_IDLE_MINUTES')} must be a whole number from 0 to 1440, not {value!r}")
    return minutes * 60


_DEFAULT_PORTS = {"http": ":80", "https": ":443"}


def normalize_origin(scheme: str, netloc: str) -> str:
    """``scheme://host[:port]`` lower-cased, with the scheme's default port dropped."""
    scheme, netloc = scheme.lower(), netloc.lower()
    default = _DEFAULT_PORTS.get(scheme)
    if default and netloc.endswith(default):
        netloc = netloc[: -len(default)]
    return f"{scheme}://{netloc}"


def parse_origins(value: str | None) -> frozenset[str]:
    """Comma-separated exact origins (scheme://host[:port]), no paths."""
    out = set()
    for n, item in enumerate((value or "").split(","), 1):
        item = item.strip()
        if not item:
            continue
        bad = SettingError(f"{_named('CONSOLE_ORIGINS')} must be origins (scheme://host[:port], http or https, no "
                           f"path) separated by commas; entry {n} is not")
        try:
            parts = urlsplit(item)
        except ValueError:
            raise bad from None
        if parts.scheme not in ("http", "https") or not parts.netloc or parts.path or parts.query or parts.fragment:
            raise bad
        out.add(normalize_origin(parts.scheme, parts.netloc))
    return frozenset(out)


def _env(name: str, default: str | None = None) -> str | None:
    """``AGENTXDR_<name>``, else the pre-0.4.0 ``AGENTDR_<name>`` (until 0.6.0), else ``default``.

    An empty value counts as unset: the standalone compose file passes every setting as
    ``${AGENTXDR_<name>:-}``, so a setting the operator left out arrives empty. It must
    still fall back to the old name and then to the default, never mask them."""
    value = os.environ.get(f"AGENTXDR_{name}") or os.environ.get(f"AGENTDR_{name}")
    return value if value else default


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


def _acl_allows(fd: int) -> bool:
    """macOS: whether an open file has an extended access list with an entry that allows
    something. Deny entries only take access away. True too when it cannot be told."""
    try:
        lib = ctypes.CDLL(None, use_errno=True)
        lib.acl_get_fd_np.restype = ctypes.c_void_p
        lib.acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
        lib.acl_get_entry.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
        lib.acl_get_tag_type.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
        lib.acl_free.argtypes = [ctypes.c_void_p]
        ctypes.set_errno(0)
        acl = lib.acl_get_fd_np(fd, 0x100)  # ACL_TYPE_EXTENDED
        if not acl:  # none, or a file system without access lists
            return ctypes.get_errno() not in (errno.ENOENT, errno.ENOTSUP, errno.EOPNOTSUPP)
        try:
            entry, tag, which = ctypes.c_void_p(), ctypes.c_int(), 0  # ACL_FIRST_ENTRY
            while lib.acl_get_entry(acl, which, ctypes.byref(entry)) == 0:
                if lib.acl_get_tag_type(entry, ctypes.byref(tag)) != 0 or tag.value != 2:  # ACL_EXTENDED_DENY
                    return True
                which = -1  # ACL_NEXT_ENTRY
            return False
        finally:
            lib.acl_free(acl)
    except (OSError, AttributeError):
        return True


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
    judge_num_ctx: int = 8192
    memgraph_uri: str | None = None
    memgraph_user: str | None = None
    memgraph_password: str | None = None
    alert_threshold: str = "high"
    alert_webhook: str | None = None
    alert_webhook_token: str | None = None
    siem_otlp_url: str | None = None
    siem_otlp_headers: str | None = None
    siem_syslog_url: str | None = None
    siem_syslog_facility: str | None = None
    siem_syslog_ca_file: str | None = None
    router_url: str | None = None
    router_token: str | None = None
    feed_interval_s: float = 5.0
    broker_contain_token: str | None = None
    memory_url: str | None = None
    memory_key: str | None = field(default=None, repr=False)  # can retire any memory at the bridge (read + rollback grants)
    memory_rollback: bool = False  # not available in this version: no setting turns it on (tests of the code do)
    console_idle_s: int = DEFAULT_CONSOLE_IDLE_S
    console_origins: frozenset[str] = field(default_factory=frozenset)
    export_min_interval_s: float = 10.0
    # Alerts one token may triage per minute (each alert in a bulk request counts; 0 = no
    # limit). 400 is two full console bulk actions (200 each) a minute; no env var.
    triage_per_minute: int = DEFAULT_TRIAGE_PER_MINUTE
    # Case writes (open, note, link, status) one token may make per minute (0 = no limit);
    # alerts a case write names also count against triage_per_minute. No env var.
    case_writes_per_minute: int = DEFAULT_CASE_WRITES_PER_MINUTE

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
    def tenants_dir(self) -> Path:
        """Where tenants other than the default keep their state (C3.3)."""
        return self.data_dir / "tenants"

    def tenant_dir(self, tenant: str) -> Path:
        """A tenant's state folder: the data folder itself for the default tenant (unchanged
        from single-tenant), ``<data dir>/tenants/<id>`` for another."""
        check_tenant_id(tenant)
        return self.data_dir if tenant == DEFAULT_TENANT else self.tenants_dir / tenant

    def check_tenant(self, tenant: str, *, multi_tenant: bool = True, start: bool = False) -> None:
        """The one check of a tenant's folder and files, run before any of them is opened;
        the node and ``verify-ledger`` both use it, so neither can skip a step or change the
        order: platform, links and paths, owner, then sharing. ``ValueError`` at the first refusal.

        ``start``: the node is about to use them. Then the tenant's folders must also belong
        to its account, are made 0700, and are checked again, since nothing can be swapped
        in after that. Without it nothing is changed, and another account (root, say) may
        look. Whether a ledger takes a write is not asked here: the node tries one
        (server.Plane). The default tenant is held to this only on a node with business units (``multi_tenant``), so a single-tenant
        node is unchanged."""
        if tenant == DEFAULT_TENANT and not multi_tenant:
            return
        if tenant != DEFAULT_TENANT or start:
            self._require_tenant_support()
        self._check_tenant_paths(tenant)
        if start and tenant != DEFAULT_TENANT:
            for folder in (self.tenants_dir, self.tenant_dir(tenant)):
                self._refuse_foreign(folder)
        self._check_tenant_files_unshared(tenant)
        if start and tenant != DEFAULT_TENANT:
            self._secure_tenant_dir(tenant)
            self._check_tenant_paths(tenant)
            self._check_tenant_files_unshared(tenant)

    def _check_tenant_paths(self, tenant: str) -> None:
        """Refuse a business unit's state that is not plainly its own: a symbolic link at
        the tenants folder, the tenant's folder or any of its files, a folder that resolves
        anywhere but ``<tenants folder>/<id>``, or (with ``AGENTXDR_STATE_ROOT``) state off the
        state root's mount. ``ValueError``. The default tenant's files are checked by
        :meth:`check_state_paths`."""
        if tenant == DEFAULT_TENANT:
            return
        d = self.tenant_dir(tenant)
        for p in (self.tenants_dir, d, *(d / n for n in TENANT_STATE_FILES), d / "feeds.json"):
            try:
                linked = p.is_symlink()
            except PermissionError as err:
                raise self._no_access(p, err) or ValueError(f"cannot check {p}: {err.strerror}") from None
            if linked:
                raise ValueError(f"{p} is a symbolic link; a tenant's state must be its own folder and files")
        if d.exists() and os.path.realpath(d) != os.path.join(os.path.realpath(self.tenants_dir), tenant):
            raise ValueError(f"tenant folder {d} resolves outside {self.tenants_dir}")
        root = _env("STATE_ROOT")
        if root:
            check_state_root(root, {"tenant folder": d, **{f"tenant {n}": d / n for n in TENANT_STATE_FILES}})

    @staticmethod
    def _require_tenant_support() -> None:
        """``ValueError`` where the node cannot tell who owns a folder (native Windows). Run
        before any other tenant check, so nobody is sent to repair files that cannot help."""
        if getattr(os, "geteuid", None) is None:
            raise ValueError("business units (tokens with a tenant) are not supported on this platform: the node "
                             "cannot check who owns a tenant's folder. Run it on Linux or macOS, or without tenants")

    @staticmethod
    def _refuse_foreign(folder: Path) -> None:
        """``ValueError`` if a tenant folder is there and is another account's."""
        if getattr(os, "geteuid", None) is None:
            return  # nobody can tell; a tenant is refused before this (_require_tenant_support)
        try:
            owner = os.stat(folder, follow_symlinks=False).st_uid
        except OSError:
            return  # not there yet, or behind a folder the node cannot read: refused as such
        if owner != os.geteuid():
            raise ValueError(f"{folder} belongs to another account; a tenant's folder must belong to the "
                             f"account the node runs as (see docs/OPERATIONS.md)")

    @classmethod
    def _unreadable(cls, folder: Path, err: OSError) -> ValueError:
        """The refusal for a tenant folder the node cannot read, with the remedy that fits its owner."""
        try:
            cls._refuse_foreign(folder)
        except ValueError as foreign:
            return foreign
        return ValueError(f"{folder} cannot be read: {err.strerror} (it must be a real folder "
                          f"the node's account can read; mode 0700)")

    def _no_access(self, p: Path, err: OSError) -> ValueError | None:
        """The refusal naming the tenant folder that keeps the node from ``p``, if one does."""
        if self.tenants_dir in p.parents:
            for folder in (self.tenants_dir, p.parent):  # the outer one first: it hides the inner
                if not os.access(folder, os.R_OK | os.X_OK):
                    return self._unreadable(folder, err)
        return None

    def _secure_tenant_dir(self, tenant: str) -> None:
        """Make ``tenants/`` and the tenant's folder (new or already there) 0700, so no
        other account can swap an entry between the checks and the opening.

        Each folder is opened first (never through a symbolic link, the tenant's from its
        open parent) and must belong to the account this node runs as; the mode is then set
        on what was opened, so a folder swapped in since the checks is never changed. On
        macOS an access list can still let another account in at 0700, so one that allows
        anything is refused (on Linux, setting the mode also limits the POSIX access list).
        ``ValueError`` otherwise."""
        parent: int | None = None
        try:
            for d, name in ((self.tenants_dir, os.fspath(self.tenants_dir)), (self.tenant_dir(tenant), tenant)):
                try:
                    try:
                        os.mkdir(name, 0o700, dir_fd=parent)
                    except FileExistsError:
                        pass
                    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
                except OSError as err:
                    raise ValueError(f"{d} cannot be opened as a folder of this node's own: {err.strerror} "
                                     f"(it must be a real folder the node's account can read; mode 0700)") from None
                if parent is not None:
                    os.close(parent)
                parent = fd
                if os.fstat(fd).st_uid != os.geteuid():
                    raise ValueError(f"{d} belongs to another account; a tenant's folder must belong to the "
                                     f"account the node runs as (see docs/OPERATIONS.md)")
                listed = sys.platform == "darwin" and _acl_allows(fd)  # before the mode: a refused folder keeps its own
                if not listed:
                    try:
                        os.fchmod(fd, 0o700)
                    except OSError as err:
                        raise ValueError(f"{d}: its mode cannot be set to 0700: {err.strerror}") from None
                    listed = sys.platform == "darwin" and _acl_allows(fd)  # one added meanwhile
                if listed:
                    raise ValueError(f"{d} has an access list that lets an account in whatever its mode; a tenant's "
                                     f"folder must be the node's alone (see it with ls -lde, remove it with chmod -N)")
        finally:
            if parent is not None:
                os.close(parent)

    def _check_tenant_files_unshared(self, tenant: str) -> None:
        """Refuse a tenant whose folder or state (ledger, SQLite side files, privacy key)
        could be another's:
        - a state file with more than one hard link (another name for it exists somewhere:
          another tenant's file, a renamed or nested copy, the node key);
        - a folder or state file that is the same folder or file as the default tenant's,
          any tenant folder's under ``tenants/`` (one with no tokens left included), the node
          key or the tokens file, which also catches a bind mount, where the link count
          does not rise;
        - for the default tenant, a state file that is a symbolic link."""
        mine = self.tenant_dir(tenant)
        dirs: list[tuple[str, Path]] = []
        if tenant != DEFAULT_TENANT:
            dirs.append((DEFAULT_TENANT, self.data_dir))
        if self.tenants_dir.is_dir():
            try:
                dirs += [(d.name, d) for d in sorted(self.tenants_dir.iterdir())
                         if d.name != tenant and d.is_dir() and not d.is_symlink()]
            except OSError as err:  # unreadable: cannot show nothing in it is shared
                raise self._unreadable(self.tenants_dir, err) from None
        files = [(f"tenant {who}'s {n}", d / n) for who, d in dirs for n in TENANT_STATE_FILES]
        files += [("the node key", self.key_path), ("the tokens file", self.tokens_path)]

        def stat(p: Path, who: str) -> os.stat_result | None:
            try:
                return os.stat(p)
            except FileNotFoundError:
                return None
            except OSError as err:  # unreadable: cannot show it is not shared
                refusal = self._no_access(p, err) if isinstance(err, PermissionError) else None
                if refusal is not None:
                    raise refusal from None
                raise ValueError(f"cannot check {who}: {type(err).__name__}") from None

        mine_dir = stat(mine, f"tenant {tenant}'s folder") if tenant != DEFAULT_TENANT else None
        mine_files = {}
        for name in TENANT_STATE_FILES:
            p = mine / name
            if tenant == DEFAULT_TENANT and p.is_symlink():
                raise ValueError(f"{p} is a symbolic link; with tenants on this node the default "
                                 f"tenant's state must be its own file")
            st = stat(p, f"tenant {tenant}'s {name}")
            if st is None:
                continue  # created fresh: it cannot be anyone else's
            if st.st_nlink > 1:
                raise ValueError(f"tenant {tenant}'s {name} has {st.st_nlink} hard links; a tenant's "
                                 f"state must be its own file")
            mine_files[name] = st
        if mine_dir is not None:
            for who, d in dirs:
                st = stat(d, f"tenant {who}'s folder")
                if st is not None and os.path.samestat(mine_dir, st):
                    raise ValueError(f"tenant {tenant}'s folder is the same folder as tenant {who}'s")
        for label, f in files:
            st = stat(f, label)
            if st is None:
                continue
            for name, mst in mine_files.items():
                if os.path.samestat(mst, st):
                    raise ValueError(f"tenant {tenant}'s {name} is the same file as {label}")

    def tenant_ledger_path(self, tenant: str) -> Path:
        return self.tenant_dir(tenant) / "ledger.db"

    def ledger_paths(self) -> Iterator[Path]:
        """Where the default tenant's ledger and each business unit's are, if there: one node key signs
        them all. ``OSError`` when the tenants folder is there and cannot be listed."""
        yield self.ledger_path
        try:
            folders = sorted(self.tenants_dir.iterdir())
        except (FileNotFoundError, NotADirectoryError):
            return
        yield from (d / "ledger.db" for d in folders)

    def tenant_privacy_key_path(self, tenant: str) -> Path:
        return self.tenant_dir(tenant) / "privacy.key"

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
                "tokens file": self.tokens_path, "feed cursor file": self.feeds_path,
                "tenants folder": self.tenants_dir})

    @classmethod
    def from_env(cls) -> "Config":
        data_dir = _env("DATA_DIR")
        tokens_file = _env("TOKENS_FILE")
        return cls(
            data_dir=Path(data_dir) if data_dir else _default_data_dir(),
            mode=mode_from_env(),
            broker_url=_env("BROKER_URL"),
            broker_token=_env("BROKER_TOKEN"),
            tokens_file=Path(tokens_file) if tokens_file else None,
            judge_url=_env("JUDGE_URL") or None,
            judge_model=_env("JUDGE_MODEL", "llama3.2"),
            judge_timeout_s=_seconds("JUDGE_TIMEOUT_S", _env("JUDGE_TIMEOUT_S", "20")),
            judge_num_ctx=_num_ctx(_env("JUDGE_NUM_CTX", "8192")),
            memgraph_uri=_env("MEMGRAPH_URI") or None,
            memgraph_user=_env("MEMGRAPH_USER") or None,
            memgraph_password=_env("MEMGRAPH_PASSWORD") or None,
            alert_threshold=_env("ALERT_THRESHOLD", "high"),
            alert_webhook=_env("ALERT_WEBHOOK") or None,
            alert_webhook_token=_env("ALERT_WEBHOOK_TOKEN") or None,
            siem_otlp_url=_env("SIEM_OTLP_URL") or None,
            siem_otlp_headers=_env("SIEM_OTLP_HEADERS") or None,
            siem_syslog_url=_env("SIEM_SYSLOG_URL") or None,
            siem_syslog_facility=_env("SIEM_SYSLOG_FACILITY") or None,
            siem_syslog_ca_file=_env("SIEM_SYSLOG_CA_FILE") or None,
            router_url=_env("ROUTER_URL") or None,
            router_token=_env("ROUTER_TOKEN") or None,
            feed_interval_s=_seconds("FEED_INTERVAL_S", _env("FEED_INTERVAL_S", "5")),
            broker_contain_token=_env("BROKER_CONTAIN_TOKEN") or None,
            memory_url=_env("MEMORY_URL") or None,
            memory_key=_env("MEMORY_KEY") or None,
            memory_rollback=refuse_memory_rollback(_env("MEMORY_ROLLBACK")),
            console_idle_s=parse_idle_minutes(_env("CONSOLE_IDLE_MINUTES")),
            console_origins=parse_origins(_env("CONSOLE_ORIGINS")),
        )
