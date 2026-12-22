"""AgentXDR CLI. Mirrors the broker's `aab` command shape.

    agentxdr init node       create the node key, privacy key, ledger and first tokens
    agentxdr token create    mint an API token (printed once, stored as a hash); --tenant for a business unit
    agentxdr serve           run the collector/control-plane HTTP node
    agentxdr verify-ledger   check the signed hash chain
    agentxdr verify-case     check a case export against the node's public key and ledger
    agentxdr replay          verify a ledger, re-run it, and check it reproduces its detections
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
from pathlib import Path

from . import __version__
from ._core.crypto import SigningKey
from ._core.ledger import Ledger, read_rows, verify_rows
from .auth import ROLES, AuthConfigError, TokenStore, add_token
from .config import WHERE_TO_CHANGE, Config, SettingError, mode_line
from .privacy import ContentHasher
from .tenancy import DEFAULT_TENANT, TenantIdError, check_ledger_owner, check_tenant_id, tenant_name


def _init_node(config: Config) -> int:
    config.data_dir.mkdir(parents=True, exist_ok=True)
    there = config.key_path.exists()
    key = SigningKey.load_or_create(config.key_path)
    print(f"node key already present at {config.key_path}" if there else f"created node key at {config.key_path}")
    ContentHasher.load_or_create(config.privacy_key_path)
    Ledger(config.ledger_path, key)  # creates the ledger schema
    print(f"public key: {key.public_hex()}")
    if config.tokens_path.exists():
        print(f"tokens file already present at {config.tokens_path}")
        return 0
    ingest = add_token(config.tokens_path, "collector", ["ingest"])
    operator = add_token(config.tokens_path, "operator", ["operator"])
    print(f"created tokens file at {config.tokens_path}")
    print("tokens (shown once, stored only as hashes):")
    print(f"  collector  [ingest]    {ingest}")
    print(f"  operator   [operator]  {operator}")
    return 0


def _token_create(config: Config, name: str, roles: list[str], tenant: str = DEFAULT_TENANT) -> int:
    try:
        token = add_token(config.tokens_path, name, roles, tenant=tenant)
    except AuthConfigError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    where = "" if tenant == DEFAULT_TENANT else f" for tenant {tenant}"
    print(f"token {name} {sorted(roles)}{where} added to {config.tokens_path} (shown once):")
    print(token)
    print("restart `agentxdr serve` to load it")
    return 0


def _verify_ledger(config: Config, tenant: str | None = None, file: str | None = None) -> int:
    if file is not None:  # a copy, say: only read, so where it lies does not matter
        return _verify_rows(config, Path(file), tenant, asked=True)
    asked, tenant = tenant is not None, tenant or DEFAULT_TENANT
    try:
        path = config.tenant_ledger_path(tenant)
    except TenantIdError as err:
        print(f"error: --tenant: {err}", file=sys.stderr)
        return 2
    try:
        try:  # as `serve` decides it: from the tokens
            multi = any(e.tenant != DEFAULT_TENANT for e in TokenStore.load_or_empty(config.tokens_path).entries)
        except Exception:  # noqa: BLE001 - unreadable or malformed: `serve` would refuse it
            multi = True  # cannot tell: the stricter rule
        config.check_tenant(tenant, multi_tenant=multi)
    except ValueError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    if tenant != DEFAULT_TENANT and not path.exists():
        # Opening it would create an empty ledger and call it intact.
        print(f"error: tenant {tenant} has no ledger on this node ({path})", file=sys.stderr)
        return 2
    return _verify_rows(config, path, tenant, asked)


def _verify_rows(config: Config, path: Path, tenant: str | None, asked: bool) -> int:
    """Check a ledger's chain and, by its signed records, that it is ``tenant``'s (None: say whose)."""
    try:
        rows = read_rows(path)
    except ValueError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    try:
        public_key = SigningKey.load(config.key_path).public_hex()
    except (OSError, TypeError, ValueError) as err:  # not 1, which means a broken chain
        why = getattr(err, "strerror", None) or "not a node key"
        print(f"error: {path} was not checked: the node key {config.key_path} cannot be used: {why}", file=sys.stderr)
        return 2
    broken = verify_rows(rows, public_key)
    if broken is None:
        try:
            owner = check_ledger_owner(rows, tenant, path)
            if asked and tenant and not rows:
                raise ValueError(f"{path} is empty: ownership not shown")
        except ValueError as err:
            print(f"error: {err}", file=sys.stderr)
            return 2
        print("ledger intact")
        if owner is None and (asked or tenant is None):
            print("note: nothing in it shows whose it is", file=sys.stderr)
        elif tenant is None:
            print(f"note: it is the ledger of {tenant_name(owner)}", file=sys.stderr)
        return 0
    print(f"ledger BROKEN at seq {broken}", file=sys.stderr)
    return 1


def _verify_case(config: Config, export: str, public_key: str | None, ledger: str | None, no_ledger: bool) -> int:
    from .cases import load_ledger_rows, verify_case_export

    try:
        doc = json.loads(Path(export).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as err:
        print(f"error: cannot read the export: {type(err).__name__}", file=sys.stderr)
        return 2
    if public_key is None:
        if not config.key_path.exists():
            print("error: pin the node's public key with --public-key (from /.well-known/agentxdr-node.json); "
                  "the copy inside the export is not trusted", file=sys.stderr)
            return 2
        public_key = SigningKey.load(config.key_path).public_hex()
    rows = None
    if not no_ledger:
        # Exit 0 always means "checked against a ledger" unless --no-ledger was asked for.
        path = Path(ledger) if ledger else config.ledger_path
        if not path.exists():
            print("error: no ledger to check against: pass --ledger (the node's ledger.db or a "
                  "GET /v1/ledger/export file), or --no-ledger to check the export on its own", file=sys.stderr)
            return 2
        try:
            rows = load_ledger_rows(path)
        except (OSError, ValueError, sqlite3.Error) as err:
            print(f"error: cannot read the ledger: {type(err).__name__}", file=sys.stderr)
            return 2
    result = verify_case_export(doc, public_key, rows)
    where = "against the ledger" if result.against_ledger else "on its own (no ledger given)"
    if result.ok:
        print(f"case export verified {where}: {result.records} records and the signed export record")
        return 0
    print(f"case export FAILED verification {where}:", file=sys.stderr)
    for problem in result.problems:
        print(f"  - {problem}", file=sys.stderr)
    return 1


def _replay(config: Config, ledger: str | None, public_key: str | None, traces: list[str] | None,
            catalog: list[str] | None, as_json: bool, expect_head: str | None = None, unpinned: bool = False) -> int:
    from .cases import load_ledger_rows
    from .detect import Catalog, CatalogError
    from cryptography.exceptions import UnsupportedAlgorithm

    from .replay import parse_head, replay_rows

    try:
        head = parse_head(expect_head) if expect_head is not None else None
    except ValueError as err:
        print(f"error: --expect-head: {err}", file=sys.stderr)
        return 2

    if public_key is None:
        if not config.key_path.exists():
            print("error: pin the node's public key with --public-key (from /.well-known/agentxdr-node.json)",
                  file=sys.stderr)
            return 2
        try:
            public_key = SigningKey.load(config.key_path).public_hex()
        except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as err:
            print(f"error: cannot read this node's key: {type(err).__name__}", file=sys.stderr)
            return 2
    elif len(public_key) != 64 or any(c not in "0123456789abcdefABCDEF" for c in public_key):
        print("error: --public-key: expected the node's Ed25519 public key, 64 hex characters", file=sys.stderr)
        return 2
    public_key = public_key.lower()
    path = Path(ledger) if ledger else config.ledger_path
    if not path.exists():
        print("error: no ledger: pass --ledger (a ledger.db or a GET /v1/ledger/export file)", file=sys.stderr)
        return 2
    try:
        rows = load_ledger_rows(path)
        cat = [Catalog.load(c) for c in catalog or []]
        given = [(c, hashlib.sha256(Path(c).read_bytes()).hexdigest()) for c in catalog or []]
        if len({c.version for c in cat}) != len(cat):
            raise ValueError("two --catalog files with one version")
    except (OSError, ValueError, RecursionError, CatalogError, sqlite3.Error) as err:
        print(f"error: cannot read the ledger or catalog: {type(err).__name__}", file=sys.stderr)
        return 2
    try:
        report = replay_rows(rows, public_key, traces=traces, catalog=cat, expect_head=head)
    except Exception as err:  # noqa: BLE001 - a verified but unexpected ledger: an error, not a crash
        print(f"error: cannot replay this ledger: {type(err).__name__}", file=sys.stderr)
        return 2
    if as_json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    elif not report.verified:
        print(f"ledger FAILED verification at seq {report.broken_seq}: not replayed", file=sys.stderr)
    else:
        c = report.counts()
        under = ("catalog " + ", ".join(f"v{v}" for v in report.catalog_versions) if report.catalog_versions
                 else "no catalog version this replay has")
        print(f"ledger verified; replayed {report.steps_replayed} steps under {under}; "
              f"{len(report.steps)} reported: {c['reproduced']} reproduced, {c['mismatch']} mismatched, "
              f"{c['catalog_differs']} under another catalog, {c['catalog_ambiguous']} ambiguous between catalogs")
        for (path_, digest), cv in zip(given, cat):
            print(f"  catalog given: {path_} (v{cv.version}, sha256:{digest})")
        if report.head:
            if report.head_pinned and not report.unanchored:
                pin = "pinned"
            elif report.head_pinned:
                pin = (f"pinned at an earlier record; the last {report.unanchored} records are after the pin "
                       "and not anchored")
            elif report.pin_checked:
                pin = "the pin given does not match this ledger (see below)"
            else:
                pin = ("NOT pinned: a copy with its last records removed would verify too. Pin a head kept "
                       "apart from this copy (the export's X-AgentXDR-Ledger-Head, GET /v1/ledger/verify on "
                       "the node, your SIEM), never the one printed here")
            print(f"  head: {report.head['seq']}:{report.head['hash']} ({pin})")
        for st in report.steps:
            if st.status != "reproduced":
                extra = f"; another result under catalog {st.ambiguous_under}" if st.ambiguous_under else ""
                print(f"  seq {st.seq} {st.status}: recorded {st.recorded} replayed {st.replayed}{extra}")
            elif st.recorded_only:
                print(f"  seq {st.seq} reproduced; plaintext-only, not re-derived: {st.recorded_only}")
        for problem in report.problems:
            print(f"  - {problem}")
        for note in report.notes:
            print(f"  note: {note}")
    if not report.reproduced:
        return 1
    if not ((report.head_pinned and report.unanchored == 0) or unpinned):
        if not as_json:
            print("  - reproduced, but the end of the ledger is not anchored: exit 3 "
                  "(pin the head it should end at with --expect-head, or pass --unpinned)")
        return 3
    return 0


def _serve(config: Config, host: str, port: int) -> int:
    import uvicorn

    from .server import build_app

    if not config.tokens_path.exists():
        print(f"warning: no tokens file at {config.tokens_path}; every protected endpoint "
              "will answer 401 (run `agentxdr init node`)", file=sys.stderr)
    elif config.mode == "enforce":
        try:
            units = sorted({e.tenant for e in TokenStore.load(config.tokens_path).entries} - {DEFAULT_TENANT})
        except AuthConfigError:
            units = []  # build_app reports the tokens file
        if units:
            print(f"warning: enforce mode with {len(units)} business unit(s): verdicts come only from "
                  "the default tenant's broker feed, so a business unit's held steps are never "
                  "released (run a node with business units in shadow mode)", file=sys.stderr)
    try:
        app = build_app(config)
    except SettingError as err:
        print(f"error: {err}. {WHERE_TO_CHANGE}", file=sys.stderr)
        return 2
    except ValueError as err:  # a token or a tenant's folder the node refuses
        print(f"error: {err}", file=sys.stderr)
        return 2
    print(mode_line(), file=sys.stderr, flush=True)
    uvicorn.run(app, host=host, port=port)
    return 0


def _tenant_arg(value: str) -> str:
    try:
        return check_tenant_id(value)
    except TenantIdError as err:
        raise argparse.ArgumentTypeError(str(err)) from None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agentxdr", description="AgentXDR control plane")
    parser.add_argument("--version", action="version", version=f"agentxdr {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="initialize node state")
    p_init.add_argument("what", choices=["node"])

    p_token = sub.add_parser("token", help="manage API tokens")
    token_sub = p_token.add_subparsers(dest="token_cmd", required=True)
    p_create = token_sub.add_parser("create", help="mint a token")
    p_create.add_argument("--name", required=True)
    p_create.add_argument("--role", action="append", required=True, choices=sorted(ROLES),
                          help="repeat for several roles: ingest (collectors), auditor (read), "
                               "analyst (read + alert triage), operator (read, triage, release)")
    p_create.add_argument("--tenant", default=DEFAULT_TENANT, type=_tenant_arg,
                          help="the business unit whose sessions, alerts, cases and ledger the token reads and "
                               "writes (default: the default tenant)")

    p_serve = sub.add_parser("serve", help="run the HTTP node")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8701)

    p_verify = sub.add_parser("verify-ledger", help="verify the signed hash chain")
    p_verify.add_argument("--tenant", type=_tenant_arg,
                          help="verify this business unit's ledger (default: the default tenant's)")
    p_verify.add_argument("--file", help="verify this ledger file instead, a copy for example (opened read-only); "
                                         "with --tenant, refuse one that is another tenant's")

    p_case = sub.add_parser("verify-case", help="verify a case export (GET /v1/cases/{id}/export)")
    p_case.add_argument("export", help="the exported case JSON file")
    p_case.add_argument("--public-key", help="the node's Ed25519 public key (hex); default: this node's key")
    against = p_case.add_mutually_exclusive_group()
    against.add_argument("--ledger", help="the node's ledger.db or a GET /v1/ledger/export file; "
                                          "default: this node's ledger.db (an error when it is absent)")
    against.add_argument("--no-ledger", action="store_true",
                         help="check the export on its own only (hashes, signatures, digest, summary)")

    p_replay = sub.add_parser("replay", help="verify a ledger, re-run its steps, compare detections")
    p_replay.add_argument("--ledger", help="a ledger.db or a GET /v1/ledger/export file; default: this node's")
    p_replay.add_argument("--public-key", help="the node's Ed25519 public key (hex); default: this node's key")
    p_replay.add_argument("--trace", action="append", help="a session to report on (repeat; default: all)")
    p_replay.add_argument("--catalog", action="append",
                          help="a catalog file to replay its version's steps under (repeat; default: the installed "
                               "catalog and the earlier ones shipped with it)")
    p_replay.add_argument("--json", action="store_true", help="print the full report as JSON")
    p_replay.add_argument("--expect-head", help="SEQ:HASH of a record the ledger must hold: the export's "
                                                "X-AgentXDR-Ledger-Head (or seq:hash from GET /v1/ledger/verify)")
    p_replay.add_argument("--unpinned", action="store_true",
                          help="exit 0 without a pinned head (a ledger cut short at its end would pass)")

    args = parser.parse_args(argv)
    try:
        config = Config.from_env()
    except SettingError as exc:
        print(f"error: {exc}. {WHERE_TO_CHANGE}", file=sys.stderr)
        return 2
    if args.cmd in ("init", "token", "serve", "verify-ledger"):
        try:
            config.check_state_paths()
        except ValueError as exc:
            print(f"error: {str(exc).rstrip('.')}. {WHERE_TO_CHANGE}", file=sys.stderr)
            return 2

    if args.cmd == "init":
        try:
            return _init_node(config)
        except (OSError, ValueError, sqlite3.Error) as err:
            print(f"error: node.key, privacy.key or ledger.db in {config.data_dir} cannot be used: {err}", file=sys.stderr)
            return 2
    if args.cmd == "token":
        return _token_create(config, args.name, args.role, args.tenant)
    if args.cmd == "serve":
        return _serve(config, args.host, args.port)
    if args.cmd == "verify-ledger":
        return _verify_ledger(config, args.tenant, args.file)
    if args.cmd == "verify-case":
        return _verify_case(config, args.export, args.public_key, args.ledger, args.no_ledger)
    if args.cmd == "replay":
        return _replay(config, args.ledger, args.public_key, args.trace, args.catalog, args.json, args.expect_head, args.unpinned)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
