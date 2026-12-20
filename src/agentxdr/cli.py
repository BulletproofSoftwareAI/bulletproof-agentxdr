"""AgentXDR CLI. Mirrors the broker's `aab` command shape.

    agentxdr init node       create the node key, privacy key, ledger and first tokens
    agentxdr token create    mint an API token (printed once, stored as a hash)
    agentxdr serve           run the collector/control-plane HTTP node
    agentxdr verify-ledger   check the signed hash chain
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from ._core.crypto import SigningKey
from ._core.ledger import Ledger
from .auth import ROLES, AuthConfigError, add_token
from .config import Config
from .privacy import ContentHasher


def _init_node(config: Config) -> int:
    config.data_dir.mkdir(parents=True, exist_ok=True)
    if config.key_path.exists():
        key = SigningKey.load(config.key_path)
        print(f"node key already present at {config.key_path}")
    else:
        key = SigningKey.generate()
        key.save(config.key_path)
        print(f"created node key at {config.key_path}")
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


def _token_create(config: Config, name: str, roles: list[str]) -> int:
    try:
        token = add_token(config.tokens_path, name, roles)
    except AuthConfigError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    print(f"token {name} {sorted(roles)} added to {config.tokens_path} (shown once):")
    print(token)
    print("restart `agentxdr serve` to load it")
    return 0


def _verify_ledger(config: Config) -> int:
    key = SigningKey.load(config.key_path)
    ledger = Ledger(config.ledger_path, key)
    broken = ledger.verify(key.public_hex())
    if broken is None:
        print("ledger intact")
        return 0
    print(f"ledger BROKEN at seq {broken}", file=sys.stderr)
    return 1


def _serve(config: Config, host: str, port: int) -> int:
    import uvicorn

    from .server import build_app

    if not config.tokens_path.exists():
        print(f"warning: no tokens file at {config.tokens_path}; every protected endpoint "
              "will answer 401 (run `agentxdr init node`)", file=sys.stderr)
    uvicorn.run(build_app(config), host=host, port=port)
    return 0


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
                          help="repeat for several roles")

    p_serve = sub.add_parser("serve", help="run the HTTP node")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8701)

    sub.add_parser("verify-ledger", help="verify the signed hash chain")

    args = parser.parse_args(argv)
    config = Config.from_env()
    if args.cmd in ("init", "token", "serve", "verify-ledger"):
        try:
            config.check_state_paths()
        except ValueError as exc:
            print(f"agentxdr: {exc}", file=sys.stderr)
            return 2

    if args.cmd == "init":
        return _init_node(config)
    if args.cmd == "token":
        return _token_create(config, args.name, args.role)
    if args.cmd == "serve":
        return _serve(config, args.host, args.port)
    if args.cmd == "verify-ledger":
        return _verify_ledger(config)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
