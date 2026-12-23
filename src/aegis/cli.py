"""Command line entry point."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import webbrowser
from pathlib import Path
from typing import Any

from . import __version__
from .core import policy as policy_module
from .core.audit import AuditLog, Checkpoint, Entry, verify_log
from .core.db import Database
from .core.forensics import check_warrants
from .core.gateway import Gateway
from .core.keys import KeyRing

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY = ROOT / "policies" / "harbourline.yaml"
DEFAULT_DATA = Path(os.environ.get("AEGIS_DATA", ".aegis"))


def _serve(gateway: Gateway, args: argparse.Namespace, **options: Any) -> None:
    import uvicorn

    from .server.app import create_app

    report = gateway.audit.verify()
    if not report.ok:
        sys.exit(f"refusing to start: the audit log fails verification\n{json.dumps(report.problems, indent=2)}")
    hosts = ["127.0.0.1", "localhost", *([args.host] if args.host not in ("0.0.0.0", "::") else []), *args.allow_host]  # noqa: S104
    # Only the simulator, and only while nobody on another machine can reach it.
    open_access = "lab" in options and args.host in ("127.0.0.1", "localhost", "::1") and not args.allow_host
    app = create_app(
        gateway,
        allowed_hosts=hosts,
        open_access=open_access,
        benchmarks=ROOT / "benchmarks" / "results",
        policy_text=args.policy.read_text(encoding="utf-8"),
        **options,
    )
    shown = "127.0.0.1" if args.host == "0.0.0.0" else args.host  # noqa: S104
    link = f"http://{shown}:{args.port}/"
    if not open_access:
        # The token sits in the fragment, which browsers never send to a server or log.
        link += f"#token={gateway.keys.operator_token}"
    print(f"\n  Aegis {__version__}\n  Dashboard: {link}\n", flush=True)
    if getattr(args, "open", False):
        webbrowser.open(link)
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning", access_log=False)


def cmd_demo(args: argparse.Namespace) -> None:
    from .server.lab import Lab
    from .sim.runner import seed_birthmarks
    from .sim.world import ToolServer, World

    keys, world = KeyRing.ephemeral(), World()
    tools = ToolServer(world, keys.warrant_public)
    gateway = Gateway(policy_module.load(args.policy), tools, keys=keys)
    seed_birthmarks(gateway, world)
    _serve(gateway, args, lab=lambda hub: Lab(gateway, tools, hub.publish))


def cmd_serve(args: argparse.Namespace) -> None:
    import httpx

    from .server.toolserver import HttpExecutor

    keys = KeyRing.load(args.data / "keys")
    try:
        executor = HttpExecutor(args.tool_server, wait=15)
    except httpx.HTTPError as exc:
        sys.exit(f"no tool server at {args.tool_server} ({type(exc).__name__}). Start it with: aegis tool-server")
    gateway = Gateway(
        policy_module.load(args.policy),
        executor,
        Database(args.data / "aegis.db"),
        keys,
        anchor=args.data / "checkpoints.jsonl",
    )
    print(f"  Host token (for the application that opens sessions): {args.data / 'keys' / 'host.token'}")
    _serve(gateway, args)


def cmd_tool_server(args: argparse.Namespace) -> None:
    import uvicorn
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from .server.toolserver import create_tool_app
    from .sim.world import ToolServer, World

    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(args.gateway_key.read_text().strip()))
    uvicorn.run(create_tool_app(ToolServer(World(), key)), host=args.host, port=args.port, log_level="warning")


def cmd_mcp(args: argparse.Namespace) -> None:
    from .mcp import proxy

    asyncio.run(
        proxy.serve(
            proxy.load_upstreams(args.servers),
            policy_module.load(args.policy),
            args.data,
            port=args.port,
            role=args.role,
            principal=args.principal,
            task=args.task,
            wait=args.approval_wait,
        )
    )


def cmd_hook(args: argparse.Namespace) -> None:
    """Relay a user's prompt to the running proxy, so values they type count as theirs.

    Reads the JSON a Claude Code UserPromptSubmit hook receives on stdin. Always exits 0: failing to
    relay a prompt costs extra approvals, it does not weaken anything.
    """
    import httpx

    try:
        prompt = json.load(sys.stdin)["prompt"]
        live = json.loads((args.data / "mcp-session.json").read_text())
        token = KeyRing.load(args.data / "keys").host_token
        httpx.post(
            f"{live['url']}/v1/sessions/{live['session']}/messages",
            json={"text": prompt[:20_000]},
            headers={"authorization": f"Bearer {token}"},
            timeout=3,
        ).raise_for_status()
    except (OSError, ValueError, KeyError, httpx.HTTPError) as exc:
        print(f"aegis hook: prompt not relayed ({type(exc).__name__})", file=sys.stderr)


def cmd_policy(args: argparse.Namespace) -> None:
    if args.action == "check":
        try:
            policy = policy_module.load(args.file)
        except (OSError, ValueError) as exc:
            sys.exit(f"invalid policy: {exc}")
        print(f"ok: {policy.name}, {len(policy.tools)} tools, {len(policy.roles)} roles, {policy.digest}")
        for note in policy.advice():
            print(f"check: {note}")
        return
    from .mcp import proxy

    async def draft(executor: proxy.McpExecutor) -> str:
        return proxy.draft_policy(executor, args.file.stem)

    print(asyncio.run(proxy.with_upstreams(proxy.load_upstreams(args.file), draft)))


def cmd_audit(args: argparse.Namespace) -> None:
    if args.action == "verify" and args.file:
        if not args.key:
            sys.exit("--key is required to verify an exported log")
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        records = [json.loads(line) for line in args.file.read_text().splitlines() if line.strip()]
        entries = [Entry(**r["entry"]) for r in records if "entry" in r]
        checkpoints = [Checkpoint(**r["checkpoint"]) for r in records if "checkpoint" in r]
        report = verify_log(entries, checkpoints, Ed25519PublicKey.from_public_bytes(bytes.fromhex(args.key)))
        print(json.dumps(report.public(), indent=2))
        sys.exit(0 if report.ok else 1)

    database = args.data / "aegis.db"
    if not database.exists():
        sys.exit(f"no audit log at {database}")
    keys, db = KeyRing.load(args.data / "keys"), Database(database)
    log = AuditLog(db, keys.audit, args.data / "checkpoints.jsonl")
    if args.action == "export":
        for entry in log.entries():
            print(json.dumps({"entry": {k: getattr(entry, k) for k in Entry.__slots__}}))
        for checkpoint in log.checkpoints():
            print(json.dumps({"checkpoint": checkpoint.public()}))
        print(f"public key: {keys.audit_public.public_bytes_raw().hex()}", file=sys.stderr)
        return
    report = log.verify()
    warrants = check_warrants(db, log.entries(), keys.warrant_public)
    print(json.dumps({"log": report.public(), "warrants": warrants}, indent=2))
    sys.exit(0 if report.ok and warrants["ok"] else 1)


def cmd_keys(args: argparse.Namespace) -> None:
    keys = KeyRing.load(args.data / "keys")
    print(keys.warrant_public.public_bytes_raw().hex())


def cmd_bench(args: argparse.Namespace) -> None:
    from .bench.run import main as bench

    bench(args.suites or ["simulator", "detector", "latency", "agentdojo"], args.out, args.quick)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="aegis", description="Execution-boundary security for AI agents.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name: str, handler: Any, text: str) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=text, description=text)
        sub.set_defaults(handler=handler)
        return sub

    def web(sub: argparse.ArgumentParser, port: int) -> None:
        sub.add_argument("--host", default="127.0.0.1")
        sub.add_argument("--port", type=int, default=port)
        sub.add_argument("--allow-host", action="append", default=[], help="extra Host header value to accept")

    demo = add("demo", cmd_demo, "run the dashboard against the simulated company")
    web(demo, 8787)
    demo.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    demo.add_argument("--open", action="store_true", help="open the dashboard in a browser")

    serve = add("serve", cmd_serve, "run the gateway in front of a tool server")
    web(serve, 8787)
    serve.add_argument("--policy", type=Path, required=True)
    serve.add_argument("--tool-server", required=True, help="base URL of a warrant-checking tool server")
    serve.add_argument("--data", type=Path, default=DEFAULT_DATA)

    tools = add("tool-server", cmd_tool_server, "run the simulated company's tools as a separate service")
    web(tools, 8788)
    tools.add_argument(
        "--gateway-key", type=Path, required=True, help="file with the gateway's public key (aegis keys)"
    )

    mcp = add("mcp", cmd_mcp, "run as an MCP server that guards other MCP servers")
    mcp.add_argument("--servers", type=Path, required=True, help="YAML list of upstream servers")
    mcp.add_argument("--policy", type=Path, required=True)
    mcp.add_argument("--data", type=Path, default=DEFAULT_DATA)
    mcp.add_argument("--port", type=int, default=8787, help="dashboard port")
    mcp.add_argument("--role", default="assistant")
    mcp.add_argument("--principal", default=os.environ.get("USER", "user"))
    mcp.add_argument("--task", default="", help="the user's request, if known up front")
    mcp.add_argument("--approval-wait", type=float, default=45, help="seconds to hold a call for approval")

    hook = add("hook", cmd_hook, "relay a user prompt from a client hook to the running proxy")
    hook.add_argument("--data", type=Path, default=DEFAULT_DATA)

    policy = add("policy", cmd_policy, "check a policy, or draft one from MCP servers")
    policy.add_argument("action", choices=["check", "draft"])
    policy.add_argument("file", type=Path, help="policy file (check) or servers file (draft)")

    audit = add("audit", cmd_audit, "verify or export the audit log")
    audit.add_argument("action", choices=["verify", "export"])
    audit.add_argument("--data", type=Path, default=DEFAULT_DATA)
    audit.add_argument("--file", type=Path, help="verify an exported log instead of the live database")
    audit.add_argument("--key", help="hex public key, for --file")

    keys = add("keys", cmd_keys, "print the public key tool servers need")
    keys.add_argument("--data", type=Path, default=DEFAULT_DATA)

    bench = add("bench", cmd_bench, "run the benchmarks")
    bench.add_argument("suites", nargs="*", choices=["simulator", "detector", "latency", "agentdojo"])
    bench.add_argument("--quick", action="store_true", help="a quarter of AgentDojo: for a look, not for publishing")
    bench.add_argument("--out", type=Path, default=ROOT / "benchmarks" / "results")

    args = parser.parse_args(argv)
    args.handler(args)


if __name__ == "__main__":
    main()
