"""The command line. Only a person uses the parts that connect, dismiss, install or remove."""

from __future__ import annotations

import argparse
import builtins
import json
import os
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .cloud import COMPANIES, company
from .here import here

AREA_NAMES = ("security", "backups", "reliability", "cost", "performance", "deployments", "upkeep", "incidents")


def print(*words: object, **options) -> None:  # noqa: A001 - every hint such as `oortia check` passes here
    builtins.print(*map(here, words), **options)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="oortia", description="An AI cloud engineer that looks, explains and guards. It never changes your cloud.",
        epilog="Start here: oortia demo",
    )  # fmt: skip
    p.add_argument("--version", action="version", version=f"oortia {__version__}")
    s = p.add_subparsers(dest="command", metavar="<command>")

    def add(name: str, help: str) -> argparse.ArgumentParser:
        return s.add_parser(name, help=help, description=help)

    def report_options(c: argparse.ArgumentParser) -> None:
        c.add_argument("--all", action="store_true", help="show every kind of problem, not only the top five")
        c.add_argument("--json", action="store_true", help="print the full report as data")

    c = add("demo", "See it work on a made-up company. No cloud needed.")
    report_options(c)
    c = add("connect", "Confirm which server, cloud account or GitHub repository OORTIA may read.")
    c.add_argument("kind", choices=("server", *COMPANIES, "aws", "github"))
    c.add_argument(
        "name", nargs="?", default="",
        help="server: a name from your SSH settings, or user@address. google: a project ID. azure: a subscription ID. github: owner/repository",
    )  # fmt: skip
    c.add_argument("--sudo", action="store_true", help="for a server: use sudo, only to read more, if it needs no password")
    c.add_argument("--key", default="", metavar="FILE", help="for a server: the key file you sign in with, if it is not the standard one")
    c.add_argument("--profile", default="", help="for AWS: the name of a login in your AWS settings")
    c.add_argument("--account", help="without a question: the account, project or user@address that you expect")
    c = add("check", "Look for problems. Reads settings only.")
    from .engine import HELP

    c.add_argument("target", nargs="?", default="", help=f"Leave out if only one thing is connected. {HELP}")
    c.add_argument("--area", action="append", choices=AREA_NAMES, help="check only this area; can be repeated")
    c.add_argument("--region", action="append", help="check only this AWS region; can be repeated")
    c.add_argument("--fail-on", choices=("critical", "high", "medium", "low"), help="end with code 1 if a problem this bad exists")
    report_options(c)
    c = add("findings", "Show the newest report again.")
    c.add_argument("scan", nargs="?", help="the ID of an older check")
    report_options(c)
    c = add("show", "Show one problem in full, with its proof and commands.")
    c.add_argument("finding")
    c = add("dismiss", "Hide a problem you have accepted. It stays hidden in later checks.")
    c.add_argument("finding")
    c.add_argument("--reason", required=True)
    c = add("restore", "Show a dismissed problem again.")
    c.add_argument("finding")
    add("connections", "List what is connected.")
    c = add("forget", "Disconnect an account or repository.")
    c.add_argument("target")
    add("checks", "List everything OORTIA checks, and what it does not.")
    c = add("guard", "Review a command without running it.")
    c.add_argument("action", help="the whole command, in quotes")
    c.add_argument("--powershell", action="store_true")
    c = add("policy", "Show how to make a login that can only read, or a limit you can add yourself.")
    c.add_argument("name", choices=("read", "agent-limit", "never", "server", *COMPANIES), help="read, agent-limit and never are for AWS")
    c = add("log", "Show the record of checks and guard decisions.")
    c.add_argument("--verify", action="store_true", help="test whether the record was changed")
    c.add_argument("--limit", type=int, default=30)
    for name, text in (("install", "Add OORTIA to an AI agent."), ("uninstall", "Remove OORTIA from AI agents, and its stored data.")):
        c = add(name, text)
        c.add_argument("agent", nargs="?" if name == "uninstall" else None, choices=("claude-code", "codex", "cursor", "antigravity", "kiro"))
        c.add_argument("--dry-run", action="store_true", help="show what would change, and stop")
        c.add_argument("--yes", action="store_true", help="do not ask")
        if name == "install":
            c.add_argument("--no-guard", action="store_true", help="add only the server")
            c.add_argument("--no-server", action="store_true", help="add only the guard")
    c = add("serve", "Share the five read-only tools with a team, at one address. Each person needs a key.")
    c.add_argument("--host", default=os.environ.get("OORTIA_HOST") or "127.0.0.1", help="127.0.0.1 is this computer only, and the standard")
    c.add_argument("--port", type=int, default=8080)
    c.add_argument("--every", default="", metavar="TIME", help="also check everything that is connected on a timer, for example 24h")
    c = add("key", "List the team's keys, make one, or take one away.")
    c.add_argument("name", nargs="?", help="whose key it is, for example anna")
    c.add_argument("--remove", action="store_true", help="this key stops working at once")
    add("mcp", "Start the MCP server. AI agents run this, not people.")
    c = add("hook", "Used by AI agents to ask the guard.")
    c.add_argument("agent", choices=("claude-code", "codex", "cursor", "copilot", "antigravity", "kiro"))
    return p


def _yes(question: str) -> bool:
    try:
        if sys.stdin.isatty():
            return input(f"{question} Type yes to go on: ").strip().lower() in ("yes", "y")
    except EOFError:  # Windows calls an empty input a terminal
        pass
    print("A person must answer this in a terminal.", file=sys.stderr)
    return False


def _key(args, store) -> int:
    if not args.name:
        for k in store.keys():
            print(f"{k['name']:<24} made {k['made'][:10]}, {'last used ' + k['used'] if k['used'] else 'never used'}")
        if not store.keys():
            print("Nobody has a key yet. Make one, for example: oortia key anna")
        return 0
    if args.remove:
        gone = store.remove_key(args.name)
        print(f"The key of {args.name} no longer works." if gone else f"There is no key for {args.name}.")
        return 0 if gone else 1
    if not re.fullmatch(r"[A-Za-z0-9][\w.@-]{0,39}", args.name):
        print("Use a short name of letters and numbers, for example: oortia key anna", file=sys.stderr)
        return 2
    if not sys.stdout.isatty():
        print("A person must do this in a terminal, so that the key does not end up in an AI chat or a log.", file=sys.stderr)
        return 1
    if any(k["name"] == args.name for k in store.keys()) and not _yes(f"{args.name} has a key already. A new one makes the old one stop."):
        return 1
    print(f"The key of {args.name}. It is shown only now, so save it in a password manager:\n\n{store.add_key(args.name)}\n")
    print("It opens OORTIA's reports, and nothing else. It cannot change a cloud or connect one.")
    return 0


def _colour() -> bool:
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _print_report(report, store, args) -> None:
    from . import render

    if args.json:
        builtins.print(json.dumps(here({**report.to_dict(), "coverage": report.coverage(), "dismissed": store.dismissed()}), indent=2))
    else:
        print(render.text(report, store.dismissed(), 1000 if args.all else 5, _colour()))


def _connect(args, engine) -> int:
    from .engine import aws_identity

    if args.kind == "server":
        return _connect_server(args, engine)
    if args.kind in COMPANIES:
        return _connect_cloud(args, engine)
    if args.kind == "github":
        if not args.name:
            print("Say which one: oortia connect github <owner>/<repo>", file=sys.stderr)
            return 2
        from .github.client import ReadOnlyGitHub, find_token

        id = engine.connect_github(args.name)
        print(f"Connected {args.name}, read-only.")
        if not ReadOnlyGitHub(find_token()).signed_in:
            print("No GitHub login was found, so only public information can be read. To sign in: gh auth login")
        print(f"Next: oortia check {id}")
        return 0

    from .aws.scan import explain

    try:
        who = aws_identity(args.profile)
    except Exception as error:  # noqa: BLE001
        skip = explain(error)
        print(f"{skip.reason} {skip.how}".strip(), file=sys.stderr)
        return 1
    print(f"Found AWS account {who['account']}, signed in as {who['arn']}")
    if who["arn"].endswith(":root"):
        print("Warning: this is the root login, which can do anything. A separate read-only login is much safer: oortia policy read")
    if args.account:
        if args.account.replace("-", "") != who["account"]:
            print(f"You expected account {args.account}. Nothing was connected.", file=sys.stderr)
            return 1
    elif not _yes("OORTIA will only read settings. Is this the right account?"):
        print("Nothing was connected.")
        return 1
    id = engine.connect_aws(args.profile, who["account"], who["arn"])
    print(f"Connected. Next: oortia check{'' if id == 'aws' else ' ' + id}")
    return 0


def _connect_cloud(args, engine) -> int:
    from .cloud.checks import explain
    from .redact import clean

    kind = company(args.kind)
    if args.name and not kind.part:
        print(f"{kind.label} needs no name. Type: oortia connect {args.kind}", file=sys.stderr)
        return 2
    try:
        name = args.name or kind.usual()
        cloud = kind.open(name)
        account = cloud.who()
        warning = cloud.warning()
    except Exception as error:  # noqa: BLE001
        skip = explain(error)
        print(f"{skip.reason} {skip.how}".strip(), file=sys.stderr)
        return 1
    print(f"Found at {kind.label}: {clean(account)}")
    if warning:
        print(f"Note: {warning}")
    if args.account:
        if args.account not in (account, name, *account.removesuffix(")").rsplit(" (", 1)):
            print(f"You expected {args.account}. Nothing was connected.", file=sys.stderr)
            return 1
    elif not _yes(f"OORTIA will only read. Is this the right {kind.part.split()[0] if kind.part else 'account'}?"):
        print("Nothing was connected.")
        return 1
    print(f"Connected. Next: oortia check {engine.connect_cloud(args.kind, name, account)}")
    return 0


def _connect_server(args, engine) -> int:
    from .redact import clean
    from .scan import Skip
    from .server.reader import ServerReader, key_file

    if not args.name:
        print("Say which one: oortia connect server <name from your SSH settings, or user@address>", file=sys.stderr)
        return 2
    try:
        reader = ServerReader(args.name, args.sudo, key_file(args.key) if args.key else "")
        address = reader.address()
        about = dict(line.split("=", 1) for line in reader.read("system")["system"] if "=" in line)
    except Skip as skip:
        print(f"{skip.reason} {skip.how}".strip(), file=sys.stderr)
        return 1
    system = clean(about.get("PRETTY_NAME", "an unknown system").strip('"'))
    print(f"Found {address}. The server calls itself {clean(about.get('HOST', '?'))} and runs {system}.")
    if about.get("ID_USER") == "0":
        print("Note: this is the root login, which can do anything. To make a login that can only read, see: oortia policy server")
    elif args.sudo and about.get("SUDO") != "0":
        print("This login may not use sudo without a password, so some things will be listed as not checked.")
    if args.account:
        if args.account != str(address):
            print(f"You expected {args.account}. Nothing was connected.", file=sys.stderr)
            return 1
    elif not _yes("OORTIA will only read. Is this the right server?"):
        print("Nothing was connected.")
        return 1
    print(f"Connected. Next: oortia check {engine.connect_server(args.name, str(address), args.sudo, reader.key)}")
    return 0


def _change(args) -> int:
    """install and uninstall"""
    from . import installer, store

    names = [args.agent] if args.agent else list(installer.AGENTS)
    if args.command == "install":
        steps = installer.install_steps(args.agent, guard=not args.no_guard, server=not args.no_server)
    else:
        steps = [step for name in names for step in installer.uninstall_steps(name)]
        folder = store.home()
        files = [f for f in folder.glob("oortia.db*") if f.is_file()] if not args.agent else []
        if files:

            def wipe() -> None:
                for file in files:
                    file.unlink()
                if not any(folder.iterdir()):
                    folder.rmdir()

            steps.append(installer.Step(f"Delete OORTIA's stored data in {folder}", wipe))
    if not steps:
        print("Nothing to do.")
        return 0
    print("This will:")
    for step in steps:
        print(f"  - {step.says}")
    print("A copy of each edited file is kept beside it, ending in .before-oortia.")
    if args.dry_run:
        print("Dry run: nothing was changed.")
        return 0
    if not args.yes and not _yes("Go ahead?"):
        print("Nothing was changed.")
        return 1
    for step in steps:
        step.do()
    if args.command == "install":
        print(f"Done. {installer.AFTER[args.agent] if not args.no_guard else 'Restart the agent.'}")
    else:
        print("Done." + ("" if args.agent else " To remove the program too: pip uninstall oortia"))
    return 0


def _run(args) -> int:
    if args.command == "mcp":
        from .mcp_server import serve

        serve()
        return 0
    if args.command == "guard":
        from .guard import review_command

        d = review_command(args.action, str(Path.cwd()), windows=args.powershell)
        print(f"{d.decision.upper()}  {d.reason}" + (f"\nSafer: {d.safer}" if d.safer else ""))
        return {"needs a person": 3, "blocked": 4}.get(d.decision, 0)
    if args.command == "policy" and args.name == "server":
        from .server.lock import ABOUT, lock

        print(ABOUT, file=sys.stderr)
        print(lock(), end="")
        return 0
    if args.command == "policy" and args.name in COMPANIES:
        kind = company(args.name)
        print(f"{kind.label}: {kind.login}\nThen connect it: oortia connect {args.name}")
        return 0
    if args.command == "policy":
        from .aws.policies import POLICIES

        about, policy = POLICIES[args.name]
        print(about, file=sys.stderr)
        print(json.dumps(policy, indent=2))
        return 0
    if args.command == "checks":
        from .mcp_server import NOT_COVERED, catalogue

        for c in catalogue():
            print(f"{c['place']:<17} {c['area']:<21} {c['looks_for']}")
        print("\nNot covered yet:\n" + "\n".join(f"  - {n}" for n in NOT_COVERED))
        return 0
    if args.command in ("install", "uninstall"):
        return _change(args)

    from . import render
    from .engine import Oortia
    from .models import SEVERITIES

    engine = Oortia()
    store = engine.store
    if args.command == "connect":
        return _connect(args, engine)
    if args.command == "key":
        return _key(args, store)
    if args.command == "serve":
        from .team import seconds, serve

        every = seconds(args.every) if args.every else 0
        if args.host not in ("127.0.0.1", "localhost", "::1") and not os.environ.get("OORTIA_HOST"):
            print("Note: other computers can reach this address. Put HTTPS in front of it, because the key travels with every request.")
        print(f"OORTIA listens on http://{args.host}:{args.port}/mcp. Stop it with Ctrl+C.", flush=True)
        serve(args.host, args.port, every)
        return 0
    if args.command == "connections":
        for c in store.connections():
            print(f"{c['id']:<30} {c['account']:<20} read-only, confirmed {c['confirmed'][:10]}")
        if not store.connections():
            print("Nothing is connected. Try: oortia demo, or: oortia connect <company>, or: oortia connect server <name>")
        return 0
    if args.command == "forget":
        print("Disconnected." if store.forget(args.target) else "That was not connected.")
        return 0
    if args.command == "dismiss":
        store.dismiss(args.finding, args.reason)
        print(f"Dismissed. To see it again: oortia restore {args.finding}")
        return 0
    if args.command == "restore":
        print("Restored." if store.restore(args.finding) else "That was not dismissed.")
        return 0
    if args.command == "log":
        if args.verify:
            fine, text = store.verify()
            print(text)
            return 0 if fine else 1
        for r in store.record(args.limit):
            print(f"{r['at']}  {r['kind']:<14} " + "  ".join(f"{k}={v}" for k, v in r.items() if k not in ("seq", "at", "kind") and v not in (None, "")))
        return 0
    if args.command in ("demo", "check"):
        target = "demo" if args.command == "demo" else engine.usual(args.target)
        if not args.json and target != "demo":
            print("Looking..." + ("" if target.startswith("server") else " large accounts take a few minutes."), file=sys.stderr)
        report = engine.check(target, getattr(args, "area", None), getattr(args, "region", None))
        _print_report(report, store, args)
        limit = getattr(args, "fail_on", None)
        hidden = store.dismissed()
        bad = limit and any(SEVERITIES.index(f.severity) <= SEVERITIES.index(limit) for f in report.findings if f.id not in hidden)
        return 1 if bad else 0
    report = engine.report(getattr(args, "scan", None))
    if not report:
        print("There is no finished check yet. Try: oortia demo", file=sys.stderr)
        return 1
    if args.command == "findings":
        _print_report(report, store, args)
        return 0
    found = next((f for f in report.findings if f.id == args.finding), None)  # show
    if not found:
        print("That problem is not in the newest report.", file=sys.stderr)
        return 1
    print(render.detail(found))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["hook"] and len(argv) == 2:  # the fast path: runs before every command an agent makes
        from .guard.hooks import AGENTS, run

        if argv[1] in AGENTS:
            code, out, err = run(argv[1], sys.stdin.buffer.read().decode("utf-8-sig", "replace"))
            print(out, end="")
            print(err, end="", file=sys.stderr)
            return code
    parser = _parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0
    try:
        return _run(args)
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr)
        return 130
    except Exception as error:  # noqa: BLE001 - people get a sentence, not a stack trace
        if os.environ.get("OORTIA_DEBUG"):
            raise
        from .redact import clean, redact

        print(f"OORTIA stopped: {clean(redact(str(error) or type(error).__name__), 500)}", file=sys.stderr)
        return 1
