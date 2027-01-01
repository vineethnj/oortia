"""Adds OORTIA to Claude Code, Codex and Cursor, and removes it again.

It shows every change first, keeps a copy of each file it edits, and leaves other people's
settings in the same file alone.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .here import source, temporary

AGENTS = {"claude-code": "Claude Code", "codex": "Codex", "cursor": "Cursor"}


class InstallError(Exception):
    pass


@dataclass
class Step:
    """One change: what it says to the person, and what it does."""

    says: str
    do: Callable[[], None]


def program() -> list[str]:
    """How to start OORTIA from another program, as a full path so that PATH does not matter."""
    beside = Path(sys.executable).with_name("oortia.exe" if os.name == "nt" else "oortia")
    found = str(beside) if beside.is_file() else shutil.which("oortia")
    return [found.replace("\\", "/")] if found else [sys.executable.replace("\\", "/"), "-m", "oortia"]


def _line(argv: list[str]) -> str:
    return " ".join(f'"{a}"' if " " in a else a for a in argv)


def _folder(agent: str) -> Path:
    variable, name = {"claude-code": ("CLAUDE_CONFIG_DIR", ".claude"), "codex": ("CODEX_HOME", ".codex"), "cursor": ("", ".cursor")}[agent]
    return Path(os.environ.get(variable) or Path.home() / name) if variable else Path.home() / name


def _load(path: Path) -> dict[str, Any]:
    if not path.exists() or not path.read_text(encoding="utf-8-sig").strip():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except ValueError as error:
        raise InstallError(f"{path} is not valid JSON ({error}). Fix it first. OORTIA has not touched it.") from None
    if not isinstance(data, dict):
        raise InstallError(f"{path} does not hold settings in the expected form. OORTIA has not touched it.")
    return data


def _save(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        shutil.copy2(path, path.with_name(path.name + ".before-oortia"))
    fresh = path.with_name(path.name + ".oortia-new")
    fresh.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    fresh.replace(path)


def _is_ours(hook: Any) -> bool:
    if not isinstance(hook, dict):
        return False
    words = f"{hook.get('command', '')} {' '.join(map(str, hook.get('args') or []))}".replace('"', "").strip().lower()
    return "oortia" in words and any(words.endswith(f"hook {agent}") for agent in AGENTS)


def _without_ours(events: dict[str, Any]) -> dict[str, Any]:
    """The same hooks minus OORTIA's, for both layouts (grouped by matcher, or a flat list)."""
    kept: dict[str, Any] = {}
    for event, entries in events.items():
        if not isinstance(entries, list):
            kept[event] = entries
            continue
        rest = []
        for entry in entries:
            if _is_ours(entry):
                continue
            if isinstance(entry, dict) and isinstance(entry.get("hooks"), list) and any(map(_is_ours, entry["hooks"])):
                others = [h for h in entry["hooks"] if not _is_ours(h)]
                if others:
                    rest.append({**entry, "hooks": others})
                continue
            rest.append(entry)
        if rest or not entries:
            kept[event] = rest
    return kept


def _hook_file(agent: str) -> Path:
    return _folder(agent) / ("settings.json" if agent == "claude-code" else "hooks.json")


def _with_hook(agent: str, data: dict[str, Any]) -> dict[str, Any]:
    argv = [*program(), "hook", agent]
    events = _without_ours(data.get("hooks") or {})
    if agent == "cursor":
        entry = {"command": _line(argv), "timeout": 20, "failClosed": True}
        for event in ("beforeShellExecution", "beforeMCPExecution"):
            events[event] = [*events.get(event, []), entry]
        return {"version": 1, **data, "hooks": events}
    # onFailure: if the guard itself breaks, the command does not run. Claude Code honours it from 2.1.295, Codex in its newer versions.
    hook: dict[str, Any] = {"type": "command", "command": _line(argv), "timeout": 20, "onFailure": "block", "statusMessage": "OORTIA is checking this"}
    matcher = "^(Bash|mcp__.*)$"
    if agent == "claude-code":
        matcher = "Bash|PowerShell|Monitor|mcp__.*"
        if " " in argv[0]:  # no shell involved, so a space in the path is safe
            hook |= {"command": argv[0], "args": argv[1:]}
    events["PreToolUse"] = [*events.get("PreToolUse", []), {"matcher": matcher, "hooks": [hook]}]
    return {**data, "hooks": events}


def _run(argv: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False, encoding="utf-8", errors="replace")


def _cli(agent: str) -> str | None:
    return shutil.which({"claude-code": "claude", "codex": "codex"}[agent])


def install_steps(agent: str, guard: bool = True, server: bool = True) -> list[Step]:
    if temporary():
        raise InstallError(f"uvx runs OORTIA from a temporary place, so an agent could not find it later. Install it first: uv tool install {source()}")
    steps = []
    if server and agent == "cursor":
        path = _folder(agent) / "mcp.json"
        data = _load(path)
        first, *rest = program()
        data = {**data, "mcpServers": {**(data.get("mcpServers") or {}), "oortia": {"command": first, "args": [*rest, "mcp"]}}}
        steps.append(Step(f"Add the OORTIA server to {path}", lambda: _save(path, data)))
    elif server:
        cli = _cli(agent)
        scope = ["--scope", "user"] if agent == "claude-code" else []
        argv = ["mcp", "add", *scope, "oortia", "--", *program(), "mcp"]
        name = "claude" if agent == "claude-code" else "codex"
        if not cli:
            raise InstallError(f"The {name} command was not found. Install {AGENTS[agent]} first, or use --no-server.")

        def add() -> None:
            remove = ["mcp", "remove", *scope, "oortia"]
            _run([cli, *remove])  # so that installing twice works
            done = _run([cli, *argv])
            if done.returncode:
                raise InstallError(f"{name} could not add the server: {(done.stderr or done.stdout).strip()[:300]}")

        steps.append(Step(f"Run: {name} {_line(argv)}", add))
    if guard:
        file = _hook_file(agent)
        settings = _with_hook(agent, _load(file))
        steps.append(Step(f"Add the guard, which reviews commands before they run, to {file}", lambda: _save(file, settings)))
    return steps


def uninstall_steps(agent: str) -> list[Step]:
    steps = []
    file = _hook_file(agent)
    data = _load(file)
    before = data.get("hooks")
    if isinstance(before, dict) and (after := _without_ours(before)) != before:
        fresh = {**data, "hooks": after} if after or agent == "cursor" else {k: v for k, v in data.items() if k != "hooks"}
        steps.append(Step(f"Remove the guard from {file}", lambda: _save(file, fresh)))
    if agent == "cursor":
        path = _folder(agent) / "mcp.json"
        servers = _load(path)
        if "oortia" in (servers.get("mcpServers") or {}):
            rest = {**servers, "mcpServers": {k: v for k, v in servers["mcpServers"].items() if k != "oortia"}}
            steps.append(Step(f"Remove the OORTIA server from {path}", lambda: _save(path, rest)))
    elif cli := _cli(agent):
        scope = ["--scope", "user"] if agent == "claude-code" else []
        if _run([cli, "mcp", "get", "oortia"]).returncode == 0:
            name = "claude" if agent == "claude-code" else "codex"
            steps.append(Step(f"Run: {name} mcp remove oortia", lambda: _run([cli, "mcp", "remove", *scope, "oortia"]) and None))
    return steps


AFTER = {
    "claude-code": "Restart Claude Code. Commands that need a person will show a question first.",
    "codex": "Open Codex, type /hooks and trust the OORTIA hook. Until you do, Codex skips it and the guard is OFF.",
    "cursor": "Restart Cursor. Commands that need a person are stopped, and you run them yourself.",
}
