"""Connects the guard to Claude Code, Codex, Cursor, GitHub Copilot (also in VS Code), Google Antigravity and Kiro.

Each of them runs `oortia hook <agent>` before a command or tool call, passes the details as JSON
and reads the answer. Three rules hold for all:
  - OORTIA never makes an agent's own permissions looser. For all but Cursor, "allowed"
    means it stays silent and the agent's normal permission questions still apply.
  - If a review of something that may touch a cloud fails, the action is stopped.
  - Only cloud actions are written to the record. Other commands are not stored.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

from . import review
from .policy import CLOUD_WORDS, OTHER, PERSON, Decision, review_command

AGENTS = ("claude-code", "codex", "cursor", "copilot", "antigravity", "kiro")
#: Copilot's names for its shells. The write_ ones type into a shell that is already open. The last three are VS Code's own.
SHELLS = {"bash", "powershell", "write_bash", "write_powershell", "run_in_terminal", "send_to_terminal", "create_and_run_task"}


def _both_ways(line: str, cwd: Any, windows: bool = False) -> Decision:
    """For programs that do not say which shell runs the line on Windows: read it both ways, and take the stricter answer."""
    found = [] if windows else [review_command(line, cwd)]
    if windows or os.name == "nt":
        found.append(review_command(line, cwd, windows=True))
    return max(found, key=lambda d: d.weight)


def _copilot(event: dict[str, Any]) -> Decision:
    """Copilot says "toolName" and "toolArgs". With some settings it sends the same names as Claude Code."""
    tool, given = str(event.get("toolName") or event["tool_name"]), event.get("toolArgs", event.get("tool_input"))
    if isinstance(given, str):
        given = json.loads(given) if given.lstrip().startswith("{") else {"command": given}
    if tool.lower() not in SHELLS:
        # A tool of another MCP server is called <server>-<tool>. Its own GitHub server is "github-mcp-server", which is no machine.
        return review(tool.replace("mcp-server", "mcp"), given)
    if tool.lower() == "create_and_run_task":
        given = {"command": " ".join(map(str, [given["task"]["command"], *(given["task"].get("args") or [])]))}
    line = re.sub(r"\{enter\}", "\n", str(given["command" if "command" in given else "input"]), flags=re.I)
    return _both_ways(line, event.get("cwd"), windows="powershell" in tool.lower())


def _inner(given: Any) -> dict[str, Any]:
    """The inputs of a tool that is called through another tool. Some programs send them as text."""
    return json.loads(given) if isinstance(given, str) and given.strip() else given or {}


def _antigravity(event: dict[str, Any]) -> Decision:
    tool, given = str(event["toolCall"]["name"]), event["toolCall"].get("args") or {}
    if tool == "run_command":
        return _both_ways(str(given["CommandLine"]), given.get("Cwd") or event.get("cwd"))
    if tool == "manage_task":  # it can type into a program that is already running, such as an open shell
        return _both_ways(str(given.get("Input") or ""), event.get("cwd"))
    if tool == "call_mcp_tool":
        return review(str(given["ToolName"]), _inner(given.get("Arguments")), str(given.get("ServerName") or ""))
    return review(tool, given)


def _kiro(event: dict[str, Any]) -> Decision:
    tool, given = str(event["tool_name"]), _inner(event.get("tool_input"))
    if re.fullmatch(r"(execute|control)_(bash|pwsh|cmd)(_process)?|shell", tool):
        # Stopping a background program has no command, only its number.
        line = given["command"] if tool.startswith("execute") or given.get("action") != "stop" else ""
        return _both_ways(str(line), given.get("cwd") or event.get("cwd"), windows="pwsh" in tool)
    if given.get("toolName"):  # a tool of a "power" is called through the tool kiro_powers
        return review(str(given["toolName"]), _inner(given.get("arguments")), str(given.get("serverName") or given.get("powerName") or ""))
    return review(tool, given)


def _review(agent: str, event: dict[str, Any]) -> Decision:
    if agent in ("copilot", "antigravity", "kiro"):
        return {"copilot": _copilot, "antigravity": _antigravity, "kiro": _kiro}[agent](event)
    tool, given, cwd = event.get("tool_name", ""), event.get("tool_input"), event.get("cwd")
    if tool.startswith("mcp__") or event.get("mcp_server_name"):
        return review(tool, json.loads(given) if isinstance(given, str) and given.lstrip().startswith("{") else given, event.get("mcp_server_name", ""))
    line = given.get("command", "") if isinstance(given, dict) else event.get("command", "")
    line = " ".join(map(str, line)) if isinstance(line, list) else str(line or "")
    if tool == "PowerShell":
        return review_command(line, cwd, windows=True)
    return review_command(line, cwd) if agent == "claude-code" else _both_ways(line, cwd)


def _message(d: Decision, person_can_approve: bool) -> str:
    if d.decision == PERSON and not person_can_approve:
        return f"{d.message} A person must run this in their own terminal: {d.action}. Do not look for another way to do it."
    return d.message


def _answer(agent: str, d: Decision) -> str:
    if agent == "cursor":
        # Cursor blocks an empty answer, so "allow" has to be said out loud.
        if not d.stop:
            return json.dumps({"permission": "allow"})
        text = _message(d, False)
        return json.dumps({"permission": "deny", "user_message": text, "agent_message": text})
    if agent == "antigravity":
        # {} means "no opinion". Its "force_ask" is no help: seen in version 1.6.7, it runs the command
        # without a question when the person has switched questions off, and the guard is not told about that.
        return json.dumps({"decision": "deny", "reason": _message(d, False)} if d.stop else {})
    if not d.stop:
        return ""
    # Claude Code and Copilot can ask the person. Codex ignores "ask" and lets the call through, so it gets "deny".
    ask = agent in ("claude-code", "copilot") and d.decision == PERSON
    answer = {"permissionDecision": "ask" if ask else "deny", "permissionDecisionReason": _message(d, ask)}
    nested = {"hookSpecificOutput": {"hookEventName": "PreToolUse", **answer}}
    # Copilot reads the outer answer. VS Code's older "Local" mode runs the same hook, but reads only the nested one.
    return json.dumps({**answer, **nested} if agent == "copilot" else nested)


def _end(agent: str, d: Decision) -> tuple[int, str, str]:
    if agent == "kiro":
        # Exit code 2 stops the action in every version. Its "ask" does not ask when the person has allowed such commands for good.
        return (2, "", _message(d, False)) if d.stop else (0, "", "")
    return 0, _answer(agent, d), ""


def run(agent: str, stdin: str) -> tuple[int, str, str]:
    """(exit code, stdout, stderr). Exit code 2 means "stop" for all but Antigravity, which ignores a guard that ends with an error."""
    try:
        event = json.loads(stdin)
        decision = _review(agent, event)
    except Exception as error:  # noqa: BLE001 - a crash must not let a cloud command through
        if stdin.strip() and not re.search(CLOUD_WORDS, stdin, re.I):
            return _end(agent, Decision(OTHER, ""))
        text = f"OORTIA could not review this action ({type(error).__name__}), so it was stopped."
        return (0, json.dumps({"decision": "deny", "reason": text}), "") if agent == "antigravity" else (2, "", text)
    if decision.decision != OTHER:
        try:
            from ..store import Store

            Store().log(
                "guard", {"agent": agent, "decision": decision.decision, "action": decision.action, "reason": decision.reason}
            )
        except Exception:  # noqa: BLE001, S110 - a full disk must not change the decision
            pass
    return _end(agent, decision)
