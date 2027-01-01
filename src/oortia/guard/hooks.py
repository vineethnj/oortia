"""Connects the guard to Claude Code, Codex, Cursor and GitHub Copilot (also in VS Code).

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

AGENTS = ("claude-code", "codex", "cursor", "copilot")
#: Copilot's names for its shells. The write_ ones type into a shell that is already open. The last three are VS Code's own.
SHELLS = {"bash", "powershell", "write_bash", "write_powershell", "run_in_terminal", "send_to_terminal", "create_and_run_task"}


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
    decision = review_command(line, event.get("cwd"), windows="powershell" in tool.lower())
    if "powershell" not in tool.lower() and os.name == "nt":
        decision = max(decision, review_command(line, event.get("cwd"), windows=True), key=lambda d: d.weight)
    return decision


def _review(agent: str, event: dict[str, Any]) -> Decision:
    if agent == "copilot":
        return _copilot(event)
    tool, given, cwd = event.get("tool_name", ""), event.get("tool_input"), event.get("cwd")
    if tool.startswith("mcp__") or event.get("mcp_server_name"):
        return review(tool, json.loads(given) if isinstance(given, str) and given.lstrip().startswith("{") else given, event.get("mcp_server_name", ""))
    line = given.get("command", "") if isinstance(given, dict) else event.get("command", "")
    line = " ".join(map(str, line)) if isinstance(line, list) else str(line or "")
    if tool == "PowerShell":
        return review_command(line, cwd, windows=True)
    decision = review_command(line, cwd)
    if agent != "claude-code" and os.name == "nt":
        # These two do not say which shell runs the line on Windows, so read it both ways.
        decision = max(decision, review_command(line, cwd, windows=True), key=lambda d: d.weight)
    return decision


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
    if not d.stop:
        return ""
    # Claude Code and Copilot can ask the person. Codex ignores "ask" and lets the call through, so it gets "deny".
    ask = agent in ("claude-code", "copilot") and d.decision == PERSON
    answer = {"permissionDecision": "ask" if ask else "deny", "permissionDecisionReason": _message(d, ask)}
    nested = {"hookSpecificOutput": {"hookEventName": "PreToolUse", **answer}}
    # Copilot reads the outer answer. VS Code's older "Local" mode runs the same hook, but reads only the nested one.
    return json.dumps({**answer, **nested} if agent == "copilot" else nested)


def run(agent: str, stdin: str) -> tuple[int, str, str]:
    """(exit code, stdout, stderr). Exit code 2 means "stop" for all of them."""
    try:
        event = json.loads(stdin)
        decision = _review(agent, event)
    except Exception as error:  # noqa: BLE001 - a crash must not let a cloud command through
        if stdin.strip() and not re.search(CLOUD_WORDS, stdin, re.I):
            return 0, _answer(agent, Decision(OTHER, "")), ""
        return 2, "", f"OORTIA could not review this action ({type(error).__name__}), so it was stopped."
    if decision.decision != OTHER:
        try:
            from ..store import Store

            Store().log(
                "guard", {"agent": agent, "decision": decision.decision, "action": decision.action, "reason": decision.reason}
            )
        except Exception:  # noqa: BLE001, S110 - a full disk must not change the decision
            pass
    return 0, _answer(agent, decision), ""
