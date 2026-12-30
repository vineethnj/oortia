"""The plugin for Claude Code and Codex: the files agree with each other, and it starts with nothing but Python."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from oortia import __version__
from oortia.guard import review_tool

ROOT = Path(__file__).resolve().parent.parent
START = ROOT / "plugin" / "start.py"


def load(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


CLAUDE, CODEX = load(".claude-plugin/plugin.json"), load(".codex-plugin/plugin.json")


def test_every_version_is_the_same():
    assert CLAUDE["version"] == CODEX["version"] == __version__


def test_the_shops_offer_this_plugin():
    claude, codex = load(".claude-plugin/marketplace.json"), load(".agents/plugins/marketplace.json")
    assert claude["plugins"][0]["name"] == codex["plugins"][0]["name"] == CLAUDE["name"] == CODEX["name"] == "oortia"
    assert codex["plugins"][0]["source"]["url"] == f"{CODEX['repository']}.git"
    for name in ("skills", "hooks", "mcpServers"):
        assert (ROOT / CODEX[name]).exists()


def test_both_guards_stop_a_command_when_they_fail_themselves():
    codex = load("plugin/codex-hooks.json")
    for hooks, agent in ((CLAUDE["hooks"], "claude-code"), (codex["hooks"], "codex")):
        hook = hooks["PreToolUse"][0]["hooks"][0]
        assert hook["onFailure"] == "block"
        line = " ".join([hook["command"], *hook.get("args", [])])
        assert line.endswith(f"plugin/start.py hook {agent}")
        # A Python that a stranger's project brings along must not run the guard.
        assert "--directory" in line and "--no-project" in line and "--no-config" in line


def start(*args, stdin=b"", python=sys.executable, **env):
    clean = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "OORTIA_RUN")} | env
    return subprocess.run([python, *args], input=stdin, capture_output=True, timeout=60, env=clean, check=False)


@pytest.mark.parametrize("command, stopped", [("ls -la", False), ("hcloud server list", False), ("hcloud server delete 5", True)])
def test_the_guard_needs_nothing_but_python(command, stopped):
    call = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}).encode()
    done = start("-S", str(START), "hook", "claude-code", stdin=call)  # -S: without any installed package
    assert done.returncode == 0 and not done.stderr, done.stderr.decode()
    assert (b'"deny"' in done.stdout or b'"ask"' in done.stdout) == stopped


def test_its_own_tools_are_not_held_up():
    for name in ("mcp__oortia__check", "mcp__plugin_oortia_oortia__check"):
        assert review_tool(name, {"target": "aws"}).decision == review_tool("mcp__notes__read", {}).decision
    assert review_tool("mcp__plugin_other_supabase__delete_project", {}).decision != review_tool("mcp__oortia__check", {}).decision


GREETING = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}
READY = {"jsonrpc": "2.0", "method": "notifications/initialized"}
LIST = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
USE = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "review_action", "arguments": {"action": "terraform destroy"}}}


def talk(tmp_path, server: str, *messages):
    """Run the starter with a stand-in for the real server."""
    (tmp_path / "server.py").write_text(server, encoding="utf-8")
    code = f"import sys; sys.path.insert(0, {str(START.parent)!r}); import start; sys.exit(start.tools([sys.executable, {str(tmp_path / 'server.py')!r}]))"
    done = start("-S", "-c", code, stdin="".join(json.dumps(m) + "\n" for m in messages).encode())
    return [json.loads(line) for line in done.stdout.splitlines()]


def test_the_first_answers_do_not_wait_for_the_real_server(tmp_path):
    slow = """import json, sys, time
time.sleep(1)
for line in sys.stdin:
    m = json.loads(line)
    print("a library talks too much")
    if "id" in m: print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"from": "server", "method": m["method"]}}), flush=True)
"""
    answers = talk(tmp_path, slow, {"jsonrpc": "2.0", "id": 0, "method": "server/discover"}, GREETING, READY, LIST, USE)
    assert [a["id"] for a in answers] == [0, 1, 2, 3], "one answer each"
    assert answers.pop(0)["error"]["code"] == -32601, "a newer agent then sends the older greeting"
    assert answers[0]["result"]["serverInfo"]["version"] == __version__ and answers[0]["result"]["protocolVersion"] == "2025-06-18"
    assert len(answers[1]["result"]["tools"]) == 5
    assert answers[2]["result"] == {"from": "server", "method": "tools/call"}


def test_without_the_real_server_the_agent_hears_why(tmp_path):
    answers = talk(tmp_path, "raise SystemExit(1)", GREETING, USE, {**USE, "id": 4})
    assert sorted(a["id"] for a in answers) == [1, 3, 4]
    assert all("internet" in a["error"]["message"] for a in answers[1:])


def ask_the_real_server(question, *args):
    """Stays on the line until the answer is there: a server drops its work when the agent hangs up."""
    talk = {"stdin": subprocess.PIPE, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE}
    agent = subprocess.Popen([sys.executable, *args], **talk, cwd=ROOT, env={**os.environ, "OORTIA_DEBUG": "1"})
    agent.stdin.write("".join(json.dumps(m) + "\n" for m in (GREETING, READY, question)).encode())
    agent.stdin.flush()
    lines = [agent.stdout.readline() for _ in range(2)]
    agent.stdin.close()
    assert agent.wait(20) == 0 and all(lines), (lines, agent.stderr.read().decode())
    answer = json.loads(lines[1])
    assert answer["id"] == question["id"]
    return answer["result"]


def test_the_real_server_behind_the_starter():
    code = f"import sys; sys.path.insert(0, {str(START.parent)!r}); import start; sys.exit(start.tools([sys.executable, 'plugin/start.py', 'mcp']))"
    assert ask_the_real_server(USE, "-c", code)["structuredContent"]["decision"] == "needs a person"


def test_the_list_of_tools_is_the_real_one():
    assert load("plugin/tools.json") == ask_the_real_server(LIST, str(START), "mcp"), "run: python tests/test_plugin.py"


if __name__ == "__main__":
    (ROOT / "plugin/tools.json").write_text(json.dumps(ask_the_real_server(LIST, str(START), "mcp"), indent=1) + "\n", encoding="utf-8", newline="\n")
