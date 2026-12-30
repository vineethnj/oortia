import json
import os
import subprocess
import sys
import time

import pytest

from oortia.guard import hooks
from oortia.store import Store


def ask(agent, line="", tool="Bash", **extra):
    event = {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {"command": line}, "cwd": "."}
    if agent == "cursor":
        event = {"command": line, "cwd": "."}
    return hooks.run(agent, json.dumps(event | extra))


FREE, ASK, STOP = "aws s3 ls", "aws ec2 stop-instances --instance-ids i", "aws ec2 delete-snapshot --snapshot-id s"


def decision(out):
    return json.loads(out)["hookSpecificOutput"]["permissionDecision"]


def test_claude_code():
    assert ask("claude-code", FREE) == (0, "", "")  # silent, so Claude Code's own rules still apply
    assert ask("claude-code", "npm test") == (0, "", "")
    assert decision(ask("claude-code", ASK)[1]) == "ask"
    assert decision(ask("claude-code", STOP)[1]) == "deny"
    assert decision(ask("claude-code", "Remove-EC2Instance -InstanceId i", tool="PowerShell")[1]) == "ask"
    assert decision(ask("claude-code", tool="mcp__supabase__delete_branch", tool_input={"id": 1})[1]) == "ask"


def test_codex_gets_deny_because_it_ignores_ask():
    assert ask("codex", FREE) == (0, "", "")
    for line in (ASK, STOP):
        code, out, _ = ask("codex", line)
        assert code == 0 and decision(out) == "deny"
        assert set(json.loads(out)) == {"hookSpecificOutput"}  # Codex rejects unknown fields and then lets the call through
    assert "their own terminal" in ask("codex", ASK)[1]


def test_cursor():
    assert json.loads(ask("cursor", FREE)[1]) == {"permission": "allow"}
    for line in (ASK, STOP):
        assert json.loads(ask("cursor", line)[1])["permission"] == "deny"
    call = {"tool_name": "delete_project", "tool_input": '{"id": "x"}', "mcp_server_name": "supabase", "command": "npx supabase-mcp"}
    assert json.loads(hooks.run("cursor", json.dumps(call))[1])["permission"] == "deny"


@pytest.mark.parametrize("agent", hooks.AGENTS)
def test_a_crash_stops_cloud_actions_only(agent, monkeypatch):
    monkeypatch.setattr(hooks, "review_command", lambda *a, **k: 1 / 0)
    code, out, err = ask(agent, FREE)
    assert code == 2 and "stopped" in err and out == ""
    assert ask(agent, "npm test")[0] == 0


@pytest.mark.parametrize("agent", hooks.AGENTS)
def test_unreadable_input_is_stopped(agent):
    assert hooks.run(agent, "")[0] == 2
    assert hooks.run(agent, '{"tool_input": {"command": "aws ')[0] == 2


def test_only_cloud_actions_are_recorded():
    ask("codex", "npm test")
    ask("codex", "cat private-diary.txt")
    ask("codex", ASK)
    record = Store().record()
    assert [r["decision"] for r in record] == ["needs a person"]


def test_a_broken_record_does_not_change_the_decision(monkeypatch):
    monkeypatch.setattr("oortia.store.Store.__init__", lambda *a: 1 / 0)
    assert decision(ask("codex", STOP)[1]) == "deny"


def test_the_real_program_is_quick_and_does_not_load_the_cloud_toolkit():
    event = json.dumps({"tool_name": "Bash", "tool_input": {"command": "npm test"}, "cwd": "."})
    code = "import sys; from oortia.cli import main; r = main(['hook','claude-code']); assert not {'boto3','mcp'} & set(sys.modules); sys.exit(r)"
    times = []
    for _ in range(3):
        start = time.perf_counter()
        done = subprocess.run([sys.executable, "-c", code], input=event, capture_output=True, text=True, env=os.environ | {"PYTHONUTF8": "1"})
        times.append(time.perf_counter() - start)
        assert (done.returncode, done.stdout) == (0, ""), done.stderr
    assert min(times) < 2
