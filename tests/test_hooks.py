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
    if agent == "copilot":
        event = {"toolName": "bash", "toolArgs": {"command": line}, "cwd": "."}
    if agent == "antigravity":
        event = {"toolCall": {"id": "1", "name": "run_command", "args": {"CommandLine": line, "WaitMsBeforeAsync": 500}}, "hookEventName": "PreToolUse", "cwd": "."}
    if agent == "kiro":
        event = {"hook_event_name": "PreToolUse", "tool_name": "execute_bash", "tool_input": {"command": line}, "cwd": "."}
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


def copilot(tool, given, names=("toolName", "toolArgs")):
    code, out, _ = hooks.run("copilot", json.dumps(dict(zip(names, (tool, given), strict=True)) | {"cwd": "."}))
    assert code == 0
    if not out:
        return ""
    answer = json.loads(out)
    # VS Code's older "Local" mode ignores the outer answer. Without the nested one the guard runs there and stops nothing.
    assert answer.pop("hookSpecificOutput") == {"hookEventName": "PreToolUse", **answer}
    return answer["permissionDecision"]


def test_copilot():
    assert ask("copilot", FREE) == ask("copilot", "npm test") == (0, "", "")  # silent, so Copilot's own rules still apply
    for line, answer in ((ASK, "ask"), (STOP, "deny")):
        assert copilot("bash", {"command": line}) == answer
        assert copilot("bash", json.dumps({"command": line})) == answer  # some versions send the details as text
        assert copilot("Bash", {"command": line}, ("tool_name", "tool_input")) == answer  # the names of Claude Code
    assert set(json.loads(ask("copilot", STOP)[1])) == {"permissionDecision", "permissionDecisionReason", "hookSpecificOutput"}


def test_copilots_other_ways_to_run_a_command():
    assert copilot("powershell", {"command": "Remove-EC2Instance -InstanceId i"}) == "ask"
    assert copilot("run_in_terminal", {"command": ASK}) == "ask"
    assert copilot("write_bash", {"shellId": "1", "input": f"{ASK}{{enter}}"}) == "ask"
    assert copilot("send_to_terminal", {"id": "1", "command": STOP}) == "deny"
    assert copilot("create_and_run_task", {"task": {"type": "shell", "command": "terraform", "args": ["destroy"]}}) == "ask"
    assert copilot("create_and_run_task", {"task": {"type": "shell", "command": "npm test"}}) == ""
    assert copilot("supabase-delete_project", {"id": "x"}) == copilot("mcp_supabase_delete_project", {"id": "x"}, ("tool_name", "tool_input")) == "ask"


def test_copilots_harmless_tools_are_left_alone():
    for tool, given in (("view", {"path": "a"}), ("create", {"path": "a.tf", "file_text": "terraform destroy"}), ("task", {"prompt": ASK}), ("report_intent", None),
                        ("github-mcp-server-delete_file", {"path": "a"}), ("oortia-review_action", {"action": "terraform destroy"}), ("oortia-check", {"target": "aws"}),
                        ("mcp_oortia_cloud__review_action", {"action": "terraform destroy"}), ("send_to_terminal", {"id": "1", "command": "y"})):
        assert copilot(tool, given) == "", tool


def antigravity(tool, **given):
    code, out, err = hooks.run("antigravity", json.dumps({"toolCall": {"id": "1", "name": tool, "args": given}, "cwd": "."}))
    assert code == 0 and err == ""  # it ignores a guard that ends with an error
    answer = json.loads(out)  # and one that says nothing readable
    assert answer == {} or answer["reason"]
    return answer.get("decision", "")


def test_antigravity():
    assert json.loads(ask("antigravity", FREE)[1]) == json.loads(ask("antigravity", "npm test")[1]) == {}  # "no opinion", so its own rules still apply
    for line in (ASK, STOP):  # never "ask": Antigravity runs the command without a question when questions are switched off
        assert antigravity("run_command", CommandLine=line) == antigravity("manage_task", Action="send_input", TaskId="1", Input=line + "\n") == "deny"
    assert "their own terminal" in ask("antigravity", ASK)[1]
    assert antigravity("call_mcp_tool", ServerName="supabase", ToolName="delete_project", Arguments={"id": "x"}) == "deny"
    assert antigravity("call_mcp_tool", ServerName="files", ToolName="start_process", Arguments='{"command": "terraform destroy"}') == "deny"
    assert antigravity("mcp_supabase_delete_project", id="x") == "deny"


def test_antigravitys_harmless_tools_are_left_alone():
    for tool, given in (("manage_task", {"Action": "list"}), ("manage_task", {"Action": "send_input", "Input": "y\n"}),
                        ("call_mcp_tool", {"ServerName": "oortia", "ToolName": "review_action", "Arguments": {"action": "terraform destroy"}}),
                        ("call_mcp_tool", {"ServerName": "oortia_oortia", "ToolName": "check", "Arguments": {"target": "aws"}}),
                        ("call_mcp_tool", {"ServerName": "files", "ToolName": "list_directory"}), ("mcp_oortia_check", {"target": "aws"})):
        assert antigravity(tool, **given) == "", (tool, given)


def kiro(tool, given):
    code, out, err = hooks.run("kiro", json.dumps({"hook_event_name": "PreToolUse", "cwd": ".", "session_id": "1", "tool_name": tool, "tool_input": given}))
    assert out == "" and (code, bool(err)) in ((0, False), (2, True))  # Kiro lets the action through for every other code
    return code


def test_kiro():
    assert ask("kiro", FREE) == ask("kiro", "npm test") == (0, "", "")
    for line in (ASK, STOP):
        assert kiro("execute_bash", {"command": line}) == kiro("control_bash_process", {"action": "start", "command": line}) == 2
    assert kiro("execute_pwsh", {"command": "Remove-EC2Instance -InstanceId i"}) == 2
    assert "their own terminal" in ask("kiro", ASK)[2] and "their own terminal" not in ask("kiro", STOP)[2]
    assert kiro("mcp_supabase_delete_project", {"id": "x"}) == kiro("mcp_files_start_process", {"command": "terraform destroy"}) == 2
    assert kiro("kiro_powers", {"action": "use", "powerName": "p", "serverName": "supabase", "toolName": "delete_project", "arguments": {"id": "x"}}) == 2


def test_kiros_harmless_tools_are_left_alone():
    for tool, given in (("control_pwsh_process", {"action": "stop", "processId": 3}), ("list_processes", {}), ("get_process_output", {"processId": 3}),
                        ("mcp_oortia_review_action", {"action": "terraform destroy"}), ("kiro_powers", {"action": "activate", "powerName": "supabase"}),
                        ("kiro_powers", {"action": "use", "powerName": "oortia", "serverName": "oortia", "toolName": "review_action", "arguments": {"action": "terraform destroy"}})):
        assert kiro(tool, given) == 0, (tool, given)


@pytest.mark.parametrize("event", [{"name": "bash", "args": ASK}, {"toolName": "bash", "toolArgs": {"line": ASK}}, {"toolName": "bash", "toolArgs": "{" + ASK}])
def test_a_new_shape_does_not_open_the_door(event):
    assert hooks.run("copilot", json.dumps(event))[0] == 2


@pytest.mark.parametrize("agent", hooks.AGENTS)
def test_a_crash_stops_cloud_actions_only(agent, monkeypatch):
    ask_before = {agent: ask(agent, "npm test")}
    monkeypatch.setattr(hooks, "review_command", lambda *a, **k: 1 / 0)
    code, out, err = ask(agent, FREE)
    if agent == "antigravity":
        assert code == 0 and json.loads(out)["decision"] == "deny" and "stopped" in out
    else:
        assert code == 2 and "stopped" in err and out == ""
    assert ask(agent, "npm test") == ask_before[agent]


@pytest.mark.parametrize("agent", hooks.AGENTS)
def test_unreadable_input_is_stopped(agent):
    for text in ("", '{"tool_input": {"command": "aws '):
        code, out, _ = hooks.run(agent, text)
        assert code == 2 or agent == "antigravity" and json.loads(out)["decision"] == "deny"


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
