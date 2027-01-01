"""`review` is for people who build their own agent, and for tools of other MCP servers."""

import json

import pytest

from oortia.guard import hooks, review

STOP = [
    ("run_shell", {"command": "terraform destroy"}),
    ("run_shell", {"command": "terraform", "args": ["destroy"]}),
    ("execute_bash", {"cmd": ["aws", "s3", "rb", "s3://b"]}),
    ("terminal", {"commands": ["ls", "terraform destroy"]}),
    ("terminal", {"shellCommand": "hcloud server delete 1"}),
    ("terminal", {"steps": [{"command": "ls"}, {"command": "doctl compute droplet delete 3"}]}),
    ("python", {"code": "import os; os.system('terraform destroy')"}),
    ("python", {"pythonCode": "import boto3\nboto3.client('ec2').terminate_instances(InstanceIds=['i'])"}),
    ("job", {"script": "#!/bin/bash\nset -e\naws ec2 stop-instances --instance-ids i"}),
    ("delete_server", {"id": "1"}),
]
FREE = [
    ("run_shell", {"command": "npm test"}),
    ("run_shell", {"command": "aws s3 ls"}),
    ("run_shell", {"command": "git", "args": ["status"]}),
    ("search_web", {"query": "how to delete an aws server"}),
    ("create_issue", {"title": "terraform destroy fails", "body": "I ran `terraform destroy`"}),
    ("write_file", {"path": "main.tf", "text": "terraform destroy"}),
    ("text_editor", {"command": "create", "path": "a.py", "file_text": "x = 1"}),
    ("python", {"code": "for k, v in {1: 2}.items():\n    print(f'{k}={v}', `1`, k > 1 and v < 2)"}),
    ("python", {"script": "import os\nif 1 < 2 and 3 > 2:\n    print(f'$({os.name})')"}),
    ("check", {"target": "aws"}),
    ("review_action", {"action": "terraform destroy"}),
    ("list_connections", {}),
    ("no_input", None),
]


@pytest.mark.parametrize(("tool", "given"), STOP)
def test_risky_calls_are_stopped(tool, given):
    answer = review(tool, given)
    assert answer.stop and answer.message.startswith("OORTIA: ")
    event = {"tool_name": f"mcp__other__{tool}", "tool_input": given}
    for agent in ("claude-code", "codex", "cursor", "copilot"):
        assert "OORTIA" in hooks.run(agent, json.dumps(event))[1], agent


@pytest.mark.parametrize(("tool", "given"), FREE)
def test_harmless_calls_are_left_alone(tool, given):
    assert not review(tool, given).stop
    assert hooks.run("claude-code", json.dumps({"tool_name": f"mcp__other__{tool}", "tool_input": given})) == (0, "", "")


def test_backups_stay_blocked():
    assert review("run_shell", {"command": "aws ec2 delete-snapshot --snapshot-id s"}).decision == "blocked"


def test_a_crash_stops_the_call(monkeypatch):
    monkeypatch.setattr("oortia.guard.review_tool", lambda *a: 1 / 0)
    assert review("anything", {}).stop
