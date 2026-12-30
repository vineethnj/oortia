import json

import pytest

from oortia import cli, installer

OTHER = {"matcher": "Bash", "hooks": [{"type": "command", "command": "my-own-check"}]}


@pytest.fixture
def tools(monkeypatch):
    """Stand-ins for the claude and codex programs, so no real settings are touched."""
    ran = []

    class Done:
        returncode, stdout, stderr = 0, "", ""

    monkeypatch.setattr(installer, "_cli", lambda agent: agent)
    monkeypatch.setattr(installer, "_run", lambda argv: ran.append(argv) or Done())
    return ran


def files(home):
    return {"claude-code": home / ".claude/settings.json", "codex": home / ".codex/hooks.json", "cursor": home / ".cursor/hooks.json"}


@pytest.mark.parametrize("agent", installer.AGENTS)
def test_install_twice_then_uninstall_leaves_things_as_they_were(agent, sealed_off, tools):
    file = files(sealed_off)[agent]
    file.parent.mkdir(parents=True)
    before = {"theme": "dark", "hooks": {"PreToolUse": [OTHER]}} if agent != "cursor" else {"version": 1, "hooks": {"beforeShellExecution": [{"command": "mine"}]}}
    file.write_text(json.dumps(before))
    for _ in range(2):
        assert cli.main(["install", agent, "--yes"]) == 0
    text = file.read_text()
    assert text.count(f"hook {agent}") == (2 if agent == "cursor" else 1)
    assert "my-own-check" in text or '"mine"' in text
    assert cli.main(["uninstall", agent, "--yes"]) == 0
    after = json.loads(file.read_text())
    if agent == "cursor":
        assert after["hooks"] == before["hooks"]
        assert json.loads((sealed_off / ".cursor/mcp.json").read_text()) == {"mcpServers": {}}
    else:
        assert after == before


def test_dry_run_and_a_missing_person_change_nothing(sealed_off, tools, capsys):
    assert cli.main(["install", "claude-code", "--dry-run"]) == 0
    assert cli.main(["install", "claude-code"]) == 1  # nobody at the keyboard
    assert not files(sealed_off)["claude-code"].exists() and tools == []
    assert "will" in capsys.readouterr().out


def test_broken_settings_are_left_alone(sealed_off, tools, capsys):
    file = files(sealed_off)["claude-code"]
    file.parent.mkdir(parents=True)
    file.write_text('{"a": 1,}')
    assert cli.main(["install", "claude-code", "--yes"]) == 1
    assert file.read_text() == '{"a": 1,}' and tools == []
    assert "not valid JSON" in capsys.readouterr().err


def test_the_old_file_is_kept(sealed_off, tools):
    file = files(sealed_off)["codex"]
    file.parent.mkdir(parents=True)
    file.write_text('{"hooks": {}}')
    cli.main(["install", "codex", "--yes"])
    assert (file.parent / "hooks.json.before-oortia").read_text() == '{"hooks": {}}'


def test_codex_users_are_told_the_guard_is_off_until_trusted(sealed_off, tools, capsys):
    cli.main(["install", "codex", "--yes"])
    assert "/hooks" in capsys.readouterr().out


def test_guards_stop_the_action_when_they_fail(sealed_off, tools):
    cli.main(["install", "claude-code", "--yes"])
    cli.main(["install", "cursor", "--yes"])
    cli.main(["install", "codex", "--yes"])
    assert json.loads(files(sealed_off)["codex"].read_text())["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"] == "block"
    claude = json.loads(files(sealed_off)["claude-code"].read_text())["hooks"]["PreToolUse"][0]
    assert claude["hooks"][0]["onFailure"] == "block" and "PowerShell" in claude["matcher"]
    cursor = json.loads(files(sealed_off)["cursor"].read_text())["hooks"]
    assert all(cursor[e][0]["failClosed"] for e in ("beforeShellExecution", "beforeMCPExecution"))


def test_a_path_with_spaces_still_starts(sealed_off, tools, monkeypatch):
    monkeypatch.setattr(installer, "program", lambda: ["C:/My Tools/oortia.exe"])
    hook = installer._with_hook("claude-code", {})["hooks"]["PreToolUse"][0]["hooks"][0]
    assert hook["command"] == "C:/My Tools/oortia.exe" and hook["args"] == ["hook", "claude-code"]
    assert installer._is_ours(hook)
    assert installer._with_hook("cursor", {})["hooks"]["beforeShellExecution"][0]["command"].startswith('"C:/My Tools/oortia.exe" ')


def test_uninstall_everything_removes_stored_data(sealed_off, tools, tmp_path):
    cli.main(["demo"])
    assert (tmp_path / "oortia/oortia.db").exists()
    assert cli.main(["uninstall", "--yes"]) == 0
    assert not (tmp_path / "oortia").exists()
