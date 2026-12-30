import json

import pytest

from oortia import cli


def test_demo_then_show_dismiss_and_restore(capsys):
    assert cli.main(["demo", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    top = data["findings"][0]
    assert cli.main(["show", top["id"]]) == 0
    text = capsys.readouterr().out
    assert top["title"] in text and "OORTIA never runs them" in text
    cli.main(["dismiss", top["id"], "--reason", "test database"])
    capsys.readouterr()
    cli.main(["demo"])
    text = capsys.readouterr().out
    assert top["title"] not in text and "1 dismissed problem not shown" in text
    cli.main(["restore", top["id"]])
    cli.main(["findings"])
    assert top["title"] in capsys.readouterr().out


def test_demo_shows_no_secret_and_names_its_gap(capsys):
    cli.main(["demo", "--all"])
    text = capsys.readouterr().out
    assert "demo-value-not-real" not in text and "AKIADEMODEMODEMO1234" not in text
    assert "2 of 3 checks finished" in text and "cloudwatch:DescribeAlarms" in text


@pytest.mark.parametrize(("line", "code"), [("aws s3 ls", 0), ("ls", 0), ("terraform destroy", 3), ("aws ec2 delete-snapshot --snapshot-id s", 4)])
def test_guard_exit_codes(line, code):
    assert cli.main(["guard", line]) == code


def test_fail_on(capsys):
    assert cli.main(["check", "demo", "--fail-on", "critical"]) == 1
    assert cli.main(["check", "demo", "--area", "cost", "--fail-on", "critical"]) == 0


def test_one_area_leaves_the_others_unchecked(capsys):
    cli.main(["check", "demo", "--area", "cost"])
    assert capsys.readouterr().out.count("NOT CHECKED") == 7


@pytest.mark.parametrize("name", ["read", "agent-limit", "never"])
def test_policies_are_valid_json(name, capsys):
    assert cli.main(["policy", name]) == 0
    assert json.loads(capsys.readouterr().out)["Version"] == "2012-10-17"


def test_connect_needs_the_right_account(monkeypatch, capsys):
    monkeypatch.setattr("oortia.engine.aws_identity", lambda profile="": {"account": "123456789012", "arn": "arn:aws:iam::123456789012:root"})
    assert cli.main(["connect", "aws"]) == 1  # nobody at the keyboard
    assert cli.main(["connect", "aws", "--account", "999999999999"]) == 1
    cli.main(["connections"])
    assert "Nothing is connected" in capsys.readouterr().out
    assert cli.main(["connect", "aws", "--account", "1234-5678-9012"]) == 0
    text = capsys.readouterr().out
    assert "root login" in text


def test_errors_are_one_sentence(capsys):
    assert cli.main(["check", "aws"]) == 1
    text = capsys.readouterr().err
    assert "oortia connect aws" in text and "Traceback" not in text


def test_log_and_verify(capsys):
    cli.main(["demo"])
    assert cli.main(["log", "--verify"]) == 0
    assert "intact" in capsys.readouterr().out
